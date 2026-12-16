#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
namespace {
constexpr const char* kChain = "WEB_LIMIT";    // 自定义的iptables链
constexpr const char* kLogFile = "/home/example/Desktop/IP_limited/web_limit.log";
constexpr const char* kLockFile = "/run/web_limit.lock";
volatile std::sig_atomic_t g_running = 1;
// 一个限制目标
struct Target {
    std::string ip;
    int port = 0;
    bool operator==(const Target& other) const {
        return ip == other.ip && port == other.port; }
};
// 一个限制时间段
struct TimeRange {
    int start_minute = 0;
    int end_minute = 0;
    bool operator==(const TimeRange& other) const {
        return start_minute == other.start_minute &&
               end_minute == other.end_minute; }
};
// 完整配置
struct Config {
    std::vector<Target> targets;
    std::vector<TimeRange> times;
    bool operator==(const Config& other) const {
        return targets == other.targets && times == other.times; }
};
enum class Period { none, morning, afternoon, evening, early_morning };
struct ParsedTime {
    int minute = 0;
    Period period = Period::none;
};
struct RuleInfo {
    Target target;
    std::string protocol;
    std::string result;
};
// 删除首尾空白
std::string trim(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}
bool parse_number(const std::string& text, int& value) {
    value = std::stoi(text);
    return true;
}
// 把中文全角冒号替换成英文冒号
void replace_all(std::string& text, const std::string& from,
                 const std::string& to) {
    std::size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
}
// 取出字符串前缀
bool take_prefix(std::string& text, const std::string& prefix) {
    if (text.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    text.erase(0, prefix.size());
    return true;
}
// 时间解析
bool parse_time_point(const std::string& input, Period inherited,
                      ParsedTime& parsed) {
    std::string text = trim(input);
    Period period = inherited;
    bool has_explicit_period = false;
    if (take_prefix(text, "上午")) {
        period = Period::morning;
        has_explicit_period = true;
    } else if (take_prefix(text, "下午")) {
        period = Period::afternoon;
        has_explicit_period = true;
    } else if (take_prefix(text, "晚上")) {
        period = Period::evening;
        has_explicit_period = true;
    } else if (take_prefix(text, "凌晨")) {
        period = Period::early_morning;
        has_explicit_period = true;
    }
    int hour = 0;
    int minute = 0;
    const auto colon = text.find(':');
    const auto point = text.find("点");
    if (colon != std::string::npos) {
        if (text.find(':', colon + 1) != std::string::npos ||
            !parse_number(text.substr(0, colon), hour) ||
            !parse_number(text.substr(colon + 1), minute)) {
            return false;
        }
    } else if (point != std::string::npos) {
        if (!parse_number(text.substr(0, point), hour)) {
            return false;
        }
        std::string tail = text.substr(point + std::string("点").size());
        if (tail.empty()) {
            minute = 0;
        } else if (tail == "半") {
            minute = 30;
        } else {
            if (tail.size() < std::string("分").size() ||
                tail.compare(tail.size() - std::string("分").size(),
                             std::string("分").size(), "分") != 0) {
                return false;
            }
            tail.erase(tail.size() - std::string("分").size());
            if (!parse_number(tail, minute)) {
                return false;
            }
        }
    } else if (!parse_number(text, hour)) {
        return false;
    }
    if (minute < 0 || minute > 59) {
        return false;
    }
    if (period == Period::none) {
        if (hour < 0 || hour > 23) {
            return false;
        }
    } else {
        if (hour < 1 || hour > 12) {
            return false;
        }
        if ((period == Period::afternoon || period == Period::evening) &&
            hour < 12) {
            hour += 12;
        } else if (period == Period::early_morning && hour == 12) {
            hour = 0;
        }
    }
    parsed.minute = hour * 60 + minute;
    parsed.period = has_explicit_period ? period : inherited;
    return true;
}
// 目标地址解析
bool parse_target(const std::string& input, Target& target) {
    const std::string text = trim(input);
    const auto colon = text.find(':');
    if (colon == std::string::npos ||
        text.find(':', colon + 1) != std::string::npos) {
        return false;
    }
    const std::string ip_text = trim(text.substr(0, colon));
    int port = 0;
    if (!parse_number(trim(text.substr(colon + 1)), port) ||
        port < 1 || port > 65535) {
        return false;
    }
    in_addr address{};
    if (inet_pton(AF_INET, ip_text.c_str(), &address) != 1) {
        return false;
    }
    char normalized[INET_ADDRSTRLEN]{};
    if (inet_ntop(AF_INET, &address, normalized, sizeof(normalized)) ==
        nullptr) {
        return false;
    }
    target.ip = normalized;
    target.port = port;
    return true;
}
//时间范围解析
bool parse_time_range(const std::string& input, TimeRange& range) {
    std::string text;
    for (const unsigned char ch : trim(input)) {
        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') {
            text.push_back(static_cast<char>(ch));
        }
    }
    replace_all(text, "：", ":");
    std::size_t split = std::string::npos;
    std::size_t separator_size = 0;
    for (const std::string separator : {"到", "至", "～", "~", "-"}) {
        const auto pos = text.find(separator);
        if (pos != std::string::npos) {
            split = pos;
            separator_size = separator.size();
            break;
        }
    }
    if (split == std::string::npos || split == 0 ||
        split + separator_size >= text.size()) {
        return false;
    }
    ParsedTime start;
    ParsedTime end;
    if (!parse_time_point(text.substr(0, split), Period::none, start) ||
        !parse_time_point(text.substr(split + separator_size), start.period,
                          end)) {
        return false;
    }
    range.start_minute = start.minute;
    range.end_minute = end.minute;
    return true;
}
std::optional<Config> load_config(const std::string& filename) {
    std::ifstream input(filename);
    if (!input) {
        std::cerr << "无法打开配置文件: " << filename << '\n';
        return std::nullopt;
    }
    Config config;
    std::string line;
    int line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        const auto comment = line.find('#');
        if (comment != std::string::npos) {
            line.erase(comment);
        }
        line = trim(line);
        if (line.empty()) {
            continue;
        }
        if (line.compare(0, 7, "TARGET=") == 0) {
            Target target;
            if (!parse_target(line.substr(7), target)) {
                std::cerr << "配置错误，第 " << line_number
                          << " 行 TARGET 必须是 IPv4:1~65535\n";
                return std::nullopt;
            }
            if (std::find(config.targets.begin(), config.targets.end(),
                          target) == config.targets.end()) {
                config.targets.push_back(target);
            }
        } else if (line.compare(0, 5, "TIME=") == 0) {
            TimeRange range;
            if (!parse_time_range(line.substr(5), range)) {
                std::cerr << "配置错误，第 " << line_number
                          << " 行时间格式无法识别\n";
                return std::nullopt;
            }
            if (std::find(config.times.begin(), config.times.end(), range) ==
                config.times.end()) {
                config.times.push_back(range);
            }
        } else {
            std::cerr << "配置错误，第 " << line_number
                      << " 行只允许 TARGET= 或 TIME=\n";
            return std::nullopt;
        }
    }
    if (config.targets.empty()) {
        std::cerr << "配置错误：至少需要一个 TARGET\n";
        return std::nullopt;
    }
    if (config.times.empty()) {
        std::cerr << "配置错误：至少需要一个 TIME\n";
        return std::nullopt;
    }
    return config;
}
bool is_restricted_time(const Config& config) {
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    if (localtime_r(&now, &local) == nullptr) {
        return false;
    }
    const int current = local.tm_hour * 60 + local.tm_min;
    for (const TimeRange& range : config.times) {
        if (range.start_minute == range.end_minute) {
            return true;
        }
        if (range.start_minute < range.end_minute) {
            if (current >= range.start_minute &&
                current < range.end_minute) {
                return true;
            }
        } else if (current >= range.start_minute ||
                   current < range.end_minute) {
            return true;
        }
    }
    return false;
}
std::vector<char*> make_argv(const std::vector<std::string>& args) {
    std::vector<char*> result;
    result.reserve(args.size() + 1);
    for (const std::string& arg : args) {
        result.push_back(const_cast<char*>(arg.c_str()));
    }
    result.push_back(nullptr);
    return result;
}
int wait_for_child(pid_t child) {
    int status = 0;
    while (waitpid(child, &status, 0) == -1) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
int run_command(const std::vector<std::string>& args, bool quiet = false) {
    if (args.empty()) return -1;
    const pid_t child = fork();
    if (child == -1) {
        return -1;
    }
    if (child == 0) {
        if (quiet) {
            const int null_fd = open("/dev/null", O_WRONLY);
            if (null_fd >= 0) {
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
                close(null_fd);
            }
        }
        std::vector<char*> argv = make_argv(args);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    return wait_for_child(child);
}
std::optional<std::string> run_command_capture(
    const std::vector<std::string>& args) {
    if (args.empty()) return std::nullopt;
    int descriptors[2]{};
    if (pipe(descriptors) == -1) {
        return std::nullopt;
    }
    const pid_t child = fork();
    if (child == -1) {
        close(descriptors[0]);
        close(descriptors[1]);
        return std::nullopt;
    }
    if (child == 0) {
        close(descriptors[0]);
        if (dup2(descriptors[1], STDOUT_FILENO) == -1) {
            _exit(127);
        }
        close(descriptors[1]);
        std::vector<char*> argv = make_argv(args);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    close(descriptors[1]);
    std::string output;
    char buffer[4096];
    for (;;) {
        const ssize_t count = read(descriptors[0], buffer, sizeof(buffer));
        if (count > 0) {
            output.append(buffer, static_cast<std::size_t>(count));
        } else if (count == 0) {
            break;
        } else if (errno != EINTR) {
            close(descriptors[0]);
            wait_for_child(child);
            return std::nullopt;
        }
    }
    close(descriptors[0]);
    if (wait_for_child(child) != 0) {
        return std::nullopt;
    }
    return output;
}
void cleanup_rules() {
    while (run_command(
               {"iptables", "-w", "-D", "OUTPUT", "-j", kChain}, true) ==
           0) {
    }
    run_command({"iptables", "-w", "-F", kChain}, true);
    run_command({"iptables", "-w", "-X", kChain}, true);
}
bool setup_chain() {
    // 清理由异常退出留下的同名链，然后重新创建。
    cleanup_rules();
    if (run_command({"iptables", "-w", "-N", kChain}) != 0) {
        std::cerr << "创建 WEB_LIMIT 链失败\n";
        return false;
    }
    if (run_command(
            {"iptables", "-w", "-I", "OUTPUT", "1", "-j", kChain}) != 0) {
        std::cerr << "挂载 WEB_LIMIT 链失败\n";
        cleanup_rules();
        return false;
    }
    return true;
}
std::string rule_comment(const Target& target, const std::string& result,
                         const std::string& protocol) {
    return "WEB_LIMIT_" + result + "_" + target.ip + "_" +
           std::to_string(target.port) + "_" + protocol;
}
bool apply_rules(const Config& config, bool restricted) {
    if (run_command({"iptables", "-w", "-F", kChain}) != 0) {
        return false;
    }
    const std::string result = restricted ? "FAILED" : "SUCCESS";
    const std::string action = restricted ? "REJECT" : "RETURN";
    for (const Target& target : config.targets) {
        for (const std::string protocol : {"TCP", "UDP"}) {
            const std::string lower =
                protocol == "TCP" ? "tcp" : "udp";
            const std::vector<std::string> command = {
                "iptables", "-w", "-A", kChain, "-p", lower,
                "-d", target.ip, "--dport", std::to_string(target.port),
                "-m", "comment", "--comment",
                rule_comment(target, result, protocol), "-j", action};
            if (run_command(command) != 0) {
                std::cerr << "添加 iptables 规则失败: " << target.ip << ':'
                          << target.port << ' ' << protocol << '\n';
                return false;
            }
        }
    }
    return true;
}
std::map<std::string, RuleInfo> expected_rules(const Config& config,
                                                bool restricted) {
    std::map<std::string, RuleInfo> rules;
    const std::string result = restricted ? "FAILED" : "SUCCESS";
    for (const Target& target : config.targets) {
        for (const std::string protocol : {"TCP", "UDP"}) {
            rules.emplace(rule_comment(target, result, protocol),
                          RuleInfo{target, protocol, result});
        }
    }
    return rules;
}
std::string current_time_text() {
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    char buffer[32]{};
    if (localtime_r(&now, &local) == nullptr ||
        std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S",
                      &local) == 0) {
        return "unknown";
    }
    return buffer;
}
void collect_access_logs(
    const Config& config, bool restricted,
    std::map<std::string, unsigned long long>& previous,
    std::ofstream& log, const std::string& user, const std::string& uid) {
    const auto output = run_command_capture(
        {"iptables", "-w", "-L", kChain, "-n", "-v", "-x",
         "--line-numbers"});
    if (!output) {
        std::cerr << "读取 WEB_LIMIT 计数器失败\n";
        return;
    }
    const auto rules = expected_rules(config, restricted);
    std::istringstream lines(*output);
    std::string line;
    while (std::getline(lines, line)) {
        for (const auto& entry : rules) {
            if (line.find(entry.first) == std::string::npos) {
                continue;
            }
            std::istringstream fields(line);
            unsigned long long line_number = 0;
            unsigned long long packets = 0;
            unsigned long long bytes = 0;
            if (!(fields >> line_number >> packets >> bytes)) {
                break;
            }
            const auto old = previous.find(entry.first);
            const unsigned long long old_count =
                old == previous.end() ? 0 : old->second;
            const unsigned long long delta =
                packets >= old_count ? packets - old_count : packets;
            previous[entry.first] = packets;
            if (delta == 0) {
                break;
            }
            const RuleInfo& info = entry.second;
            log << "time=" << current_time_text()
                << " user=" << user
                << " uid=" << uid
                << " target=" << info.target.ip << ':' << info.target.port
                << " protocol=" << info.protocol
                << " result=" << info.result
                << " count=" << delta << '\n';
            log.flush();
            break;
        }
    }
}
void signal_handler(int) { g_running = 0; }
std::string environment_or_unknown(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr && value[0] != '\0' ? value : "unknown";
}
void sleep_two_seconds() {
    timespec delay{2, 0};
    while (g_running && nanosleep(&delay, &delay) == -1 &&
           errno == EINTR) {
    }
}
}  // namespace
int main(int argc, char* argv[]) {
    if (geteuid() != 0) {
        std::cerr << "请使用 sudo 运行本程序\n";
        return 1;
    }
    if (argc != 2) {
        std::cerr << "用法: sudo ./web_limit config.txt\n";
        return 1;
    }
    const std::string config_file = std::string(argv[1]) == "config.txt" ? "/home/example/Desktop/IP_limited/config.txt" : argv[1];
    auto config = load_config(config_file);
    if (!config) return 1;
    std::ofstream log(kLogFile, std::ios::out | std::ios::app);
    if (!log) {
        std::cerr << "无法打开日志文件: " << kLogFile << '\n';
        return 1;
    }
    const int lock_fd = open(kLockFile, O_CREAT | O_RDWR, 0644);
    if (lock_fd == -1 || flock(lock_fd, LOCK_EX | LOCK_NB) == -1) {
        if (lock_fd >= 0) {
            close(lock_fd);
        }
        std::cerr << "已有一个 web_limit 实例正在运行\n";
        return 1;
    }
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    if (!setup_chain()) {
        close(lock_fd);
        return 1;
    }
    bool restricted = is_restricted_time(*config);
    if (!apply_rules(*config, restricted)) {
        cleanup_rules();
        close(lock_fd);
        return 1;
    }
    const std::string user = environment_or_unknown("SUDO_USER");
    const std::string uid = environment_or_unknown("SUDO_UID");
    std::map<std::string, unsigned long long> previous_counts;
    std::cout << "网站访问限制程序已启动\n"
              << "配置文件: " << config_file << '\n'
              << "日志文件: " << kLogFile << '\n'
              << "SUCCESS 表示本程序放行\n"
              << "FAILED 表示本程序拦截\n"
              << "正常打开 Edge 或 Chrome 即可验证\n"
              << "按 Ctrl+C 退出\n";
    // 每两秒热加载配置，并通过规则计数器追加访问日志。
    while (g_running) {
        sleep_two_seconds();
        if (!g_running) break;
        auto new_config = load_config(config_file);
        if (!new_config) {
            collect_access_logs(*config, restricted, previous_counts, log,
                                user, uid);
            continue;
        }
        const bool new_restricted = is_restricted_time(*new_config);
        if (!(*new_config == *config) ||
            new_restricted != restricted) {
            collect_access_logs(*config, restricted, previous_counts, log,
                                user, uid);
            if (apply_rules(*new_config, new_restricted)) {
                config = std::move(new_config);
                restricted = new_restricted;
                previous_counts.clear();
            } else {
                std::cerr << "应用新规则失败，尝试恢复上一份规则\n";
                apply_rules(*config, restricted);
                previous_counts.clear();
            }
        }
        collect_access_logs(*config, restricted, previous_counts, log,
                            user, uid);
    }
    cleanup_rules();
    log.close();
    close(lock_fd);
    std::cout << "程序已退出，iptables 规则已清理\n";
    return 0;
}
