#define _GNU_SOURCE
#include <iostream>
#include <cstdlib>
#include <dlfcn.h>
#include <cstring>
#include <unistd.h>
#include <cstdarg>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <cerrno>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctime>
#include <limits.h>
#include <cstdio>

static const char* limit_ip[] = {
    "127.0.0.1:8080",
    "1.1.1.1:53",
    "1.1.1.1:443",
    "1.116.160.84:80",
    nullptr
};

using connect_t = int(*)(int sockfd,
    const struct sockaddr* addr,
    socklen_t addrlen
);

static connect_t original_connect = nullptr;

static const char* log_file = "/home/example/Desktop/connect_hook.log";

static bool is_in_list(const char* value, const char* const list[]) {
    if (value == nullptr) return false;
    for (int i = 0; list[i] != nullptr; i++) {
        if (std::strcmp(value, list[i]) == 0) return true;
    }
    return false;
}

static bool is_in_time() {
    std::time_t now = std::time(nullptr);

    std::tm local_time{};
    localtime_r(&now, &local_time);

    int current_minutes = local_time.tm_hour * 60 + local_time.tm_min;

    bool morning = current_minutes >= 1 * 60 && current_minutes <= 12 * 60;
    bool afternoon = current_minutes >= 13 * 60 + 30 && current_minutes <= 19 * 60;
    
    return morning || afternoon;
}

static bool get_current_program(char* buffer, std::size_t size) {
    if (buffer == nullptr || size == 0) {
        return false;
    }
    ssize_t length = readlink(
        "/proc/self/exe",
        buffer,
        size - 1
    );
    if (length < 0) return false;
    buffer[length] = '\0';
    return true;
}

static bool get_current_time(char* buffer, std::size_t size) {
    if (buffer == nullptr || size == 0) {
        return false;
    }

    std::time_t now = std::time(nullptr);

    std::tm local_time{};
    if (localtime_r(&now, &local_time) == nullptr) {
        return false;
    }

    return std::strftime(
        buffer,
        size,
        "%Y-%m-%d %H:%M:%S",
        &local_time
    ) != 0;
}

static void write_log(
    const char* time_str,
    const char* program_path,
    uid_t user_id,
    const char* target,
    const char* result)
{
    char log_buffer[1024] = {};

    int length = std::snprintf(
        log_buffer,
        sizeof(log_buffer),
        "time=%s uid=%lu process=%s target=%s result=%s\n",
        time_str,
        static_cast<unsigned long>(user_id),
        program_path,
        target,
        result
    );

    if (length <= 0) {
        return;
    }

    int fd = open(
        log_file,
        O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
        0644
    );

    if (fd == -1) {
        return;
    }

    std::size_t write_length =
        static_cast<std::size_t>(length);

    if (write_length >= sizeof(log_buffer)) {
        write_length = sizeof(log_buffer) - 1;
    }

    write(fd, log_buffer, write_length);
    close(fd);
}

__attribute__((constructor))
static void init_hook() {
    dlerror();

    original_connect = reinterpret_cast<connect_t>(dlsym(RTLD_NEXT, "connect"));
    const char* error = dlerror();

    if (error != nullptr || original_connect == nullptr) {
        std::fprintf(stderr, "获取原始值connect()失败: %s\n", error != nullptr ? error : "未知错误");
        std::exit(EXIT_FAILURE);
    }
}

extern "C" int connect(int sockfd,
    const struct sockaddr* addr,
    socklen_t addrlen) {

    if (addr == nullptr ||
    addrlen < sizeof(struct sockaddr_in) ||
    addr->sa_family != AF_INET) {
        return original_connect(sockfd, addr, addrlen);
    }

    const auto* ipv4_addr = reinterpret_cast<const struct sockaddr_in*>(addr);

    char ip_str[16] = {};

    const char* result = inet_ntop(
        AF_INET,
        &ipv4_addr->sin_addr,
        ip_str,
        sizeof(ip_str)
    );
    if (result == nullptr) {
        return original_connect(sockfd, addr, addrlen);
    }
    std::string str = (std::string)(ip_str) + ":" + std::to_string(ntohs(ipv4_addr->sin_port));

    char program_path[PATH_MAX] = {};

    if (!get_current_program(program_path, sizeof(program_path))) {
        std::snprintf(
            program_path,
            sizeof(program_path),
            "%s",
            "unknown"
        );
    }

    uid_t user_id = geteuid();

    char time_str[32] = {};

    if (!get_current_time(time_str, sizeof(time_str))) {
        std::snprintf(
            time_str,
            sizeof(time_str),
            "%s",
            "unknown"
        );
    }

    if (is_in_list(str.c_str(), limit_ip) && is_in_time()) {
        write_log(
            time_str,
            program_path,
            user_id,
            str.c_str(),
            "DENIED"
        );
        errno = EACCES;
        return -1;
    }
    
    int connect_result = original_connect(sockfd, addr, addrlen);
    int saved_errno = errno;

    if (connect_result == 0) {
        write_log(
            time_str,
            program_path,
            user_id,
            str.c_str(),
            "ALLOWED"
        );
    } else if (saved_errno == EINPROGRESS ||
            saved_errno == EALREADY ||
            saved_errno == EWOULDBLOCK) {
        write_log(
            time_str,
            program_path,
            user_id,
            str.c_str(),
            "ALLOWED"
        );
    } else {
        write_log(
            time_str,
            program_path,
            user_id,
            str.c_str(),
            "FAILED"
        );
    }


    errno = saved_errno;
    return connect_result;
}