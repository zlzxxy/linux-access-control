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
#include <ctime>
#include <cstdio>

static const char* protected_files[] = {
    "/home/example/Desktop/study.txt",
    "/home/example/Desktop/important.docx",
    nullptr
};

static const char* allowed_programs[] = {
    "/usr/bin/cat",
    "/usr/bin/vim",
    "/usr/bin/nano",
    nullptr
};

static const char* log_file = "/home/example/Desktop/open_hook.log";

using open_t = int (*)(const char* pathname, int flags, ...);

static open_t original_open = nullptr;

static bool is_in_list(const char* value, const char* const list[]) {
    if (value == nullptr) return false;
    for (int i = 0; list[i] != nullptr; i++) {
        if (std::strcmp(value, list[i]) == 0) return true;
    }
    return false;
}

__attribute__((constructor)) 
static void init_hook() {
    dlerror();

    original_open = reinterpret_cast<open_t>(dlsym(RTLD_NEXT, "open"));
    const char* error = dlerror();

    if (error != nullptr || original_open == nullptr) {
        std::fprintf(stderr, "获取原始值open()函数地址失败: %s\n", error != nullptr ? error : "未知错误");
        std::exit(EXIT_FAILURE);
    }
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
    buffer[length] ='\0';
    return true;
}

static bool has_mode_argument(int flags) {
    if ((flags & O_CREAT) != 0) {
        return true;
    }
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        return true;
    }
    return false;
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

    int fd = original_open(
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

static int call_original_open(
    const char* pathname,
    int flags,
    bool has_mode,
    mode_t mode
) {
    if (has_mode) {
        return original_open(pathname, flags, mode);
    }
    return original_open(pathname, flags);
}

extern "C" int open(const char* pathname, int flags, ...) {
    if (pathname == nullptr) {
        errno = EFAULT;
        return -1;
    }
    mode_t mode = 0;
    bool has_mode = has_mode_argument(flags);

    uid_t user_id = geteuid();

    if (has_mode) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t> (va_arg(args, int));
        va_end(args);
    }
    if (!is_in_list(pathname, protected_files)) {
        return call_original_open(
            pathname,
            flags,
            has_mode,
            mode
        );
    }
    char current_program[4096] = {};
    if (!get_current_program(current_program, sizeof(current_program))) {
        std::snprintf(
            current_program,
            sizeof(current_program),
            "%s",
            "unknown"
        );
    }

    char time_str[32] = {};

    if (!get_current_time(time_str, sizeof(time_str))) {
        std::snprintf(
            time_str,
            sizeof(time_str),
            "%s",
            "unknown"
        );
    }

    if (!is_in_list(
        current_program,
        allowed_programs)) {
            write_log(
            time_str,
            current_program,
            user_id,
            pathname,
            "DENIED"
            );
        errno = EACCES;
        return -1;
    }

    int fd = call_original_open(
        pathname,
        flags,
        has_mode,
        mode
    );
    int saved_errno = errno;
    if (fd >= 0) {
        write_log(
            time_str,
            current_program,
            user_id,
            pathname,
            "ALLOWED"
            );
    }
    else {
        write_log(
            time_str,
            current_program,
            user_id,
            pathname,
            "FAILED"
            );
    }

    errno = saved_errno;
    return fd;
}