#include "core/util/util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int rn2_log_quiet;
void (*rn2_die_hook)(void);

#define C_RED "\033[1;31m"
#define C_YEL "\033[1;33m"
#define C_GRN "\033[1;32m"
#define C_CYN "\033[1;36m"
#define C_RST "\033[0m"

static void vlog(const char *color, const char *tag, const char *fmt, va_list ap) {
    int tty = isatty(2);
    fprintf(stderr, "%s%s%s ", tty ? color : "", tag, tty ? C_RST : "");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
}

void rn2_die(const char *fmt, ...) {
    if (rn2_die_hook) {
        void (*h)(void) = rn2_die_hook;
        rn2_die_hook = NULL;
        h();
    }
    va_list ap;
    va_start(ap, fmt);
    vlog(C_RED, "[-] FATAL:", fmt, ap);
    va_end(ap);
    exit(1);
}

void rn2_pdie(const char *fmt, ...) {
    int e = errno;
    if (rn2_die_hook) {
        void (*h)(void) = rn2_die_hook;
        rn2_die_hook = NULL;
        h();
    }
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s[-] FATAL:%s %s: %s\n", isatty(2) ? C_RED : "", isatty(2) ? C_RST : "",
            msg, strerror(e));
    exit(1);
}

void rn2_warn(const char *fmt, ...) {
    if (rn2_log_quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    vlog(C_YEL, "[!]", fmt, ap);
    va_end(ap);
}

void rn2_info(const char *fmt, ...) {
    if (rn2_log_quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    vlog(C_CYN, "[*]", fmt, ap);
    va_end(ap);
}

void rn2_ok(const char *fmt, ...) {
    if (rn2_log_quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    vlog(C_GRN, "[+]", fmt, ap);
    va_end(ap);
}

void *rn2_alloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p)
        rn2_die("out of memory (%zu bytes)", n);
    return p;
}

void *rn2_realloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q)
        rn2_die("out of memory (%zu bytes)", n);
    return q;
}

char *rn2_strdup(const char *s) {
    char *d = strdup(s);
    if (!d)
        rn2_die("out of memory");
    return d;
}

char *rn2_fmt(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *s = NULL;
    if (vasprintf(&s, fmt, ap) < 0)
        rn2_die("out of memory");
    va_end(ap);
    return s;
}

uint64_t rn2_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000;
}

uint64_t rn2_now_ms(void) { return rn2_now_us() / 1000; }

int rn2_mkdir_p(const char *path) {
    char buf[4096];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(buf, 0755) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

int rn2_is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

uint8_t *rn2_read_file(const char *path, size_t *len, size_t max) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    if (max && n > max)
        n = max;
    uint8_t *buf = rn2_alloc(n + 1);
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    *len = got;
    return buf;
}

int rn2_write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    const uint8_t *p = data;
    while (len) {
        ssize_t w = write(fd, p, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            close(fd);
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return close(fd);
}

int rn2_file_contains(const char *path, const char *needle) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size == 0) {
        close(fd);
        return -1;
    }
    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return -1;
    int found = memmem(m, (size_t)st.st_size, needle, strlen(needle)) != NULL;
    munmap(m, (size_t)st.st_size);
    return found;
}

void rn2_fmt_duration(char *out, size_t cap, uint64_t ms) {
    uint64_t s = ms / 1000;
    snprintf(out, cap, "%llud %02lluh %02llum %02llus", (unsigned long long)(s / 86400),
             (unsigned long long)(s / 3600 % 24), (unsigned long long)(s / 60 % 60),
             (unsigned long long)(s % 60));
}

void rn2_fmt_count(char *out, size_t cap, double v) {
    if (v < 10000)
        snprintf(out, cap, "%.0f", v);
    else if (v < 1e6)
        snprintf(out, cap, "%.1fk", v / 1e3);
    else if (v < 1e9)
        snprintf(out, cap, "%.2fM", v / 1e6);
    else
        snprintf(out, cap, "%.2fG", v / 1e9);
}
