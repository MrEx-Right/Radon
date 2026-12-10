/* Radon 2 — common helpers for the fuzzer side (libc allowed). */
#ifndef RN2_UTIL_H
#define RN2_UTIL_H

#include <stddef.h>
#include <stdint.h>

#define RN2_LIKELY(x) __builtin_expect(!!(x), 1)
#define RN2_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define RN2_MIN(a, b) ((a) < (b) ? (a) : (b))
#define RN2_MAX(a, b) ((a) > (b) ? (a) : (b))
#define RN2_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* Set while a full-screen UI owns the terminal: messages are buffered. */
extern int rn2_log_quiet;

__attribute__((noreturn, format(printf, 1, 2))) void rn2_die(const char *fmt, ...);
__attribute__((noreturn, format(printf, 1, 2))) void rn2_pdie(const char *fmt, ...);
__attribute__((format(printf, 1, 2))) void rn2_warn(const char *fmt, ...);
__attribute__((format(printf, 1, 2))) void rn2_info(const char *fmt, ...);
__attribute__((format(printf, 1, 2))) void rn2_ok(const char *fmt, ...);

/* Called by rn2_die before exiting (restore terminal, kill children). */
extern void (*rn2_die_hook)(void);

void *rn2_alloc(size_t n);  /* zeroed, dies on failure */
void *rn2_realloc(void *p, size_t n);
char *rn2_strdup(const char *s);
__attribute__((format(printf, 1, 2))) char *rn2_fmt(const char *fmt, ...);

uint64_t rn2_now_us(void);
uint64_t rn2_now_ms(void);

int rn2_mkdir_p(const char *path);
int rn2_is_dir(const char *path);
uint8_t *rn2_read_file(const char *path, size_t *len, size_t max);
int rn2_write_file(const char *path, const void *data, size_t len);
int rn2_file_contains(const char *path, const char *needle);

/* "1d 02h 03m 04s" / "none" */
void rn2_fmt_duration(char *out, size_t cap, uint64_t ms);
/* 12.3k / 4.56M ... */
void rn2_fmt_count(char *out, size_t cap, double v);

/* Allowed CPUs that no other rn2 instance is pinned to (ascending). */
int rn2_free_cpus(int *out, int max);
/* Bind the calling process (and future children) to one CPU. 0 on success. */
int rn2_pin_cpu(int cpu);

static inline uint32_t rn2_next_pow2(uint32_t v) {
    if (v <= 1)
        return 1;
    return 1u << (32 - __builtin_clz(v - 1));
}

#endif
