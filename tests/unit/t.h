/* Radon 2 — tiny unit test harness. */
#ifndef RN2_T_H
#define RN2_T_H

#include <stdio.h>
#include <stdlib.h>

static int t_fail, t_checks;
static const char *t_name = "?";

#define CHECK(cond)                                                                   \
    do {                                                                              \
        t_checks++;                                                                   \
        if (!(cond)) {                                                                \
            t_fail++;                                                                 \
            if (t_fail <= 20)                                                         \
                fprintf(stderr, "  %s:%d: %s: CHECK(%s) failed\n", __FILE__, __LINE__, \
                        t_name, #cond);                                               \
        }                                                                             \
    } while (0)

#define CHECK_EQ(a, b, fmt)                                                           \
    do {                                                                              \
        t_checks++;                                                                   \
        if ((a) != (b)) {                                                             \
            t_fail++;                                                                 \
            if (t_fail <= 20)                                                         \
                fprintf(stderr, "  %s:%d: %s: %s == " fmt ", expected " fmt "\n",     \
                        __FILE__, __LINE__, t_name, #a, a, b);                        \
        }                                                                             \
    } while (0)

#define RUN(fn)                                                                       \
    do {                                                                              \
        t_name = #fn;                                                                 \
        fn();                                                                         \
    } while (0)

static int t_done(const char *suite) {
    printf("  %-14s %s (%d checks%s)\n", suite, t_fail ? "FAIL" : "ok", t_checks,
           t_fail ? ", failures above" : "");
    return t_fail ? 1 : 0;
}

#endif
