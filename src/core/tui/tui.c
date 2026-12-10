/*
 * Radon 2 — terminal UI. Raw ANSI on the alternate screen; every frame is
 * built into a line array and only the lines that changed are rewritten.
 * Box width is fixed at 79 columns; content is plain ASCII so padding is
 * exact, and colour codes are only ever wrapped around padded fields.
 */
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "core/cov/bitmap.h"
#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/version.h"

#define MAX_LINES 64
#define LINE_CAP 1024
#define COL 36 /* width of each half-box column */
#define FULL (COL * 2 + 3)

#define C_RST "\x1b[0m"
#define C_BLD "\x1b[1m"
#define C_DIM "\x1b[2m"
#define C_RED "\x1b[1;31m"
#define C_GRN "\x1b[1;32m"
#define C_YEL "\x1b[1;33m"
#define C_MAG "\x1b[1;35m"
#define C_CYN "\x1b[36m"

static char g_prev[MAX_LINES][LINE_CAP];
static int g_prev_n;
static int g_active;
static volatile sig_atomic_t g_resized;

static char g_cur[MAX_LINES][LINE_CAP];
static int g_n;

static void on_winch(int sig) {
    (void)sig;
    g_resized = 1;
}

static void out(const char *s) {
    size_t n = strlen(s);
    while (n) {
        ssize_t w = write(STDOUT_FILENO, s, n);
        if (w <= 0)
            return;
        s += w;
        n -= (size_t)w;
    }
}

void rn2_tui_start(void) {
    if (g_active)
        return;
    g_active = 1;
    g_prev_n = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_winch;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGWINCH, &sa, NULL);
    out("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J");
}

void rn2_tui_stop(void) {
    if (!g_active)
        return;
    g_active = 0;
    out("\x1b[0m\x1b[?25h\x1b[?1049l");
}

/* ------------------------------------------------------------ helpers -- */

static char *line(void) {
    if (g_n >= MAX_LINES)
        g_n = MAX_LINES - 1;
    g_cur[g_n][0] = 0;
    return g_cur[g_n++];
}

static void cat(char *dst, const char *s) {
    size_t l = strlen(dst);
    snprintf(dst + l, LINE_CAP - l, "%s", s);
}

static void rep(char *dst, const char *s, int n) {
    for (int i = 0; i < n; i++)
        cat(dst, s);
}

/* exactly w visible columns of ASCII text, optionally coloured */
static void field(char *dst, int w, const char *color, const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    char pad[256];
    snprintf(pad, sizeof(pad), "%-*.*s", w, w, tmp);
    if (color && *color) {
        cat(dst, color);
        cat(dst, pad);
        cat(dst, C_RST);
    } else {
        cat(dst, pad);
    }
}

/* a "label   value" cell of COL columns */
static void kv(char *dst, const char *label, const char *color, const char *val) {
    field(dst, 13, C_DIM, "%s", label);
    field(dst, COL - 13, color, "%s", val);
}

static void rule(char *dst, const char *l, const char *title_l, const char *m, const char *title_r,
                 const char *r) {
    cat(dst, l);
    int seg = COL + 2;
    if (title_l) {
        cat(dst, "\xe2\x94\x80 ");
        cat(dst, C_BLD);
        cat(dst, title_l);
        cat(dst, C_RST);
        cat(dst, " ");
        rep(dst, "\xe2\x94\x80", seg - 3 - (int)strlen(title_l));
    } else {
        rep(dst, "\xe2\x94\x80", seg);
    }
    if (m) {
        cat(dst, m);
        if (title_r) {
            cat(dst, "\xe2\x94\x80 ");
            cat(dst, C_BLD);
            cat(dst, title_r);
            cat(dst, C_RST);
            cat(dst, " ");
            rep(dst, "\xe2\x94\x80", seg - 3 - (int)strlen(title_r));
        } else {
            rep(dst, "\xe2\x94\x80", seg);
        }
    } else {
        rep(dst, "\xe2\x94\x80", seg + 1);
    }
    cat(dst, r);
}

#define V "\xe2\x94\x82"

static void since(char *buf, size_t cap, uint64_t now, uint64_t t) {
    if (!t)
        snprintf(buf, cap, "none yet");
    else
        rn2_fmt_duration(buf, cap, now - t);
}

static void flush_frame(void) {
    char seq[32];
    int full = g_resized || g_prev_n != g_n;
    if (g_resized) {
        g_resized = 0;
        out("\x1b[H\x1b[2J");
    }
    for (int i = 0; i < g_n; i++) {
        if (!full && !strcmp(g_prev[i], g_cur[i]))
            continue;
        snprintf(seq, sizeof(seq), "\x1b[%d;1H", i + 1);
        out(seq);
        out(g_cur[i]);
        out("\x1b[K");
        memcpy(g_prev[i], g_cur[i], LINE_CAP);
    }
    if (full) {
        snprintf(seq, sizeof(seq), "\x1b[%d;1H\x1b[J", g_n + 1);
        out(seq);
    }
    g_prev_n = g_n;
}

static void banner(const char *target, const char *mode) {
    char *l = line();
    cat(l, " " C_MAG "RADON 2" C_RST C_DIM " rn2 " RN2_VERSION C_RST "  ");
    char t[64];
    snprintf(t, sizeof(t), "%s", target ? target : "");
    field(l, FULL - 18 - (int)strlen(RN2_VERSION) - (int)strlen(mode), C_CYN, "%s", t);
    cat(l, C_DIM);
    cat(l, mode);
    cat(l, C_RST);
}

/* --------------------------------------------------- single instance -- */

void rn2_tui_draw(rn2_t *f) {
    if (!g_active)
        return;
    g_n = 0;
    uint64_t now = rn2_now_ms();
    uint32_t edges = rn2_count_non_ff(f->virgin, f->map_size);
    char a[32], b[24], c[24];

    char mode[48];
    snprintf(mode, sizeof(mode), "%s%s",
             f->binary_mode ? (f->t.static_bin ? "binary/static" : "binary/dynamic") : "source",
             f->t.persistent ? "+persistent" : "");
    banner(f->target_desc, mode);
    rule(line(), "\xe2\x94\x8c", "process", "\xe2\x94\xac", "results", "\xe2\x94\x90");

    struct {
        const char *lk, *lc;
        char lv[64];
        const char *rk, *rc;
        char rv[64];
    } rows[8];
    memset(rows, 0, sizeof(rows));

    rn2_fmt_duration(a, sizeof(a), now - f->start_ms);
    rows[0].lk = "run time";
    snprintf(rows[0].lv, 64, "%s", a);
    rows[0].rk = "corpus";
    snprintf(rows[0].rv, 64, "%u (%u favored)", f->qn, f->queued_favored);

    since(a, sizeof(a), now, f->last_path_ms);
    rows[1].lk = "last find";
    snprintf(rows[1].lv, 64, "%s", a);
    rows[1].rk = "pending";
    snprintf(rows[1].rv, 64, "%u (%u favored)", f->pending_not_fuzzed, f->pending_favored);

    since(a, sizeof(a), now, f->last_crash_ms);
    rows[2].lk = "last crash";
    snprintf(rows[2].lv, 64, "%s", a);
    rows[2].rk = "edges";
    rows[2].rc = C_GRN;
    snprintf(rows[2].rv, 64, "%u (%.2f%% of map)", edges, 100.0 * edges / f->map_size);

    since(a, sizeof(a), now, f->last_hang_ms);
    rows[3].lk = "last hang";
    snprintf(rows[3].lv, 64, "%s", a);
    rows[3].rk = "stability";
    uint32_t st = rn2_stability_x100(f);
    rows[3].rc = st < 9000 ? C_YEL : "";
    snprintf(rows[3].rv, 64, "%u.%02u%%", st / 100, st % 100);

    rows[4].lk = "cycles";
    rows[4].lc = f->queue_cycle ? C_GRN : "";
    snprintf(rows[4].lv, 64, "%llu", (unsigned long long)f->queue_cycle);
    rows[4].rk = "depth";
    snprintf(rows[4].rv, 64, "%u", f->max_depth);

    rn2_fmt_count(a, sizeof(a), f->eps);
    rows[5].lk = "exec speed";
    rows[5].lc = f->eps < 100 ? C_RED : "";
    snprintf(rows[5].lv, 64, "%s/s", a);
    rows[5].rk = "crashes";
    rows[5].rc = f->unique_crashes ? C_RED : "";
    rn2_fmt_count(b, sizeof(b), (double)f->total_crashes);
    snprintf(rows[5].rv, 64, "%llu saved (%s total)", (unsigned long long)f->unique_crashes, b);

    rn2_fmt_count(a, sizeof(a), (double)f->t.execs);
    rows[6].lk = "total execs";
    snprintf(rows[6].lv, 64, "%s", a);
    rows[6].rk = "hangs";
    rows[6].rc = f->unique_hangs ? C_YEL : "";
    rn2_fmt_count(b, sizeof(b), (double)f->total_tmouts);
    snprintf(rows[6].rv, 64, "%llu saved (%s total)", (unsigned long long)f->unique_hangs, b);

    rows[7].lk = "timeout";
    snprintf(rows[7].lv, 64, "%u ms%s", f->timeout_ms, f->timeout_given ? "" : " (auto)");
    rows[7].rk = "fs restarts";
    rows[7].rc = f->t.restarts ? C_YEL : "";
    snprintf(rows[7].rv, 64, "%llu", (unsigned long long)f->t.restarts);

    for (size_t i = 0; i < RN2_ARRAY_LEN(rows); i++) {
        char *l = line();
        cat(l, V " ");
        kv(l, rows[i].lk, rows[i].lc, rows[i].lv);
        cat(l, " " V " ");
        kv(l, rows[i].rk, rows[i].rc, rows[i].rv);
        cat(l, " " V);
    }

    rule(line(), "\xe2\x94\x9c", "now fuzzing", "\xe2\x94\xb4", NULL, "\xe2\x94\xa4");
    char *l = line();
    cat(l, V " ");
    rn2_fmt_count(b, sizeof(b), (double)f->stage_cur);
    rn2_fmt_count(c, sizeof(c), (double)f->stage_max);
    field(l, FULL - 2, "", "entry %06u  depth %u  stage %-10s %s/%s", f->cur_id, f->cur_depth,
          f->stage ? f->stage : "-", b, c);
    cat(l, " " V);
    l = line();
    cat(l, V " ");
    field(l, FULL - 2, C_DIM, "out %s  seed %016llx  %s", f->out, (unsigned long long)f->seed,
          rn2_bitmap_uses_avx2() ? "avx2" : "scalar");
    cat(l, " " V);
    rule(line(), "\xe2\x94\x94", NULL, NULL, NULL, "\xe2\x94\x98");
    l = line();
    cat(l, C_DIM " ctrl-c to stop" C_RST);
    flush_frame();
}

/* ------------------------------------------------- -j supervisor view -- */

void rn2_tui_draw_multi(rn2_worker_stats_t *w, int n, const char *target, const char *out_dir,
                        uint64_t start_ms) {
    if (!g_active)
        return;
    g_n = 0;
    uint64_t now = rn2_now_ms();
    char mode[32];
    snprintf(mode, sizeof(mode), "%d workers", n);
    banner(target, mode);

    uint64_t execs = 0, crashes = 0, hangs = 0, paths = 0, last_path = 0, last_crash = 0, edges = 0,
             cycles = UINT64_MAX;
    double eps = 0;
    int alive = 0;
    for (int i = 0; i < n; i++) {
        execs += w[i].execs;
        crashes += w[i].crashes;
        hangs += w[i].hangs;
        eps += w[i].alive ? w[i].eps : 0;
        alive += w[i].alive != 0;
        if (w[i].paths > paths)
            paths = w[i].paths;
        if (w[i].edges > edges)
            edges = w[i].edges;
        if (w[i].cycles < cycles)
            cycles = w[i].cycles;
        if (w[i].last_path_ms > last_path)
            last_path = w[i].last_path_ms;
        if (w[i].last_crash_ms > last_crash)
            last_crash = w[i].last_crash_ms;
    }
    if (cycles == UINT64_MAX)
        cycles = 0;

    char a[32], b[32];
    rule(line(), "\xe2\x94\x8c", "overall", "\xe2\x94\xac", "results", "\xe2\x94\x90");
    char *l;
    struct {
        const char *lk, *lc;
        char lv[64];
        const char *rk, *rc;
        char rv[64];
    } rows[4];
    memset(rows, 0, sizeof(rows));
    rn2_fmt_duration(a, sizeof(a), now - start_ms);
    rows[0].lk = "run time";
    snprintf(rows[0].lv, 64, "%s", a);
    rows[0].rk = "corpus max";
    snprintf(rows[0].rv, 64, "%llu", (unsigned long long)paths);
    rn2_fmt_count(a, sizeof(a), eps);
    rows[1].lk = "exec speed";
    snprintf(rows[1].lv, 64, "%s/s (%d alive)", a, alive);
    rows[1].rk = "edges max";
    rows[1].rc = C_GRN;
    snprintf(rows[1].rv, 64, "%llu", (unsigned long long)edges);
    rn2_fmt_count(a, sizeof(a), (double)execs);
    rows[2].lk = "total execs";
    snprintf(rows[2].lv, 64, "%s", a);
    rows[2].rk = "crashes";
    rows[2].rc = crashes ? C_RED : "";
    snprintf(rows[2].rv, 64, "%llu", (unsigned long long)crashes);
    since(a, sizeof(a), now, last_path);
    since(b, sizeof(b), now, last_crash);
    rows[3].lk = "last find";
    snprintf(rows[3].lv, 64, "%s", a);
    rows[3].rk = "hangs";
    rows[3].rc = hangs ? C_YEL : "";
    snprintf(rows[3].rv, 64, "%llu", (unsigned long long)hangs);
    for (size_t i = 0; i < RN2_ARRAY_LEN(rows); i++) {
        l = line();
        cat(l, V " ");
        kv(l, rows[i].lk, rows[i].lc, rows[i].lv);
        cat(l, " " V " ");
        kv(l, rows[i].rk, rows[i].rc, rows[i].rv);
        cat(l, " " V);
    }

    rule(line(), "\xe2\x94\x9c", "workers", "\xe2\x94\xb4", NULL, "\xe2\x94\xa4");
    l = line();
    cat(l, V " ");
    field(l, FULL - 2, C_DIM, "%-5s %9s %9s %7s %7s %6s %6s %5s  %s", "name", "exec/s", "execs",
          "corpus", "edges", "crash", "hang", "cyc", "stage");
    cat(l, " " V);
    int shown = 0;
    for (int i = 0; i < n && shown < MAX_LINES - 16; i++, shown++) {
        char e1[16], e2[16];
        rn2_fmt_count(e1, sizeof(e1), w[i].eps);
        rn2_fmt_count(e2, sizeof(e2), (double)w[i].execs);
        l = line();
        cat(l, V " ");
        field(l, FULL - 2, w[i].alive ? (w[i].crashes ? C_RED : "") : C_DIM,
              "%-5s %9s %9s %7llu %7llu %6llu %6llu %5llu  %s", w[i].name[0] ? w[i].name : "-", e1,
              e2, (unsigned long long)w[i].paths, (unsigned long long)w[i].edges,
              (unsigned long long)w[i].crashes, (unsigned long long)w[i].hangs,
              (unsigned long long)w[i].cycles, w[i].alive ? (const char *)w[i].stage : "starting");
        cat(l, " " V);
    }
    if (shown < n) {
        l = line();
        cat(l, V " ");
        field(l, FULL - 2, C_DIM, "... %d more", n - shown);
        cat(l, " " V);
    }
    l = line();
    cat(l, V " ");
    field(l, FULL - 2, C_DIM, "out %s  (cycles done by all: %llu)", out_dir,
          (unsigned long long)cycles);
    cat(l, " " V);
    rule(line(), "\xe2\x94\x94", NULL, NULL, NULL, "\xe2\x94\x98");
    l = line();
    cat(l, C_DIM " ctrl-c to stop all workers" C_RST);
    flush_frame();
}
