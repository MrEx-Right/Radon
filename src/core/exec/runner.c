#include "core/exec/runner.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/cov/bitmap.h"
#include "core/exec/setup.h"
#include "core/util/util.h"

static uint64_t num(const char *s, const char *what) {
    char *end;
    unsigned long long v = strtoull(s, &end, 0);
    if (end == s || *end)
        rn2_die("invalid %s: '%s'", what, s);
    return v;
}

int rn2_runner_opt(rn2_runner_t *r, int c, const char *arg) {
    switch (c) {
    case 't':
        r->timeout_ms = (uint32_t)num(arg, "timeout");
        return 1;
    case 'm':
        if (strcmp(arg, "none"))
            r->mem_limit_mb = num(arg, "memory limit");
        return 1;
    case 'e':
        r->crash_exitcode = (int)num(arg, "exit code");
        return 1;
    case 'B':
        r->binary_mode = 1;
        return 1;
    case 'd':
        r->debug_child = 1;
        return 1;
    case 'q':
        r->quiet = 1;
        rn2_log_quiet = 1;
        return 1;
    }
    return 0;
}

static rn2_runner_t *g_runner;
static void die_hook(void) {
    if (g_runner)
        rn2_runner_close(g_runner);
}

void rn2_runner_open(rn2_runner_t *r, int argc, char **argv) {
    rn2_bitmap_init();
    if (!r->timeout_ms)
        r->timeout_ms = 1000;
    const char *tmp = getenv("TMPDIR");
    r->cur_input = rn2_fmt("%s/.rn2-tool-%d.cur", tmp && *tmp ? tmp : "/tmp", (int)getpid());

    rn2_setup_opts_t so = {0};
    so.binary_mode = r->binary_mode;
    so.cur_input = r->cur_input;
    so.quiet = r->quiet;
    r->t.crash_exitcode = r->crash_exitcode;
    r->t.mem_limit_mb = r->mem_limit_mb;
    r->t.debug_child = r->debug_child;
    rn2_target_prepare(&r->t, argc, argv, &so, &r->blocks);
    if (r->binary_mode)
        r->t.trap_flags |= RN2_TRAP_KEEP;
    g_runner = r;
    rn2_die_hook = die_hook;
    rn2_target_start(&r->t);
}

rn2_fault_t rn2_runner_exec(rn2_runner_t *r, const uint8_t *buf, uint32_t len) {
    rn2_fault_t f = rn2_target_run(&r->t, buf, len, r->timeout_ms);
    if (f != RN2_FAULT_ERROR && !r->binary_mode)
        rn2_classify(r->t.map, r->t.map_size);
    return f;
}

void rn2_runner_close(rn2_runner_t *r) {
    g_runner = NULL;
    rn2_die_hook = NULL;
    rn2_target_stop(&r->t);
    if (r->cur_input) {
        unlink(r->cur_input);
        free(r->cur_input);
        r->cur_input = NULL;
    }
}
