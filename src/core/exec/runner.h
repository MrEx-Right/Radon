/*
 * Radon 2 — small "run this input, give me the map" layer shared by the
 * rn2-showmap / rn2-tmin / rn2-cmin tools (and nothing else: the fuzzer
 * talks to exec.h directly).
 */
#ifndef RN2_RUNNER_H
#define RN2_RUNNER_H

#include <stdint.h>

#include "bin/cfg.h"
#include "core/exec/exec.h"

typedef struct {
    /* options (fill before rn2_runner_open) */
    int binary_mode;
    uint32_t timeout_ms;   /* 0: 1000 ms */
    int crash_exitcode;    /* 0: none */
    uint64_t mem_limit_mb; /* 0: none */
    int debug_child;
    int quiet;

    /* state */
    rn2_target_t t;
    rn2_blocks_t blocks;
    char *cur_input;
} rn2_runner_t;

/* Common tool options: -t ms -m MB -e code -B -d -q. Returns 1 if c was
 * consumed. */
int rn2_runner_opt(rn2_runner_t *r, int c, const char *arg);
#define RN2_RUNNER_OPTS "t:m:e:Bdq"
#define RN2_RUNNER_HELP                                                      \
    "  -t ms     timeout per run (default 1000)\n"                          \
    "  -m MB     memory limit (default none)\n"                             \
    "  -e code   treat this exit code as a crash\n"                         \
    "  -B        binary mode (uninstrumented ELF)\n"                        \
    "  -d        keep the target's stdout/stderr\n"                         \
    "  -q        quiet\n"

void rn2_runner_open(rn2_runner_t *r, int argc, char **argv);
/* Runs one input. On RN2_FAULT_NONE/CRASH/TMOUT, r->t.map holds the trace,
 * already bucketed in source mode (0/1 per block in binary mode, every run
 * reports full coverage). */
rn2_fault_t rn2_runner_exec(rn2_runner_t *r, const uint8_t *buf, uint32_t len);
void rn2_runner_close(rn2_runner_t *r);

#endif
