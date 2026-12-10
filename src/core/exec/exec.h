/*
 * Radon 2 — target execution (fuzzer side of the fork server protocol).
 */
#ifndef RN2_EXEC_H
#define RN2_EXEC_H

#include <stdint.h>
#include <sys/types.h>

#include "rn2/protocol.h"

typedef enum {
    RN2_FAULT_NONE = 0,
    RN2_FAULT_TMOUT,
    RN2_FAULT_CRASH,
    RN2_FAULT_ERROR,
} rn2_fault_t;

typedef struct rn2_target {
    /* configuration (set before rn2_target_start) */
    char **argv;           /* target argv; "@@" already replaced */
    const char *cur_input; /* path substituted for @@, NULL = stdin */
    int binary_mode;       /* rn2 -B */
    int static_bin;        /* binary mode: statically linked ELF */
    const char *preload;   /* binary mode: rn2-preload.so */
    const char *blob;      /* binary mode: rn2-inject.bin */
    uint32_t map_size;     /* coverage map bytes (multiple of 128) */
    uint64_t mem_limit_mb; /* 0 = unlimited */
    int crash_exitcode;    /* -1: none */
    int debug_child;       /* keep target stdout/stderr */
    int persistent, defer, shm_tc; /* detected from binary markers */
    uint32_t trap_flags;   /* RN2_TRAP_* for binary mode */

    /* binary mode block table (filled by the caller) */
    uint32_t nblocks;
    const uint64_t *block_addr;
    const uint8_t *block_orig;
    uint64_t entry_vaddr, text_lo, text_hi;

    /* runtime state */
    uint8_t *map;
    int map_shm;
    uint8_t *tc;
    int tc_shm;
    struct rn2_trap_hdr *trap;
    int trap_shm;
    int input_fd;
    uint32_t input_len;
    int ctl_fd, st_fd;
    pid_t fs_pid, child;
    uint32_t was_killed;
    int last_signal;     /* signal that killed the last child, 0 if none */
    int last_exit;       /* exit code of the last child, -1 if signalled */
    uint64_t crash_addr; /* binary mode: faulting rip of last crash */
    uint64_t execs;
    uint64_t restarts;
} rn2_target_t;

/* Allocate shared memory, write the input file, start the fork server and
 * complete the handshake. Dies with a helpful message on failure. */
void rn2_target_start(rn2_target_t *t);

/* One execution. timeout_ms == 0 uses no timeout (dry runs). */
rn2_fault_t rn2_target_run(rn2_target_t *t, const uint8_t *data, uint32_t len,
                           uint32_t timeout_ms);

/* Kill the fork server and release shared memory. */
void rn2_target_stop(rn2_target_t *t);

/* Inspect the target binary: markers for persistent/defer/shm test cases
 * and whether it carries the rn2 runtime. Returns 0 if not readable. */
int rn2_target_probe(rn2_target_t *t, const char *path, int *has_runtime);

/* Resolve a program name like execvp would; returns malloc'd path or NULL. */
char *rn2_which(const char *name);

/* Binary mode helper (src/bin/inject.c): map the blob into a ptrace-stopped
 * child at its entry point and resume it. */
void rn2_inject_blob(pid_t pid, const char *blob_path);

#endif
