/*
 * Radon 2 runtime — source mode (linked into targets by rn2-cc).
 *
 * Owns the symbols the rn2-as trampolines reference:
 *   __rn2_area_ptr  edge hit-count map (shared memory while fuzzing)
 *   __rn2_prev_loc  previous block id >> 1, thread local
 * plus persistent / deferred / shared-memory test case support.
 */
#include "rn2/config.h"
#include "rn2/protocol.h"
#include "sys.h"

static uint8_t dummy_map[RN2_MAP_SIZE];

EXPORT uint8_t *__rn2_area_ptr = dummy_map;
EXPORT __thread uint32_t __rn2_prev_loc;
EXPORT unsigned char *__rn2_fuzz_ptr;

/* Marker rn2 looks for to confirm a target carries this runtime. */
static volatile const char rn2_runtime_mark[] __attribute__((used)) =
    RN2_MARK_RUNTIME;

/* Use the target's own fork() when libc is present, so libc refreshes
 * its per-thread state in the child; rn2-cc adds -Wl,-u,fork. */
extern int fork(void) __attribute__((weak));

static uint8_t *tc_shm;
static unsigned char alt_buf[RN2_MAX_INPUT];
static int persistent, deferred, fs_started, under_rn2;

static long libc_fork(void) { return fork(); }
static void reset_child(void) { __rn2_prev_loc = 0; }

static void start_forkserver(void) {
    if (fs_started || !under_rn2)
        return;
    fs_started = 1;

    uint16_t flags = 0;
    if (persistent)
        flags |= RN2_HELLO_PERSISTENT;
    if (deferred)
        flags |= RN2_HELLO_DEFER;
    if (tc_shm)
        flags |= RN2_HELLO_SHM_TC;

    struct rn2_fs_hooks hooks = {0};
    if (fork)
        hooks.fork_fn = libc_fork;
    hooks.in_child = reset_child;

    if (__rn2_forkserver(flags, RN2_MAP_SIZE, &hooks) < 0)
        persistent = 0; /* nobody listening: behave like a plain build */
}

__attribute__((constructor(101))) static void rn2_ctor(int argc, char **argv,
                                                       char **envp) {
    (void)argc;
    (void)argv;
    const char *id = rt_getenv(envp, RN2_ENV_SHM);
    if (!id)
        return;
    uint8_t *map = rt_shmat((int)rt_atol(id));
    if (!map)
        rt_exit(1);
    __rn2_area_ptr = map;
    under_rn2 = 1;

    const char *tc = rt_getenv(envp, RN2_ENV_TC_SHM);
    if (tc)
        tc_shm = rt_shmat((int)rt_atol(tc));

    persistent = rt_getenv(envp, RN2_ENV_PERSISTENT) != 0;
    deferred = rt_getenv(envp, RN2_ENV_DEFER) != 0;

    if (!deferred)
        start_forkserver();
}

EXPORT void __rn2_manual_init(void) {
    if (!fs_started)
        start_forkserver();
    __rn2_prev_loc = 0;
}

EXPORT int __rn2_persistent_loop(unsigned int max_iterations) {
    static int first = 1;
    static unsigned int cycles;

    if (first) {
        first = 0;
        cycles = max_iterations ? max_iterations : 1;
        if (!fs_started)
            start_forkserver();
        __rn2_prev_loc = 0;
        return 1;
    }
    if (persistent && --cycles) {
        rt_kill(rt_getpid(), RT_SIGSTOP);
        __rn2_prev_loc = 0;
        return 1;
    }
    return 0;
}

EXPORT unsigned int __rn2_fuzz_len_get(void) {
    if (tc_shm) {
        __rn2_fuzz_ptr = tc_shm + RN2_TC_HDR;
        uint32_t n = *(volatile uint32_t *)tc_shm;
        return n > RN2_MAX_INPUT ? RN2_MAX_INPUT : n;
    }
    unsigned int n = 0;
    for (;;) {
        long r = rt_read(0, alt_buf + n, RN2_MAX_INPUT - n);
        if (r <= 0)
            break;
        n += (unsigned int)r;
        if (n == RN2_MAX_INPUT)
            break;
    }
    __rn2_fuzz_ptr = alt_buf;
    return n;
}
