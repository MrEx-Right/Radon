/*
 * Radon 2 runtime — binary mode entry for dynamically linked ELFs.
 * Loaded with LD_PRELOAD=rn2-preload.so; its constructor runs after libc
 * is initialised and before the executable's own constructors.
 */
#include "rn2/config.h"
#include "rn2/protocol.h"
#include "sys.h"

extern int fork(void) __attribute__((weak));
static long libc_fork(void) { return fork(); }

static volatile const char rn2_runtime_mark[] __attribute__((used)) =
    RN2_MARK_RUNTIME;

__attribute__((constructor(101))) static void rn2_preload_ctor(int argc,
                                                               char **argv,
                                                               char **envp) {
    (void)argc;
    (void)argv;
    const char *id = rt_getenv(envp, RN2_ENV_SHM);
    if (!id)
        return;
    uint8_t *map = rt_shmat((int)rt_atol(id));
    if (!map)
        rt_exit(1);

    uint64_t entry = rt_auxv_get(envp, 9 /* AT_ENTRY */);
    if (__rn2_trap_setup(envp, entry, map) < 0)
        rt_exit(1);

    struct rn2_fs_hooks hooks = {0};
    if (fork)
        hooks.fork_fn = libc_fork;
    hooks.before_fork = __rn2_trap_before_fork;
    __rn2_forkserver(RN2_HELLO_TRAP, 0, &hooks);
}
