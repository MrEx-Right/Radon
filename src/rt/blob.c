/*
 * Radon 2 runtime — binary mode entry for statically linked ELFs.
 *
 * rn2 starts the target under ptrace, stops it at its entry point, maps
 * this blob into it and redirects rip to __rn2_blob_entry (blob_entry.S).
 * We run before the target's libc has initialised anything, so the raw
 * fork syscall is safe: each child initialises libc from scratch.
 */
#include "rn2/config.h"
#include "rn2/protocol.h"
#include "sys.h"

HIDDEN void __rn2_blob_main(uint64_t *sp) {
    long argc = (long)sp[0];
    char **envp = (char **)(sp + 1 + argc + 1);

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
    hooks.before_fork = __rn2_trap_before_fork;
    __rn2_forkserver(RN2_HELLO_TRAP, 0, &hooks);
}
