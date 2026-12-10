/*
 * Radon 2 runtime — in-target fork server.
 *
 * The server runs inside the target process (from a constructor in source
 * mode, from LD_PRELOAD or the injected blob in binary mode), so every
 * execution is a plain fork() of an already loaded, relocated and
 * initialised process: no execve(), no dynamic linking per run.
 *
 * Persistent mode: the child raises SIGSTOP after each iteration; the
 * server reports WIFSTOPPED and resumes it with SIGCONT on the next round
 * instead of forking.
 */
#include "rn2/config.h"
#include "rn2/protocol.h"
#include "sys.h"

static int read_u32(uint32_t *v) {
    return rt_read(RN2_FS_CTL_FD, v, 4) == 4;
}
static int write_u32(uint32_t v) {
    return rt_write(RN2_FS_ST_FD, &v, 4) == 4;
}

HIDDEN int __rn2_forkserver(uint16_t flags, uint32_t map_size,
                            const struct rn2_fs_hooks *hooks) {
    struct rn2_hello hello;
    hello.magic = RN2_PROTO_MAGIC;
    hello.version = RN2_PROTO_VERSION;
    hello.flags = flags;
    hello.map_size = map_size;
    hello.reserved = 0;

    /* No rn2 on the other end: run the target normally. */
    if (rt_write(RN2_FS_ST_FD, &hello, sizeof(hello)) != (long)sizeof(hello))
        return -1;

    uint32_t ack;
    if (!read_u32(&ack) || ack != RN2_ACK_MAGIC)
        rt_exit(1);

    const int persistent = (flags & RN2_HELLO_PERSISTENT) != 0;
    long child = -1;
    int child_stopped = 0;

    for (;;) {
        uint32_t was_killed;
        if (!read_u32(&was_killed))
            rt_exit(0); /* rn2 went away */

        if (child_stopped && was_killed) {
            int st;
            child_stopped = 0;
            rt_wait4(child, &st, 0);
        }

        if (hooks && hooks->before_fork)
            hooks->before_fork();

        if (!child_stopped) {
            child = (hooks && hooks->fork_fn) ? hooks->fork_fn()
                                              : RN2_SYS(NR_fork, 0, 0, 0, 0, 0, 0);
            if (child < 0)
                rt_exit(1);
            if (child == 0) {
                rt_close(RN2_FS_CTL_FD);
                rt_close(RN2_FS_ST_FD);
                if (hooks && hooks->in_child)
                    hooks->in_child();
                return 0;
            }
        } else {
            rt_kill(child, RT_SIGCONT);
            child_stopped = 0;
        }

        if (!write_u32((uint32_t)child))
            rt_exit(1);

        int status = 0;
        if (rt_wait4(child, &status, persistent ? RT_WUNTRACED : 0) < 0)
            rt_exit(1);
        if ((status & 0xff) == 0x7f) /* WIFSTOPPED */
            child_stopped = 1;

        if (!write_u32((uint32_t)status))
            rt_exit(1);
    }
}
