#include "core/exec/exec.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "core/util/util.h"
#include "rn2/config.h"

#define HANDSHAKE_MS_DEFAULT 10000
#define CTRL_MS 10000

/* Shared memory is marked for removal right after creation; Linux keeps it
 * alive while attached, so nothing can leak even if rn2 is SIGKILLed. */
static int shm_create(size_t size, void **addr) {
    int id = shmget(IPC_PRIVATE, size, IPC_CREAT | IPC_EXCL | 0600);
    if (id < 0)
        rn2_pdie("shmget(%zu bytes)", size);
    void *p = shmat(id, NULL, 0);
    if (p == (void *)-1)
        rn2_pdie("shmat");
    shmctl(id, IPC_RMID, NULL);
    *addr = p;
    return id;
}

/* Read exactly n bytes within timeout_ms (<0: forever).
 * Returns n, 0 on timeout, -1 on EOF/error. */
static int read_timeout(int fd, void *buf, size_t n, int timeout_ms) {
    size_t got = 0;
    uint64_t deadline = timeout_ms >= 0 ? rn2_now_ms() + (uint64_t)timeout_ms : 0;
    while (got < n) {
        int wait = -1;
        if (timeout_ms >= 0) {
            uint64_t now = rn2_now_ms();
            if (now >= deadline)
                return 0;
            wait = (int)(deadline - now);
        }
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int r = poll(&p, 1, wait);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return 0;
        ssize_t k = read(fd, (uint8_t *)buf + got, n - got);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return -1;
        got += (size_t)k;
    }
    return (int)n;
}

static void set_default_env(const char *name, const char *value) {
    if (!getenv(name))
        setenv(name, value, 1);
}

static void child_setup_and_exec(rn2_target_t *t, int ctl_r, int st_w) {
    setsid();

    struct rlimit rl = {0, 0};
    setrlimit(RLIMIT_CORE, &rl);
    if (t->mem_limit_mb) {
        rl.rlim_cur = rl.rlim_max = (rlim_t)t->mem_limit_mb << 20;
        setrlimit(RLIMIT_AS, &rl);
    }

    if (dup2(ctl_r, RN2_FS_CTL_FD) < 0 || dup2(st_w, RN2_FS_ST_FD) < 0)
        _exit(126);

    int nul = open("/dev/null", O_RDWR);
    if (nul < 0)
        _exit(126);
    dup2(t->cur_input ? nul : t->input_fd, 0);
    if (!t->debug_child) {
        dup2(nul, 1);
        dup2(nul, 2);
    }

    char buf[32];
    snprintf(buf, sizeof(buf), "%d", t->map_shm);
    setenv(RN2_ENV_SHM, buf, 1);
    if (t->tc) {
        snprintf(buf, sizeof(buf), "%d", t->tc_shm);
        setenv(RN2_ENV_TC_SHM, buf, 1);
    }
    if (t->persistent)
        setenv(RN2_ENV_PERSISTENT, "1", 1);
    if (t->defer)
        setenv(RN2_ENV_DEFER, "1", 1);

    /* Sanitizers must abort (a signal rn2 sees) and stay quiet and fast. */
    set_default_env("ASAN_OPTIONS", "abort_on_error=1:detect_leaks=0:symbolize=0:"
                                    "allocator_may_return_null=1:handle_segv=1:"
                                    "handle_sigbus=1:handle_abort=1:handle_sigfpe=1:"
                                    "handle_sigill=1:detect_odr_violation=0");
    set_default_env("UBSAN_OPTIONS", "halt_on_error=1:abort_on_error=1:symbolize=0:"
                                     "print_stacktrace=0");
    set_default_env("MSAN_OPTIONS", "exit_code=86:abort_on_error=1:symbolize=0");
    set_default_env("LD_BIND_NOW", "1");

    if (t->binary_mode) {
        snprintf(buf, sizeof(buf), "%d", t->trap_shm);
        setenv(RN2_ENV_TRAP_SHM, buf, 1);
        if (!t->static_bin) {
            const char *old = getenv("LD_PRELOAD");
            char *v = old && *old ? rn2_fmt("%s:%s", t->preload, old) : rn2_strdup(t->preload);
            setenv("LD_PRELOAD", v, 1);
        } else if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) {
            _exit(125);
        }
    }

    execv(t->argv[0], t->argv);
    _exit(127);
}

static void diagnose_startup(rn2_target_t *t) {
    int status = 0;
    pid_t r = waitpid(t->fs_pid, &status, WNOHANG);
    if (r == 0) {
        kill(-t->fs_pid, SIGKILL);
        kill(t->fs_pid, SIGKILL);
        waitpid(t->fs_pid, &status, 0);
        rn2_die("fork server handshake timed out.\n"
                "    The target did not reach the rn2 runtime in time. With RN2_INIT()\n"
                "    deferred mode, make sure it is reached; raise RN2_FS_TIMEOUT_MS if\n"
                "    start-up is just slow.");
    }
    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (code == 127)
            rn2_die("cannot execute '%s'", t->argv[0]);
        if (code == 126 || code == 125)
            rn2_die("could not prepare the target process (code %d)", code);
        if (t->binary_mode)
            rn2_die("target exited (code %d) before the binary-mode runtime started.\n"
                    "    Check that it runs with the same arguments outside rn2.", code);
        rn2_die("target exited (code %d) without talking to the fork server.\n"
                "    Is it built with rn2-cc? For uninstrumented binaries use -B.", code);
    }
    if (WIFSIGNALED(status))
        rn2_die("target died during start-up (signal %d: %s).\n"
                "    Run it by hand with the same arguments to investigate.",
                WTERMSIG(status), strsignal(WTERMSIG(status)));
    rn2_die("fork server failed to start");
}

static void spawn(rn2_target_t *t) {
    int ctl[2], st[2];
    if (pipe2(ctl, O_CLOEXEC) < 0 || pipe2(st, O_CLOEXEC) < 0)
        rn2_pdie("pipe2");

    pid_t pid = fork();
    if (pid < 0)
        rn2_pdie("fork");
    if (pid == 0)
        child_setup_and_exec(t, ctl[0], st[1]);

    close(ctl[0]);
    close(st[1]);
    t->ctl_fd = ctl[1];
    t->st_fd = st[0];
    t->fs_pid = pid;
    t->child = 0;
    t->was_killed = 0;

    if (t->binary_mode && t->static_bin)
        rn2_inject_blob(pid, t->blob);

    int hs_ms = HANDSHAKE_MS_DEFAULT;
    const char *e = getenv("RN2_FS_TIMEOUT_MS");
    if (e && atoi(e) > 0)
        hs_ms = atoi(e);

    struct rn2_hello h;
    if (read_timeout(t->st_fd, &h, sizeof(h), hs_ms) != (int)sizeof(h))
        diagnose_startup(t);
    if (h.magic != RN2_PROTO_MAGIC)
        rn2_die("fork server spoke an unknown protocol (magic %08x)", h.magic);
    if (h.version != RN2_PROTO_VERSION)
        rn2_die("target runtime speaks protocol v%u, this rn2 speaks v%u.\n"
                "    Rebuild the target with this version of rn2-cc.",
                h.version, RN2_PROTO_VERSION);
    if (!!(h.flags & RN2_HELLO_TRAP) != !!t->binary_mode)
        rn2_die(t->binary_mode ? "target is built with rn2-cc: run it without -B"
                               : "unexpected binary-mode runtime in target");
    if (!t->binary_mode && h.map_size > t->map_size)
        rn2_die("target needs a %u byte map, rn2 allocated %u", h.map_size, t->map_size);

    uint32_t ack = RN2_ACK_MAGIC;
    if (write(t->ctl_fd, &ack, 4) != 4)
        rn2_pdie("fork server handshake write");
}

void rn2_target_start(rn2_target_t *t) {
    signal(SIGPIPE, SIG_IGN);

    if (!t->map)
        t->map_shm = shm_create(t->map_size, (void **)&t->map);
    if (t->shm_tc && !t->tc)
        t->tc_shm = shm_create(RN2_TC_SHM_SIZE, (void **)&t->tc);

    if (t->binary_mode && !t->trap) {
        uint64_t sz = rn2_trap_shm_size(t->nblocks);
        t->trap_shm = shm_create(sz, (void **)&t->trap);
        memset(t->trap, 0, sz);
        t->trap->magic = RN2_TRAP_MAGIC;
        t->trap->nblocks = t->nblocks;
        t->trap->entry_vaddr = t->entry_vaddr;
        t->trap->text_lo = t->text_lo;
        t->trap->text_hi = t->text_hi;
        t->trap->flags = t->trap_flags;
        memcpy(rn2_trap_addrs(t->trap), t->block_addr, (size_t)t->nblocks * 8);
        memcpy(rn2_trap_orig(t->trap), t->block_orig, t->nblocks);
    }

    if (t->input_fd <= 0) {
        if (t->cur_input) {
            t->input_fd = open(t->cur_input, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (t->input_fd < 0)
                rn2_pdie("cannot create %s", t->cur_input);
        } else {
            t->input_fd = memfd_create("rn2-input", MFD_CLOEXEC);
            if (t->input_fd < 0)
                rn2_pdie("memfd_create");
        }
        t->input_len = UINT32_MAX;
    }
    spawn(t);
}

static void kill_server(rn2_target_t *t) {
    if (t->fs_pid > 0) {
        kill(-t->fs_pid, SIGKILL);
        kill(t->fs_pid, SIGKILL);
        waitpid(t->fs_pid, NULL, 0);
        t->fs_pid = 0;
    }
    if (t->ctl_fd > 0)
        close(t->ctl_fd);
    if (t->st_fd > 0)
        close(t->st_fd);
    t->ctl_fd = t->st_fd = -1;
}

static void restart(rn2_target_t *t) {
    kill_server(t);
    t->restarts++;
    spawn(t);
}

rn2_fault_t rn2_target_run(rn2_target_t *t, const uint8_t *data, uint32_t len,
                           uint32_t timeout_ms) {
    memset(t->map, 0, t->map_size);
    if (t->trap) {
        t->trap->crash_addr = 0;
        t->trap->crash_sig = 0;
    }

    if (t->tc) {
        memcpy(t->tc + RN2_TC_HDR, data, len);
        *(volatile uint32_t *)t->tc = len;
    } else {
        if (pwrite(t->input_fd, data, len, 0) != (ssize_t)len)
            rn2_pdie("writing test case");
        if (len < t->input_len && ftruncate(t->input_fd, len) < 0)
            rn2_pdie("ftruncate test case");
        t->input_len = len;
        if (!t->cur_input)
            lseek(t->input_fd, 0, SEEK_SET);
    }

    if (write(t->ctl_fd, &t->was_killed, 4) != 4) {
        restart(t);
        return RN2_FAULT_ERROR;
    }
    t->was_killed = 0;

    int32_t pid;
    if (read_timeout(t->st_fd, &pid, 4, CTRL_MS) != 4 || pid <= 0) {
        restart(t);
        return RN2_FAULT_ERROR;
    }
    t->child = pid;

    uint32_t status;
    int timed_out = 0;
    int r = read_timeout(t->st_fd, &status, 4, timeout_ms ? (int)timeout_ms : -1);
    if (r == 0) {
        timed_out = 1;
        kill(pid, SIGKILL);
        t->was_killed = 1;
        r = read_timeout(t->st_fd, &status, 4, CTRL_MS);
    }
    if (r != 4) {
        restart(t);
        return timed_out ? RN2_FAULT_TMOUT : RN2_FAULT_ERROR;
    }

    t->execs++;
    t->last_signal = 0;
    t->last_exit = -1;
    t->crash_addr = 0;

    if (timed_out)
        return RN2_FAULT_TMOUT;
    if (WIFSTOPPED(status))
        return RN2_FAULT_NONE;
    if (WIFSIGNALED(status)) {
        t->last_signal = WTERMSIG(status);
        if (t->trap)
            t->crash_addr = t->trap->crash_addr;
        return RN2_FAULT_CRASH;
    }
    if (WIFEXITED(status)) {
        t->last_exit = WEXITSTATUS(status);
        if (t->crash_exitcode >= 0 && t->last_exit == t->crash_exitcode)
            return RN2_FAULT_CRASH;
    }
    return RN2_FAULT_NONE;
}

void rn2_target_stop(rn2_target_t *t) {
    kill_server(t);
    if (t->map)
        shmdt(t->map);
    if (t->tc)
        shmdt(t->tc);
    if (t->trap)
        shmdt(t->trap);
    t->map = NULL;
    t->tc = NULL;
    t->trap = NULL;
    if (t->input_fd > 0)
        close(t->input_fd);
    t->input_fd = -1;
}

int rn2_target_probe(rn2_target_t *t, const char *path, int *has_runtime) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < 4) {
        close(fd);
        return 0;
    }
    uint8_t *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return 0;
    size_t n = (size_t)st.st_size;
#define HAS(s) (memmem(m, n, s, sizeof(s) - 1) != NULL)
    *has_runtime = HAS(RN2_MARK_RUNTIME);
    t->persistent = HAS(RN2_MARK_PERSISTENT);
    t->defer = HAS(RN2_MARK_DEFER);
    t->shm_tc = HAS(RN2_MARK_SHM_TC);
#undef HAS
    munmap(m, n);
    return 1;
}

char *rn2_which(const char *name) {
    if (strchr(name, '/')) {
        struct stat st;
        return stat(name, &st) == 0 && S_ISREG(st.st_mode) && access(name, X_OK) == 0
                   ? rn2_strdup(name)
                   : NULL;
    }
    const char *path = getenv("PATH");
    if (!path)
        path = "/usr/local/bin:/usr/bin:/bin";
    char *dup = rn2_strdup(path), *save = NULL;
    for (char *dir = strtok_r(dup, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        char *cand = rn2_fmt("%s/%s", *dir ? dir : ".", name);
        struct stat st;
        if (stat(cand, &st) == 0 && S_ISREG(st.st_mode) && access(cand, X_OK) == 0) {
            free(dup);
            return cand;
        }
        free(cand);
    }
    free(dup);
    return NULL;
}
