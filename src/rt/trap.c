/*
 * Radon 2 runtime — binary mode one-shot breakpoint coverage.
 *
 * rn2 analyses the uninstrumented ELF, finds basic block starts and hands
 * the table over in shared memory. The fork server process plants an int3
 * (0xCC) on every block not yet seen. When a child hits one:
 *   - the SIGTRAP handler marks the block in the coverage map,
 *   - restores the original byte in the child and rewinds rip,
 *   - appends the block id to the shared "found" list.
 * Before the next fork the server restores those bytes in its own image,
 * so every block traps at most once over the whole campaign and the
 * steady-state overhead approaches zero.
 *
 * Must stay position independent (also linked into rn2-inject.bin): no
 * pointer-valued initialisers, no TLS.
 */
#include "rn2/config.h"
#include "rn2/protocol.h"
#include "sys.h"

static struct rn2_trap_hdr *hdr;
static uint64_t *addrs;
static uint8_t *orig, *done;
static uint32_t *found;
static uint8_t *cov;
static uint64_t bias;
static uint32_t nblocks;

#define UC_RIP_OFF (40 + 16 * 8) /* ucontext.uc_mcontext.gregs[REG_RIP] */

static long find_block(uint64_t link_addr) {
    long lo = 0, hi = (long)nblocks - 1;
    while (lo <= hi) {
        long mid = (lo + hi) >> 1;
        uint64_t a = addrs[mid];
        if (a == link_addr)
            return mid;
        if (a < link_addr)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return -1;
}

static void set_default(int sig) {
    struct rt_sigaction sa = {0};
    rt_sigaction(sig, &sa, 0);
}

static void on_trap(int sig, void *info, void *ucv) {
    (void)info;
    uint64_t *rip = (uint64_t *)((char *)ucv + UC_RIP_OFF);
    uint64_t at = *rip - 1;
    long id = find_block(at - bias);
    if (id < 0 || *(volatile uint8_t *)at != 0xCC) {
        /* Not one of ours: let the target die of its own int3. */
        set_default(sig);
        rt_kill(rt_getpid(), sig);
        return;
    }
    *(volatile uint8_t *)at = orig[id];
    *rip = at;
    cov[id] = 1;
    uint32_t slot = __atomic_fetch_add(&hdr->found_count, 1, __ATOMIC_RELAXED);
    if (slot < nblocks)
        found[slot] = (uint32_t)id;
}

static void on_crash(int sig, void *info, void *ucv) {
    (void)info;
    hdr->crash_addr = *(uint64_t *)((char *)ucv + UC_RIP_OFF);
    hdr->crash_sig = (uint32_t)sig;
    set_default(sig); /* returning re-executes the fault with default action */
    if (sig == 6)
        rt_kill(rt_getpid(), sig);
}

static void install(int sig, void (*fn)(int, void *, void *), int only_if_default) {
    struct rt_sigaction sa = {0}, old = {0};
    if (only_if_default) {
        rt_sigaction(sig, 0, &old);
        if (old.handler)
            return; /* the target (or a sanitizer) owns this signal */
    }
    sa.handler = (void *)fn;
    sa.flags = RT_SA_SIGINFO | RT_SA_RESTORER | RT_SA_NODEFER | RT_SA_ONSTACK;
    sa.restorer = __rn2_sigreturn;
    rt_sigaction(sig, &sa, 0);
}

HIDDEN void __rn2_trap_before_fork(void) {
    if (hdr->flags & RN2_TRAP_KEEP) {
        hdr->found_count = 0;
        return;
    }
    uint32_t n = hdr->found_count;
    if (n > nblocks)
        n = nblocks;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t id = found[i];
        if (!done[id]) {
            *(volatile uint8_t *)(addrs[id] + bias) = orig[id];
            done[id] = 1;
        }
    }
    hdr->found_count = 0;
}

HIDDEN int __rn2_trap_setup(char **envp, uint64_t at_entry, uint8_t *map) {
    const char *id = rt_getenv(envp, RN2_ENV_TRAP_SHM);
    if (!id || !map)
        return -1;
    hdr = rt_shmat((int)rt_atol(id));
    if (!hdr || hdr->magic != RN2_TRAP_MAGIC)
        return -1;

    nblocks = hdr->nblocks;
    addrs = rn2_trap_addrs(hdr);
    orig = rn2_trap_orig(hdr);
    done = rn2_trap_done(hdr);
    found = rn2_trap_found(hdr);
    cov = map;
    bias = at_entry - hdr->entry_vaddr;

    uintptr_t lo = (uintptr_t)(hdr->text_lo + bias) & ~(uintptr_t)4095;
    uintptr_t hi = ((uintptr_t)(hdr->text_hi + bias) + 4095) & ~(uintptr_t)4095;
    if (rt_mprotect(lo, hi - lo, 7 /* RWX */) < 0)
        return -1;

    for (uint32_t i = 0; i < nblocks; i++)
        if (!done[i])
            *(volatile uint8_t *)(addrs[i] + bias) = 0xCC;

    /* Alternate stack so crash sites are recorded even on stack overflow. */
    void *alt = rt_mmap_anon(65536);
    if (alt) {
        struct {
            void *sp;
            int flags;
            size_t size;
        } ss = {alt, 0, 65536};
        RN2_SYS(NR_sigaltstack, &ss, 0, 0, 0, 0, 0);
    }

    install(RT_SIGTRAP, on_trap, 0);
    install(11, on_crash, 1); /* SIGSEGV */
    install(7, on_crash, 1);  /* SIGBUS */
    install(4, on_crash, 1);  /* SIGILL */
    install(8, on_crash, 1);  /* SIGFPE */
    install(6, on_crash, 1);  /* SIGABRT */
    return 0;
}
