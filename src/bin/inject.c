/*
 * Radon 2 — binary mode: runtime injection into statically linked ELFs.
 *
 * The child was started with PTRACE_TRACEME and is stopped right after
 * execve(), with rip at the ELF entry point and the kernel-built stack
 * untouched. We borrow the entry instruction to run one mmap() syscall,
 * copy rn2-inject.bin into the new RWX mapping, point rip at the blob
 * (r12 = original entry) and detach. The blob runs the fork server and
 * then jumps to the real _start.
 */
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>

#include "core/exec/exec.h"
#include "core/util/util.h"
#include "rn2/protocol.h"

static void ptr(enum __ptrace_request req, pid_t pid, void *addr, void *data, const char *what) {
    errno = 0;
    if (ptrace(req, pid, addr, data) < 0 && errno)
        rn2_pdie("ptrace(%s)", what);
}

void rn2_inject_blob(pid_t pid, const char *blob_path) {
    size_t blen = 0;
    uint8_t *blob = rn2_read_file(blob_path, &blen, 0);
    if (!blob || blen < sizeof(struct rn2_blob_hdr))
        rn2_die("cannot read injection blob %s", blob_path);
    struct rn2_blob_hdr *h = (struct rn2_blob_hdr *)blob;
    if (h->magic != RN2_BLOB_MAGIC || h->mem_size < blen || h->entry >= blen)
        rn2_die("%s is not a valid rn2 injection blob", blob_path);

    int status;
    if (waitpid(pid, &status, 0) < 0)
        rn2_pdie("waitpid (static target)");
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
            rn2_die("cannot execute the static target");
        rn2_die("static target did not stop at exec (status 0x%x)", status);
    }
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(long)PTRACE_O_EXITKILL);

    struct user_regs_struct saved, regs;
    ptr(PTRACE_GETREGS, pid, NULL, &saved, "GETREGS");

    /* Temporarily turn the entry instruction into "syscall". */
    errno = 0;
    long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)saved.rip, NULL);
    if (errno)
        rn2_pdie("ptrace(PEEKTEXT)");
    long patched = (word & ~0xffffL) | 0x050f;
    ptr(PTRACE_POKETEXT, pid, (void *)saved.rip, (void *)patched, "POKETEXT");

    uint64_t map_len = (h->mem_size + 4095) & ~4095ull;
    regs = saved;
    regs.rax = 9; /* mmap */
    regs.rdi = 0;
    regs.rsi = map_len;
    regs.rdx = 7;    /* PROT_READ|PROT_WRITE|PROT_EXEC */
    regs.r10 = 0x22; /* MAP_PRIVATE|MAP_ANONYMOUS */
    regs.r8 = (uint64_t)-1;
    regs.r9 = 0;
    regs.orig_rax = (uint64_t)-1;
    ptr(PTRACE_SETREGS, pid, NULL, &regs, "SETREGS");
    ptr(PTRACE_SINGLESTEP, pid, NULL, NULL, "SINGLESTEP");
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status))
        rn2_die("static target died while mapping the runtime");
    ptr(PTRACE_GETREGS, pid, NULL, &regs, "GETREGS");
    uint64_t base = regs.rax;
    if (base > (uint64_t)-4096)
        rn2_die("remote mmap failed in static target (errno %d)", (int)-base);

    ptr(PTRACE_POKETEXT, pid, (void *)saved.rip, (void *)word, "POKETEXT restore");

    /* Copy the blob word by word (bss is already zero in the new mapping). */
    for (size_t off = 0; off < blen; off += 8) {
        uint64_t w = 0;
        memcpy(&w, blob + off, RN2_MIN(8, blen - off));
        ptr(PTRACE_POKEDATA, pid, (void *)(base + off), (void *)w, "POKEDATA");
    }

    saved.r12 = saved.rip;
    saved.rip = base + h->entry;
    ptr(PTRACE_SETREGS, pid, NULL, &saved, "SETREGS");
    ptr(PTRACE_DETACH, pid, NULL, NULL, "DETACH");
    free(blob);
}
