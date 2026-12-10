/*
 * Radon 2 — fork server wire protocol (rn2 <-> runtime inside the target).
 *
 * Handshake:
 *   target -> rn2 : struct rn2_hello
 *   rn2 -> target : u32 RN2_ACK_MAGIC
 * Per execution:
 *   rn2 -> target : u32 was_killed   (1 if rn2 killed the previous child)
 *   target -> rn2 : u32 child pid
 *   target -> rn2 : u32 raw wait status (WIFSTOPPED == persistent round done)
 *
 * Any incompatible change bumps RN2_PROTO_VERSION; rn2 then tells the user
 * to rebuild the target with the matching rn2-cc.
 */
#ifndef RN2_PROTOCOL_H
#define RN2_PROTOCOL_H

#include <stdint.h>

#define RN2_PROTO_MAGIC 0x02324E52u /* "RN2\x02" */
#define RN2_ACK_MAGIC (~RN2_PROTO_MAGIC)
#define RN2_PROTO_VERSION 1

enum {
    RN2_HELLO_PERSISTENT = 1u << 0,
    RN2_HELLO_DEFER = 1u << 1,
    RN2_HELLO_TRAP = 1u << 2,
    RN2_HELLO_SHM_TC = 1u << 3,
};

struct rn2_hello {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t map_size;
    uint32_t reserved;
};

/*
 * Binary mode (rn2 -B) trap table, shared between rn2 and the runtime.
 * Layout in one SysV segment:
 *   struct rn2_trap_hdr
 *   uint64_t addr[nblocks]   link-time virtual addresses, sorted ascending
 *   uint8_t  orig[nblocks]   original first byte of every block
 *   uint8_t  done[nblocks]   1 once the parent fork server removed the trap
 *   uint32_t found[nblocks]  block ids hit by the current child
 */
#define RN2_TRAP_MAGIC 0x50415254324E52ull /* "RN2TRAP" */

struct rn2_trap_hdr {
    uint64_t magic;
    uint32_t nblocks;
    uint32_t found_count;
    uint64_t entry_vaddr; /* ELF e_entry, to compute the load bias */
    uint64_t text_lo;     /* link-time range made writable for traps */
    uint64_t text_hi;
    uint64_t crash_addr;  /* faulting rip recorded by the crash handler */
    uint32_t crash_sig;
    uint32_t flags;       /* RN2_TRAP_* */
};

/* Keep traps armed in the fork server: every execution reports every block
 * it reaches (full per-run coverage for rn2-showmap/cmin/tmin). */
#define RN2_TRAP_KEEP 1u

static inline uint64_t *rn2_trap_addrs(struct rn2_trap_hdr *h) {
    return (uint64_t *)(h + 1);
}
static inline uint8_t *rn2_trap_orig(struct rn2_trap_hdr *h) {
    return (uint8_t *)(rn2_trap_addrs(h) + h->nblocks);
}
static inline uint8_t *rn2_trap_done(struct rn2_trap_hdr *h) {
    return rn2_trap_orig(h) + h->nblocks;
}
static inline uint32_t *rn2_trap_found(struct rn2_trap_hdr *h) {
    uintptr_t p = (uintptr_t)(rn2_trap_done(h) + h->nblocks);
    return (uint32_t *)((p + 3) & ~(uintptr_t)3);
}
static inline uint64_t rn2_trap_shm_size(uint32_t nblocks) {
    return sizeof(struct rn2_trap_hdr) + (uint64_t)nblocks * (8 + 1 + 1) + 4 +
           (uint64_t)nblocks * 4;
}

/* Static-binary injection blob header (first bytes of rn2-inject.bin). */
#define RN2_BLOB_MAGIC 0x424F4C42324E52ull /* "RN2BLOB" */
struct rn2_blob_hdr {
    uint64_t magic;
    uint64_t mem_size; /* bytes to map (file + bss) */
    uint64_t entry;    /* offset of __rn2_blob_entry */
};

#endif
