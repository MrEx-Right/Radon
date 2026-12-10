/* Radon 2 — basic block discovery for binary mode. */
#ifndef RN2_CFG_H
#define RN2_CFG_H

#include <stdint.h>

#include "bin/elf.h"

typedef struct {
    uint64_t *addr; /* sorted, unique link-time addresses */
    uint8_t *orig;  /* original first byte of each block */
    uint32_t n;
    uint32_t funcs, funcs_unsafe;
    uint64_t text_lo, text_hi;
} rn2_blocks_t;

/*
 * Safety rule: a trap is only ever placed on an address that is an
 * instruction boundary of a successful linear sweep of a function whose
 * extent is known (.eh_frame FDE or sized symbol). Functions that do not
 * decode cleanly contribute only their entry point.
 */
int rn2_cfg_build(const rn2_elf_t *e, rn2_blocks_t *out);
void rn2_blocks_free(rn2_blocks_t *b);

#endif
