/*
 * Radon 2 — x86-64 instruction length and control-flow decoder.
 * Covers legacy/REX/VEX/EVEX/XOP encodings of 64-bit mode; validated
 * instruction by instruction against objdump (tests/run.sh).
 */
#ifndef RN2_X86DEC_H
#define RN2_X86DEC_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    RN2_X86_NORMAL = 0,
    RN2_X86_JMP,      /* direct unconditional jump */
    RN2_X86_JCC,      /* direct conditional jump (incl. loop/jrcxz) */
    RN2_X86_CALL,     /* direct call */
    RN2_X86_RET,
    RN2_X86_JMP_IND,
    RN2_X86_CALL_IND,
    RN2_X86_STOP,     /* hlt, ud2, int3: execution does not fall through */
    RN2_X86_NOP,      /* padding: nop / multi-byte nop */
} rn2_x86_kind_t;

typedef struct {
    uint8_t len;
    uint8_t kind;    /* rn2_x86_kind_t */
    int64_t rel;     /* branch displacement relative to the next instruction */
} rn2_x86_insn_t;

/* Decode one instruction. Returns its length (1..15), or 0 if the bytes are
 * not a valid 64-bit mode instruction (or are truncated). */
int rn2_x86_decode(const uint8_t *code, size_t avail, rn2_x86_insn_t *out);

#endif
