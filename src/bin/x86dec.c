#include "bin/x86dec.h"

#include <string.h>

enum {
    M = 0x01,   /* ModRM follows */
    I8 = 0x02,  /* 8-bit immediate */
    IZ = 0x04,  /* 16/32-bit immediate (operand size) */
    IV = 0x08,  /* 16/32/64-bit immediate (mov r, imm) */
    I16 = 0x10, /* 16-bit immediate */
    X = 0x20,   /* invalid in 64-bit mode */
    S = 0x40,   /* special-cased below */
    N = 0x00,
};

/* One-byte opcode map, 64-bit mode. */
static const uint8_t op1[256] = {
    /* 00 */ M, M, M, M, I8, IZ, X, X, M, M, M, M, I8, IZ, X, S,
    /* 10 */ M, M, M, M, I8, IZ, X, X, M, M, M, M, I8, IZ, X, X,
    /* 20 */ M, M, M, M, I8, IZ, S, X, M, M, M, M, I8, IZ, S, X,
    /* 30 */ M, M, M, M, I8, IZ, S, X, M, M, M, M, I8, IZ, S, X,
    /* 40 */ S, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S,
    /* 50 */ N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
    /* 60 */ X, X, S, M, S, S, S, S, IZ, M | IZ, I8, M | I8, N, N, N, N,
    /* 70 */ S, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S,
    /* 80 */ M | I8, M | IZ, X, M | I8, M, M, M, M, M, M, M, M, M, M, M, S,
    /* 90 */ S, N, N, N, N, N, N, N, N, N, X, N, N, N, N, N,
    /* A0 */ S, S, S, S, N, N, N, N, I8, IZ, N, N, N, N, N, N,
    /* B0 */ I8, I8, I8, I8, I8, I8, I8, I8, IV, IV, IV, IV, IV, IV, IV, IV,
    /* C0 */ M | I8, M | I8, S, S, S, S, M | I8, M | IZ, S, N, S, S, S, I8, X, S,
    /* D0 */ M, M, M, M, X, X, S, N, M, M, M, M, M, M, M, M,
    /* E0 */ S, S, S, S, I8, I8, I8, I8, S, S, X, S, N, N, N, N,
    /* F0 */ S, N, S, S, S, N, S, S, N, N, N, N, N, N, M, S,
};

/* Two-byte opcode map (0F xx). */
static const uint8_t op2[256] = {
    /* 00 */ M, M, M, M, X, N, N, N, N, N, X, S, X, M, N, M | I8,
    /* 10 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, S,
    /* 20 */ M, M, M, M, X, X, X, X, M, M, M, M, M, M, M, M,
    /* 30 */ N, N, N, N, N, N, X, N, S, X, S, X, X, X, X, X,
    /* 40 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* 50 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* 60 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* 70 */ M | I8, M | I8, M | I8, M | I8, M, M, M, N, M, M, X, X, M, M, M, M,
    /* 80 */ S, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S,
    /* 90 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* A0 */ N, N, N, M, M | I8, M, X, X, N, N, N, M, M | I8, M, M, M,
    /* B0 */ M, M, M, M, M, M, M, M, M, S, M | I8, M, M, M, M, M,
    /* C0 */ M, M, M | I8, M, M | I8, M | I8, M | I8, M, N, N, N, N, N, N, N, N,
    /* D0 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* E0 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
    /* F0 */ M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, S,
};

static int is_legacy_prefix(uint8_t b) {
    switch (b) {
    case 0x26: case 0x2e: case 0x36: case 0x3e: case 0x64: case 0x65:
    case 0x66: case 0x67: case 0xf0: case 0xf2: case 0xf3:
        return 1;
    default:
        return 0;
    }
}

/* Parse ModRM (+SIB +displacement) at c[*i]. Returns 0 if truncated. */
static int modrm(const uint8_t *c, size_t avail, size_t *i, uint8_t *reg_out, uint8_t *mod_out) {
    if (*i >= avail)
        return 0;
    uint8_t m = c[(*i)++];
    uint8_t mod = m >> 6, rm = m & 7;
    size_t disp = 0;
    if (mod != 3) {
        if (rm == 4) {
            if (*i >= avail)
                return 0;
            uint8_t sib = c[(*i)++];
            if (mod == 0 && (sib & 7) == 5)
                disp = 4;
        }
        if (mod == 0 && rm == 5)
            disp = 4;
        else if (mod == 1)
            disp = 1;
        else if (mod == 2)
            disp = 4;
    }
    *i += disp;
    if (reg_out)
        *reg_out = (m >> 3) & 7;
    if (mod_out)
        *mod_out = mod;
    return *i <= avail;
}

static int imm_op1_vex(uint8_t op) {
    return (op >= 0x70 && op <= 0x73) || op == 0xc2 || op == 0xc4 || op == 0xc5 || op == 0xc6;
}

static int64_t rel_at(const uint8_t *c, size_t end, int bytes) {
    if (bytes == 1)
        return (int8_t)c[end - 1];
    int32_t v;
    memcpy(&v, c + end - 4, 4);
    return v;
}

int rn2_x86_decode(const uint8_t *c, size_t avail, rn2_x86_insn_t *out) {
    rn2_x86_insn_t ins = {0, RN2_X86_NORMAL, 0};
    size_t i = 0;
    int opsize = 0, adsize = 0, rexw = 0, rexb = 0, last_rex = 0, rex2 = 0, m0 = 0;

    if (avail > 15)
        avail = 15;

    /* Prefixes: legacy prefixes in any order; a REX only counts when it is
     * the last prefix before the opcode. */
    for (;;) {
        if (i >= avail)
            return 0;
        uint8_t b = c[i];
        if (is_legacy_prefix(b)) {
            if (b == 0x66)
                opsize = 1;
            else if (b == 0x67)
                adsize = 1;
            rexw = rexb = last_rex = 0;
            i++;
        } else if ((b & 0xf0) == 0x40) {
            rexw = (b >> 3) & 1;
            rexb = b & 1;
            last_rex = 1;
            i++;
        } else {
            break;
        }
    }

    /* APX REX2: D5 + payload [M0 R4 X4 B4 W R3 X3 B3], always the last prefix.
     * M0 selects legacy map 0 or map 1 (0F) without an escape byte. */
    if (c[i] == 0xd5) {
        if (last_rex || i + 2 >= avail)
            return 0;
        uint8_t p = c[i + 1];
        rex2 = 1;
        m0 = p >> 7;
        rexw = (p >> 3) & 1;
        rexb = (p & 0x11) != 0;
        i += 2;
    }

    uint8_t op = c[i++];
    uint8_t f = op1[op];
    size_t imm = 0;
    int relbytes = 0;
    uint8_t reg = 0, mod = 0;

    if (rex2 && !m0) {
        uint8_t row = op >> 4;
        if (op == 0xa1 && !rexw) { /* JMPABS imm64 */
            i += 8;
            if (i > avail)
                return 0;
            ins.len = (uint8_t)i;
            ins.kind = RN2_X86_JMP_IND;
            if (out)
                *out = ins;
            return (int)i;
        }
        if (row == 0x4 || row == 0x7 || row == 0xa || row == 0xe || op == 0x0f || op == 0xc4 ||
            op == 0xc5 || op == 0x62)
            return 0;
    }
    if (rex2 && m0 && ((op >> 4) == 0x3 || (op >> 4) == 0x8))
        return 0;

    if (f & X && !(rex2 && m0))
        return 0;

    if (op == 0x0f || (rex2 && m0)) {
        uint8_t op2b = op;
        if (!rex2) {
            if (i >= avail)
                return 0;
            op2b = c[i++];
        }
        if (op2b == 0x38 || op2b == 0x3a) {
            if (i >= avail)
                return 0;
            i++; /* third opcode byte */
            if (!modrm(c, avail, &i, NULL, NULL))
                return 0;
            imm = op2b == 0x3a ? 1 : 0;
        } else {
            uint8_t g = op2[op2b];
            if (g & X)
                return 0;
            if (op2b >= 0x80 && op2b <= 0x8f) {
                if (opsize && !rexw)
                    return 0; /* 66 jcc: rel16 on AMD, rel32 on Intel */
                ins.kind = RN2_X86_JCC;
                imm = 4;
                relbytes = 4;
            } else if (op2b == 0x0b) { /* ud2 */
                ins.kind = RN2_X86_STOP;
            } else if (op2b == 0xb9 || op2b == 0xff) { /* ud1 / ud0 */
                if (!modrm(c, avail, &i, NULL, NULL))
                    return 0;
                ins.kind = RN2_X86_STOP;
            } else if (op2b >= 0x20 && op2b <= 0x23) {
                /* mov to/from CR/DR: ModRM is always a register form */
                if (i >= avail)
                    return 0;
                i++;
            } else if (op2b == 0x1f) { /* nop r/m */
                if (!modrm(c, avail, &i, &reg, NULL))
                    return 0;
                if (reg == 0)
                    ins.kind = RN2_X86_NOP;
            } else {
                if ((g & M) && !modrm(c, avail, &i, NULL, NULL))
                    return 0;
                if (g & I8)
                    imm = 1;
            }
        }
    } else if (op == 0xc4 || op == 0xc5) { /* VEX */
        int map = 1;
        if (op == 0xc5) {
            if (i + 1 > avail)
                return 0;
            i += 1;
        } else {
            if (i + 2 > avail)
                return 0;
            map = c[i] & 0x1f;
            i += 2;
            if (map < 1 || map > 3)
                return 0;
        }
        if (i >= avail)
            return 0;
        uint8_t vop = c[i++];
        if (!(map == 1 && vop == 0x77)) { /* vzeroupper/vzeroall have no ModRM */
            if (!modrm(c, avail, &i, NULL, NULL))
                return 0;
            if (map == 3 || (map == 1 && imm_op1_vex(vop)))
                imm = 1;
        }
    } else if (op == 0x62) { /* EVEX */
        if (i + 3 > avail)
            return 0;
        int map = c[i] & 7;
        i += 3;
        if (i >= avail)
            return 0;
        uint8_t eop = c[i++];
        if (!modrm(c, avail, &i, NULL, NULL))
            return 0;
        if (map == 3 || (map == 1 && imm_op1_vex(eop)))
            imm = 1;
    } else if (op == 0x8f && !rex2 && i < avail && (c[i] & 0x1f) >= 8) { /* AMD XOP */
        int map = c[i] & 0x1f;
        if (i + 3 > avail)
            return 0;
        i += 3; /* P0, P1, opcode */
        if (!modrm(c, avail, &i, NULL, NULL))
            return 0;
        imm = map == 8 ? 1 : map == 10 ? 4 : 0;
    } else if (f & S) {
        switch (op) {
        case 0x70 ... 0x7f:
        case 0xe0 ... 0xe3:
            ins.kind = RN2_X86_JCC;
            imm = 1;
            relbytes = 1;
            break;
        case 0xeb:
            ins.kind = RN2_X86_JMP;
            imm = 1;
            relbytes = 1;
            break;
        case 0xe9:
            if (opsize && !rexw)
                return 0; /* 66 jmp: rel16 on AMD, rel32 on Intel */
            ins.kind = RN2_X86_JMP;
            imm = 4;
            relbytes = 4;
            break;
        case 0xe8:
            if (opsize && !rexw)
                return 0;
            ins.kind = RN2_X86_CALL;
            imm = 4;
            relbytes = 4;
            break;
        case 0xc3:
        case 0xcb:
        case 0xcf:
            ins.kind = RN2_X86_RET;
            break;
        case 0xc2:
        case 0xca:
            ins.kind = RN2_X86_RET;
            imm = 2;
            break;
        case 0xc8:
            imm = 3;
            break;
        case 0xcc:
        case 0xd6: /* udb: always #UD, newer objdump decodes it */
        case 0xf4:
            ins.kind = RN2_X86_STOP;
            break;
        case 0x90:
            if (!rexb)
                ins.kind = RN2_X86_NOP;
            break;
        case 0xa0 ... 0xa3:
            imm = adsize ? 4 : 8;
            break;
        case 0x8f:
            if (!modrm(c, avail, &i, NULL, NULL))
                return 0;
            break;
        case 0xf6:
        case 0xf7:
            if (!modrm(c, avail, &i, &reg, NULL))
                return 0;
            if (reg <= 1)
                imm = op == 0xf6 ? 1 : (opsize && !rexw ? 2 : 4);
            break;
        case 0xff:
            if (!modrm(c, avail, &i, &reg, &mod))
                return 0;
            if (reg == 2 || reg == 3)
                ins.kind = RN2_X86_CALL_IND;
            else if (reg == 4 || reg == 5)
                ins.kind = RN2_X86_JMP_IND;
            else if (reg == 7)
                return 0;
            break;
        default:
            return 0; /* stray prefix bytes handled above */
        }
    } else {
        if ((f & M) && !modrm(c, avail, &i, NULL, NULL))
            return 0;
        if (f & I8)
            imm = 1;
        else if (f & IZ)
            imm = opsize && !rexw ? 2 : 4; /* REX.W beats 66 */
        else if (f & IV)
            imm = rexw ? 8 : opsize ? 2 : 4;
        else if (f & I16)
            imm = 2;
    }

    i += imm;
    if (i > avail)
        return 0;
    ins.len = (uint8_t)i;
    if (relbytes)
        ins.rel = rel_at(c, i, relbytes);
    if (out)
        *out = ins;
    return (int)i;
}
