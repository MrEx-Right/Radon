#include <string.h>

#include "bin/x86dec.h"
#include "t.h"

typedef struct {
    const char *name;
    const char *bytes; /* hex */
    int len;
    int kind;
    long long rel;
} vec_t;

#define N RN2_X86_NORMAL
static const vec_t V[] = {
    {"nop", "90", 1, RN2_X86_NOP, 0},
    {"nopl", "0f1f440000", 5, RN2_X86_NOP, 0},
    {"nopw", "660f1f840000000000", 9, RN2_X86_NOP, 0},
    {"xchg ax,ax", "6690", 2, RN2_X86_NOP, 0},
    {"ret", "c3", 1, RN2_X86_RET, 0},
    {"ret imm16", "c20800", 3, RN2_X86_RET, 0},
    {"call rel32", "e810000000", 5, RN2_X86_CALL, 16},
    {"jmp rel32", "e9fbffffff", 5, RN2_X86_JMP, -5},
    {"jmp rel8", "eb05", 2, RN2_X86_JMP, 5},
    {"je rel8", "74fe", 2, RN2_X86_JCC, -2},
    {"jne rel32", "0f8500010000", 6, RN2_X86_JCC, 256},
    {"jrcxz", "e3fe", 2, RN2_X86_JCC, -2},
    {"loop", "e2f0", 2, RN2_X86_JCC, -16},
    {"bnd jmp", "f2e900000000", 6, RN2_X86_JMP, 0},
    {"jmp *rax", "ffe0", 2, RN2_X86_JMP_IND, 0},
    {"notrack jmp *rax", "3effe0", 3, RN2_X86_JMP_IND, 0},
    {"jmp *[rip]", "ff2500000000", 6, RN2_X86_JMP_IND, 0},
    {"call *rax", "ffd0", 2, RN2_X86_CALL_IND, 0},
    {"call *8(rbx)", "ff5308", 3, RN2_X86_CALL_IND, 0},
    {"ud2", "0f0b", 2, RN2_X86_STOP, 0},
    {"hlt", "f4", 1, RN2_X86_STOP, 0},
    {"int3", "cc", 1, RN2_X86_STOP, 0},
    {"udb", "d6", 1, RN2_X86_STOP, 0},
    {"endbr64", "f30f1efa", 4, N, 0},
    {"push rbp", "55", 1, N, 0},
    {"mov rbp,rsp", "4889e5", 3, N, 0},
    {"mov rax,[rip+x]", "488b0500000000", 7, N, 0},
    {"movabs", "48b88877665544332211", 10, N, 0},
    {"mov ax,imm16", "66b83412", 4, N, 0},
    {"movl [rip],imm32", "c7050000000001000000", 10, N, 0},
    {"movw [rip],imm16", "66c705000000000100", 9, N, 0},
    {"test al,imm8", "a801", 2, N, 0},
    {"test [rax],imm32", "f70001000000", 6, N, 0},
    {"not [rax]", "f610", 2, N, 0},
    {"lea r8,[r9+r10*8+0x10]", "4f8d44d110", 5, N, 0},
    {"sib disp32 no base", "8b04250000c0ff", 7, N, 0},
    {"syscall", "0f05", 2, N, 0},
    {"crc32", "f20f38f1c1", 5, N, 0},
    {"palignr mmx", "0f3a0fc108", 5, N, 0},
    {"palignr xmm", "660f3a0fc108", 6, N, 0},
    {"pshufd", "660f70c01b", 5, N, 0},
    {"vmovdqa xmm,[rip]", "c5f96f0500000000", 8, N, 0},
    {"vpxor ymm", "c5fdefc0", 4, N, 0},
    {"vpblendd (vex3 3a)", "c4e37d02c1aa", 6, N, 0},
    {"vmovdqa32 zmm,[rax]", "62f17d486f00", 6, N, 0},
    {"vmovdqu64 zmm,[rax+disp8]", "62f1fe486f4001", 7, N, 0},
    {"vpternlogd zmm (evex 3a)", "62f3754825c1ff", 7, N, 0},
    {"rep movsb", "f3a4", 2, N, 0},
    {"lock cmpxchg", "f00fb10a", 4, N, 0},
    {"enter", "c8100000", 4, N, 0},
    {"fld st", "d9c0", 2, N, 0},
    {"fstp [rax]", "dd18", 2, N, 0},
    {"cvtsi2sd", "f2480f2ac0", 5, N, 0},
    {"bt imm", "0fbae003", 4, N, 0},
    {"rdtsc", "0f31", 2, N, 0},
    {"3dnow-less xop vprot", "8fe878c0c105", 6, N, 0},
    {"rex2 mov r16,r17", "d5184889c8", 0, N, 0},
    {"rex2 movsxd", "d55163ca", 4, N, 0},
    {"rex2 mov r15b,imm8", "d523b703", 4, N, 0},
    {"rex2 map1 imul", "d598afc1", 4, N, 0},
    {"rex2 jmpabs", "d500a18877665544332211", 11, RN2_X86_JMP_IND, 0},
    {"rex2 jcc invalid", "d50074fe", 0, N, 0},
    {"rex2 map1 jcc invalid", "d5808400000000", 0, N, 0},
    {"rex + rex2 invalid", "48d50089c8", 0, N, 0},
    {"66 rex.w xor rax,imm32", "66664b3557889000", 8, N, 0},
    {"mov dr0,rdi", "0f2387", 3, N, 0},
    {"mov rax,cr3", "0f20d8", 3, N, 0},
    {"66 jmp rel16 rejected", "66e9dd00", 0, N, 0},
    {"66 66 rex.w call (tls)", "666648e8b8a0feff", 8, RN2_X86_CALL, -89928},
};

static int unhex(const char *s, uint8_t *out) {
    int n = 0;
    for (; s[0] && s[1]; s += 2) {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static void vectors(void) {
    for (size_t i = 0; i < sizeof(V) / sizeof(V[0]); i++) {
        uint8_t buf[32];
        memset(buf, 0x90, sizeof(buf));
        int n = unhex(V[i].bytes, buf);
        rn2_x86_insn_t in;
        t_name = V[i].name;
        int len = rn2_x86_decode(buf, (size_t)n, &in);
        CHECK_EQ(len, V[i].len, "%d");
        if (V[i].len)
            CHECK_EQ((int)in.kind, V[i].kind, "%d");
        if (V[i].kind == RN2_X86_JMP || V[i].kind == RN2_X86_JCC || V[i].kind == RN2_X86_CALL)
            CHECK_EQ((long long)in.rel, V[i].rel, "%lld");
        /* truncated input must be rejected, never over-read */
        if (len > 1)
            CHECK_EQ(rn2_x86_decode(buf, (size_t)len - 1, &in), 0, "%d");
    }
}

static void invalid(void) {
    static const char *bad[] = {"06", "07", "27", "37", "60", "9a", "c4", "ea"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint8_t buf[16] = {0};
        unhex(bad[i], buf);
        rn2_x86_insn_t in;
        t_name = bad[i];
        if (!strcmp(bad[i], "c4"))
            CHECK_EQ(rn2_x86_decode(buf, 1, &in), 0, "%d"); /* truncated vex */
        else
            CHECK_EQ(rn2_x86_decode(buf, sizeof(buf), &in), 0, "%d");
    }
    uint8_t pfx[16];
    memset(pfx, 0x66, sizeof(pfx));
    rn2_x86_insn_t in;
    t_name = "16 prefixes";
    CHECK_EQ(rn2_x86_decode(pfx, sizeof(pfx), &in), 0, "%d");
}

int main(void) {
    RUN(vectors);
    RUN(invalid);
    return t_done("x86dec");
}
