/*
 * Decoder vs objdump: every instruction objdump disassembles in a set of
 * real binaries must decode to the same length, and direct branches to the
 * same target. Files: RN2_X86CHECK_FILES (colon separated) or a default
 * set of system binaries and libraries. Skipped when objdump is missing.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "bin/elf.h"
#include "bin/x86dec.h"
#include "t.h"

static const char *defaults[] = {
    "/usr/bin/bash",
    "/usr/bin/objdump",
    "/usr/bin/gcc",
    "/usr/bin/python3",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libm.so.6",
    "/usr/lib/x86_64-linux-gnu/libstdc++.so.6",
    "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
    "/usr/lib/x86_64-linux-gnu/libz.so.1",
};

static unsigned long long g_insns, g_bad;

static int prefix_only(const char *m) {
    static const char *pfx[] = {"rex", "data16", "addr32", "lock", "rep", "repz", "repnz",
                                "cs", "ds", "es", "ss", "fs", "gs", "notrack", "bnd",
                                "xacquire", "xrelease"};
    for (;;) {
        size_t n = strcspn(m, " ");
        int is_pfx = 0;
        for (size_t i = 0; i < sizeof(pfx) / sizeof(pfx[0]) && !is_pfx; i++) {
            size_t l = strlen(pfx[i]);
            is_pfx = !strncmp(m, pfx[i], l) && (n == l || (m[l] == '.' && !strcmp(pfx[i], "rex")));
        }
        if (!is_pfx)
            return 0;
        m += n;
        while (*m == ' ')
            m++;
        if (!*m)
            return 1;
    }
}

static int is_branch_mnemonic(const char *m) {
    while (!strncmp(m, "bnd ", 4) || !strncmp(m, "notrack ", 8) || !strncmp(m, "rex", 3) ||
           !strncmp(m, "data16 ", 7) || !strncmp(m, "cs ", 3) || !strncmp(m, "ds ", 3)) {
        const char *sp = strchr(m, ' ');
        if (!sp)
            return 0;
        m = sp + 1;
    }
    return m[0] == 'j' || !strncmp(m, "call", 4) || !strncmp(m, "loop", 4);
}

static void check_file(const char *path) {
    rn2_elf_t e;
    char err[256];
    if (access(path, R_OK) || rn2_elf_open(&e, path, err, sizeof(err)) < 0)
        return;
    char *cmd = malloc(strlen(path) + 64);
    sprintf(cmd, "objdump -d -w -z '%s' 2>/dev/null", path);
    FILE *p = popen(cmd, "r");
    free(cmd);
    if (!p) {
        rn2_elf_close(&e);
        return;
    }
    char line[4096];
    unsigned long long n = 0, bad = 0;
    while (fgets(line, sizeof(line), p)) {
        char *s = line;
        while (*s == ' ')
            s++;
        char *end;
        unsigned long long addr = strtoull(s, &end, 16);
        if (end == s || end[0] != ':' || end[1] != '\t')
            continue;
        char *bytes = end + 2;
        char *tab = strchr(bytes, '\t');
        if (!tab)
            continue; /* continuation line without mnemonic */
        *tab = 0;
        char *mn = tab + 1;
        mn[strcspn(mn, "\n")] = 0;
        /* objdump lost in data embedded in .text, or a stray prefix it
         * prints on its own line: not a comparable instruction */
        if (strstr(mn, "(bad)") || !strncmp(mn, ".byte", 5) || prefix_only(mn))
            continue;
        int olen = 0;
        for (char *b = bytes; *b; b++)
            if (isxdigit((unsigned char)b[0]) && isxdigit((unsigned char)b[1])) {
                olen++;
                b++;
            }
        size_t avail = 0;
        const uint8_t *code = rn2_elf_ptr(&e, addr, &avail);
        if (!code || !olen)
            continue;
        n++;
        rn2_x86_insn_t in;
        int len = rn2_x86_decode(code, avail, &in);
        if (len == 1 && code[0] == 0x9b && olen > 1) {
            /* fwait is its own instruction; objdump folds it into the next
             * x87 one (fstcw = fwait + fnstcw) */
            rn2_x86_insn_t in2;
            int l2 = rn2_x86_decode(code + 1, avail - 1, &in2);
            if (l2 > 0)
                len = 1 + l2;
        }
        if (len == 0) {
            /* objdump also decodes REX2 forms the APX spec makes #UD (e.g.
             * REX2 + jcc/inc/dec rows); those only show up in data. */
            size_t k = 0;
            while (k < (size_t)olen && k < avail &&
                   (code[k] == 0x66 || code[k] == 0x67 || code[k] == 0xf2 || code[k] == 0xf3 ||
                    code[k] == 0xf0 || code[k] == 0x2e || code[k] == 0x3e || code[k] == 0x26 ||
                    code[k] == 0x36 || code[k] == 0x64 || code[k] == 0x65 ||
                    (code[k] & 0xf0) == 0x40))
                k++;
            if (k < avail && code[k] == 0xd5) {
                n--;
                continue;
            }
            if (strstr(mn, "jmpw") || strstr(mn, "callw") || (mn[0] == 'j' && strstr(mn, "w ") &&
                                                                code[0] == 0x66)) {
                n--; /* 66-prefixed near branch: vendor-dependent, rejected on purpose */
                continue;
            }
        }
        int mismatch = len != olen;
        char why[64] = "length";
        if (!mismatch && is_branch_mnemonic(mn) && !strchr(mn, '*')) {
            /* direct branch: "jne    401136 <main+0x10>"; the target is the
             * token before " <", or the last token */
            char *lt = strstr(mn, " <");
            if (lt)
                *lt = 0;
            char *sp = strrchr(mn, ' ');
            sp = sp ? sp + 1 : NULL;
            if (sp && isxdigit((unsigned char)*sp)) {
                unsigned long long tgt = strtoull(sp, NULL, 16);
                int direct = in.kind == RN2_X86_JMP || in.kind == RN2_X86_JCC ||
                             in.kind == RN2_X86_CALL;
                if (!direct || addr + (unsigned long long)len + (unsigned long long)in.rel != tgt) {
                    mismatch = 1;
                    snprintf(why, sizeof(why), "branch (kind %d)", in.kind);
                }
            }
        }
        if (mismatch) {
            bad++;
            if (bad <= 10)
                fprintf(stderr, "    %s %llx: objdump %d bytes '%s' [%s], rn2 %d — %s\n", path, addr,
                        olen, bytes, mn, len, why);
        }
    }
    pclose(p);
    rn2_elf_close(&e);
    printf("    %-48s %9llu insns %s\n", path, n, bad ? "MISMATCH" : "ok");
    g_insns += n;
    g_bad += bad;
}

int main(void) {
    if (system("objdump --version >/dev/null 2>&1") != 0) {
        printf("  x86/objdump   skipped (no objdump)\n");
        return 0;
    }
    const char *env = getenv("RN2_X86CHECK_FILES");
    if (env) {
        char *dup = strdup(env), *save = NULL;
        for (char *f = strtok_r(dup, ":", &save); f; f = strtok_r(NULL, ":", &save))
            check_file(f);
        free(dup);
    } else {
        for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++)
            check_file(defaults[i]);
    }
    t_name = "objdump agreement";
    CHECK_EQ(g_bad, 0ull, "%llu");
    CHECK(g_insns > 0);
    printf("    %llu instructions compared, %llu mismatches\n", g_insns, g_bad);
    return t_done("x86/objdump");
}
