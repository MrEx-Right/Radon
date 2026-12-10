/*
 * rn2-as — Radon 2 assembly rewriter.
 *
 * rn2-cc runs the real compiler with -B <libdir>/, so the compiler invokes
 * this program as "as". We rewrite the compiler-generated assembly, adding
 * an inline edge-coverage trampoline at every basic block start, then exec
 * the real GNU assembler on the result.
 *
 * Instrumented locations (only in .text* sections of 64-bit code, never
 * inside #APP inline-asm blocks):
 *   - function entry labels
 *   - branch target labels (.L<n>: from gcc, .LBB<n>_<m>: from clang)
 *   - the fall-through of every conditional jump
 * Data that lives under a label in .rodata (jump tables, constants) is
 * never touched — the v1 bug that turned every switch() into a SIGSEGV.
 */
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rn2/config.h"

struct st {
    int in_text, prev_text;
    int stack[64];
    int sp;
    int in_app;
    int code64;
    int intel;
    char intel_line[64];
    int pending;
    int source_ok; /* compiler-generated C/C++ assembly */
    int decided;
    uint32_t seed;
    uint32_t counter;
    unsigned ratio;
    unsigned count;
};

static uint32_t fnv1a(uint32_t h, const char *s) {
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 16777619u;
    }
    return h;
}

static uint32_t mix32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static const char *skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

static int starts(const char *p, const char *w) {
    size_t n = strlen(w);
    return !strncmp(p, w, n) && (p[n] == 0 || isspace((unsigned char)p[n]) || p[n] == ',' || p[n] == '"');
}

static int section_is_text(const char *name) {
    while (*name == '"')
        name++;
    return !strncmp(name, ".text", 5) &&
           (name[5] == 0 || name[5] == '.' || name[5] == ',' || name[5] == '"' ||
            isspace((unsigned char)name[5]));
}

static void set_text(struct st *s, int t) {
    s->prev_text = s->in_text;
    s->in_text = t;
}

/* Track section, code size, syntax and source-file directives. */
static void directive(struct st *s, const char *p) {
    if (starts(p, ".text")) {
        set_text(s, 1);
    } else if (starts(p, ".data") || starts(p, ".bss") || starts(p, ".rodata")) {
        set_text(s, 0);
    } else if (starts(p, ".section")) {
        set_text(s, section_is_text(skip_ws(p + 8)));
    } else if (starts(p, ".pushsection")) {
        if (s->sp < 64)
            s->stack[s->sp++] = s->in_text;
        set_text(s, section_is_text(skip_ws(p + 12)));
    } else if (starts(p, ".popsection")) {
        if (s->sp > 0)
            set_text(s, s->stack[--s->sp]);
    } else if (starts(p, ".previous")) {
        int t = s->prev_text;
        s->prev_text = s->in_text;
        s->in_text = t;
    } else if (starts(p, ".code16") || starts(p, ".code32")) {
        s->code64 = 0;
    } else if (starts(p, ".code64")) {
        s->code64 = 1;
    } else if (starts(p, ".intel_syntax")) {
        s->intel = 1;
        snprintf(s->intel_line, sizeof(s->intel_line), "%s", p);
        char *nl = strchr(s->intel_line, '\n');
        if (nl)
            *nl = 0;
    } else if (starts(p, ".att_syntax")) {
        s->intel = 0;
    } else if (!s->decided && starts(p, ".file")) {
        const char *q = strchr(p, '"');
        if (q && !isdigit((unsigned char)*skip_ws(p + 5))) {
            const char *e = strchr(q + 1, '"');
            if (e) {
                size_t n = (size_t)(e - q - 1);
                static const char *exts[] = {".c", ".cc", ".cpp", ".cxx", ".c++",
                                             ".C", ".i", ".ii", ".cp", ".CPP"};
                for (size_t i = 0; i < sizeof(exts) / sizeof(*exts); i++) {
                    size_t m = strlen(exts[i]);
                    if (n > m && !strncmp(q + 1 + n - m, exts[i], m))
                        s->source_ok = 1;
                }
                char name[512];
                snprintf(name, sizeof(name), "%.*s", (int)n, q + 1);
                s->seed = fnv1a(s->seed, name);
            }
            s->decided = 1;
        }
    }
}

static int is_label(const char *line, char *name, size_t cap) {
    const char *p = line;
    if (!(isalpha((unsigned char)*p) || *p == '_' || *p == '.' || *p == '$'))
        return 0;
    while (isalnum((unsigned char)*p) || *p == '_' || *p == '.' || *p == '$')
        p++;
    if (*p != ':')
        return 0;
    size_t n = (size_t)(p - line);
    if (n >= cap)
        n = cap - 1;
    memcpy(name, line, n);
    name[n] = 0;
    return 1;
}

/* gcc: .L<digits>   clang: .LBB<digits>_<digits> */
static int is_block_label(const char *n) {
    if (n[0] != '.' || n[1] != 'L')
        return 0;
    const char *p = n + 2;
    if (isdigit((unsigned char)*p)) {
        while (isdigit((unsigned char)*p))
            p++;
        return *p == 0;
    }
    if (!strncmp(p, "BB", 2)) {
        p += 2;
        if (!isdigit((unsigned char)*p))
            return 0;
        while (isdigit((unsigned char)*p))
            p++;
        if (*p++ != '_' || !isdigit((unsigned char)*p))
            return 0;
        while (isdigit((unsigned char)*p))
            p++;
        return *p == 0;
    }
    return 0;
}

static void emit_trampoline(struct st *s, FILE *out) {
    uint32_t id = mix32(s->seed ^ mix32(s->counter++)) & (RN2_MAP_SIZE - 1);
    if (s->ratio < 100 && (mix32(id ^ 0x9e3779b9u) % 100) >= s->ratio)
        return;
    s->count++;
    if (s->intel)
        fputs("\t.att_syntax\n", out);
    fprintf(out,
            "\t/* rn2 edge %u */\n"
            "\tleaq -128(%%rsp), %%rsp\n"
            "\tpushq %%rax\n"
            "\tpushq %%rcx\n"
            "\tpushq %%rdx\n"
            "\tlahf\n"
            "\tseto %%al\n"
            "\tmovq __rn2_prev_loc@GOTTPOFF(%%rip), %%rdx\n"
            "\tmovl %%fs:(%%rdx), %%ecx\n"
            "\txorl $%u, %%ecx\n"
            "\tmovl $%u, %%fs:(%%rdx)\n"
            "\tmovq __rn2_area_ptr@GOTPCREL(%%rip), %%rdx\n"
            "\tmovq (%%rdx), %%rdx\n"
            "\taddb $1, (%%rdx,%%rcx)\n"
            "\tadcb $0, (%%rdx,%%rcx)\n"
            "\taddb $127, %%al\n"
            "\tsahf\n"
            "\tpopq %%rdx\n"
            "\tpopq %%rcx\n"
            "\tpopq %%rax\n"
            "\tleaq 128(%%rsp), %%rsp\n",
            id, id, id >> 1);
    if (s->intel)
        fprintf(out, "\t%s\n", s->intel_line);
}

static int instrument(FILE *in, FILE *out, const char *obj, unsigned ratio,
                      unsigned *count) {
    struct st s;
    memset(&s, 0, sizeof(s));
    s.code64 = 1;
    s.ratio = ratio;
    s.seed = fnv1a(2166136261u, obj ? obj : "");
    const char *env_seed = getenv("RN2_SEED");
    if (env_seed)
        s.seed = fnv1a(s.seed, env_seed);

    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline(&line, &cap, in)) > 0) {
        const char *p = skip_ws(line);
        int indented = p != line;
        int active = s.source_ok && s.in_text && s.code64 && !s.in_app;

        if (*p == '#') {
            if (!strncmp(p, "#APP", 4))
                s.in_app = 1;
            else if (!strncmp(p, "#NO_APP", 7))
                s.in_app = 0;
        } else if (!indented) {
            char name[256];
            if (is_label(line, name, sizeof(name))) {
                /* Function entries and branch targets; never other local
                 * labels (.LFB/.LC/.Ltmp/.Lfunc_end...). */
                if (active && (name[0] != '.' || is_block_label(name)))
                    s.pending = 1;
            } else if (*p == '.') {
                directive(&s, p);
            }
        } else if (*p == '.') {
            directive(&s, p);
        } else if (isalpha((unsigned char)*p)) {
            if (!s.decided)
                s.decided = 1; /* code before any .file: hand-written asm */
            if (active) {
                /* endbr must stay the first instruction of a branch target. */
                int endbr = !strncmp(p, "endbr64", 7) || !strncmp(p, "endbr32", 7);
                if (s.pending && !endbr) {
                    emit_trampoline(&s, out);
                    s.pending = 0;
                }
                fputs(line, out);
                if (p[0] == 'j' && strncmp(p, "jmp", 3) != 0)
                    s.pending = 1; /* conditional jump: probe the fall-through */
                continue;
            }
        }
        fputs(line, out);
    }
    free(line);
    *count = s.count;
    return ferror(in) || ferror(out) ? -1 : 0;
}

static int takes_arg(const char *a) {
    static const char *opts[] = {"-o", "-I", "--defsym", "-MD", "--debug-prefix-map", NULL};
    for (int i = 0; opts[i]; i++)
        if (!strcmp(a, opts[i]))
            return 1;
    return 0;
}

int main(int argc, char **argv) {
    if (getenv("__RN2_AS_ACTIVE")) {
        fprintf(stderr, "rn2-as: recursion detected (is rn2's libdir on PATH?)\n");
        return 1;
    }
    setenv("__RN2_AS_ACTIVE", "1", 1);

    const char *real_as = getenv("RN2_AS");
    if (!real_as || !*real_as)
        real_as = "as";

    unsigned ratio = 100;
    const char *r = getenv("RN2_INST_RATIO");
    if (r) {
        ratio = (unsigned)atoi(r);
        if (ratio > 100)
            ratio = 100;
    }

    int skip = getenv("RN2_AS_SKIP") != NULL;
    const char *obj = NULL;
    int input_idx = -1, n_inputs = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--32") || !strcmp(argv[i], "--x32"))
            skip = 1;
        if (!strcmp(argv[i], "-o") && i + 1 < argc)
            obj = argv[i + 1];
        if (takes_arg(argv[i])) {
            i++;
            continue;
        }
        if (argv[i][0] != '-' || !strcmp(argv[i], "-")) {
            input_idx = i;
            n_inputs++;
        }
    }

    char **nargv = calloc((size_t)argc + 2, sizeof(char *));
    if (!nargv)
        return 1;
    nargv[0] = (char *)real_as;
    for (int i = 1; i < argc; i++)
        nargv[i] = argv[i];
    int nargc = argc;

    char tmp[] = "/tmp/rn2-as-XXXXXX.s";
    int made_tmp = 0;
    if (!skip && n_inputs <= 1) {
        FILE *in = stdin;
        if (input_idx >= 0 && strcmp(argv[input_idx], "-") != 0) {
            in = fopen(argv[input_idx], "r");
            if (!in) {
                fprintf(stderr, "rn2-as: cannot open %s: %s\n", argv[input_idx], strerror(errno));
                return 1;
            }
        }
        int fd = mkstemps(tmp, 2);
        if (fd < 0) {
            perror("rn2-as: mkstemps");
            return 1;
        }
        FILE *out = fdopen(fd, "w");
        unsigned count = 0;
        if (!out || instrument(in, out, obj, ratio, &count) < 0 || fclose(out) != 0) {
            fprintf(stderr, "rn2-as: failed to rewrite assembly\n");
            unlink(tmp);
            return 1;
        }
        if (in != stdin)
            fclose(in);
        made_tmp = 1;
        if (input_idx >= 0)
            nargv[input_idx] = tmp;
        else
            nargv[nargc++] = tmp;
        if (getenv("RN2_VERBOSE"))
            fprintf(stderr, "[rn2-as] %u edge probes -> %s\n", count, obj ? obj : "(stdout)");
    }
    nargv[nargc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        perror("rn2-as: fork");
        return 1;
    }
    if (pid == 0) {
        unsetenv("__RN2_AS_ACTIVE");
        execvp(real_as, nargv);
        fprintf(stderr, "rn2-as: cannot run %s: %s\n", real_as, strerror(errno));
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (made_tmp && !getenv("RN2_KEEP_ASM"))
        unlink(tmp);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 1;
}
