#include "core/exec/setup.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bin/elf.h"
#include "core/cov/bitmap.h"
#include "core/util/util.h"
#include "rn2/config.h"

const char *rn2_libdir(void) {
    static char dir[PATH_MAX + 16];
    if (dir[0])
        return dir;
    const char *env = getenv("RN2_PATH");
    char root[PATH_MAX];
    if (env && *env) {
        snprintf(root, sizeof(root), "%s", env);
    } else {
        ssize_t n = readlink("/proc/self/exe", root, sizeof(root) - 1);
        if (n < 0)
            rn2_pdie("readlink /proc/self/exe");
        root[n] = 0;
        for (int up = 0; up < 2; up++) {
            char *s = strrchr(root, '/');
            if (s)
                *s = 0;
        }
    }
    snprintf(dir, sizeof(dir), "%s/lib/rn2", root);
    return dir;
}

enum { KIND_UNREADABLE, KIND_ELF, KIND_PE, KIND_SCRIPT, KIND_OTHER };

static int target_kind(const char *path) {
    unsigned char h[4] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return KIND_UNREADABLE;
    ssize_t n = read(fd, h, sizeof(h));
    close(fd);
    if (n >= 4 && !memcmp(h, "\x7f" "ELF", 4))
        return KIND_ELF;
    if (n >= 2 && h[0] == 'M' && h[1] == 'Z')
        return KIND_PE;
    if (n >= 2 && h[0] == '#' && h[1] == '!')
        return KIND_SCRIPT;
    return KIND_OTHER;
}

/* Say why a target cannot be run instead of a generic "not found". */
static void die_bad_target(const char *name) {
    struct stat st;
    if (!strchr(name, '/'))
        rn2_die("target '%s' not found in PATH (give a path such as ./%s)", name, name);
    if (stat(name, &st) != 0)
        rn2_die("target '%s' does not exist", name);
    if (S_ISDIR(st.st_mode))
        rn2_die("target '%s' is a directory, not a program", name);
    switch (target_kind(name)) {
    case KIND_PE:
        rn2_die("target '%s' is a Windows program (PE/.exe); rn2 fuzzes Linux x86-64 ELF only",
                name);
    case KIND_ELF:
    case KIND_SCRIPT:
        rn2_die("target '%s' is not executable: chmod +x '%s'", name, name);
    case KIND_UNREADABLE:
        rn2_die("cannot read target '%s'", name);
    default:
        rn2_die("target '%s' is not a program (no ELF header)", name);
    }
}

void rn2_target_prepare(rn2_target_t *t, int argc, char **argv, const rn2_setup_opts_t *o,
                        rn2_blocks_t *blocks) {
    if (argc < 1 || !argv[0])
        rn2_die("no target program given (put it after --)");

    char *prog = rn2_which(argv[0]);
    if (!prog)
        die_bad_target(argv[0]);
    if (target_kind(prog) == KIND_PE)
        rn2_die("target '%s' is a Windows program (PE/.exe); rn2 fuzzes Linux x86-64 ELF only",
                prog);

    t->argv = rn2_alloc(((size_t)argc + 1) * sizeof(char *));
    t->argv[0] = prog;
    int at_at = 0;
    for (int i = 1; i < argc; i++) {
        char *s = argv[i];
        char *hit = strstr(s, "@@");
        if (hit && o->cur_input) {
            t->argv[i] = rn2_fmt("%.*s%s%s", (int)(hit - s), s, o->cur_input, hit + 2);
            at_at = 1;
        } else {
            t->argv[i] = s;
        }
    }
    t->argv[argc] = NULL;
    t->cur_input = at_at ? o->cur_input : NULL;

    int has_rt = 0;
    if (!rn2_target_probe(t, prog, &has_rt))
        rn2_die("cannot read target %s", prog);

    t->crash_exitcode = t->crash_exitcode ? t->crash_exitcode : -1;
    t->binary_mode = o->binary_mode;

    if (!o->binary_mode) {
        if (!has_rt)
            rn2_die("%s is not instrumented.\n"
                    "    Build it with rn2-cc / rn2-c++, or fuzz the binary as-is with -B.",
                    prog);
        t->map_size = RN2_MAP_SIZE;
        return;
    }

    if (has_rt)
        rn2_die("%s is built with rn2-cc: run it without -B (source mode is stronger)", prog);
    t->persistent = t->defer = t->shm_tc = 0;

    rn2_elf_t elf;
    char err[512];
    if (rn2_elf_open(&elf, prog, err, sizeof(err)) < 0)
        rn2_die("%s", err);
    if (!elf.entry)
        rn2_die("%s is a shared library, not a program", prog);
    uint64_t t0 = rn2_now_ms();
    rn2_cfg_build(&elf, blocks);
    if (!blocks->n)
        rn2_die("no basic blocks found in %s", prog);
    t->static_bin = elf.is_static;
    t->entry_vaddr = elf.entry;
    t->text_lo = blocks->text_lo;
    t->text_hi = blocks->text_hi;
    t->nblocks = blocks->n;
    t->block_addr = blocks->addr;
    t->block_orig = blocks->orig;
    t->map_size = rn2_map_round(blocks->n);

    const char *lib = rn2_libdir();
    t->preload = rn2_fmt("%s/rn2-preload.so", lib);
    t->blob = rn2_fmt("%s/rn2-inject.bin", lib);
    if (access(t->static_bin ? t->blob : t->preload, R_OK) != 0)
        rn2_die("binary-mode runtime missing in %s (set RN2_PATH?)", lib);

    if (!o->quiet)
        rn2_info("binary mode: %s %s ELF, %u functions (%u unsafe), %u blocks [%llu ms]",
                 elf.is_static ? "static" : "dynamic", elf.pie ? "PIE" : "non-PIE",
                 blocks->funcs, blocks->funcs_unsafe, blocks->n,
                 (unsigned long long)(rn2_now_ms() - t0));
    rn2_elf_close(&elf);
}
