/*
 * rn2-cc / rn2-c++ — Radon 2 compiler driver.
 *
 * A drop-in replacement for gcc/g++ (or clang/clang++ via RN2_CC/RN2_CXX):
 *   CC=rn2-cc CXX=rn2-c++ ./configure && make
 *
 * It passes every user flag through untouched and adds:
 *   -B <libdir>/            the compiler runs our rn2-as as its assembler
 *   -fno-integrated-as      (clang only) force an external assembler
 *   -D__RN2_COMPILER=1 -I <incdir>   for <rn2.h> harness macros
 *   <libdir>/rn2-rt.o -Wl,-u,fork   when linking an executable
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rn2/version.h"

static char root[PATH_MAX];

static void find_root(const char *argv0) {
    const char *env = getenv("RN2_PATH");
    if (env && *env) {
        snprintf(root, sizeof(root), "%s", env);
        return;
    }
    ssize_t n = readlink("/proc/self/exe", root, sizeof(root) - 1);
    if (n < 0) {
        snprintf(root, sizeof(root), "%s", argv0);
        n = (ssize_t)strlen(root);
    }
    root[n] = 0;
    for (int up = 0; up < 2; up++) { /* <root>/bin/rn2-cc -> <root> */
        char *s = strrchr(root, '/');
        if (s)
            *s = 0;
        else
            snprintf(root, sizeof(root), ".");
    }
}

static int has_arg(int argc, char **argv, const char *a) {
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], a))
            return 1;
    return 0;
}

int main(int argc, char **argv) {
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    int cxx = strstr(base, "++") != NULL;

    if (argc >= 2 && (!strcmp(argv[1], "--rn2-version"))) {
        printf("%s %s\n", base, RN2_VERSION);
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr,
                "%s %s — Radon 2 instrumenting compiler\n\n"
                "  Drop-in for %s: %s [compiler flags] files...\n"
                "  Env: RN2_CC / RN2_CXX   underlying compiler (default gcc / g++)\n"
                "       RN2_INST_RATIO     percent of blocks to instrument (100)\n"
                "       RN2_SEED           mix into deterministic block ids\n"
                "       RN2_VERBOSE=1      print probe counts per object\n",
                base, RN2_VERSION, cxx ? "g++" : "gcc", base);
        return 1;
    }

    const char *compiler = getenv(cxx ? "RN2_CXX" : "RN2_CC");
    if (!compiler || !*compiler)
        compiler = cxx ? "g++" : "gcc";
    int clang = strstr(compiler, "clang") != NULL;

    find_root(argv[0]);
    char libdir[PATH_MAX + 16], bflag[PATH_MAX + 32], incflag[PATH_MAX + 32],
        rtobj[PATH_MAX + 32];
    snprintf(libdir, sizeof(libdir), "%s/lib/rn2", root);
    snprintf(bflag, sizeof(bflag), "-B%s/", libdir);
    snprintf(incflag, sizeof(incflag), "-I%s/include/rn2", root);
    snprintf(rtobj, sizeof(rtobj), "%s/rn2-rt.o", libdir);

    if (access(rtobj, R_OK) != 0) {
        fprintf(stderr, "rn2-cc: runtime not found at %s (set RN2_PATH?)\n", rtobj);
        return 1;
    }

    /* Pure queries (-v, --version, -dumpmachine...) pass straight through. */
    int inputs = 0, compile_only = 0, shared = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-c") || !strcmp(a, "-S") || !strcmp(a, "-E") ||
            !strcmp(a, "-M") || !strcmp(a, "-MM") || !strcmp(a, "-fsyntax-only"))
            compile_only = 1;
        else if (!strcmp(a, "-shared"))
            shared = 1;
        else if (!strcmp(a, "-o") || !strcmp(a, "-x") || !strcmp(a, "-MF") ||
                 !strcmp(a, "-MT") || !strcmp(a, "-MQ") || !strcmp(a, "-include") ||
                 !strcmp(a, "-isystem") || !strcmp(a, "-I") || !strcmp(a, "-L") ||
                 !strcmp(a, "-D") || !strcmp(a, "-U") || !strcmp(a, "-Xlinker"))
            i++;
        else if (a[0] != '-' || !strcmp(a, "-"))
            inputs++;
    }
    int linking = inputs > 0 && !compile_only && !shared;

    char **nargv = calloc((size_t)argc + 16, sizeof(char *));
    if (!nargv)
        return 1;
    int n = 0;
    nargv[n++] = (char *)compiler;
    for (int i = 1; i < argc; i++)
        nargv[n++] = argv[i];
    if (inputs > 0) {
        nargv[n++] = bflag;
        if (clang)
            nargv[n++] = "-fno-integrated-as";
        nargv[n++] = "-D__RN2_COMPILER=1";
        nargv[n++] = incflag;
        if (!has_arg(argc, argv, "-fno-omit-frame-pointer") &&
            !has_arg(argc, argv, "-fomit-frame-pointer"))
            nargv[n++] = "-fno-omit-frame-pointer"; /* better crash triage */
    }
    if (linking) {
        nargv[n++] = rtobj;
        nargv[n++] = "-Wl,-u,fork";
    }
    nargv[n] = NULL;

    if (getenv("RN2_VERBOSE")) {
        fprintf(stderr, "[rn2-cc]");
        for (int i = 0; i < n; i++)
            fprintf(stderr, " %s", nargv[i]);
        fputc('\n', stderr);
    }
    execvp(compiler, nargv);
    fprintf(stderr, "rn2-cc: cannot run %s: %s\n", compiler, strerror(errno));
    return 127;
}
