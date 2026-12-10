/* Radon 2 — target preparation shared by rn2 and the rn2-* tools. */
#ifndef RN2_SETUP_H
#define RN2_SETUP_H

#include "bin/cfg.h"
#include "core/exec/exec.h"

typedef struct {
    int binary_mode;
    const char *cur_input; /* file used for @@ (NULL: stdin unless @@ given) */
    int quiet;
} rn2_setup_opts_t;

/* Fills t from argv (target program + args) and opts:
 *  - resolves the program path, substitutes @@,
 *  - detects persistent/deferred/shm markers,
 *  - binary mode: analyses the ELF and builds the trap table (kept in blocks).
 * Dies with an actionable message on misuse (e.g. -B on an rn2-cc binary). */
void rn2_target_prepare(rn2_target_t *t, int argc, char **argv, const rn2_setup_opts_t *o,
                        rn2_blocks_t *blocks);

/* <install root>/lib/rn2 resolved from /proc/self/exe (or RN2_PATH). */
const char *rn2_libdir(void);

#endif
