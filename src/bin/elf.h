/* Radon 2 — minimal ELF64 reader for binary mode. */
#ifndef RN2_ELF_H
#define RN2_ELF_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t vaddr, memsz, offset, filesz;
    int exec;
} rn2_seg_t;

typedef struct {
    uint64_t start, size;
} rn2_func_t;

typedef struct {
    uint8_t *data;
    size_t size;
    uint64_t entry;
    int pie;       /* ET_DYN */
    int is_static; /* no PT_INTERP */
    rn2_seg_t seg[32];
    int nseg;
    uint64_t eh_hdr_vaddr; /* PT_GNU_EH_FRAME, 0 if absent */
} rn2_elf_t;

/* Map and validate an x86-64 ELF executable. Returns 0 on success, or -1
 * with a human readable reason in err. */
int rn2_elf_open(rn2_elf_t *e, const char *path, char *err, size_t errcap);
void rn2_elf_close(rn2_elf_t *e);

/* File bytes backing vaddr (NULL if not file-backed); *avail = bytes left
 * in that segment. */
const uint8_t *rn2_elf_ptr(const rn2_elf_t *e, uint64_t vaddr, size_t *avail);
int rn2_elf_is_exec(const rn2_elf_t *e, uint64_t vaddr);

/* Function ranges from .eh_frame (works on stripped binaries) plus sized
 * STT_FUNC symbols, sorted by start. Caller frees *out. */
int rn2_elf_functions(const rn2_elf_t *e, rn2_func_t **out, uint32_t *n);

#endif
