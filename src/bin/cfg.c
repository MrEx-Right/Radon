#include "bin/cfg.h"

#include <stdlib.h>
#include <string.h>

#include "bin/x86dec.h"
#include "core/util/util.h"

typedef struct {
    uint64_t *v;
    uint32_t n, cap;
} vec_t;

static void push(vec_t *v, uint64_t x) {
    if (v->n == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 1024;
        v->v = rn2_realloc(v->v, v->cap * sizeof(uint64_t));
    }
    v->v[v->n++] = x;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static int is_func_start(const rn2_func_t *f, uint32_t n, uint64_t a) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (f[mid].start < a)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && f[lo].start == a;
}

typedef struct {
    uint32_t off; /* offset in function */
    uint8_t len, kind;
    int64_t rel;
} insn_t;

/* Linear sweep of [start, start+size). Returns instruction count, or -1. */
static int sweep(const rn2_elf_t *e, uint64_t start, uint64_t size, insn_t **buf, uint32_t *cap,
                 uint8_t **is_start, uint32_t *scap) {
    size_t avail;
    const uint8_t *p = rn2_elf_ptr(e, start, &avail);
    if (!p || avail < size)
        return -1;
    if (*scap < size) {
        *scap = (uint32_t)size;
        *is_start = rn2_realloc(*is_start, size);
    }
    memset(*is_start, 0, size);
    uint32_t n = 0;
    uint64_t off = 0;
    while (off < size) {
        rn2_x86_insn_t ins;
        int len = rn2_x86_decode(p + off, (size_t)(size - off), &ins);
        if (len <= 0)
            return -1;
        if (n == *cap) {
            *cap = *cap ? *cap * 2 : 4096;
            *buf = rn2_realloc(*buf, *cap * sizeof(insn_t));
        }
        (*buf)[n++] = (insn_t){(uint32_t)off, (uint8_t)len, ins.kind, ins.rel};
        (*is_start)[off] = 1;
        off += (uint64_t)len;
    }
    return off == size ? (int)n : -1;
}

int rn2_cfg_build(const rn2_elf_t *e, rn2_blocks_t *out) {
    memset(out, 0, sizeof(*out));
    rn2_func_t *f = NULL;
    uint32_t nf = 0;
    rn2_elf_functions(e, &f, &nf);

    vec_t blocks = {0};
    insn_t *ins = NULL;
    uint32_t icap = 0, scap = 0;
    uint8_t *is_start = NULL;
    int entry_covered = 0;

    for (uint32_t fi = 0; fi < nf; fi++) {
        uint64_t start = f[fi].start, size = f[fi].size, end = start + size;
        out->funcs++;
        if (e->entry >= start && e->entry < end)
            entry_covered = 1;

        int n = sweep(e, start, size, &ins, &icap, &is_start, &scap);
        if (n < 0) {
            out->funcs_unsafe++;
            rn2_x86_insn_t one;
            size_t avail;
            const uint8_t *p = rn2_elf_ptr(e, start, &avail);
            if (p && rn2_x86_decode(p, avail, &one) > 0)
                push(&blocks, start);
            continue;
        }

        push(&blocks, start);
        for (int k = 0; k < n; k++) {
            uint64_t at = start + ins[k].off;
            uint64_t next = at + ins[k].len;
            uint8_t kind = ins[k].kind;

            if (kind == RN2_X86_JCC || kind == RN2_X86_JMP) {
                uint64_t t = next + (uint64_t)ins[k].rel;
                if (t >= start && t < end) {
                    if (is_start[t - start])
                        push(&blocks, t);
                } else if (is_func_start(f, nf, t)) {
                    push(&blocks, t);
                }
                if (kind == RN2_X86_JCC && next < end)
                    push(&blocks, next);
            }
            /* After an unconditional transfer the next real instruction can
             * only be reached as a branch target (e.g. a jump-table case). */
            if (kind == RN2_X86_JMP || kind == RN2_X86_JMP_IND || kind == RN2_X86_RET ||
                kind == RN2_X86_STOP) {
                int j = k + 1;
                while (j < n && (ins[j].kind == RN2_X86_NOP || ins[j].kind == RN2_X86_STOP))
                    j++;
                if (j < n)
                    push(&blocks, start + ins[j].off);
            }
        }
    }

    if (!entry_covered) {
        rn2_x86_insn_t one;
        size_t avail;
        const uint8_t *p = rn2_elf_ptr(e, e->entry, &avail);
        if (p && rn2_x86_decode(p, avail, &one) > 0)
            push(&blocks, e->entry);
    }

    free(ins);
    free(is_start);
    free(f);

    if (blocks.n) {
        qsort(blocks.v, blocks.n, sizeof(uint64_t), cmp_u64);
        uint32_t w = 0;
        for (uint32_t i = 0; i < blocks.n; i++)
            if (!w || blocks.v[w - 1] != blocks.v[i])
                blocks.v[w++] = blocks.v[i];
        blocks.n = w;
    }

    out->addr = blocks.v;
    out->n = blocks.n;
    out->orig = rn2_alloc(blocks.n ? blocks.n : 1);
    for (uint32_t i = 0; i < blocks.n; i++) {
        const uint8_t *p = rn2_elf_ptr(e, blocks.v[i], NULL);
        out->orig[i] = p ? *p : 0;
    }

    out->text_lo = UINT64_MAX;
    out->text_hi = 0;
    for (int i = 0; i < e->nseg; i++) {
        if (!e->seg[i].exec)
            continue;
        out->text_lo = RN2_MIN(out->text_lo, e->seg[i].vaddr);
        out->text_hi = RN2_MAX(out->text_hi, e->seg[i].vaddr + e->seg[i].memsz);
    }
    return 0;
}

void rn2_blocks_free(rn2_blocks_t *b) {
    free(b->addr);
    free(b->orig);
    memset(b, 0, sizeof(*b));
}
