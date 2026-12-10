#include "bin/elf.h"

#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "core/util/util.h"

int rn2_elf_open(rn2_elf_t *e, const char *path, char *err, size_t errcap) {
    memset(e, 0, sizeof(*e));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errcap, "cannot open %s", path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(Elf64_Ehdr)) {
        close(fd);
        snprintf(err, errcap, "%s is too small to be an ELF file", path);
        return -1;
    }
    e->size = (size_t)st.st_size;
    e->data = mmap(NULL, e->size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (e->data == MAP_FAILED) {
        e->data = NULL;
        snprintf(err, errcap, "cannot map %s", path);
        return -1;
    }

    const Elf64_Ehdr *h = (const Elf64_Ehdr *)e->data;
    if (memcmp(h->e_ident, ELFMAG, SELFMAG) != 0) {
        snprintf(err, errcap, "%s is not an ELF file (a script?)", path);
        goto fail;
    }
    if (h->e_ident[EI_CLASS] != ELFCLASS64 || h->e_machine != EM_X86_64) {
        snprintf(err, errcap, "%s is not an x86-64 ELF (binary mode supports x86-64 only)", path);
        goto fail;
    }
    if (h->e_type != ET_EXEC && h->e_type != ET_DYN) {
        snprintf(err, errcap, "%s is not an executable", path);
        goto fail;
    }
    if (h->e_phoff + (uint64_t)h->e_phnum * sizeof(Elf64_Phdr) > e->size) {
        snprintf(err, errcap, "%s has a truncated program header table", path);
        goto fail;
    }
    e->entry = h->e_entry;
    e->pie = h->e_type == ET_DYN;
    e->is_static = 1;

    const Elf64_Phdr *ph = (const Elf64_Phdr *)(e->data + h->e_phoff);
    for (int i = 0; i < h->e_phnum; i++) {
        if (ph[i].p_type == PT_INTERP)
            e->is_static = 0;
        else if (ph[i].p_type == PT_GNU_EH_FRAME)
            e->eh_hdr_vaddr = ph[i].p_vaddr;
        else if (ph[i].p_type == PT_LOAD && e->nseg < (int)RN2_ARRAY_LEN(e->seg)) {
            rn2_seg_t *s = &e->seg[e->nseg++];
            s->vaddr = ph[i].p_vaddr;
            s->memsz = ph[i].p_memsz;
            s->offset = ph[i].p_offset;
            s->filesz = RN2_MIN(ph[i].p_filesz, e->size > ph[i].p_offset ? e->size - ph[i].p_offset : 0);
            s->exec = (ph[i].p_flags & PF_X) != 0;
        }
    }
    if (e->entry && !rn2_elf_is_exec(e, e->entry)) { /* entry 0: plain shared library */
        snprintf(err, errcap, "%s: entry point is not in an executable segment", path);
        goto fail;
    }
    return 0;
fail:
    rn2_elf_close(e);
    return -1;
}

void rn2_elf_close(rn2_elf_t *e) {
    if (e->data)
        munmap(e->data, e->size);
    e->data = NULL;
}

const uint8_t *rn2_elf_ptr(const rn2_elf_t *e, uint64_t vaddr, size_t *avail) {
    for (int i = 0; i < e->nseg; i++) {
        const rn2_seg_t *s = &e->seg[i];
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->filesz) {
            if (avail)
                *avail = (size_t)(s->vaddr + s->filesz - vaddr);
            return e->data + s->offset + (vaddr - s->vaddr);
        }
    }
    return NULL;
}

int rn2_elf_is_exec(const rn2_elf_t *e, uint64_t vaddr) {
    for (int i = 0; i < e->nseg; i++)
        if (e->seg[i].exec && vaddr >= e->seg[i].vaddr &&
            vaddr < e->seg[i].vaddr + e->seg[i].memsz)
            return 1;
    return 0;
}

/* ---------------------------------------------------------- .eh_frame -- */

struct cursor {
    const rn2_elf_t *e;
    uint64_t vaddr;
    const uint8_t *p, *end;
};

static int cur_at(struct cursor *c, const rn2_elf_t *e, uint64_t vaddr) {
    size_t avail;
    c->e = e;
    c->vaddr = vaddr;
    c->p = rn2_elf_ptr(e, vaddr, &avail);
    c->end = c->p ? c->p + avail : NULL;
    return c->p != NULL;
}

static uint64_t cur_va(const struct cursor *c, const uint8_t *p) {
    return c->vaddr + (uint64_t)(p - c->p);
}

static int rd(const uint8_t **p, const uint8_t *end, void *out, size_t n) {
    if ((size_t)(end - *p) < n)
        return 0;
    memcpy(out, *p, n);
    *p += n;
    return 1;
}

static int uleb(const uint8_t **p, const uint8_t *end, uint64_t *v) {
    uint64_t r = 0;
    int shift = 0;
    while (*p < end) {
        uint8_t b = *(*p)++;
        if (shift < 64)
            r |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            *v = r;
            return 1;
        }
    }
    return 0;
}

static int sleb(const uint8_t **p, const uint8_t *end, int64_t *v) {
    int64_t r = 0;
    int shift = 0;
    uint8_t b = 0;
    while (*p < end) {
        b = *(*p)++;
        if (shift < 64)
            r |= (int64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40))
                r |= -((int64_t)1 << shift);
            *v = r;
            return 1;
        }
    }
    return 0;
}

/* DW_EH_PE_* encoded pointer. field_va is the address of the field. */
static int rd_enc(const uint8_t **p, const uint8_t *end, uint8_t enc, uint64_t field_va,
                  uint64_t datarel, uint64_t *out) {
    if (enc == 0xff)
        return 0;
    uint64_t v = 0;
    switch (enc & 0x0f) {
    case 0x00: { uint64_t x; if (!rd(p, end, &x, 8)) return 0; v = x; break; }
    case 0x01: if (!uleb(p, end, &v)) return 0; break;
    case 0x02: { uint16_t x; if (!rd(p, end, &x, 2)) return 0; v = x; break; }
    case 0x03: { uint32_t x; if (!rd(p, end, &x, 4)) return 0; v = x; break; }
    case 0x04: { uint64_t x; if (!rd(p, end, &x, 8)) return 0; v = x; break; }
    case 0x09: { int64_t x; if (!sleb(p, end, &x)) return 0; v = (uint64_t)x; break; }
    case 0x0a: { int16_t x; if (!rd(p, end, &x, 2)) return 0; v = (uint64_t)(int64_t)x; break; }
    case 0x0b: { int32_t x; if (!rd(p, end, &x, 4)) return 0; v = (uint64_t)(int64_t)x; break; }
    case 0x0c: { int64_t x; if (!rd(p, end, &x, 8)) return 0; v = (uint64_t)x; break; }
    default: return 0;
    }
    switch (enc & 0x70) {
    case 0x00: break;
    case 0x10: v += field_va; break;
    case 0x30: v += datarel; break;
    default: return 0;
    }
    *out = v;
    return 1;
}

/* Parse a CIE and return its FDE pointer encoding. */
static int cie_fde_enc(struct cursor *c, const uint8_t *cie, uint8_t *fde_enc) {
    const uint8_t *p = cie, *end = c->end;
    uint32_t len32, id;
    if (!rd(&p, end, &len32, 4) || len32 == 0xffffffffu)
        return 0;
    const uint8_t *rec_end = p + len32;
    if (rec_end > end || !rd(&p, rec_end, &id, 4) || id != 0)
        return 0;
    uint8_t version;
    if (!rd(&p, rec_end, &version, 1))
        return 0;
    const char *aug = (const char *)p;
    size_t alen = strnlen(aug, (size_t)(rec_end - p));
    p += alen + 1;
    if (strstr(aug, "eh"))
        p += 8;
    uint64_t u;
    int64_t s;
    if (!uleb(&p, rec_end, &u) || !sleb(&p, rec_end, &s))
        return 0;
    if (version == 1)
        p++;
    else if (!uleb(&p, rec_end, &u))
        return 0;
    *fde_enc = 0x00; /* absptr default */
    if (aug[0] != 'z')
        return 1;
    if (!uleb(&p, rec_end, &u))
        return 0;
    for (const char *a = aug + 1; *a; a++) {
        if (*a == 'R') {
            if (!rd(&p, rec_end, fde_enc, 1))
                return 0;
        } else if (*a == 'P') {
            uint8_t penc;
            uint64_t dummy;
            if (!rd(&p, rec_end, &penc, 1))
                return 0;
            if (!rd_enc(&p, rec_end, penc & 0x7f, cur_va(c, p), 0, &dummy))
                return 0;
        } else if (*a == 'L') {
            p++;
        } else if (*a != 'S' && *a != 'B' && *a != 'G') {
            return 1; /* unknown augmentation: keep what we have */
        }
    }
    return 1;
}

static void push_func(rn2_func_t **v, uint32_t *n, uint32_t *cap, uint64_t start, uint64_t size) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 256;
        *v = rn2_realloc(*v, *cap * sizeof(rn2_func_t));
    }
    (*v)[*n].start = start;
    (*v)[*n].size = size;
    (*n)++;
}

static void eh_frame_funcs(const rn2_elf_t *e, uint64_t eh_frame_va, rn2_func_t **v, uint32_t *n,
                           uint32_t *cap) {
    struct cursor c;
    if (!cur_at(&c, e, eh_frame_va))
        return;
    const uint8_t *p = c.p;
    while (p + 8 <= c.end) {
        const uint8_t *rec = p;
        uint32_t len32;
        memcpy(&len32, p, 4);
        if (len32 == 0)
            break; /* terminator */
        if (len32 == 0xffffffffu)
            break; /* 64-bit DWARF: not produced by x86-64 toolchains */
        const uint8_t *rec_end = p + 4 + len32;
        if (rec_end > c.end)
            break;
        uint32_t cie_off;
        memcpy(&cie_off, p + 4, 4);
        if (cie_off != 0) { /* FDE */
            const uint8_t *cie = p + 4 - cie_off;
            uint8_t enc;
            if (cie >= c.p && cie < c.end && cie_fde_enc(&c, cie, &enc)) {
                const uint8_t *q = p + 8;
                uint64_t begin, range;
                if (rd_enc(&q, rec_end, enc, cur_va(&c, q), 0, &begin) &&
                    rd_enc(&q, rec_end, enc & 0x0f, 0, 0, &range) && range > 0 &&
                    rn2_elf_is_exec(e, begin))
                    push_func(v, n, cap, begin, range);
            }
        }
        p = rec_end;
        (void)rec;
    }
}

static int cmp_func(const void *a, const void *b) {
    const rn2_func_t *x = a, *y = b;
    if (x->start != y->start)
        return x->start < y->start ? -1 : 1;
    return x->size < y->size ? 1 : x->size > y->size ? -1 : 0;
}

int rn2_elf_functions(const rn2_elf_t *e, rn2_func_t **out, uint32_t *nout) {
    rn2_func_t *v = NULL;
    uint32_t n = 0, cap = 0;

    /* .eh_frame via PT_GNU_EH_FRAME -> eh_frame_ptr. */
    if (e->eh_hdr_vaddr) {
        struct cursor c;
        if (cur_at(&c, e, e->eh_hdr_vaddr) && c.end - c.p >= 4 && c.p[0] == 1) {
            const uint8_t *q = c.p + 4;
            uint64_t ehf;
            if (rd_enc(&q, c.end, c.p[1], cur_va(&c, q), e->eh_hdr_vaddr, &ehf))
                eh_frame_funcs(e, ehf, &v, &n, &cap);
        }
    }

    /* Section headers: .eh_frame (if no hdr) and symbol tables. */
    const Elf64_Ehdr *h = (const Elf64_Ehdr *)e->data;
    if (h->e_shoff && h->e_shentsize == sizeof(Elf64_Shdr) &&
        h->e_shoff + (uint64_t)h->e_shnum * sizeof(Elf64_Shdr) <= e->size) {
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(e->data + h->e_shoff);
        const char *shstr = NULL;
        if (h->e_shstrndx < h->e_shnum && sh[h->e_shstrndx].sh_offset < e->size)
            shstr = (const char *)e->data + sh[h->e_shstrndx].sh_offset;
        for (int i = 0; i < h->e_shnum; i++) {
            if (!e->eh_hdr_vaddr && shstr && sh[i].sh_type == SHT_PROGBITS &&
                !strcmp(shstr + sh[i].sh_name, ".eh_frame"))
                eh_frame_funcs(e, sh[i].sh_addr, &v, &n, &cap);
            if (sh[i].sh_type != SHT_SYMTAB && sh[i].sh_type != SHT_DYNSYM)
                continue;
            if (sh[i].sh_link >= h->e_shnum)
                continue;
            const Elf64_Shdr *strs = &sh[sh[i].sh_link];
            if (sh[i].sh_offset + sh[i].sh_size > e->size || strs->sh_offset > e->size)
                continue;
            const Elf64_Sym *sym = (const Elf64_Sym *)(e->data + sh[i].sh_offset);
            size_t cnt = sh[i].sh_size / sizeof(Elf64_Sym);
            for (size_t k = 0; k < cnt; k++) {
                if (ELF64_ST_TYPE(sym[k].st_info) != STT_FUNC || !sym[k].st_size ||
                    sym[k].st_shndx == SHN_UNDEF || !rn2_elf_is_exec(e, sym[k].st_value))
                    continue;
                push_func(&v, &n, &cap, sym[k].st_value, sym[k].st_size);
            }
        }
    }

    if (n) {
        qsort(v, n, sizeof(*v), cmp_func);
        uint32_t w = 0; /* same start: keep the largest range */
        for (uint32_t i = 0; i < n; i++)
            if (!w || v[w - 1].start != v[i].start)
                v[w++] = v[i];
        n = w;
    }
    *out = v;
    *nout = n;
    return 0;
}
