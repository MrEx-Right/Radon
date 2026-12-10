#include "core/cov/bitmap.h"

#include <stdlib.h>
#include <string.h>

size_t rn2_avx2_next_nonzero(const uint8_t *p, size_t off, size_t size);
size_t rn2_avx2_next_overlap(const uint8_t *a, const uint8_t *b, size_t off, size_t size);
uint64_t rn2_avx2_count_nonzero(const uint8_t *p, size_t size);
uint64_t rn2_avx2_count_non_ff(const uint8_t *p, size_t size);
uint32_t rn2_avx2_hash(const uint8_t *p, size_t size);
int rn2_cpu_has_avx2(void);

static int use_avx2;
static uint8_t lut8[256];
static uint16_t lut16[65536];
static uint32_t crc_tab[256];

/* ---- scalar building blocks ---- */

static int chunk_zero(const uint8_t *p) {
    const uint64_t *q = (const uint64_t *)p;
    return !(q[0] | q[1] | q[2] | q[3]);
}

static size_t next_nonzero_ref(const uint8_t *p, size_t off, size_t size) {
    for (; off < size; off += 32)
        if (!chunk_zero(p + off))
            return off;
    return size;
}

static size_t next_overlap_ref(const uint8_t *a, const uint8_t *b, size_t off, size_t size) {
    for (; off < size; off += 32) {
        const uint64_t *x = (const uint64_t *)(a + off), *y = (const uint64_t *)(b + off);
        if ((x[0] & y[0]) | (x[1] & y[1]) | (x[2] & y[2]) | (x[3] & y[3]))
            return off;
    }
    return size;
}

static uint32_t crc32c_u64(uint32_t crc, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        crc = crc_tab[(crc ^ (uint8_t)v) & 0xff] ^ (crc >> 8);
        v >>= 8;
    }
    return crc;
}

/* ---- dispatch ---- */

size_t rn2_next_nonzero(const uint8_t *map, size_t off, size_t size) {
    return use_avx2 ? rn2_avx2_next_nonzero(map, off, size) : next_nonzero_ref(map, off, size);
}

static size_t next_overlap(const uint8_t *a, const uint8_t *b, size_t off, size_t size) {
    return use_avx2 ? rn2_avx2_next_overlap(a, b, off, size) : next_overlap_ref(a, b, off, size);
}

void rn2_bitmap_init(void) {
    static int done;
    if (done)
        return;
    done = 1;
    for (int i = 0; i < 256; i++) {
        uint8_t b;
        if (i == 0) b = 0;
        else if (i == 1) b = 1;
        else if (i == 2) b = 2;
        else if (i == 3) b = 4;
        else if (i <= 7) b = 8;
        else if (i <= 15) b = 16;
        else if (i <= 31) b = 32;
        else if (i <= 127) b = 64;
        else b = 128;
        lut8[i] = b;
    }
    for (int i = 0; i < 65536; i++)
        lut16[i] = (uint16_t)(lut8[i & 0xff] | (lut8[i >> 8] << 8));
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1)));
        crc_tab[i] = c;
    }
    const char *no = getenv("RN2_NO_AVX2");
    use_avx2 = !(no && *no && *no != '0') && rn2_cpu_has_avx2();
}

int rn2_bitmap_uses_avx2(void) { return use_avx2; }

void rn2_classify(uint8_t *map, size_t size) {
    size_t off = 0;
    while ((off = rn2_next_nonzero(map, off, size)) < size) {
        uint16_t *w = (uint16_t *)(map + off);
        for (int i = 0; i < 16; i++)
            if (w[i])
                w[i] = lut16[w[i]];
        off += 32;
    }
}

void rn2_classify_ref(uint8_t *map, size_t size) {
    for (size_t i = 0; i < size; i++)
        map[i] = lut8[map[i]];
}

int rn2_has_new_bits(uint8_t *virgin, const uint8_t *trace, size_t size) {
    int ret = 0;
    size_t off = 0;
    while ((off = next_overlap(trace, virgin, off, size)) < size) {
        for (size_t j = off; j < off + 32; j++) {
            uint8_t t = trace[j];
            if (t & virgin[j]) {
                if (virgin[j] == 0xff)
                    ret = 2;
                else if (!ret)
                    ret = 1;
                virgin[j] &= (uint8_t)~t;
            }
        }
        off += 32;
    }
    return ret;
}

int rn2_has_new_bits_ref(uint8_t *virgin, const uint8_t *trace, size_t size) {
    int ret = 0;
    for (size_t j = 0; j < size; j++) {
        uint8_t t = trace[j];
        if (t & virgin[j]) {
            if (virgin[j] == 0xff)
                ret = 2;
            else if (!ret)
                ret = 1;
            virgin[j] &= (uint8_t)~t;
        }
    }
    return ret;
}

uint32_t rn2_count_bytes(const uint8_t *map, size_t size) {
    if (use_avx2)
        return (uint32_t)rn2_avx2_count_nonzero(map, size);
    return rn2_count_bytes_ref(map, size);
}

uint32_t rn2_count_bytes_ref(const uint8_t *map, size_t size) {
    uint32_t n = 0;
    for (size_t i = 0; i < size; i++)
        n += map[i] != 0;
    return n;
}

uint32_t rn2_count_non_ff(const uint8_t *virgin, size_t size) {
    if (use_avx2)
        return (uint32_t)rn2_avx2_count_non_ff(virgin, size);
    return rn2_count_non_ff_ref(virgin, size);
}

uint32_t rn2_count_non_ff_ref(const uint8_t *virgin, size_t size) {
    uint32_t n = 0;
    for (size_t i = 0; i < size; i++)
        n += virgin[i] != 0xff;
    return n;
}

uint32_t rn2_hash_map(const uint8_t *map, size_t size) {
    if (use_avx2)
        return rn2_avx2_hash(map, size);
    return rn2_hash_map_ref(map, size);
}

uint32_t rn2_hash_map_ref(const uint8_t *map, size_t size) {
    uint32_t crc = 0xffffffffu;
    for (size_t off = 0; off < size; off += 32) {
        if (chunk_zero(map + off))
            continue;
        const uint64_t *q = (const uint64_t *)(map + off);
        crc = crc32c_u64(crc, off);
        for (int i = 0; i < 4; i++)
            crc = crc32c_u64(crc, q[i]);
    }
    return ~crc;
}

void rn2_simplify(uint8_t *map, size_t size) {
    /* Zero chunks become all 0x01 without touching them byte by byte. */
    for (size_t off = 0; off < size; off += 32) {
        uint64_t *q = (uint64_t *)(map + off);
        if (!(q[0] | q[1] | q[2] | q[3])) {
            q[0] = q[1] = q[2] = q[3] = 0x0101010101010101ull;
            continue;
        }
        for (size_t j = off; j < off + 32; j++)
            map[j] = map[j] ? 128 : 1;
    }
}

void rn2_minimize(uint8_t *bits, const uint8_t *map, size_t size) {
    memset(bits, 0, size >> 3);
    size_t off = 0;
    while ((off = rn2_next_nonzero(map, off, size)) < size) {
        for (size_t j = off; j < off + 32; j++)
            if (map[j])
                bits[j >> 3] |= (uint8_t)(1u << (j & 7));
        off += 32;
    }
}
