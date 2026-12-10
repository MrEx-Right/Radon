/*
 * Radon 2 — coverage map operations.
 * Every map size passed here must be a multiple of RN2_MAP_ALIGN.
 */
#ifndef RN2_BITMAP_H
#define RN2_BITMAP_H

#include <stddef.h>
#include <stdint.h>

#define RN2_MAP_ALIGN 128u

static inline uint32_t rn2_map_round(uint32_t n) {
    if (n < RN2_MAP_ALIGN)
        n = RN2_MAP_ALIGN;
    return (n + RN2_MAP_ALIGN - 1) & ~(RN2_MAP_ALIGN - 1);
}

/* Select AVX2 kernels when available (RN2_NO_AVX2=1 forces scalar). */
void rn2_bitmap_init(void);
int rn2_bitmap_uses_avx2(void);

/* Hit counts -> AFL-compatible buckets (1,2,3,4-7,8-15,16-31,32-127,128+). */
void rn2_classify(uint8_t *map, size_t size);

/* 0: nothing new, 1: new hit-count bucket, 2: brand new edge.
 * Clears the newly seen bits in virgin. Trace must be classified. */
int rn2_has_new_bits(uint8_t *virgin, const uint8_t *trace, size_t size);

/* Number of non-zero bytes (edges hit). */
uint32_t rn2_count_bytes(const uint8_t *map, size_t size);
/* Number of bytes != 0xff in a virgin map (edges ever seen). */
uint32_t rn2_count_non_ff(const uint8_t *virgin, size_t size);
/* Position-keyed CRC32C of the non-zero parts of the map. */
uint32_t rn2_hash_map(const uint8_t *map, size_t size);
/* Hit/not-hit view used to de-duplicate crashes and hangs. */
void rn2_simplify(uint8_t *map, size_t size);
/* Bitset (size/8 bytes) of edges hit, for favored-set computation. */
void rn2_minimize(uint8_t *bits, const uint8_t *map, size_t size);
/* First non-zero 32-byte chunk >= off, or size. */
size_t rn2_next_nonzero(const uint8_t *map, size_t off, size_t size);

/* Scalar reference implementations (unit tests compare against these). */
void rn2_classify_ref(uint8_t *map, size_t size);
int rn2_has_new_bits_ref(uint8_t *virgin, const uint8_t *trace, size_t size);
uint32_t rn2_count_bytes_ref(const uint8_t *map, size_t size);
uint32_t rn2_count_non_ff_ref(const uint8_t *virgin, size_t size);
uint32_t rn2_hash_map_ref(const uint8_t *map, size_t size);

#endif
