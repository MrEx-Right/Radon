#ifndef RN2_RNG_H
#define RN2_RNG_H

#include <stdint.h>

typedef struct {
    uint64_t s[4];
} rn2_rng_t;

uint64_t rn2_rng_next(rn2_rng_t *st);              /* rng.S */
uint64_t rn2_rng_below(rn2_rng_t *st, uint64_t n); /* rng.S, [0, n) */

/* splitmix64 expansion of a 64-bit seed (0 = from getrandom()). */
uint64_t rn2_rng_seed(rn2_rng_t *st, uint64_t seed);

/* Portable reference used by the unit tests. */
uint64_t rn2_rng_next_ref(rn2_rng_t *st);

#endif
