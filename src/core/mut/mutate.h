/* Radon 2 — mutation primitives. */
#ifndef RN2_MUTATE_H
#define RN2_MUTATE_H

#include <stddef.h>
#include <stdint.h>

#include "core/mut/rng.h"

#define RN2_ARITH_MAX 35
#define RN2_MAX_TOKEN 128

typedef struct {
    uint8_t *data;
    uint32_t len;
} rn2_token_t;

typedef struct {
    rn2_token_t *tok;
    uint32_t n, cap;
} rn2_dict_t;

extern const int8_t rn2_interesting8[];
extern const int16_t rn2_interesting16[];
extern const int32_t rn2_interesting32[];
extern const uint32_t rn2_n_interesting8, rn2_n_interesting16, rn2_n_interesting32;

/* AFL-style dictionary file ("name=\"value\"", \xNN escapes) or a directory
 * whose files are tokens. Returns number of tokens added, -1 on error. */
int rn2_dict_load(rn2_dict_t *d, const char *path, char *err, size_t errcap);
void rn2_dict_add(rn2_dict_t *d, const uint8_t *data, uint32_t len);
void rn2_dict_free(rn2_dict_t *d);

/* Stacked random mutations (2..2^stack_pow ops) on buf[0..len) with
 * capacity cap. other/other_len (may be NULL) feed splice operations.
 * Returns the new length (>= 1). */
uint32_t rn2_havoc(rn2_rng_t *r, uint8_t *buf, uint32_t len, uint32_t cap, unsigned stack_pow,
                   const rn2_dict_t *d, const uint8_t *other, uint32_t other_len);

uint32_t rn2_choose_block_len(rn2_rng_t *r, uint32_t limit);

/* Redundancy filters for the deterministic stages. */
int rn2_could_be_bitflip(uint32_t xor_val);
int rn2_could_be_arith(uint32_t old_val, uint32_t new_val, uint8_t blen);
int rn2_could_be_interest(uint32_t old_val, uint32_t new_val, uint8_t blen, int check_le);

#endif
