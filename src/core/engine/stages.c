/*
 * Radon 2 — fuzzing one queue entry: trim, deterministic stages (optional),
 * havoc and splice.
 */
#include <stdlib.h>
#include <string.h>

#include "core/cov/bitmap.h"
#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/config.h"

#define STAGE(name, max)                                                                   \
    do {                                                                                   \
        f->stage = (name);                                                                 \
        f->stage_cur = 0;                                                                  \
        f->stage_max = (max);                                                              \
    } while (0)

/* ------------------------------------------------------------------ trim */

/* Remove chunks that do not change the entry's trace checksum. */
static uint32_t trim(rn2_t *f, rn2_entry_t *e, uint8_t *buf, uint32_t len) {
    e->trim_done = 1;
    if (f->binary_mode || len < 5)
        return len;
    uint32_t remove = RN2_MAX(rn2_next_pow2(len) / 16, 4u);
    uint32_t min_remove = RN2_MAX(rn2_next_pow2(len) / 1024, 4u);
    int changed = 0;
    STAGE("trim", 0);

    while (remove >= min_remove && !f->stop) {
        uint32_t pos = remove;
        while (pos < len && !f->stop) {
            uint32_t cut = RN2_MIN(remove, len - pos);
            uint32_t nlen = len - cut;
            memcpy(f->aux_buf, buf, pos);
            memcpy(f->aux_buf + pos, buf + pos + cut, len - pos - cut);
            rn2_fault_t fault = rn2_target_run(&f->t, f->aux_buf, nlen, f->timeout_ms);
            f->stage_cur++;
            if (fault != RN2_FAULT_NONE)
                goto out;
            rn2_classify(f->t.map, f->map_size);
            if (rn2_hash_map(f->t.map, f->map_size) == e->cksum) {
                memcpy(buf, f->aux_buf, nlen);
                len = nlen;
                changed = 1;
            } else {
                pos += remove;
            }
            rn2_tick(f);
        }
        remove >>= 1;
    }
out:
    if (changed) {
        if (rn2_write_file(e->path, buf, len) < 0)
            rn2_pdie("cannot rewrite %s", e->path);
        e->len = len;
        /* Refresh the trace so the favored set sees the smaller entry. */
        if (rn2_target_run(&f->t, buf, len, f->timeout_ms) == RN2_FAULT_NONE) {
            rn2_classify(f->t.map, f->map_size);
            rn2_update_bitmap_score(f, e);
        }
    }
    return len;
}

/* -------------------------------------------------------- deterministic */

#define FLIP(b, n) ((b)[(n) >> 3] ^= (uint8_t)(128u >> ((n) & 7)))
#define RUN(buf, len, op)                                                                  \
    do {                                                                                   \
        if (rn2_common_fuzz(f, (buf), (len), (op)))                                        \
            goto abort;                                                                    \
    } while (0)

static int deterministic(rn2_t *f, rn2_entry_t *e, uint8_t *b, uint32_t len) {
    uint8_t *eff = rn2_alloc(len);
    uint64_t bits = (uint64_t)len * 8;

    STAGE("bitflip 1/1", bits);
    for (uint64_t i = 0; i < bits; i++) {
        FLIP(b, i);
        RUN(b, len, "flip1");
        FLIP(b, i);
    }
    STAGE("bitflip 2/1", bits - 1);
    for (uint64_t i = 0; i + 1 < bits; i++) {
        FLIP(b, i); FLIP(b, i + 1);
        RUN(b, len, "flip2");
        FLIP(b, i); FLIP(b, i + 1);
    }
    STAGE("bitflip 4/1", bits - 3);
    for (uint64_t i = 0; i + 3 < bits; i++) {
        FLIP(b, i); FLIP(b, i + 1); FLIP(b, i + 2); FLIP(b, i + 3);
        RUN(b, len, "flip4");
        FLIP(b, i); FLIP(b, i + 1); FLIP(b, i + 2); FLIP(b, i + 3);
    }

    /* Byte flips also build the effector map: bytes whose inversion does
     * not change the path are skipped by the costlier stages below. */
    STAGE("bitflip 8/8", len);
    uint32_t eff_cnt = 0;
    for (uint32_t i = 0; i < len; i++) {
        b[i] ^= 0xff;
        RUN(b, len, "flip8");
        if (f->binary_mode || f->last_fault != RN2_FAULT_NONE || f->last_cksum != e->cksum) {
            eff[i] = 1;
            eff_cnt++;
        }
        b[i] ^= 0xff;
    }
    if (len < 128 || eff_cnt * 10 > len * 9)
        memset(eff, 1, len);

    STAGE("bitflip 16/8", len - 1);
    for (uint32_t i = 0; i + 1 < len; i++) {
        if (!eff[i] && !eff[i + 1])
            continue;
        *(uint16_t *)(b + i) ^= 0xffff;
        RUN(b, len, "flip16");
        *(uint16_t *)(b + i) ^= 0xffff;
    }
    STAGE("bitflip 32/8", len - 3);
    for (uint32_t i = 0; i + 3 < len; i++) {
        if (!eff[i] && !eff[i + 1] && !eff[i + 2] && !eff[i + 3])
            continue;
        *(uint32_t *)(b + i) ^= 0xffffffffu;
        RUN(b, len, "flip32");
        *(uint32_t *)(b + i) ^= 0xffffffffu;
    }

    STAGE("arith 8/8", (uint64_t)len * 2 * RN2_ARITH_MAX);
    for (uint32_t i = 0; i < len; i++) {
        if (!eff[i])
            continue;
        uint8_t o = b[i];
        for (uint32_t j = 1; j <= RN2_ARITH_MAX; j++) {
            uint8_t v = (uint8_t)(o + j);
            if (!rn2_could_be_bitflip(o ^ v)) { b[i] = v; RUN(b, len, "arith8"); }
            v = (uint8_t)(o - j);
            if (!rn2_could_be_bitflip(o ^ v)) { b[i] = v; RUN(b, len, "arith8"); }
            b[i] = o;
        }
    }
    STAGE("arith 16/8", (uint64_t)len * 4 * RN2_ARITH_MAX);
    for (uint32_t i = 0; i + 1 < len; i++) {
        if (!eff[i] && !eff[i + 1])
            continue;
        uint16_t o;
        memcpy(&o, b + i, 2);
        for (uint32_t j = 1; j <= RN2_ARITH_MAX; j++) {
            uint16_t cand[4] = {(uint16_t)(o + j), (uint16_t)(o - j),
                                __builtin_bswap16((uint16_t)(__builtin_bswap16(o) + j)),
                                __builtin_bswap16((uint16_t)(__builtin_bswap16(o) - j))};
            for (int k = 0; k < 4; k++) {
                uint16_t v = cand[k];
                uint16_t x = o ^ v;
                /* Only carries into the other byte are new compared to arith8. */
                if (!(x & 0x00ff) || !(x & 0xff00) || rn2_could_be_bitflip(x))
                    continue;
                memcpy(b + i, &v, 2);
                RUN(b, len, "arith16");
                memcpy(b + i, &o, 2);
            }
        }
    }
    STAGE("arith 32/8", (uint64_t)len * 4 * RN2_ARITH_MAX);
    for (uint32_t i = 0; i + 3 < len; i++) {
        if (!eff[i] && !eff[i + 1] && !eff[i + 2] && !eff[i + 3])
            continue;
        uint32_t o;
        memcpy(&o, b + i, 4);
        for (uint32_t j = 1; j <= RN2_ARITH_MAX; j++) {
            uint32_t cand[4] = {o + j, o - j, __builtin_bswap32(__builtin_bswap32(o) + j),
                                __builtin_bswap32(__builtin_bswap32(o) - j)};
            for (int k = 0; k < 4; k++) {
                uint32_t v = cand[k], x = o ^ v;
                if (!(x & 0xffff0000u) || !(x & 0x0000ffffu) || rn2_could_be_bitflip(x))
                    continue;
                memcpy(b + i, &v, 4);
                RUN(b, len, "arith32");
                memcpy(b + i, &o, 4);
            }
        }
    }

    STAGE("interest 8/8", (uint64_t)len * rn2_n_interesting8);
    for (uint32_t i = 0; i < len; i++) {
        if (!eff[i])
            continue;
        uint8_t o = b[i];
        for (uint32_t j = 0; j < rn2_n_interesting8; j++) {
            uint8_t v = (uint8_t)rn2_interesting8[j];
            if (rn2_could_be_bitflip(o ^ v) || rn2_could_be_arith(o, v, 1))
                continue;
            b[i] = v;
            RUN(b, len, "int8");
            b[i] = o;
        }
    }
    STAGE("interest 16/8", (uint64_t)len * 2 * rn2_n_interesting16);
    for (uint32_t i = 0; i + 1 < len; i++) {
        if (!eff[i] && !eff[i + 1])
            continue;
        uint16_t o;
        memcpy(&o, b + i, 2);
        for (uint32_t j = 0; j < rn2_n_interesting16; j++) {
            uint16_t vs[2] = {(uint16_t)rn2_interesting16[j],
                              __builtin_bswap16((uint16_t)rn2_interesting16[j])};
            for (int k = 0; k < 2; k++) {
                uint16_t v = vs[k];
                if (k && vs[0] == vs[1])
                    continue;
                if (rn2_could_be_bitflip(o ^ v) || rn2_could_be_arith(o, v, 2) ||
                    rn2_could_be_interest(o, v, 2, k == 1))
                    continue;
                memcpy(b + i, &v, 2);
                RUN(b, len, "int16");
                memcpy(b + i, &o, 2);
            }
        }
    }
    STAGE("interest 32/8", (uint64_t)len * 2 * rn2_n_interesting32);
    for (uint32_t i = 0; i + 3 < len; i++) {
        if (!eff[i] && !eff[i + 1] && !eff[i + 2] && !eff[i + 3])
            continue;
        uint32_t o;
        memcpy(&o, b + i, 4);
        for (uint32_t j = 0; j < rn2_n_interesting32; j++) {
            uint32_t vs[2] = {(uint32_t)rn2_interesting32[j],
                              __builtin_bswap32((uint32_t)rn2_interesting32[j])};
            for (int k = 0; k < 2; k++) {
                uint32_t v = vs[k];
                if (k && vs[0] == vs[1])
                    continue;
                if (rn2_could_be_bitflip(o ^ v) || rn2_could_be_arith(o, v, 4) ||
                    rn2_could_be_interest(o, v, 4, k == 1))
                    continue;
                memcpy(b + i, &v, 4);
                RUN(b, len, "int32");
                memcpy(b + i, &o, 4);
            }
        }
    }

    if (f->dict.n) {
        uint32_t ntok = f->dict.n;
        STAGE("dict overwrite", (uint64_t)len * ntok);
        for (uint32_t i = 0; i < len; i++) {
            for (uint32_t j = 0; j < ntok; j++) {
                const rn2_token_t *t = &f->dict.tok[ntok > 256 ? rn2_r(f, ntok) : j];
                if (t->len > len - i || !memcmp(b + i, t->data, t->len))
                    continue;
                memcpy(f->aux_buf, b, len);
                memcpy(f->aux_buf + i, t->data, t->len);
                RUN(f->aux_buf, len, "dict_o");
                if (ntok > 256 && j >= 255)
                    break;
            }
        }
        STAGE("dict insert", (uint64_t)(len + 1) * ntok);
        for (uint32_t i = 0; i <= len; i++) {
            for (uint32_t j = 0; j < ntok; j++) {
                const rn2_token_t *t = &f->dict.tok[ntok > 256 ? rn2_r(f, ntok) : j];
                if (len + t->len > RN2_MAX_INPUT)
                    continue;
                memcpy(f->aux_buf, b, i);
                memcpy(f->aux_buf + i, t->data, t->len);
                memcpy(f->aux_buf + i + t->len, b + i, len - i);
                RUN(f->aux_buf, len + t->len, "dict_i");
                if (ntok > 256 && j >= 255)
                    break;
            }
        }
    }

    free(eff);
    e->passed_det = 1;
    return 0;
abort:
    free(eff);
    return 1;
}

/* ---------------------------------------------------- havoc & splice */

/* Load a random other entry into aux_buf for splicing; returns its length. */
static uint32_t pick_partner(rn2_t *f, rn2_entry_t *self) {
    if (f->qn < 2)
        return 0;
    for (int tries = 0; tries < 8; tries++) {
        rn2_entry_t *o = f->q[rn2_r(f, f->qn)];
        if (o == self || o->cal_failed || o->len < 2)
            continue;
        if (rn2_entry_load(o, f->aux_buf))
            return o->len;
    }
    return 0;
}

static int havoc(rn2_t *f, uint8_t *base, uint32_t len, uint64_t stage_max, const char *name,
                 const uint8_t *other, uint32_t other_len, double *perf) {
    STAGE(name, stage_max);
    uint32_t queued = f->qn;
    /* Up to 2^7 stacked mutations, but fewer on tiny inputs, where a big
     * stack mostly destroys the bytes that got the input this far. */
    unsigned stack_pow = 2;
    while (stack_pow < 7 && (1u << stack_pow) < len * 2)
        stack_pow++;
    for (f->stage_cur = 0; f->stage_cur < f->stage_max;) {
        memcpy(f->out_buf, base, len);
        uint32_t nlen = rn2_havoc(&f->rng, f->out_buf, len, RN2_MAX_INPUT, stack_pow, &f->dict,
                                  other, other_len);
        if (rn2_common_fuzz(f, f->out_buf, nlen, name))
            return 1;
        if (f->qn != queued) {
            /* Productive entry: keep going for longer. */
            if (*perf <= RN2_HAVOC_MAX_MULT * 100) {
                f->stage_max *= 2;
                *perf *= 2;
            }
            queued = f->qn;
        }
    }
    return 0;
}

void rn2_fuzz_one(rn2_t *f, rn2_entry_t *e) {
    uint8_t *buf = f->in_buf;
    if (!rn2_entry_load(e, buf) || !e->len) {
        e->cal_failed = 1;
        return;
    }
    uint32_t len = e->len;
    f->cur_id = e->id;
    f->cur_depth = e->depth;

    if (!e->trim_done)
        len = trim(f, e, buf, len);
    if (f->stop)
        return;

    double perf = rn2_calc_score(f, e);

    if (f->det && !e->passed_det && !e->was_fuzzed) {
        if (deterministic(f, e, buf, len))
            goto done;
    }

    uint64_t base = (!e->was_fuzzed && !f->det) ? RN2_HAVOC_CYCLES_INIT : RN2_HAVOC_CYCLES;
    uint64_t smax = (uint64_t)(base * perf / 100);
    if (smax < RN2_HAVOC_MIN)
        smax = RN2_HAVOC_MIN;
    uint32_t plen = pick_partner(f, e);
    if (havoc(f, buf, len, smax, "havoc", plen ? f->aux_buf : NULL, plen, &perf))
        goto done;

    /* Splice: graft the tail of another entry onto this one, then havoc. */
    for (int s = 0; f->use_splicing && s < RN2_SPLICE_CYCLES && f->qn > 1 && !f->stop; s++) {
        uint32_t olen = pick_partner(f, e);
        if (olen < 2)
            continue;
        uint32_t m = RN2_MIN(len, olen);
        int32_t first = -1, last = -1;
        for (uint32_t i = 0; i < m; i++)
            if (buf[i] != f->aux_buf[i]) {
                if (first < 0)
                    first = (int32_t)i;
                last = (int32_t)i;
            }
        if (first < 0 || last < 2 || first == last)
            continue;
        uint32_t split = (uint32_t)first + rn2_r(f, (uint32_t)(last - first));
        uint8_t *spliced = rn2_alloc(olen);
        memcpy(spliced, buf, split);
        memcpy(spliced + split, f->aux_buf + split, olen - split);
        uint64_t sm = (uint64_t)(RN2_SPLICE_HAVOC * perf / 100);
        if (sm < RN2_HAVOC_MIN)
            sm = RN2_HAVOC_MIN;
        int stop = havoc(f, spliced, olen, sm, "splice", NULL, 0, &perf);
        free(spliced);
        if (stop)
            break;
    }

done:
    if (!e->was_fuzzed) {
        e->was_fuzzed = 1;
        if (f->pending_not_fuzzed)
            f->pending_not_fuzzed--;
        if (e->favored && f->pending_favored)
            f->pending_favored--;
    }
    e->fuzz_level++;
}
