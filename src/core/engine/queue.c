/*
 * Radon 2 — corpus queue: entries, calibration, favored set, power schedule.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/cov/bitmap.h"
#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/config.h"

rn2_entry_t *rn2_queue_add(rn2_t *f, const uint8_t *buf, uint32_t len, const char *name_tail,
                           const char *existing_path) {
    rn2_entry_t *e = rn2_alloc(sizeof(*e));
    e->id = f->next_id++;
    e->len = len;
    e->parent = f->cur_id;
    e->depth = f->cur_depth + 1;
    e->found_ms = rn2_now_ms();
    if (existing_path) {
        e->path = rn2_strdup(existing_path);
    } else {
        e->path = rn2_fmt("%s/queue/id_%06u,%s", f->out, e->id, name_tail);
        if (rn2_write_file(e->path, buf, len) < 0)
            rn2_pdie("cannot write %s", e->path);
    }
    if (f->qn == f->qcap) {
        f->qcap = f->qcap ? f->qcap * 2 : 256;
        f->q = rn2_realloc(f->q, f->qcap * sizeof(*f->q));
    }
    f->q[f->qn++] = e;
    f->pending_not_fuzzed++;
    if (e->depth > f->max_depth)
        f->max_depth = e->depth;
    f->last_path_ms = e->found_ms;
    return e;
}

uint8_t *rn2_entry_load(rn2_entry_t *e, uint8_t *buf) {
    int fd = open(e->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    uint32_t got = 0;
    while (got < RN2_MAX_INPUT) {
        ssize_t r = read(fd, buf + got, RN2_MAX_INPUT - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (uint32_t)r;
    }
    close(fd);
    e->len = got;
    return buf;
}

/*
 * Run an entry several times: measure speed, record its trace, and find
 * edges whose hit counts vary between identical runs (instability).
 * Binary mode runs once: one-shot traps only ever report a block the first
 * time, so the trace that discovered the entry (already in first_trace when
 * have_trace) is authoritative.
 */
static rn2_fault_t calibrate_impl(rn2_t *f, rn2_entry_t *e, const uint8_t *buf, uint32_t len,
                                  int have_trace) {
    uint32_t runs = f->binary_mode ? 1 : RN2_CAL_CYCLES;
    uint32_t timeout = f->timeout_ms;
    uint32_t first_cksum = 0;
    int have_first = 0;
    rn2_fault_t fault = RN2_FAULT_NONE;
    const char *old_stage = f->stage;
    f->stage = "calibration";

    uint64_t t0 = rn2_now_us();
    uint32_t done = 0;
    for (; done < runs; done++) {
        fault = rn2_target_run(&f->t, buf, len, timeout);
        if (fault != RN2_FAULT_NONE || f->stop)
            break;
        uint8_t *map = f->t.map;
        if (f->binary_mode) {
            if (!have_trace)
                memcpy(f->first_trace, map, f->map_size);
            rn2_has_new_bits(f->virgin, f->first_trace, f->map_size);
            first_cksum = rn2_hash_map(f->first_trace, f->map_size);
            have_first = 1;
            continue;
        }
        rn2_classify(map, f->map_size);
        uint32_t ck = rn2_hash_map(map, f->map_size);
        if (!have_first) {
            have_first = 1;
            first_cksum = ck;
            memcpy(f->first_trace, map, f->map_size);
            rn2_has_new_bits(f->virgin, map, f->map_size);
        } else if (ck != first_cksum) {
            for (uint32_t j = 0; j < f->map_size; j++)
                if (f->first_trace[j] != map[j] && !f->var_bytes[j]) {
                    f->var_bytes[j] = 1;
                    f->var_count++;
                }
            e->var_behavior = 1;
            if (runs < RN2_CAL_CYCLES_LONG)
                runs = RN2_CAL_CYCLES_LONG;
            rn2_has_new_bits(f->virgin, map, f->map_size);
        }
    }
    uint64_t elapsed = rn2_now_us() - t0;
    f->stage = old_stage;

    if (!done) {
        e->cal_failed = 1;
        return fault == RN2_FAULT_NONE ? RN2_FAULT_ERROR : fault;
    }
    e->exec_us = elapsed / done;
    e->bitmap_size = rn2_count_bytes(f->first_trace, f->map_size);
    e->cksum = first_cksum;
    e->handicap = f->queue_cycle ? (uint32_t)f->queue_cycle - 1 : 0;
    e->cal_failed = 0;
    f->total_cal_us += elapsed;
    f->total_cal_cycles += done;
    f->total_bitmap_size += e->bitmap_size;
    f->total_bitmap_entries++;
    /* Leave the entry's trace in the map for update_bitmap_score(). */
    memcpy(f->t.map, f->first_trace, f->map_size);
    return RN2_FAULT_NONE;
}

rn2_fault_t rn2_calibrate(rn2_t *f, rn2_entry_t *e, const uint8_t *buf, uint32_t len,
                          int have_trace) {
    return calibrate_impl(f, e, buf, len, have_trace);
}

/* For every edge, remember the cheapest entry (exec time x size) hitting it. */
void rn2_update_bitmap_score(rn2_t *f, rn2_entry_t *e) {
    const uint8_t *map = f->t.map;
    uint64_t fav = e->exec_us * e->len;
    size_t off = 0;
    while ((off = rn2_next_nonzero(map, off, f->map_size)) < f->map_size) {
        for (size_t i = off; i < off + 32; i++) {
            if (!map[i])
                continue;
            rn2_entry_t *old = f->top_rated[i];
            if (old) {
                if (fav > old->exec_us * old->len)
                    continue;
                if (old == e)
                    continue;
                if (--old->tc_ref == 0) {
                    free(old->trace_mini);
                    old->trace_mini = NULL;
                }
            }
            f->top_rated[i] = e;
            e->tc_ref++;
            if (!e->trace_mini) {
                e->trace_mini = rn2_alloc(f->map_size >> 3);
                rn2_minimize(e->trace_mini, map, f->map_size);
            }
            f->score_changed = 1;
        }
        off += 32;
    }
}

/* Greedy minimal set of entries that together cover every edge seen. */
void rn2_cull_queue(rn2_t *f) {
    if (!f->score_changed)
        return;
    f->score_changed = 0;
    uint32_t nbits = f->map_size >> 3;
    uint8_t *todo = rn2_alloc(nbits);
    memset(todo, 0xff, nbits);
    f->queued_favored = 0;
    f->pending_favored = 0;
    for (uint32_t i = 0; i < f->qn; i++)
        f->q[i]->favored = 0;
    for (uint32_t i = 0; i < f->map_size; i++) {
        rn2_entry_t *e = f->top_rated[i];
        if (!e || !(todo[i >> 3] & (1u << (i & 7))) || !e->trace_mini)
            continue;
        for (uint32_t j = 0; j < nbits; j++)
            todo[j] &= (uint8_t)~e->trace_mini[j];
        if (!e->favored) {
            e->favored = 1;
            f->queued_favored++;
            if (!e->was_fuzzed)
                f->pending_favored++;
        }
    }
    for (uint32_t i = 0; i < f->qn; i++)
        f->q[i]->redundant = !f->q[i]->favored;
    free(todo);
}

/* Energy for an entry: faster, broader, newer and rarer paths get more. */
double rn2_calc_score(rn2_t *f, rn2_entry_t *e) {
    double avg_us = f->total_cal_cycles ? (double)f->total_cal_us / f->total_cal_cycles : 1;
    double avg_bm = f->total_bitmap_entries ? (double)f->total_bitmap_size / f->total_bitmap_entries : 1;
    double perf = 100, us = (double)e->exec_us, bm = e->bitmap_size;

    if (us * 0.1 > avg_us) perf = 10;
    else if (us * 0.25 > avg_us) perf = 25;
    else if (us * 0.5 > avg_us) perf = 50;
    else if (us * 0.75 > avg_us) perf = 75;
    else if (us * 4 < avg_us) perf = 300;
    else if (us * 3 < avg_us) perf = 200;
    else if (us * 2 < avg_us) perf = 150;

    if (bm * 0.3 > avg_bm) perf *= 3;
    else if (bm * 0.5 > avg_bm) perf *= 2;
    else if (bm * 0.75 > avg_bm) perf *= 1.5;
    else if (bm * 3 < avg_bm) perf *= 0.25;
    else if (bm * 2 < avg_bm) perf *= 0.5;
    else if (bm * 1.5 < avg_bm) perf *= 0.75;

    if (e->handicap >= 4) {
        perf *= 4;
        e->handicap -= 4;
    } else if (e->handicap) {
        perf *= 2;
        e->handicap--;
    }

    if (e->depth >= 4) {
        if (e->depth <= 7) perf *= 2;
        else if (e->depth <= 13) perf *= 3;
        else if (e->depth <= 25) perf *= 4;
        else perf *= 5;
    }

    if (f->schedule == RN2_SCHED_FAST && !f->binary_mode) {
        uint32_t hits = f->n_fuzz[e->cksum % RN2_N_FUZZ_SIZE];
        if (!hits)
            hits = 1;
        double factor;
        if (e->fuzz_level < 16)
            factor = (double)(1u << e->fuzz_level) / hits;
        else
            factor = 32.0 / rn2_next_pow2(hits);
        if (factor > 32)
            factor = 32;
        if (e->favored)
            factor *= 1.15;
        perf *= factor;
    }

    if (perf > RN2_HAVOC_MAX_MULT * 100)
        perf = RN2_HAVOC_MAX_MULT * 100;
    return perf;
}
