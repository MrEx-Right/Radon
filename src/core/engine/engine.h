/*
 * Radon 2 — fuzzing engine state.
 */
#ifndef RN2_ENGINE_H
#define RN2_ENGINE_H

#include <signal.h>
#include <stdint.h>

#include "bin/cfg.h"
#include "core/exec/exec.h"
#include "core/mut/mutate.h"
#include "core/mut/rng.h"

#define RN2_HAVOC_CYCLES 256
#define RN2_HAVOC_CYCLES_INIT 1024
#define RN2_HAVOC_MIN 16
#define RN2_HAVOC_MAX_MULT 16
#define RN2_SPLICE_CYCLES 15
#define RN2_SPLICE_HAVOC 32
#define RN2_CAL_CYCLES 8
#define RN2_CAL_CYCLES_LONG 40
#define RN2_N_FUZZ_SIZE (1u << 21)
#define RN2_UI_MS 250
#define RN2_STATS_MS 5000
#define RN2_SYNC_MS 30000
#define RN2_TIMEOUT_MIN_MS 20
#define RN2_TIMEOUT_MAX_MS 1000
#define RN2_DRY_TIMEOUT_MS 5000

typedef enum { RN2_SCHED_FAST = 0, RN2_SCHED_EXPLORE } rn2_sched_t;

typedef struct rn2_entry {
    char *path;
    uint32_t id, len;
    uint32_t parent, depth;
    uint64_t exec_us;
    uint32_t bitmap_size;
    uint32_t cksum;
    uint32_t handicap;
    uint32_t fuzz_level;
    uint32_t tc_ref;
    uint8_t *trace_mini;
    uint8_t favored, was_fuzzed, passed_det, trim_done, cal_failed, var_behavior, has_new_cov,
        redundant;
    uint64_t found_ms;
} rn2_entry_t;

/* Per-worker numbers published for the -j supervisor (shared mapping). */
typedef struct {
    volatile uint64_t execs, paths, crashes, hangs, total_crashes, total_tmouts;
    volatile uint64_t cycles, edges, last_path_ms, last_crash_ms, last_hang_ms, start_ms;
    volatile uint32_t favored, pending, pending_fav, stability_x100, max_depth;
    volatile uint32_t alive, pid, map_size;
    volatile double eps;
    char stage[24];
    char name[16];
} rn2_worker_stats_t;

typedef struct rn2 {
    /* ---- configuration ---- */
    char *in_dir;     /* NULL with -i - (resume) */
    char *out_root;   /* -o */
    char *name;       /* instance directory name under out_root */
    char *out;        /* out_root/name */
    int resume;
    int is_main;      /* -M / worker 0: runs deterministic stages */
    int det;          /* deterministic stages enabled */
    int ui;           /* full-screen TUI */
    int quiet;        /* -q: periodic log lines instead of TUI */
    int binary_mode;
    uint32_t timeout_ms;
    int timeout_given;
    uint32_t hang_timeout_ms;
    rn2_sched_t schedule;
    uint64_t seed;
    uint64_t max_time_ms, max_execs;
    int exit_on_crash;
    char *target_desc;
    int sync_enabled;

    /* ---- target ---- */
    rn2_target_t t;
    rn2_blocks_t blocks;
    uint32_t map_size;

    /* ---- coverage state ---- */
    uint8_t *virgin, *virgin_tmout, *virgin_crash;
    uint8_t *var_bytes;
    uint8_t *first_trace;
    rn2_entry_t **top_rated;
    int score_changed;
    uint32_t *n_fuzz;

    /* ---- queue ---- */
    rn2_entry_t **q;
    uint32_t qn, qcap;
    uint32_t cur;
    uint64_t queue_cycle;
    uint32_t pending_favored, pending_not_fuzzed, queued_favored;
    uint32_t max_depth;
    uint32_t next_id;
    uint32_t cur_id, cur_depth; /* entry being fuzzed (parent of new finds) */
    uint32_t qn_at_cycle_start, cycles_wo_finds;
    int use_splicing;
    rn2_fault_t last_fault;
    uint32_t last_cksum;

    /* ---- results ---- */
    uint64_t unique_crashes, unique_hangs, total_crashes, total_tmouts;
    uint32_t next_crash_id, next_hang_id;
    uint64_t *crash_sites; /* binary mode dedup: (sig << 56) ^ rip */
    uint32_t n_crash_sites, cap_crash_sites;

    /* ---- stats ---- */
    uint64_t start_ms, last_path_ms, last_crash_ms, last_hang_ms;
    uint64_t total_cal_us, total_cal_cycles, total_bitmap_size, total_bitmap_entries;
    uint32_t var_count;
    const char *stage;
    uint64_t stage_cur, stage_max;
    uint64_t last_ui_ms, last_stats_ms, last_sync_ms, last_plot_ms;
    uint64_t eps_last_execs, eps_last_ms;
    double eps;
    rn2_worker_stats_t *pub;

    /* ---- mutation ---- */
    rn2_rng_t rng;
    rn2_dict_t dict;
    uint8_t *in_buf, *out_buf, *aux_buf;

    volatile sig_atomic_t stop;
    int lock_fd;
} rn2_t;

static inline uint32_t rn2_r(rn2_t *f, uint32_t n) { return (uint32_t)rn2_rng_below(&f->rng, n); }

/* engine/fuzz.c */
void rn2_engine_init(rn2_t *f, int argc, char **argv);
void rn2_engine_run(rn2_t *f);
void rn2_engine_fini(rn2_t *f);
int rn2_common_fuzz(rn2_t *f, uint8_t *buf, uint32_t len, const char *op);
int rn2_save_if_interesting(rn2_t *f, const uint8_t *buf, uint32_t len, rn2_fault_t fault,
                            const char *op);
void rn2_tick(rn2_t *f);

/* engine/queue.c */
rn2_entry_t *rn2_queue_add(rn2_t *f, const uint8_t *buf, uint32_t len, const char *name_tail,
                           const char *existing_path);
/* have_trace: binary mode, f->first_trace already holds the discovering trace */
rn2_fault_t rn2_calibrate(rn2_t *f, rn2_entry_t *e, const uint8_t *buf, uint32_t len,
                          int have_trace);
void rn2_update_bitmap_score(rn2_t *f, rn2_entry_t *e);
void rn2_cull_queue(rn2_t *f);
double rn2_calc_score(rn2_t *f, rn2_entry_t *e);
uint8_t *rn2_entry_load(rn2_entry_t *e, uint8_t *buf);

/* engine/stages.c */
void rn2_fuzz_one(rn2_t *f, rn2_entry_t *e);

/* engine/stats.c */
void rn2_write_stats(rn2_t *f, int final);
void rn2_publish(rn2_t *f);
uint32_t rn2_stability_x100(rn2_t *f);

/* sync/sync.c */
void rn2_sync(rn2_t *f);

/* tui/tui.c */
void rn2_tui_start(void);
void rn2_tui_stop(void);
void rn2_tui_draw(rn2_t *f);
void rn2_tui_draw_multi(rn2_worker_stats_t *w, int n, const char *target, const char *out,
                        uint64_t start_ms);

#endif
