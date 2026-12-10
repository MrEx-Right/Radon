/*
 * Radon 2 — fuzzer_stats / plot_data files and supervisor publishing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "core/cov/bitmap.h"
#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/version.h"

uint32_t rn2_stability_x100(rn2_t *f) {
    if (f->binary_mode)
        return 10000;
    uint32_t seen = rn2_count_non_ff(f->virgin, f->map_size);
    if (!seen)
        return 10000;
    uint32_t var = f->var_count > seen ? seen : f->var_count;
    return (uint32_t)(10000ull * (seen - var) / seen);
}

void rn2_write_stats(rn2_t *f, int final) {
    uint64_t now = rn2_now_ms();
    uint32_t edges = rn2_count_non_ff(f->virgin, f->map_size);
    double run_s = (double)(now - f->start_ms) / 1000.0;
    double avg_eps = run_s > 0 ? (double)f->t.execs / run_s : 0;

    char *path = rn2_fmt("%s/fuzzer_stats", f->out);
    char *tmp = rn2_fmt("%s.tmp", path);
    FILE *fp = fopen(tmp, "w");
    if (fp) {
        time_t wall = time(NULL);
        fprintf(fp,
                "rn2_version       : %s\n"
                "start_time        : %llu\n"
                "last_update       : %llu\n"
                "run_time          : %llu\n"
                "fuzzer_pid        : %d\n"
                "mode              : %s\n"
                "cycles_done       : %llu\n"
                "execs_done        : %llu\n"
                "execs_per_sec     : %.2f\n"
                "execs_per_sec_now : %.2f\n"
                "corpus_count      : %u\n"
                "corpus_favored    : %u\n"
                "pending_total     : %u\n"
                "pending_favs      : %u\n"
                "max_depth         : %u\n"
                "edges_found       : %u\n"
                "map_size          : %u\n"
                "bitmap_cvg        : %.2f%%\n"
                "stability         : %.2f%%\n"
                "saved_crashes     : %llu\n"
                "saved_hangs       : %llu\n"
                "total_crashes     : %llu\n"
                "total_tmouts      : %llu\n"
                "last_find         : %llu\n"
                "last_crash        : %llu\n"
                "last_hang         : %llu\n"
                "exec_timeout      : %u\n"
                "fork_server_restarts : %llu\n",
                RN2_VERSION, (unsigned long long)(wall - (time_t)run_s),
                (unsigned long long)wall, (unsigned long long)run_s, (int)getpid(),
                f->binary_mode ? "binary" : "source", (unsigned long long)f->queue_cycle,
                (unsigned long long)f->t.execs, avg_eps, f->eps, f->qn, f->queued_favored,
                f->pending_not_fuzzed, f->pending_favored, f->max_depth, edges, f->map_size,
                100.0 * edges / f->map_size, rn2_stability_x100(f) / 100.0,
                (unsigned long long)f->unique_crashes, (unsigned long long)f->unique_hangs,
                (unsigned long long)f->total_crashes, (unsigned long long)f->total_tmouts,
                (unsigned long long)(f->last_path_ms ? (f->last_path_ms - f->start_ms) / 1000 : 0),
                (unsigned long long)(f->last_crash_ms ? (f->last_crash_ms - f->start_ms) / 1000 : 0),
                (unsigned long long)(f->last_hang_ms ? (f->last_hang_ms - f->start_ms) / 1000 : 0),
                f->timeout_ms, (unsigned long long)f->t.restarts);
        fclose(fp);
        rename(tmp, path);
    }
    free(tmp);
    free(path);

    if (final)
        return;
    char *plot = rn2_fmt("%s/plot_data", f->out);
    int fresh = access(plot, F_OK) != 0;
    fp = fopen(plot, "a");
    if (fp) {
        if (fresh)
            fprintf(fp, "# relative_time, cycles_done, corpus_count, pending_total, pending_favs, "
                        "edges_found, saved_crashes, saved_hangs, max_depth, execs_per_sec, "
                        "total_execs\n");
        fprintf(fp, "%llu, %llu, %u, %u, %u, %u, %llu, %llu, %u, %.2f, %llu\n",
                (unsigned long long)run_s, (unsigned long long)f->queue_cycle, f->qn,
                f->pending_not_fuzzed, f->pending_favored, edges,
                (unsigned long long)f->unique_crashes, (unsigned long long)f->unique_hangs,
                f->max_depth, f->eps, (unsigned long long)f->t.execs);
        fclose(fp);
    }
    free(plot);

    if (f->quiet && !f->ui) {
        char rt[32], ex[16], sp[16];
        rn2_fmt_duration(rt, sizeof(rt), now - f->start_ms);
        rn2_fmt_count(ex, sizeof(ex), (double)f->t.execs);
        rn2_fmt_count(sp, sizeof(sp), f->eps);
        fprintf(stderr, "[rn2] %s  execs %s (%s/s)  corpus %u  edges %u  crashes %llu  hangs %llu  %s\n",
                rt, ex, sp, f->qn, edges, (unsigned long long)f->unique_crashes,
                (unsigned long long)f->unique_hangs, f->stage ? f->stage : "");
    }
}

void rn2_publish(rn2_t *f) {
    rn2_worker_stats_t *p = f->pub;
    if (!p)
        return;
    p->execs = f->t.execs;
    p->paths = f->qn;
    p->crashes = f->unique_crashes;
    p->hangs = f->unique_hangs;
    p->total_crashes = f->total_crashes;
    p->total_tmouts = f->total_tmouts;
    p->cycles = f->queue_cycle;
    p->edges = rn2_count_non_ff(f->virgin, f->map_size);
    p->last_path_ms = f->last_path_ms;
    p->last_crash_ms = f->last_crash_ms;
    p->last_hang_ms = f->last_hang_ms;
    p->start_ms = f->start_ms;
    p->favored = f->queued_favored;
    p->pending = f->pending_not_fuzzed;
    p->pending_fav = f->pending_favored;
    p->stability_x100 = rn2_stability_x100(f);
    p->max_depth = f->max_depth;
    p->map_size = f->map_size;
    p->eps = f->eps;
    p->pid = (uint32_t)getpid();
    snprintf(p->stage, sizeof(p->stage), "%s", f->stage ? f->stage : "");
    snprintf(p->name, sizeof(p->name), "%s", f->name);
}
