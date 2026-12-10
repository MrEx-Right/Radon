/*
 * Radon 2 — corpus synchronisation between instances sharing an -o root
 * (rn2 -j N workers, or -M/-S instances, possibly over a shared directory).
 * Each instance imports the original finds of the others; imported entries
 * are tagged op_sync_<name> and never re-exported.
 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/config.h"

static uint32_t read_mark(const char *path) {
    FILE *fp = fopen(path, "r");
    unsigned v = 0;
    if (fp) {
        if (fscanf(fp, "%u", &v) != 1)
            v = 0;
        fclose(fp);
    }
    return v;
}

static void write_mark(const char *path, uint32_t v) {
    FILE *fp = fopen(path, "w");
    if (fp) {
        fprintf(fp, "%u\n", v);
        fclose(fp);
    }
}

void rn2_sync(rn2_t *f) {
    DIR *root = opendir(f->out_root);
    if (!root)
        return;
    const char *old_stage = f->stage;
    uint32_t saved_id = f->cur_id, saved_depth = f->cur_depth;
    f->cur_id = 0;
    f->cur_depth = 0;

    struct dirent *de;
    while ((de = readdir(root)) && !f->stop) {
        if (de->d_name[0] == '.' || !strcmp(de->d_name, f->name))
            continue;
        char *qdir = rn2_fmt("%s/%s/queue", f->out_root, de->d_name);
        DIR *q = opendir(qdir);
        if (!q) {
            free(qdir);
            continue;
        }
        char *mark = rn2_fmt("%s/.synced/%s", f->out, de->d_name);
        uint32_t next = read_mark(mark), best = next;
        char *op = rn2_fmt("sync_%s", de->d_name);
        f->stage = "sync";

        struct dirent *qe;
        while ((qe = readdir(q)) && !f->stop) {
            unsigned id;
            if (sscanf(qe->d_name, "id_%u", &id) != 1 || id < next)
                continue;
            if (strstr(qe->d_name, ",op_sync_"))
                continue; /* imported elsewhere: not an original find */
            char *p = rn2_fmt("%s/%s", qdir, qe->d_name);
            size_t len = 0;
            uint8_t *data = rn2_read_file(p, &len, RN2_MAX_INPUT);
            free(p);
            if (data && len) {
                rn2_fault_t fault = rn2_target_run(&f->t, data, (uint32_t)len, f->timeout_ms);
                if (fault != RN2_FAULT_ERROR)
                    rn2_save_if_interesting(f, data, (uint32_t)len, fault, op);
                rn2_tick(f);
            }
            free(data);
            if (id + 1 > best)
                best = id + 1;
        }
        closedir(q);
        if (best != next)
            write_mark(mark, best);
        free(op);
        free(mark);
        free(qdir);
    }
    closedir(root);
    f->stage = old_stage;
    f->cur_id = saved_id;
    f->cur_depth = saved_depth;
}
