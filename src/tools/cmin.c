/*
 * rn2-cmin — corpus minimisation. Every (map entry, hit bucket) tuple seen
 * by the corpus stays covered; for each tuple, rarest first, the smallest
 * file that has it is kept.
 *
 *   rn2-cmin -i in_dir -o out_dir [opts] -- target [args] [@@]
 */
#include <dirent.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "core/exec/runner.h"
#include "core/util/util.h"
#include "rn2/config.h"
#include "rn2/version.h"

typedef struct {
    char *name;
    uint32_t len;
    uint32_t *tuples;
    uint32_t nt;
} file_t;

static void usage(void) {
    fprintf(stderr,
            "rn2-cmin " RN2_VERSION " — minimise a corpus\n\n"
            "usage: rn2-cmin -i in_dir -o out_dir [options] -- target [args] [@@]\n"
            "  -C        keep only crashing inputs (default: skip them)\n" RN2_RUNNER_HELP);
    exit(1);
}

static int by_len(const void *a, const void *b) {
    const file_t *x = a, *y = b;
    if (x->len != y->len)
        return x->len < y->len ? -1 : 1;
    return strcmp(x->name, y->name);
}

static uint32_t *g_count;
static int by_rarity(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    if (g_count[x] != g_count[y])
        return g_count[x] < g_count[y] ? -1 : 1;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
    rn2_runner_t r = {0};
    const char *in = NULL, *out = NULL;
    int crashes_only = 0, c;
    while ((c = getopt(argc, argv, "+i:o:Ch" RN2_RUNNER_OPTS)) != -1) {
        if (c == 'i')
            in = optarg;
        else if (c == 'o')
            out = optarg;
        else if (c == 'C')
            crashes_only = 1;
        else if (!rn2_runner_opt(&r, c, optarg))
            usage();
    }
    if (!in || !out || optind >= argc)
        usage();
    if (!rn2_is_dir(in))
        rn2_die("%s is not a directory", in);
    if (rn2_is_dir(out)) {
        DIR *d = opendir(out);
        struct dirent *de;
        while (d && (de = readdir(d)))
            if (de->d_name[0] != '.')
                rn2_die("%s exists and is not empty", out);
        if (d)
            closedir(d);
    }

    /* collect files */
    file_t *files = NULL;
    uint32_t nf = 0, cap = 0;
    DIR *d = opendir(in);
    if (!d)
        rn2_pdie("cannot open %s", in);
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        char *p = rn2_fmt("%s/%s", in, de->d_name);
        struct stat st;
        if (stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
            st.st_size <= RN2_MAX_INPUT) {
            if (nf == cap) {
                cap = cap ? cap * 2 : 256;
                files = rn2_realloc(files, cap * sizeof(file_t));
            }
            memset(&files[nf], 0, sizeof(file_t));
            files[nf].name = rn2_strdup(de->d_name);
            files[nf].len = (uint32_t)st.st_size;
            nf++;
        }
        free(p);
    }
    closedir(d);
    if (!nf)
        rn2_die("no usable files in %s", in);
    qsort(files, nf, sizeof(file_t), by_len);

    rn2_runner_open(&r, argc - optind, argv + optind);
    uint32_t ntuples = r.t.map_size * 8;
    g_count = rn2_alloc(ntuples * sizeof(uint32_t));
    uint32_t *best = rn2_alloc(ntuples * sizeof(uint32_t)); /* file index + 1 */
    uint32_t skipped = 0;

    for (uint32_t i = 0; i < nf; i++) {
        char *p = rn2_fmt("%s/%s", in, files[i].name);
        size_t len = 0;
        uint8_t *data = rn2_read_file(p, &len, RN2_MAX_INPUT);
        free(p);
        if (!data) {
            skipped++;
            continue;
        }
        rn2_fault_t f = rn2_runner_exec(&r, data, (uint32_t)len);
        free(data);
        if (f == RN2_FAULT_ERROR)
            rn2_die("the target could not be executed");
        if (f == RN2_FAULT_TMOUT || (f == RN2_FAULT_CRASH) != crashes_only) {
            skipped++;
            continue;
        }
        uint32_t n = 0, tcap = 64;
        uint32_t *tu = rn2_alloc(tcap * sizeof(uint32_t));
        for (uint32_t k = 0; k < r.t.map_size; k++) {
            uint8_t v = r.t.map[k];
            if (!v)
                continue;
            uint32_t bucket = r.binary_mode ? 0 : (uint32_t)__builtin_ctz(v);
            uint32_t id = k * 8 + bucket;
            if (n == tcap) {
                tcap *= 2;
                tu = rn2_realloc(tu, tcap * sizeof(uint32_t));
            }
            tu[n++] = id;
            g_count[id]++;
            if (!best[id]) /* files are sorted by size: first one is smallest */
                best[id] = i + 1;
        }
        files[i].tuples = tu;
        files[i].nt = n;
        if (!r.quiet && (i % 64 == 63 || i + 1 == nf))
            fprintf(stderr, "\r[*] traced %u/%u files", i + 1, nf);
    }
    if (!r.quiet)
        fputc('\n', stderr);
    rn2_runner_close(&r);

    /* greedy selection, rarest tuple first */
    uint32_t nseen = 0;
    for (uint32_t id = 0; id < ntuples; id++)
        nseen += g_count[id] != 0;
    uint32_t *order = rn2_alloc((nseen + 1) * sizeof(uint32_t));
    for (uint32_t id = 0, k = 0; id < ntuples; id++)
        if (g_count[id])
            order[k++] = id;
    qsort(order, nseen, sizeof(uint32_t), by_rarity);

    uint8_t *covered = rn2_alloc(ntuples);
    uint8_t *keep = rn2_alloc(nf);
    uint32_t kept = 0;
    for (uint32_t k = 0; k < nseen; k++) {
        uint32_t id = order[k];
        if (covered[id])
            continue;
        uint32_t fi = best[id] - 1;
        if (!keep[fi]) {
            keep[fi] = 1;
            kept++;
        }
        for (uint32_t t = 0; t < files[fi].nt; t++)
            covered[files[fi].tuples[t]] = 1;
    }

    if (rn2_mkdir_p(out) < 0)
        rn2_pdie("cannot create %s", out);
    for (uint32_t i = 0; i < nf; i++) {
        if (!keep[i])
            continue;
        char *src = rn2_fmt("%s/%s", in, files[i].name);
        char *dst = rn2_fmt("%s/%s", out, files[i].name);
        size_t len = 0;
        uint8_t *data = rn2_read_file(src, &len, RN2_MAX_INPUT);
        if (!data || rn2_write_file(dst, data, len) < 0)
            rn2_pdie("cannot copy %s", src);
        free(data);
        free(src);
        free(dst);
    }
    rn2_ok("%u files -> %u (%u tuples%s, %u skipped)", nf, kept, nseen,
           crashes_only ? ", crashes only" : "", skipped);
    return 0;
}
