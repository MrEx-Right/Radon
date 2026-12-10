/*
 * rn2-showmap — run one input (or every file of a directory) and print the
 * coverage map as "index:value" lines (bucketed hit counts in source mode,
 * 1 per reached block in binary mode).
 *
 *   rn2-showmap [-o out] [opts] -i <file|dir> -- target [args] [@@]
 *
 * Exit status: 0 ok, 1 error, 2 crash, 3 timeout (single-file mode).
 */
#include <dirent.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/exec/runner.h"
#include "core/util/util.h"
#include "rn2/config.h"
#include "rn2/version.h"

static void usage(void) {
    fprintf(stderr,
            "rn2-showmap " RN2_VERSION " — print the coverage map of an input\n\n"
            "usage: rn2-showmap -i <file|dir> [-o out] [options] -- target [args] [@@]\n"
            "  -i path   input file, or a directory (then -o is a directory too)\n"
            "  -o path   output file/dir (default: stdout)\n"
            "  -c        print only the number of map entries hit\n" RN2_RUNNER_HELP);
    exit(1);
}

static uint32_t dump(rn2_runner_t *r, FILE *fp, int count_only) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < r->t.map_size; i++) {
        if (!r->t.map[i])
            continue;
        n++;
        if (!count_only)
            fprintf(fp, "%06u:%u\n", i, r->t.map[i]);
    }
    if (count_only)
        fprintf(fp, "%u\n", n);
    return n;
}

static rn2_fault_t run_file(rn2_runner_t *r, const char *path, const char *out, int count_only) {
    size_t len = 0;
    uint8_t *data = rn2_read_file(path, &len, RN2_MAX_INPUT);
    if (!data)
        rn2_pdie("cannot read %s", path);
    rn2_fault_t f = rn2_runner_exec(r, data, (uint32_t)len);
    free(data);
    if (f == RN2_FAULT_ERROR)
        rn2_die("the target could not be executed");
    FILE *fp = out ? fopen(out, "w") : stdout;
    if (!fp)
        rn2_pdie("cannot write %s", out);
    uint32_t n = dump(r, fp, count_only);
    if (out)
        fclose(fp);
    if (!r->quiet)
        fprintf(stderr, "[*] %s: %u entries%s\n", path, n,
                f == RN2_FAULT_CRASH ? ", CRASH" : f == RN2_FAULT_TMOUT ? ", TIMEOUT" : "");
    return f;
}

int main(int argc, char **argv) {
    rn2_runner_t r = {0};
    const char *in = NULL, *out = NULL;
    int count_only = 0, c;
    while ((c = getopt(argc, argv, "+i:o:ch" RN2_RUNNER_OPTS)) != -1) {
        if (c == 'i')
            in = optarg;
        else if (c == 'o')
            out = optarg;
        else if (c == 'c')
            count_only = 1;
        else if (!rn2_runner_opt(&r, c, optarg))
            usage();
    }
    if (!in || optind >= argc)
        usage();

    rn2_runner_open(&r, argc - optind, argv + optind);
    int rc = 0;
    if (rn2_is_dir(in)) {
        if (!out)
            rn2_die("-i <dir> needs -o <dir>");
        if (rn2_mkdir_p(out) < 0)
            rn2_pdie("cannot create %s", out);
        DIR *d = opendir(in);
        if (!d)
            rn2_pdie("cannot open %s", in);
        struct dirent *de;
        while ((de = readdir(d))) {
            if (de->d_name[0] == '.')
                continue;
            char *src = rn2_fmt("%s/%s", in, de->d_name);
            char *dst = rn2_fmt("%s/%s", out, de->d_name);
            run_file(&r, src, dst, count_only);
            free(src);
            free(dst);
        }
        closedir(d);
    } else {
        rn2_fault_t f = run_file(&r, in, out, count_only);
        rc = f == RN2_FAULT_CRASH ? 2 : f == RN2_FAULT_TMOUT ? 3 : 0;
    }
    rn2_runner_close(&r);
    return rc;
}
