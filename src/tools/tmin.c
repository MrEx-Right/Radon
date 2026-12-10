/*
 * rn2-tmin — shrink a test case while keeping what makes it interesting:
 *   crashing input  -> must still crash (same signal unless -x),
 *   other input     -> must produce the same coverage checksum.
 *
 *   rn2-tmin -i in -o out [opts] -- target [args] [@@]
 *
 * Passes: block deletion with shrinking block sizes, then character
 * normalisation (bytes -> '0'), repeated until nothing changes.
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/cov/bitmap.h"
#include "core/exec/runner.h"
#include "core/util/util.h"
#include "rn2/config.h"
#include "rn2/version.h"

typedef struct {
    rn2_runner_t r;
    int crash_mode;
    int any_crash;
    int want_sig;
    uint32_t want_cksum;
    uint64_t execs;
} tmin_t;

static void usage(void) {
    fprintf(stderr,
            "rn2-tmin " RN2_VERSION " — minimise a test case\n\n"
            "usage: rn2-tmin -i in -o out [options] -- target [args] [@@]\n"
            "  -x        crash mode: accept any crash, not just the same signal\n" RN2_RUNNER_HELP);
    exit(1);
}

/* Does buf still have the property? */
static int keeps(tmin_t *m, const uint8_t *buf, uint32_t len) {
    if (!len)
        return 0;
    m->execs++;
    rn2_fault_t f = rn2_runner_exec(&m->r, buf, len);
    if (f == RN2_FAULT_ERROR)
        rn2_die("the target could not be executed");
    if (m->crash_mode)
        return f == RN2_FAULT_CRASH && (m->any_crash || m->r.t.last_signal == m->want_sig);
    if (f != RN2_FAULT_NONE)
        return 0;
    return rn2_hash_map(m->r.t.map, m->r.t.map_size) == m->want_cksum;
}

int main(int argc, char **argv) {
    tmin_t m;
    memset(&m, 0, sizeof(m));
    const char *in = NULL, *out = NULL;
    int c;
    while ((c = getopt(argc, argv, "+i:o:xh" RN2_RUNNER_OPTS)) != -1) {
        if (c == 'i')
            in = optarg;
        else if (c == 'o')
            out = optarg;
        else if (c == 'x')
            m.any_crash = 1;
        else if (!rn2_runner_opt(&m.r, c, optarg))
            usage();
    }
    if (!in || !out || optind >= argc)
        usage();

    size_t len0 = 0;
    uint8_t *buf = rn2_read_file(in, &len0, RN2_MAX_INPUT);
    if (!buf || !len0)
        rn2_die("cannot read %s (or it is empty)", in);
    uint32_t len = (uint32_t)len0;
    uint8_t *tmp = rn2_alloc(len);

    rn2_runner_open(&m.r, argc - optind, argv + optind);
    rn2_fault_t f = rn2_runner_exec(&m.r, buf, len);
    if (f == RN2_FAULT_ERROR)
        rn2_die("the target could not be executed");
    if (f == RN2_FAULT_TMOUT)
        rn2_die("the input times out; raise -t");
    m.crash_mode = f == RN2_FAULT_CRASH;
    m.want_sig = m.r.t.last_signal;
    m.want_cksum = rn2_hash_map(m.r.t.map, m.r.t.map_size);
    if (m.crash_mode)
        rn2_info("crash mode: keeping signal %d%s", m.want_sig, m.any_crash ? " (any crash)" : "");
    else
        rn2_info("coverage mode: keeping checksum %08x", m.want_cksum);
    if (!m.crash_mode && !keeps(&m, buf, len))
        rn2_die("the target is not deterministic on this input; nothing to minimise against");

    uint32_t start_len = len;
    int changed = 1;
    for (int round = 1; changed; round++) {
        changed = 0;
        /* block deletion */
        for (uint32_t bs = rn2_next_pow2(len) / 2; bs >= 1 && len > 1; bs /= 2) {
            uint32_t pos = 0;
            while (pos < len) {
                uint32_t cut = RN2_MIN(bs, len - pos);
                if (cut == len)
                    break;
                memcpy(tmp, buf, pos);
                memcpy(tmp + pos, buf + pos + cut, len - pos - cut);
                if (keeps(&m, tmp, len - cut)) {
                    memcpy(buf, tmp, len - cut);
                    len -= cut;
                    changed = 1;
                } else {
                    pos += cut;
                }
            }
            if (bs == 1)
                break;
        }
        /* character normalisation */
        for (uint32_t i = 0; i < len; i++) {
            if (buf[i] == '0')
                continue;
            uint8_t old = buf[i];
            buf[i] = '0';
            if (keeps(&m, buf, len))
                changed = 1;
            else
                buf[i] = old;
        }
        rn2_info("round %d: %u bytes", round, len);
    }

    rn2_runner_close(&m.r);
    if (rn2_write_file(out, buf, len) < 0)
        rn2_pdie("cannot write %s", out);
    rn2_ok("%u -> %u bytes (%.1f%% smaller), %llu execs, written to %s", start_len, len,
           100.0 * (start_len - len) / start_len, (unsigned long long)m.execs, out);
    free(tmp);
    free(buf);
    return 0;
}
