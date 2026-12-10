/*
 * Radon 2 — rn2, the fuzzer.
 *
 *   rn2 -i seeds -o out [options] -- ./target [args] [@@]
 *
 * One process fuzzes one instance (out/<name>). With -j N the process
 * becomes a supervisor: it forks N pinned workers that share the -o root
 * and sync with each other, and draws the combined view.
 */
#include <errno.h>
#include <getopt.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "core/cov/bitmap.h"
#include "core/engine/engine.h"
#include "core/util/util.h"
#include "rn2/version.h"

static void usage(FILE *fp) {
    fprintf(fp,
            "Radon 2 (rn2 " RN2_VERSION ") — coverage-guided fuzzer\n"
            "\n"
            "usage: rn2 -i <seeds> -o <out> [options] -- <target> [args...]\n"
            "       '@@' in the target arguments is replaced by the input file;\n"
            "       without it the input is fed on stdin.\n"
            "\n"
            "required:\n"
            "  -i dir      seed corpus ('-i -' resumes the session in -o)\n"
            "  -o dir      output directory\n"
            "\n"
            "target:\n"
            "  -B          binary mode: fuzz an uninstrumented ELF (dynamic or static)\n"
            "  -t ms       timeout per run (default: auto, %u..%u ms)\n"
            "  -m MB       memory limit for the target (default: none)\n"
            "  -e code     treat this exit code as a crash (e.g. sanitizer exitcode)\n"
            "  -d          debug: keep the target's stdout/stderr\n"
            "\n"
            "fuzzing:\n"
            "  -x path     dictionary file (AFL format) or directory of tokens\n"
            "  -p sched    power schedule: fast (default) or explore\n"
            "  -D          run deterministic stages on the main instance\n"
            "  -s seed     RNG seed (default: random)\n"
            "\n"
            "parallel:\n"
            "  -j N        run N pinned workers under one supervisor (0 = all cores)\n"
            "  -M name     main instance of a distributed session sharing -o\n"
            "  -S name     secondary instance of a distributed session sharing -o\n"
            "\n"
            "limits and output:\n"
            "  -V sec      stop after this many seconds\n"
            "  -E n        stop after n executions\n"
            "  -X          stop at the first unique crash\n"
            "  -q          no full-screen UI: print a status line every %u s\n"
            "  -h          this help;  --version  print the version\n"
            "\n"
            "environment: RN2_NO_AVX2, RN2_NO_AFFINITY, RN2_FS_TIMEOUT_MS, RN2_PATH\n",
            RN2_TIMEOUT_MIN_MS, RN2_TIMEOUT_MAX_MS, RN2_STATS_MS / 1000);
}

static uint64_t parse_num(const char *s, const char *what) {
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || end == s || *end)
        rn2_die("invalid %s: '%s'", what, s);
    return v;
}

typedef struct {
    rn2_t base; /* configuration template */
    int jobs;
    int det_flag;
    const char *dict_path;
    int tgt_argc;
    char **tgt_argv;
} opts_t;

static char *describe_target(int argc, char **argv) {
    char buf[256] = "";
    size_t n = 0;
    for (int i = 0; i < argc && n < sizeof(buf) - 1; i++) {
        const char *a = argv[i];
        if (i == 0) {
            const char *s = strrchr(a, '/');
            a = s ? s + 1 : a;
        }
        n += (size_t)snprintf(buf + n, sizeof(buf) - n, "%s%s", i ? " " : "", a);
    }
    return rn2_strdup(buf);
}

static void load_dict(rn2_t *f, const char *path) {
    if (!path)
        return;
    char err[256] = "";
    int n = rn2_dict_load(&f->dict, path, err, sizeof(err));
    if (n < 0)
        rn2_die("dictionary %s: %s", path, err);
    rn2_info("dictionary: %d tokens from %s", n, path);
}

static void summary(const char *out, uint64_t ms, uint64_t execs, uint64_t paths, uint64_t edges,
                    uint64_t crashes, uint64_t hangs) {
    char rt[32], ex[16];
    rn2_fmt_duration(rt, sizeof(rt), ms);
    rn2_fmt_count(ex, sizeof(ex), (double)execs);
    fprintf(stderr,
            "\n  Radon 2 session finished\n"
            "    run time   %s\n"
            "    execs      %s (%.0f/s)\n"
            "    corpus     %llu\n"
            "    edges      %llu\n"
            "    crashes    %llu\n"
            "    hangs      %llu\n"
            "    output     %s\n\n",
            rt, ex, ms ? (double)execs * 1000.0 / (double)ms : 0.0, (unsigned long long)paths,
            (unsigned long long)edges, (unsigned long long)crashes, (unsigned long long)hangs, out);
}

/* CPUs this run may bind to (none: RN2_NO_AFFINITY or all taken). */
static int g_cpus[CPU_SETSIZE];
static int g_ncpus;

static void choose_cpus(int want) {
    if (getenv("RN2_NO_AFFINITY"))
        return;
    g_ncpus = rn2_free_cpus(g_cpus, CPU_SETSIZE);
    if (!g_ncpus)
        rn2_warn("every CPU core already runs a pinned rn2 instance: running unpinned");
    else if (g_ncpus < want)
        rn2_warn("only %d free CPU cores for %d workers: some workers share a core", g_ncpus,
                 want);
}

/* --------------------------------------------------------- one instance -- */

static int run_single(opts_t *o) {
    static rn2_t f; /* large; also reachable from signal handlers */
    f = o->base;
    if (!f.name)
        f.name = "main";
    f.det = o->det_flag && f.is_main;
    f.ui = !f.quiet && isatty(STDOUT_FILENO) && isatty(STDERR_FILENO);
    if (!f.ui)
        f.quiet = 1;
    choose_cpus(1);
    if (g_ncpus) {
        rn2_pin_cpu(g_cpus[0]);
        rn2_info("bound to CPU %d", g_cpus[0]);
    }
    load_dict(&f, o->dict_path);
    rn2_engine_init(&f, o->tgt_argc, o->tgt_argv);
    rn2_engine_run(&f);
    rn2_engine_fini(&f);
    summary(f.out, rn2_now_ms() - f.start_ms, f.t.execs, f.qn,
            rn2_count_non_ff(f.virgin, f.map_size), f.unique_crashes, f.unique_hangs);
    return 0;
}

/* ------------------------------------------------------ -j supervisor -- */

static volatile sig_atomic_t g_sup_stop;
static void sup_on_stop(int sig) {
    (void)sig;
    g_sup_stop = 1;
}

static void pin_slot(int slot) {
    if (g_ncpus > 0)
        rn2_pin_cpu(g_cpus[slot % g_ncpus]);
}

static void worker_main(opts_t *o, int idx, rn2_worker_stats_t *pub) {
    static rn2_t f;
    f = o->base;
    f.name = rn2_fmt("w%02d", idx);
    f.is_main = idx == 0;
    f.det = o->det_flag && f.is_main;
    f.ui = 0;
    f.quiet = 0;
    f.sync_enabled = 1;
    f.pub = pub;
    if (f.seed)
        f.seed += (uint64_t)idx * 0x9e3779b97f4a7c15ull;
    if (idx)
        rn2_log_quiet = 1; /* w00 speaks for everyone during start-up */
    pin_slot(idx);
    load_dict(&f, o->dict_path);
    rn2_engine_init(&f, o->tgt_argc, o->tgt_argv);
    rn2_engine_run(&f);
    rn2_engine_fini(&f);
    exit(0);
}

static int run_jobs(opts_t *o) {
    int n = o->jobs;
    if (rn2_mkdir_p(o->base.out_root) < 0)
        rn2_pdie("cannot create %s", o->base.out_root);
    size_t sz = sizeof(rn2_worker_stats_t) * (size_t)n;
    rn2_worker_stats_t *w =
        mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (w == MAP_FAILED)
        rn2_pdie("mmap");
    memset(w, 0, sz);

    choose_cpus(n);
    pid_t *pids = rn2_alloc(sizeof(pid_t) * (size_t)n);
    int quiet = o->base.quiet || !isatty(STDOUT_FILENO) || !isatty(STDERR_FILENO);
    rn2_info("starting %d workers on %ld cores", n, sysconf(_SC_NPROCESSORS_ONLN));
    fflush(NULL);
    for (int i = 0; i < n; i++) {
        snprintf(w[i].name, sizeof(w[i].name), "w%02d", i);
        pid_t p = fork();
        if (p < 0)
            rn2_pdie("fork");
        if (p == 0)
            worker_main(o, i, &w[i]);
        pids[i] = p;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sup_on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    uint64_t start = rn2_now_ms(), last_log = start;
    int running = n, ui = 0, stopping = 0;
    char *desc = describe_target(o->tgt_argc, o->tgt_argv);
    while (running) {
        int st;
        pid_t p;
        while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
            for (int i = 0; i < n; i++)
                if (pids[i] == p) {
                    pids[i] = 0;
                    w[i].alive = 0;
                    running--;
                    if (!stopping && !(WIFEXITED(st) && WEXITSTATUS(st) == 0)) {
                        if (ui)
                            rn2_tui_stop(), ui = 0;
                        rn2_warn("worker w%02d exited unexpectedly (%s %d)", i,
                                 WIFSIGNALED(st) ? "signal" : "status",
                                 WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
                    }
                }
        }
        if (!running)
            break;

        uint64_t now = rn2_now_ms();
        int all_alive = 1;
        for (int i = 0; i < n; i++)
            if (pids[i] && !w[i].alive)
                all_alive = 0;
        if (!ui && !quiet && all_alive && !stopping) {
            rn2_log_quiet = 1;
            rn2_tui_start();
            ui = 1;
        }
        if (ui)
            rn2_tui_draw_multi(w, n, desc, o->base.out_root, start);
        else if (quiet && all_alive && now - last_log >= RN2_STATS_MS) {
            last_log = now;
            uint64_t ex = 0, cr = 0, hg = 0, pa = 0, ed = 0;
            double eps = 0;
            for (int i = 0; i < n; i++) {
                ex += w[i].execs, cr += w[i].crashes, hg += w[i].hangs, eps += w[i].eps;
                pa = RN2_MAX(pa, w[i].paths);
                ed = RN2_MAX(ed, w[i].edges);
            }
            char rt[32], es[16], ss[16];
            rn2_fmt_duration(rt, sizeof(rt), now - start);
            rn2_fmt_count(es, sizeof(es), (double)ex);
            rn2_fmt_count(ss, sizeof(ss), eps);
            fprintf(stderr, "[rn2] %s  %d workers  execs %s (%s/s)  corpus %llu  edges %llu  "
                            "crashes %llu  hangs %llu\n",
                    rt, running, es, ss, (unsigned long long)pa, (unsigned long long)ed,
                    (unsigned long long)cr, (unsigned long long)hg);
        }

        if (g_sup_stop && !stopping) {
            stopping = 1;
            for (int i = 0; i < n; i++)
                if (pids[i])
                    kill(pids[i], SIGTERM);
        }
        struct timespec ts = {0, RN2_UI_MS * 1000000L};
        nanosleep(&ts, NULL);
    }
    if (ui)
        rn2_tui_stop();
    rn2_log_quiet = 0;

    uint64_t ex = 0, cr = 0, hg = 0, pa = 0, ed = 0;
    for (int i = 0; i < n; i++) {
        ex += w[i].execs, cr += w[i].crashes, hg += w[i].hangs;
        pa = RN2_MAX(pa, w[i].paths);
        ed = RN2_MAX(ed, w[i].edges);
    }
    summary(o->base.out_root, rn2_now_ms() - start, ex, pa, ed, cr, hg);
    free(desc);
    free(pids);
    munmap(w, sz);
    return 0;
}

/* ----------------------------------------------------------------- main -- */

int main(int argc, char **argv) {
    for (int i = 1; i < argc && strcmp(argv[i], "--"); i++) {
        if (!strcmp(argv[i], "--version") || !strcmp(argv[i], "-v")) {
            printf("rn2 %s\n", RN2_VERSION);
            return 0;
        }
        if (!strcmp(argv[i], "--help")) {
            usage(stdout);
            return 0;
        }
    }

    opts_t o;
    memset(&o, 0, sizeof(o));
    rn2_t *b = &o.base;
    b->is_main = 1;
    b->schedule = RN2_SCHED_FAST;
    int named = 0;

    int c;
    while ((c = getopt(argc, argv, "+i:o:t:m:x:p:j:M:S:s:V:E:e:dBDXqh")) != -1) {
        switch (c) {
        case 'i':
            if (!strcmp(optarg, "-"))
                b->resume = 1;
            else
                b->in_dir = optarg;
            break;
        case 'o':
            b->out_root = optarg;
            break;
        case 't':
            b->timeout_ms = (uint32_t)parse_num(optarg, "timeout");
            if (!b->timeout_ms)
                rn2_die("-t must be at least 1 ms");
            b->timeout_given = 1;
            break;
        case 'm':
            if (strcmp(optarg, "none"))
                b->t.mem_limit_mb = parse_num(optarg, "memory limit");
            break;
        case 'x':
            o.dict_path = optarg;
            break;
        case 'p':
            if (!strcmp(optarg, "fast"))
                b->schedule = RN2_SCHED_FAST;
            else if (!strcmp(optarg, "explore"))
                b->schedule = RN2_SCHED_EXPLORE;
            else
                rn2_die("unknown schedule '%s' (fast, explore)", optarg);
            break;
        case 'j': {
            uint64_t j = parse_num(optarg, "job count");
            if (!j)
                j = (uint64_t)sysconf(_SC_NPROCESSORS_ONLN);
            if (j > 256)
                rn2_die("-j %llu is too many (max 256)", (unsigned long long)j);
            o.jobs = (int)j;
            break;
        }
        case 'M':
        case 'S':
            if (named++)
                rn2_die("-M and -S are exclusive and may only be given once");
            if (!*optarg || strchr(optarg, '/') || optarg[0] == '.' || strlen(optarg) > 15)
                rn2_die("invalid instance name '%s'", optarg);
            b->name = optarg;
            b->is_main = c == 'M';
            b->sync_enabled = 1;
            break;
        case 's':
            b->seed = parse_num(optarg, "seed");
            break;
        case 'V':
            b->max_time_ms = parse_num(optarg, "time limit") * 1000;
            break;
        case 'E':
            b->max_execs = parse_num(optarg, "execution limit");
            break;
        case 'e':
            b->t.crash_exitcode = (int)parse_num(optarg, "exit code");
            if (b->t.crash_exitcode <= 0 || b->t.crash_exitcode > 255)
                rn2_die("-e expects an exit code between 1 and 255");
            break;
        case 'd':
            b->t.debug_child = 1;
            break;
        case 'B':
            b->binary_mode = 1;
            break;
        case 'D':
            o.det_flag = 1;
            break;
        case 'X':
            b->exit_on_crash = 1;
            break;
        case 'q':
            b->quiet = 1;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return 1;
        }
    }

    if (!b->in_dir && !b->resume)
        rn2_die("no seed directory: use -i <dir> (or -i - to resume)");
    if (!b->out_root)
        rn2_die("no output directory: use -o <dir>");
    if (optind >= argc)
        rn2_die("no target: put the program after --, e.g. rn2 -i in -o out -- ./prog @@");
    if (o.jobs && named)
        rn2_die("-j cannot be combined with -M/-S");
    if (o.jobs > 1 && b->t.debug_child)
        rn2_die("-d cannot be combined with -j");

    o.tgt_argc = argc - optind;
    o.tgt_argv = argv + optind;
    b->target_desc = describe_target(o.tgt_argc, o.tgt_argv);

    if (o.jobs > 1)
        return run_jobs(&o);
    return run_single(&o);
}
