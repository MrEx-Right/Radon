/*
 * Radon 2 — CPU selection. A fuzzer and its target pinned to one core run
 * much faster than when the scheduler bounces them around (fork server and
 * persistent round trips stay on one cache), so every rn2 instance binds
 * itself to a core no other rn2 instance has taken.
 */
#include <ctype.h>
#include <dirent.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/util/util.h"

/* CPU a process is pinned to, or -1 if it may run on several. */
static int pinned_cpu(const char *pid) {
    char path[300], line[256];
    snprintf(path, sizeof(path), "/proc/%s/status", pid);
    FILE *fp = fopen(path, "r");
    if (!fp)
        return -1;
    int cpu = -1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Cpus_allowed_list:", 18))
            continue;
        char *v = line + 18;
        while (*v == ' ' || *v == '\t')
            v++;
        char *end;
        long c = strtol(v, &end, 10);
        if (end != v && (*end == '\n' || *end == 0))
            cpu = (int)c;
        break;
    }
    fclose(fp);
    return cpu;
}

static int is_rn2(const char *pid) {
    char path[300], comm[32] = "";
    snprintf(path, sizeof(path), "/proc/%s/comm", pid);
    FILE *fp = fopen(path, "r");
    if (!fp)
        return 0;
    if (!fgets(comm, sizeof(comm), fp))
        comm[0] = 0;
    fclose(fp);
    comm[strcspn(comm, "\n")] = 0;
    return !strcmp(comm, "rn2");
}

int rn2_free_cpus(int *out, int max) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) < 0)
        return 0;
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    if (ncpu <= 0 || ncpu > CPU_SETSIZE)
        ncpu = CPU_SETSIZE;
    uint8_t *busy = rn2_alloc((size_t)ncpu);

    DIR *d = opendir("/proc");
    if (d) {
        char self[32];
        snprintf(self, sizeof(self), "%d", (int)getpid());
        struct dirent *de;
        while ((de = readdir(d))) {
            if (!isdigit((unsigned char)de->d_name[0]) || !strcmp(de->d_name, self))
                continue;
            if (!is_rn2(de->d_name))
                continue;
            int c = pinned_cpu(de->d_name);
            if (c >= 0 && c < ncpu)
                busy[c] = 1;
        }
        closedir(d);
    }

    int n = 0;
    for (int c = 0; c < ncpu && n < max; c++)
        if (CPU_ISSET(c, &allowed) && !busy[c])
            out[n++] = c;
    free(busy);
    return n;
}

int rn2_pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}
