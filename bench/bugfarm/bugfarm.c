/*
 * bugfarm — a small record parser with 20 planted bugs, used to measure how
 * many of them a fuzzer can find. 15 are memory errors (caught by ASan), 5 are
 * infinite loops (caught as hangs). Ground truth: bench/bugfarm/README.md.
 *
 * Input:  "RN" then up to 64 records  [type:1][len:1][payload:len]
 * Build:  <cc> -O1 -g -fsanitize=address bugfarm.c          (fuzzing)
 *         gcc  -O1 -g -fsanitize=address -DTRIAGE bugfarm.c (triage: each bug
 *         prints "@@BUG nn" to stderr right before it fires, nothing else
 *         changes, so the last marker names the bug that crashed or hung)
 *
 * Every marker sits exactly where the input makes the bug fire, so a marker
 * printed means the crash or hang is certain, and vice versa.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TRIAGE
#define BUG(n) dprintf(2, "@@BUG %02d\n", n)
#else
#define BUG(n) ((void)0)
#endif

static volatile unsigned sink;
static void __attribute__((noinline)) keep(const void *p) { __asm__ volatile("" ::"r"(p) : "memory"); }

typedef struct { const uint8_t *p; unsigned len; } rec_t;

/* ---------------------------------------------------------------- easy -- */

static void r_name(rec_t r) { /* 'S'  B01 stack-buffer-overflow */
    char name[16];
    if (r.len > sizeof(name)) BUG(1);
    memcpy(name, r.p, r.len);
    keep(name);
}

static void r_blob(rec_t r) { /* 'H'  B02 heap-buffer-overflow, off by one */
    if (!r.len || r.p[r.len - 1] == 0) return;
    char *b = malloc(r.len);
    memcpy(b, r.p, r.len);
    BUG(2);
    b[r.len] = 0; /* terminator written one past the end */
    keep(b);
    free(b);
}

static void r_table(rec_t r) { /* 'R'  B03 heap-buffer-overflow read */
    if (!r.len) return;
    int *tab = calloc(8, sizeof(int));
    unsigned idx = r.p[0];
    if (idx <= 8) { /* should be < 8 */
        if (idx == 8) BUG(3);
        sink += tab[idx];
    }
    free(tab);
}

struct ent { char key; int val; };
static struct ent ents[] = {{'a', 1}, {'b', 2}, {'c', 3}, {'d', 4}, {'e', 5}, {'f', 6}};
static struct ent *find(char k) {
    for (unsigned i = 0; i < sizeof(ents) / sizeof(ents[0]); i++)
        if (ents[i].key == k) return &ents[i];
    return NULL;
}
static void r_lookup(rec_t r) { /* 'N'  B06 NULL dereference */
    if (!r.len) return;
    struct ent *e = find((char)r.p[0]);
    if (r.len >= 2 && !e) return; /* the check only exists on the long path */
    if (!e) BUG(6);
    sink += e->val;
}

static void r_vec(rec_t r) { /* 'K'  B09 stack-buffer-underflow */
    int vals[8] = {0};
    if (r.len < 2) return;
    int idx = ((int8_t)r.p[0] + (int8_t)r.p[1]) % 8; /* -7..7: stays inside ASan's redzone */
    if (idx < 8) { /* lower bound missing */
        if (idx < 0) BUG(9);
        vals[idx] = 1;
    }
    keep(vals);
}

static void r_walk(rec_t r) { /* 'W'  B16 loop: zero stride */
    if (!r.len) return;
    unsigned step = r.p[0];
    if (step == 0) BUG(16);
    for (unsigned i = 0; i < 100; i += step) sink += i;
}

/* -------------------------------------------------------------- medium -- */

struct obj { int kind; char tag[12]; };
static void r_obj(rec_t r) { /* 'U'  B04 heap-use-after-free read */
    if (r.len < 2) return;
    struct obj *o = malloc(sizeof(*o));
    o->kind = r.p[0];
    if (r.p[0] == 'X') free(o); /* "discard" */
    if (r.p[1] == 'Y') {
        if (r.p[0] == 'X') BUG(4);
        sink += o->kind;
    }
    if (r.p[0] != 'X') free(o);
}

static void r_drop(rec_t r) { /* 'D'  B05 double free */
    if (r.len < 4) return;
    char *b = malloc(32);
    keep(b); /* or the compiler drops the malloc/free pair */
    int gone = 0;
    if (r.p[0] == 0xFF) { free(b); gone = 1; }
    if (r.p[1] == r.p[2] || !gone) {
        if (gone) BUG(5);
        free(b);
    }
}

static void r_array(rec_t r) { /* 'I'  B07 integer overflow -> heap overflow */
    if (r.len < 2) return;
    unsigned count = (unsigned)r.p[0] << 8 | r.p[1];
    uint16_t total = (uint16_t)(count * 4); /* wraps */
    uint32_t *a = malloc(total ? total : 1);
    unsigned n = count < 64 ? count : 64;
    if (n * 4 > total) BUG(7);
    for (unsigned i = 0; i < n; i++) a[i] = i;
    keep(a);
    free(a);
}

static char gbuf[32];
static void r_global(rec_t r) { /* 'G'  B08 global-buffer-overflow */
    if (r.len < 2) return;
    unsigned off = r.p[0], n = r.p[1];
    if (n > r.len - 2) n = r.len - 2;
    if (off + n <= 40) { /* should be <= sizeof(gbuf) */
        if (off + n > sizeof(gbuf) && n) BUG(8);
        memcpy(gbuf + off, r.p + 2, n);
    }
    keep(gbuf);
}

static void r_free(rec_t r) { /* 'F'  B10 free of a stack address */
    if (r.len < 2) return;
    char local[8];
    int on_stack = r.p[0] == '!' && r.p[1] == '?';
    char *ptr = on_stack ? local : malloc(8);
    keep(local);
    if (on_stack) BUG(10);
    free(ptr);
}

static void r_copy(rec_t r) { /* 'C'  B11 strcpy heap overflow */
    if (r.len < 1 || r.p[0] != 'c') return;
    char tmp[256] = {0};
    memcpy(tmp, r.p + 1, r.len - 1);
    char *dst = malloc(16);
    if (strlen(tmp) >= 16) BUG(11);
    strcpy(dst, tmp);
    keep(dst);
    free(dst);
}

static void __attribute__((noinline)) dive(unsigned d) {
    volatile char frame[1024];
    frame[d & 1023] = (char)d;
    if (d) dive(d - 1);
    sink += frame[0];
}
static void r_nest(rec_t r) { /* 'Z'  B15 unbounded recursion -> stack overflow */
    if (r.len < 4 || r.p[0] != 'Z' || r.p[1] != 'Z') return;
    unsigned d = (unsigned)r.p[2] << 8 | r.p[3];
    if (d > 256) { BUG(15); d = 1u << 16; } /* "deep mode": 64 MB of frames */
    dive(d);
}

static void r_list(rec_t r) { /* 'P'  B17 loop: cycle in a linked list */
    if (r.len < 3 || r.p[0] != 'P' || r.p[1] != 'L') return;
    unsigned n = r.len - 2 < 8 ? r.len - 2 : 8;
    uint8_t next[8];
    for (unsigned i = 0; i < n; i++) next[i] = r.p[2 + i] == 0xFF ? 0xFF : r.p[2 + i] % n;
    /* the marker uses the same walk with a step budget, so it is exact */
    unsigned j = 0, steps = 0;
    while (j != 0xFF && steps <= n) { j = next[j]; steps++; }
    if (j != 0xFF) BUG(17);
    for (unsigned i = 0; i != 0xFF; i = next[i]) sink += i; /* no cycle check */
}

static void r_stride(rec_t r) { /* 'Q'  B18 loop: uint8 stride misses the end */
    if (r.len < 3 || r.p[2] != 0xA5) return;
    uint8_t i = r.p[0], end = r.p[1];
    if ((uint8_t)(end - i) & 1) BUG(18);
    while (i != end) { i += 2; sink += i; }
}

/* ---------------------------------------------------------------- hard -- */

static void r_len(rec_t r) { /* 'L'  B12 signed length -> huge memcpy */
    if (r.len < 6 || memcmp(r.p + 2, "LEN!", 4)) return;
    char buf[32];
    int16_t want = (int16_t)(r.p[0] << 8 | r.p[1]);
    if (want <= (int16_t)sizeof(buf)) {
        if (want < 0) BUG(12);
        memcpy(buf, r.p + 6, (size_t)want); /* negative -> 2^64 - k */
    }
    keep(buf);
}

struct node { int v; struct node *peer; };
static struct node *slots[8];
static uint8_t freed[8];
static void r_node_new(rec_t r) { /* 'n' */
    if (!r.len) return;
    unsigned s = r.p[0] & 7;
    if (slots[s] && !freed[s]) free(slots[s]);
    slots[s] = calloc(1, sizeof(struct node));
    freed[s] = 0;
}
static void r_node_del(rec_t r) { /* 'x' */
    if (!r.len) return;
    unsigned s = r.p[0] & 7;
    if (slots[s] && !freed[s]) { free(slots[s]); freed[s] = 1; } /* pointer kept */
}
static void r_node_set(rec_t r) { /* 'w'  B13 heap-use-after-free write */
    if (r.len < 2) return;
    unsigned s = r.p[0] & 7;
    if (!slots[s]) return;
    if (freed[s]) BUG(13);
    slots[s]->v = r.p[1];
}

static void r_vla(rec_t r) { /* 'V'  B14 huge VLA -> stack overflow */
    if (r.len < 7 || memcmp(r.p, "VLA\x01", 4)) return;
    unsigned sz = (unsigned)r.p[4] << 16 | r.p[5] << 8 | r.p[6];
    if (r.p[4] & 0x80) { BUG(14); sz = 16u << 20; } else sz &= 0xFFFF;
    char v[sz + 1];
    memset(v, 0, sz + 1);
    keep(v);
}

static int ishex(uint8_t c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static void r_str(rec_t r) { /* 'E'  B19 loop: escape parser stops advancing */
    if (r.len < 4 || memcmp(r.p, "STR\"", 4)) return;
    unsigned i = 4;
    while (i < r.len && r.p[i] != '"') {
        if (r.p[i] == '\\' && i + 1 < r.len && r.p[i + 1] == 'u') {
            if (i + 2 >= r.len || !ishex(r.p[i + 2])) {
                BUG(19);
                for (;;) sink++; /* "wait for more input" that never comes */
            }
            i += 2;
            continue;
        }
        sink += r.p[i++];
    }
}

static void r_sync(rec_t r) { /* 'T'  B20 loop: retry until checksum matches */
    if (r.len < 6 || memcmp(r.p, "SYNC", 4)) return;
    uint8_t sum = 0;
    for (unsigned i = 5; i < r.len; i++) sum += r.p[i];
    if (sum != r.p[4]) BUG(20);
    while (sum != r.p[4]) sink++; /* the payload never changes */
}

int main(void) {
    static uint8_t d[4096];
    size_t n = 0;
    ssize_t k;
    while (n < sizeof(d) && (k = read(0, d + n, sizeof(d) - n)) > 0) n += (size_t)k;
    if (n < 2 || d[0] != 'R' || d[1] != 'N') return 0;
    size_t pos = 2;
    for (int count = 0; count < 64 && pos + 2 <= n; count++) {
        rec_t r = {d + pos + 2, d[pos + 1]};
        if (r.len > n - pos - 2) r.len = (unsigned)(n - pos - 2);
        switch (d[pos]) {
        case 'S': r_name(r); break;
        case 'H': r_blob(r); break;
        case 'R': r_table(r); break;
        case 'N': r_lookup(r); break;
        case 'K': r_vec(r); break;
        case 'W': r_walk(r); break;
        case 'U': r_obj(r); break;
        case 'D': r_drop(r); break;
        case 'I': r_array(r); break;
        case 'G': r_global(r); break;
        case 'F': r_free(r); break;
        case 'C': r_copy(r); break;
        case 'Z': r_nest(r); break;
        case 'P': r_list(r); break;
        case 'Q': r_stride(r); break;
        case 'L': r_len(r); break;
        case 'n': r_node_new(r); break;
        case 'x': r_node_del(r); break;
        case 'w': r_node_set(r); break;
        case 'V': r_vla(r); break;
        case 'E': r_str(r); break;
        case 'T': r_sync(r); break;
        default: break;
        }
        pos += 2 + r.len;
    }
    return 0;
}
