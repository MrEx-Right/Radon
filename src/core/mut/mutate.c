#include "core/mut/mutate.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/util/util.h"
#include "rn2/config.h"

const int8_t rn2_interesting8[] = {-128, -1, 0, 1, 16, 32, 64, 100, 127};
const int16_t rn2_interesting16[] = {-128,  -1,   0,    1,    16,    32,   64,    100,  127,
                                     -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767};
const int32_t rn2_interesting32[] = {-128,       -1,         0,      1,     16,         32,
                                     64,         100,        127,    -32768, -129,      128,
                                     255,        256,        512,    1000,   1024,      4096,
                                     32767,      INT32_MIN,  -100663046, -32769, 32768, 65535,
                                     65536,      100663045,  INT32_MAX};
const uint32_t rn2_n_interesting8 = RN2_ARRAY_LEN(rn2_interesting8);
const uint32_t rn2_n_interesting16 = RN2_ARRAY_LEN(rn2_interesting16);
const uint32_t rn2_n_interesting32 = RN2_ARRAY_LEN(rn2_interesting32);

/* ------------------------------------------------------------ dictionary */

void rn2_dict_add(rn2_dict_t *d, const uint8_t *data, uint32_t len) {
    if (!len || len > RN2_MAX_TOKEN)
        return;
    for (uint32_t i = 0; i < d->n; i++)
        if (d->tok[i].len == len && !memcmp(d->tok[i].data, data, len))
            return;
    if (d->n == d->cap) {
        d->cap = d->cap ? d->cap * 2 : 64;
        d->tok = rn2_realloc(d->tok, d->cap * sizeof(rn2_token_t));
    }
    d->tok[d->n].data = rn2_alloc(len);
    memcpy(d->tok[d->n].data, data, len);
    d->tok[d->n].len = len;
    d->n++;
}

void rn2_dict_free(rn2_dict_t *d) {
    for (uint32_t i = 0; i < d->n; i++)
        free(d->tok[i].data);
    free(d->tok);
    memset(d, 0, sizeof(*d));
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = tolower(c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

int rn2_dict_load(rn2_dict_t *d, const char *path, char *err, size_t errcap) {
    uint32_t before = d->n;
    if (rn2_is_dir(path)) {
        DIR *dir = opendir(path);
        if (!dir) {
            snprintf(err, errcap, "cannot open dictionary directory %s", path);
            return -1;
        }
        struct dirent *de;
        while ((de = readdir(dir))) {
            if (de->d_name[0] == '.')
                continue;
            char *p = rn2_fmt("%s/%s", path, de->d_name);
            size_t len;
            uint8_t *data = rn2_read_file(p, &len, RN2_MAX_TOKEN + 1);
            if (data && len && len <= RN2_MAX_TOKEN)
                rn2_dict_add(d, data, (uint32_t)len);
            free(data);
            free(p);
        }
        closedir(dir);
        return (int)(d->n - before);
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        snprintf(err, errcap, "cannot open dictionary %s", path);
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    int lineno = 0;
    while (getline(&line, &cap, fp) > 0) {
        lineno++;
        char *p = line;
        while (isspace((unsigned char)*p))
            p++;
        if (!*p || *p == '#')
            continue;
        if (*p != '"') { /* optional name[@level]= */
            while (isalnum((unsigned char)*p) || *p == '_' || *p == '@' || *p == '.')
                p++;
            while (isspace((unsigned char)*p))
                p++;
            if (*p != '=') {
                snprintf(err, errcap, "%s:%d: expected name=\"value\"", path, lineno);
                fclose(fp);
                free(line);
                return -1;
            }
            p++;
            while (isspace((unsigned char)*p))
                p++;
        }
        if (*p != '"') {
            snprintf(err, errcap, "%s:%d: value must be quoted", path, lineno);
            fclose(fp);
            free(line);
            return -1;
        }
        p++;
        uint8_t tok[RN2_MAX_TOKEN];
        uint32_t n = 0;
        int ok = 0;
        while (*p) {
            if (*p == '"') {
                ok = 1;
                break;
            }
            int c = (unsigned char)*p++;
            if (c == '\\') {
                if (*p == 'x' && hexval(p[1]) >= 0 && hexval(p[2]) >= 0) {
                    c = hexval(p[1]) * 16 + hexval(p[2]);
                    p += 3;
                } else if (*p == '\\' || *p == '"') {
                    c = (unsigned char)*p++;
                } else {
                    snprintf(err, errcap, "%s:%d: bad escape", path, lineno);
                    fclose(fp);
                    free(line);
                    return -1;
                }
            }
            if (n == RN2_MAX_TOKEN) {
                snprintf(err, errcap, "%s:%d: token longer than %d bytes", path, lineno, RN2_MAX_TOKEN);
                fclose(fp);
                free(line);
                return -1;
            }
            tok[n++] = (uint8_t)c;
        }
        if (!ok) {
            snprintf(err, errcap, "%s:%d: unterminated string", path, lineno);
            fclose(fp);
            free(line);
            return -1;
        }
        rn2_dict_add(d, tok, n);
    }
    free(line);
    fclose(fp);
    return (int)(d->n - before);
}

/* --------------------------------------------------------------- havoc */

static inline uint32_t R(rn2_rng_t *r, uint32_t n) { return (uint32_t)rn2_rng_below(r, n); }

static inline uint16_t swap16(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t swap32(uint32_t x) { return __builtin_bswap32(x); }

uint32_t rn2_choose_block_len(rn2_rng_t *r, uint32_t limit) {
    uint32_t lo, hi;
    switch (R(r, 3)) {
    case 0: lo = 1; hi = 32; break;
    case 1: lo = 32; hi = 128; break;
    default:
        if (R(r, 10)) { lo = 128; hi = 1500; }
        else { lo = 1500; hi = 32768; }
        break;
    }
    if (lo >= limit)
        lo = 1;
    hi = RN2_MIN(hi, limit);
    return lo + R(r, hi - lo + 1);
}

static uint8_t scratch[RN2_MAX_INPUT];

/* Rewrite one ASCII integer found at or after a random position. */
static uint32_t mutate_ascii_int(rn2_rng_t *r, uint8_t *buf, uint32_t len, uint32_t cap) {
    uint32_t start = R(r, len), s = start;
    while (s < len && !isdigit(buf[s]))
        s++;
    if (s == len)
        return len;
    uint32_t e = s;
    while (e < len && e - s < 18 && isdigit(buf[e]))
        e++;
    int neg = s > 0 && buf[s - 1] == '-';
    long long v = 0;
    for (uint32_t i = s; i < e; i++)
        v = v * 10 + (buf[i] - '0');
    if (neg)
        v = -v;
    switch (R(r, 6)) {
    case 0: v += 1 + R(r, RN2_ARITH_MAX); break;
    case 1: v -= 1 + R(r, RN2_ARITH_MAX); break;
    case 2: v = rn2_interesting32[R(r, rn2_n_interesting32)]; break;
    case 3: v = -v; break;
    case 4: v *= 2; break;
    default: v = (long long)rn2_rng_next(r) >> R(r, 63); break;
    }
    char num[32];
    int n = snprintf(num, sizeof(num), "%lld", v);
    uint32_t from = neg ? s - 1 : s;
    uint32_t old = e - from;
    if (len - old + (uint32_t)n > cap)
        return len;
    memmove(buf + from + n, buf + e, len - e);
    memcpy(buf + from, num, (size_t)n);
    return len - old + (uint32_t)n;
}

enum { OPS = 18 };

uint32_t rn2_havoc(rn2_rng_t *r, uint8_t *buf, uint32_t len, uint32_t cap, unsigned stack_pow,
                   const rn2_dict_t *d, const uint8_t *other, uint32_t other_len) {
    uint32_t stack = 1u << (1 + R(r, stack_pow ? stack_pow : 7));
    if (!len) {
        buf[0] = (uint8_t)R(r, 256);
        len = 1;
    }
    for (uint32_t i = 0; i < stack; i++) {
        switch (R(r, OPS)) {
        case 0: /* flip a bit */
            buf[R(r, len)] ^= (uint8_t)(128u >> R(r, 8));
            break;
        case 1: /* interesting byte */
            buf[R(r, len)] = (uint8_t)rn2_interesting8[R(r, rn2_n_interesting8)];
            break;
        case 2: /* interesting word, random endian */
            if (len >= 2) {
                uint16_t v = (uint16_t)rn2_interesting16[R(r, rn2_n_interesting16)];
                if (R(r, 2))
                    v = swap16(v);
                memcpy(buf + R(r, len - 1), &v, 2);
            }
            break;
        case 3: /* interesting dword, random endian */
            if (len >= 4) {
                uint32_t v = (uint32_t)rn2_interesting32[R(r, rn2_n_interesting32)];
                if (R(r, 2))
                    v = swap32(v);
                memcpy(buf + R(r, len - 3), &v, 4);
            }
            break;
        case 4: { /* byte arithmetic */
            uint32_t p = R(r, len);
            uint8_t delta = (uint8_t)(1 + R(r, RN2_ARITH_MAX));
            buf[p] = R(r, 2) ? (uint8_t)(buf[p] + delta) : (uint8_t)(buf[p] - delta);
            break;
        }
        case 5: /* word arithmetic, random endian */
            if (len >= 2) {
                uint32_t p = R(r, len - 1);
                uint16_t v, delta = (uint16_t)(1 + R(r, RN2_ARITH_MAX));
                memcpy(&v, buf + p, 2);
                int be = R(r, 2);
                if (be) v = swap16(v);
                v = R(r, 2) ? (uint16_t)(v + delta) : (uint16_t)(v - delta);
                if (be) v = swap16(v);
                memcpy(buf + p, &v, 2);
            }
            break;
        case 6: /* dword arithmetic, random endian */
            if (len >= 4) {
                uint32_t p = R(r, len - 3);
                uint32_t v, delta = 1 + R(r, RN2_ARITH_MAX);
                memcpy(&v, buf + p, 4);
                int be = R(r, 2);
                if (be) v = swap32(v);
                v = R(r, 2) ? v + delta : v - delta;
                if (be) v = swap32(v);
                memcpy(buf + p, &v, 4);
            }
            break;
        case 7: /* random non-zero xor */
            buf[R(r, len)] ^= (uint8_t)(1 + R(r, 255));
            break;
        case 8: /* delete a block */
            if (len >= 2) {
                uint32_t dl = rn2_choose_block_len(r, len - 1);
                uint32_t from = R(r, len - dl + 1);
                memmove(buf + from, buf + from + dl, len - from - dl);
                len -= dl;
            }
            break;
        case 9: { /* clone or insert a block */
            int clone = R(r, 4) != 0;
            uint32_t cl = clone ? rn2_choose_block_len(r, len) : rn2_choose_block_len(r, 32768);
            if (len + cl > cap)
                break;
            uint32_t to = R(r, len + 1);
            if (clone) {
                uint32_t from = R(r, len - cl + 1);
                memcpy(scratch, buf + from, cl);
                memmove(buf + to + cl, buf + to, len - to);
                memcpy(buf + to, scratch, cl);
            } else {
                memmove(buf + to + cl, buf + to, len - to);
                memset(buf + to, R(r, 2) ? (int)R(r, 256) : buf[R(r, len)], cl);
            }
            len += cl;
            break;
        }
        case 10: /* overwrite a block with a copy or a constant */
            if (len >= 2) {
                uint32_t cl = rn2_choose_block_len(r, len - 1);
                uint32_t from = R(r, len - cl + 1), to = R(r, len - cl + 1);
                if (R(r, 4)) {
                    if (from != to)
                        memmove(buf + to, buf + from, cl);
                } else {
                    memset(buf + to, R(r, 2) ? (int)R(r, 256) : buf[R(r, len)], cl);
                }
            }
            break;
        case 11: /* dictionary overwrite */
            if (d && d->n) {
                const rn2_token_t *t = &d->tok[R(r, d->n)];
                if (t->len <= len)
                    memcpy(buf + R(r, len - t->len + 1), t->data, t->len);
            }
            break;
        case 12: /* dictionary insert */
            if (d && d->n) {
                const rn2_token_t *t = &d->tok[R(r, d->n)];
                if (len + t->len <= cap) {
                    uint32_t to = R(r, len + 1);
                    memmove(buf + to + t->len, buf + to, len - to);
                    memcpy(buf + to, t->data, t->len);
                    len += t->len;
                }
            }
            break;
        case 13: /* splice: overwrite with a chunk of another input */
            if (other && other_len >= 2 && len >= 2) {
                uint32_t cl = rn2_choose_block_len(r, RN2_MIN(len, other_len) - 1);
                uint32_t from = R(r, other_len - cl + 1), to = R(r, len - cl + 1);
                memcpy(buf + to, other + from, cl);
            }
            break;
        case 14: /* splice: insert a chunk of another input */
            if (other && other_len >= 2) {
                uint32_t cl = rn2_choose_block_len(r, other_len - 1);
                if (len + cl > cap)
                    break;
                uint32_t from = R(r, other_len - cl + 1), to = R(r, len + 1);
                memmove(buf + to + cl, buf + to, len - to);
                memcpy(buf + to, other + from, cl);
                len += cl;
            }
            break;
        case 15: /* ASCII integer */
            len = mutate_ascii_int(r, buf, len, cap);
            break;
        case 16: /* swap two bytes */
            if (len >= 2) {
                uint32_t a = R(r, len), b = R(r, len);
                uint8_t t = buf[a];
                buf[a] = buf[b];
                buf[b] = t;
            }
            break;
        default: /* random byte */
            buf[R(r, len)] = (uint8_t)R(r, 256);
            break;
        }
    }
    return len;
}

/* -------------------------------------------------- redundancy filters */

int rn2_could_be_bitflip(uint32_t xv) {
    if (!xv)
        return 1;
    uint32_t sh = 0;
    while (!(xv & 1)) {
        sh++;
        xv >>= 1;
    }
    if (xv == 1 || xv == 3 || xv == 15)
        return 1;
    if (sh & 7)
        return 0;
    return xv == 0xff || xv == 0xffff || xv == 0xffffffff;
}

int rn2_could_be_arith(uint32_t old_val, uint32_t new_val, uint8_t blen) {
    uint32_t diffs = 0, ov = 0, nv = 0;
    if (old_val == new_val)
        return 1;
    for (uint8_t i = 0; i < blen; i++) {
        uint8_t a = (uint8_t)(old_val >> (8 * i)), b = (uint8_t)(new_val >> (8 * i));
        if (a != b) {
            diffs++;
            ov = a;
            nv = b;
        }
    }
    if (diffs == 1 && ((uint8_t)(ov - nv) <= RN2_ARITH_MAX || (uint8_t)(nv - ov) <= RN2_ARITH_MAX))
        return 1;
    if (blen == 1)
        return 0;
    diffs = 0;
    for (uint8_t i = 0; i < blen / 2; i++) {
        uint16_t a = (uint16_t)(old_val >> (16 * i)), b = (uint16_t)(new_val >> (16 * i));
        if (a != b) {
            diffs++;
            ov = a;
            nv = b;
        }
    }
    if (diffs == 1) {
        if ((uint16_t)(ov - nv) <= RN2_ARITH_MAX || (uint16_t)(nv - ov) <= RN2_ARITH_MAX)
            return 1;
        ov = swap16((uint16_t)ov);
        nv = swap16((uint16_t)nv);
        if ((uint16_t)(ov - nv) <= RN2_ARITH_MAX || (uint16_t)(nv - ov) <= RN2_ARITH_MAX)
            return 1;
    }
    if (blen == 4) {
        if (old_val - new_val <= RN2_ARITH_MAX || new_val - old_val <= RN2_ARITH_MAX)
            return 1;
        uint32_t a = swap32(old_val), b = swap32(new_val);
        if (a - b <= RN2_ARITH_MAX || b - a <= RN2_ARITH_MAX)
            return 1;
    }
    return 0;
}

int rn2_could_be_interest(uint32_t old_val, uint32_t new_val, uint8_t blen, int check_le) {
    if (old_val == new_val)
        return 1;
    for (uint8_t i = 0; i < blen; i++)
        for (uint32_t j = 0; j < rn2_n_interesting8; j++) {
            uint32_t tval = (old_val & ~(0xffu << (i * 8))) |
                            (((uint8_t)rn2_interesting8[j]) << (i * 8));
            if (new_val == tval)
                return 1;
        }
    if (blen == 2 && !check_le)
        return 0;
    for (uint8_t i = 0; i + 1 < blen; i++)
        for (uint32_t j = 0; j < rn2_n_interesting16; j++) {
            uint32_t tval = (old_val & ~(0xffffu << (i * 8))) |
                            (((uint16_t)rn2_interesting16[j]) << (i * 8));
            if (new_val == tval)
                return 1;
            if (blen > 2) {
                tval = (old_val & ~(0xffffu << (i * 8))) |
                       (swap16((uint16_t)rn2_interesting16[j]) << (i * 8));
                if (new_val == tval)
                    return 1;
            }
        }
    if (blen == 4 && check_le)
        for (uint32_t j = 0; j < rn2_n_interesting32; j++)
            if (new_val == (uint32_t)rn2_interesting32[j])
                return 1;
    return 0;
}
