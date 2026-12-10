#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#include "core/mut/mutate.h"
#include "t.h"

static void havoc_bounds_and_determinism(void) {
    static uint8_t a[4096], b[4096];
    static const uint8_t other[] = "the quick brown fox jumps over the lazy dog";
    rn2_dict_t d = {0};
    rn2_dict_add(&d, (const uint8_t *)"MAGIC", 5);
    rn2_dict_add(&d, (const uint8_t *)"\xff\xfe", 2);
    rn2_rng_t r1, r2;
    rn2_rng_seed(&r1, 1);
    rn2_rng_seed(&r2, 1);
    int ok_len = 1, same = 1, changed = 0;
    for (int i = 0; i < 20000; i++) {
        uint32_t len = 1 + (uint32_t)(i % 200);
        memset(a, 'A', len);
        memset(b, 'A', len);
        uint32_t l1 = rn2_havoc(&r1, a, len, sizeof(a), 6, &d, other, sizeof(other) - 1);
        uint32_t l2 = rn2_havoc(&r2, b, len, sizeof(b), 6, &d, other, sizeof(other) - 1);
        if (l1 < 1 || l1 > sizeof(a))
            ok_len = 0;
        if (l1 != l2 || memcmp(a, b, l1))
            same = 0;
        int diff = l1 != len;
        for (uint32_t k = 0; k < l1 && !diff; k++)
            diff = a[k] != 'A';
        changed += diff;
    }
    CHECK(ok_len);
    CHECK(same);
    CHECK(changed > 1000);
    /* tiny capacity must be respected */
    for (int i = 0; i < 5000; i++) {
        memset(a, 'B', 8);
        uint32_t l = rn2_havoc(&r1, a, 8, 16, 7, &d, NULL, 0);
        if (l < 1 || l > 16)
            ok_len = 0;
    }
    CHECK(ok_len);
    rn2_dict_free(&d);
}

static void block_len(void) {
    rn2_rng_t r;
    rn2_rng_seed(&r, 3);
    int ok = 1;
    for (int i = 0; i < 100000; i++) {
        uint32_t lim = 1 + (uint32_t)(i % 5000);
        uint32_t v = rn2_choose_block_len(&r, lim);
        if (v < 1 || v > lim)
            ok = 0;
    }
    CHECK(ok);
}

static void redundancy_filters(void) {
    CHECK(rn2_could_be_bitflip(0));
    CHECK(rn2_could_be_bitflip(1));
    CHECK(rn2_could_be_bitflip(0x80));
    CHECK(rn2_could_be_bitflip(0x3 << 5));
    CHECK(rn2_could_be_bitflip(0xf << 3));
    CHECK(rn2_could_be_bitflip(0xff00));
    CHECK(rn2_could_be_bitflip(0xffffffff));
    CHECK(!rn2_could_be_bitflip(5));
    CHECK(!rn2_could_be_bitflip(0xff << 4));
    CHECK(rn2_could_be_arith(10, 13, 1));
    CHECK(!rn2_could_be_arith(10, 100, 1));
    CHECK(rn2_could_be_interest(5, 0x7f, 1, 0));
    CHECK(!rn2_could_be_interest(5, 0x55, 1, 0));
}

static void dictionary_file(void) {
    char path[] = "/tmp/rn2-dict-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    const char *txt = "# comment\n"
                      "kw1=\"GET\"\n"
                      "kw2@1 = \"\\x00\\xffZ\"\n"
                      "\"plain\"\n"
                      "esc=\"a\\\"b\\\\c\"\n";
    CHECK(write(fd, txt, strlen(txt)) == (ssize_t)strlen(txt));
    close(fd);
    rn2_dict_t d = {0};
    char err[256] = "";
    int n = rn2_dict_load(&d, path, err, sizeof(err));
    CHECK_EQ(n, 4, "%d");
    if (n == 4) {
        CHECK(d.tok[0].len == 3 && !memcmp(d.tok[0].data, "GET", 3));
        CHECK(d.tok[1].len == 3 && !memcmp(d.tok[1].data, "\x00\xffZ", 3));
        CHECK(d.tok[2].len == 5 && !memcmp(d.tok[2].data, "plain", 5));
        CHECK(d.tok[3].len == 5 && !memcmp(d.tok[3].data, "a\"b\\c", 5));
    }
    rn2_dict_free(&d);

    fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(write(fd, "bad line\n", 9) == 9);
    close(fd);
    rn2_dict_t d2 = {0};
    CHECK(rn2_dict_load(&d2, path, err, sizeof(err)) < 0);
    CHECK(strstr(err, ":1:") != NULL);
    rn2_dict_free(&d2);
    unlink(path);
}

int main(void) {
    RUN(havoc_bounds_and_determinism);
    RUN(block_len);
    RUN(redundancy_filters);
    RUN(dictionary_file);
    return t_done("mutate");
}
