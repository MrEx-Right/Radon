#include <string.h>

#include "core/cov/bitmap.h"
#include "core/mut/rng.h"
#include "t.h"

static rn2_rng_t R;

static void fill(uint8_t *m, size_t n, unsigned density) {
    memset(m, 0, n);
    for (size_t i = 0; i < n; i++)
        if (rn2_rng_below(&R, 1000) < density)
            m[i] = (uint8_t)(1 + rn2_rng_below(&R, 255));
    /* also some fully populated and fully empty 128-byte runs */
    if (n >= 512)
        for (size_t i = 256; i < 384; i++)
            m[i] = (uint8_t)(i | 1);
}

static uint8_t bucket(uint8_t v) {
    if (v == 0) return 0;
    if (v == 1) return 1;
    if (v == 2) return 2;
    if (v == 3) return 4;
    if (v <= 7) return 8;
    if (v <= 15) return 16;
    if (v <= 31) return 32;
    if (v <= 127) return 64;
    return 128;
}

static void classify_buckets(void) {
    uint8_t m[256];
    for (int i = 0; i < 256; i++)
        m[i] = (uint8_t)i;
    rn2_classify(m, sizeof(m));
    for (int i = 0; i < 256; i++)
        CHECK_EQ(m[i], bucket((uint8_t)i), "%u");
}

static const size_t sizes[] = {128, 256, 384, 4096, 65536, 65536 + 128};
static const unsigned dens[] = {0, 1, 10, 300, 1000};

static void kernels_match_reference(void) {
    static uint8_t a[70000], b[70000], v1[70000], v2[70000];
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
        size_t n = sizes[si];
        for (size_t di = 0; di < sizeof(dens) / sizeof(dens[0]); di++) {
            for (int rep = 0; rep < 4; rep++) {
                fill(a, n, dens[di]);
                memcpy(b, a, n);
                rn2_classify(a, n);
                rn2_classify_ref(b, n);
                CHECK(!memcmp(a, b, n));

                CHECK_EQ(rn2_count_bytes(a, n), rn2_count_bytes_ref(a, n), "%u");
                CHECK_EQ(rn2_hash_map(a, n), rn2_hash_map_ref(a, n), "%08x");

                /* virgin map partly consumed by an earlier trace */
                memset(v1, 0xff, n);
                fill(b, n, dens[di] / 2 + 1);
                rn2_classify(b, n);
                rn2_has_new_bits_ref(v1, b, n);
                memcpy(v2, v1, n);
                CHECK_EQ(rn2_count_non_ff(v1, n), rn2_count_non_ff_ref(v1, n), "%u");
                int r1 = rn2_has_new_bits(v1, a, n);
                int r2 = rn2_has_new_bits_ref(v2, a, n);
                CHECK_EQ(r1, r2, "%d");
                CHECK(!memcmp(v1, v2, n));
                /* second time nothing is new */
                CHECK_EQ(rn2_has_new_bits(v1, a, n), 0, "%d");
            }
        }
    }
}

static void hash_is_position_keyed(void) {
    static uint8_t m[4096];
    memset(m, 0, sizeof(m));
    m[10] = 1;
    uint32_t h1 = rn2_hash_map(m, sizeof(m));
    m[10] = 0;
    m[11] = 1;
    uint32_t h2 = rn2_hash_map(m, sizeof(m));
    CHECK(h1 != h2);
    memset(m, 0, sizeof(m));
    m[4095] = 2;
    CHECK(rn2_hash_map(m, sizeof(m)) == rn2_hash_map_ref(m, sizeof(m)));
}

static void next_nonzero(void) {
    static uint8_t m[8192];
    memset(m, 0, sizeof(m));
    CHECK_EQ(rn2_next_nonzero(m, 0, sizeof(m)), sizeof(m), "%zu");
    m[5000] = 1;
    size_t p = rn2_next_nonzero(m, 0, sizeof(m));
    CHECK(p <= 5000 && p + 32 > 5000);
    CHECK_EQ(rn2_next_nonzero(m, 5024, sizeof(m)), sizeof(m), "%zu");
}

static void simplify_and_minimize(void) {
    uint8_t m[128] = {0}, bits[16];
    m[0] = 5;
    m[9] = 128;
    rn2_simplify(m, sizeof(m));
    CHECK(m[0] == 128 && m[9] == 128 && m[1] == 1);
    uint8_t t[128] = {0};
    t[3] = 1;
    t[127] = 9;
    rn2_minimize(bits, t, sizeof(t));
    CHECK(bits[0] == 0x08 && bits[15] == 0x80);
}

int main(void) {
    rn2_bitmap_init();
    rn2_rng_seed(&R, 4242);
    RUN(classify_buckets);
    RUN(kernels_match_reference);
    RUN(hash_is_position_keyed);
    RUN(next_nonzero);
    RUN(simplify_and_minimize);
    return t_done(rn2_bitmap_uses_avx2() ? "bitmap/avx2" : "bitmap/scalar");
}
