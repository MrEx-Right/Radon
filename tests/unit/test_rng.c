#include <string.h>

#include "core/mut/rng.h"
#include "t.h"

static void asm_matches_reference(void) {
    rn2_rng_t a, b;
    rn2_rng_seed(&a, 12345);
    memcpy(&b, &a, sizeof(a));
    int same = 1;
    for (int i = 0; i < 1000000; i++)
        if (rn2_rng_next(&a) != rn2_rng_next_ref(&b))
            same = 0;
    CHECK(same);
    CHECK(!memcmp(&a, &b, sizeof(a)));
}

static void seeding(void) {
    rn2_rng_t a, b;
    CHECK_EQ((unsigned long long)rn2_rng_seed(&a, 7), 7ull, "%llu");
    rn2_rng_seed(&b, 7);
    CHECK(rn2_rng_next(&a) == rn2_rng_next(&b));
    CHECK(rn2_rng_seed(&a, 0) != 0); /* random seed reported back */
}

static void below_in_range_and_uniform(void) {
    rn2_rng_t r;
    rn2_rng_seed(&r, 99);
    unsigned hist[10] = {0};
    int ok = 1;
    for (int i = 0; i < 1000000; i++) {
        uint64_t v = rn2_rng_below(&r, 10);
        if (v >= 10)
            ok = 0;
        else
            hist[v]++;
    }
    CHECK(ok);
    for (int i = 0; i < 10; i++)
        CHECK(hist[i] > 98000 && hist[i] < 102000);
    for (uint64_t n = 1; n < 1000; n += 37)
        CHECK(rn2_rng_below(&r, n) < n);
    CHECK(rn2_rng_below(&r, 1) == 0);
}

int main(void) {
    RUN(asm_matches_reference);
    RUN(seeding);
    RUN(below_in_range_and_uniform);
    return t_done("rng");
}
