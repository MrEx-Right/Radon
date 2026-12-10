/* Persistent mode with shared-memory test cases and a deferred fork server.
 * Crashes for inputs starting with "PS". Prints how many iterations ran in
 * this process when built without rn2-cc. */
#include <rn2.h>
#include <stdlib.h>
#include <string.h>

RN2_FUZZ_INIT();

static int target(const unsigned char *b, unsigned n) {
    if (n >= 2 && b[0] == 'P' && b[1] == 'S')
        abort();
    return n > 3 && b[3] == 'x';
}

int main(void) {
    static char big[1 << 16];
    memset(big, 1, sizeof(big)); /* "expensive" init before the fork point */
    RN2_INIT();
    while (RN2_LOOP(1000)) {
        unsigned len = RN2_FUZZ_LEN;
        unsigned char *buf = RN2_FUZZ_BUF;
        target(buf, len);
    }
    return big[7] - 1;
}
