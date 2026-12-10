/* Crashes (SIGSEGV) only for inputs starting with "RN2!": the fuzzer has to
 * discover the bytes one comparison at a time. The volatile reads keep the
 * compiler from merging the four byte tests into one 32-bit compare (clang
 * does that at -O2), which would leave no edge per byte to guide the fuzzer. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char raw[64];
    ssize_t n = read(0, raw, sizeof(raw));
    volatile const char *buf = raw;
    if (n >= 4 && buf[0] == 'R') {
        if (buf[1] == 'N') {
            if (buf[2] == '2') {
                if (buf[3] == '!') {
                    volatile int *p = NULL;
                    *p = 1;
                }
            }
        }
    }
    puts("ok");
    return 0;
}
