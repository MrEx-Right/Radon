/* Crashes (SIGSEGV) only for inputs starting with "RN2!": the fuzzer has to
 * discover the bytes one comparison at a time. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char buf[64];
    ssize_t n = read(0, buf, sizeof(buf));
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
