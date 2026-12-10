/* Persistent mode reading stdin with read(2) each iteration. Crashes for
 * inputs starting with "PI". */
#include <rn2.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[256];
    while (RN2_LOOP(1000)) {
        ssize_t n = read(0, buf, sizeof(buf));
        if (n >= 2 && buf[0] == 'P' && buf[1] == 'I')
            abort();
    }
    return 0;
}
