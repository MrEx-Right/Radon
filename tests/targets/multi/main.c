/* Multi-file target: crashes when brackets nest 3 deep. */
#include <stdlib.h>
#include <unistd.h>

#include "parse.h"

int main(void) {
    char buf[128];
    ssize_t n = read(0, buf, sizeof(buf));
    if (n > 0 && parse(buf, (int)n) >= 3)
        abort();
    return 0;
}
