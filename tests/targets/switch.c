/* Regression: v1 radon-cc injected code into .rodata jump tables, turning
 * every dense switch() into a SIGSEGV. Must print 40 for input "3". */
#include <stdio.h>

static int pick(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 20;
    case 2: return 30;
    case 3: return 40;
    case 4: return 50;
    case 5: return 60;
    case 6: return 70;
    default: return -1;
    }
}

int main(void) {
    int c = getchar();
    printf("%d\n", pick(c - '0'));
    return 0;
}
