/* First byte selects how to die: F=SIGFPE, I=SIGILL, B=SIGBUS, A=abort,
 * E=exit(77) (for -e 77); anything else returns normally. */
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char c = 0;
    volatile int zero = 0, seven = 7;
    if (read(0, &c, 1) != 1)
        return 0;
    switch (c) {
    case 'F': return seven / zero;
    case 'I': __builtin_trap();
    case 'B': raise(SIGBUS); break;
    case 'A': abort();
    case 'E': exit(77);
    }
    return 0;
}
