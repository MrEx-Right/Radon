/* Loops forever when the input starts with 'H'; otherwise exits at once. */
#include <unistd.h>

int main(void) {
    char c = 0;
    if (read(0, &c, 1) == 1 && c == 'H')
        for (volatile int x = 0;; x++)
            ;
    return 0;
}
