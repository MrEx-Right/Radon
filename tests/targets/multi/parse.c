#include "parse.h"

int parse(const char *s, int n) {
    int depth = 0, best = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] == '[')
            depth++;
        else if (s[i] == ']')
            depth--;
        if (depth > best)
            best = depth;
        if (depth < 0)
            return -1;
    }
    return best;
}
