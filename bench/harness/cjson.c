/* cJSON harness: parse, print, minify, compare round trip. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cJSON.h"

int main(void) {
    static char buf[1 << 20];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof(buf) - 1 && (r = read(0, buf + n, sizeof(buf) - 1 - n)) > 0)
        n += (size_t)r;
    buf[n] = 0;
    cJSON *j = cJSON_ParseWithLength(buf, n);
    if (j) {
        char *p = cJSON_Print(j);
        char *u = cJSON_PrintUnformatted(j);
        if (p) {
            cJSON_Minify(p);
            cJSON *k = cJSON_Parse(p);
            if (k) {
                cJSON_Compare(j, k, 1);
                cJSON_Delete(k);
            }
            free(p);
        }
        free(u);
        cJSON_Delete(j);
    }
    return 0;
}
