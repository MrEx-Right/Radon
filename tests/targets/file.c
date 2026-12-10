/* Reads its input from the file named by argv[1] (rn2 ... -- ./file @@);
 * crashes for contents starting with "FI". */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2)
        return 1;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp)
        return 1;
    char buf[16] = {0};
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    if (n >= 2 && buf[0] == 'F' && buf[1] == 'I')
        abort();
    return 0;
}
