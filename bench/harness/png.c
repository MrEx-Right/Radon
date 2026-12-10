/* libpng harness: decode through the simplified API into RGBA. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "png.h"

int main(void) {
    static unsigned char buf[1 << 20];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof(buf) && (r = read(0, buf + n, sizeof(buf) - n)) > 0)
        n += (size_t)r;
    png_image img;
    memset(&img, 0, sizeof(img));
    img.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&img, buf, n))
        return 0;
    img.format = PNG_FORMAT_RGBA;
    size_t sz = PNG_IMAGE_SIZE(img);
    if (sz == 0 || sz > (64u << 20)) {
        png_image_free(&img);
        return 0;
    }
    void *out = malloc(sz);
    if (out)
        png_image_finish_read(&img, NULL, out, 0, NULL);
    free(out);
    png_image_free(&img);
    return 0;
}
