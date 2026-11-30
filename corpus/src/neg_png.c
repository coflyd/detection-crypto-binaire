/* neg_png: a realistic NON-cryptographic program: encodes a 4x4 grey image to PNG in memory
 * with libpng 1.6 (which itself uses zlib: DEFLATE, Adler-32 and CRC-32 for every chunk).
 * Expected: CRC32 recognised as NOT cryptographic, and no cryptographic family announced. */
#include "common.h"
#include <png.h>

struct buf { unsigned char data[4096]; size_t n; };

static void write_cb(png_structp p, png_bytep d, png_size_t n) {
    struct buf *b = png_get_io_ptr(p);
    if (b->n + n <= sizeof b->data) { memcpy(b->data + b->n, d, n); }
    b->n += n;
}
static void flush_cb(png_structp p) { (void)p; }

int main(void) {
    static struct buf out;
    png_structp p = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    png_infop info = png_create_info_struct(p);
    CHECK(p && info);
    if (setjmp(png_jmpbuf(p))) return 1;
    png_set_write_fn(p, &out, write_cb, flush_cb);
    png_set_IHDR(p, info, 4, 4, 8, PNG_COLOR_TYPE_GRAY, PNG_INTERLACE_NONE,
                 PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
    png_write_info(p, info);
    png_byte row[4] = {0, 85, 170, 255};
    for (int y = 0; y < 4; y++) png_write_row(p, row);
    png_write_end(p, NULL);
    png_destroy_write_struct(&p, &info);
    CHECK(out.n > 8 && out.n <= sizeof out.data && memcmp(out.data, "\x89PNG\r\n\x1a\n", 8) == 0);
    printf("neg_png: libpng %s, %zu-byte PNG OK\n", png_get_libpng_ver(NULL), out.n);
    return 0;
}
