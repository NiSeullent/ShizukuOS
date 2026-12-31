/* SPDX-License-Identifier: GPL-2.0-only
 * user32: PNG-compressed icon and cursor images (Windows Vista and later), decoded with the vendored, unmodified
 * LodePNG (src/vendor/lodepng/lodepng.c, zlib licence, (c) Lode Vandevenne). */
#include "user32_int.h"

#define LODEPNG_NO_COMPILE_ENCODER
#define LODEPNG_NO_COMPILE_ALLOCATORS
#define LODEPNG_NO_COMPILE_DISK
#define LODEPNG_NO_COMPILE_CPP
#define LODEPNG_NO_COMPILE_ERROR_TEXT
#define LODEPNG_NO_COMPILE_ANCILLARY_CHUNKS
void *lodepng_malloc(size_t size);
void *lodepng_malloc(size_t size) { return HeapAlloc(GetProcessHeap(), 0, size ? size : 1); }
void *lodepng_realloc(void *ptr, size_t size);
void *lodepng_realloc(void *ptr, size_t size)
{
    return ptr ? HeapReAlloc(GetProcessHeap(), 0, ptr, size) : lodepng_malloc(size);
}
void lodepng_free(void *ptr);
void lodepng_free(void *ptr) { if (ptr) HeapFree(GetProcessHeap(), 0, ptr); }
#include "../../../../src/vendor/lodepng/lodepng.c"

/* A PNG image as heap-allocated top-down 0xAARRGGBB pixels, or NULL. Images larger than 1024 px are refused. */
uint32_t *u32_png_argb(const uint8_t *data, size_t size, int *w, int *h)
{
    unsigned char *rgba = NULL;
    unsigned iw = 0, ih = 0, i;
    LodePNGState state;
    uint32_t *out;
    unsigned err;
    lodepng_state_init(&state);
    err = lodepng_inspect(&iw, &ih, &state, data, size);
    lodepng_state_cleanup(&state);
    if (err || !iw || !ih || iw > 1024 || ih > 1024) return NULL;
    if (lodepng_decode32(&rgba, &iw, &ih, data, size)) {
        lodepng_free(rgba);
        return NULL;
    }
    out = HeapAlloc(GetProcessHeap(), 0, (size_t)iw * ih * 4);
    if (out)
        for (i = 0; i < iw * ih; ++i)
            out[i] = (uint32_t)rgba[4 * i + 3] << 24 | (uint32_t)rgba[4 * i] << 16 | (uint32_t)rgba[4 * i + 1] << 8 |
                     rgba[4 * i + 2];
    lodepng_free(rgba);
    *w = (int)iw;
    *h = (int)ih;
    return out;
}
