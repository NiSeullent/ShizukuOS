/* SPDX-License-Identifier: GPL-2.0-only
 * PNG writing for the snipping tool: the vendored, unmodified LodePNG (src/vendor/lodepng, zlib licence, (c) Lode
 * Vandevenne), encoder only, with its allocations in the Win64 CRT. */
#include "shzcrt.h"
#include <windows.h>
#include <stdint.h>
#define LODEPNG_NO_COMPILE_ALLOCATORS
#define LODEPNG_NO_COMPILE_DISK
#define LODEPNG_NO_COMPILE_CPP
#define LODEPNG_NO_COMPILE_DECODER
#define LODEPNG_NO_COMPILE_ERROR_TEXT
void *lodepng_malloc(size_t size) { return shz_malloc(size); }
void *lodepng_realloc(void *ptr, size_t new_size) { return shz_realloc(ptr, new_size); }
void lodepng_free(void *ptr) { shz_free(ptr); }
#include "../../../../src/vendor/lodepng/lodepng.c"

/* rows: top-down 0x00RRGGBB, stride pixels apart */
int snip_write_png(const WCHAR *path, const uint32_t *rows, int w, int h, int stride)
{
    unsigned char *rgb, *png = 0;
    size_t n = 0;
    HANDLE f;
    DWORD put = 0;
    int x, y, ok = 0;
    rgb = shz_malloc((size_t)w * h * 3);
    if (!rgb) return 0;
    for (y = 0; y < h; ++y)
        for (x = 0; x < w; ++x) {
            const uint32_t p = rows[(size_t)y * stride + x];
            unsigned char *d = rgb + ((size_t)y * w + x) * 3;
            d[0] = (unsigned char)(p >> 16);
            d[1] = (unsigned char)(p >> 8);
            d[2] = (unsigned char)p;
        }
    if (!lodepng_encode_memory(&png, &n, rgb, (unsigned)w, (unsigned)h, LCT_RGB, 8) && n < 0x7fffffff) {
        f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            ok = WriteFile(f, png, (DWORD)n, &put, NULL) && put == (DWORD)n;
            CloseHandle(f);
            if (!ok) DeleteFileW(path);
        }
    }
    shz_free(png);
    shz_free(rgb);
    return ok;
}
