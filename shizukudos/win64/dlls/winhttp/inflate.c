/* SPDX-License-Identifier: GPL-2.0-only
 * gzip / deflate content decoding for the HTTP engine, with the vendored, unmodified LodePNG inflater
 * (src/vendor/lodepng/lodepng.c, zlib licence, (c) Lode Vandevenne). */
#include "shzhttp.h"

#define LODEPNG_NO_COMPILE_PNG
#define LODEPNG_NO_COMPILE_ALLOCATORS
#define LODEPNG_NO_COMPILE_DISK
#define LODEPNG_NO_COMPILE_CPP
#define LODEPNG_NO_COMPILE_ENCODER
#define LODEPNG_NO_COMPILE_ERROR_TEXT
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

#define OUTPUT_MAX (256u << 20)

static unsigned crc32_of(const unsigned char *p, size_t n)
{
    static unsigned table[256];
    unsigned c = 0xffffffffu, i, k;
    if (!table[1])
        for (i = 0; i < 256; ++i) {
            unsigned v = i;
            for (k = 0; k < 8; ++k) v = v & 1 ? (v >> 1) ^ 0xedb88320u : v >> 1;
            table[i] = v;
        }
    while (n--) c = table[(c ^ *p++) & 255] ^ (c >> 8);
    return c ^ 0xffffffffu;
}

static unsigned le32(const unsigned char *p) { return p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24; }

int hx_inflate(const unsigned char *in, size_t n, int gzip, unsigned char **out, size_t *outlen)
{
    LodePNGDecompressSettings s;
    unsigned err;
    size_t off = 10;
    memset(&s, 0, sizeof s);
    s.max_output_size = OUTPUT_MAX;
    *out = 0;
    *outlen = 0;
    if (!gzip) {
        /* "deflate" means a zlib stream (RFC 9110); some servers send a bare deflate stream instead */
        if (n >= 2 && (in[0] & 0x0f) == 8 && (((unsigned)in[0] << 8) | in[1]) % 31 == 0)
            err = lodepng_zlib_decompress(out, outlen, in, n, &s);
        else
            err = lodepng_inflate(out, outlen, in, n, &s);
    } else {
        unsigned flg;
        if (n < 18 || in[0] != 0x1f || in[1] != 0x8b || in[2] != 8) return 1;
        flg = in[3];
        if (flg & 4) off += 2 + (in[10] | (size_t)in[11] << 8);
        if (flg & 8) { while (off < n && in[off]) ++off; ++off; }
        if (flg & 16) { while (off < n && in[off]) ++off; ++off; }
        if (flg & 2) off += 2;
        if (off + 8 > n) return 1;
        err = lodepng_inflate(out, outlen, in + off, n - off - 8, &s);
        if (!err && (le32(in + n - 8) != crc32_of(*out, *outlen) || le32(in + n - 4) != (unsigned)*outlen)) err = 1;
    }
    if (err || *outlen > OUTPUT_MAX) {
        lodepng_free(*out);
        *out = 0;
        *outlen = 0;
        return 1;
    }
    return 0;
}
