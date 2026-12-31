/* SPDX-License-Identifier: GPL-2.0-only
 * Animated GIF for Sapphire: a bounds scan of a file before the decoder sees it, and an encoder (GIF89a, one fixed
 * 6x7x6 colour table with ordered dithering, LZW). No Win32 and no allocation: the caller owns the encoder state and
 * receives the bytes through a sink, so tests/test_sapphire.c runs both on the host. */
#ifndef SAPPHIRE_GIF_H
#define SAPPHIRE_GIF_H
#include <stddef.h>
#include <stdint.h>

/* Walks the block structure without decompressing: canvas size and number of frames. A decoder allocates
 * width * height * frames, which a tiny file can make enormous, so the viewer checks this product first.
 * Returns 0 when the bytes are not a GIF or the structure runs past the end. */
static inline int sap_gif_scan(const uint8_t *d, size_t len, uint32_t *w, uint32_t *h, uint32_t *frames)
{
    size_t at = 13;
    *w = *h = *frames = 0;
    if (len < 14 || d[0] != 'G' || d[1] != 'I' || d[2] != 'F' || d[3] != '8' || (d[4] != '7' && d[4] != '9') || d[5] != 'a')
        return 0;
    *w = (uint32_t)d[6] | (uint32_t)d[7] << 8;
    *h = (uint32_t)d[8] | (uint32_t)d[9] << 8;
    if (d[10] & 0x80) at += (size_t)3 << ((d[10] & 7) + 1);
    while (at < len) {
        uint8_t kind = d[at++];
        if (kind == 0x3B) return 1;
        if (kind == 0x21) {                            /* extension: label, then sub-blocks */
            if (at >= len) return 0;
            ++at;
        } else if (kind == 0x2C) {                     /* image descriptor, optional colour table, LZW minimum size */
            if (len - at < 9) return 0;
            if (d[at + 8] & 0x80) at += (size_t)3 << ((d[at + 8] & 7) + 1);
            at += 10;
            ++*frames;
        } else
            return 0;
        for (;;) {                                     /* sub-blocks end with a zero length */
            uint8_t n;
            if (at >= len) return *frames != 0;        /* a truncated last frame: the decoder stops there too */
            n = d[at++];
            if (!n) break;
            at += n;
        }
    }
    return *frames != 0;
}

#define SGIF_HASH 5003

typedef int (*sgif_sink)(void *ctx, const uint8_t *p, size_t n);   /* 0 on failure */

typedef struct sgif {
    sgif_sink put;
    void *ctx;
    int failed, w, h;
    uint32_t bits, nbits;                   /* pending LZW bits */
    uint8_t block[256];
    int blen;
    int32_t key[SGIF_HASH];
    uint16_t code[SGIF_HASH];
} sgif;

static inline void sgif_out(sgif *g, const uint8_t *p, size_t n)
{
    if (!g->failed && !g->put(g->ctx, p, n)) g->failed = 1;
}
static inline void sgif_byte(sgif *g, uint8_t b)
{
    g->block[++g->blen] = b;
    if (g->blen == 255) {
        g->block[0] = 255;
        sgif_out(g, g->block, 256);
        g->blen = 0;
    }
}
static inline void sgif_code(sgif *g, uint32_t code, int width)
{
    g->bits |= code << g->nbits;
    g->nbits += (uint32_t)width;
    while (g->nbits >= 8) {
        sgif_byte(g, (uint8_t)g->bits);
        g->bits >>= 8;
        g->nbits -= 8;
    }
}

/* Palette index 0..251 = r(6) * 42 + g(7) * 6 + b(6). */
static inline uint8_t sgif_index(uint32_t rgb, int x, int y)
{
    static const uint8_t bayer[4][4] = {{0, 8, 2, 10}, {12, 4, 14, 6}, {3, 11, 1, 9}, {15, 7, 13, 5}};
    int d = bayer[y & 3][x & 3];              /* 0..15: the threshold inside one palette step */
    int r = (int)((rgb >> 16) & 255) * 5, g = (int)((rgb >> 8) & 255) * 6, b = (int)(rgb & 255) * 5;
    r = (r + d * 255 / 16) / 255;
    g = (g + d * 255 / 16) / 255;
    b = (b + d * 255 / 16) / 255;
    return (uint8_t)(r * 42 + g * 6 + b);
}

static inline void sgif_begin(sgif *g, sgif_sink put, void *ctx, int w, int h)
{
    uint8_t head[13] = {'G', 'I', 'F', '8', '9', 'a', 0, 0, 0, 0, 0xF7, 0, 0};
    static const uint8_t loop[19] = {0x21, 0xFF, 11, 'N', 'E', 'T', 'S', 'C', 'A', 'P', 'E', '2', '.', '0', 3, 1, 0, 0, 0};
    uint8_t table[768];
    int i;
    g->put = put; g->ctx = ctx; g->failed = 0; g->w = w; g->h = h;
    head[6] = (uint8_t)w; head[7] = (uint8_t)(w >> 8);
    head[8] = (uint8_t)h; head[9] = (uint8_t)(h >> 8);
    for (i = 0; i < 256; ++i) {
        int v = i < 252 ? i : 0;
        table[3 * i] = (uint8_t)(v / 42 * 255 / 5);
        table[3 * i + 1] = (uint8_t)(v / 6 % 7 * 255 / 6);
        table[3 * i + 2] = (uint8_t)(v % 6 * 255 / 5);
    }
    sgif_out(g, head, sizeof head);
    sgif_out(g, table, sizeof table);
    sgif_out(g, loop, sizeof loop);
}

/* One full frame of w x h 0x00RRGGBB pixels, shown for delay_cs hundredths of a second. */
static inline void sgif_frame(sgif *g, const uint32_t *px, int delay_cs)
{
    uint8_t ctl[8] = {0x21, 0xF9, 4, 0x04, 0, 0, 0, 0};
    uint8_t desc[11] = {0x2C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8};
    const uint32_t clear = 256, stop = 257;
    uint32_t next = 258, prefix = 0;
    size_t i, n = (size_t)g->w * (size_t)g->h;
    int width = 9, k;
    ctl[4] = (uint8_t)delay_cs; ctl[5] = (uint8_t)(delay_cs >> 8);
    desc[5] = (uint8_t)g->w; desc[6] = (uint8_t)(g->w >> 8);
    desc[7] = (uint8_t)g->h; desc[8] = (uint8_t)(g->h >> 8);
    sgif_out(g, ctl, sizeof ctl);
    sgif_out(g, desc, sizeof desc);
    g->bits = g->nbits = 0;
    g->blen = 0;
    for (k = 0; k < SGIF_HASH; ++k) g->key[k] = -1;
    sgif_code(g, clear, width);
    if (n) prefix = sgif_index(px[0], 0, 0);
    for (i = 1; i < n; ++i) {
        uint8_t c = sgif_index(px[i], (int)(i % (size_t)g->w), (int)(i / (size_t)g->w));
        int32_t key = (int32_t)(prefix << 8 | c);
        uint32_t slot = ((uint32_t)c << 4 ^ prefix) % SGIF_HASH;
        while (g->key[slot] >= 0 && g->key[slot] != key) slot = (slot + 1) % SGIF_HASH;
        if (g->key[slot] == key) { prefix = g->code[slot]; continue; }
        sgif_code(g, prefix, width);
        if (next < 4096) {
            g->key[slot] = key;
            g->code[slot] = (uint16_t)next++;
            if (next > (1u << width) && width < 12) ++width;
        } else {                                       /* table full: start over */
            sgif_code(g, clear, width);
            for (k = 0; k < SGIF_HASH; ++k) g->key[k] = -1;
            next = 258;
            width = 9;
        }
        prefix = c;
    }
    if (n) sgif_code(g, prefix, width);
    sgif_code(g, stop, width);
    if (g->nbits) sgif_byte(g, (uint8_t)g->bits);
    if (g->blen) {
        g->block[0] = (uint8_t)g->blen;
        sgif_out(g, g->block, (size_t)g->blen + 1);
        g->blen = 0;
    }
    {
        static const uint8_t end = 0;
        sgif_out(g, &end, 1);
    }
}

static inline int sgif_end(sgif *g)
{
    static const uint8_t trailer = 0x3B;
    sgif_out(g, &trailer, 1);
    return !g->failed;
}

#endif
