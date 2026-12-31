/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of Sapphire's pixel operations, EXIF reader and GIF scanner/encoder, with random-input runs of the parsers.
 * Run through tests/run.py (ASan + UBSan). With an argument it writes a two-frame GIF there for the decoder check. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "../sapphire_ops.h"
#include "../sapphire_exif.h"
#include "../sapphire_gif.h"

static uint32_t rnd_state = 0x2545F491u;
static uint32_t rnd(void) { rnd_state ^= rnd_state << 13; rnd_state ^= rnd_state >> 17; rnd_state ^= rnd_state << 5; return rnd_state; }

static void test_ops(void)
{
    uint32_t src[6] = {1, 2, 3, 4, 5, 6}, dst[6], big[24], line[8], px[4] = {0x808080, 0xFF0000, 0x00FF00, 0x123456};
    uint32_t keep[4];
    int t, m, w, h, i;
    sop_rotate90(src, 3, 2, dst, 1);                  /* 1 2 3 / 4 5 6 -> 4 1 / 5 2 / 6 3 */
    assert(dst[0] == 4 && dst[1] == 1 && dst[2] == 5 && dst[3] == 2 && dst[4] == 6 && dst[5] == 3);
    sop_rotate90(src, 3, 2, dst, 0);                  /* -> 3 6 / 2 5 / 1 4 */
    assert(dst[0] == 3 && dst[1] == 6 && dst[4] == 1 && dst[5] == 4);
    memcpy(dst, src, sizeof src);
    sop_flip(dst, 3, 2, 0);
    assert(dst[0] == 3 && dst[2] == 1 && dst[3] == 6);
    sop_crop(src, 3, 1, 1, 2, 1, dst);
    assert(dst[0] == 5 && dst[1] == 6);
    memcpy(keep, px, sizeof px);
    sop_adjust(px, 4, 0, 0, 0);
    assert(!memcmp(px, keep, sizeof px));
    sop_adjust(px, 4, 100, 0, 0);
    assert(px[0] == 0xFFFFFF && px[3] == 0xFFFFFF);
    memcpy(px, keep, sizeof px);
    sop_adjust(px, 4, 0, 0, -100);
    for (i = 0; i < 4; ++i) assert((px[i] >> 16) == ((px[i] >> 8) & 255) && ((px[i] >> 8) & 255) == (px[i] & 255));
    sop_sepia(px, 4);
    sop_orientation(6, &t, &m); assert(t == 1 && !m);
    sop_orientation(8, &t, &m); assert(t == 3 && !m);
    sop_orientation(0, &t, &m); assert(t == 0 && !m);
    for (i = 0; i < 24; ++i) big[i] = 0x336699;       /* a flat picture stays flat through every filter */
    sop_blur(big, 6, 4, 3, line);
    for (i = 0; i < 24; ++i) assert(big[i] == 0x336699);
    {
        uint32_t out[24];
        sop_sharpen(big, out, 6, 4);
        for (i = 0; i < 24; ++i) assert(out[i] == 0x336699);
    }
    {
        /* a 7x5 ring of black on white: the fill stays inside, and filling with the same colour ends */
        uint32_t *p = malloc(35 * 4), *st = malloc(35 * 4);
        uint8_t *seen = calloc(35, 1);
        int x, y;
        for (y = 0; y < 5; ++y)
            for (x = 0; x < 7; ++x) p[y * 7 + x] = (y == 0 || y == 4 || x == 0 || x == 6) ? 0 : 0xffffff;
        assert(sop_flood(p, 7, 5, 3, 2, 0xff0000, 8, seen, st) == 15);
        assert(p[0] == 0 && p[8] == 0xff0000 && p[2 * 7 + 5] == 0xff0000);
        memset(seen, 0, 35);
        assert(sop_flood(p, 7, 5, 0, 0, 0, 8, seen, st) == 20);
        memset(seen, 0, 35);
        assert(sop_flood(p, 7, 5, 7, 0, 1, 8, seen, st) == 0);
        free(p); free(st); free(seen);
    }
    for (w = 1; w < 12; ++w)                          /* every size pair, exact buffers so ASan sees an overrun */
        for (h = 1; h < 12; ++h) {
            uint32_t *a = malloc((size_t)w * h * 4), *b, *tmp;
            int nw = 1 + (int)(rnd() % 20), nh = 1 + (int)(rnd() % 20);
            for (i = 0; i < w * h; ++i) a[i] = 0x808080;
            b = malloc((size_t)nw * nh * 4);
            sop_resize(a, w, h, b, nw, nh);
            for (i = 0; i < nw * nh; ++i) assert(b[i] == 0x808080);
            tmp = malloc((size_t)(w > h ? w : h) * 4);
            sop_blur(a, w, h, 1 + (int)(rnd() % 5), tmp);
            free(tmp); free(a); free(b);
        }
}

/* A little-endian EXIF block with camera strings, orientation, date and position. */
static size_t make_exif(uint8_t *out)
{
    static const uint8_t jpeg[] = {
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0xF0, 'E', 'x', 'i', 'f', 0, 0,
        'I', 'I', 42, 0, 8, 0, 0, 0 };
    uint8_t *t = out + 12;
    size_t n = 0xF0 + 4;
    memset(out, 0, n + 2);
    memcpy(out, jpeg, sizeof jpeg);
#define W16(at, v) do { t[(at)] = (uint8_t)(v); t[(at) + 1] = (uint8_t)((v) >> 8); } while (0)
#define W32(at, v) do { W16(at, (v) & 0xFFFF); W16((at) + 2, (uint32_t)(v) >> 16); } while (0)
#define ENT(at, tag, type, count, value) do { W16(at, tag); W16((at) + 2, type); W32((at) + 4, count); W32((at) + 8, value); } while (0)
    W16(8, 3);
    ENT(10, 0x010F, 2, 6, 100);                       /* Make */
    ENT(22, 0x0112, 3, 1, 6);                         /* Orientation */
    ENT(34, 0x8825, 4, 1, 120);                       /* GPS IFD */
    memcpy(t + 100, "Canon", 6);
    W16(120, 4);
    ENT(122, 1, 2, 2, 'N');
    ENT(134, 2, 5, 3, 176);
    ENT(146, 3, 2, 2, 'W');
    ENT(158, 4, 5, 3, 200);
    W32(176, 37); W32(180, 1); W32(184, 30); W32(188, 1); W32(192, 0); W32(196, 1);
    W32(200, 127); W32(204, 1); W32(208, 0); W32(212, 1); W32(216, 36); W32(220, 1);
    out[n] = 0xFF; out[n + 1] = 0xD9;
    return n + 2;
}

static void test_exif(void)
{
    uint8_t jpg[512];
    size_t n = make_exif(jpg), len;
    sap_exif e;
    int round;
    assert(sap_exif_parse(jpg, n, &e) && e.found && e.orientation == 6 && !strcmp(e.make, "Canon"));
    assert(e.has_gps && e.lat_e6 == 37500000 && e.lon_e6 == -127010000);
    for (len = 0; len <= n; ++len) {                  /* every truncation, in an exact-size buffer */
        uint8_t *c = malloc(len ? len : 1);
        memcpy(c, jpg, len);
        sap_exif_parse(c, len, &e);
        free(c);
    }
    for (round = 0; round < 200000; ++round) {
        uint8_t *c = malloc(n);
        int k, flips = 1 + (int)(rnd() % 8);
        memcpy(c, jpg, n);
        for (k = 0; k < flips; ++k) c[2 + rnd() % (n - 2)] = (uint8_t)rnd();
        sap_exif_parse(c, n, &e);
        assert(e.orientation >= 1 && e.orientation <= 8);
        assert(strlen(e.make) < sizeof e.make && strlen(e.taken) < sizeof e.taken);
        free(c);
    }
}

typedef struct { uint8_t *p; size_t n, cap; } mem;
static int mem_put(void *ctx, const uint8_t *p, size_t n)
{
    mem *m = ctx;
    if (m->n + n > m->cap) { m->cap = (m->n + n) * 2; m->p = realloc(m->p, m->cap); }
    memcpy(m->p + m->n, p, n);
    m->n += n;
    return 1;
}

static void test_gif(const char *out_path)
{
    static sgif g;
    mem m = {0, 0, 0};
    uint32_t w, h, frames, *px = malloc(200 * 120 * 4);
    int i, round;
    for (i = 0; i < 200 * 120; ++i) px[i] = i % 200 < 100 ? 0xFF0000 : 0x0000FF;
    sgif_begin(&g, mem_put, &m, 200, 120);
    sgif_frame(&g, px, 50);
    for (i = 0; i < 200 * 120; ++i) px[i] = rnd() & 0xFFFFFF;       /* noise fills the LZW table several times */
    sgif_frame(&g, px, 20);
    assert(sgif_end(&g));
    assert(sap_gif_scan(m.p, m.n, &w, &h, &frames) && w == 200 && h == 120 && frames == 2);
    if (out_path) {
        FILE *f = fopen(out_path, "wb");
        assert(f && fwrite(m.p, 1, m.n, f) == m.n);
        fclose(f);
    }
    for (round = 0; round < 3000; ++round) {
        size_t len = 1 + rnd() % (m.n < 1500 ? m.n : 1500);
        uint8_t *c = malloc(len);
        int k;
        memcpy(c, m.p, len);
        for (k = 0; k < 6; ++k) c[rnd() % len] = (uint8_t)rnd();
        sap_gif_scan(c, len, &w, &h, &frames);
        free(c);
    }
    free(px);
    free(m.p);
}

int main(int argc, char **argv)
{
    test_ops();
    test_exif();
    test_gif(argc > 1 ? argv[1] : NULL);
    puts("sapphire host tests: PASS");
    return 0;
}
