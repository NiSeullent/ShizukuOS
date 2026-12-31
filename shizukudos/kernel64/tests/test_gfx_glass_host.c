/* SPDX-License-Identifier: GPL-2.0-only
 * The compositor's pixel routines (kernel64/gfx_glass.c) on the host, under ASan and UBSan: random images, shapes that hang
 * off every side, odd radii and styles. Every buffer is allocated to its exact size so that any stray access faults. A few
 * properties are checked too: nothing outside the clip changes, a shadow leaves the pixels under its window alone, and a
 * square corner radius covers its rectangle exactly.
 */
#include "../gfx_glass.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned seed = 1;
static int rnd(int lo, int hi)
{
    seed = seed * 1103515245u + 12345u;
    return lo + (int)((seed >> 8) % ((unsigned)(hi - lo) + 1u));
}
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d (seed %u, round %d)\n", __LINE__, seed, round); return 1; } } while (0)

static shz_rect_t rect(int w, int h)
{
    shz_rect_t r;
    r.left = rnd(-60, w + 20); r.top = rnd(-60, h + 20);
    r.right = r.left + rnd(-4, w + 80); r.bottom = r.top + rnd(-4, h + 80);
    return r;
}

static uint32_t *noise(int n)
{
    uint32_t *p = malloc((size_t)n * 4);
    int i;
    for (i = 0; i < n; ++i) p[i] = (uint32_t)rnd(0, 0xffffff);
    return p;
}

static int outside_unchanged(const uint32_t *now, const uint32_t *before, int w, int h, const shz_rect_t *clip)
{
    int x, y;
    for (y = 0; y < h; ++y)
        for (x = 0; x < w; ++x)
            if ((x < clip->left || x >= clip->right || y < clip->top || y >= clip->bottom) && now[y * w + x] != before[y * w + x])
                return 0;
    return 1;
}

int main(void)
{
    static gl_corners_t corners;
    int round;
    for (round = 0; round < 20000; ++round) {
        const int w = rnd(1, 160), h = rnd(1, 120), sw = rnd(1, 90), sh = rnd(1, 90);
        uint32_t *px = noise(w * h), *before = malloc((size_t)w * h * 4), *src = noise(sw * sh);
        const gl_img_t img = { px, w, h, w }, from = { src, sw, sh, sw };
        const shz_rect_t clip = rect(w, h), shape = rect(w, h), other = rect(w, h);
        const int radius = rnd(0, 40);
        gl_style_t st;
        gl_backdrop_t bd;
        uint32_t *small, *tmp;
        uint64_t need;
        int ow = rnd(1, 50), oh = rnd(1, 50);
        uint32_t *out = malloc((size_t)ow * oh * 4);
        memcpy(before, px, (size_t)w * h * 4);
        static shz_theme_t theme = SHZ_THEME_INIT;
        theme.glass = (uint32_t)rnd(0, 100);
        gl_material((uint32_t)rnd(0, 7), &theme, rnd(0, 1), rnd(0, 1) ? 0 : (uint32_t)rnd(0, 0x7fffffff), &st);
        if (shape.right > shape.left && shape.bottom > shape.top) {
            const int m = gl_margin(&st);
            const shz_rect_t area = { shape.left - m, shape.top - m, shape.right + m, shape.bottom + m };
            need = gl_backdrop_pixels(area.right - area.left, area.bottom - area.top, st.down);
            small = malloc((size_t)(need ? need : 1) * 4);
            tmp = malloc((size_t)(need ? need : 1) * 4);
            gl_backdrop_build(&bd, &img, &area, &st, small, tmp);
            gl_glass(&img, &clip, &shape, radius, &st, &bd);
            gl_glass(&img, &clip, &shape, radius, &st, 0);
            free(small);
            free(tmp);
        }
        CHECK(outside_unchanged(px, before, w, h, &clip));

        memcpy(px, before, (size_t)w * h * 4);
        gl_shadow(&img, &clip, &shape, 0, (uint32_t)rnd(0, 256));
        CHECK(outside_unchanged(px, before, w, h, &clip));
        {
            int x, y;
            for (y = 0; y < h; ++y)
                for (x = 0; x < w; ++x)
                    if (x >= shape.left && x < shape.right && y >= shape.top && y < shape.bottom)
                        CHECK(px[y * w + x] == before[y * w + x]);
        }

        memcpy(px, before, (size_t)w * h * 4);
        {
            const int r = radius > GL_MAX_RADIUS ? GL_MAX_RADIUS : radius;
            gl_corners_save(&img, &clip, &shape, r, &corners);
            gl_blit_scaled(&img, &clip, &from, &shape, 0, 256);
            gl_corners_restore(&img, &clip, &shape, r, &corners);
            gl_outline(&img, &clip, &shape, r, (uint32_t)rnd(0, 0x7fffffff));
        }
        CHECK(outside_unchanged(px, before, w, h, &clip));

        memcpy(px, before, (size_t)w * h * 4);
        gl_blit_scaled(&img, &clip, &from, &other, radius, (uint32_t)rnd(0, 300));
        gl_genie(&img, &clip, &from, &shape, &other, (uint32_t)rnd(0, 256));
        CHECK(outside_unchanged(px, before, w, h, &clip));

        gl_downscale(&from, &shape, out, ow, oh);

        if (shape.right > shape.left && shape.bottom > shape.top) {
            CHECK(gl_coverage(&shape, 0, shape.left, shape.top) == 256);
            CHECK(gl_coverage(&shape, 0, shape.left - 1, shape.top) == 0);
        }
        free(px);
        free(before);
        free(src);
        free(out);
    }
    printf("PASS: %d rounds of the compositor pixel routines\n", round);
    return 0;
}
