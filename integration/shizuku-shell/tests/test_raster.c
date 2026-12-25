/* SPDX-License-Identifier: GPL-2.0-only
 * Host test for src/raster.c. Portable code only; not a Win32 or guest test.
 *   gcc -Wall -Wextra -Werror -I src tests/test_raster.c src/raster.c -o test_raster && ./test_raster
 */
#include <stdio.h>
#include <string.h>
#include "raster.h"

static int g_fail, g_pass;
#define CHECK(c) do { if (c) ++g_pass; else { ++g_fail; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

#define W 64
#define H 48
static uint32_t buf[W * H + 2];

static uint32_t at(int x, int y) { return buf[1 + y * W + x]; }
static unsigned alpha(int x, int y) { return at(x, y) >> 24; }

static int premultiplied(void)
{
    int i;
    for (i = 0; i < W * H; ++i) {
        uint32_t v = buf[1 + i], a = v >> 24;
        if (((v >> 16) & 255) > a || ((v >> 8) & 255) > a || (v & 255) > a) return 0;
    }
    return 1;
}

int main(void)
{
    SHZ_SURF s;
    SHZ_PT tri[3] = { { 4, 4 }, { 40, 4 }, { 4, 40 } };
    buf[0] = buf[W * H + 1] = 0xdeadbeefu;
    ShzSurfInit(&s, buf + 1, W, H);
    ShzSurfClear(&s);

    ShzRasterRound(&s, 4, 4, 40, 40, 8, 0xff0000, 0xff0000, 255, 255);
    CHECK(at(20, 20) == 0xffff0000u);              /* opaque interior */
    CHECK(alpha(4, 4) == 0);                       /* rounded corner is cut */
    CHECK(alpha(20, 4) == 255);                    /* straight edge on a pixel boundary */
    CHECK(alpha(2, 20) == 0 && alpha(41, 20) == 0);
    CHECK(premultiplied());

    ShzSurfClear(&s);
    ShzRasterCircle(&s, 20, 20, 10, 0x00ff00, 128);
    CHECK(alpha(20, 20) == 128 && (at(20, 20) & 0xff00) == (128u << 8));
    CHECK(alpha(10, 10) == 0);
    CHECK(alpha(29, 20) > 0 && premultiplied());

    ShzSurfClear(&s);
    ShzRasterPoly(&s, tri, 3, 0x0000ff, 255);
    CHECK(alpha(8, 8) == 255);
    CHECK(alpha(38, 38) == 0);
    CHECK(alpha(22, 21) > 0 && alpha(22, 21) < 255);   /* anti-aliased hypotenuse */

    ShzSurfClear(&s);
    ShzRasterRoundStroke(&s, 4, 4, 40, 40, 4, 2, 0xffffff, 255);
    CHECK(alpha(20, 4) == 255 && alpha(20, 5) == 255 && alpha(20, 8) == 0 && alpha(20, 20) == 0);

    ShzSurfClear(&s);
    ShzRasterLine(&s, 2, 24, 60, 24, 4, 0xffffff, 255);
    CHECK(alpha(30, 23) == 255 && alpha(30, 30) == 0);

    /* clipping and hostile coordinates never write outside the surface */
    ShzSurfClear(&s);
    ShzRasterRound(&s, -1000, -1000, 1000, 1000, 5000, 0x123456, 0x654321, 255, 255);
    ShzRasterCircle(&s, -5000, 3, 10, 0xffffff, 255);
    ShzRasterShadow(&s, -20, -20, 80, 60, 8, 16, 200);
    ShzRasterGlow(&s, 1.0e9f, 0, 1.0e9f, 0xffffff, 255);
    ShzRasterLine(&s, -1.0e9f, -1.0e9f, 1.0e9f, 1.0e9f, 3, 0xffffff, 255);
    CHECK(buf[0] == 0xdeadbeefu && buf[W * H + 1] == 0xdeadbeefu);
    CHECK(premultiplied());

    ShzSurfClear(&s);
    ShzSurfClip(&s, 10, 10, 20, 20);
    ShzRasterRound(&s, 0, 0, 64, 48, 0, 0xffffff, 0xffffff, 255, 255);
    CHECK(alpha(10, 10) == 255 && alpha(19, 19) == 255 && alpha(9, 10) == 0 && alpha(20, 10) == 0);

    CHECK(ShzMixRgb(0x000000, 0xffffff, 0) == 0 && ShzMixRgb(0x000000, 0xffffff, 255) == 0xffffff);
    CHECK(ShzSqrtf(144.0f) > 11.999f && ShzSqrtf(144.0f) < 12.001f && ShzSqrtf(-1.0f) == 0.0f);
    CHECK(ShzSinf(1.5707963f) > 0.998f && ShzSinf(1.5707963f) < 1.002f);
    CHECK(ShzSinf(3.14159265f) > -0.002f && ShzSinf(3.14159265f) < 0.002f);
    CHECK(ShzSinf(-1.5707963f) < -0.998f);

    printf("test_raster: %d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
