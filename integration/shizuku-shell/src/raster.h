/* SPDX-License-Identifier: GPL-2.0-only
 * Small anti-aliased rasterizer for the shell's own surfaces: rounded rectangles, circles, strokes, polygons, soft
 * shadows and glows into a premultiplied 32-bit 0xAARRGGBB buffer (the layout GdiAlphaBlend AC_SRC_ALPHA expects).
 * Original ShizukuOS code. No OS headers: host-tested by tests/test_raster.c.
 */
#ifndef SHZ_RASTER_H
#define SHZ_RASTER_H

#include <stdint.h>

typedef struct SHZ_SURF {
    uint32_t *px;               /* premultiplied, top-down, stride == w */
    int w, h;
    int clip_l, clip_t, clip_r, clip_b;
} SHZ_SURF;

typedef struct SHZ_PT { float x, y; } SHZ_PT;

void  ShzSurfInit(SHZ_SURF *s, uint32_t *px, int w, int h);
void  ShzSurfClear(SHZ_SURF *s);
void  ShzSurfClip(SHZ_SURF *s, int l, int t, int r, int b);

/* All colours are 0x00RRGGBB; alpha is 0..255 and is multiplied by edge coverage. */
void  ShzRasterRound(SHZ_SURF *s, float l, float t, float r, float b, float radius,
                     uint32_t top, uint32_t bottom, int alpha_top, int alpha_bottom);
void  ShzRasterRoundStroke(SHZ_SURF *s, float l, float t, float r, float b, float radius, float width,
                           uint32_t color, int alpha);
void  ShzRasterCircle(SHZ_SURF *s, float cx, float cy, float radius, uint32_t color, int alpha);
void  ShzRasterRing(SHZ_SURF *s, float cx, float cy, float radius, float width, uint32_t color, int alpha);
void  ShzRasterLine(SHZ_SURF *s, float x0, float y0, float x1, float y1, float width, uint32_t color, int alpha);
void  ShzRasterPoly(SHZ_SURF *s, const SHZ_PT *p, int n, uint32_t color, int alpha);      /* even-odd, n 3..64 */
void  ShzRasterShadow(SHZ_SURF *s, float l, float t, float r, float b, float radius, float blur, int alpha);
void  ShzRasterGlow(SHZ_SURF *s, float cx, float cy, float radius, uint32_t color, int alpha);

/* 0x00RRGGBB linear mix, t in 0..255 (0 = a). */
uint32_t ShzMixRgb(uint32_t a, uint32_t b, int t);
float ShzSqrtf(float v);
float ShzSinf(float radians);   /* bounded polynomial approximation, |error| < 0.002 */

#endif
