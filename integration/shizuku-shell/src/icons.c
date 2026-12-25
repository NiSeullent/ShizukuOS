/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS pictograms on a 64x64 design grid, drawn with raster.c. Original artwork. */
#include "gfx.h"
#include "icons.h"

typedef struct { SHZ_SURF *s; float k, ox, oy; } PEN;

#define X(v) (p->ox + (v) * p->k)
#define Y(v) (p->oy + (v) * p->k)
#define L(v) ((v) * p->k)

static void Box(PEN *p, float x, float y, float w, float h, float rad, uint32_t top, uint32_t bottom, int a)
{
    ShzRasterRound(p->s, X(x), Y(y), X(x + w), Y(y + h), L(rad), top, bottom, a, a);
}
static void Flat(PEN *p, float x, float y, float w, float h, float rad, uint32_t c) { Box(p, x, y, w, h, rad, c, c, 255); }
static void Dot(PEN *p, float x, float y, float r, uint32_t c, int a) { ShzRasterCircle(p->s, X(x), Y(y), L(r), c, a); }
static void Ring(PEN *p, float x, float y, float r, float w, uint32_t c) { ShzRasterRing(p->s, X(x), Y(y), L(r), L(w), c, 255); }
static void Stroke(PEN *p, float x0, float y0, float x1, float y1, float w, uint32_t c, int a)
{
    ShzRasterLine(p->s, X(x0), Y(y0), X(x1), Y(y1), L(w), c, a);
}
static void Poly(PEN *p, const float *xy, int n, uint32_t c, int a)
{
    SHZ_PT pt[64];
    int i;
    if (n > 64) n = 64;
    for (i = 0; i < n; ++i) { pt[i].x = X(xy[2 * i]); pt[i].y = Y(xy[2 * i + 1]); }
    ShzRasterPoly(p->s, pt, n, c, a);
}

static void Drop(PEN *p, float cx, float cy, float r, uint32_t top, uint32_t bottom)
{
    /* circle body with a pointed tip: tangent points at +-36 degrees from the horizontal */
    SHZ_PT pt[64];
    int i, n = 0;
    pt[n].x = X(cx); pt[n].y = Y(cy - r * 1.75f); ++n;
    for (i = 0; i <= 40; ++i) {
        float a = -0.62f + (float)i * (3.14159265f + 1.24f) / 40.0f;        /* right shoulder, under, left shoulder */
        pt[n].x = X(cx + r * ShzSinf(a + 1.5707963f)); pt[n].y = Y(cy + r * ShzSinf(a)); ++n;
    }
    ShzRasterPoly(p->s, pt, n, bottom, 255);
    Dot(p, cx - r * 0.12f, cy - r * 0.12f, r * 0.66f, top, 90);
    Stroke(p, cx - r * 0.55f, cy + r * 0.05f, cx - r * 0.30f, cy + r * 0.45f, r * 0.17f, 0xffffff, 225);
}

static void Gear(PEN *p, float cx, float cy, float r, uint32_t c)
{
    SHZ_PT pt[64];
    int i, n = 0, teeth = 8;
    for (i = 0; i < teeth; ++i) {
        float base = (float)i * 6.2831853f / (float)teeth;
        static const float at[5] = { 0.00f, 0.13f, 0.37f, 0.50f, 0.75f };
        static const float rr[5] = { 0.76f, 1.00f, 1.00f, 0.76f, 0.74f };
        int j;
        for (j = 0; j < 5; ++j) {
            float a = base + at[j] * 6.2831853f / (float)teeth;
            pt[n].x = X(cx + r * rr[j] * ShzSinf(a + 1.5707963f)); pt[n].y = Y(cy + r * rr[j] * ShzSinf(a)); ++n;
        }
    }
    ShzRasterPoly(p->s, pt, n, c, 255);
}

static void Page(PEN *p, uint32_t accent, uint32_t deep)
{
    static const float paper[] = { 14,5, 40,5, 52,17, 52,59, 14,59 };
    static const float fold[] = { 40,5, 52,17, 40,17 };
    static const float edge[] = { 13,4, 40.5f,4, 53,16.5f, 53,60, 13,60 };
    Poly(p, edge, 5, deep, 120);
    Poly(p, paper, 5, 0xfbfcfe, 255);
    Poly(p, fold, 3, ShzMixRgb(accent, 0xffffff, 110), 255);
    Flat(p, 20, 22, 18, 3.5f, 1.5f, accent);
    Flat(p, 20, 30, 26, 3.5f, 1.5f, ShzMixRgb(accent, 0xffffff, 130));
    Flat(p, 20, 38, 26, 3.5f, 1.5f, ShzMixRgb(accent, 0xffffff, 130));
    Flat(p, 20, 46, 17, 3.5f, 1.5f, ShzMixRgb(accent, 0xffffff, 130));
}

static void Draw(PEN *p, int kind, uint32_t accent)
{
    uint32_t light = ShzMixRgb(accent, 0xffffff, 120), lighter = ShzMixRgb(accent, 0xffffff, 190);
    uint32_t deep = ShzMixRgb(accent, 0x0b1a30, 120);
    switch (kind) {
    case SHZ_ICON_COMPUTER:
        Flat(p, 26, 46, 12, 9, 2, 0x8d99ab);
        Box(p, 16, 53, 32, 6, 3, 0xc7d0dc, 0x9aa6b8, 255);
        Box(p, 4, 7, 56, 41, 6, 0x45546f, 0x202c42, 255);
        Box(p, 8, 11, 48, 33, 3, ShzMixRgb(accent, 0xffffff, 90), ShzMixRgb(accent, 0x1d4f9a, 170), 255);
        { static const float sheen[] = { 8,11, 36,11, 16,44, 8,44 }; Poly(p, sheen, 4, 0xffffff, 34); }
        break;
    case SHZ_ICON_FOLDER:
        Box(p, 5, 11, 26, 14, 5, deep, deep, 255);
        Box(p, 5, 16, 54, 38, 5, ShzMixRgb(accent, 0x6b4a00, 60), ShzMixRgb(accent, 0x6b4a00, 80), 255);
        Flat(p, 11, 20, 42, 16, 2, 0xfdfdfb);
        Box(p, 5, 26, 54, 30, 6, light, accent, 255);
        Stroke(p, 9, 28.5f, 55, 28.5f, 1.6f, 0xffffff, 120);
        break;
    case SHZ_ICON_RUN:
        Box(p, 5, 9, 54, 46, 8, 0x3a4762, 0x182238, 255);
        Stroke(p, 16, 23, 25, 32, 5, lighter, 255);
        Stroke(p, 25, 32, 16, 41, 5, lighter, 255);
        Stroke(p, 33, 42, 47, 42, 5, 0xffffff, 255);
        break;
    case SHZ_ICON_THEME:
        Dot(p, 32, 32, 27, 0xf4f6fa, 255);
        Ring(p, 32, 32, 27, 2.5f, accent);
        Dot(p, 32, 17, 6.5f, 0xe2574c, 255);
        Dot(p, 46, 27, 6.5f, 0xf0b429, 255);
        Dot(p, 18, 27, 6.5f, accent, 255);
        Dot(p, 22, 43, 6.5f, 0x3fae6b, 255);
        Dot(p, 41, 43, 8, ShzMixRgb(accent, 0x0b1a30, 90), 255);
        break;
    case SHZ_ICON_DROP:
        Drop(p, 32, 40, 21, 0xffffff, accent);
        break;
    case SHZ_ICON_DRIVE:
        Box(p, 6, 17, 52, 30, 7, 0xe8edf4, 0xaab5c5, 255);
        Box(p, 6, 34, 52, 16, 6, 0x56647c, 0x36425a, 255);
        Dot(p, 47, 42, 3.5f, ShzMixRgb(accent, 0x7dffb0, 160), 255);
        Flat(p, 13, 40.5f, 18, 3, 1.5f, 0x93a0b6);
        break;
    case SHZ_ICON_DOCUMENT:
        Page(p, accent, deep);
        break;
    case SHZ_ICON_EDITOR:
        Page(p, accent, deep);
        { static const float body[] = { 33,47, 51,29, 59,37, 41,55 }; Poly(p, body, 4, 0xf0b429, 255); }
        { static const float tip[] = { 33,47, 41,55, 30,58 }; Poly(p, tip, 3, 0x6b4a2a, 255); }
        { static const float cap[] = { 49,31, 54,26, 62,34, 57,39 }; Poly(p, cap, 4, 0xe2574c, 255); }
        break;
    case SHZ_ICON_UP:
        Stroke(p, 32, 50, 32, 16, 6.5f, accent, 255);
        Stroke(p, 32, 15, 18, 29, 6.5f, accent, 255);
        Stroke(p, 32, 15, 46, 29, 6.5f, accent, 255);
        break;
    case SHZ_ICON_REFRESH: {
        float px = 0, py = 0;
        int i;
        for (i = 0; i <= 24; ++i) {
            float a = -0.5f + (float)i * 5.0f / 24.0f;
            float x = 32 + 19 * ShzSinf(a + 1.5707963f), y = 32 + 19 * ShzSinf(a);
            if (i) Stroke(p, px, py, x, y, 6, accent, 255);
            px = x; py = y;
        }
        { static const float head[] = { 56,9, 55,31, 36,22 }; Poly(p, head, 3, accent, 255); }
        break; }
    case SHZ_ICON_SEARCH:
        Stroke(p, 40, 40, 54, 54, 9, 0x93a2ba, 255);
        Dot(p, 27, 27, 18, lighter, 255);
        Ring(p, 27, 27, 21, 6, accent);
        Stroke(p, 17, 24, 23, 17, 3.5f, 0xffffff, 255);
        break;
    case SHZ_ICON_SETTINGS:
        Gear(p, 32, 32, 29, ShzMixRgb(accent, 0x5d6b82, 150));
        Dot(p, 32, 32, 13, 0xeef2f8, 255);
        Dot(p, 32, 32, 7, accent, 255);
        break;
    case SHZ_ICON_IMAGE:
        Box(p, 5, 9, 54, 46, 7, 0xffffff, 0xe7ecf4, 255);
        Box(p, 9, 13, 46, 38, 3, 0x9ed0ff, 0xd9eeff, 255);
        Dot(p, 21, 24, 6, 0xffd166, 255);
        { static const float far_[] = { 9,51, 28,30, 46,51 }; Poly(p, far_, 3, 0x3fae6b, 255); }
        { static const float near_[] = { 24,51, 42,35, 55,48, 55,51 }; Poly(p, near_, 4, 0x2a8a55, 255); }
        break;
    case SHZ_ICON_MUSIC:
        Box(p, 5, 5, 54, 54, 14, ShzMixRgb(accent, 0xff5c8a, 170), ShzMixRgb(accent, 0x7b3ff2, 170), 255);
        Stroke(p, 27, 43, 27, 18, 4, 0xffffff, 255);
        Stroke(p, 45, 39, 45, 14, 4, 0xffffff, 255);
        { static const float beam[] = { 25,17, 47,12, 47,20, 25,25 }; Poly(p, beam, 4, 0xffffff, 255); }
        Dot(p, 22, 44, 7, 0xffffff, 255);
        Dot(p, 40, 40, 7, 0xffffff, 255);
        break;
    case SHZ_ICON_GAME:
        Box(p, 5, 5, 54, 54, 14, 0x3a4762, 0x1b2439, 255);
        Stroke(p, 32, 14, 32, 50, 4, 0xeef2f8, 255);
        Stroke(p, 14, 32, 50, 32, 4, 0xeef2f8, 255);
        Stroke(p, 19, 19, 45, 45, 4, 0xeef2f8, 255);
        Stroke(p, 45, 19, 19, 45, 4, 0xeef2f8, 255);
        Dot(p, 32, 32, 12, 0xeef2f8, 255);
        Dot(p, 28, 28, 4, 0xe2574c, 255);
        break;
    case SHZ_ICON_POWER: {
        float px = 0, py = 0;
        int i;
        for (i = 0; i <= 28; ++i) {
            float a = -0.95f + (float)i * (6.2831853f - 1.25f) / 28.0f;
            float x = 32 + 21 * ShzSinf(a + 1.5707963f), y = 34 + 21 * ShzSinf(a);
            if (i) Stroke(p, px, py, x, y, 6.5f, accent, 255);
            px = x; py = y;
        }
        Stroke(p, 32, 7, 32, 31, 6.5f, accent, 255);
        break; }
    default: /* SHZ_ICON_WINDOW and unknown kinds: a generic application window */
        Box(p, 5, 9, 54, 46, 7, 0xffffff, 0xe3e9f2, 255);
        Box(p, 5, 9, 54, 14, 7, light, accent, 255);
        Flat(p, 5, 17, 54, 6, 0, accent);
        Dot(p, 13, 16, 2.5f, 0xffffff, 255);
        Dot(p, 21, 16, 2.5f, 0xffffff, 200);
        Flat(p, 12, 30, 17, 18, 3, lighter);
        Flat(p, 34, 31, 18, 4, 2, 0x9aa7bb);
        Flat(p, 34, 40, 14, 4, 2, 0xb9c3d3);
        break;
    }
}

void ShzDrawIcon(HDC dc, const RECT *b, int kind, COLORREF accent)
{
    SHZ_CANVAS c;
    PEN pen;
    int w = b->right - b->left, h = b->bottom - b->top, side = w < h ? w : h;
    if (side <= 0 || side > 256) return;
    if (!ShzCanvasBegin(&c, dc, w, h)) return;
    pen.s = &c.s; pen.k = (float)side / 64.0f;
    pen.ox = (float)(w - side) / 2.0f; pen.oy = (float)(h - side) / 2.0f;
    Draw(&pen, kind, ShzRgbOf(accent));
    ShzCanvasBlend(&c, dc, b->left, b->top);
    ShzCanvasEnd(&c);
}
