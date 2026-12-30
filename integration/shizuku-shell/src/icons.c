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

static void Drop(PEN *p, float cx, float cy, float r, uint32_t c)
{
    /* circle body with a pointed tip: tangent points at +-36 degrees from the horizontal */
    SHZ_PT pt[64];
    int i, n = 0;
    pt[n].x = X(cx); pt[n].y = Y(cy - r * 1.75f); ++n;
    for (i = 0; i <= 40; ++i) {
        float a = -0.62f + (float)i * (3.14159265f + 1.24f) / 40.0f;        /* right shoulder, under, left shoulder */
        pt[n].x = X(cx + r * ShzSinf(a + 1.5707963f)); pt[n].y = Y(cy + r * ShzSinf(a)); ++n;
    }
    ShzRasterPoly(p->s, pt, n, c, 255);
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

/* Flat rounded square that carries a white pictogram. */
static void Tile(PEN *p, uint32_t c)
{
    if ((c & 0xc0c0c0u) == 0) Flat(p, 3.5f, 3.5f, 57, 57, 14.5f, 0x5a5a60);   /* near-black tiles keep an edge on a dark dock */
    Flat(p, 5, 5, 54, 54, 13, c);
}

static void Page(PEN *p, uint32_t accent)
{
    static const float edge[] = { 12,4, 40.5f,4, 54,17.5f, 54,61, 12,61 };
    static const float paper[] = { 14,6, 39.7f,6, 52,18.3f, 52,59, 14,59 };
    static const float fold[] = { 39,6, 52,19, 39,19 };
    Poly(p, edge, 5, 0xc7c7cc, 255);
    Poly(p, paper, 5, 0xffffff, 255);
    Poly(p, fold, 3, 0xd1d1d6, 255);
    Flat(p, 20, 23, 16, 4, 2, accent);
    Flat(p, 20, 32, 26, 4, 2, 0xc7c7cc);
    Flat(p, 20, 41, 26, 4, 2, 0xc7c7cc);
    Flat(p, 20, 50, 17, 4, 2, 0xc7c7cc);
}

static void Draw(PEN *p, int kind, uint32_t accent)
{
    switch (kind) {
    case SHZ_ICON_COMPUTER:
        Flat(p, 27, 45, 10, 10, 1, 0xaeaeb2);
        Flat(p, 17, 53, 30, 5, 2.5f, 0xc7c7cc);
        Flat(p, 4, 8, 56, 39, 6, 0x3a3a3c);
        Flat(p, 8, 12, 48, 31, 3, accent);
        break;
    case SHZ_ICON_FOLDER:
        Flat(p, 5, 9, 25, 14, 5, ShzMixRgb(accent, 0x0b3d82, 70));
        Flat(p, 5, 15, 54, 40, 6, ShzMixRgb(accent, 0x0b3d82, 70));
        Flat(p, 5, 23, 54, 33, 6, ShzMixRgb(accent, 0xffffff, 45));
        break;
    case SHZ_ICON_RUN:
        Tile(p, 0x2c2c2e);
        Stroke(p, 17, 23, 26, 32, 5, accent, 255);
        Stroke(p, 26, 32, 17, 41, 5, accent, 255);
        Stroke(p, 33, 42, 47, 42, 5, 0xffffff, 255);
        break;
    case SHZ_ICON_THEME:
        Tile(p, 0xaf52de);
        Dot(p, 32, 32, 19, 0xffffff, 255);
        Dot(p, 32, 22, 5, 0xff453a, 255);
        Dot(p, 42, 31, 5, 0xffb020, 255);
        Dot(p, 22, 31, 5, 0x0a84ff, 255);
        Dot(p, 28, 42, 5, 0x30b158, 255);
        break;
    case SHZ_ICON_DROP:
        Drop(p, 32, 40, 21, accent);
        break;
    case SHZ_ICON_DRIVE:
        Flat(p, 6, 16, 52, 33, 8, 0x8e8e93);
        Flat(p, 6, 16, 52, 21, 8, 0xd1d1d6);
        Flat(p, 6, 28, 52, 9, 0, 0xd1d1d6);
        Dot(p, 47, 43, 3.5f, 0x30d158, 255);
        Flat(p, 13, 41.5f, 17, 3, 1.5f, 0xe5e5ea);
        break;
    case SHZ_ICON_DOCUMENT:
        Page(p, accent);
        break;
    case SHZ_ICON_EDITOR:
        Tile(p, 0xff9f0a);
        Flat(p, 15, 13, 30, 38, 4, 0xffffff);
        Flat(p, 20, 22, 18, 3.5f, 1.75f, 0xc7c7cc);
        Flat(p, 20, 30, 14, 3.5f, 1.75f, 0xc7c7cc);
        Flat(p, 20, 38, 10, 3.5f, 1.75f, 0xc7c7cc);
        Stroke(p, 36, 44, 51, 24, 7, 0x3a3a3c, 255);
        { static const float tip[] = { 29,53, 33.5f,42.5f, 39,46.5f }; Poly(p, tip, 3, 0x3a3a3c, 255); }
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
    case SHZ_ICON_FIND:                                  /* single colour, for bars and input fields */
        Ring(p, 27, 27, 19, 7, accent);
        Stroke(p, 40, 40, 55, 55, 8, accent, 255);
        break;
    case SHZ_ICON_BROWSER:                               /* a globe: parallels and a meridian */
        Tile(p, 0x0a84ff);
        Ring(p, 32, 32, 20, 4, 0xffffff);
        Stroke(p, 13, 32, 51, 32, 3.5f, 0xffffff, 255);
        Stroke(p, 32, 13, 23, 22, 3.5f, 0xffffff, 255);
        Stroke(p, 23, 22, 23, 42, 3.5f, 0xffffff, 255);
        Stroke(p, 23, 42, 32, 51, 3.5f, 0xffffff, 255);
        Stroke(p, 32, 13, 41, 22, 3.5f, 0xffffff, 255);
        Stroke(p, 41, 22, 41, 42, 3.5f, 0xffffff, 255);
        Stroke(p, 41, 42, 32, 51, 3.5f, 0xffffff, 255);
        break;
    case SHZ_ICON_CONTROLS:                              /* single colour, for the menu bar: two sliders */
        Stroke(p, 10, 22, 54, 22, 7, accent, 255);
        Dot(p, 24, 22, 10, accent, 255);
        Stroke(p, 10, 44, 54, 44, 7, accent, 255);
        Dot(p, 41, 44, 10, accent, 255);
        break;
    case SHZ_ICON_SEARCH:
        Tile(p, 0x5e5ce6);
        Ring(p, 28, 28, 14, 5, 0xffffff);
        Stroke(p, 38, 38, 48, 48, 6, 0xffffff, 255);
        break;
    case SHZ_ICON_SETTINGS:
        Tile(p, 0x8e8e93);
        Gear(p, 32, 32, 21, 0xffffff);
        Dot(p, 32, 32, 8.5f, 0x8e8e93, 255);
        Dot(p, 32, 32, 3.5f, 0xffffff, 255);
        break;
    case SHZ_ICON_IMAGE:
        Tile(p, 0x64d2ff);
        Dot(p, 21, 21, 6.5f, 0xffd60a, 255);
        { static const float far_[] = { 7,50, 26,29, 46,50 }; Poly(p, far_, 3, 0x34c759, 255); }
        { static const float near_[] = { 24,52, 43,33, 59,49, 59,52 }; Poly(p, near_, 4, 0x248a3d, 255); }
        Flat(p, 5, 48, 54, 11, 5, 0x248a3d);
        break;
    case SHZ_ICON_MUSIC:
        Tile(p, 0xff375f);
        Stroke(p, 27, 43, 27, 19, 4, 0xffffff, 255);
        Stroke(p, 45, 39, 45, 15, 4, 0xffffff, 255);
        { static const float beam[] = { 25,18, 47,13, 47,21, 25,26 }; Poly(p, beam, 4, 0xffffff, 255); }
        Dot(p, 22, 44, 7, 0xffffff, 255);
        Dot(p, 40, 40, 7, 0xffffff, 255);
        break;
    case SHZ_ICON_GAME:
        Tile(p, 0x48484a);
        Stroke(p, 32, 14, 32, 50, 4, 0xffffff, 255);
        Stroke(p, 14, 32, 50, 32, 4, 0xffffff, 255);
        Stroke(p, 19, 19, 45, 45, 4, 0xffffff, 255);
        Stroke(p, 45, 19, 19, 45, 4, 0xffffff, 255);
        Dot(p, 32, 32, 12, 0xffffff, 255);
        Dot(p, 28, 28, 4, 0xff453a, 255);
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
    case SHZ_ICON_CALC: {
        int i;
        Tile(p, 0x2c2c2e);
        Flat(p, 13, 12, 38, 12, 3, 0xe5e5ea);
        for (i = 0; i < 9; ++i)
            Dot(p, 18 + (float)(i % 3) * 14, 33 + (float)(i / 3) * 9, 3.6f, i % 3 == 2 ? 0xff9f0a : 0xffffff, 255);
        break; }
    case SHZ_ICON_PAINT:
        Tile(p, 0x30b0c7);
        Stroke(p, 45, 15, 27, 36, 7, 0xffffff, 255);
        Dot(p, 22, 44, 9, 0xffffff, 255);
        Dot(p, 45, 45, 5, 0xffd60a, 255);
        Dot(p, 17, 19, 5, 0xff453a, 255);
        break;
    case SHZ_ICON_ARCHIVE: {
        int i;
        Tile(p, 0xa2845e);
        Flat(p, 27, 5, 10, 36, 0, 0x8a6d4a);
        for (i = 0; i < 6; ++i) Flat(p, i & 1 ? 32 : 27, 8 + (float)i * 5, 5, 4, 0.5f, 0xffffff);
        Flat(p, 25, 39, 14, 13, 3, 0xffffff);
        Flat(p, 29, 43, 6, 5, 1.5f, 0x8a6d4a);
        break; }
    case SHZ_ICON_TASKS:
        Tile(p, 0x1c1c1e);
        Stroke(p, 11, 36, 20, 36, 3.5f, 0x30d158, 255);
        Stroke(p, 20, 36, 26, 20, 3.5f, 0x30d158, 255);
        Stroke(p, 26, 20, 35, 47, 3.5f, 0x30d158, 255);
        Stroke(p, 35, 47, 42, 30, 3.5f, 0x30d158, 255);
        Stroke(p, 42, 30, 53, 30, 3.5f, 0x30d158, 255);
        break;
    case SHZ_ICON_INFO:
        Tile(p, 0x0a84ff);
        Dot(p, 32, 19, 5, 0xffffff, 255);
        Flat(p, 27.5f, 28, 9, 23, 4, 0xffffff);
        break;
    case SHZ_ICON_CLOCK:
        Tile(p, 0x1c1c1e);
        Dot(p, 32, 32, 21, 0xffffff, 255);
        Stroke(p, 32, 32, 32, 17, 3.5f, 0x1c1c1e, 255);
        Stroke(p, 32, 32, 43, 38, 3.5f, 0x1c1c1e, 255);
        Dot(p, 32, 32, 3.5f, 0xff453a, 255);
        break;
    case SHZ_ICON_CHARMAP:
        Tile(p, 0x5856d6);
        Flat(p, 13, 13, 38, 38, 6, 0xffffff);
        Stroke(p, 21, 44, 32, 20, 4.5f, 0x3a3a3c, 255);
        Stroke(p, 32, 20, 43, 44, 4.5f, 0x3a3a3c, 255);
        Stroke(p, 26, 36, 38, 36, 4, 0x3a3a3c, 255);
        break;
    case SHZ_ICON_SNAKE:
        Tile(p, 0x34c759);
        Stroke(p, 14, 46, 32, 46, 9, 0xffffff, 255);
        Stroke(p, 32, 46, 32, 29, 9, 0xffffff, 255);
        Stroke(p, 32, 29, 46, 29, 9, 0xffffff, 255);
        Stroke(p, 46, 29, 46, 20, 9, 0xffffff, 255);
        Dot(p, 46, 17, 6, 0xffffff, 255);
        Dot(p, 48, 16, 2, 0x1c1c1e, 255);
        Dot(p, 17, 17, 5, 0xff453a, 255);
        break;
    case SHZ_ICON_REVERSI:
        Tile(p, 0x248a3d);
        Dot(p, 22, 22, 9, 0xffffff, 255);
        Dot(p, 42, 42, 9, 0xffffff, 255);
        Dot(p, 42, 22, 9, 0x1c1c1e, 255);
        Dot(p, 22, 42, 9, 0x1c1c1e, 255);
        break;
    case SHZ_ICON_SUDOKU: {
        int i;
        Tile(p, 0xff9f0a);
        Flat(p, 12, 12, 40, 40, 4, 0xffffff);
        for (i = 1; i < 3; ++i) {
            Flat(p, 12 + (float)i * 13.3f - 1, 12, 2, 40, 0, 0xc7c7cc);
            Flat(p, 12, 12 + (float)i * 13.3f - 1, 40, 2, 0, 0xc7c7cc);
        }
        Dot(p, 18.7f, 18.7f, 3.5f, 0x3a3a3c, 255);
        Dot(p, 45.3f, 32, 3.5f, 0x0a84ff, 255);
        Dot(p, 32, 45.3f, 3.5f, 0x3a3a3c, 255);
        break; }
    case SHZ_ICON_MEDIACENTER:
        Tile(p, 0x3b3fd8);
        Flat(p, 11, 15, 42, 29, 6, 0xffffff);
        Flat(p, 23, 48, 18, 4, 2, 0xffffff);
        Stroke(p, 27, 23, 39, 29.5f, 4, 0x3b3fd8, 255);
        Stroke(p, 39, 29.5f, 27, 36, 4, 0x3b3fd8, 255);
        Stroke(p, 27, 36, 27, 23, 4, 0x3b3fd8, 255);
        Stroke(p, 30, 29.5f, 33, 29.5f, 7, 0x3b3fd8, 255);
        break;
    case SHZ_ICON_APPS: {
        static const uint32_t c[9] = { 0xff453a, 0xff9f0a, 0xffd60a, 0x30d158, 0x64d2ff, 0x0a84ff, 0x5e5ce6, 0xbf5af2, 0xff375f };
        int i;
        Tile(p, 0xe5e5ea);
        for (i = 0; i < 9; ++i) Flat(p, 12 + (float)(i % 3) * 14.5f, 12 + (float)(i / 3) * 14.5f, 11, 11, 3, c[i]);
        break; }
    default: /* SHZ_ICON_WINDOW and unknown kinds: a generic application window */
        Flat(p, 4, 8, 56, 48, 9, 0xc7c7cc);
        Flat(p, 5.5f, 9.5f, 53, 45, 8, 0xffffff);
        Flat(p, 5.5f, 9.5f, 53, 14, 7, 0xe5e5ea);
        Flat(p, 5.5f, 18, 53, 6, 0, 0xe5e5ea);
        Dot(p, 13, 16.5f, 2.8f, 0xff5f57, 255);
        Dot(p, 21, 16.5f, 2.8f, 0xfebc2e, 255);
        Dot(p, 29, 16.5f, 2.8f, 0x28c840, 255);
        Flat(p, 12, 30, 17, 19, 3, accent);
        Flat(p, 34, 31, 18, 4, 2, 0xc7c7cc);
        Flat(p, 34, 40, 14, 4, 2, 0xd1d1d6);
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
