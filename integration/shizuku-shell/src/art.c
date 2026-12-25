/* SPDX-License-Identifier: GPL-2.0-only
 * See art.h. */
#include "gfx.h"
#include "art.h"

/* one solid band whose upper edge is a gentle wave */
static void Wave(SHZ_SURF *s, float level, float amp, float length, float phase, uint32_t color)
{
    int x;
    for (x = 0; x < s->w; ++x) {
        float a = (((float)x + 0.5f) / length) * 6.2831853f + phase;
        float y = level + amp * ShzSinf(a) + amp * 0.30f * ShzSinf(a * 2.1f + 1.1f);
        ShzRasterRound(s, (float)x, y, (float)x + 1.0f, (float)s->h + 2.0f, 0, color, color, 255, 255);
    }
}

void ShzArtRender(SHZ_SURF *s, uint32_t top, uint32_t bottom)
{
    float w = (float)s->w, h = (float)s->h, m = w < h ? w : h;
    float cx = w * 0.62f, cy = h * 0.34f, r = m * 0.10f;
    uint32_t mid = ShzMixRgb(top, bottom, 128), violet = ShzMixRgb(mid, 0x8a5cf0, 90);
    SHZ_PT drop[48];
    int i, n = 0;
    if (s->w <= 0 || s->h <= 0) return;
    ShzRasterRound(s, 0, 0, w, h, 0, top, top, 255, 255);

    /* the flat drop: tip plus round belly */
    drop[n].x = cx; drop[n].y = cy - r * 1.55f; ++n;
    for (i = 0; i <= 40; ++i) {
        float a = -0.62f + (float)i * (3.14159265f + 1.24f) / 40.0f;
        drop[n].x = cx + r * ShzSinf(a + 1.5707963f);
        drop[n].y = cy + r * ShzSinf(a);
        ++n;
    }
    ShzRasterPoly(s, drop, n, ShzMixRgb(top, 0xffffff, 80), 255);

    Wave(s, h * 0.54f, h * 0.075f, w * 1.10f, 0.4f, ShzMixRgb(top, violet, 110));
    Wave(s, h * 0.66f, h * 0.070f, w * 0.90f, 2.7f, violet);
    Wave(s, h * 0.79f, h * 0.055f, w * 0.80f, 4.6f, ShzMixRgb(violet, bottom, 140));
    Wave(s, h * 0.90f, h * 0.035f, w * 0.65f, 1.3f, bottom);
}

static struct { HDC dc; HBITMAP bmp, old; int w, h; uint32_t top, bottom; } g_art;

void ShzArtRelease(void)
{
    if (g_art.dc) {
        SelectObject(g_art.dc, g_art.old);
        DeleteObject(g_art.bmp);
        DeleteDC(g_art.dc);
    }
    ZeroMemory(&g_art, sizeof g_art);
}

BOOL ShzArtPaint(HDC dc, const RECT *area, COLORREF top, COLORREF bottom)
{
    int w = area->right - area->left, h = area->bottom - area->top;
    uint32_t t = ShzRgbOf(top), b = ShzRgbOf(bottom);
    if (w <= 0 || h <= 0) return FALSE;
    if (!g_art.dc || g_art.w != w || g_art.h != h || g_art.top != t || g_art.bottom != b) {
        SHZ_CANVAS c;
        ShzArtRelease();
        if (!ShzCanvasBegin(&c, dc, w, h)) return FALSE;
        ShzArtRender(&c.s, t, b);
        g_art.dc = c.dc; g_art.bmp = c.bmp; g_art.old = c.old;
        g_art.w = w; g_art.h = h; g_art.top = t; g_art.bottom = b;
    }
    GdiFlush();
    return BitBlt(dc, area->left, area->top, w, h, g_art.dc, 0, 0, SRCCOPY) != 0;
}
