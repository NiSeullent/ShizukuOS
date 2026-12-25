/* SPDX-License-Identifier: GPL-2.0-only
 * See art.h. */
#include "gfx.h"
#include "art.h"

static void Base(SHZ_SURF *s, uint32_t top, uint32_t bottom)
{
    static const unsigned char bayer[4][4] = {{0,8,2,10},{12,4,14,6},{3,11,1,9},{15,7,13,5}};
    int x, y, ch;
    int span = s->h * 3 + s->w;
    for (y = 0; y < s->h; ++y)
        for (x = 0; x < s->w; ++x) {
            /* slightly diagonal gradient in 1/16 steps, ordered-dithered against banding */
            int t = (int)(((long long)(y * 3 + (s->w - x)) * 4096) / (span > 0 ? span : 1));
            uint32_t v = 0xff000000u;
            for (ch = 0; ch < 3; ++ch) {
                int shift = ch * 8, a = (int)((top >> shift) & 255), b = (int)((bottom >> shift) & 255);
                int c = ((a << 4) + (((b - a) * t) >> 8) + bayer[y & 3][x & 3]) >> 4;
                c = c < 0 ? 0 : c > 255 ? 255 : c;
                v |= (uint32_t)c << shift;
            }
            s->px[(long)y * s->w + x] = v;
        }
}

static void Wave(SHZ_SURF *s, float level, float amp, float length, float phase, uint32_t color, int alpha)
{
    float prev = 0;
    int x;
    for (x = 0; x < s->w; ++x) {
        float a = ((float)x / length) * 6.2831853f + phase;
        float y = level + amp * ShzSinf(a) + amp * 0.35f * ShzSinf(a * 2.3f + 1.1f);
        ShzRasterRound(s, (float)x, y, (float)x + 1.0f, (float)s->h + 2.0f, 0, color, color, alpha, alpha / 3);
        if (x) ShzRasterLine(s, (float)x - 0.5f, prev, (float)x + 0.5f, y, 1.4f, color, alpha * 2);
        prev = y;
    }
}

void ShzArtRender(SHZ_SURF *s, uint32_t top, uint32_t bottom)
{
    float w = (float)s->w, h = (float)s->h, m = w < h ? w : h;
    float cx = w * 0.70f, cy = h * 0.40f, r = m * 0.11f;
    uint32_t light = ShzMixRgb(top, 0xffffff, 120), aqua = ShzMixRgb(top, 0x3fe0d0, 150);
    SHZ_PT drop[48];
    int i, n = 0;
    if (s->w <= 0 || s->h <= 0) return;
    Base(s, top, bottom);
    ShzRasterGlow(s, cx, cy, m * 0.85f, ShzMixRgb(top, 0x9fd4ff, 150), 120);
    ShzRasterGlow(s, w * 0.12f, h * 0.95f, m * 0.95f, aqua, 85);
    ShzRasterGlow(s, w * 0.95f, h * 0.05f, m * 0.60f, ShzMixRgb(top, 0x8a6cff, 140), 70);

    /* ripples spreading from the drop */
    for (i = 0; i < 4; ++i) {
        float rr = r * (1.9f + 1.05f * (float)i);
        ShzRasterRing(s, cx, cy, rr, 1.5f, light, 46 - 10 * i);
    }
    /* the drop itself: tip plus round belly */
    drop[n].x = cx; drop[n].y = cy - r * 1.30f; ++n;
    for (i = 0; i <= 40; ++i) {
        float a = -0.62f + (float)i * (3.14159265f + 1.24f) / 40.0f;
        drop[n].x = cx + r * 0.78f * ShzSinf(a + 1.5707963f);
        drop[n].y = cy + r * 0.12f + r * 0.78f * ShzSinf(a);
        ++n;
    }
    ShzRasterPoly(s, drop, n, light, 92);
    ShzRasterCircle(s, cx, cy + r * 0.12f, r * 0.58f, 0xffffff, 26);
    ShzRasterLine(s, cx - r * 0.50f, cy + r * 0.10f, cx - r * 0.30f, cy + r * 0.48f, r * 0.11f, 0xffffff, 150);
    ShzRasterCircle(s, cx - r * 0.53f, cy - r * 0.14f, r * 0.055f, 0xffffff, 150);

    Wave(s, h * 0.74f, h * 0.035f, w * 0.95f, 0.4f, light, 16);
    Wave(s, h * 0.82f, h * 0.045f, w * 0.75f, 2.6f, aqua, 18);
    Wave(s, h * 0.90f, h * 0.030f, w * 0.60f, 4.7f, light, 14);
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
