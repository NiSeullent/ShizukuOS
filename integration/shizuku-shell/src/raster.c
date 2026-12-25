/* SPDX-License-Identifier: GPL-2.0-only
 * Anti-aliased software rasterizer (see raster.h). Coverage comes from signed distances (rectangles, circles,
 * capsules) or 4x4 supersampling (polygons). Original ShizukuOS code. */
#include "raster.h"

float ShzSqrtf(float v)
{
    if (!(v > 0.0f)) return 0.0f;
#if defined(__x86_64__) || defined(__i386__)
    { float r; __asm__("sqrtss %1, %0" : "=x"(r) : "x"(v)); return r; }   /* no libm, no errno path */
#else
    { float r = v > 1.0f ? v : 1.0f; int i; for (i = 0; i < 24; ++i) r = 0.5f * (r + v / r); return r; }
#endif
}

float ShzSinf(float a)
{
    const float pi = 3.14159265f, two_pi = 6.28318531f;
    float y;
    if (a > 1.0e6f || a < -1.0e6f) return 0.0f;
    a -= two_pi * (float)(int)(a / two_pi);
    if (a > pi) a -= two_pi;
    if (a < -pi) a += two_pi;
    y = (4.0f / pi) * a - (4.0f / (pi * pi)) * a * (a < 0 ? -a : a);
    return 0.225f * (y * (y < 0 ? -y : y) - y) + y;
}

uint32_t ShzMixRgb(uint32_t a, uint32_t b, int t)
{
    int r, g, bl;
    if (t <= 0) return a & 0xffffffu;
    if (t >= 255) return b & 0xffffffu;
    r = (int)((a >> 16) & 255) + (((int)((b >> 16) & 255) - (int)((a >> 16) & 255)) * t) / 255;
    g = (int)((a >> 8) & 255) + (((int)((b >> 8) & 255) - (int)((a >> 8) & 255)) * t) / 255;
    bl = (int)(a & 255) + (((int)(b & 255) - (int)(a & 255)) * t) / 255;
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)bl;
}

void ShzSurfInit(SHZ_SURF *s, uint32_t *px, int w, int h)
{
    s->px = px; s->w = w > 0 ? w : 0; s->h = h > 0 ? h : 0;
    s->clip_l = 0; s->clip_t = 0; s->clip_r = s->w; s->clip_b = s->h;
}

void ShzSurfClear(SHZ_SURF *s)
{
    int i, n = s->w * s->h;
    for (i = 0; i < n; ++i) s->px[i] = 0;
}

void ShzSurfClip(SHZ_SURF *s, int l, int t, int r, int b)
{
    s->clip_l = l < 0 ? 0 : l; s->clip_t = t < 0 ? 0 : t;
    s->clip_r = r > s->w ? s->w : r; s->clip_b = b > s->h ? s->h : b;
}

static uint32_t Div255(uint32_t v) { v += 128; return (v + (v >> 8)) >> 8; }

/* premultiplied source-over */
static void Put(SHZ_SURF *s, int x, int y, uint32_t rgb, uint32_t a)
{
    uint32_t *d, dv, ia;
    if (!a) return;
    if (a > 255) a = 255;
    d = &s->px[(long)y * s->w + x];
    dv = *d; ia = 255 - a;
    *d = ((a + Div255((dv >> 24) * ia)) << 24) |
         ((Div255(((rgb >> 16) & 255) * a) + Div255(((dv >> 16) & 255) * ia)) << 16) |
         ((Div255(((rgb >> 8) & 255) * a) + Div255(((dv >> 8) & 255) * ia)) << 8) |
         (Div255((rgb & 255) * a) + Div255((dv & 255) * ia));
}

static float Clamp01(float v) { return v < 0.0f ? 0.0f : v > 1.0f ? 1.0f : v; }
static float Absf(float v) { return v < 0 ? -v : v; }
static int Floorf(float v) { int i = (int)v; return v < (float)i ? i - 1 : i; }
static int Ceilf(float v) { int i = (int)v; return v > (float)i ? i + 1 : i; }

static int Bounds(const SHZ_SURF *s, float l, float t, float r, float b, int *x0, int *y0, int *x1, int *y1)
{
    if (!(r > l) || !(b > t) || l > 1.0e6f || t > 1.0e6f || r < -1.0e6f || b < -1.0e6f) return 0;
    if (l < -1.0e6f) l = -1.0e6f;
    if (t < -1.0e6f) t = -1.0e6f;
    if (r > 1.0e6f) r = 1.0e6f;
    if (b > 1.0e6f) b = 1.0e6f;
    *x0 = Floorf(l); *y0 = Floorf(t); *x1 = Ceilf(r); *y1 = Ceilf(b);
    if (*x0 < s->clip_l) *x0 = s->clip_l;
    if (*y0 < s->clip_t) *y0 = s->clip_t;
    if (*x1 > s->clip_r) *x1 = s->clip_r;
    if (*y1 > s->clip_b) *y1 = s->clip_b;
    return *x1 > *x0 && *y1 > *y0;
}

/* signed distance to a rounded box, negative inside */
static float BoxDist(float px, float py, float l, float t, float r, float b, float radius)
{
    float cx = (l + r) * 0.5f, cy = (t + b) * 0.5f, hw = (r - l) * 0.5f, hh = (b - t) * 0.5f;
    float qx = Absf(px - cx) - (hw - radius), qy = Absf(py - cy) - (hh - radius);
    float ox = qx > 0 ? qx : 0, oy = qy > 0 ? qy : 0, in = qx > qy ? qx : qy;
    if (in > 0) in = 0;
    return (ox > 0 || oy > 0 ? ShzSqrtf(ox * ox + oy * oy) : 0) + in - radius;
}

static float Radius(float l, float t, float r, float b, float radius)
{
    float m = (r - l) < (b - t) ? (r - l) * 0.5f : (b - t) * 0.5f;
    if (radius < 0) radius = 0;
    return radius > m ? m : radius;
}

void ShzRasterRound(SHZ_SURF *s, float l, float t, float r, float b, float radius,
                    uint32_t top, uint32_t bottom, int alpha_top, int alpha_bottom)
{
    int x0, y0, x1, y1, x, y;
    if (!Bounds(s, l, t, r, b, &x0, &y0, &x1, &y1)) return;
    radius = Radius(l, t, r, b, radius);
    for (y = y0; y < y1; ++y) {
        float f = Clamp01(((float)y + 0.5f - t) / (b - t));
        uint32_t c = ShzMixRgb(top, bottom, (int)(f * 255.0f + 0.5f));
        int a = alpha_top + (int)((float)(alpha_bottom - alpha_top) * f);
        for (x = x0; x < x1; ++x) {
            float cov = Clamp01(0.5f - BoxDist((float)x + 0.5f, (float)y + 0.5f, l, t, r, b, radius));
            if (cov > 0) Put(s, x, y, c, (uint32_t)((float)a * cov + 0.5f));
        }
    }
}

void ShzRasterRoundStroke(SHZ_SURF *s, float l, float t, float r, float b, float radius, float width,
                          uint32_t color, int alpha)
{
    int x0, y0, x1, y1, x, y;
    if (!(width > 0) || !Bounds(s, l, t, r, b, &x0, &y0, &x1, &y1)) return;
    radius = Radius(l, t, r, b, radius);
    for (y = y0; y < y1; ++y)
        for (x = x0; x < x1; ++x) {
            float d = BoxDist((float)x + 0.5f, (float)y + 0.5f, l, t, r, b, radius);
            float cov = Clamp01(0.5f - d) - Clamp01(0.5f - (d + width));
            if (cov > 0) Put(s, x, y, color, (uint32_t)((float)alpha * cov + 0.5f));
        }
}

void ShzRasterRing(SHZ_SURF *s, float cx, float cy, float radius, float width, uint32_t color, int alpha)
{
    ShzRasterRoundStroke(s, cx - radius, cy - radius, cx + radius, cy + radius, radius, width, color, alpha);
}

void ShzRasterCircle(SHZ_SURF *s, float cx, float cy, float radius, uint32_t color, int alpha)
{
    ShzRasterRound(s, cx - radius, cy - radius, cx + radius, cy + radius, radius, color, color, alpha, alpha);
}

void ShzRasterLine(SHZ_SURF *s, float ax, float ay, float bx, float by, float width, uint32_t color, int alpha)
{
    int x0, y0, x1, y1, x, y;
    float h = width * 0.5f, dx = bx - ax, dy = by - ay, len2 = dx * dx + dy * dy;
    if (!(width > 0) || !Bounds(s, (ax < bx ? ax : bx) - h - 1, (ay < by ? ay : by) - h - 1,
                                (ax > bx ? ax : bx) + h + 1, (ay > by ? ay : by) + h + 1, &x0, &y0, &x1, &y1)) return;
    for (y = y0; y < y1; ++y)
        for (x = x0; x < x1; ++x) {
            float px = (float)x + 0.5f - ax, py = (float)y + 0.5f - ay;
            float u = len2 > 0 ? Clamp01((px * dx + py * dy) / len2) : 0;
            float ex = px - u * dx, ey = py - u * dy;
            float cov = Clamp01(h + 0.5f - ShzSqrtf(ex * ex + ey * ey));
            if (cov > 0) Put(s, x, y, color, (uint32_t)((float)alpha * cov + 0.5f));
        }
}

void ShzRasterPoly(SHZ_SURF *s, const SHZ_PT *p, int n, uint32_t color, int alpha)
{
    float l, t, r, b;
    int x0, y0, x1, y1, x, y, i, sy, sx;
    if (!p || n < 3 || n > 64) return;
    l = r = p[0].x; t = b = p[0].y;
    for (i = 1; i < n; ++i) {
        if (p[i].x < l) l = p[i].x;
        if (p[i].x > r) r = p[i].x;
        if (p[i].y < t) t = p[i].y;
        if (p[i].y > b) b = p[i].y;
    }
    if (!Bounds(s, l, t, r, b, &x0, &y0, &x1, &y1)) return;
    for (y = y0; y < y1; ++y) {
        float xs[4][64];
        int cnt[4];
        for (sy = 0; sy < 4; ++sy) {
            float yy = (float)y + ((float)sy + 0.5f) * 0.25f;
            int m = 0, j;
            for (i = 0, j = n - 1; i < n; j = i++) {
                if ((p[i].y > yy) != (p[j].y > yy))
                    xs[sy][m++] = p[i].x + (yy - p[i].y) * (p[j].x - p[i].x) / (p[j].y - p[i].y);
            }
            cnt[sy] = m;
        }
        for (x = x0; x < x1; ++x) {
            int hit = 0;
            for (sy = 0; sy < 4; ++sy)
                for (sx = 0; sx < 4; ++sx) {
                    float xx = (float)x + ((float)sx + 0.5f) * 0.25f;
                    int k, in = 0;
                    for (k = 0; k < cnt[sy]; ++k) if (xs[sy][k] > xx) in ^= 1;
                    hit += in;
                }
            if (hit) Put(s, x, y, color, (uint32_t)(alpha * hit + 8) / 16);
        }
    }
}

void ShzRasterShadow(SHZ_SURF *s, float l, float t, float r, float b, float radius, float blur, int alpha)
{
    int x0, y0, x1, y1, x, y;
    if (!(blur > 0) || !Bounds(s, l - blur, t - blur, r + blur, b + blur, &x0, &y0, &x1, &y1)) return;
    radius = Radius(l, t, r, b, radius);
    for (y = y0; y < y1; ++y)
        for (x = x0; x < x1; ++x) {
            float d = BoxDist((float)x + 0.5f, (float)y + 0.5f, l, t, r, b, radius);
            float u = Clamp01(1.0f - (d + blur * 0.5f) / (blur * 1.5f));
            if (u > 0) Put(s, x, y, 0, (uint32_t)((float)alpha * u * u + 0.5f));
        }
}

void ShzRasterGlow(SHZ_SURF *s, float cx, float cy, float radius, uint32_t color, int alpha)
{
    int x0, y0, x1, y1, x, y;
    if (!(radius > 0) || !Bounds(s, cx - radius, cy - radius, cx + radius, cy + radius, &x0, &y0, &x1, &y1)) return;
    for (y = y0; y < y1; ++y)
        for (x = x0; x < x1; ++x) {
            float dx = (float)x + 0.5f - cx, dy = (float)y + 0.5f - cy;
            float u = 1.0f - (dx * dx + dy * dy) / (radius * radius);
            if (u > 0) {
                /* ordered dither keeps wide, faint gradients from banding */
                static const unsigned char bayer[4][4] = {{0,8,2,10},{12,4,14,6},{3,11,1,9},{15,7,13,5}};
                float v = (float)alpha * u * u + ((float)bayer[y & 3][x & 3] + 0.5f) / 16.0f;
                Put(s, x, y, color, (uint32_t)v);
            }
        }
}
