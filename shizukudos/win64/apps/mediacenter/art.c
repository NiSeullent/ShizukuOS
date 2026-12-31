/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center artwork and compositing, all on the CPU: generated cover art (water rings and a glass medallion, drawn
 * here), blurred backdrops, rounded and frosted surfaces. */
#include <windows.h>
#include "mc.h"

int mc_surface_size(mc_surface *s, int w, int h)
{
    if (s->px && s->w == w && s->h == h) return 1;
    mc_surface_free(s);
    if (w < 1 || h < 1) return 0;
    s->px = HeapAlloc(GetProcessHeap(), 0, (size_t)w * h * 4);
    if (!s->px) return 0;
    s->w = w;
    s->h = h;
    return 1;
}

void mc_surface_free(mc_surface *s)
{
    if (s->px) HeapFree(GetProcessHeap(), 0, s->px);
    s->px = NULL;
    s->w = s->h = 0;
}

static inline uint32_t mix(uint32_t a, uint32_t b, unsigned t)      /* t: 0 keeps a, 256 gives b */
{
    uint32_t rb = ((a & 0xFF00FF) * (256 - t) + (b & 0xFF00FF) * t) >> 8;
    uint32_t g = ((a & 0x00FF00) * (256 - t) + (b & 0x00FF00) * t) >> 8;
    return 0xFF000000u | (rb & 0xFF00FF) | (g & 0x00FF00);
}

/* Coverage (0..256) of pixel (i, j) in a w x h rounded rectangle. */
static inline int round_cover(int i, int j, int w, int h, int r)
{
    int cx = i < r ? r - i : i >= w - r ? i - (w - r - 1) : 0;
    int cy = j < r ? r - j : j >= h - r ? j - (h - r - 1) : 0;
    float d;
    if (!cx || !cy) return 256;
    d = (float)r + 0.5f - __builtin_sqrtf((float)((cx - 0) * (cx - 0) + (cy - 0) * (cy - 0)));
    return d >= 1.0f ? 256 : d <= 0.0f ? 0 : (int)(d * 256.0f);
}

static int clamp_radius(int r, int w, int h)
{
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;
    return r < 0 ? 0 : r;
}

void mc_fill_round(mc_surface *dst, int x, int y, int w, int h, int radius, uint32_t rgb, int alpha)
{
    int i, j, r = clamp_radius(radius, w, h);
    if (w <= 0 || h <= 0 || alpha <= 0) return;
    for (j = y < 0 ? -y : 0; j < h && y + j < dst->h; ++j) {
        uint32_t *row = dst->px + (size_t)(y + j) * dst->w;
        int edge = j < r || j >= h - r;
        for (i = x < 0 ? -x : 0; i < w && x + i < dst->w; ++i) {
            unsigned a = (unsigned)alpha;
            if (edge) a = a * (unsigned)round_cover(i, j, w, h, r) >> 8;
            row[x + i] = mix(row[x + i], rgb, a >= 255 ? 256 : a);
        }
    }
}

void mc_stroke_round(mc_surface *dst, int x, int y, int w, int h, int radius, int width, uint32_t rgb, int alpha)
{
    int i, j, r = clamp_radius(radius, w, h), ir = r - width;
    if (w <= 0 || h <= 0) return;
    if (ir < 0) ir = 0;
    for (j = 0; j < h; ++j) {
        uint32_t *row;
        if (y + j < 0 || y + j >= dst->h) continue;
        row = dst->px + (size_t)(y + j) * dst->w;
        for (i = 0; i < w; ++i) {
            int outer, inner = 0;
            unsigned a;
            /* skip the hollow middle of each row */
            if (j >= r && j < h - r && i == width && w > 2 * width) i = w - width;
            if (x + i < 0 || x + i >= dst->w) continue;
            outer = round_cover(i, j, w, h, r);
            if (i >= width && i < w - width && j >= width && j < h - width)
                inner = round_cover(i - width, j - width, w - 2 * width, h - 2 * width, ir);
            if (outer <= inner) continue;
            a = (unsigned)alpha * (unsigned)(outer - inner) >> 8;
            row[x + i] = mix(row[x + i], rgb, a >= 255 ? 256 : a);
        }
    }
}

void mc_glow(mc_surface *dst, int x, int y, int w, int h, int radius, int spread, uint32_t rgb, int alpha)
{
    int k;
    for (k = spread; k >= 1; --k) {
        int a = alpha * (spread - k + 1) / (spread * 2);
        mc_stroke_round(dst, x - k, y - k, w + 2 * k, h + 2 * k, radius + k, 2, rgb, a);
    }
}

void mc_blit_round(mc_surface *dst, const mc_surface *src, int x, int y, int w, int h, int radius, int alpha)
{
    int i, j, r = clamp_radius(radius, w, h);
    int ox, oy, sw, sh;
    if (w <= 0 || h <= 0 || !src->px || alpha <= 0) return;
    /* the part of src with the destination's aspect, centred */
    sw = src->w;
    sh = (int)((int64_t)src->w * h / w);
    if (sh > src->h) { sh = src->h; sw = (int)((int64_t)src->h * w / h); }
    ox = (src->w - sw) / 2;
    oy = (src->h - sh) / 2;
    for (j = y < 0 ? -y : 0; j < h && y + j < dst->h; ++j) {
        uint32_t *row = dst->px + (size_t)(y + j) * dst->w;
        const uint32_t *from = src->px + (size_t)(oy + (int)((int64_t)j * sh / h)) * src->w;
        int edge = j < r || j >= h - r;
        uint32_t step = (uint32_t)(((uint64_t)sw << 16) / (unsigned)w);
        for (i = x < 0 ? -x : 0; i < w && x + i < dst->w; ++i) {
            unsigned a = (unsigned)alpha;
            uint32_t c = from[ox + (int)(((uint64_t)i * step) >> 16)];
            if (edge) a = a * (unsigned)round_cover(i, j, w, h, r) >> 8;
            row[x + i] = a >= 255 ? (c | 0xFF000000u) : mix(row[x + i], c, a);
        }
    }
}

/* separable box blur, running sums, edges clamped */
static void blur_line(uint32_t *p, int n, int stride, int radius, uint32_t *tmp)
{
    int i, r = 0, g = 0, b = 0, d = 2 * radius + 1;
    for (i = 0; i < n; ++i) tmp[i] = p[(size_t)i * stride];
    for (i = -radius; i <= radius; ++i) {
        uint32_t c = tmp[i < 0 ? 0 : i >= n ? n - 1 : i];
        r += (c >> 16) & 255; g += (c >> 8) & 255; b += c & 255;
    }
    for (i = 0; i < n; ++i) {
        int out = i - radius < 0 ? 0 : i - radius, in = i + radius + 1 >= n ? n - 1 : i + radius + 1;
        p[(size_t)i * stride] = 0xFF000000u | (uint32_t)(r / d) << 16 | (uint32_t)(g / d) << 8 | (uint32_t)(b / d);
        r += (int)((tmp[in] >> 16) & 255) - (int)((tmp[out] >> 16) & 255);
        g += (int)((tmp[in] >> 8) & 255) - (int)((tmp[out] >> 8) & 255);
        b += (int)(tmp[in] & 255) - (int)(tmp[out] & 255);
    }
}

void mc_blur(uint32_t *px, int w, int h, int radius, int passes)
{
    static uint32_t tmp[4096];
    int p, i;
    if (w > 4096 || h > 4096 || w < 1 || h < 1) return;
    for (p = 0; p < passes; ++p) {
        for (i = 0; i < h; ++i) blur_line(px + (size_t)i * w, w, 1, radius, tmp);
        for (i = 0; i < w; ++i) blur_line(px + i, h, w, radius, tmp);
    }
}

/* bilinear upscale of an opaque small surface onto the whole destination */
static void upscale(mc_surface *dst, const uint32_t *small, int sw, int sh)
{
    int x, y;
    for (y = 0; y < dst->h; ++y) {
        uint32_t fy = dst->h > 1 ? (uint32_t)((uint64_t)y * (sh - 1) * 256 / (dst->h - 1)) : 0;
        int y0 = (int)(fy >> 8), y1 = y0 + 1 < sh ? y0 + 1 : y0;
        uint32_t ty = fy & 255, *row = dst->px + (size_t)y * dst->w;
        for (x = 0; x < dst->w; ++x) {
            uint32_t fx = dst->w > 1 ? (uint32_t)((uint64_t)x * (sw - 1) * 256 / (dst->w - 1)) : 0;
            int x0 = (int)(fx >> 8), x1 = x0 + 1 < sw ? x0 + 1 : x0;
            uint32_t tx = fx & 255;
            row[x] = mix(mix(small[y0 * sw + x0], small[y0 * sw + x1], tx),
                         mix(small[y1 * sw + x0], small[y1 * sw + x1], tx), ty);
        }
    }
}

/* Frosted glass over what is already in dst: blur at quarter size, tint, a light upper edge. */
void mc_frost(mc_surface *dst, int x, int y, int w, int h, int radius, uint32_t tint, int tint_alpha)
{
    mc_surface small = {0, 0, 0}, big = {0, 0, 0};
    int i, j, sw, sh;
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > dst->w) w = dst->w - x;
    if (y + h > dst->h) h = dst->h - y;
    if (w < 8 || h < 8) return;
    sw = w / 6 + 1;
    sh = h / 6 + 1;
    if (!mc_surface_size(&small, sw, sh) || !mc_surface_size(&big, w, h)) goto out;
    for (j = 0; j < sh; ++j) {
        int fy = y + (j * 6 < h ? j * 6 : h - 1);
        for (i = 0; i < sw; ++i) {
            int fx = x + (i * 6 < w ? i * 6 : w - 1);
            small.px[j * sw + i] = dst->px[(size_t)fy * dst->w + fx];
        }
    }
    mc_blur(small.px, sw, sh, 3, 2);
    upscale(&big, small.px, sw, sh);
    mc_blit_round(dst, &big, x, y, w, h, radius, 255);
    mc_fill_round(dst, x, y, w, h, radius, tint, tint_alpha);
    mc_stroke_round(dst, x, y, w, h, radius, 1, 0xFFFFFF, 46);
    mc_fill_round(dst, x + radius, y + 1, w - 2 * radius, 1, 0, 0xFFFFFF, 60);
out:
    mc_surface_free(&small);
    mc_surface_free(&big);
}

void mc_scale_image(const ak_image *src, mc_surface *dst, int x, int y, int w, int h)
{
    int i, j;
    if (!src->px || w <= 0 || h <= 0) return;
    for (j = y < 0 ? -y : 0; j < h && y + j < dst->h; ++j) {
        uint64_t fy = h > 1 ? (uint64_t)j * (src->h - 1) * 256 / (h - 1) : 0;
        int y0 = (int)(fy >> 8), y1 = y0 + 1 < src->h ? y0 + 1 : y0;
        uint32_t ty = (uint32_t)(fy & 255), *row = dst->px + (size_t)(y + j) * dst->w;
        for (i = x < 0 ? -x : 0; i < w && x + i < dst->w; ++i) {
            uint64_t fx = w > 1 ? (uint64_t)i * (src->w - 1) * 256 / (w - 1) : 0;
            int x0 = (int)(fx >> 8), x1 = x0 + 1 < src->w ? x0 + 1 : x0;
            uint32_t tx = (uint32_t)(fx & 255);
            uint32_t a = src->px[(size_t)y0 * src->w + x0], b = src->px[(size_t)y0 * src->w + x1];
            uint32_t c = src->px[(size_t)y1 * src->w + x0], d = src->px[(size_t)y1 * src->w + x1];
            uint32_t v = mix(mix(a, b, tx), mix(c, d, tx), ty);
            uint32_t alpha = a >> 24;
            row[x + i] = alpha >= 255 ? v : mix(row[x + i], v, alpha);
        }
    }
}

/* ---------------------------------------------------------------- generated covers */

static void path_fill(ak_canvas *c, uint32_t rgb, float a)
{
    ak_color(c, rgb, a);
    plutovg_canvas_fill(c->vg);
}

static void rrect(ak_canvas *c, float x, float y, float w, float h, float r, uint32_t rgb, float a)
{
    plutovg_canvas_round_rect(c->vg, x, y, w, h, r, r);
    path_fill(c, rgb, a);
}

static void disc(ak_canvas *c, float x, float y, float r, uint32_t rgb, float a)
{
    plutovg_canvas_circle(c->vg, x, y, r);
    path_fill(c, rgb, a);
}

static void stroke_path(ak_canvas *c, float width, uint32_t rgb, float a)
{
    ak_color(c, rgb, a);
    plutovg_canvas_set_line_width(c->vg, width);
    plutovg_canvas_set_line_cap(c->vg, PLUTOVG_LINE_CAP_ROUND);
    plutovg_canvas_set_line_join(c->vg, PLUTOVG_LINE_JOIN_ROUND);
    plutovg_canvas_stroke(c->vg);
}

static void seg(ak_canvas *c, float x0, float y0, float x1, float y1, float width, uint32_t rgb, float a)
{
    plutovg_canvas_move_to(c->vg, x0, y0);
    plutovg_canvas_line_to(c->vg, x1, y1);
    stroke_path(c, width, rgb, a);
}

/* the category mark, inside a square of side s centred at (x, y) */
static void glyph(ak_canvas *c, int kind, float x, float y, float s, uint32_t tone)
{
    const uint32_t W = 0xFFFFFF;
    float u = s / 100.0f;
    int i, j;
#define X(v) (x + ((v) - 50.0f) * u)
#define Y(v) (y + ((v) - 50.0f) * u)
    switch (kind) {
    case MC_G_NOTE:
        disc(c, X(33), Y(72), 13 * u, W, 1); disc(c, X(72), Y(64), 13 * u, W, 1);
        seg(c, X(43), Y(70), X(43), Y(24), 7 * u, W, 1); seg(c, X(82), Y(62), X(82), Y(16), 7 * u, W, 1);
        seg(c, X(43), Y(24), X(82), Y(16), 11 * u, W, 1);
        break;
    case MC_G_PHOTO:
        rrect(c, X(14), Y(22), 72 * u, 56 * u, 9 * u, W, 1);
        disc(c, X(66), Y(39), 8 * u, tone, 1);
        plutovg_canvas_move_to(c->vg, X(20), Y(72)); plutovg_canvas_line_to(c->vg, X(40), Y(46));
        plutovg_canvas_line_to(c->vg, X(54), Y(62)); plutovg_canvas_line_to(c->vg, X(63), Y(54));
        plutovg_canvas_line_to(c->vg, X(80), Y(72)); plutovg_canvas_close_path(c->vg);
        path_fill(c, tone, 1);
        break;
    case MC_G_FILM:
        rrect(c, X(14), Y(24), 72 * u, 52 * u, 10 * u, W, 1);
        plutovg_canvas_move_to(c->vg, X(42), Y(37)); plutovg_canvas_line_to(c->vg, X(66), Y(50));
        plutovg_canvas_line_to(c->vg, X(42), Y(63)); plutovg_canvas_close_path(c->vg);
        path_fill(c, tone, 1);
        break;
    case MC_G_MINE:
        for (i = 0; i < 4; ++i) {
            static const float d[4][2] = {{1, 0}, {0, 1}, {0.71f, 0.71f}, {0.71f, -0.71f}};
            seg(c, X(50) - d[i][0] * 36 * u, Y(52) - d[i][1] * 36 * u, X(50) + d[i][0] * 36 * u,
                Y(52) + d[i][1] * 36 * u, 6 * u, W, 1);
        }
        disc(c, X(50), Y(52), 25 * u, W, 1);
        disc(c, X(42), Y(44), 6 * u, tone, 1);
        break;
    case MC_G_SNAKE:
        plutovg_canvas_move_to(c->vg, X(20), Y(72));
        plutovg_canvas_cubic_to(c->vg, X(60), Y(96), X(66), Y(52), X(44), Y(52));
        plutovg_canvas_cubic_to(c->vg, X(20), Y(50), X(28), Y(16), X(70), Y(28));
        stroke_path(c, 13 * u, W, 1);
        disc(c, X(74), Y(30), 11 * u, W, 1);
        disc(c, X(76), Y(27), 3 * u, tone, 1);
        break;
    case MC_G_DISCS:
        disc(c, X(32), Y(32), 17 * u, W, 1); disc(c, X(68), Y(68), 17 * u, W, 1);
        disc(c, X(68), Y(32), 17 * u, 0x0B1220, 0.85f); disc(c, X(32), Y(68), 17 * u, 0x0B1220, 0.85f);
        break;
    case MC_G_GRID:
        for (i = 0; i < 3; ++i)
            for (j = 0; j < 3; ++j)
                rrect(c, X(16 + 24 * i), Y(16 + 24 * j), 20 * u, 20 * u, 4 * u, W, (i + j) % 2 ? 0.55f : 1.0f);
        break;
    case MC_G_GLOBE:
        plutovg_canvas_circle(c->vg, X(50), Y(50), 36 * u); stroke_path(c, 6 * u, W, 1);
        plutovg_canvas_ellipse(c->vg, X(50), Y(50), 16 * u, 36 * u); stroke_path(c, 5 * u, W, 1);
        seg(c, X(15), Y(50), X(85), Y(50), 5 * u, W, 1);
        break;
    case MC_G_CALC:
        rrect(c, X(24), Y(12), 52 * u, 76 * u, 10 * u, W, 1);
        rrect(c, X(32), Y(20), 36 * u, 16 * u, 4 * u, tone, 1);
        for (i = 0; i < 3; ++i)
            for (j = 0; j < 3; ++j) disc(c, X(36 + 14 * i), Y(48 + 13 * j), 4.6f * u, tone, 1);
        break;
    case MC_G_BRUSH:
        seg(c, X(78), Y(18), X(46), Y(56), 11 * u, W, 1);
        disc(c, X(34), Y(70), 17 * u, W, 1);
        seg(c, X(22), Y(84), X(30), Y(76), 9 * u, W, 1);
        break;
    case MC_G_CLOCK:
        disc(c, X(50), Y(50), 38 * u, W, 1);
        seg(c, X(50), Y(50), X(50), Y(26), 7 * u, tone, 1);
        seg(c, X(50), Y(50), X(68), Y(58), 7 * u, tone, 1);
        break;
    case MC_G_BOX:
        rrect(c, X(18), Y(20), 64 * u, 16 * u, 5 * u, W, 1);
        rrect(c, X(23), Y(40), 54 * u, 42 * u, 6 * u, W, 1);
        rrect(c, X(40), Y(48), 20 * u, 8 * u, 3 * u, tone, 1);
        break;
    case MC_G_PULSE:
        plutovg_canvas_move_to(c->vg, X(12), Y(56)); plutovg_canvas_line_to(c->vg, X(32), Y(56));
        plutovg_canvas_line_to(c->vg, X(43), Y(24)); plutovg_canvas_line_to(c->vg, X(57), Y(76));
        plutovg_canvas_line_to(c->vg, X(68), Y(44)); plutovg_canvas_line_to(c->vg, X(88), Y(44));
        stroke_path(c, 8 * u, W, 1);
        break;
    case MC_G_INFO:
        disc(c, X(50), Y(50), 38 * u, W, 1);
        disc(c, X(50), Y(31), 6 * u, tone, 1);
        seg(c, X(50), Y(47), X(50), Y(70), 10 * u, tone, 1);
        break;
    default:
        rrect(c, X(20), Y(20), 60 * u, 60 * u, 10 * u, W, 1);
        seg(c, X(34), Y(38), X(66), Y(38), 7 * u, tone, 1);
        seg(c, X(50), Y(38), X(50), Y(66), 7 * u, tone, 1);
        break;
    }
#undef X
#undef Y
}

static uint32_t shade(uint32_t rgb, int percent)
{
    uint32_t r = ((rgb >> 16) & 255) * (unsigned)percent / 100, g = ((rgb >> 8) & 255) * (unsigned)percent / 100,
             b = (rgb & 255) * (unsigned)percent / 100;
    if (r > 255) r = 255;
    if (g > 255) g = 255;
    if (b > 255) b = 255;
    return r << 16 | g << 8 | b;
}

static ak_canvas scratch;

/* The desktop's own icon for a program, when the image carries the icon set. */
static int desktop_icon(const WCHAR *id, ak_canvas *c, int cx, int cy, int side)
{
    static const char dir[] = SHZ_ICON_DIR;
    WCHAR path[MAX_PATH];
    ak_image img = {0, 0, 0};
    mc_surface out = {c->px, c->w, c->h};
    int i;
    if (!id) return 0;
    for (i = 0; dir[i] && i < MAX_PATH - 1; ++i) path[i] = (WCHAR)dir[i];
    path[i] = 0;
    ak_cat(path, MAX_PATH, id);
    ak_cat(path, MAX_PATH, L"_256.png");
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES || !ak_image_load(&img, path)) return 0;
    GdiFlush();
    mc_scale_image(&img, &out, cx - side / 2, cy - side / 2, side, side);
    ak_image_free(&img);
    return 1;
}

/* dst is the wide form of a card; narrower cards show its centre. */
void mc_art_render(const mc_item *it, mc_surface *dst, int title_px)
{
    int w = dst->w, h = dst->h, x, y, k;
    uint32_t top = shade(it->tone, 105), bottom = shade(it->tone, 28);
    float cx = (float)w * 0.5f, cy = (float)h * 0.40f, s = (float)(h < w ? h : w);
    if (!ak_canvas_size(&scratch, w, h)) return;

    if (it->cover_state == 1) {
        mc_surface out = {scratch.px, w, h};
        /* a real picture: fill the card, keeping its aspect */
        int iw = w, ih = (int)((int64_t)it->cover.h * w / it->cover.w);
        if (ih < h) { ih = h; iw = (int)((int64_t)it->cover.w * h / it->cover.h); }
        ak_clear(&scratch, 0x101218);
        mc_scale_image(&it->cover, &out, (w - iw) / 2, (h - ih) / 2, iw, ih);
    } else {
        for (y = 0; y < h; ++y) {
            uint32_t c = mix(top, bottom, (unsigned)(y * 256 / h));
            for (x = 0; x < w; ++x) scratch.px[y * w + x] = c;
        }
        /* water rings spreading from the medallion */
        for (k = 1; k <= 4; ++k) {
            plutovg_canvas_circle(scratch.vg, cx, cy, s * (0.22f + 0.13f * (float)k));
            stroke_path(&scratch, s * 0.006f + 1.0f, 0xFFFFFF, 0.20f - 0.04f * (float)k);
        }
        disc(&scratch, cx + s * 0.34f, cy - s * 0.30f, s * 0.16f, 0xFFFFFF, 0.10f);
        disc(&scratch, cx - s * 0.42f, cy + s * 0.34f, s * 0.24f, 0xFFFFFF, 0.07f);
        /* glass medallion */
        disc(&scratch, cx, cy + s * 0.015f, s * 0.245f, 0x000000, 0.16f);
        disc(&scratch, cx, cy, s * 0.235f, 0xFFFFFF, 0.14f);
        plutovg_canvas_circle(scratch.vg, cx, cy, s * 0.235f);
        stroke_path(&scratch, 1.5f, 0xFFFFFF, 0.45f);
        plutovg_canvas_arc(scratch.vg, cx, cy, s * 0.20f, 3.45f, 4.75f, 0);
        stroke_path(&scratch, s * 0.014f + 1.0f, 0xFFFFFF, 0.55f);
        if (it->cover_state == 2) {
            mc_surface out = {scratch.px, w, h};
            int side = (int)(s * 0.34f);
            GdiFlush();
            mc_scale_image(&it->cover, &out, (int)cx - side / 2, (int)cy - side / 2, side, side);
        } else if (!desktop_icon(it->icon, &scratch, (int)cx, (int)cy, (int)(s * 0.34f)))
            glyph(&scratch, it->glyph, cx, cy, s * 0.26f, it->tone);
    }
    /* title on a soft scrim */
    {
        int band = h * 2 / 5;
        for (y = h - band; y < h; ++y) {
            unsigned t = (unsigned)((y - (h - band)) * 215 / band);
            for (x = 0; x < w; ++x) scratch.px[y * w + x] = mix(scratch.px[y * w + x], 0x05070C, t);
        }
        if (title_px > 0) {
            /* keep the title inside the portrait crop */
            int inner = h * 62 / 100;
            if (inner > w) inner = w;
            ak_text(&scratch, (w - inner) / 2 + 6, h - title_px * 3, inner - 12, title_px * 2 + 4, it->title, title_px, 1,
                    0xFFFFFF, DT_CENTER | DT_END_ELLIPSIS);
        }
    }
    GdiFlush();
    for (k = 0; k < w * h; ++k) dst->px[k] = scratch.px[k] | 0xFF000000u;
}

/* A dim, blurred wash of the item's colours behind everything. it == NULL gives the neutral night backdrop. */
void mc_art_backdrop(const mc_item *it, mc_surface *dst)
{
    enum { SW = 96, SH = 54 };
    static uint32_t small[SW * SH];
    int x, y;
    if (it && it->cover_state == 1) {
        mc_surface s = {small, SW, SH};
        int iw = SW, ih = (int)((int64_t)it->cover.h * SW / it->cover.w);
        if (ih < SH) { ih = SH; iw = (int)((int64_t)it->cover.w * SH / it->cover.h); }
        ZeroMemory(small, sizeof small);
        mc_scale_image(&it->cover, &s, (SW - iw) / 2, (SH - ih) / 2, iw, ih);
    } else {
        uint32_t tone = it ? it->tone : 0x2A4A8F;
        for (y = 0; y < SH; ++y)
            for (x = 0; x < SW; ++x) {
                /* two soft light pools: one in the item's tone, one deep blue */
                int dx = x - 66, dy = y - 16, ex = x - 10, ey = y - 46;
                int a = 1500 - (dx * dx + dy * dy * 2), b = 1100 - (ex * ex + ey * ey * 2);
                uint32_t c = 0x0A0E1A;
                if (a > 0) c = mix(c, tone, (unsigned)(a * 256 / 1700));
                if (b > 0) c = mix(c, 0x1B2F6B, (unsigned)(b * 200 / 1100));
                small[y * SW + x] = c;
            }
    }
    mc_blur(small, SW, SH, 6, 3);
    /* darken: text must stay readable on any picture, so a bright one (a day sky) is shaded more */
    unsigned long long light = 0;
    unsigned base;
    for (x = 0; x < SW * SH; ++x)
        light += ((small[x] >> 16 & 255) * 2 + (small[x] >> 8 & 255) * 5 + (small[x] & 255)) / 8;
    light /= SW * SH;
    base = 110 + (light > 80 ? (unsigned)(light - 80) * 2 / 3 : 0);
    if (base > 190) base = 190;
    for (y = 0; y < SH; ++y) {
        unsigned t = base + (unsigned)(y > SH / 3 ? (y - SH / 3) * (250 - base) / (SH * 2 / 3) : 0);
        for (x = 0; x < SW; ++x) small[y * SW + x] = mix(small[y * SW + x], 0x05070D, t);
    }
    upscale(dst, small, SW, SH);
}
