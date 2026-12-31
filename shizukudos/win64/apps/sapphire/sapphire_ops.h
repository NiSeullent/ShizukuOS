/* SPDX-License-Identifier: GPL-2.0-only
 * Sapphire's pixel operations: geometry, resampling and colour adjustments on top-down 32-bit pixels (0x00RRGGBB).
 * Pure integer C with no Win32 dependency, so tests/test_sapphire.c runs them on the host under ASan and UBSan.
 * Callers own every buffer; sizes are checked by the caller against SAP_MAX_DIM / SAP_MAX_PIXELS. */
#ifndef SAPPHIRE_OPS_H
#define SAPPHIRE_OPS_H
#include <stddef.h>
#include <stdint.h>

static inline int sop_clamp255(int v) { return v < 0 ? 0 : v > 255 ? 255 : v; }

/* dst is h x w. cw != 0: clockwise. */
static inline void sop_rotate90(const uint32_t *src, int w, int h, uint32_t *dst, int cw)
{
    int x, y;
    for (y = 0; y < h; ++y)
        for (x = 0; x < w; ++x) {
            size_t at = cw ? (size_t)x * h + (h - 1 - y) : (size_t)(w - 1 - x) * h + y;
            dst[at] = src[(size_t)y * w + x];
        }
}

static inline void sop_flip(uint32_t *px, int w, int h, int vertical)
{
    int x, y;
    for (y = 0; y < (vertical ? h / 2 : h); ++y)
        for (x = 0; x < (vertical ? w : w / 2); ++x) {
            uint32_t *a = px + (size_t)y * w + x;
            uint32_t *b = vertical ? px + (size_t)(h - 1 - y) * w + x : px + (size_t)y * w + (w - 1 - x);
            uint32_t t = *a;
            *a = *b;
            *b = t;
        }
}

/* Paint the area connected (4 ways) to (x, y) whose channels are all within tol of the pixel there. seen (w*h bytes,
 * zeroed) and stack (w*h entries) come from the caller; a pixel is pushed at most once. Returns the pixels painted. */
static inline int sop_near(uint32_t a, uint32_t b, int tol)
{
    int k;
    for (k = 0; k < 24; k += 8) {
        int d = (int)((a >> k) & 255) - (int)((b >> k) & 255);
        if (d > tol || d < -tol) return 0;
    }
    return 1;
}

static inline size_t sop_flood(uint32_t *px, int w, int h, int x, int y, uint32_t color, int tol,
                               uint8_t *seen, uint32_t *stack)
{
    size_t top = 0, painted = 0;
    uint32_t from;
    if (x < 0 || y < 0 || x >= w || y >= h) return 0;
    from = px[(size_t)y * w + x];
    seen[(size_t)y * w + x] = 1;
    stack[top++] = (uint32_t)((size_t)y * w + x);
    while (top) {
        uint32_t at = stack[--top];
        int cx = (int)(at % (uint32_t)w), cy = (int)(at / (uint32_t)w), d;
        px[at] = color;
        ++painted;
        for (d = 0; d < 4; ++d) {
            int nx = cx + (d == 0) - (d == 1), ny = cy + (d == 2) - (d == 3);
            size_t n;
            if (nx < 0 || ny < 0 || nx >= w || ny >= h) continue;
            n = (size_t)ny * w + nx;
            if (seen[n] || !sop_near(px[n], from, tol)) continue;
            seen[n] = 1;
            stack[top++] = (uint32_t)n;
        }
    }
    return painted;
}

/* The rectangle must lie inside the source. */
static inline void sop_crop(const uint32_t *src, int w, int x, int y, int cw, int ch, uint32_t *dst)
{
    int i, j;
    for (j = 0; j < ch; ++j)
        for (i = 0; i < cw; ++i) dst[(size_t)j * cw + i] = src[(size_t)(y + j) * w + x + i];
}

/* Area average when shrinking, bilinear when enlarging (each axis by the same rule, chosen from the area). */
static inline void sop_resize(const uint32_t *src, int w, int h, uint32_t *dst, int nw, int nh)
{
    int i, j;
    if (nw >= w && nh >= h) {
        for (j = 0; j < nh; ++j) {
            int64_t sy = ((int64_t)(2 * j + 1) * h * 128) / nh - 128;
            int y0, fy, y1;
            if (sy < 0) sy = 0;
            y0 = (int)(sy >> 8); fy = (int)(sy & 255);
            y1 = y0 + 1 < h ? y0 + 1 : y0;
            for (i = 0; i < nw; ++i) {
                int64_t sx = ((int64_t)(2 * i + 1) * w * 128) / nw - 128;
                int x0, fx, x1, k;
                uint32_t a, b, c, d, out = 0;
                if (sx < 0) sx = 0;
                x0 = (int)(sx >> 8); fx = (int)(sx & 255);
                x1 = x0 + 1 < w ? x0 + 1 : x0;
                a = src[(size_t)y0 * w + x0]; b = src[(size_t)y0 * w + x1];
                c = src[(size_t)y1 * w + x0]; d = src[(size_t)y1 * w + x1];
                for (k = 0; k < 24; k += 8) {
                    uint32_t top = ((a >> k) & 255) * (256 - fx) + ((b >> k) & 255) * fx;
                    uint32_t bot = ((c >> k) & 255) * (256 - fx) + ((d >> k) & 255) * fx;
                    out |= ((top * (256 - fy) + bot * fy + 32768) >> 16) << k;
                }
                dst[(size_t)j * nw + i] = out;
            }
        }
        return;
    }
    for (j = 0; j < nh; ++j) {
        int y0 = (int)((int64_t)j * h / nh), y1 = (int)((int64_t)(j + 1) * h / nh);
        if (y1 <= y0) y1 = y0 + 1;
        for (i = 0; i < nw; ++i) {
            int x0 = (int)((int64_t)i * w / nw), x1 = (int)((int64_t)(i + 1) * w / nw), x, y;
            uint64_t r = 0, g = 0, b = 0, n;
            if (x1 <= x0) x1 = x0 + 1;
            for (y = y0; y < y1; ++y)
                for (x = x0; x < x1; ++x) {
                    uint32_t v = src[(size_t)y * w + x];
                    r += (v >> 16) & 255; g += (v >> 8) & 255; b += v & 255;
                }
            n = (uint64_t)(x1 - x0) * (uint64_t)(y1 - y0);
            dst[(size_t)j * nw + i] = (uint32_t)((r + n / 2) / n) << 16 | (uint32_t)((g + n / 2) / n) << 8 |
                                      (uint32_t)((b + n / 2) / n);
        }
    }
}

/* brightness, contrast and saturation in -100..100; 0,0,0 leaves the picture unchanged. */
static inline void sop_adjust(uint32_t *px, size_t n, int bright, int contrast, int sat)
{
    int lut[256], i;
    int k = contrast >= 0 ? 256 + contrast * 512 / 100 : 256 + contrast * 256 / 100;      /* 0..768, 256 = 1x */
    size_t at;
    for (i = 0; i < 256; ++i) lut[i] = sop_clamp255(((i - 128) * k) / 256 + 128 + bright * 255 / 100);
    for (at = 0; at < n; ++at) {
        uint32_t v = px[at];
        int r = lut[(v >> 16) & 255], g = lut[(v >> 8) & 255], b = lut[v & 255];
        if (sat) {
            int l = (r * 77 + g * 150 + b * 29) >> 8, s = 100 + sat;
            r = sop_clamp255(l + (r - l) * s / 100);
            g = sop_clamp255(l + (g - l) * s / 100);
            b = sop_clamp255(l + (b - l) * s / 100);
        }
        px[at] = (uint32_t)r << 16 | (uint32_t)g << 8 | (uint32_t)b;
    }
}

static inline void sop_sepia(uint32_t *px, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        uint32_t v = px[i];
        int r = (v >> 16) & 255, g = (v >> 8) & 255, b = v & 255;
        px[i] = (uint32_t)sop_clamp255((r * 101 + g * 197 + b * 48) >> 8) << 16 |
                (uint32_t)sop_clamp255((r * 89 + g * 176 + b * 43) >> 8) << 8 |
                (uint32_t)sop_clamp255((r * 70 + g * 137 + b * 34) >> 8);
    }
}

/* One box-blur pass over a line of n pixels spaced `step` apart; line must hold n dwords. */
static inline void sop_blur_line(uint32_t *p, int n, ptrdiff_t step, int radius, uint32_t *line)
{
    int i, k;
    for (i = 0; i < n; ++i) line[i] = p[(ptrdiff_t)i * step];
    for (k = 0; k < 24; k += 8) {
        uint32_t sum = 0;
        for (i = -radius; i <= radius; ++i) sum += (line[i < 0 ? 0 : i >= n ? n - 1 : i] >> k) & 255;
        for (i = 0; i < n; ++i) {
            int add = i + radius + 1, sub = i - radius;
            p[(ptrdiff_t)i * step] = (p[(ptrdiff_t)i * step] & ~(255u << k)) |
                                     (((sum + radius) / (2u * radius + 1u)) << k);
            sum += (line[add >= n ? n - 1 : add] >> k) & 255;
            sum -= (line[sub < 0 ? 0 : sub] >> k) & 255;
        }
    }
}

/* line needs max(w, h) dwords. */
static inline void sop_blur(uint32_t *px, int w, int h, int radius, uint32_t *line)
{
    int x, y;
    if (radius < 1) return;
    for (y = 0; y < h; ++y) sop_blur_line(px + (size_t)y * w, w, 1, radius, line);
    for (x = 0; x < w; ++x) sop_blur_line(px + x, h, w, radius, line);
}

/* 3x3 unsharp: centre*5 - cross neighbours. src and dst must differ. */
static inline void sop_sharpen(const uint32_t *src, uint32_t *dst, int w, int h)
{
    int x, y, k;
    for (y = 0; y < h; ++y)
        for (x = 0; x < w; ++x) {
            uint32_t c = src[(size_t)y * w + x];
            uint32_t l = src[(size_t)y * w + (x ? x - 1 : x)], r = src[(size_t)y * w + (x + 1 < w ? x + 1 : x)];
            uint32_t u = src[(size_t)(y ? y - 1 : y) * w + x], d = src[(size_t)(y + 1 < h ? y + 1 : y) * w + x];
            uint32_t out = 0;
            for (k = 0; k < 24; k += 8) {
                int v = (int)((c >> k) & 255) * 5 - (int)((l >> k) & 255) - (int)((r >> k) & 255) -
                        (int)((u >> k) & 255) - (int)((d >> k) & 255);
                out |= (uint32_t)sop_clamp255(v) << k;
            }
            dst[(size_t)y * w + x] = out;
        }
}

/* The EXIF orientation (1..8) as operations: rotate (0 none, 1 clockwise, 2 180, 3 counter-clockwise), then mirror
 * left-right. */
static inline void sop_orientation(int orientation, int *quarter_turns, int *mirror)
{
    static const uint8_t turn[9] = {0, 0, 0, 2, 2, 1, 1, 3, 3};
    static const uint8_t flip[9] = {0, 0, 1, 0, 1, 1, 0, 1, 0};
    if (orientation < 1 || orientation > 8) orientation = 1;
    *quarter_turns = turn[orientation];
    *mirror = flip[orientation];
}

#endif
