/* SPDX-License-Identifier: GPL-2.0-only
 * gdi32: DIB sections that are not 32 bpp (1, 4, 8, 16 and 24 bpp, and 32 bpp with other masks).
 *
 * The rasteriser only knows 32 bpp. Such a section keeps two buffers: `app`, in the application's format (the pointer
 * CreateDIBSection returned, or the caller's file mapping), and `bits`, a 32 bpp copy that GDI draws on. The copy is
 * refreshed from `app` whenever GDI takes the bitmap as a source or target (the application may have written to it at any
 * time), and the rectangle GDI changed is written back when the drawing call ends. */
#include "gdi_internal.h"

static uint32_t expand_mask(uint32_t v, uint32_t mask)
{
    unsigned sh = 0, n = 0;
    uint32_t m = mask;
    if (!m) return 0;
    while (!(m & 1)) { m >>= 1; ++sh; }
    while (m & 1) { m >>= 1; ++n; }
    v = (v & mask) >> sh;
    return n >= 8 ? v >> (n - 8) : (v * 255) / ((1u << n) - 1);
}

static uint32_t pack_mask(uint32_t v8, uint32_t mask)
{
    unsigned sh = 0, n = 0;
    uint32_t m = mask;
    if (!m) return 0;
    while (!(m & 1)) { m >>= 1; ++sh; }
    while (m & 1) { m >>= 1; ++n; }
    return ((n >= 8 ? v8 << (n - 8) : v8 >> (8 - n)) << sh) & mask;
}

int gdi_nearest_index(const RGBQUAD *pal, int npal, uint32_t px)
{
    const int r = (int)(px >> 16 & 255), g = (int)(px >> 8 & 255), b = (int)(px & 255);
    int i, best = 0;
    long bd = 0x7fffffff;
    for (i = 0; i < npal; ++i) {
        const long dr = r - pal[i].rgbRed, dg = g - pal[i].rgbGreen, db = b - pal[i].rgbBlue;
        const long d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; if (!d) break; }
    }
    return best;
}

/* One pixel of a row in the given format, as 0x00RRGGBB (0xAARRGGBB for 32 bpp BI_RGB). */
uint32_t gdi_fmt_get(const uint8_t *row, int bpp, int x, const RGBQUAD *pal, int npal, const DWORD *masks)
{
    int i;
    switch (bpp) {
    case 32: {
        const uint32_t v = ((const uint32_t *)row)[x];
        if (!masks || !masks[0] || (masks[0] == 0x00ff0000 && masks[1] == 0x0000ff00 && masks[2] == 0x000000ff)) return v;
        return expand_mask(v, masks[0]) << 16 | expand_mask(v, masks[1]) << 8 | expand_mask(v, masks[2]);
    }
    case 24: return (uint32_t)row[x * 3 + 2] << 16 | (uint32_t)row[x * 3 + 1] << 8 | row[x * 3];
    case 16: {
        const uint32_t v = ((const uint16_t *)row)[x];
        const uint32_t rm = masks && masks[0] ? masks[0] : 0x7c00, gm = masks && masks[1] ? masks[1] : 0x03e0,
                       bm = masks && masks[2] ? masks[2] : 0x001f;
        return expand_mask(v, rm) << 16 | expand_mask(v, gm) << 8 | expand_mask(v, bm);
    }
    case 8: i = row[x]; break;
    case 4: i = (row[x >> 1] >> ((x & 1) ? 0 : 4)) & 15; break;
    default: i = (row[x >> 3] >> (7 - (x & 7))) & 1; if (i >= npal) return i ? 0xffffff : 0; break;
    }
    if (i >= npal) return 0;
    return (uint32_t)pal[i].rgbRed << 16 | (uint32_t)pal[i].rgbGreen << 8 | pal[i].rgbBlue;
}

void gdi_fmt_put(uint8_t *row, int bpp, int x, uint32_t px, const RGBQUAD *pal, int npal, const DWORD *masks)
{
    switch (bpp) {
    case 32:
        if (!masks || !masks[0] || (masks[0] == 0x00ff0000 && masks[1] == 0x0000ff00 && masks[2] == 0x000000ff)) ((uint32_t *)row)[x] = px;
        else ((uint32_t *)row)[x] = pack_mask(px >> 16 & 255, masks[0]) | pack_mask(px >> 8 & 255, masks[1]) | pack_mask(px & 255, masks[2]);
        break;
    case 24: row[x * 3] = (uint8_t)px; row[x * 3 + 1] = (uint8_t)(px >> 8); row[x * 3 + 2] = (uint8_t)(px >> 16); break;
    case 16: {
        const uint32_t rm = masks && masks[0] ? masks[0] : 0x7c00, gm = masks && masks[1] ? masks[1] : 0x03e0,
                       bm = masks && masks[2] ? masks[2] : 0x001f;
        ((uint16_t *)row)[x] = (uint16_t)(pack_mask(px >> 16 & 255, rm) | pack_mask(px >> 8 & 255, gm) | pack_mask(px & 255, bm));
        break;
    }
    case 8: row[x] = (uint8_t)gdi_nearest_index(pal, npal, px); break;
    case 4: {
        const int i = gdi_nearest_index(pal, npal, px);
        row[x >> 1] = (uint8_t)((x & 1) ? (row[x >> 1] & 0xf0) | i : (row[x >> 1] & 0x0f) | (i << 4));
        break;
    }
    default: {
        const int i = npal >= 2 ? gdi_nearest_index(pal, 2, px) : ((px >> 16 & 255) * 30 + (px >> 8 & 255) * 59 + (px & 255) * 11 >= 12800);
        const uint8_t bit = (uint8_t)(0x80 >> (x & 7));
        if (i) row[x >> 3] |= bit; else row[x >> 3] &= (uint8_t)~bit;
        break;
    }
    }
}

static uint8_t *app_row(const bitmap_t *b, int y)          /* y counted from the top */
{
    return b->app + (size_t)(b->topdown ? y : b->h - 1 - y) * b->app_stride;
}

void gdi_dib_load(bitmap_t *b)
{
    int x, y;
    if (!b || !b->app) return;
    for (y = 0; y < b->h; ++y) {
        const uint8_t *src = app_row(b, y);
        uint32_t *dst = bm_px(b, 0, y);
        for (x = 0; x < b->w; ++x) dst[x] = gdi_fmt_get(src, b->app_bpp, x, b->pal, b->npal, b->masks);
    }
}

void gdi_dib_store(bitmap_t *b, const RECT *r)
{
    int x, y, x0, x1, y0, y1;
    if (!b || !b->app) return;
    x0 = r && r->left > 0 ? r->left : 0;
    y0 = r && r->top > 0 ? r->top : 0;
    x1 = r && r->right < b->w ? r->right : b->w;
    y1 = r && r->bottom < b->h ? r->bottom : b->h;
    for (y = y0; y < y1; ++y) {
        uint8_t *dst = app_row(b, y);
        const uint32_t *src = bm_px(b, 0, y);
        for (x = x0; x < x1; ++x) gdi_fmt_put(dst, b->app_bpp, x, src[x], b->pal, b->npal, b->masks);
    }
}
