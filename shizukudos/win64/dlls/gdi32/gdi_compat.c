/* SPDX-License-Identifier: GPL-2.0-only
 * gdi32: functions ordinary programs and the Wine common controls import beside the drawing core: palettes, pattern
 * brushes, device/logical coordinates, "A" text and font queries, bitmap bits and device contexts by ANSI name.
 * There is no palette device (colours are exact 24 bit) and only the MM_TEXT mapping mode. */
#include "gdi_internal.h"
#include <winnls.h>

/* ---------------------------------------------------------------- palettes */
static HPALETTE pal_new(const PALETTEENTRY *e, int n)
{
    pal_t *p = gdi_alloc(sizeof *p);
    HGDIOBJ h;
    if (!p) return 0;
    p->e = gdi_alloc((size_t)n * sizeof *p->e);
    if (!p->e) { gdi_free(p); return 0; }
    p->n = p->cap = n;
    if (e) memcpy(p->e, e, (size_t)n * sizeof *e);
    h = gdi_obj_new(OBJ_PAL, p, 0);
    if (!h) { gdi_free(p->e); gdi_free(p); }
    return (HPALETTE)h;
}

HPALETTE gdi_stock_palette(void)
{
    RGBQUAD q[16];
    PALETTEENTRY e[16];
    int i;
    gdi_default_colors(4, q);
    for (i = 0; i < 16; ++i) { e[i].peRed = q[i].rgbRed; e[i].peGreen = q[i].rgbGreen; e[i].peBlue = q[i].rgbBlue; e[i].peFlags = 0; }
    return pal_new(e, 16);
}

static pal_t *pal_get(HPALETTE h) { return gdi_obj_get((HGDIOBJ)h, OBJ_PAL, 0); }

DLLAPI HPALETTE WINAPI CreatePalette(const LOGPALETTE *lp)
{
    HPALETTE h;
    if (!lp || !lp->palNumEntries) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    GDI_ENTER();
    h = pal_new(lp->palPalEntry, lp->palNumEntries);
    RET(h);
}

DLLAPI HPALETTE WINAPI CreateHalftonePalette(HDC hdc)
{
    RGBQUAD q[256];
    PALETTEENTRY e[256];
    HPALETTE h;
    int i;
    (void)hdc;
    gdi_default_colors(8, q);
    for (i = 0; i < 256; ++i) { e[i].peRed = q[i].rgbRed; e[i].peGreen = q[i].rgbGreen; e[i].peBlue = q[i].rgbBlue; e[i].peFlags = 0; }
    GDI_ENTER();
    h = pal_new(e, 256);
    RET(h);
}

DLLAPI HPALETTE WINAPI SelectPalette(HDC hdc, HPALETTE hpal, BOOL background)
{
    dc_t *dc;
    HPALETTE old = 0;
    (void)background;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    if (!dc || !pal_get(hpal)) { SetLastError(ERROR_INVALID_HANDLE); RET(0); }
    old = dc->palette ? dc->palette : (HPALETTE)g_stock[DEFAULT_PALETTE];
    dc->palette = hpal;
    RET(old);
}

/* Nothing to map: the display takes exact colours. */
DLLAPI UINT WINAPI RealizePalette(HDC hdc) { (void)hdc; return 0; }
DLLAPI BOOL WINAPI UnrealizeObject(HGDIOBJ h) { return h ? TRUE : FALSE; }
DLLAPI BOOL WINAPI UpdateColors(HDC hdc) { return hdc ? TRUE : FALSE; }

DLLAPI UINT WINAPI GetPaletteEntries(HPALETTE hpal, UINT start, UINT count, LPPALETTEENTRY out)
{
    pal_t *p;
    UINT n = 0;
    GDI_ENTER();
    p = pal_get(hpal);
    if (!p) { SetLastError(ERROR_INVALID_HANDLE); RET(0); }
    if (!out) RET((UINT)p->n);
    if (start < (UINT)p->n) {
        n = (UINT)p->n - start < count ? (UINT)p->n - start : count;
        memcpy(out, p->e + start, n * sizeof *out);
    }
    RET(n);
}

DLLAPI UINT WINAPI SetPaletteEntries(HPALETTE hpal, UINT start, UINT count, const PALETTEENTRY *in)
{
    pal_t *p;
    UINT n = 0;
    GDI_ENTER();
    p = pal_get(hpal);
    if (!p || !in) { SetLastError(ERROR_INVALID_HANDLE); RET(0); }
    if (start < (UINT)p->n) {
        n = (UINT)p->n - start < count ? (UINT)p->n - start : count;
        memcpy(p->e + start, in, n * sizeof *in);
    }
    RET(n);
}

DLLAPI BOOL WINAPI ResizePalette(HPALETTE hpal, UINT n)
{
    pal_t *p;
    PALETTEENTRY *e;
    if (!n || n > 65536) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    GDI_ENTER();
    p = pal_get(hpal);
    if (!p) { SetLastError(ERROR_INVALID_HANDLE); RET(FALSE); }
    e = gdi_alloc((size_t)n * sizeof *e);
    if (!e) RET(FALSE);
    memcpy(e, p->e, (size_t)(n < (UINT)p->n ? n : (UINT)p->n) * sizeof *e);
    gdi_free(p->e);
    p->e = e;
    p->n = p->cap = (int)n;
    RET(TRUE);
}

DLLAPI UINT WINAPI GetNearestPaletteIndex(HPALETTE hpal, COLORREF c)
{
    pal_t *p;
    int i, best = 0;
    long bd = 0x7fffffff;
    GDI_ENTER();
    p = pal_get(hpal);
    if (!p) RET(CLR_INVALID);
    for (i = 0; i < p->n; ++i) {
        const long dr = (long)GetRValue(c) - p->e[i].peRed, dg = (long)GetGValue(c) - p->e[i].peGreen,
                   db = (long)GetBValue(c) - p->e[i].peBlue;
        const long d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; }
    }
    RET((UINT)best);
}

DLLAPI UINT WINAPI GetSystemPaletteEntries(HDC hdc, UINT start, UINT count, LPPALETTEENTRY out)
{
    (void)hdc; (void)start; (void)count; (void)out;
    return 0;                                                   /* a true-colour display has no system palette */
}
DLLAPI UINT WINAPI GetSystemPaletteUse(HDC hdc) { (void)hdc; return SYSPAL_STATIC; }
DLLAPI UINT WINAPI SetSystemPaletteUse(HDC hdc, UINT use) { (void)hdc; (void)use; return SYSPAL_STATIC; }
DLLAPI COLORREF WINAPI GetNearestColor(HDC hdc, COLORREF c) { (void)hdc; return c & 0x00ffffff; }

DLLAPI UINT WINAPI GetDIBColorTable(HDC hdc, UINT start, UINT count, RGBQUAD *out)
{
    dc_t *dc;
    bitmap_t *b;
    UINT n = 0;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    b = dc && dc->memdc ? gdi_obj_get((HGDIOBJ)dc->hbmp, OBJ_BITMAP, 0) : 0;
    if (b && b->is_dib && b->pal && out && start < (UINT)b->npal) {
        n = (UINT)b->npal - start < count ? (UINT)b->npal - start : count;
        memcpy(out, b->pal + start, n * sizeof *out);
    }
    RET(n);
}

DLLAPI UINT WINAPI SetDIBColorTable(HDC hdc, UINT start, UINT count, const RGBQUAD *in)
{
    dc_t *dc;
    bitmap_t *b;
    UINT n = 0;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    b = dc && dc->memdc ? gdi_obj_get((HGDIOBJ)dc->hbmp, OBJ_BITMAP, 0) : 0;
    if (b && b->is_dib && b->pal && in && start < (UINT)b->npal) {
        n = (UINT)b->npal - start < count ? (UINT)b->npal - start : count;
        memcpy(b->pal + start, in, n * sizeof *in);
    }
    RET(n);
}

/* ---------------------------------------------------------------- pattern brushes */
DLLAPI HBRUSH WINAPI CreatePatternBrush(HBITMAP hbm)
{
    bitmap_t *src;
    brush_t *b;
    HGDIOBJ h;
    int y;
    GDI_ENTER();
    src = gdi_obj_get((HGDIOBJ)hbm, OBJ_BITMAP, 0);
    if (!src || src->w <= 0 || src->h <= 0 || (uint64_t)src->w * (uint64_t)src->h > (1u << 22)) {
        SetLastError(ERROR_INVALID_HANDLE);
        RET(0);
    }
    if (src->app) gdi_dib_load(src);
    b = gdi_alloc(sizeof *b);
    if (!b) RET(0);
    b->pix = gdi_alloc((size_t)src->w * (size_t)src->h * 4);
    if (!b->pix) { gdi_free(b); RET(0); }
    b->pw = src->w; b->ph = src->h; b->pmono = src->mono;
    for (y = 0; y < src->h; ++y) memcpy(b->pix + (size_t)y * (size_t)src->w, bm_px(src, 0, y), (size_t)src->w * 4);
    b->lb.lbStyle = BS_PATTERN;
    b->lb.lbHatch = (ULONG_PTR)hbm;
    b->pattern = hbm;
    h = gdi_obj_new(OBJ_BRUSH, b, 0);
    if (!h) { gdi_free(b->pix); gdi_free(b); }
    RET((HBRUSH)h);
}

DLLAPI HBRUSH WINAPI CreateDIBPatternBrushPt(const VOID *packed, UINT usage)
{
    const BITMAPINFO *bmi = packed;
    const BITMAPINFOHEADER *h;
    size_t colors, table;
    HBITMAP bm;
    HBRUSH brush;
    HDC dc;
    if (!bmi || bmi->bmiHeader.biSize < sizeof(BITMAPINFOHEADER) || usage != DIB_RGB_COLORS) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    h = &bmi->bmiHeader;
    colors = h->biClrUsed ? h->biClrUsed : h->biBitCount <= 8 ? (size_t)1 << h->biBitCount : 0;
    if (colors > 256) colors = 256;
    table = colors * sizeof(RGBQUAD) + (h->biCompression == BI_BITFIELDS && h->biSize == sizeof(BITMAPINFOHEADER) ? 12 : 0);
    dc = CreateCompatibleDC(0);
    if (!dc) return 0;
    bm = CreateDIBitmap(dc, h, CBM_INIT, (const uint8_t *)bmi + h->biSize + table, bmi, usage);
    DeleteDC(dc);
    if (!bm) return 0;
    brush = CreatePatternBrush(bm);
    DeleteObject((HGDIOBJ)bm);
    return brush;
}

DLLAPI HBRUSH WINAPI CreateDIBPatternBrush(HGLOBAL packed, UINT usage)
{
    const void *p = GlobalLock(packed);
    HBRUSH b = p ? CreateDIBPatternBrushPt(p, usage) : 0;
    if (p) GlobalUnlock(packed);
    return b;
}

/* ---------------------------------------------------------------- bitmaps */
DLLAPI HBITMAP WINAPI CreateDIBitmap(HDC hdc, const BITMAPINFOHEADER *h, DWORD init, const VOID *bits,
                                     const BITMAPINFO *bmi, UINT usage)
{
    HBITMAP bm;
    int height;
    if (!h || h->biSize < sizeof(BITMAPINFOHEADER)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    height = h->biHeight < 0 ? -h->biHeight : h->biHeight;
    bm = CreateCompatibleBitmap(hdc, h->biWidth, height);
    if (bm && (init & CBM_INIT) && bits && bmi) SetDIBits(hdc, bm, 0, (UINT)height, bits, bmi, usage);
    return bm;
}

static size_t ddb_stride(const bitmap_t *b)
{
    const int bpp = b->app ? b->app_bpp : 32;
    return (((size_t)b->w * (size_t)bpp + 15) / 16) * 2;
}

static LONG bitmap_bits(HBITMAP hbm, LONG count, void *out, const void *in)
{
    bitmap_t *b;
    size_t stride, done = 0, left;
    int y;
    GDI_ENTER();
    b = gdi_obj_get((HGDIOBJ)hbm, OBJ_BITMAP, 0);
    if (!b) { SetLastError(ERROR_INVALID_HANDLE); RET(0); }
    stride = ddb_stride(b);
    if (!out && !in) RET((LONG)(stride * (size_t)b->h));
    left = count < 0 ? 0 : (size_t)count;
    for (y = 0; y < b->h && left; ++y) {
        uint8_t *row = b->app ? b->app + (size_t)(b->topdown ? y : b->h - 1 - y) * b->app_stride : (uint8_t *)bm_px(b, 0, y);
        const size_t n = left < stride ? left : stride;
        if (out) memcpy((uint8_t *)out + done, row, n);
        else memcpy(row, (const uint8_t *)in + done, n);
        done += n;
        left -= n;
    }
    if (in && b->app) gdi_dib_load(b);
    RET((LONG)done);
}

DLLAPI LONG WINAPI GetBitmapBits(HBITMAP hbm, LONG count, LPVOID bits) { return bitmap_bits(hbm, count, bits, 0); }
DLLAPI LONG WINAPI SetBitmapBits(HBITMAP hbm, DWORD count, const VOID *bits)
{
    if (!bits) return 0;
    return bitmap_bits(hbm, (LONG)count, 0, bits);
}

/* ---------------------------------------------------------------- coordinates and layout */
static BOOL convert_points(HDC hdc, LPPOINT pts, int n, int sign)
{
    dc_t *dc;
    int i;
    if (!pts && n > 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    if (!dc) { SetLastError(ERROR_INVALID_HANDLE); RET(FALSE); }
    for (i = 0; i < n; ++i) {
        pts[i].x += sign * (dc_ox(dc) - dc->dev_org.x);
        pts[i].y += sign * (dc_oy(dc) - dc->dev_org.y);
    }
    RET(TRUE);
}
DLLAPI BOOL WINAPI LPtoDP(HDC hdc, LPPOINT pts, int n) { return convert_points(hdc, pts, n, 1); }
DLLAPI BOOL WINAPI DPtoLP(HDC hdc, LPPOINT pts, int n) { return convert_points(hdc, pts, n, -1); }

DLLAPI BOOL WINAPI OffsetWindowOrgEx(HDC hdc, int dx, int dy, LPPOINT old)
{
    dc_t *dc;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    if (!dc) { SetLastError(ERROR_INVALID_HANDLE); RET(FALSE); }
    if (old) *old = dc->win_org;
    dc->win_org.x += dx; dc->win_org.y += dy;
    RET(TRUE);
}

/* Right-to-left (mirrored) layout is not implemented; asking for it fails. */
DLLAPI DWORD WINAPI SetLayout(HDC hdc, DWORD layout)
{
    dc_t *dc;
    DWORD old;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    if (!dc || (layout & LAYOUT_RTL)) { SetLastError(dc ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE); RET(GDI_ERROR); }
    old = dc->layout;
    dc->layout = layout;
    RET(old);
}

DLLAPI DWORD WINAPI GetLayout(HDC hdc)
{
    dc_t *dc;
    DWORD v;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    v = dc ? dc->layout : GDI_ERROR;
    RET(v);
}

DLLAPI BOOL WINAPI PolyPolyline(HDC hdc, const POINT *pts, const DWORD *counts, DWORD n)
{
    DWORD i;
    if (!pts || !counts || !n) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < n; pts += counts[i++])
        if (counts[i] < 2 || !Polyline(hdc, pts, (int)counts[i])) return FALSE;
    return TRUE;
}

/* ---------------------------------------------------------------- "A" text */
typedef struct { WCHAR *w; int n; WCHAR small[260]; } wtext_t;

static int wtext_open(wtext_t *t, const char *s, int len)
{
    t->w = t->small;
    t->n = 0;
    if (len < 0 || (!s && len)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!len) return 1;
    if (len > (int)(sizeof t->small / sizeof t->small[0])) {
        t->w = gdi_alloc((size_t)len * sizeof(WCHAR));
        if (!t->w) return 0;
    }
    t->n = MultiByteToWideChar(CP_ACP, 0, s, len, t->w, len);
    if (t->n <= 0) { if (t->w != t->small) gdi_free(t->w); return 0; }
    return 1;
}
static void wtext_close(wtext_t *t) { if (t->w != t->small) gdi_free(t->w); }

/* Bytes of the ANSI string that make up wide character k (one unless the code page is multi-byte). */
static int bytes_of(const WCHAR *w)
{
    const int n = WideCharToMultiByte(CP_ACP, 0, w, 1, 0, 0, 0, 0);
    return n > 0 ? n : 1;
}

DLLAPI BOOL WINAPI ExtTextOutA(HDC hdc, int x, int y, UINT options, const RECT *rc, LPCSTR s, UINT len, const INT *dx)
{
    wtext_t t;
    INT *wdx = 0;
    BOOL ok;
    if (options & ETO_GLYPH_INDEX) return ExtTextOutW(hdc, x, y, options, rc, (LPCWSTR)s, len, dx);
    if (len > 65535 || !wtext_open(&t, s, (int)len)) return FALSE;
    if (dx && t.n && (UINT)t.n != len) {                         /* multi-byte: add up the advances of each character */
        int i, b = 0, k;
        wdx = gdi_alloc((size_t)t.n * 2 * sizeof *wdx);
        if (!wdx) { wtext_close(&t); return FALSE; }
        for (i = 0; i < t.n; ++i)
            for (k = bytes_of(&t.w[i]); k > 0 && b < (int)len; --k) wdx[i] += dx[b++];
        dx = wdx;
    }
    ok = ExtTextOutW(hdc, x, y, options, rc, t.w, (UINT)t.n, dx);
    gdi_free(wdx);
    wtext_close(&t);
    return ok;
}

DLLAPI BOOL WINAPI TextOutA(HDC hdc, int x, int y, LPCSTR s, int len)
{
    if (len < 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return ExtTextOutA(hdc, x, y, 0, 0, s, (UINT)len, 0);
}

DLLAPI BOOL WINAPI GetTextExtentPoint32A(HDC hdc, LPCSTR s, int len, LPSIZE size)
{
    wtext_t t;
    BOOL ok;
    if (!wtext_open(&t, s, len)) return FALSE;
    ok = GetTextExtentPoint32W(hdc, t.w, t.n, size);
    wtext_close(&t);
    return ok;
}
DLLAPI BOOL WINAPI GetTextExtentPointA(HDC hdc, LPCSTR s, int len, LPSIZE size) { return GetTextExtentPoint32A(hdc, s, len, size); }
DLLAPI BOOL WINAPI GetTextExtentPointW(HDC hdc, LPCWSTR s, int len, LPSIZE size) { return GetTextExtentPoint32W(hdc, s, len, size); }

DLLAPI BOOL WINAPI GetTextExtentExPointA(HDC hdc, LPCSTR s, int len, int max, LPINT fit, LPINT dx, LPSIZE size)
{
    wtext_t t;
    INT *wdx = 0;
    INT wfit = 0;
    BOOL ok;
    if (!wtext_open(&t, s, len)) return FALSE;
    if (dx && t.n) wdx = gdi_alloc((size_t)t.n * sizeof *wdx);
    ok = (!dx || !t.n || wdx) && GetTextExtentExPointW(hdc, t.w, t.n, max, fit ? &wfit : 0, wdx, size);
    if (ok) {
        const int count = fit ? wfit : t.n;
        int i, b = 0, k;
        for (i = 0; i < count && b < len; ++i)
            for (k = bytes_of(&t.w[i]); k > 0 && b < len; --k, ++b)
                if (dx) dx[b] = wdx[i];
        if (fit) *fit = b;
    }
    gdi_free(wdx);
    wtext_close(&t);
    return ok;
}

static void metrics_a(TEXTMETRICA *a, const TEXTMETRICW *w)
{
    memcpy(a, w, offsetof(TEXTMETRICW, tmFirstChar));
    a->tmFirstChar = (BYTE)(w->tmFirstChar > 255 ? 255 : w->tmFirstChar);
    a->tmLastChar = (BYTE)(w->tmLastChar > 255 ? 255 : w->tmLastChar);
    a->tmDefaultChar = (BYTE)(w->tmDefaultChar > 255 ? '?' : w->tmDefaultChar);
    a->tmBreakChar = (BYTE)(w->tmBreakChar > 255 ? ' ' : w->tmBreakChar);
    a->tmItalic = w->tmItalic;
    a->tmUnderlined = w->tmUnderlined;
    a->tmStruckOut = w->tmStruckOut;
    a->tmPitchAndFamily = w->tmPitchAndFamily;
    a->tmCharSet = w->tmCharSet;
}

DLLAPI BOOL WINAPI GetTextMetricsA(HDC hdc, LPTEXTMETRICA out)
{
    TEXTMETRICW w;
    if (!out || !GetTextMetricsW(hdc, &w)) return FALSE;
    metrics_a(out, &w);
    return TRUE;
}

/* Byte codes first..last of the ANSI code page as widths (abc: their ABC widths). */
static BOOL widths_a(HDC hdc, UINT first, UINT last, INT *width, ABC *abc, ABCFLOAT *abcf)
{
    UINT c;
    if (first > last || last > 0xffff || (!width && !abc && !abcf)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (c = first; c <= last; ++c) {
        char byte[2];
        WCHAR w = (WCHAR)c;
        int n = 0;
        if (c > 0xff) byte[n++] = (char)(c >> 8);
        byte[n++] = (char)c;
        MultiByteToWideChar(CP_ACP, 0, byte, n, &w, 1);
        if (width) {
            if (!GetCharWidth32W(hdc, w, w, &width[c - first])) return FALSE;
        } else {
            ABC one;
            if (!GetCharABCWidthsW(hdc, w, w, &one)) return FALSE;
            if (abc) abc[c - first] = one;
            else {
                abcf[c - first].abcfA = (FLOAT)one.abcA;
                abcf[c - first].abcfB = (FLOAT)one.abcB;
                abcf[c - first].abcfC = (FLOAT)one.abcC;
            }
        }
    }
    return TRUE;
}
DLLAPI BOOL WINAPI GetCharWidthA(HDC hdc, UINT first, UINT last, LPINT out) { return widths_a(hdc, first, last, out, 0, 0); }
DLLAPI BOOL WINAPI GetCharWidth32A(HDC hdc, UINT first, UINT last, LPINT out) { return widths_a(hdc, first, last, out, 0, 0); }
DLLAPI BOOL WINAPI GetCharABCWidthsA(HDC hdc, UINT first, UINT last, LPABC out) { return widths_a(hdc, first, last, 0, out, 0); }
DLLAPI BOOL WINAPI GetCharABCWidthsFloatA(HDC hdc, UINT first, UINT last, LPABCFLOAT out) { return widths_a(hdc, first, last, 0, 0, out); }

DLLAPI BOOL WINAPI GetCharABCWidthsFloatW(HDC hdc, UINT first, UINT last, LPABCFLOAT out)
{
    UINT c;
    if (!out || first > last || last > 0xffff) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (c = first; c <= last; ++c) {
        ABC one;
        if (!GetCharABCWidthsW(hdc, c, c, &one)) return FALSE;
        out[c - first].abcfA = (FLOAT)one.abcA;
        out[c - first].abcfB = (FLOAT)one.abcB;
        out[c - first].abcfC = (FLOAT)one.abcC;
    }
    return TRUE;
}

/* Simple placement: identity order, one glyph per character, no kerning or reordering. */
DLLAPI DWORD WINAPI GetCharacterPlacementW(HDC hdc, LPCWSTR s, INT len, INT max_extent, LPGCP_RESULTSW res, DWORD flags)
{
    SIZE size;
    INT *cum = 0;
    UINT i, n;
    (void)max_extent; (void)flags;
    if (!s || len <= 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    cum = gdi_alloc((size_t)len * sizeof *cum);
    if (!cum) return 0;
    if (!GetTextExtentExPointW(hdc, s, len, 0, 0, cum, &size)) { gdi_free(cum); return 0; }
    if (res) {
        n = res->nGlyphs < (UINT)len ? res->nGlyphs : (UINT)len;
        for (i = 0; i < n; ++i) {
            if (res->lpOutString) res->lpOutString[i] = s[i];
            if (res->lpOrder) res->lpOrder[i] = i;
            if (res->lpDx) res->lpDx[i] = cum[i] - (i ? cum[i - 1] : 0);
            if (res->lpCaretPos) res->lpCaretPos[i] = i ? cum[i - 1] : 0;
        }
        if (res->lpGlyphs && n) GetGlyphIndicesW(hdc, s, (int)n, res->lpGlyphs, 0);
        res->nGlyphs = n;
        res->nMaxFit = (int)n;
    }
    gdi_free(cum);
    return (DWORD)MAKELONG(size.cx, size.cy);
}

/* The average width and height of the DC's font as dialog units are defined. */
DLLAPI LONG WINAPI GdiGetCharDimensions(HDC hdc, LPTEXTMETRICW tm, LONG *height)
{
    static const WCHAR abc[] = L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    TEXTMETRICW m;
    SIZE size;
    if (!GetTextMetricsW(hdc, &m) || !GetTextExtentPoint32W(hdc, abc, 52, &size)) return 0;
    if (tm) *tm = m;
    if (height) *height = m.tmHeight;
    return (size.cx / 26 + 1) / 2;
}

/* Side bearings of the whole font (private, used by the edit control's margins). */
struct shz_char_width_info { INT lsb, rsb, unknown; };
DLLAPI BOOL WINAPI GetCharWidthInfo(HDC hdc, struct shz_char_width_info *info)
{
    TEXTMETRICW tm;
    if (!info || !GetTextMetricsW(hdc, &tm)) return FALSE;
    info->lsb = info->rsb = info->unknown = 0;
    return TRUE;
}

DLLAPI int WINAPI GetTextCharsetInfo(HDC hdc, LPFONTSIGNATURE sig, DWORD flags)
{
    (void)hdc; (void)flags;
    if (sig) {
        memset(sig, 0, sizeof *sig);
        sig->fsCsb[0] = FS_LATIN1;
        sig->fsUsb[0] = 3;                                       /* Basic Latin and Latin-1 */
    }
    return ANSI_CHARSET;
}
DLLAPI int WINAPI GetTextCharset(HDC hdc) { return GetTextCharsetInfo(hdc, 0, 0); }
DLLAPI DWORD WINAPI GdiGetCodePage(HDC hdc) { (void)hdc; return GetACP(); }

DLLAPI int WINAPI GetObjectA(HANDLE h, int cb, LPVOID buf)
{
    if (gdi_obj_type((HGDIOBJ)h) == OBJ_FONT) {
        LOGFONTW w;
        LOGFONTA a;
        if (GetObjectW(h, sizeof w, &w) != sizeof w) return 0;
        if (!buf) return sizeof a;
        memcpy(&a, &w, offsetof(LOGFONTW, lfFaceName));
        memset(a.lfFaceName, 0, sizeof a.lfFaceName);
        WideCharToMultiByte(CP_ACP, 0, w.lfFaceName, -1, a.lfFaceName, LF_FACESIZE - 1, 0, 0);
        if (cb > (int)sizeof a) cb = sizeof a;
        memcpy(buf, &a, (size_t)cb);
        return cb;
    }
    return GetObjectW(h, cb, buf);
}

/* OUTLINETEXTMETRICA: the numbers of the W structure; the four names follow it and are addressed by offset. */
DLLAPI UINT WINAPI GetOutlineTextMetricsA(HDC hdc, UINT cb, LPOUTLINETEXTMETRICA out)
{
    const UINT need_w = GetOutlineTextMetricsW(hdc, 0, 0);
    OUTLINETEXTMETRICW *w;
    OUTLINETEXTMETRICA a;
    char names[4][128];
    int len[4], i;
    UINT total = sizeof a, off;
    if (!need_w) return 0;
    w = gdi_alloc(need_w);
    if (!w || !GetOutlineTextMetricsW(hdc, need_w, w)) { gdi_free(w); return 0; }
    memset(&a, 0, sizeof a);
    metrics_a(&a.otmTextMetrics, &w->otmTextMetrics);
#define COPY(f) a.f = w->f
    COPY(otmFiller); COPY(otmPanoseNumber); COPY(otmfsSelection); COPY(otmfsType); COPY(otmsCharSlopeRise);
    COPY(otmsCharSlopeRun); COPY(otmItalicAngle); COPY(otmEMSquare); COPY(otmAscent); COPY(otmDescent); COPY(otmLineGap);
    COPY(otmsCapEmHeight); COPY(otmsXHeight); COPY(otmrcFontBox); COPY(otmMacAscent); COPY(otmMacDescent); COPY(otmMacLineGap);
    COPY(otmusMinimumPPEM); COPY(otmptSubscriptSize); COPY(otmptSubscriptOffset); COPY(otmptSuperscriptSize);
    COPY(otmptSuperscriptOffset); COPY(otmsStrikeoutSize); COPY(otmsStrikeoutPosition); COPY(otmsUnderscoreSize);
    COPY(otmsUnderscorePosition);
#undef COPY
    for (i = 0; i < 4; ++i) {
        const PSTR at = i == 0 ? w->otmpFamilyName : i == 1 ? w->otmpFaceName : i == 2 ? w->otmpStyleName : w->otmpFullName;
        names[i][0] = 0;
        if (at) WideCharToMultiByte(CP_ACP, 0, (const WCHAR *)((const uint8_t *)w + (uintptr_t)at), -1, names[i], sizeof names[i] - 1, 0, 0);
        names[i][sizeof names[i] - 1] = 0;
        len[i] = (int)strlen(names[i]) + 1;
        total += (UINT)len[i];
    }
    gdi_free(w);
    a.otmSize = total;
    if (!out) return total;
    if (cb < sizeof a) return 0;
    off = sizeof a;
    for (i = 0; i < 4; ++i) {
        if (off + (UINT)len[i] > cb) break;
        memcpy((uint8_t *)out + off, names[i], (size_t)len[i]);
        if (i == 0) a.otmpFamilyName = (PSTR)(uintptr_t)off;
        if (i == 1) a.otmpFaceName = (PSTR)(uintptr_t)off;
        if (i == 2) a.otmpStyleName = (PSTR)(uintptr_t)off;
        if (i == 3) a.otmpFullName = (PSTR)(uintptr_t)off;
        off += (UINT)len[i];
    }
    memcpy(out, &a, sizeof a);
    return total;
}

/* ---------------------------------------------------------------- device contexts by ANSI name */
static WCHAR *wide_dup(const char *s)
{
    int n;
    WCHAR *w;
    if (!s) return 0;
    n = MultiByteToWideChar(CP_ACP, 0, s, -1, 0, 0);
    w = n > 0 ? gdi_alloc((size_t)n * sizeof *w) : 0;
    if (w) MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
    return w;
}

DLLAPI HDC WINAPI CreateDCA(LPCSTR driver, LPCSTR device, LPCSTR port, const DEVMODEA *dm)
{
    WCHAR *drv = wide_dup(driver), *dev = wide_dup(device), *out = wide_dup(port);
    HDC h;
    (void)dm;
    h = CreateDCW(drv, dev, out, 0);
    gdi_free(drv); gdi_free(dev); gdi_free(out);
    return h;
}

DLLAPI HDC WINAPI CreateICA(LPCSTR driver, LPCSTR device, LPCSTR port, const DEVMODEA *dm)
{
    WCHAR *drv = wide_dup(driver), *dev = wide_dup(device), *out = wide_dup(port);
    HDC h;
    (void)dm;
    h = CreateICW(drv, dev, out, 0);
    gdi_free(drv); gdi_free(dev); gdi_free(out);
    return h;
}

/* GdiConvertToDevmodeW: a process-heap DEVMODEW copy of a DEVMODEA (the caller frees it with HeapFree). The private
 * driver data after dmSize is carried over unchanged; the two name fields are converted. */
DLLAPI DEVMODEW *WINAPI GdiConvertToDevmodeW(const DEVMODEA *a)
{
    DEVMODEW *w;
    WORD size, extra, tail_start, grow;
    if (!a) return NULL;
    size = a->dmSize;
    extra = a->dmDriverExtra;
    if (size < offsetof(DEVMODEA, dmFields)) return NULL;
    grow = CCHDEVICENAME;                                   /* dmDeviceName grows by 32 bytes */
    if (size >= offsetof(DEVMODEA, dmFormName) + CCHFORMNAME) grow = CCHDEVICENAME + CCHFORMNAME;
    w = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)size + grow + extra);
    if (!w) return NULL;
    MultiByteToWideChar(CP_ACP, 0, (const char *)a->dmDeviceName, CCHDEVICENAME, w->dmDeviceName, CCHDEVICENAME - 1);
    tail_start = offsetof(DEVMODEA, dmSpecVersion);         /* dmSpecVersion up to dmFormName is identical */
    if (size <= offsetof(DEVMODEA, dmFormName)) {
        memcpy(&w->dmSpecVersion, &a->dmSpecVersion, size - tail_start);
    } else {
        memcpy(&w->dmSpecVersion, &a->dmSpecVersion, offsetof(DEVMODEA, dmFormName) - tail_start);
        MultiByteToWideChar(CP_ACP, 0, (const char *)a->dmFormName, CCHFORMNAME, w->dmFormName, CCHFORMNAME - 1);
        if (size > offsetof(DEVMODEA, dmLogPixels))
            memcpy(&w->dmLogPixels, &a->dmLogPixels, size - offsetof(DEVMODEA, dmLogPixels));
    }
    w->dmSize = size + grow;
    memcpy((BYTE *)w + w->dmSize, (const BYTE *)a + size, extra);
    return w;
}
