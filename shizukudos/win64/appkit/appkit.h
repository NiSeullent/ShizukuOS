/* SPDX-License-Identifier: GPL-2.0-only
 * The small UI toolkit shared by the bundled ShizukuOS programs: a double-buffered window drawn with PlutoVG (shapes)
 * and gdi32 (Noto text), flat buttons, a file picker and text helpers. Header only: each program is one translation
 * unit, so build.py needs no extra library for it. All strings are UTF-16; sources are UTF-8. */
#ifndef SHZ_APPKIT_H
#define SHZ_APPKIT_H
#include <windows.h>
#include <plutovg.h>
#include <stdint.h>
#include "shztheme.h"
#include "appkit_text.h"
#include "appkit_symbols.h"

/* The palette follows the desktop's theme and appearance (shztheme.h). Both are read on every paint (ak_canvas_size)
 * from ShizukuOS user32; on another Windows the exports are absent and the built-in light palette stays. The AK_* colours
 * change at run time, so they must not be used in static initialisers. */
static int ak_dark;
static shz_theme_t ak_theme = SHZ_THEME_INIT;
static inline void ak_look(void)
{
    typedef DWORD (WINAPI *get_look)(void);
    typedef BOOL (WINAPI *get_theme)(shz_theme_t *);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    get_look get = u ? (get_look)(void *)GetProcAddress(u, "ShzGetDesktopAppearance") : NULL;
    get_theme theme = u ? (get_theme)(void *)GetProcAddress(u, "ShzGetDesktopTheme") : NULL;
    ak_dark = get && (get() & SHZ_LOOK_DARK);
    if (theme) theme(&ak_theme);
}

#define AK_PAL       (ak_dark ? &ak_theme.dark : &ak_theme.light)
#define AK_BG        (ak_dark ? ak_theme.dark.window : ak_theme.light.surface)     /* window background */
#define AK_SURFACE   (AK_PAL->card)                                /* cards, lists, fields */
#define AK_SIDEBAR   (AK_PAL->sidebar)
#define AK_CONTROL   (AK_PAL->control)
#define AK_TEXT      (AK_PAL->text)
#define AK_MUTED     (AK_PAL->text_dim)
#define AK_FAINT     (AK_PAL->text_off)
#define AK_LINE      (AK_PAL->line)
#define AK_BORDER    (AK_PAL->border)
#define AK_ACCENT    (AK_PAL->accent)
#define AK_ACCENT_D  (ak_dark ? ak_theme.dark.accent_hover : ak_theme.light.accent_down)   /* accent-coloured text */
#define AK_HOVER     (AK_PAL->select)                              /* soft selection of rows and cells */
#define AK_HOVERBG   (AK_PAL->control_hover)
#define AK_DANGER    (AK_PAL->danger)
#define AK_OK        (AK_PAL->success)
#define AK_WARN      (AK_PAL->warning)
#define AK_ON_ACCENT (AK_PAL->on_accent)                           /* ink on accent and danger faces */

/* ---------------------------------------------------------------- text */

static inline int ak_len(const WCHAR *s) { int n = 0; while (s && s[n]) ++n; return n; }

static inline void ak_copy(WCHAR *dst, int cap, const WCHAR *src)
{
    int i = 0;
    if (cap <= 0) return;
    for (; src && src[i] && i + 1 < cap; ++i) dst[i] = src[i];
    dst[i] = 0;
}

static inline void ak_cat(WCHAR *dst, int cap, const WCHAR *src)
{
    int n = ak_len(dst);
    if (n < cap) ak_copy(dst + n, cap - n, src);
}

static inline void ak_cat_u(WCHAR *dst, int cap, unsigned long long v, int min_digits)
{
    WCHAR t[24];
    int n = 0, i;
    do { t[n++] = (WCHAR)(L'0' + v % 10); v /= 10; } while (v && n < 23);
    while (n < min_digits && n < 23) t[n++] = L'0';
    for (i = 0; i < n / 2; ++i) { WCHAR c = t[i]; t[i] = t[n - 1 - i]; t[n - 1 - i] = c; }
    t[n] = 0;
    ak_cat(dst, cap, t);
}

/* "12.3 MB" style sizes */
static inline void ak_cat_size(WCHAR *dst, int cap, unsigned long long bytes)
{
    static const WCHAR *const unit[] = {L" B", L" KB", L" MB", L" GB", L" TB"};
    unsigned long long whole = bytes, frac = 0;
    int u = 0;
    while (whole >= 1024 && u < 4) { frac = (whole % 1024) * 10 / 1024; whole /= 1024; ++u; }
    ak_cat_u(dst, cap, whole, 1);
    if (u) { ak_cat(dst, cap, L"."); ak_cat_u(dst, cap, frac, 1); }
    ak_cat(dst, cap, unit[u]);
}

static inline HFONT ak_font(int px, int bold)
{
    static HFONT fonts[2][97];
    if (px < 8) px = 8;
    if (px > 96) px = 96;
    if (!fonts[bold ? 1 : 0][px])
        fonts[bold ? 1 : 0][px] = CreateFontW(-px, 0, 0, 0, bold ? FW_BOLD : FW_NORMAL, FALSE, FALSE, FALSE,
                                              DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                                              ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Noto Sans");
    return fonts[bold ? 1 : 0][px];
}

static inline COLORREF ak_ref(uint32_t rgb) { return RGB((rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255); }

/* ---------------------------------------------------------------- canvas */

typedef struct ak_canvas {
    HDC dc;                        /* memory DC with the DIB selected: GDI text goes here */
    HBITMAP bmp;
    HGDIOBJ old;
    uint32_t *px;                  /* top-down 32-bit 0xAARRGGBB */
    int w, h;                      /* layout units: everything an app draws and hit-tests */
    int pw, ph;                    /* pixels in px; larger than w x h only for a full-screen game (appkit_game.h) */
    float z;                       /* pixels per layout unit */
    plutovg_surface_t *surface;
    plutovg_canvas_t *vg;
} ak_canvas;

static inline void ak_canvas_free(ak_canvas *c)
{
    if (c->vg) plutovg_canvas_destroy(c->vg);
    if (c->surface) plutovg_surface_destroy(c->surface);
    if (c->dc) { if (c->old) SelectObject(c->dc, c->old); DeleteDC(c->dc); }
    if (c->bmp) DeleteObject(c->bmp);
    ZeroMemory(c, sizeof *c);
}

#include "appkit_game.h"

static inline int ak_canvas_size(ak_canvas *c, int w, int h)
{
    float z;
    BITMAPINFO bi;
    void *bits = NULL;
    ak_look();
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    z = ak_game_design_size(&w, &h);
    if (c->px && c->w == w && c->h == h && c->z == z) return 1;
    ak_canvas_free(c);
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = ak_to_px(w, z);
    bi.bmiHeader.biHeight = -ak_to_px(h, z);
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    c->dc = CreateCompatibleDC(NULL);
    c->bmp = CreateDIBSection(c->dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!c->dc || !c->bmp || !bits) { ak_canvas_free(c); return 0; }
    c->old = SelectObject(c->dc, c->bmp);
    c->px = bits;
    c->w = w;
    c->h = h;
    c->z = z;
    c->pw = ak_to_px(w, z);
    c->ph = ak_to_px(h, z);
    c->surface = plutovg_surface_create_for_data((unsigned char *)bits, c->pw, c->ph, c->pw * 4);
    c->vg = c->surface ? plutovg_canvas_create(c->surface) : NULL;
    if (!c->vg) { ak_canvas_free(c); return 0; }
    if (z != 1.0f) plutovg_canvas_scale(c->vg, z, z);
    return 1;
}

static inline void ak_color(ak_canvas *c, uint32_t rgb, float a)
{
    plutovg_canvas_set_rgba(c->vg, ((rgb >> 16) & 255) / 255.0f, ((rgb >> 8) & 255) / 255.0f, (rgb & 255) / 255.0f, a);
}

static inline void ak_clear(ak_canvas *c, uint32_t rgb)
{
    int i, n = c->pw * c->ph;
    for (i = 0; i < n; ++i) c->px[i] = 0xFF000000u | rgb;
}

static inline void ak_rect(ak_canvas *c, int x, int y, int w, int h, int radius, uint32_t rgb)
{
    if (w <= 0 || h <= 0) return;
    ak_color(c, rgb, 1.0f);
    if (radius > 0) plutovg_canvas_round_rect(c->vg, (float)x, (float)y, (float)w, (float)h, (float)radius, (float)radius);
    else plutovg_canvas_rect(c->vg, (float)x, (float)y, (float)w, (float)h);
    plutovg_canvas_fill(c->vg);
}

static inline void ak_frame(ak_canvas *c, int x, int y, int w, int h, int radius, uint32_t rgb)
{
    ak_color(c, rgb, 1.0f);
    plutovg_canvas_set_line_width(c->vg, 1.0f);
    plutovg_canvas_round_rect(c->vg, x + 0.5f, y + 0.5f, w - 1.0f, h - 1.0f, (float)radius, (float)radius);
    plutovg_canvas_stroke(c->vg);
}

static inline void ak_circle(ak_canvas *c, float x, float y, float r, uint32_t rgb)
{
    ak_color(c, rgb, 1.0f);
    plutovg_canvas_circle(c->vg, x, y, r);
    plutovg_canvas_fill(c->vg);
}

static inline void ak_line(ak_canvas *c, float x0, float y0, float x1, float y1, float width, uint32_t rgb)
{
    ak_color(c, rgb, 1.0f);
    plutovg_canvas_set_line_width(c->vg, width);
    plutovg_canvas_set_line_cap(c->vg, PLUTOVG_LINE_CAP_ROUND);
    plutovg_canvas_move_to(c->vg, x0, y0);
    plutovg_canvas_line_to(c->vg, x1, y1);
    plutovg_canvas_stroke(c->vg);
}

static inline int ak_text_width(const WCHAR *s, int px, int weight)
{
    return akt_ready() ? (akt_measure(s, ak_len(s), weight, px) + 63) >> 6 : ak_len(s) * px * 3 / 5;
}

/* One line, vertically centred (DT_LEFT/CENTER/RIGHT, DT_END_ELLIPSIS, DT_PATH_ELLIPSIS), or wrapped with
 * DT_WORDBREAK. weight: AK_REGULAR, AK_SEMIBOLD (1), AK_MEDIUM, AK_BOLD. */
static inline void ak_text(ak_canvas *c, int x, int y, int w, int h, const WCHAR *s, int px, int weight, uint32_t rgb,
                           UINT flags)
{
    if (w <= 0 || !s) return;
    if (c->z != 1.0f) {
        x = ak_to_px(x, c->z); y = ak_to_px(y, c->z); w = ak_to_px(w, c->z); h = ak_to_px(h, c->z);
        px = ak_to_px(px, c->z);
        if (px > 255) px = 255;                             /* the glyph cache keys a size in one byte */
    }
    if (akt_ready()) {
        if (flags & DT_WORDBREAK) akt_block(c->px, c->pw, c->ph, x, y, w, h, s, weight, px, rgb, flags);
        else akt_line(c->px, c->pw, c->ph, x, y, w, h, s, ak_len(s), weight, px, rgb, flags);
    } else {                                                /* no font files: gdi32's own text */
        RECT r = {x, y, x + w, y + h};
        HGDIOBJ old = SelectObject(c->dc, ak_font(px, weight != AK_REGULAR));
        SetBkMode(c->dc, TRANSPARENT);
        SetTextColor(c->dc, ak_ref(rgb));
        DrawTextW(c->dc, s, -1, &r, flags | DT_NOPREFIX | ((flags & DT_WORDBREAK) ? 0 : DT_SINGLELINE | DT_VCENTER));
        SelectObject(c->dc, old);
        GdiFlush();
    }
}

static inline void ak_present(ak_canvas *c, HDC dst)
{
    if (c->z != 1.0f) { ak_game_present(c->dc, c->px, c->pw, c->ph, dst); return; }
    BitBlt(dst, 0, 0, c->w, c->h, c->dc, 0, 0, SRCCOPY);
}

/* ---------------------------------------------------------------- depth */

/* Soft shadow of a rounded rectangle, offset dy downwards; draw it before the face. */
static inline void ak_shadow(ak_canvas *c, int x, int y, int w, int h, int radius, int blur, int dy, int alpha)
{
    int px, py, x0, x1, y0, y1;
    double half_w, half_h, r;
    if (c->z != 1.0f) {
        x = ak_to_px(x, c->z); y = ak_to_px(y, c->z); w = ak_to_px(w, c->z); h = ak_to_px(h, c->z);
        radius = ak_to_px(radius, c->z); blur = ak_to_px(blur, c->z); dy = ak_to_px(dy, c->z);
    }
    x0 = x - blur; x1 = x + w + blur; y0 = y + dy - blur; y1 = y + h + dy + blur;
    half_w = w / 2.0; half_h = h / 2.0; r = radius;
    if (w <= 0 || h <= 0 || blur <= 0) return;
    if (r > half_w) r = half_w;
    if (r > half_h) r = half_h;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > c->pw) x1 = c->pw;
    if (y1 > c->ph) y1 = c->ph;
    for (py = y0; py < y1; ++py) {
        uint32_t *row = c->px + (size_t)py * c->pw;
        double qy = (py + 0.5) - (y + dy + half_h);
        qy = (qy < 0 ? -qy : qy) - (half_h - r);
        for (px = x0; px < x1; ++px) {
            double qx = (px + 0.5) - (x + half_w), ax, ay, d, t;
            uint32_t v;
            int k;
            qx = (qx < 0 ? -qx : qx) - (half_w - r);
            ax = qx > 0 ? qx : 0;
            ay = qy > 0 ? qy : 0;
            d = (ax > 0 || ay > 0 ? sqrt(ax * ax + ay * ay) : (qx > qy ? qx : qy)) - r;
            t = (blur - d) / (2.0 * blur);
            if (t <= 0) continue;
            if (t > 1) t = 1;
            k = 256 - (int)(alpha * t * t * (3 - 2 * t));
            v = row[px];
            row[px] = 0xFF000000u | ((((v >> 16) & 255) * k >> 8) << 16) | ((((v >> 8) & 255) * k >> 8) << 8) |
                      ((v & 255) * k >> 8);
        }
    }
}

/* Vertical two-colour fill of a rounded rectangle. */
static inline void ak_gradient(ak_canvas *c, int x, int y, int w, int h, int radius, uint32_t top, uint32_t bottom)
{
    plutovg_gradient_stop_t stops[2];
    uint32_t col[2] = {top, bottom};
    int i;
    if (w <= 0 || h <= 0) return;
    for (i = 0; i < 2; ++i) {
        stops[i].offset = (float)i;
        stops[i].color.r = ((col[i] >> 16) & 255) / 255.0f;
        stops[i].color.g = ((col[i] >> 8) & 255) / 255.0f;
        stops[i].color.b = (col[i] & 255) / 255.0f;
        stops[i].color.a = 1.0f;
    }
    plutovg_canvas_set_linear_gradient(c->vg, (float)x, (float)y, (float)x, (float)(y + h), PLUTOVG_SPREAD_METHOD_PAD,
                                       stops, 2, NULL);
    plutovg_canvas_round_rect(c->vg, (float)x, (float)y, (float)w, (float)h, (float)radius, (float)radius);
    plutovg_canvas_fill(c->vg);
}

/* A raised surface: the card of lists, meters and panels. */
static inline void ak_card(ak_canvas *c, int x, int y, int w, int h, int radius)
{
    ak_shadow(c, x, y, w, h, radius, 9, 3, ak_dark ? 80 : 28);
    ak_rect(c, x, y, w, h, radius, AK_SURFACE);
    ak_color(c, ak_dark ? 0xFFFFFF : 0x0A1030, ak_dark ? 0.07f : 0.07f);
    plutovg_canvas_set_line_width(c->vg, 1.0f);
    plutovg_canvas_round_rect(c->vg, x + 0.5f, y + 0.5f, w - 1.0f, h - 1.0f, (float)radius, (float)radius);
    plutovg_canvas_stroke(c->vg);
}

/* The bar at the top of a window, with its hairline. */
static inline void ak_toolbar(ak_canvas *c, int h)
{
    ak_gradient(c, 0, 0, c->w, h, 0, ak_dark ? AK_PAL->control : AK_PAL->window, AK_PAL->surface);
    ak_rect(c, 0, h - 1, c->w, 1, 0, ak_dark ? 0x141416u : AK_PAL->border);
}

/* A thin overlay scroll thumb at x, for total rows of which visible are shown from top. */
static inline void ak_scrollbar(ak_canvas *c, int x, int y, int h, int total, int visible, int top)
{
    int th, ty;
    if (total <= visible || h < 24) return;
    th = h * visible / total;
    if (th < 24) th = 24;
    ty = y + (int)((long long)(h - th) * top / (total - visible));
    ak_rect(c, x, ty, 6, th, 3, ak_dark ? 0x5A5A62u : 0xBFC3CEu);
}

/* ---------------------------------------------------------------- symbols and icons */

static inline void ak_symbol(ak_canvas *c, int sym, float cx, float cy, float size, uint32_t rgb)
{
    plutovg_path_t *p;
    if (sym <= AK_SYM_NONE || sym >= AK_SYM_COUNT) return;
    p = plutovg_path_create();
    if (!p) return;
    if (plutovg_path_parse(p, ak_symbol_path[sym], -1)) {
        plutovg_canvas_save(c->vg);
        plutovg_canvas_translate(c->vg, cx - size / 2, cy - size / 2);
        plutovg_canvas_scale(c->vg, size / 24.0f, size / 24.0f);
        ak_color(c, rgb, 1.0f);
        plutovg_canvas_set_line_width(c->vg, 1.8f);
        plutovg_canvas_set_line_cap(c->vg, PLUTOVG_LINE_CAP_ROUND);
        plutovg_canvas_set_line_join(c->vg, PLUTOVG_LINE_JOIN_ROUND);
        if (AK_SYM_SOLID(sym)) {
            plutovg_canvas_add_path(c->vg, p);
            plutovg_canvas_fill_preserve(c->vg);
            plutovg_canvas_stroke(c->vg);
        } else
            plutovg_canvas_stroke_path(c->vg, p);
        plutovg_canvas_restore(c->vg);
    }
    plutovg_path_destroy(p);
}

typedef struct ak_icon_slot { char name[24]; int size; plutovg_surface_t *s; } ak_icon_slot;

/* The desktop's icon <id> (C:\SHZ\ICONS\<id>_<size>.png), scaled into a square of `size` pixels. Draws nothing when
 * the file is missing. */
static inline void ak_app_icon(ak_canvas *c, const char *id, int x, int y, int size)
{
    static ak_icon_slot cache[24];
    static int next;
    int stored = size <= 32 ? 32 : size <= 64 ? 64 : size <= 128 ? 128 : 256, i, px, py, sw, sh, stride;
    ak_icon_slot *slot = NULL;
    const unsigned char *data;
    if (c->z != 1.0f) {
        x = ak_to_px(x, c->z); y = ak_to_px(y, c->z); size = ak_to_px(size, c->z);
        stored = size <= 32 ? 32 : size <= 64 ? 64 : size <= 128 ? 128 : 256;
    }
    if (size < 8) return;
    for (i = 0; i < 24; ++i)
        if (cache[i].size == stored && !lstrcmpA(cache[i].name, id)) { slot = &cache[i]; break; }
    if (!slot) {
        WCHAR path[96] = L"C:\\SHZ\\ICONS\\", tail[40];
        HANDLE f;
        DWORD bytes, got = 0;
        unsigned char *file;
        slot = &cache[next];
        next = (next + 1) % 24;
        if (slot->s) plutovg_surface_destroy(slot->s);
        slot->s = NULL;
        lstrcpynA(slot->name, id, sizeof slot->name);
        slot->size = stored;
        for (i = 0; id[i] && i < 23; ++i) tail[i] = (WCHAR)id[i];
        tail[i] = 0;
        ak_cat(path, 96, tail);
        ak_cat(path, 96, L"_");
        ak_cat_u(path, 96, (unsigned)stored, 1);
        ak_cat(path, 96, L".png");
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            bytes = GetFileSize(f, NULL);
            file = bytes && bytes < (4u << 20) ? HeapAlloc(GetProcessHeap(), 0, bytes) : NULL;
            if (file && ReadFile(f, file, bytes, &got, NULL) && got == bytes)
                slot->s = plutovg_surface_load_from_image_data(file, (int)bytes);
            if (file) HeapFree(GetProcessHeap(), 0, file);
            CloseHandle(f);
        }
    }
    if (!slot->s) return;
    data = plutovg_surface_get_data(slot->s);
    sw = plutovg_surface_get_width(slot->s);
    sh = plutovg_surface_get_height(slot->s);
    stride = plutovg_surface_get_stride(slot->s);
    for (py = 0; py < size; ++py) {                        /* area average of premultiplied pixels */
        int dy = y + py, y0 = py * sh / size, y1 = (py + 1) * sh / size;
        if (dy < 0 || dy >= c->ph) continue;
        if (y1 <= y0) y1 = y0 + 1;
        for (px = 0; px < size; ++px) {
            int dx = x + px, x0 = px * sw / size, x1 = (px + 1) * sw / size, sx, sy;
            unsigned a = 0, r = 0, g = 0, b = 0, n;
            uint32_t d;
            if (dx < 0 || dx >= c->pw) continue;
            if (x1 <= x0) x1 = x0 + 1;
            for (sy = y0; sy < y1; ++sy) {
                const uint32_t *row = (const uint32_t *)(data + (size_t)sy * stride);
                for (sx = x0; sx < x1; ++sx) {
                    uint32_t v = row[sx];
                    a += v >> 24; r += (v >> 16) & 255; g += (v >> 8) & 255; b += v & 255;
                }
            }
            n = (unsigned)((x1 - x0) * (y1 - y0));
            a /= n; r /= n; g /= n; b /= n;
            if (!a) continue;
            d = c->px[(size_t)dy * c->pw + dx];
            r += ((d >> 16) & 255) * (255 - a) / 255;
            g += ((d >> 8) & 255) * (255 - a) / 255;
            b += (d & 255) * (255 - a) / 255;
            c->px[(size_t)dy * c->pw + dx] = 0xFF000000u | (r > 255 ? 255 : r) << 16 | (g > 255 ? 255 : g) << 8 | (b > 255 ? 255 : b);
        }
    }
}

/* ---------------------------------------------------------------- buttons */

enum { AK_NORMAL = 0, AK_PRIMARY = 1, AK_FLAT = 2, AK_SELECTED = 3, AK_DESTRUCTIVE = 4, AK_NAV_SELECTED = 5 };

typedef struct ak_button {
    RECT r;
    int id;
    const WCHAR *label;
    int style;                     /* AK_NORMAL ... */
} ak_button;

#define AK_MAX_BUTTONS 192
typedef struct ak_buttons {
    ak_button b[AK_MAX_BUTTONS];
    int n, hot, down, focus, tracking;
} ak_buttons;

static inline void ak_buttons_reset(ak_buttons *bs) { bs->n = 0; }

/* A clickable area that draws nothing itself. */
static inline void ak_hotspot(ak_buttons *bs, int x, int y, int w, int h, int id)
{
    ak_button *b;
    if (bs->n >= AK_MAX_BUTTONS) return;
    b = &bs->b[bs->n++];
    b->r.left = x; b->r.top = y; b->r.right = x + w; b->r.bottom = y + h;
    b->id = id; b->label = NULL; b->style = AK_FLAT;
}

/* The face of a button in its current state; returns the colour to draw its content with. */
static inline uint32_t ak_face(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int id, int style, int radius)
{
    int hot = bs->hot == id && id, down = bs->down == id && id;
    uint32_t ink = AK_TEXT;
    ak_hotspot(bs, x, y, w, h, id);
    bs->b[bs->n ? bs->n - 1 : 0].style = style;
    if (radius > h / 2) radius = h / 2;
    switch (style) {
    case AK_PRIMARY:
    case AK_DESTRUCTIVE: {
        uint32_t top = style == AK_PRIMARY ? AK_PAL->accent_hover : 0xF26468u;
        uint32_t bot = style == AK_PRIMARY ? AK_ACCENT : AK_DANGER;
        if (down) top = bot = style == AK_PRIMARY ? AK_PAL->accent_down : 0xC9363Bu;
        else if (hot) bot = style == AK_PRIMARY ? AK_PAL->accent_hover : 0xEE575Bu;
        ak_shadow(c, x, y, w, h, radius, 6, 2, 56);
        ak_gradient(c, x, y, w, h, radius, top, bot);
        ink = AK_ON_ACCENT;
        break;
    }
    case AK_FLAT:
        if (down || hot) ak_rect(c, x, y, w, h, radius, down ? AK_PAL->control_down : AK_PAL->control_hover);
        break;
    case AK_SELECTED:
        ak_shadow(c, x, y, w, h, radius, 5, 2, ak_dark ? 90 : 44);
        ak_rect(c, x, y, w, h, radius, ak_dark ? AK_PAL->control_down : AK_PAL->control);
        break;
    case AK_NAV_SELECTED:
        ak_rect(c, x, y, w, h, radius, AK_HOVER);
        ink = AK_ACCENT_D;
        break;
    default:
        ak_shadow(c, x, y, w, h, radius, 4, 1, ak_dark ? 80 : 36);
        ak_rect(c, x, y, w, h, radius, down ? AK_PAL->control_down : hot ? AK_HOVERBG : AK_CONTROL);
        ak_color(c, ak_dark ? 0xFFFFFF : 0x0A1030, ak_dark ? 0.10f : 0.11f);
        plutovg_canvas_set_line_width(c->vg, 1.0f);
        plutovg_canvas_round_rect(c->vg, x + 0.5f, y + 0.5f, w - 1.0f, h - 1.0f, (float)radius, (float)radius);
        plutovg_canvas_stroke(c->vg);
        break;
    }
    if (bs->focus == id && id) {
        ak_color(c, AK_ACCENT, 0.75f);
        plutovg_canvas_set_line_width(c->vg, 2.0f);
        plutovg_canvas_round_rect(c->vg, x - 2.0f, y - 2.0f, w + 4.0f, h + 4.0f, radius + 2.0f, radius + 2.0f);
        plutovg_canvas_stroke(c->vg);
    }
    return ink;
}

static inline void ak_button_add(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int id, const WCHAR *label,
                                 int style, int px)
{
    uint32_t ink;
    if (bs->n >= AK_MAX_BUTTONS) return;
    ink = ak_face(c, bs, x, y, w, h, id, style, h > 36 ? SHZ_RADIUS_CARD : SHZ_RADIUS_CONTROL);
    bs->b[bs->n - 1].label = label;
    ak_text(c, x, y, w, h, label, px, AK_MEDIUM, ink, DT_CENTER);
}

/* A button showing a symbol, with an optional caption to its right. */
static inline void ak_tool(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int id, int sym, const WCHAR *label,
                           int style)
{
    uint32_t ink;
    if (bs->n >= AK_MAX_BUTTONS) return;
    ink = ak_face(c, bs, x, y, w, h, id, style, SHZ_RADIUS_CONTROL);
    if (label) {
        int tw = ak_text_width(label, 13, AK_MEDIUM), left = x + (w - tw - 24) / 2;
        ak_symbol(c, sym, left + 9.0f, y + h / 2.0f, 18, ink);
        ak_text(c, left + 24, y, tw + 8, h, label, 13, AK_MEDIUM, ink, DT_LEFT);
    } else
        ak_symbol(c, sym, x + w / 2.0f, y + h / 2.0f, 19, ink);
}

/* A segmented control: one capsule track, the chosen segment raised. ids[i] is reported on click. */
static inline void ak_segmented(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int n, const int *ids,
                                const WCHAR *const *labels, int chosen_id)
{
    int i, seg = (w - 6) / (n > 0 ? n : 1);
    ak_rect(c, x, y, seg * n + 6, h, h / 2, ak_dark ? AK_PAL->control : AK_PAL->control_down);
    for (i = 0; i < n; ++i) {
        uint32_t ink;
        if (bs->n >= AK_MAX_BUTTONS) return;
        ink = ak_face(c, bs, x + 3 + i * seg, y + 3, seg, h - 6, ids[i], ids[i] == chosen_id ? AK_SELECTED : AK_FLAT, h);
        ak_text(c, x + 3 + i * seg, y + 3, seg, h - 6, labels[i], 13, ids[i] == chosen_id ? AK_SEMIBOLD : AK_MEDIUM,
                ids[i] == chosen_id ? ink : AK_MUTED, DT_CENTER);
    }
}

/* A sidebar entry: symbol and label, filled when selected. */
static inline void ak_nav(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int id, int sym, const WCHAR *label,
                          int selected)
{
    uint32_t ink;
    if (bs->n >= AK_MAX_BUTTONS) return;
    ink = ak_face(c, bs, x, y, w, h, id, selected ? AK_NAV_SELECTED : AK_FLAT, SHZ_RADIUS_CONTROL);
    if (sym) ak_symbol(c, sym, x + 18.0f, y + h / 2.0f, 17, selected ? ink : AK_MUTED);
    ak_text(c, x + (sym ? 34 : 12), y, w - (sym ? 40 : 16), h, label, 13, selected ? AK_SEMIBOLD : AK_REGULAR, ink,
            DT_LEFT | DT_END_ELLIPSIS);
}

static inline int ak_hit(const ak_buttons *bs, int x, int y)
{
    int i;
    POINT p = {x, y};
    for (i = bs->n - 1; i >= 0; --i)
        if (PtInRect(&bs->b[i].r, p)) return bs->b[i].id;
    return 0;
}

/* Mouse handling for the button list: returns the id of a clicked button (press and release on it), else 0.
 * Forward WM_MOUSELEAVE as well so that hover ends with the pointer. */
static inline int ak_mouse(ak_buttons *bs, HWND w, UINT m, LPARAM lp)
{
    int x = (short)LOWORD(lp), y = (short)HIWORD(lp), id, hit;
    if (m == WM_MOUSEMOVE) {
        if (!bs->tracking) {
            TRACKMOUSEEVENT t = {sizeof t, TME_LEAVE, w, 0};
            bs->tracking = TrackMouseEvent(&t) != 0;
        }
        hit = ak_hit(bs, x, y);
        if (hit != bs->hot) { bs->hot = hit; InvalidateRect(w, NULL, FALSE); }
    } else if (m == WM_MOUSELEAVE) {
        bs->tracking = 0;
        if (bs->hot) { bs->hot = 0; InvalidateRect(w, NULL, FALSE); }
    } else if (m == WM_LBUTTONDOWN) {
        bs->focus = 0;
        bs->down = ak_hit(bs, x, y);
        if (bs->down) { SetCapture(w); InvalidateRect(w, NULL, FALSE); }
    } else if (m == WM_LBUTTONUP && bs->down) {
        id = bs->down;
        bs->down = 0;
        ReleaseCapture();
        InvalidateRect(w, NULL, FALSE);
        if (ak_hit(bs, x, y) == id) return id;
    }
    return 0;
}

/* Keyboard handling for WM_KEYDOWN: Tab and Shift+Tab move the focus ring, Space or Enter returns the focused id. */
static inline int ak_key(ak_buttons *bs, HWND w, WPARAM vk)
{
    int i, at = -1, step;
    if (vk == VK_TAB && bs->n) {
        step = GetKeyState(VK_SHIFT) < 0 ? -1 : 1;
        for (i = 0; i < bs->n; ++i)
            if (bs->b[i].id == bs->focus) { at = i; break; }
        for (i = 0; i < bs->n; ++i) {
            at = at < 0 ? (step > 0 ? 0 : bs->n - 1) : (at + step + bs->n) % bs->n;
            if (bs->b[at].id) break;
        }
        bs->focus = bs->b[at].id;
        InvalidateRect(w, NULL, FALSE);
    } else if ((vk == VK_SPACE || vk == VK_RETURN) && bs->focus) {
        return bs->focus;
    } else if (vk == VK_ESCAPE && bs->focus) {
        bs->focus = 0;
        InvalidateRect(w, NULL, FALSE);
    }
    return 0;
}

/* ---------------------------------------------------------------- windows */

static inline HWND ak_window(const WCHAR *cls, const WCHAR *title, WNDPROC proc, int client_w, int client_h, DWORD style)
{
    WNDCLASSEXW wc;
    RECT r = {0, 0, client_w, client_h};
    HWND w;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN), ww, wh, x, y;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = ak_game_requested() ? ak_game_proc : proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return NULL;
    if (ak_game_requested()) return ak_game_window(cls, title, proc, client_w, client_h);
    AdjustWindowRect(&r, style, FALSE);
    ww = r.right - r.left;
    wh = r.bottom - r.top;
    if (ww > sw) ww = sw;
    if (wh > sh - 48) wh = sh - 48;
    x = (sw - ww) / 2;
    y = (sh - 48 - wh) / 2;
    w = CreateWindowExW(0, cls, title, style, x < 0 ? 0 : x, y < 0 ? 0 : y, ww, wh, NULL, NULL, wc.hInstance, NULL);
    if (w) { ShowWindow(w, SW_SHOW); SetFocus(w); UpdateWindow(w); }
    return w;
}

static inline int ak_run(void)
{
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return (int)m.wParam;
}

/* First command-line argument after the program name, quotes removed; returns 0 when there is none. */
static inline int ak_argument(WCHAR *out, int cap)
{
    const WCHAR *s = GetCommandLineW();
    int quoted = 0, i = 0;
    if (!s) return 0;
    while (*s && (quoted || (*s != L' ' && *s != L'\t'))) { if (*s == L'"') quoted = !quoted; ++s; }
    while (*s == L' ' || *s == L'\t') ++s;
    quoted = 0;
    while (*s && i + 1 < cap && (quoted || (*s != L' ' && *s != L'\t'))) {
        if (*s == L'"') quoted = !quoted;
        else out[i++] = *s;
        ++s;
    }
    out[i] = 0;
    return i > 0;
}

/* ---------------------------------------------------------------- file picker */

#define AK_PICK_ROWS 256
typedef struct ak_picker {
    ak_canvas cv;
    ak_buttons bs;
    WCHAR dir[MAX_PATH], name[MAX_PATH], title[64];
    const WCHAR *exts;             /* ";.png;.bmp;" lower case, or NULL for every file */
    struct { WCHAR name[MAX_PATH]; int is_dir; unsigned long long size; } row[AK_PICK_ROWS];
    int count, top, sel, save, done, ok;
} ak_picker;

static inline int ak_ext_match(const WCHAR *name, const WCHAR *exts)
{
    const WCHAR *dot = NULL, *p;
    int i;
    if (!exts) return 1;
    for (p = name; *p; ++p) if (*p == L'.') dot = p;
    if (!dot) return 0;
    for (p = exts; *p; ++p) {
        if (*p != L';') continue;
        for (i = 0; dot[i] && p[1 + i] && p[1 + i] != L';'; ++i) {
            WCHAR a = dot[i];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (a != p[1 + i]) break;
        }
        if (!dot[i] && (p[1 + i] == L';' || !p[1 + i])) return 1;
    }
    return 0;
}

static inline void ak_path_join(WCHAR *out, int cap, const WCHAR *dir, const WCHAR *name)
{
    int n;
    ak_copy(out, cap, dir);
    n = ak_len(out);
    if (n && out[n - 1] != L'\\') ak_cat(out, cap, L"\\");
    ak_cat(out, cap, name);
}

static inline void ak_path_parent(WCHAR *dir)
{
    int n = ak_len(dir);
    if (n <= 3) return;                                   /* a drive root */
    while (n > 0 && dir[n - 1] == L'\\') dir[--n] = 0;
    while (n > 0 && dir[n - 1] != L'\\') dir[--n] = 0;
    if (n > 3) dir[n - 1] = 0;
}

static inline void ak_pick_scan(ak_picker *p)
{
    WIN32_FIND_DATAW fd;
    WCHAR pattern[MAX_PATH];
    HANDLE h;
    int pass, n = 0;
    ak_path_join(pattern, MAX_PATH, p->dir, L"*");
    for (pass = 0; pass < 2; ++pass) {                    /* folders first */
        h = FindFirstFileW(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE) break;
        do {
            int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
            if (is_dir != (pass == 0) || (!is_dir && !ak_ext_match(fd.cFileName, p->exts)) || n >= AK_PICK_ROWS) continue;
            ak_copy(p->row[n].name, MAX_PATH, fd.cFileName);
            p->row[n].is_dir = is_dir;
            p->row[n].size = ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            ++n;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    p->count = n;
    p->top = 0;
    p->sel = -1;
}

#define AK_PICK_SIDE 156
#define AK_PICK_TOP 56
#define AK_PICK_ROW 32

static inline int ak_pick_rows(const ak_picker *p) { int n = (p->cv.h - AK_PICK_TOP - 72) / AK_PICK_ROW; return n < 1 ? 1 : n; }

/* The desktop icon of a file, by its extension. */
static inline const char *ak_file_icon(const WCHAR *name, int is_dir)
{
    if (is_dir) return "folder";
    if (ak_ext_match(name, L";.png;.jpg;.jpeg;.bmp;.gif;.webp;.svg;.qoi;.tga;.psd;")) return "file-image";
    if (ak_ext_match(name, L";.wav;.mp3;.ogg;.flac;")) return "file-audio";
    if (ak_ext_match(name, L";.mp4;.avi;.mkv;.webm;.mov;")) return "file-video";
    if (ak_ext_match(name, L";.zip;.7z;.rar;.gz;.cab;")) return "file-archive";
    if (ak_ext_match(name, L";.txt;.md;.log;.ini;.c;.h;.py;.json;.xml;.htm;.html;")) return "file-text";
    if (ak_ext_match(name, L";.exe;")) return "app";
    return "file";
}

static inline void ak_pick_paint(ak_picker *p)
{
    int i, y = AK_PICK_TOP, rows = ak_pick_rows(p), w = p->cv.w, list_x = AK_PICK_SIDE + 8, list_w = w - list_x - 10;
    ak_clear(&p->cv, AK_BG);
    ak_buttons_reset(&p->bs);
    ak_rect(&p->cv, 0, 0, AK_PICK_SIDE, p->cv.h, 0, AK_SIDEBAR);
    ak_rect(&p->cv, AK_PICK_SIDE, 0, 1, p->cv.h, 0, AK_LINE);
    ak_text(&p->cv, 18, 12, AK_PICK_SIDE - 24, 22, L"위치", 11, AK_SEMIBOLD, AK_MUTED, DT_LEFT);
    ak_nav(&p->cv, &p->bs, 8, 38, AK_PICK_SIDE - 16, 30, 4, AK_SYM_DRIVE, L"시스템 (C:)", p->dir[0] == L'C');
    ak_nav(&p->cv, &p->bs, 8, 70, AK_PICK_SIDE - 16, 30, 5, AK_SYM_DRIVE, L"데이터 (D:)", p->dir[0] == L'D');
    ak_tool(&p->cv, &p->bs, list_x, 12, 34, 32, 1, AK_SYM_UP, NULL, AK_NORMAL);
    ak_text(&p->cv, list_x + 46, 12, list_w - 46, 32, p->dir, 14, AK_SEMIBOLD, AK_TEXT, DT_LEFT | DT_PATH_ELLIPSIS);
    ak_card(&p->cv, list_x, AK_PICK_TOP - 4, list_w, rows * AK_PICK_ROW + 8, SHZ_RADIUS_CARD);
    if (!p->count)
        ak_text(&p->cv, list_x, AK_PICK_TOP + 20, list_w, 24, L"이 폴더는 비어 있습니다", 13, 0, AK_MUTED, DT_CENTER);
    for (i = p->top; i < p->count && i < p->top + rows; ++i, y += AK_PICK_ROW) {
        WCHAR size[32] = L"";
        if (i == p->sel) ak_rect(&p->cv, list_x + 4, y, list_w - 8, AK_PICK_ROW, SHZ_RADIUS_CONTROL, AK_HOVER);
        ak_app_icon(&p->cv, ak_file_icon(p->row[i].name, p->row[i].is_dir), list_x + 12, y + 4, 24);
        ak_text(&p->cv, list_x + 44, y, list_w - 160, AK_PICK_ROW, p->row[i].name, 14, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        if (!p->row[i].is_dir) ak_cat_size(size, 32, p->row[i].size);
        ak_text(&p->cv, list_x + list_w - 112, y, 96, AK_PICK_ROW, size, 12, 0, AK_MUTED, DT_RIGHT);
    }
    ak_scrollbar(&p->cv, list_x + list_w - 9, AK_PICK_TOP, rows * AK_PICK_ROW, p->count, rows, p->top);
    y = p->cv.h - 50;
    ak_rect(&p->cv, list_x, y, list_w - 196, 36, SHZ_RADIUS_CONTROL, AK_SURFACE);
    ak_frame(&p->cv, list_x, y, list_w - 196, 36, SHZ_RADIUS_CONTROL, p->save ? AK_ACCENT : AK_BORDER);
    ak_text(&p->cv, list_x + 12, y, list_w - 220, 36, p->name[0] ? p->name : (p->save ? L"파일 이름 입력" : L"파일 선택"), 14,
            0, p->name[0] ? AK_TEXT : AK_FAINT, DT_LEFT | DT_END_ELLIPSIS);
    ak_button_add(&p->cv, &p->bs, w - 188, y + 1, 84, 34, 3, L"취소", AK_NORMAL, 14);
    ak_button_add(&p->cv, &p->bs, w - 94, y + 1, 84, 34, 2, p->save ? L"저장" : L"열기", AK_PRIMARY, 14);
}

static inline void ak_pick_accept(ak_picker *p, HWND w)
{
    if (p->sel >= 0 && p->sel < p->count && p->row[p->sel].is_dir && !(p->save && p->name[0])) {
        WCHAR next[MAX_PATH];
        ak_path_join(next, MAX_PATH, p->dir, p->row[p->sel].name);
        ak_copy(p->dir, MAX_PATH, next);
        ak_pick_scan(p);
    } else if (p->name[0]) {
        p->ok = 1;
        DestroyWindow(w);
        return;
    }
    InvalidateRect(w, NULL, FALSE);
}

static inline LRESULT CALLBACK ak_pick_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    ak_picker *p = (ak_picker *)GetWindowLongPtrW(w, GWLP_USERDATA);
    int id, row, n;
    if (m == WM_NCCREATE) {
        SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)lp)->lpCreateParams);
        return DefWindowProcW(w, m, wp, lp);
    }
    if (!p) return DefWindowProcW(w, m, wp, lp);
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&p->cv, rc.right, rc.bottom)) { ak_pick_paint(p); ak_present(&p->cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL:
        p->top -= (short)HIWORD(wp) / 40;
        if (p->top > p->count - ak_pick_rows(p)) p->top = p->count - ak_pick_rows(p);
        if (p->top < 0) p->top = 0;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        row = (short)HIWORD(lp) >= AK_PICK_TOP && (short)LOWORD(lp) > AK_PICK_SIDE ? ((short)HIWORD(lp) - AK_PICK_TOP) / AK_PICK_ROW : -1;
        if (row >= 0 && row < ak_pick_rows(p) && p->top + row < p->count) {
            p->sel = p->top + row;
            if (!p->row[p->sel].is_dir) ak_copy(p->name, MAX_PATH, p->row[p->sel].name);
            if (m == WM_LBUTTONDBLCLK) ak_pick_accept(p, w);
            else InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        __attribute__((fallthrough));                        /* the click was on a button */
    case WM_MOUSEMOVE:
    case WM_MOUSELEAVE:
    case WM_LBUTTONUP:
        id = ak_mouse(&p->bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id == 1) { ak_path_parent(p->dir); ak_pick_scan(p); }
        if (id == 2) ak_pick_accept(p, w);
        if (id == 3) DestroyWindow(w);
        if (id == 4 || id == 5) { ak_copy(p->dir, MAX_PATH, id == 4 ? L"C:\\" : L"D:\\"); ak_pick_scan(p); }
        if (id && id != 3) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_CHAR:
        n = ak_len(p->name);
        if (wp == 8) { if (n) p->name[n - 1] = 0; }
        else if (wp == 13) { ak_pick_accept(p, w); return 0; }
        else if (wp == 27) { DestroyWindow(w); return 0; }
        else if (wp >= 32 && n + 1 < MAX_PATH && wp != L'\\' && wp != L'/' && wp != L':' && wp != L'*' && wp != L'?' &&
                 wp != L'"' && wp != L'<' && wp != L'>' && wp != L'|') { p->name[n] = (WCHAR)wp; p->name[n + 1] = 0; }
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        p->done = 1;
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

/* Modal open/save dialog. path receives the chosen full path; returns 0 when cancelled. */
static inline int ak_pick_file(HWND owner, const WCHAR *title, const WCHAR *exts, int save, const WCHAR *suggest,
                               WCHAR *path, int cap)
{
    static ak_picker p;
    static WCHAR last_dir[MAX_PATH];
    WNDCLASSEXW wc;
    HWND w;
    MSG m;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = ak_pick_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ShzFilePicker";
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return 0;
    ZeroMemory(&p, sizeof p);
    p.exts = exts;
    p.save = save;
    if (!last_dir[0] && !GetCurrentDirectoryW(MAX_PATH, last_dir)) ak_copy(last_dir, MAX_PATH, L"C:\\");
    ak_copy(p.dir, MAX_PATH, last_dir);
    ak_copy(p.name, MAX_PATH, suggest ? suggest : L"");
    ak_pick_scan(&p);
    w = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                        120, 70, 640, 470, owner, NULL, wc.hInstance, &p);
    if (!w) return 0;
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);                     /* a full-screen owner must not stay over it */
    SetFocus(w);
    while (!p.done && GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    if (owner) { EnableWindow(owner, TRUE); SetForegroundWindow(owner); SetFocus(owner); }
    ak_canvas_free(&p.cv);
    ak_copy(last_dir, MAX_PATH, p.dir);
    if (!p.ok) return 0;
    ak_path_join(path, cap, p.dir, p.name);
    return 1;
}
#endif
