/* SPDX-License-Identifier: GPL-2.0-only
 * Text of the bundled programs: Pretendard (Latin and Korean in one family) rasterised with FreeType straight into the
 * program's 32-bit canvas, with light hinting, fractional advances and a glyph cache. Noto Sans KR and Noto Sans fill
 * in whatever Pretendard has no glyph for. When the font files are missing the caller falls back to gdi32. */
#ifndef SHZ_APPKIT_TEXT_H
#define SHZ_APPKIT_TEXT_H
#include <windows.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <stdint.h>

double pow(double, double);
double sqrt(double);

/* weights accepted by ak_text's "bold" argument */
enum { AK_REGULAR = 0, AK_SEMIBOLD = 1, AK_MEDIUM = 2, AK_BOLD = 3 };

#define AKT_FACES 6
#define AKT_SLOTS 4096

typedef struct akt_glyph {
    uint32_t key;                  /* 0 = empty: (face + 1) << 24 | px << 16 | glyph index */
    short left, top, w, h;
    int advance;                   /* 26.6 */
    unsigned char *cov;
} akt_glyph;

static FT_Library akt_lib;
static FT_Face akt_face[AKT_FACES];
static int akt_px[AKT_FACES];
static int akt_state;              /* 0 not tried, 1 usable, -1 unavailable */
static akt_glyph akt_cache[AKT_SLOTS];
static int akt_used;
static unsigned char akt_lut[2][256];

static const WCHAR *const akt_files[AKT_FACES] = {
    L"C:\\SHZ\\FONTS\\Pretendard-Regular.otf", L"C:\\SHZ\\FONTS\\Pretendard-SemiBold.otf",
    L"C:\\SHZ\\FONTS\\Pretendard-Medium.otf",  L"C:\\SHZ\\FONTS\\Pretendard-Bold.otf",
    L"C:\\SHZ\\FONTS\\NotoSansKR.otf",         L"C:\\SHZ\\FONTS\\NotoSans.ttf"};

static inline FT_Face akt_load(const WCHAR *path)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    FT_Face face = NULL;
    unsigned char *data;
    DWORD size, got = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    size = GetFileSize(f, NULL);
    data = size && size < 32u * 1024u * 1024u ? HeapAlloc(GetProcessHeap(), 0, size) : NULL;
    if (data && (!ReadFile(f, data, size, &got, NULL) || got != size ||
                 FT_New_Memory_Face(akt_lib, data, (FT_Long)size, 0, &face))) {
        HeapFree(GetProcessHeap(), 0, data);       /* on success FreeType keeps reading the buffer: it stays */
        face = NULL;
    }
    CloseHandle(f);
    return face;
}

static inline int akt_ready(void)
{
    int i;
    if (akt_state) return akt_state > 0;
    akt_state = -1;
    if (FT_Init_FreeType(&akt_lib)) return 0;
    akt_face[0] = akt_load(akt_files[0]);
    if (!akt_face[0]) return 0;
    for (i = 0; i < 256; ++i) {                            /* a little weight back for thin dark-on-light stems */
        akt_lut[0][i] = (unsigned char)(pow(i / 255.0, 0.86) * 255.0 + 0.5);
        akt_lut[1][i] = (unsigned char)(pow(i / 255.0, 1.06) * 255.0 + 0.5);
    }
    akt_state = 1;
    return 1;
}

static inline FT_Face akt_get_face(int f)
{
    static char tried[AKT_FACES];
    if (!akt_face[f] && !tried[f]) { tried[f] = 1; akt_face[f] = akt_load(akt_files[f]); }
    return akt_face[f];
}

/* The face and glyph index used for a code point at a weight: the weight's own file, then the fallbacks. */
static inline int akt_pick(int weight, uint32_t cp, FT_UInt *gi)
{
    int order[3], i;
    order[0] = weight & 3;
    order[1] = 4;
    order[2] = 5;
    for (i = 0; i < 3; ++i) {
        FT_Face face = akt_get_face(order[i]);
        if (face && (*gi = FT_Get_Char_Index(face, cp)) != 0) return order[i];
    }
    *gi = 0;
    return akt_face[weight & 3] ? (weight & 3) : 0;
}

static inline void akt_flush(void)
{
    int i;
    for (i = 0; i < AKT_SLOTS; ++i)
        if (akt_cache[i].cov) HeapFree(GetProcessHeap(), 0, akt_cache[i].cov);
    ZeroMemory(akt_cache, sizeof akt_cache);
    akt_used = 0;
}

static inline const akt_glyph *akt_get(int weight, int px, uint32_t cp)
{
    FT_UInt gi;
    int f = akt_pick(weight, cp, &gi);
    uint32_t key = (uint32_t)(f + 1) << 24 | (uint32_t)(px & 255) << 16 | (gi & 0xFFFF);
    uint32_t h = (key * 2654435761u) >> 20;
    akt_glyph *g;
    FT_Face face;
    FT_GlyphSlot slot;
    int y;
    for (;; h = (h + 1) & (AKT_SLOTS - 1)) {
        g = &akt_cache[h & (AKT_SLOTS - 1)];
        if (g->key == key) return g;
        if (!g->key) break;
    }
    if (akt_used > AKT_SLOTS * 3 / 4) {
        akt_flush();
        g = &akt_cache[((key * 2654435761u) >> 20) & (AKT_SLOTS - 1)];
    }
    face = akt_face[f];
    if (akt_px[f] != px) { FT_Set_Pixel_Sizes(face, 0, (FT_UInt)px); akt_px[f] = px; }
    if (FT_Load_Glyph(face, gi, FT_LOAD_TARGET_LIGHT | FT_LOAD_NO_BITMAP)) return NULL;
    slot = face->glyph;
    if (FT_Render_Glyph(slot, FT_RENDER_MODE_NORMAL)) return NULL;
    g->key = key;
    ++akt_used;
    g->left = (short)slot->bitmap_left;
    g->top = (short)slot->bitmap_top;
    g->w = (short)slot->bitmap.width;
    g->h = (short)slot->bitmap.rows;
    g->advance = (int)(slot->linearHoriAdvance >> 10);
    g->cov = g->w && g->h ? HeapAlloc(GetProcessHeap(), 0, (size_t)g->w * g->h) : NULL;
    if (g->cov)
        for (y = 0; y < g->h; ++y)
            CopyMemory(g->cov + (size_t)y * g->w, slot->bitmap.buffer + y * slot->bitmap.pitch, (size_t)g->w);
    return g;
}

static inline uint32_t akt_next(const WCHAR *s, int n, int *i)
{
    uint32_t c = s[(*i)++];
    if (c >= 0xD800 && c < 0xDC00 && *i < n && s[*i] >= 0xDC00 && s[*i] < 0xE000)
        c = 0x10000 + ((c - 0xD800) << 10) + (s[(*i)++] - 0xDC00);
    return c;
}

/* Width in 26.6 of n UTF-16 units. */
static inline int akt_measure(const WCHAR *s, int n, int weight, int px)
{
    int i = 0, w = 0;
    while (i < n) {
        uint32_t c = akt_next(s, n, &i);
        const akt_glyph *g = c == L'\t' ? akt_get(weight, px, ' ') : akt_get(weight, px, c);
        if (g) w += c == L'\t' ? g->advance * 4 : g->advance;
    }
    return w;
}

/* One run on a baseline, clipped to [cx0, cx1) x [cy0, cy1). Pixels are 0xAARRGGBB over an opaque background. */
static inline void akt_draw(uint32_t *px_buf, int bw, int bh, int x26, int baseline, const WCHAR *s, int n, int weight,
                            int px, uint32_t rgb, int cx0, int cy0, int cx1, int cy1)
{
    int i = 0;
    int lum = (int)(((rgb >> 16) & 255) * 30 + ((rgb >> 8) & 255) * 59 + (rgb & 255) * 11) / 100;
    const unsigned char *lut = akt_lut[lum > 140];
    int sr = (rgb >> 16) & 255, sg = (rgb >> 8) & 255, sb = rgb & 255;
    if (cx0 < 0) cx0 = 0;
    if (cy0 < 0) cy0 = 0;
    if (cx1 > bw) cx1 = bw;
    if (cy1 > bh) cy1 = bh;
    while (i < n) {
        uint32_t c = akt_next(s, n, &i);
        const akt_glyph *g;
        int gx, gy, x, y;
        if (c == L'\t') { g = akt_get(weight, px, ' '); if (g) x26 += g->advance * 4; continue; }
        g = akt_get(weight, px, c);
        if (!g) continue;
        gx = ((x26 + 32) >> 6) + g->left;
        gy = baseline - g->top;
        if (g->cov)
            for (y = 0; y < g->h; ++y) {
                int dy = gy + y;
                uint32_t *row;
                if (dy < cy0 || dy >= cy1) continue;
                row = px_buf + (size_t)dy * bw;
                for (x = 0; x < g->w; ++x) {
                    int dx = gx + x, a;
                    uint32_t d;
                    if (dx < cx0 || dx >= cx1) continue;
                    a = lut[g->cov[y * g->w + x]];
                    if (!a) continue;
                    d = row[dx];
                    row[dx] = 0xFF000000u |
                              (uint32_t)((sr * a + (int)((d >> 16) & 255) * (255 - a) + 127) / 255) << 16 |
                              (uint32_t)((sg * a + (int)((d >> 8) & 255) * (255 - a) + 127) / 255) << 8 |
                              (uint32_t)((sb * a + (int)(d & 255) * (255 - a) + 127) / 255);
                }
            }
        x26 += g->advance;
    }
}

#define AKT_LINE_CAP 512

/* The single-line renderer behind ak_text: alignment, vertical centring and end or path ellipsis. */
static inline void akt_line(uint32_t *buf, int bw, int bh, int x, int y, int w, int h, const WCHAR *s, int n, int weight,
                            int px, uint32_t rgb, UINT flags)
{
    WCHAR tmp[AKT_LINE_CAP];
    int width, x26, baseline, i;
    static const WCHAR dots = 0x2026;
    width = akt_measure(s, n, weight, px);
    if (width > w * 64 && (flags & (DT_END_ELLIPSIS | DT_PATH_ELLIPSIS)) && n < AKT_LINE_CAP - 2) {
        int dw = akt_measure(&dots, 1, weight, px);
        if (flags & DT_PATH_ELLIPSIS) {                    /* keep the head and as much of the tail as fits */
            int head = n < 3 ? n : 3, from = head;
            while (from < n && akt_measure(s, head, weight, px) + dw + akt_measure(s + from, n - from, weight, px) > w * 64) ++from;
            for (i = 0; i < head; ++i) tmp[i] = s[i];
            tmp[i++] = dots;
            while (from < n) tmp[i++] = s[from++];
            n = i;
        } else {
            while (n > 0 && akt_measure(s, n, weight, px) + dw > w * 64) --n;
            if (n > 0 && s[n - 1] >= 0xD800 && s[n - 1] < 0xDC00) --n;
            for (i = 0; i < n; ++i) tmp[i] = s[i];
            tmp[n++] = dots;
        }
        s = tmp;
        width = akt_measure(s, n, weight, px);
    }
    x26 = x * 64;
    if (flags & DT_CENTER) x26 += (w * 64 - width) / 2;
    else if (flags & DT_RIGHT) x26 += w * 64 - width;
    if (width > w * 64 && (flags & DT_CENTER)) x26 = x * 64;
    /* optical centre: capitals and Hangul sit around 0.36 em above the baseline */
    baseline = y + h / 2 + (px * 36 + 50) / 100;
    akt_draw(buf, bw, bh, x26, baseline, s, n, weight, px, rgb, x, y - 3, x + w + 1, y + h + 3);
}

/* Word wrap for DT_WORDBREAK: break at spaces and newlines, or inside a word that is wider than the box. */
static inline void akt_block(uint32_t *buf, int bw, int bh, int x, int y, int w, int h, const WCHAR *s, int weight,
                             int px, uint32_t rgb, UINT flags)
{
    int n = 0, at = 0, line_h = px * 3 / 2, ly = y;
    while (s[n]) ++n;
    while (at < n && ly + line_h <= y + h + 2) {
        int end = at, last_space = -1, width = 0;
        while (end < n && s[end] != L'\n') {
            int j = end;
            uint32_t c = akt_next(s, n, &j);
            const akt_glyph *g = akt_get(weight, px, c);
            if (g) width += g->advance;
            if (width > w * 64 && end > at) break;
            if (c == L' ') last_space = end;
            end = j;
        }
        if (end < n && s[end] != L'\n' && s[end] != L' ' && last_space > at) end = last_space;
        akt_line(buf, bw, bh, x, ly, w, line_h, s + at, end - at, weight, px, rgb, flags & (DT_CENTER | DT_RIGHT));
        at = end;
        if (at < n && (s[at] == L'\n' || s[at] == L' ')) ++at;
        ly += line_h;
    }
}
#endif
