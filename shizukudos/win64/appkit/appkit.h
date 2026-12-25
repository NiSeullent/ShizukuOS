/* SPDX-License-Identifier: GPL-2.0-only
 * The small UI toolkit shared by the bundled ShizukuOS programs: a double-buffered window drawn with PlutoVG (shapes)
 * and gdi32 (Noto text), flat buttons, a file picker and text helpers. Header only: each program is one translation
 * unit, so build.py needs no extra library for it. All strings are UTF-16; sources are UTF-8. */
#ifndef SHZ_APPKIT_H
#define SHZ_APPKIT_H
#include <windows.h>
#include <plutovg.h>
#include <stdint.h>

/* The palette follows the desktop's appearance. ak_dark is refreshed on every paint (ak_canvas_size) from
 * ShizukuOS user32; on another Windows the export is absent and the light palette stays. */
static int ak_dark;
static inline void ak_look(void)
{
    typedef DWORD (WINAPI *get_look)(void);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    get_look get = u ? (get_look)(void *)GetProcAddress(u, "ShzGetDesktopAppearance") : NULL;
    ak_dark = get && (get() & 1u /* SHZ_LOOK_DARK */);
}

#define AK_BG       (ak_dark ? 0x1E1E20u : 0xF4F5F7u)
#define AK_SURFACE  (ak_dark ? 0x2A2A2Du : 0xFFFFFFu)
#define AK_TEXT     (ak_dark ? 0xF2F2F4u : 0x1D2430u)
#define AK_MUTED    (ak_dark ? 0xA1A1A8u : 0x6B7383u)
#define AK_LINE     (ak_dark ? 0x45454Bu : 0xDDE1E8u)
#define AK_ACCENT   (ak_dark ? 0x0A84FFu : 0x2F6FEDu)
#define AK_ACCENT_D (ak_dark ? 0x409CFFu : 0x2457C5u)
#define AK_HOVER    (ak_dark ? 0x36363Cu : 0xE9EEF9u)
#define AK_DANGER   (ak_dark ? 0xE5534Bu : 0xD64545u)
#define AK_OK       0x2E9E62u
#define AK_ON_ACCENT 0xFFFFFFu                /* ink on accent and danger faces */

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
    int w, h;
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

static inline int ak_canvas_size(ak_canvas *c, int w, int h)
{
    BITMAPINFO bi;
    void *bits = NULL;
    ak_look();
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    if (c->px && c->w == w && c->h == h) return 1;
    ak_canvas_free(c);
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    c->dc = CreateCompatibleDC(NULL);
    c->bmp = CreateDIBSection(c->dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!c->dc || !c->bmp || !bits) { ak_canvas_free(c); return 0; }
    c->old = SelectObject(c->dc, c->bmp);
    c->px = bits;
    c->w = w;
    c->h = h;
    c->surface = plutovg_surface_create_for_data((unsigned char *)bits, w, h, w * 4);
    c->vg = c->surface ? plutovg_canvas_create(c->surface) : NULL;
    if (!c->vg) { ak_canvas_free(c); return 0; }
    return 1;
}

static inline void ak_color(ak_canvas *c, uint32_t rgb, float a)
{
    plutovg_canvas_set_rgba(c->vg, ((rgb >> 16) & 255) / 255.0f, ((rgb >> 8) & 255) / 255.0f, (rgb & 255) / 255.0f, a);
}

static inline void ak_clear(ak_canvas *c, uint32_t rgb)
{
    int i, n = c->w * c->h;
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

static inline void ak_text(ak_canvas *c, int x, int y, int w, int h, const WCHAR *s, int px, int bold, uint32_t rgb,
                           UINT flags)
{
    RECT r = {x, y, x + w, y + h};
    HGDIOBJ old = SelectObject(c->dc, ak_font(px, bold));
    SetBkMode(c->dc, TRANSPARENT);
    SetTextColor(c->dc, ak_ref(rgb));
    DrawTextW(c->dc, s, -1, &r, flags | DT_NOPREFIX | ((flags & DT_WORDBREAK) ? 0 : DT_SINGLELINE | DT_VCENTER));
    SelectObject(c->dc, old);
}

static inline void ak_present(ak_canvas *c, HDC dst) { BitBlt(dst, 0, 0, c->w, c->h, c->dc, 0, 0, SRCCOPY); }

/* ---------------------------------------------------------------- buttons */

typedef struct ak_button {
    RECT r;
    int id;
    const WCHAR *label;
    int style;                     /* 0 normal, 1 accent, 2 flat (no frame), 3 selected, 4 danger */
} ak_button;

#define AK_MAX_BUTTONS 160
typedef struct ak_buttons {
    ak_button b[AK_MAX_BUTTONS];
    int n, hot, down;
} ak_buttons;

static inline void ak_buttons_reset(ak_buttons *bs) { bs->n = 0; }

static inline void ak_button_add(ak_canvas *c, ak_buttons *bs, int x, int y, int w, int h, int id, const WCHAR *label,
                                 int style, int px)
{
    uint32_t face = AK_SURFACE, ink = AK_TEXT;
    ak_button *b;
    if (bs->n >= AK_MAX_BUTTONS) return;
    b = &bs->b[bs->n++];
    b->r.left = x; b->r.top = y; b->r.right = x + w; b->r.bottom = y + h;
    b->id = id; b->label = label; b->style = style;
    if (style == 1) { face = AK_ACCENT; ink = AK_ON_ACCENT; }
    if (style == 2) face = AK_BG;
    if (style == 3) { face = AK_HOVER; ink = AK_ACCENT_D; }
    if (style == 4) { face = AK_DANGER; ink = AK_ON_ACCENT; }
    if (bs->hot == id && (style == 0 || style == 2)) face = AK_HOVER;
    if (bs->hot == id && style == 1) face = AK_ACCENT_D;
    if (bs->down == id && (style == 0 || style == 2)) face = AK_LINE;
    ak_rect(c, x, y, w, h, 6, face);
    if (style == 0 || style == 3) ak_frame(c, x, y, w, h, 6, style == 3 ? AK_ACCENT : AK_LINE);
    ak_text(c, x, y, w, h, label, px, 0, ink, DT_CENTER);
}

static inline int ak_hit(const ak_buttons *bs, int x, int y)
{
    int i;
    POINT p = {x, y};
    for (i = bs->n - 1; i >= 0; --i)
        if (PtInRect(&bs->b[i].r, p)) return bs->b[i].id;
    return 0;
}

/* Mouse handling for the button list: returns the id of a clicked button (press and release on it), else 0. */
static inline int ak_mouse(ak_buttons *bs, HWND w, UINT m, LPARAM lp)
{
    int x = (short)LOWORD(lp), y = (short)HIWORD(lp), id, hit;
    if (m == WM_MOUSEMOVE) {
        hit = ak_hit(bs, x, y);
        if (hit != bs->hot) { bs->hot = hit; InvalidateRect(w, NULL, FALSE); }
    } else if (m == WM_LBUTTONDOWN) {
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
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return NULL;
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

static inline int ak_pick_rows(const ak_picker *p) { return (p->cv.h - 150) / 28; }

static inline void ak_pick_paint(ak_picker *p)
{
    int i, y = 84, rows = ak_pick_rows(p), w = p->cv.w;
    ak_clear(&p->cv, AK_BG);
    ak_buttons_reset(&p->bs);
    ak_button_add(&p->cv, &p->bs, 12, 12, 72, 30, 1, L"↑ 위로", 0, 14);
    ak_button_add(&p->cv, &p->bs, 90, 12, 44, 30, 4, L"C:", 0, 14);
    ak_button_add(&p->cv, &p->bs, 140, 12, 44, 30, 5, L"D:", 0, 14);
    ak_text(&p->cv, 194, 12, w - 206, 30, p->dir, 14, 0, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
    ak_rect(&p->cv, 12, 52, w - 24, rows * 28 + 38, 8, AK_SURFACE);
    ak_text(&p->cv, 24, 54, w - 48, 28, p->count ? L"이름" : L"(파일이 없습니다)", 13, 0, AK_MUTED, DT_LEFT);
    for (i = p->top; i < p->count && i < p->top + rows; ++i, y += 28) {
        WCHAR size[32] = L"";
        if (i == p->sel) ak_rect(&p->cv, 16, y, w - 32, 28, 5, AK_HOVER);
        ak_text(&p->cv, 24, y, 30, 28, p->row[i].is_dir ? L"▸" : L"·", 15, 1, p->row[i].is_dir ? AK_ACCENT : AK_MUTED, DT_LEFT);
        ak_text(&p->cv, 44, y, w - 180, 28, p->row[i].name, 14, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        if (!p->row[i].is_dir) ak_cat_size(size, 32, p->row[i].size);
        ak_text(&p->cv, w - 130, y, 106, 28, size, 13, 0, AK_MUTED, DT_RIGHT);
    }
    y = p->cv.h - 52;
    ak_rect(&p->cv, 12, y, w - 204, 36, 6, AK_SURFACE);
    ak_frame(&p->cv, 12, y, w - 204, 36, 6, p->save ? AK_ACCENT : AK_LINE);
    ak_text(&p->cv, 22, y, w - 224, 36, p->name[0] ? p->name : (p->save ? L"파일 이름 입력" : L"파일 선택"), 14, 0,
            p->name[0] ? AK_TEXT : AK_MUTED, DT_LEFT);
    ak_button_add(&p->cv, &p->bs, w - 180, y, 80, 36, 2, p->save ? L"저장" : L"열기", 1, 14);
    ak_button_add(&p->cv, &p->bs, w - 92, y, 80, 36, 3, L"취소", 0, 14);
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
        row = (short)HIWORD(lp) >= 84 ? ((short)HIWORD(lp) - 84) / 28 : -1;
        if (row >= 0 && row < ak_pick_rows(p) && p->top + row < p->count) {
            p->sel = p->top + row;
            if (!p->row[p->sel].is_dir) ak_copy(p->name, MAX_PATH, p->row[p->sel].name);
            if (m == WM_LBUTTONDBLCLK) ak_pick_accept(p, w);
            else InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        __attribute__((fallthrough));                        /* the click was on a button */
    case WM_MOUSEMOVE:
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
                        120, 70, 520, 460, owner, NULL, wc.hInstance, &p);
    if (!w) return 0;
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(w, SW_SHOW);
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
