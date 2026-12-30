/* SPDX-License-Identifier: GPL-2.0-only
 * T_GUI_GLASS: the composed desktop through the public calls. It turns the modern look on, builds a scene (wallpaper, two
 * captioned windows, a menu bar, a dock and a side panel that are layered windows with liquid glass under them, a live
 * thumbnail), checks what the calls report and restores the previous look. The pixels are judged from screenshots, not
 * here. Arguments for a run that is watched: "hold" keeps the scene up and then minimises, restores, maximises and moves
 * a window, printing a GLASS: line before each step; "dark" uses the dark appearance. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <dwmapi.h>
#include <string.h>
#include "shzcrt.h"
#include "shzdesign.h"
#include "shzgfx.h"

typedef HRESULT (WINAPI *set_glass_t)(HWND, const shz_glass_t *, UINT);
typedef HRESULT (WINAPI *set_look_t)(DWORD);
typedef HRESULT (WINAPI *get_look_t)(DWORD *);
typedef HRESULT (WINAPI *set_target_t)(HWND, const RECT *);
static set_glass_t pSetGlass;
static set_look_t pSetLook;
static get_look_t pGetLook;
static set_target_t pSetTarget;
static HRESULT (WINAPI *pSetAttr)(HWND, DWORD, LPCVOID, DWORD);
static HRESULT (WINAPI *pFlush)(void);
static HRESULT (WINAPI *pRegister)(HWND, HWND, PHTHUMBNAIL);
static HRESULT (WINAPI *pUpdate)(HTHUMBNAIL, const DWM_THUMBNAIL_PROPERTIES *);

static int failures, dark;
static void check(const char *what, int ok)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

static void fill(HDC dc, int l, int t, int r, int b, COLORREF c)
{
    RECT rc = { l, t, r, b };
    HBRUSH br = CreateSolidBrush(c);
    FillRect(dc, &rc, br);
    DeleteObject(br);
}

static void text(HDC dc, int x, int y, const wchar_t *s, COLORREF c)
{
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, c);
    TextOutW(dc, x, y, s, lstrlenW(s));
}

/* ---------------------------------------------------------------- ordinary windows */
static LRESULT CALLBACK wall_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        RECT c;
        HDC dc = BeginPaint(h, &ps);
        int i;
        GetClientRect(h, &c);
        for (i = 0; i < c.bottom; i += 8)
            fill(dc, 0, i, c.right, i + 8, dark ? RGB(12 + i / 16, 16 + i / 24, 48 + i / 12)
                                                : RGB(90 + i / 8, 150 + i / 16, 235 - i / 8));
        for (i = 0; i < 9; ++i) {                      /* something with edges for the glass to bend */
            static const COLORREF col[] = { 0x3f7aff, 0x37d6ff, 0x66d94a, 0xf2a03c, 0xd964c9 };
            HBRUSH br = CreateSolidBrush(col[i % 5]);
            HGDIOBJ old = SelectObject(dc, br), pen = SelectObject(dc, GetStockObject(NULL_PEN));
            const int x = 40 + i * c.right / 9, y = (i & 1) ? c.bottom - 150 : c.bottom - 90;
            Ellipse(dc, x, y, x + 96, y + 96);
            SelectObject(dc, old);
            SelectObject(dc, pen);
            DeleteObject(br);
        }
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK doc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        RECT c;
        HDC dc = BeginPaint(h, &ps);
        const int second = (int)GetWindowLongPtrW(h, GWLP_USERDATA);
        int i;
        GetClientRect(h, &c);
        fill(dc, 0, 0, c.right, c.bottom, dark || second ? RGB(32, 32, 36) : RGB(250, 250, 252));
        for (i = 0; i < 6; ++i)
            fill(dc, 24 + i * 58, 56, 70 + i * 58, c.bottom - 24,
                 i % 3 == 0 ? RGB(255, 99, 90) : i % 3 == 1 ? RGB(64, 180, 120) : RGB(70, 120, 240));
        text(dc, 24, 20, second ? L"미디어 · dark window" : L"ShizukuOS 문서 · liquid glass",
             dark || second ? RGB(235, 235, 240) : RGB(30, 30, 34));
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND make(const wchar_t *cls, const wchar_t *title, DWORD style, int x, int y, int w, int h)
{
    return CreateWindowExW(0, cls, title, style | WS_VISIBLE, x, y, w, h, 0, 0, GetModuleHandleW(0), 0);
}

/* ---------------------------------------------------------------- layered windows with glass */
typedef struct { HDC dc; uint32_t *px; int w, h; } canvas_t;

static int canvas_new(canvas_t *c, int w, int h)
{
    BITMAPINFO bi;
    void *bits = 0;
    HBITMAP bmp;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    c->dc = CreateCompatibleDC(0);
    bmp = CreateDIBSection(c->dc, &bi, DIB_RGB_COLORS, &bits, 0, 0);
    if (!c->dc || !bmp || !bits) return 0;
    SelectObject(c->dc, bmp);
    c->px = bits;
    c->w = w;
    c->h = h;
    memset(bits, 0, (size_t)w * h * 4);
    return 1;
}

static void square(canvas_t *c, int x, int y, int side, uint32_t argb, int radius)
{
    int i, j;
    for (j = 0; j < side; ++j)
        for (i = 0; i < side; ++i) {
            const int dx = i < radius ? radius - i : i >= side - radius ? i - (side - radius - 1) : 0;
            const int dy = j < radius ? radius - j : j >= side - radius ? j - (side - radius - 1) : 0;
            if (dx * dx + dy * dy <= radius * radius && x + i < c->w && y + j < c->h) c->px[(y + j) * c->w + x + i] = argb;
        }
}

/* GDI text into an alpha bitmap: draw white on black elsewhere and use the coverage as alpha */
static void label(canvas_t *c, int x, int y, const wchar_t *s, uint32_t rgb)
{
    canvas_t m;
    int i, j;
    if (!canvas_new(&m, 260, 24)) return;
    text(m.dc, 0, 2, s, RGB(255, 255, 255));
    GdiFlush();
    for (j = 0; j < m.h && y + j < c->h; ++j)
        for (i = 0; i < m.w && x + i < c->w; ++i) {
            const uint32_t a = m.px[j * m.w + i] & 0xff;
            if (a)
                c->px[(y + j) * c->w + x + i] = (a << 24) | ((((rgb >> 16) & 0xff) * a / 255) << 16) |
                                                ((((rgb >> 8) & 0xff) * a / 255) << 8) | ((rgb & 0xff) * a / 255);
        }
    DeleteDC(m.dc);
}

static HWND glass_window(const wchar_t *cls, int x, int y, int w, int h, uint32_t material, uint32_t radius, canvas_t *c)
{
    HWND wnd = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, cls, L"", WS_POPUP,
                               x, y, w, h, 0, 0, GetModuleHandleW(0), 0);
    shz_glass_t g = { 0, 0, w, h, radius, material, 0, 0 };
    if (!wnd) return 0;
    check("glass is accepted on a layered window", pSetGlass(wnd, &g, 1) == S_OK);
    return canvas_new(c, w, h) ? wnd : 0;
}

static void commit(HWND wnd, canvas_t *c)
{
    POINT src = { 0, 0 };
    SIZE size = { c->w, c->h };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    check("UpdateLayeredWindow with per-pixel alpha", UpdateLayeredWindow(wnd, 0, 0, &size, c->dc, &src, 0, &bf, ULW_ALPHA));
    ShowWindow(wnd, SW_SHOWNOACTIVATE);
}

static void pump(DWORD ms)
{
    const DWORD until = GetTickCount() + ms;
    MSG msg;
    do {
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(10);
    } while ((LONG)(until - GetTickCount()) > 0);
}

int main(int argc, char **argv)
{
    static const uint32_t icon[] = { 0xfff25c54, 0xfff5a623, 0xff4cd964, 0xff34aadc, 0xff5856d6, 0xffff2d92, 0xff8e8e93 };
    const int cx = GetSystemMetrics(SM_CXSCREEN), cy = GetSystemMetrics(SM_CYSCREEN);
    HMODULE dm = LoadLibraryW(L"dwmapi.dll");
    WNDCLASSW wc;
    HWND wall, doc, second, bar, dock, panel;
    canvas_t cbar, cdock, cpanel;
    DWORD before = 0, look, now = 0;
    BOOL on = TRUE;
    RECT target;
    HTHUMBNAIL thumb = 0;
    DWM_THUMBNAIL_PROPERTIES tp;
    int hold = 0, i, dock_w;

    for (i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "hold")) hold = 1;
        if (!strcmp(argv[i], "dark")) dark = 1;
    }
    if (cx < 640 || cy < 480) {
        printf("INFO: no display: the composed desktop needs run_k64_gui.py\nT_GUI_GLASS exit 0\n");
        return 0;
    }
#define GET(var, name) var = (void *)GetProcAddress(dm, name)
    GET(pSetGlass, "DwmShzSetGlass"); GET(pSetLook, "DwmShzSetAppearance"); GET(pGetLook, "DwmShzGetAppearance");
    GET(pSetTarget, "DwmShzSetMinimizeTarget"); GET(pSetAttr, "DwmSetWindowAttribute"); GET(pFlush, "DwmFlush");
    GET(pRegister, "DwmRegisterThumbnail"); GET(pUpdate, "DwmUpdateThumbnailProperties");
#undef GET
    if (!pSetGlass || !pSetLook || !pGetLook || !pSetTarget || !pSetAttr || !pFlush || !pRegister || !pUpdate) {
        printf("FAIL: dwmapi.dll exports\n");
        return 1;
    }
    look = SHZ_LOOK_SHADOWS | (dark ? SHZ_LOOK_DARK : 0);
    pGetLook(&before);
    check("the modern look can be turned on", pSetLook(look) == S_OK && pGetLook(&now) == S_OK && (now & look) == look);

    memset(&wc, 0, sizeof wc);
    wc.hInstance = GetModuleHandleW(0);
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    wc.lpfnWndProc = wall_proc; wc.lpszClassName = L"GlassWall"; RegisterClassW(&wc);
    wc.lpfnWndProc = doc_proc; wc.lpszClassName = L"GlassDoc"; RegisterClassW(&wc);
    wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"GlassLayer"; RegisterClassW(&wc);

    wall = make(L"GlassWall", L"", WS_POPUP, 0, 0, cx, cy);
    UpdateWindow(wall);
    doc = make(L"GlassDoc", L"문서 — ShizukuOS", WS_OVERLAPPEDWINDOW, cx / 14, cy / 9, cx / 2, cy / 2);
    UpdateWindow(doc);
    second = make(L"GlassDoc", L"Media", WS_OVERLAPPEDWINDOW, cx / 3, cy / 3, cx * 2 / 5, cy * 2 / 5);
    SetWindowLongPtrW(second, GWLP_USERDATA, 1);
    InvalidateRect(second, 0, TRUE);
    check("a window can ask for a dark frame", pSetAttr(second, 20, &on, sizeof on) == S_OK);
    UpdateWindow(second);

    bar = glass_window(L"GlassLayer", 0, 0, cx, 30, SHZ_MAT_MENUBAR, 0, &cbar);
    if (bar) {
        label(&cbar, 16, 3, L"ShizukuOS   파일   편집   보기", dark ? 0xf2f2f6 : 0x1c1c1e);
        label(&cbar, cx - 180, 3, L"한  100%  오후 3:04", dark ? 0xf2f2f6 : 0x1c1c1e);
        commit(bar, &cbar);
    }
    dock_w = 7 * 64 + 16;
    dock = glass_window(L"GlassLayer", (cx - dock_w) / 2, cy - 88, dock_w, 76, SHZ_MAT_CLEAR, 24, &cdock);
    if (dock) {
        for (i = 0; i < 7; ++i) square(&cdock, 16 + i * 64, 14, 48, icon[i], 12);
        commit(dock, &cdock);
    }
    panel = glass_window(L"GlassLayer", cx - 312, 46, 296, 320, SHZ_MAT_PANEL, 18, &cpanel);
    if (panel) {
        label(&cpanel, 20, 14, L"제어 센터", dark ? 0xf2f2f6 : 0x1c1c1e);
        square(&cpanel, 20, 48, 56, 0xff0a6cf0, 28);
        square(&cpanel, 88, 48, 56, 0x40000000, 28);
        square(&cpanel, 156, 48, 56, 0x40000000, 28);
        square(&cpanel, 224, 48, 56, 0x40000000, 28);
        label(&cpanel, 20, 122, L"실시간 창 미리보기", dark ? 0xf2f2f6 : 0x1c1c1e);
        commit(panel, &cpanel);
        memset(&tp, 0, sizeof tp);
        tp.dwFlags = DWM_TNP_RECTDESTINATION | DWM_TNP_VISIBLE;
        tp.rcDestination.left = 20; tp.rcDestination.top = 152; tp.rcDestination.right = 276; tp.rcDestination.bottom = 304;
        tp.fVisible = TRUE;
        check("a live thumbnail of another window", pRegister(panel, doc, &thumb) == S_OK && pUpdate(thumb, &tp) == S_OK);
    }
    check("the three glass windows exist", bar && dock && panel);
    target.left = (cx - dock_w) / 2 + 16; target.top = cy - 74; target.right = target.left + 48; target.bottom = target.top + 48;
    check("a minimise target is accepted", pSetTarget(doc, &target) == S_OK);
    SetForegroundWindow(second);
    check("DwmFlush", pFlush() == S_OK);
    pump(1500);

    if (hold) {
        printf("GLASS: ready\n");
        pump(20000);
        printf("GLASS: minimise\n");
        ShowWindow(doc, SW_MINIMIZE);
        pump(8000);
        printf("GLASS: restore\n");
        ShowWindow(doc, SW_RESTORE);
        SetForegroundWindow(doc);
        pump(8000);
        printf("GLASS: move\n");
        for (i = 0; i <= 40; ++i) {
            SetWindowPos(doc, HWND_TOP, cx / 14 + i * (cx / 2) / 40, cy / 9 + i * (cy / 5) / 40, 0, 0, SWP_NOSIZE);
            pump(40);
        }
        printf("GLASS: moved\n");
        pump(8000);
        printf("GLASS: maximise\n");
        ShowWindow(doc, SW_MAXIMIZE);
        pump(8000);
        printf("GLASS: end\n");
    }

    if (bar) DestroyWindow(bar);
    if (dock) DestroyWindow(dock);
    if (panel) DestroyWindow(panel);
    DestroyWindow(second);
    DestroyWindow(doc);
    DestroyWindow(wall);
    check("the previous look is restored", pSetLook(before) == S_OK);
    printf("T_GUI_GLASS %s (%d failed)\n", failures ? "FAIL" : "exit 0", failures);
    return failures ? 1 : 0;
}
