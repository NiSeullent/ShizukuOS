/* SPDX-License-Identifier: GPL-2.0-only
 * T_GUI_THEME: the desktop theme through the public calls. It checks that the window manager accepts a good theme and
 * refuses bad ones, that system colours, Dwm and caption hit testing follow it, and puts the default back. The pixels are
 * judged from screenshots. Arguments for a run that is watched: "hold" then files holding shz_theme_t bytes (as
 * shell/crates/theme writes them); each is applied in turn, with the light and then the dark appearance, printing a
 * THEME: line before each step. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <string.h>
#include "shzcrt.h"
#include "shzgfx.h"
#include "shztheme.h"

typedef BOOL (WINAPI *set_theme_t)(const shz_theme_t *);
typedef BOOL (WINAPI *get_theme_t)(shz_theme_t *);
typedef HRESULT (WINAPI *set_look_t)(DWORD);
static set_theme_t pSet;
static get_theme_t pGet;

static int failures, told;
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

static COLORREF ref(uint32_t rgb) { return RGB(rgb >> 16 & 255, rgb >> 8 & 255, rgb & 255); }

/* A window that draws itself with the theme's colours, the way the toolkit does. */
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_THEMECHANGED) {
        ++told;
        InvalidateRect(h, 0, FALSE);
        return 0;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        RECT c;
        HDC dc = BeginPaint(h, &ps);
        shz_theme_t t;
        typedef DWORD (WINAPI *get_look_t)(void);
        get_look_t look = (get_look_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "ShzGetDesktopAppearance");
        const shz_palette_t *p;
        pGet(&t);
        p = look && (look() & SHZ_LOOK_DARK) ? &t.dark : &t.light;
        GetClientRect(h, &c);
        fill(dc, 0, 0, c.right, c.bottom, ref(p->window));
        fill(dc, 0, 0, 110, c.bottom, ref(p->sidebar));
        fill(dc, 8, 12, 102, 36, ref(p->select));
        fill(dc, 130, 70, c.right - 20, 130, ref(p->card));
        fill(dc, 130, c.bottom - 56, 250, c.bottom - 24, ref(p->accent));
        fill(dc, 264, c.bottom - 56, 384, c.bottom - 24, ref(p->control_down));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, ref(p->text));
        TextOutW(dc, 130, 20, L"테마 미리보기 · ShizukuOS", 20);
        TextOutW(dc, 18, 15, L"보관함", 3);
        SetTextColor(dc, ref(p->text_dim));
        TextOutW(dc, 130, 44, L"창 틀, 버튼, 색이 함께 바뀝니다", 17);
        SetTextColor(dc, ref(p->on_accent));
        TextOutW(dc, 170, c.bottom - 48, L"확인", 2);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(DWORD ms)
{
    const DWORD until = GetTickCount() + ms;
    MSG msg;
    do {
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(20);
    } while ((int)(until - GetTickCount()) > 0);
}

static int read_theme(const char *path, shz_theme_t *t)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, t, sizeof *t, &n, 0)) n = 0;
    CloseHandle(f);
    return n == sizeof *t;
}

int main(int argc, char **argv)
{
    static const shz_theme_t plain = SHZ_THEME_INIT;
    shz_theme_t t, got;
    HMODULE user = GetModuleHandleW(L"user32.dll"), dwm = LoadLibraryW(L"dwmapi.dll");
    set_look_t set_look = dwm ? (set_look_t)(void *)GetProcAddress(dwm, "DwmShzSetAppearance") : 0;
    HRESULT (WINAPI *colour)(DWORD *, BOOL *) = dwm ? (void *)GetProcAddress(dwm, "DwmGetColorizationColor") : 0;
    WNDCLASSW wc;
    HWND w;
    RECT r;
    DWORD c = 0;
    BOOL opaque;
    int i, hold = argc > 1 && !strcmp(argv[1], "hold");

    pSet = (set_theme_t)(void *)GetProcAddress(user, "ShzSetDesktopTheme");
    pGet = (get_theme_t)(void *)GetProcAddress(user, "ShzGetDesktopTheme");
    check("theme calls exported", pSet && pGet && set_look && colour);
    if (failures) return 1;
    if (set_look) set_look(SHZ_LOOK_SHADOWS);

    memset(&got, 0, sizeof got);
    check("get default", pGet(&got) && !memcmp(&got, &plain, sizeof got));

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(0);
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    wc.lpszClassName = L"ThemeTest";
    RegisterClassW(&wc);
    w = CreateWindowExW(0, L"ThemeTest", L"테마", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 180, 120, 440, 320, 0, 0, wc.hInstance, 0);
    check("window", w != 0);
    pump(300);
    GetWindowRect(w, &r);

    t = plain;
    t.size = sizeof t - 4;
    check("bad size refused", !pSet(&t));
    t = plain;
    t.version = 2;
    check("bad version refused", !pSet(&t));
    t = plain;
    t.glass = 101;
    check("glass out of range refused", !pSet(&t));
    t = plain;
    t.window_radius = SHZ_WINDOW_RADIUS_MAX + 1;
    check("radius out of range refused", !pSet(&t));
    t = plain;
    t.button_style = 3;
    check("unknown button style refused", !pSet(&t));
    t = plain;
    t.cursor_size = 4000;
    check("cursor size out of range refused", !pSet(&t));
    t = plain;
    t.reserved[7] = 1;
    check("reserved field refused", !pSet(&t));
    check("refused themes changed nothing", pGet(&got) && !memcmp(&got, &plain, sizeof got));

    check("close button on the left by default",
          SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(r.left + 4 + SHZ_CAPBTN_FIRST, r.top + 4 + 14)) == HTCLOSE);

    t = plain;
    t.button_side = SHZ_BTN_RIGHT;
    t.button_style = SHZ_BTN_FLAT;
    t.light.accent = 0x00a0208fu;
    check("set", pSet(&t));
    check("get returns it", pGet(&got) && !memcmp(&got, &t, sizeof got));
    pump(300);
    check("window told of the change", told > 0);
    check("highlight follows the accent", GetSysColor(COLOR_HIGHLIGHT) == ref(t.light.accent));
    check("colorization follows the accent", SUCCEEDED(colour(&c, &opaque)) && (c & 0xffffffu) == t.light.accent);
    check("close button on the right", SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(r.right - 4 - 20, r.top + 4 + 14)) == HTCLOSE);
    check("maximize beside it", SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(r.right - 4 - 56, r.top + 4 + 14)) == HTMAXBUTTON);
    check("minimize beside that", SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(r.right - 4 - 92, r.top + 4 + 14)) == HTMINBUTTON);
    check("left corner is caption", SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(r.left + 4 + SHZ_CAPBTN_FIRST, r.top + 4 + 14)) == HTCAPTION);

    {   /* the sizing frame repeats the client's edge pixels, so it has to follow when the client repaints */
        HDC screen = GetDC(0);
        int dark, same = 1;
        for (dark = 1; dark >= 0; --dark) {
            set_look(SHZ_LOOK_SHADOWS | (dark ? SHZ_LOOK_DARK : 0));
            pump(1500);
            if (GetPixel(screen, r.left + 2, r.top + 150) != GetPixel(screen, r.left + 6, r.top + 150) ||
                GetPixel(screen, r.left + 200, r.bottom - 2) != GetPixel(screen, r.left + 200, r.bottom - 6))
                same = 0;
        }
        ReleaseDC(0, screen);
        check("frame follows the client after a look change", same);
    }

    if (hold) {
        SetCursorPos(r.left + 320, r.top + 190);        /* so the pictures show the pointer */
        for (i = 2; i < argc; ++i) {
            int dark;
            if (!read_theme(argv[i], &t)) { check("theme file read", 0); continue; }
            check("theme file applied", pSet(&t));
            for (dark = 0; dark < 2; ++dark) {
                set_look(SHZ_LOOK_SHADOWS | (dark ? SHZ_LOOK_DARK : 0));
                pump(1500);
                printf("THEME: %s %s\n", argv[i], dark ? "dark" : "light");
                pump(6000);
            }
        }
    }

    check("default restored", pSet(&plain));
    set_look(0);
    DestroyWindow(w);
    printf("%s: T_GUI_THEME (%d failures)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
