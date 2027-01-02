/* SPDX-License-Identifier: GPL-2.0-only
 * Runtime display modes (user32 EnumDisplaySettings/ChangeDisplaySettings over kernel64/gfx_mode.c): resolution and
 * rotation changes while windows are open, what programs are told, what the screen shows, and going back.
 * Scenes for tests/run_k64_gui.py, a red 100x50 popup at the desktop's top-left corner over a maximised white window:
 *   "mode-800"    800x600, not turned;
 *   "mode-inv90"  768x1024 turned, with an inverting colour filter switched on while the screen was still smaller
 *                 (the filter's saved copy has to grow with it, and the turn comes after the filter);
 *   "mode-rot90"  768x1024 with DMDO_90: on the 1024x768 panel the popup is at the top right, 50 wide and 100 high.
 * A second copy of this program sets 640x480 with CDS_FULLSCREEN and exits: the desktop must come back by itself.
 * Without a display it reports SKIP and exits 0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shzcrt.h"

static int bad;
#define CHECK(cond, name) do { if (cond) printf("PASS: %s\n", name); else { printf("FAIL: %s (line %d)\n", name, __LINE__); ++bad; } } while (0)

static int g_changes, g_change_w, g_change_h;

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DISPLAYCHANGE) {
        ++g_changes;
        g_change_w = (int)LOWORD(l);
        g_change_h = (int)HIWORD(l);
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump(DWORD ms)
{
    const DWORD t0 = GetTickCount();
    MSG msg;
    do {
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        Sleep(10);
    } while (GetTickCount() - t0 < ms);
}

static int current(int *w, int *h, int *rot)
{
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    if (!EnumDisplaySettingsW(0, ENUM_CURRENT_SETTINGS, &dm)) return 0;
    *w = (int)dm.dmPelsWidth;
    *h = (int)dm.dmPelsHeight;
    *rot = (int)dm.dmDisplayOrientation;
    return 1;
}

static LONG change(int w, int h, int rot, DWORD flags)
{
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYORIENTATION;
    dm.dmPelsWidth = (DWORD)w;
    dm.dmPelsHeight = (DWORD)h;
    dm.dmDisplayOrientation = (DWORD)rot;
    return ChangeDisplaySettingsW(&dm, flags);
}

static COLORREF screen_pixel(int x, int y)
{
    HDC dc = GetDC(0);
    const COLORREF c = GetPixel(dc, x, y);
    ReleaseDC(0, dc);
    return c;
}

/* Inverted colours (Magnification API), or off again. */
static int invert(int on)
{
    typedef struct { float t[5][5]; } effect_t;
    HMODULE dll = LoadLibraryA("magnification.dll");
    BOOL (WINAPI *set)(effect_t *) = dll ? (BOOL (WINAPI *)(effect_t *))GetProcAddress(dll, "MagSetFullscreenColorEffect") : 0;
    effect_t e;
    int i;
    if (!set) return 0;
    memset(&e, 0, sizeof e);
    for (i = 0; i < 5; ++i) e.t[i][i] = 1.0f;
    if (on)
        for (i = 0; i < 3; ++i) {
            e.t[i][i] = -1.0f;
            e.t[4][i] = 1.0f;
        }
    return set(&e);
}

static HWND window(const wchar_t *cls, DWORD ex, DWORD style, int x, int y, int w, int h, COLORREF color)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(0);
    wc.hbrBackground = CreateSolidBrush(color);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(ex, cls, cls, style | WS_VISIBLE, x, y, w, h, 0, 0, wc.hInstance, 0);
}

int main(int argc, char **argv)
{
    HWND big, mark, far_one;
    RECT r;
    int w0, h0, r0, w, h, rot, i, listed800 = 0;
    DEVMODEW dm;
    char path[MAX_PATH], line[64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1, n;

    if (argc == 2 && argv[1][0] == 'f') return change(640, 480, DMDO_DEFAULT, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL &&
                                               GetSystemMetrics(SM_CXSCREEN) == 640 ? 0 : 1;
    if (!current(&w0, &h0, &r0)) { printf("SKIP: no display device\n"); return 0; }
    printf("DISP: boot mode %dx%d rotation %d\n", w0, h0, r0);
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    for (i = 0; i < 64 && EnumDisplaySettingsW(0, (DWORD)i, &dm); ++i)
        if (dm.dmPelsWidth == 800 && dm.dmPelsHeight == 600) listed800 = 1;
    CHECK(listed800 && i >= 3, "several modes are listed, 800x600 among them");

    big = window(L"ShzModesBig", 0, WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, RGB(255, 255, 255));
    ShowWindow(big, SW_SHOWMAXIMIZED);
    far_one = window(L"ShzModesFar", 0, WS_POPUP, w0 - 120, h0 - 90, 100, 60, RGB(0, 0, 255));
    mark = window(L"ShzModesMark", WS_EX_TOPMOST, WS_POPUP, 0, 0, 100, 50, RGB(255, 0, 0));
    CHECK(big && far_one && mark, "windows");
    pump(300);

    CHECK(change(800, 600, DMDO_DEFAULT, 0) == DISP_CHANGE_SUCCESSFUL, "switch to 800x600");
    pump(600);
    CHECK(GetSystemMetrics(SM_CXSCREEN) == 800 && GetSystemMetrics(SM_CYSCREEN) == 600, "the screen metrics follow");
    CHECK(GetWindowRect(GetDesktopWindow(), &r) && r.right == 800 && r.bottom == 600, "the desktop window follows");
    CHECK(g_changes >= 3 && g_change_w == 800 && g_change_h == 600, "every window got WM_DISPLAYCHANGE");
    CHECK(GetWindowRect(big, &r) && r.right - r.left == 800 && r.bottom - r.top <= 600, "the maximised window resized itself");
    CHECK(GetWindowRect(far_one, &r) && r.left >= 0 && r.right <= 800 && r.top >= 0 && r.bottom <= 600,
          "a window that would be off the screen came back");
    CHECK(screen_pixel(20, 20) == RGB(255, 0, 0), "the screen is composed at the new size");
    printf("GUI-READY: mode-800\n");
    pump(1500);

    CHECK(invert(1), "invert the screen colours");
    CHECK(change(768, 1024, DMDO_90, 0) == DISP_CHANGE_SUCCESSFUL, "turn and enlarge the desktop while inverted");
    pump(600);
    CHECK(screen_pixel(20, 20) == RGB(255, 0, 0), "a screen capture is not filtered");
    printf("GUI-READY: mode-inv90\n");
    pump(1500);
    CHECK(invert(0), "the colours go back");

    CHECK(change(768, 1024, DMDO_90, 0) == DISP_CHANGE_SUCCESSFUL, "turn the desktop a quarter turn");
    pump(600);
    CHECK(current(&w, &h, &rot) && w == 768 && h == 1024 && rot == DMDO_90, "EnumDisplaySettings reports the rotation");
    CHECK(IsZoomed(big) && GetWindowRect(big, &r) && r.right - r.left == 768, "the maximised window stayed maximised");
    CHECK(screen_pixel(20, 20) == RGB(255, 0, 0) && screen_pixel(700, 1000) == RGB(255, 255, 255),
          "the portrait desktop is composed to its far corner");
    printf("GUI-READY: mode-rot90\n");
    pump(1500);

    CHECK(change(1040, 768, DMDO_DEFAULT, CDS_TEST) == DISP_CHANGE_BADMODE, "a size that is not listed is refused");
    CHECK(change(1024, 768, DMDO_180, CDS_TEST) == DISP_CHANGE_SUCCESSFUL && current(&w, &h, &rot) && w == 768,
          "CDS_TEST changes nothing");
    CHECK(ChangeDisplaySettingsW(0, 0) == DISP_CHANGE_SUCCESSFUL && current(&w, &h, &rot) && w == w0 && h == h0 && rot == r0,
          "ChangeDisplaySettings(NULL) returns to the boot mode");
    pump(300);

    n = GetModuleFileNameA(0, path, sizeof path);
    snprintf(line, sizeof line, "t_disp_modes.exe fullscreen");
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (n && n < sizeof path && CreateProcessA(path, line, 0, 0, FALSE, 0, 0, 0, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CHECK(code == 0, "a full-screen program switched to 640x480");
    pump(600);
    CHECK(current(&w, &h, &rot) && w == w0 && h == h0, "its mode was undone when it ended");

    DestroyWindow(mark);
    DestroyWindow(far_one);
    DestroyWindow(big);
    printf("%s: display mode test\n", bad ? "FAIL" : "PASS");
    return bad ? 1 : 0;
}
