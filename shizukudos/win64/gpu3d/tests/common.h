/* SPDX-License-Identifier: GPL-2.0-only
 * Shared by the 3D sample programs. Each one draws a known scene, reads the rendered pixels back and compares them
 * with the colours the scene must have (not only the return codes), then shows the frame in a window.
 * Output lines: "GPU3D: <api>: FAIL <what>" per failed check and one "GPU3D: <api>: PASS|FAIL (<n> checks)".
 * Argument "hold": keep the window up (for a screenshot) after printing "GPU3D-READY: <api> <x> <y>", where x y is the
 * window client area on the screen. */
#ifndef SHZ_GPU3D_COMMON_H
#define SHZ_GPU3D_COMMON_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define W 320
#define H 240

static const char *g_api = "?";
static int g_checks, g_failed;
static HWND g_window;

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("GPU3D: %s: ", g_api);
    vprintf(fmt, ap);
    printf("\n");
    fflush(stdout);
    va_end(ap);
}

static int check(int ok, const char *what)
{
    ++g_checks;
    if (!ok) {
        ++g_failed;
        say("FAIL %s (error %lu)", what, GetLastError());
    }
    return ok;
}

/* rgb is 0xRRGGBB; each channel may differ by `tol`. */
static int near_rgb(unsigned got, unsigned want, int tol)
{
    for (int shift = 0; shift <= 16; shift += 8)
        if (abs((int)((got >> shift) & 255) - (int)((want >> shift) & 255)) > tol) return 0;
    return 1;
}

static void check_pixel(const char *what, unsigned got, unsigned want, int tol)
{
    ++g_checks;
    if (!near_rgb(got, want, tol)) {
        ++g_failed;
        say("FAIL %s: pixel is %06x, expected %06x", what, got & 0xffffffu, want);
    }
}

static LRESULT CALLBACK wnd_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    return DefWindowProcA(w, m, wp, lp);
}

static HWND make_window(const char *title)
{
    WNDCLASSA wc = {0};
    RECT r = {0, 0, W, H};
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "ShzGpu3d";
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    RegisterClassA(&wc);
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND w = CreateWindowExA(0, "ShzGpu3d", title, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, r.right - r.left,
                             r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    check(w != NULL, "CreateWindow");
    g_window = w;
    return w;
}

static void pump(void)
{
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
}

/* The frame is on screen: report, optionally wait for the host to take its picture, and exit. */
static int finish(int argc, char **argv)
{
    say("%s (%d checks, %d failed)", g_failed ? "FAIL" : "PASS", g_checks, g_failed);
    if (argc > 1 && !strcmp(argv[1], "hold")) {
        POINT origin = {0, 0};
        if (g_window) ClientToScreen(g_window, &origin);
        printf("GPU3D-READY: %s %ld %ld\n", g_api, origin.x, origin.y);
        fflush(stdout);
        for (int i = 0; i < 100; ++i) {
            pump();
            Sleep(100);
        }
    }
    return g_failed ? 1 : 0;
}

#endif
