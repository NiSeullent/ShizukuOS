/* SPDX-License-Identifier: GPL-2.0-only
 * A touch screen as programs see it: the first finger moves the cursor and holds the left button.
 *
 * Without arguments (the self-check run, no touch screen) it only checks that no button is held. With the argument
 * "watch" it prints a "TOUCH:" line for every change of the cursor or the left button for 20 seconds; the host driver
 * tests/run_k64_touch.py plays the fingers and reads them. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "u_check.h"

/* The cursor and button state are only readable with a window in the foreground, so cover the screen with one. */
static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}

static void cover_with(const char *cls)
{
    HWND w = CreateWindowExA(0, cls, "touch", WS_POPUP | WS_VISIBLE, 0, 0,
                             GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, NULL, NULL);
    if (w) SetForegroundWindow(w);
    pump();
}

static void cover_screen(void)
{
    cover_with("STATIC");
}

/* Clicks are over in no time, so they are read from the messages rather than polled. */
static LRESULT CALLBACK watch_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDOWN || m == WM_LBUTTONUP)
        printf("TOUCH: button %d %d down=%d\n", (int)(short)LOWORD(lp), (int)(short)HIWORD(lp), m == WM_LBUTTONDOWN);
    return DefWindowProcW(w, m, wp, lp);
}

static void watch(void)
{
    POINT p, last = { -1, -1 };
    int down, was = -1;
    DWORD start;
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = watch_proc;
    wc.lpszClassName = "ShzTouchWatch";
    RegisterClassA(&wc);
    cover_with(wc.lpszClassName);                   /* input also starts with this first GUI call */
    printf("TOUCH: screen %d %d\n", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    printf("TOUCH: ready\n");
    start = GetTickCount();
    while (GetTickCount() - start < 20000) {
        down = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
        if (GetCursorPos(&p) && (p.x != last.x || p.y != last.y || down != was)) {
            printf("TOUCH: at %d %d down=%d\n", (int)p.x, (int)p.y, down);
            last = p;
            was = down;
        }
        pump();
        Sleep(10);
    }
    printf("TOUCH: done\n");
}

int main(int argc, char **argv)
{
    if (argc > 1 && !lstrcmpA(argv[1], "watch")) watch();
    else {
        cover_screen();
        U_CHECK("no left button is held", !(GetAsyncKeyState(VK_LBUTTON) & 0x8000));
    }
    return u_finish("TOUCH");
}
