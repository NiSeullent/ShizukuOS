/* SPDX-License-Identifier: GPL-2.0-only
 * Touch through user32 with InjectTouchInput: pointer messages, the mouse and wheel messages DefWindowProc asks for,
 * WM_TOUCH, frame drags, system gestures and tablet mode. Without a display only the argument checks run. A second
 * thread plays the fingers, so that the window's thread keeps dispatching (modal move loops included). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#define WINVER 0x0a00
#include <windows.h>
#include <string.h>
#include "shztouch.h"
#include "u_check.h"

#define WM_SYSG (WM_APP + 77)
#define WM_REGISTER_TOUCH (WM_APP + 78)
enum { PH_TAP, PH_CONSUMED, PH_HOLD, PH_PAN, PH_TOUCHWIN, PH_FRAME, PH_EDGE, PH_SWIPE, PH_TABLET, PH_N };

typedef struct {
    int pdown, pup, ldown, lup, rup, context, wheel, wheel_sum, gesture_pan, touch, touch_contacts, sys, settings;
    unsigned sys_code, sys_fingers;
    LPARAM extra;
} seen_t;

static seen_t seen[PH_N];
static volatile LONG phase;
static HWND win;
static BOOL consume;
static BOOL (WINAPI *p_set_tablet)(BOOL);
static BOOL (WINAPI *p_register_sys)(HWND, UINT);

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    seen_t *s = &seen[phase];
    switch (m) {
    case WM_REGISTER_TOUCH: return RegisterTouchWindow(h, 0);
    case WM_POINTERDOWN: ++s->pdown; if (consume) return 0; break;
    case WM_POINTERUP: ++s->pup; if (consume) return 0; break;
    case WM_POINTERUPDATE: if (consume) return 0; break;
    case WM_LBUTTONDOWN: ++s->ldown; s->extra = GetMessageExtraInfo(); break;
    case WM_LBUTTONUP: ++s->lup; break;
    case WM_RBUTTONUP: ++s->rup; break;
    case WM_CONTEXTMENU: ++s->context; return 0;
    case WM_MOUSEWHEEL: ++s->wheel; s->wheel_sum += (short)HIWORD(w); return 0;
    case WM_GESTURE: {
        GESTUREINFO gi;
        memset(&gi, 0, sizeof gi);
        gi.cbSize = sizeof gi;
        if (GetGestureInfo((HGESTUREINFO)l, &gi) && gi.dwID == GID_PAN && gi.hwndTarget == h) ++s->gesture_pan;
        break;
    }
    case WM_TOUCH: {
        TOUCHINPUT t[10];
        const UINT n = LOWORD(w);
        ++s->touch;
        if (n <= 10 && GetTouchInputInfo((HTOUCHINPUT)l, n, t, sizeof t[0]) && (int)n > s->touch_contacts) s->touch_contacts = (int)n;
        break;                          /* DefWindowProc closes it */
    }
    case WM_SETTINGCHANGE: ++s->settings; break;
    case WM_SYSG: ++s->sys; s->sys_code = LOWORD(w); s->sys_fingers = HIWORD(w); return 0;
    default: break;
    }
    return DefWindowProcW(h, m, w, l);
}

/* ---- the fingers ---- */
static POINTER_TOUCH_INFO contact(unsigned id, int x, int y, int down)
{
    POINTER_TOUCH_INFO t;
    memset(&t, 0, sizeof t);
    t.pointerInfo.pointerType = PT_TOUCH;
    t.pointerInfo.pointerId = id;
    t.pointerInfo.ptPixelLocation.x = x;
    t.pointerInfo.ptPixelLocation.y = y;
    t.pointerInfo.pointerFlags = down ? POINTER_FLAG_INCONTACT | POINTER_FLAG_INRANGE | POINTER_FLAG_UPDATE : POINTER_FLAG_UP;
    return t;
}
static void finger(unsigned id, int x, int y, int down)
{
    POINTER_TOUCH_INFO t = contact(id, x, y, down);
    InjectTouchInput(1, &t);
}
static void slide(unsigned id, int x0, int y0, int x1, int y1)
{
    int i;
    finger(id, x0, y0, 1);
    Sleep(30);
    for (i = 1; i <= 5; ++i) {
        finger(id, x0 + (x1 - x0) * i / 5, y0 + (y1 - y0) * i / 5, 1);
        Sleep(15);
    }
    Sleep(150);                         /* no fling */
    finger(id, x1, y1, 0);
}
static void next_phase(int p) { Sleep(700); InterlockedExchange(&phase, p); }

static DWORD WINAPI fingers(LPVOID arg)
{
    const int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    POINT c = { 150, 120 };
    RECT wr;
    int i;
    (void)arg;
    ClientToScreen(win, &c);
    next_phase(PH_TAP);
    finger(1, c.x, c.y, 1); Sleep(60); finger(1, c.x, c.y, 0);
    next_phase(PH_CONSUMED);
    consume = TRUE;
    finger(2, c.x, c.y, 1); Sleep(60); finger(2, c.x, c.y, 0);
    Sleep(500);
    consume = FALSE;
    next_phase(PH_HOLD);
    finger(3, c.x, c.y, 1); Sleep(900); finger(3, c.x, c.y, 0);
    next_phase(PH_PAN);
    slide(4, c.x, c.y + 60, c.x, c.y - 60);
    next_phase(PH_TOUCHWIN);
    SendMessageW(win, WM_REGISTER_TOUCH, 0, 0);    /* by the window's own thread */
    {
        POINTER_TOUCH_INFO two[2];
        two[0] = contact(5, c.x - 40, c.y, 1); two[1] = contact(6, c.x + 40, c.y, 1);
        InjectTouchInput(2, two);
        Sleep(60);
        two[0] = contact(5, c.x - 40, c.y, 0); two[1] = contact(6, c.x + 40, c.y, 0);
        InjectTouchInput(2, two);
    }
    Sleep(500);
    UnregisterTouchWindow(win);
    next_phase(PH_FRAME);
    GetWindowRect(win, &wr);
    finger(7, wr.left + 100, wr.top + 12, 1);
    for (i = 1; i <= 6; ++i) { Sleep(60); finger(7, wr.left + 100 + i * 15, wr.top + 12 + i * 10, 1); }
    Sleep(100);
    finger(7, wr.left + 190, wr.top + 72, 0);
    next_phase(PH_EDGE);
    slide(8, w - 2, h / 2, w - 120, h / 2);
    next_phase(PH_SWIPE);
    {
        POINTER_TOUCH_INFO three[3];
        for (i = 0; i < 3; ++i) three[i] = contact(10 + i, 300 + 80 * i, h / 2 + 100, 1);
        InjectTouchInput(3, three);
        for (i = 1; i <= 5; ++i) {
            int k;
            Sleep(15);
            for (k = 0; k < 3; ++k) three[k] = contact(10 + k, 300 + 80 * k, h / 2 + 100 - 30 * i, 1);
            InjectTouchInput(3, three);
        }
        for (i = 0; i < 3; ++i) three[i] = contact(10 + i, 300 + 80 * i, h / 2 - 50, 0);
        InjectTouchInput(3, three);
    }
    next_phase(PH_TABLET);
    if (p_set_tablet) p_set_tablet(TRUE);
    Sleep(700);
    PostMessageW(win, WM_QUIT, 0, 0);
    return 0;
}

int main(void)
{
    WNDCLASSW wc;
    HMODULE u = GetModuleHandleW(L"user32.dll");
    MSG m;
    RECT before, after;
    HANDLE th;
    DWORD start;

    p_set_tablet = (void *)GetProcAddress(u, "ShzSetTabletMode");
    p_register_sys = (void *)GetProcAddress(u, "ShzRegisterSystemGestures");
    U_CHECK("user32 exports the touch functions", p_set_tablet && p_register_sys && GetProcAddress(u, "InjectTouchInput"));
    U_CHECK("InitializeTouchInjection refuses 0 and 11 contacts",
            !InitializeTouchInjection(0, TOUCH_FEEDBACK_NONE) && !InitializeTouchInjection(11, TOUCH_FEEDBACK_NONE));
    U_CHECK("InitializeTouchInjection(10)", InitializeTouchInjection(10, TOUCH_FEEDBACK_NONE));
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.lpszClassName = L"ShzTouchTest";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);
    win = CreateWindowExW(0, wc.lpszClassName, L"touch", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 200, 150, 400, 300, 0, 0, 0, 0);
    if (!win) return u_finish("t_u_touch");     /* no display */
    SetForegroundWindow(win);
    U_CHECK("RegisterTouchWindow and IsTouchWindow",
            RegisterTouchWindow(win, 0) && IsTouchWindow(win, 0) && UnregisterTouchWindow(win) && !IsTouchWindow(win, 0));
    U_CHECK("system gestures can be registered", p_register_sys(win, WM_SYSG));
    U_CHECK("laptop mode at start", GetSystemMetrics(SM_CONVERTIBLESLATEMODE) == 1);
    GetWindowRect(win, &before);
    th = CreateThread(0, 0, fingers, 0, 0, 0);
    start = GetTickCount();
    while (GetMessageW(&m, 0, 0, 0) > 0) {
        DispatchMessageW(&m);
        if (GetTickCount() - start > 60000) break;
    }
    WaitForSingleObject(th, 5000);
    GetWindowRect(win, &after);

    U_CHECK("tap: WM_POINTERDOWN and UP", seen[PH_TAP].pdown == 1 && seen[PH_TAP].pup == 1);
    U_CHECK("tap: DefWindowProc turns it into a click", seen[PH_TAP].ldown == 1 && seen[PH_TAP].lup == 1);
    U_CHECK("tap: the mouse message is marked as touch", seen[PH_TAP].extra == (LPARAM)(LONG)SHZ_TOUCH_MOUSE_EXTRA);
    U_CHECK("a handled WM_POINTERDOWN makes no click", seen[PH_CONSUMED].pdown == 1 && !seen[PH_CONSUMED].ldown && !seen[PH_CONSUMED].lup);
    U_CHECK("press and hold is a right click", seen[PH_HOLD].rup == 1 && seen[PH_HOLD].context == 1 && !seen[PH_HOLD].ldown);
    U_CHECK("a slide pans", seen[PH_PAN].gesture_pan >= 2 && !seen[PH_PAN].ldown);
    U_CHECK("panning up scrolls down", seen[PH_PAN].wheel >= 1 && seen[PH_PAN].wheel_sum < -200);
    printf("touch window: touch=%d contacts=%d pdown=%d\n", seen[PH_TOUCHWIN].touch, seen[PH_TOUCHWIN].touch_contacts,
           seen[PH_TOUCHWIN].pdown);
    U_CHECK("a touch window gets WM_TOUCH with both fingers", seen[PH_TOUCHWIN].touch >= 2 && seen[PH_TOUCHWIN].touch_contacts == 2 &&
            !seen[PH_TOUCHWIN].pdown);
    U_CHECK("dragging the title bar moves the window", after.left - before.left >= 60 && after.top - before.top >= 40);
    U_CHECK("swipe from the right edge is a system gesture", seen[PH_EDGE].sys == 1 && seen[PH_EDGE].sys_code == SHZ_SYSG_EDGE_RIGHT &&
            !seen[PH_EDGE].pdown);
    U_CHECK("three fingers up is a system gesture", seen[PH_SWIPE].sys == 1 && seen[PH_SWIPE].sys_code == SHZ_SYSG_SWIPE_UP &&
            seen[PH_SWIPE].sys_fingers == 3);
    /* SM_TABLETPC tells that there is a touch screen, which injected fingers do not make. */
    printf("tablet mode: slate=%d settings=%d\n", GetSystemMetrics(SM_CONVERTIBLESLATEMODE), seen[PH_TABLET].settings);
    U_CHECK("tablet mode: metrics and WM_SETTINGCHANGE", GetSystemMetrics(SM_CONVERTIBLESLATEMODE) == 0 &&
            seen[PH_TABLET].settings >= 1);
    if (p_set_tablet) p_set_tablet(FALSE);
    DestroyWindow(win);
    return u_finish("t_u_touch");
}
