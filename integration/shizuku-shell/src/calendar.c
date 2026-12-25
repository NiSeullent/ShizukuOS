/* SPDX-License-Identifier: GPL-2.0-only
 * See calendar.h. Left/Right or the arrows change the month, Home returns to today, Escape closes. */
#include "shzcrt.h"
#include "calendar.h"
#include "layout.h"
#include "gfx.h"
#include "popup.h"

#define CAL_CLASS L"ShizukuCalendar"

static HWND g_cal;
static int g_year, g_month;
static DWORD g_closed_tick;
static HWND g_previous;

int ShzWeekday(int y, int m, int d)
{
    static const int t[12] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 };
    if (m < 1 || m > 12) return 0;
    if (m < 3) --y;
    return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7;
}

static int MonthDays(int y, int m)
{
    static const int d[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) return 29;
    return d[(m - 1) % 12];
}

static void Number(int v, WCHAR *out, SIZE_T cap) { ShzFormatU64((unsigned long long)v, out, cap); }

static void Move(int delta)
{
    g_month += delta;
    while (g_month < 1) { g_month += 12; --g_year; }
    while (g_month > 12) { g_month -= 12; ++g_year; }
    if (g_year < 1601) g_year = 1601;
    if (g_year > 9999) g_year = 9999;
    InvalidateRect(g_cal, NULL, FALSE);
}

#define CELL ShzPx(40)
#define PAD ShzPx(12)
#define HEAD ShzPx(44)

static RECT ArrowRect(int next)
{
    RECT r;
    r.top = PAD; r.bottom = r.top + ShzPx(32);
    r.left = PAD + (next ? 6 : 5) * CELL; r.right = r.left + CELL;
    return r;
}

static void Paint(HWND hwnd)
{
    static const WCHAR *days[7] = { L"\uC77C", L"\uC6D4", L"\uD654", L"\uC218", L"\uBAA9", L"\uAE08", L"\uD1A0" };
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r;
    const SHZ_THEME *th = TH();
    HDC screen = BeginPaint(hwnd, &ps), dc;
    SYSTEMTIME now;
    WCHAR text[64], num[16];
    int i, first, count;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->start_bg_top));
    ShzGfxOutline(dc, &c, ShzPx(th->window_corner_radius), TC(th->start_frame), 255);
    GetLocalTime(&now);

    Number(g_year, text, 64);
    ShzWcsCat(text, 64, L"\uB144 ");                                            /* 년 */
    Number(g_month, num, 16); ShzWcsCat(text, 64, num); ShzWcsCat(text, 64, L"\uC6D4");   /* 월 */
    r.left = PAD + ShzPx(6); r.right = PAD + 5 * CELL; r.top = PAD; r.bottom = r.top + ShzPx(32);
    SetTextColor(dc, TC(th->menu_text));
    ShzDrawText(dc, text, &r, DT_SINGLELINE | DT_VCENTER);
    for (i = 0; i < 2; ++i) {
        r = ArrowRect(i);
        SetTextColor(dc, TC(th->menu_header_text));
        ShzDrawText(dc, i ? L"\u203A" : L"\u2039", &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    }
    for (i = 0; i < 7; ++i) {
        r.left = PAD + i * CELL; r.right = r.left + CELL; r.top = PAD + HEAD; r.bottom = r.top + ShzPx(26);
        SetTextColor(dc, TC(th->menu_header_text));
        ShzDrawText(dc, days[i], &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    }
    first = ShzWeekday(g_year, g_month, 1);
    count = MonthDays(g_year, g_month);
    for (i = 0; i < count; ++i) {
        int cell = first + i;
        BOOL today = g_year == now.wYear && g_month == now.wMonth && i + 1 == now.wDay;
        r.left = PAD + (cell % 7) * CELL; r.right = r.left + CELL;
        r.top = PAD + HEAD + ShzPx(28) + (cell / 7) * ShzPx(34); r.bottom = r.top + ShzPx(34);
        if (today) ShzGfxCircle(dc, (r.left + r.right) / 2, (r.top + r.bottom) / 2, ShzPx(16), TC(th->border_focus));
        SetTextColor(dc, today ? RGB(255, 255, 255) : TC(cell % 7 == 0 ? th->files_error_text : th->menu_text));
        Number(i + 1, num, 16);
        ShzDrawText(dc, num, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    }
    ShzBackEnd(&back);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK Proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: Paint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_LBUTTONUP: {
        POINT p = { (short)LOWORD(lp), (short)HIWORD(lp) };
        RECT a = ArrowRect(0), b = ArrowRect(1);
        if (PtInRect(&a, p)) Move(-1);
        else if (PtInRect(&b, p)) Move(1);
        return 0; }
    case WM_MOUSEWHEEL: Move((short)HIWORD(wp) > 0 ? -1 : 1); return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) ShzCalendarClose();
        else if (wp == VK_LEFT) Move(-1);
        else if (wp == VK_RIGHT) Move(1);
        else if (wp == VK_HOME) {
            SYSTEMTIME now;
            GetLocalTime(&now); g_year = now.wYear; g_month = now.wMonth;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) ShzCalendarClose();
        return 0;
    case WM_DESTROY:
        if (hwnd == g_cal) g_cal = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL ShzCalendarRegister(void)
{
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_DROPSHADOW; wc.lpfnWndProc = Proc; wc.hInstance = g_shell.inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW); wc.lpszClassName = CAL_CLASS;
    return RegisterClassExW(&wc) != 0;
}

void ShzCalendarClose(void)
{
    if (g_cal && IsWindowVisible(g_cal)) { g_closed_tick = GetTickCount(); ShzHideFlyout(g_cal, g_previous); }
}

void ShzCalendarDestroy(void)
{
    if (g_cal) { DestroyWindow(g_cal); g_cal = NULL; }
}

void ShzCalendarToggle(int right, int anchor, BOOL below)
{
    int w = 2 * PAD + 7 * CELL, h = 2 * PAD + HEAD + ShzPx(28) + 6 * ShzPx(34), x = right - w, y = below ? anchor : anchor - h;
    SYSTEMTIME now;
    if (g_cal && IsWindowVisible(g_cal)) { ShzCalendarClose(); return; }
    if (GetTickCount() - g_closed_tick < 250) return;     /* the click that dismissed it must not reopen it */
    ShzStartMenuClose();
    ShzPopupClose();
    GetLocalTime(&now);
    g_year = now.wYear; g_month = now.wMonth;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    if (!g_cal) {
        g_cal = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, CAL_CLASS, L"", WS_POPUP, x, y, w, h,
                                NULL, NULL, g_shell.inst, NULL);
        if (!g_cal) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return; }
    } else SetWindowPos(g_cal, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
    g_previous = GetForegroundWindow();
    ShzRoundWindow(g_cal, w, h, ShzPx(TH()->window_corner_radius));
    ShowWindow(g_cal, SW_SHOW);
    SetForegroundWindow(g_cal);
    SetFocus(g_cal);
    InvalidateRect(g_cal, NULL, TRUE);
}
