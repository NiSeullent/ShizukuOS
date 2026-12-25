/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 시계: analogue and digital local time, a month calendar, a stopwatch and a countdown timer. */
#include "appkit.h"

double sin(double);
double cos(double);

#define TWO_PI 6.28318530717958647692

enum { TAB_CLOCK = 1, TAB_CALENDAR, TAB_STOPWATCH, TAB_TIMER, SW_START, SW_LAP, SW_RESET, TM_START, TM_RESET,
       TM_ADD1, TM_ADD5, TM_ADD10, TM_SUB1, TM_SEC, CAL_PREV, CAL_NEXT, CAL_TODAY };

static ak_canvas cv;
static ak_buttons bs;
static int tab = TAB_CLOCK, cal_year, cal_month;
static ULONGLONG sw_base, sw_accum, laps[64];
static int sw_running, lap_n;
static ULONGLONG tm_total = 5 * 60 * 1000, tm_left = 5 * 60 * 1000, tm_base;
static int tm_running, tm_rang;

static ULONGLONG sw_now(void) { return sw_accum + (sw_running ? GetTickCount64() - sw_base : 0); }

static ULONGLONG tm_now(void)
{
    ULONGLONG gone;
    if (!tm_running) return tm_left;
    gone = GetTickCount64() - tm_base;
    return gone >= tm_left ? 0 : tm_left - gone;
}

static void span(WCHAR *t, int cap, ULONGLONG ms, int tenths)
{
    t[0] = 0;
    if (ms >= 3600000) { ak_cat_u(t, cap, ms / 3600000, 1); ak_cat(t, cap, L":"); }
    ak_cat_u(t, cap, ms / 60000 % 60, 2);
    ak_cat(t, cap, L":");
    ak_cat_u(t, cap, ms / 1000 % 60, 2);
    if (tenths) { ak_cat(t, cap, L"."); ak_cat_u(t, cap, ms / 10 % 100, 2); }
}

/* 0 = Sunday (Sakamoto's method, Gregorian). */
static int weekday(int y, int m, int d)
{
    static const int t[] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    if (m < 3) --y;
    return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7;
}

static int month_days(int y, int m)
{
    static const int d[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 29 : d[m - 1];
}

static const WCHAR *const DAY[7] = {L"일", L"월", L"화", L"수", L"목", L"금", L"토"};

static void hand(float cx, float cy, double turn, float len, float width, uint32_t color)
{
    ak_line(&cv, cx, cy, cx + (float)(sin(turn * TWO_PI) * len), cy - (float)(cos(turn * TWO_PI) * len), width, color);
}

static void paint_clock(void)
{
    SYSTEMTIME s;
    WCHAR t[64] = L"";
    int area = cv.h - 200, i;
    float r, cx = cv.w / 2.0f, cy;
    GetLocalTime(&s);
    r = (float)(area < cv.w - 80 ? area : cv.w - 80) / 2.0f;
    if (r < 40) r = 40;
    cy = 64 + r;
    ak_circle(&cv, cx, cy, r, AK_SURFACE);
    for (i = 0; i < 60; ++i) {
        float inner = i % 5 ? r - 8 : r - 16;
        double a = i / 60.0 * TWO_PI;
        ak_line(&cv, cx + (float)sin(a) * inner, cy - (float)cos(a) * inner, cx + (float)sin(a) * (r - 4),
                cy - (float)cos(a) * (r - 4), i % 5 ? 1.0f : 2.5f, i % 5 ? AK_LINE : AK_MUTED);
    }
    hand(cx, cy, (s.wHour % 12 + s.wMinute / 60.0) / 12.0, r * 0.55f, 6.0f, AK_TEXT);
    hand(cx, cy, (s.wMinute + s.wSecond / 60.0) / 60.0, r * 0.78f, 4.0f, AK_TEXT);
    hand(cx, cy, s.wSecond / 60.0, r * 0.85f, 1.5f, AK_DANGER);
    ak_circle(&cv, cx, cy, 5, AK_DANGER);
    ak_cat_u(t, 64, s.wHour, 2); ak_cat(t, 64, L":"); ak_cat_u(t, 64, s.wMinute, 2); ak_cat(t, 64, L":");
    ak_cat_u(t, 64, s.wSecond, 2);
    ak_text(&cv, 0, (int)(cy + r) + 10, cv.w, 52, t, 40, 1, AK_TEXT, DT_CENTER);
    t[0] = 0;
    ak_cat_u(t, 64, s.wYear, 4); ak_cat(t, 64, L"년 "); ak_cat_u(t, 64, s.wMonth, 1); ak_cat(t, 64, L"월 ");
    ak_cat_u(t, 64, s.wDay, 1); ak_cat(t, 64, L"일 (");
    ak_cat(t, 64, DAY[s.wDayOfWeek % 7]); ak_cat(t, 64, L")");
    ak_text(&cv, 0, (int)(cy + r) + 62, cv.w, 30, t, 16, 0, AK_MUTED, DT_CENTER);
}

static void paint_calendar(void)
{
    SYSTEMTIME now;
    WCHAR t[48] = L"";
    int cw = (cv.w - 32) / 7, ch = (cv.h - 160) / 6, first, days, d, i;
    GetLocalTime(&now);
    ak_cat_u(t, 48, (unsigned)cal_year, 4); ak_cat(t, 48, L"년 "); ak_cat_u(t, 48, (unsigned)cal_month, 1); ak_cat(t, 48, L"월");
    ak_button_add(&cv, &bs, 16, 62, 40, 32, CAL_PREV, L"‹", 0, 18);
    ak_text(&cv, 64, 62, cv.w - 128, 32, t, 20, 1, AK_TEXT, DT_CENTER);
    ak_button_add(&cv, &bs, cv.w - 56, 62, 40, 32, CAL_NEXT, L"›", 0, 18);
    ak_rect(&cv, 12, 102, cv.w - 24, ch * 6 + 36, 10, AK_SURFACE);
    for (i = 0; i < 7; ++i)
        ak_text(&cv, 16 + i * cw, 106, cw, 26, DAY[i], 13, 1, i == 0 ? AK_DANGER : i == 6 ? AK_ACCENT : AK_MUTED, DT_CENTER);
    first = weekday(cal_year, cal_month, 1);
    days = month_days(cal_year, cal_month);
    for (d = 1; d <= days; ++d) {
        int col = (first + d - 1) % 7, row = (first + d - 1) / 7, x = 16 + col * cw, y = 134 + row * ch;
        int today = cal_year == now.wYear && cal_month == now.wMonth && d == now.wDay;
        if (today) ak_circle(&cv, x + cw / 2.0f, y + ch / 2.0f, (ch < cw ? ch : cw) / 2.0f - 2, AK_ACCENT);
        t[0] = 0;
        ak_cat_u(t, 48, (unsigned)d, 1);
        ak_text(&cv, x, y, cw, ch, t, 15, today, today ? AK_ON_ACCENT : col == 0 ? AK_DANGER : AK_TEXT, DT_CENTER);
    }
    ak_button_add(&cv, &bs, cv.w / 2 - 50, cv.h - 46, 100, 34, CAL_TODAY, L"오늘", 0, 14);
}

static void paint_stopwatch(void)
{
    WCHAR t[48], line[96];
    int i, y = 204;
    span(t, 48, sw_now(), 1);
    ak_text(&cv, 0, 72, cv.w, 70, t, 52, 1, AK_TEXT, DT_CENTER);
    ak_button_add(&cv, &bs, cv.w / 2 - 170, 150, 108, 38, SW_START, sw_running ? L"일시 정지" : L"시작", 1, 15);
    ak_button_add(&cv, &bs, cv.w / 2 - 54, 150, 108, 38, SW_LAP, L"구간 기록", 0, 15);
    ak_button_add(&cv, &bs, cv.w / 2 + 62, 150, 108, 38, SW_RESET, L"초기화", 0, 15);
    for (i = lap_n - 1; i >= 0 && y + 28 < cv.h; --i, y += 30) {
        line[0] = 0;
        ak_cat(line, 96, L"구간 ");
        ak_cat_u(line, 96, (unsigned)(i + 1), 1);
        ak_rect(&cv, 24, y, cv.w - 48, 28, 6, AK_SURFACE);
        ak_text(&cv, 38, y, 120, 28, line, 14, 0, AK_MUTED, DT_LEFT);
        span(t, 48, laps[i], 1);
        ak_text(&cv, cv.w - 190, y, 150, 28, t, 15, 0, AK_TEXT, DT_RIGHT);
    }
}

static void paint_timer(void)
{
    WCHAR t[48];
    ULONGLONG left = tm_now();
    int bw = cv.w - 64;
    span(t, 48, left + 999, 0);
    ak_text(&cv, 0, 80, cv.w, 80, t, 60, 1, tm_rang ? AK_DANGER : AK_TEXT, DT_CENTER);
    ak_rect(&cv, 32, 172, bw, 10, 5, AK_LINE);
    if (tm_total) ak_rect(&cv, 32, 172, (int)(bw * left / tm_total), 10, 5, AK_ACCENT);
    if (tm_rang) ak_text(&cv, 0, 190, cv.w, 30, L"시간이 다 되었습니다", 18, 1, AK_DANGER, DT_CENTER);
    ak_button_add(&cv, &bs, cv.w / 2 - 182, 236, 68, 34, TM_SUB1, L"−1분", 0, 14);
    ak_button_add(&cv, &bs, cv.w / 2 - 108, 236, 68, 34, TM_SEC, L"+10초", 0, 14);
    ak_button_add(&cv, &bs, cv.w / 2 - 34, 236, 68, 34, TM_ADD1, L"+1분", 0, 14);
    ak_button_add(&cv, &bs, cv.w / 2 + 40, 236, 68, 34, TM_ADD5, L"+5분", 0, 14);
    ak_button_add(&cv, &bs, cv.w / 2 + 114, 236, 68, 34, TM_ADD10, L"+10분", 0, 14);
    ak_button_add(&cv, &bs, cv.w / 2 - 120, 290, 114, 40, TM_START, tm_running ? L"일시 정지" : L"시작", 1, 15);
    ak_button_add(&cv, &bs, cv.w / 2 + 6, 290, 114, 40, TM_RESET, L"다시 설정", 0, 15);
}

static void paint(void)
{
    static const WCHAR *const names[4] = {L"시계", L"달력", L"스톱워치", L"타이머"};
    int i, tw = (cv.w - 24) / 4;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    for (i = 0; i < 4; ++i)
        ak_button_add(&cv, &bs, 12 + i * tw, 10, tw - 4, 34, TAB_CLOCK + i, names[i], tab == TAB_CLOCK + i ? 3 : 2, 14);
    if (tab == TAB_CLOCK) paint_clock();
    else if (tab == TAB_CALENDAR) paint_calendar();
    else if (tab == TAB_STOPWATCH) paint_stopwatch();
    else paint_timer();
}

static void tm_adjust(long long delta_ms)
{
    long long v;
    if (tm_running) return;
    v = (long long)tm_total + delta_ms;
    if (v < 0) v = 0;
    if (v > 99LL * 3600000) v = 99LL * 3600000;
    tm_total = tm_left = (ULONGLONG)v;
    tm_rang = 0;
}

static void press(int id)
{
    SYSTEMTIME now;
    if (id >= TAB_CLOCK && id <= TAB_TIMER) tab = id;
    else if (id == SW_START) {
        if (sw_running) { sw_accum = sw_now(); sw_running = 0; }
        else { sw_base = GetTickCount64(); sw_running = 1; }
    } else if (id == SW_LAP) { if (sw_running && lap_n < 64) laps[lap_n++] = sw_now(); }
    else if (id == SW_RESET) { sw_running = 0; sw_accum = 0; lap_n = 0; }
    else if (id == TM_START) {
        if (tm_running) { tm_left = tm_now(); tm_running = 0; }
        else if (tm_left) { tm_base = GetTickCount64(); tm_running = 1; tm_rang = 0; }
    } else if (id == TM_RESET) { tm_running = 0; tm_left = tm_total; tm_rang = 0; }
    else if (id == TM_ADD1) tm_adjust(60000);
    else if (id == TM_ADD5) tm_adjust(300000);
    else if (id == TM_ADD10) tm_adjust(600000);
    else if (id == TM_SUB1) tm_adjust(-60000);
    else if (id == TM_SEC) tm_adjust(10000);
    else if (id == CAL_PREV) { if (--cal_month < 1) { cal_month = 12; --cal_year; } }
    else if (id == CAL_NEXT) { if (++cal_month > 12) { cal_month = 1; ++cal_year; } }
    else if (id == CAL_TODAY) { GetLocalTime(&now); cal_year = now.wYear; cal_month = now.wMonth; }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static unsigned ticks;
    int id;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 50, NULL); return 0;
    case WM_TIMER:
        ++ticks;
        if (tm_running && !tm_now()) {
            tm_running = 0;
            tm_left = 0;
            tm_rang = 1;
            tab = TAB_TIMER;
            MessageBeep(MB_ICONASTERISK);
            SetForegroundWindow(w);
            InvalidateRect(w, NULL, FALSE);
        }
        if ((tab == TAB_STOPWATCH && sw_running) || (tab == TAB_TIMER && tm_running && ticks % 4 == 0) ||
            (tab == TAB_CLOCK && ticks % 5 == 0))
            InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
        id = ak_mouse(&bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id) { press(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYDOWN:
        id = 0;
        if (wp == VK_SPACE) id = tab == TAB_STOPWATCH ? SW_START : tab == TAB_TIMER ? TM_START : 0;
        else if (wp == VK_LEFT && tab == TAB_CALENDAR) id = CAL_PREV;
        else if (wp == VK_RIGHT && tab == TAB_CALENDAR) id = CAL_NEXT;
        if (id) { press(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    press(CAL_TODAY);
    if (!ak_window(L"ShzClock", L"시계", proc, 440, 500, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
