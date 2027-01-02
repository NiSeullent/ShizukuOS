/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 시계: analogue and digital local time, a month calendar, a stopwatch, a countdown timer, daily alarms and the
 * time zone. The alarms and a running timer are kept in %APPDATA%\ShizukuOS\alarms.cfg; the shell rings them when this
 * program is closed (shell/crates/apps/src/alarms.rs reads the same lines). */
#include "appkit.h"

double sin(double);
double cos(double);

#define TWO_PI 6.28318530717958647692

enum { TAB_CLOCK = 1, TAB_CALENDAR, TAB_STOPWATCH, TAB_TIMER, SW_START, SW_LAP, SW_RESET, TM_START, TM_RESET,
       TM_ADD1, TM_ADD5, TM_ADD10, TM_SUB1, TM_SEC, CAL_PREV, CAL_NEXT, CAL_TODAY, TAB_ZONE, TAB_ALARM,
       AL_HOUR_DOWN, AL_HOUR_UP, AL_MINUTE_DOWN, AL_MINUTE_UP, AL_ADD, ZONE_FIRST = 100, AL_TOGGLE = 200,
       AL_DELETE = 220 };
#define ALARMS 6

/* Windows time zone key names (kernel32/k32_zone.c keeps the list and the rules) and what the user reads. */
static const struct { const WCHAR *key, *label; } ZONES[] = {
    {L"Korea Standard Time", L"서울 (UTC+9)"}, {L"Tokyo Standard Time", L"도쿄 (UTC+9)"},
    {L"China Standard Time", L"베이징 (UTC+8)"}, {L"Singapore Standard Time", L"싱가포르 (UTC+8)"},
    {L"SE Asia Standard Time", L"방콕 (UTC+7)"}, {L"India Standard Time", L"뉴델리 (UTC+5:30)"},
    {L"Arabian Standard Time", L"두바이 (UTC+4)"}, {L"Russian Standard Time", L"모스크바 (UTC+3)"},
    {L"W. Europe Standard Time", L"베를린 (UTC+1)"}, {L"Romance Standard Time", L"파리 (UTC+1)"},
    {L"GMT Standard Time", L"런던 (UTC+0)"}, {L"UTC", L"협정 세계시 (UTC)"},
    {L"E. South America Standard Time", L"상파울루 (UTC−3)"}, {L"Eastern Standard Time", L"뉴욕 (UTC−5)"},
    {L"Central Standard Time", L"시카고 (UTC−6)"}, {L"Mountain Standard Time", L"덴버 (UTC−7)"},
    {L"Pacific Standard Time", L"로스앤젤레스 (UTC−8)"}, {L"Alaskan Standard Time", L"앵커리지 (UTC−9)"},
    {L"Hawaiian Standard Time", L"호놀룰루 (UTC−10)"}, {L"AUS Eastern Standard Time", L"시드니 (UTC+10)"},
    {L"New Zealand Standard Time", L"오클랜드 (UTC+12)"},
};
#define NZONES (int)(sizeof ZONES / sizeof ZONES[0])
static int zone_failed;

static int current_zone(void)
{
    DYNAMIC_TIME_ZONE_INFORMATION d;
    int i;
    if (GetDynamicTimeZoneInformation(&d) == TIME_ZONE_ID_INVALID) return -1;
    for (i = 0; i < NZONES; ++i)
        if (!lstrcmpW(d.TimeZoneKeyName, ZONES[i].key)) return i;
    return -1;
}

static ak_canvas cv;
static ak_buttons bs;
static int tab = TAB_CLOCK, cal_year, cal_month;
static ULONGLONG sw_base, sw_accum, laps[64];
static int sw_running, lap_n;
static ULONGLONG tm_total = 5 * 60 * 1000, tm_left = 5 * 60 * 1000, tm_base;
static int tm_running, tm_rang;
static struct { int hour, minute, on; } alarms[ALARMS];
static int alarm_n, al_hour = 7, al_minute, alarm_failed;
static unsigned long long tm_end;          /* the running timer's end, seconds after 1970; 0 = none */

static unsigned long long unix_now(void)
{
    FILETIME f;
    GetSystemTimeAsFileTime(&f);
    return (((unsigned long long)f.dwHighDateTime << 32 | f.dwLowDateTime) - 116444736000000000ULL) / 10000000ULL;
}

static int alarm_path(WCHAR *path, int make)
{
    const DWORD n = GetEnvironmentVariableW(L"APPDATA", path, MAX_PATH - 32);
    if (!n || n >= MAX_PATH - 32) return 0;
    lstrcatW(path, L"\\ShizukuOS");
    if (make) CreateDirectoryW(path, NULL);
    lstrcatW(path, L"\\alarms.cfg");
    return 1;
}

static void alarms_save(void)
{
    WCHAR path[MAX_PATH];
    char text[512];
    int i, n = 0;
    DWORD put = 0;
    HANDLE f;
    alarm_failed = 1;
    if (!alarm_path(path, 1)) return;
    for (i = 0; i < alarm_n; ++i) n += wsprintfA(text + n, "a %d %d %d\n", alarms[i].hour, alarms[i].minute, alarms[i].on);
    if (tm_end) n += wsprintfA(text + n, "t %I64u\n", tm_end);
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    alarm_failed = !WriteFile(f, text, (DWORD)n, &put, NULL) || put != (DWORD)n;
    CloseHandle(f);
}

static unsigned long long number(const char **s)
{
    unsigned long long v = 0;
    while (**s == ' ') ++*s;
    while (**s >= '0' && **s <= '9') v = v * 10 + (unsigned)(*(*s)++ - '0');
    return v;
}

static void alarms_load(void)
{
    WCHAR path[MAX_PATH];
    char text[512];
    const char *s = text;
    DWORD got = 0;
    HANDLE f;
    if (!alarm_path(path, 0)) return;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (!ReadFile(f, text, sizeof text - 1, &got, NULL)) got = 0;
    CloseHandle(f);
    text[got] = 0;
    while (*s) {
        const char kind = *s++;
        if (kind == 'a' && alarm_n < ALARMS) {
            alarms[alarm_n].hour = (int)(number(&s) % 24);
            alarms[alarm_n].minute = (int)(number(&s) % 60);
            alarms[alarm_n].on = number(&s) != 0;
            ++alarm_n;
        } else if (kind == 't') {
            const unsigned long long end = number(&s), now = unix_now();
            if (end > now) {                                /* still running: show it again */
                tm_end = end;
                tm_total = tm_left = (end - now) * 1000;
                tm_base = GetTickCount64();
                tm_running = 1;
            }
        }
        while (*s && *s++ != '\n') {}
    }
}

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

static void hand(float cx, float cy, double turn, float back, float len, float width, uint32_t color)
{
    float sx = (float)sin(turn * TWO_PI), cy_ = (float)cos(turn * TWO_PI);
    ak_line(&cv, cx - sx * back, cy + cy_ * back, cx + sx * len, cy - cy_ * len, width, color);
}

#define BAR 58

static void paint_clock(void)
{
    SYSTEMTIME s;
    WCHAR t[64] = L"";
    int area = cv.h - BAR - 150, i, size;
    float r, cx = cv.w / 2.0f, cy;
    GetLocalTime(&s);
    size = (area < cv.w - 90 ? area : cv.w - 90);
    if (size < 80) size = 80;
    r = size / 2.0f;
    cy = BAR + 22 + r;
    ak_shadow(&cv, (int)(cx - r), (int)(cy - r), size, size, size / 2, 22, 8, ak_dark ? 130 : 56);
    ak_circle(&cv, cx, cy, r, ak_dark ? 0x3A3A42 : 0xFFFFFF);
    ak_circle(&cv, cx, cy, r - 5, ak_dark ? 0x24242A : 0xFBFCFE);
    for (i = 0; i < 60; ++i) {
        float inner = i % 5 ? r - 17 : r - 24;
        double a = i / 60.0 * TWO_PI;
        ak_line(&cv, cx + (float)sin(a) * inner, cy - (float)cos(a) * inner, cx + (float)sin(a) * (r - 13),
                cy - (float)cos(a) * (r - 13), i % 5 ? 1.2f : 3.0f, i % 5 ? AK_BORDER : AK_TEXT);
    }
    for (i = 1; i <= 12; ++i) {
        double a = i / 12.0 * TWO_PI;
        int nx = (int)(cx + sin(a) * (r - 42)), ny = (int)(cy - cos(a) * (r - 42));
        t[0] = 0;
        ak_cat_u(t, 64, (unsigned)i, 1);
        if (r > 100) ak_text(&cv, nx - 20, ny - 14, 40, 28, t, 17, AK_MEDIUM, AK_TEXT, DT_CENTER);
    }
    hand(cx, cy, (s.wHour % 12 + s.wMinute / 60.0) / 12.0, 12, r * 0.50f, 7.0f, AK_TEXT);
    hand(cx, cy, (s.wMinute + s.wSecond / 60.0) / 60.0, 16, r * 0.74f, 5.0f, AK_TEXT);
    hand(cx, cy, s.wSecond / 60.0, 22, r * 0.82f, 2.0f, 0xFF8A1F);
    ak_circle(&cv, cx, cy, 7, 0xFF8A1F);
    ak_circle(&cv, cx, cy, 2.5f, 0xFFFFFF);
    t[0] = 0;
    ak_cat_u(t, 64, s.wHour, 2); ak_cat(t, 64, L":"); ak_cat_u(t, 64, s.wMinute, 2); ak_cat(t, 64, L":");
    ak_cat_u(t, 64, s.wSecond, 2);
    ak_text(&cv, 0, (int)(cy + r) + 20, cv.w, 52, t, 42, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    t[0] = 0;
    ak_cat_u(t, 64, s.wYear, 4); ak_cat(t, 64, L"년 "); ak_cat_u(t, 64, s.wMonth, 1); ak_cat(t, 64, L"월 ");
    ak_cat_u(t, 64, s.wDay, 1); ak_cat(t, 64, L"일 ");
    ak_cat(t, 64, DAY[s.wDayOfWeek % 7]); ak_cat(t, 64, L"요일");
    i = current_zone();
    if (i >= 0) { ak_cat(t, 64, L" · "); ak_cat(t, 64, ZONES[i].label); }
    ak_text(&cv, 0, (int)(cy + r) + 74, cv.w, 26, t, 15, 0, AK_MUTED, DT_CENTER);
}

static void paint_zone(void)
{
    const int now = current_zone(), rows = (NZONES + 1) / 2, cw = (cv.w - 44) / 2;
    int rh = (cv.h - BAR - 56) / rows, i;
    if (rh < 24) rh = 24;
    ak_text(&cv, 22, BAR + 8, cv.w - 44, 28, zone_failed ? L"시간대를 바꿀 수 없습니다" : L"시간대를 고르면 바로 적용됩니다", 13, 0,
            zone_failed ? AK_DANGER : AK_MUTED, DT_LEFT);
    for (i = 0; i < NZONES; ++i)
        ak_button_add(&cv, &bs, 18 + (i / rows) * (cw + 8), BAR + 42 + (i % rows) * rh, cw, rh - 6, ZONE_FIRST + i,
                      ZONES[i].label, i == now ? AK_PRIMARY : AK_NORMAL, 13);
}

static void paint_calendar(void)
{
    SYSTEMTIME now;
    WCHAR t[48] = L"";
    int cw = (cv.w - 44) / 7, ch = (cv.h - BAR - 150) / 6, first, days, d, i;
    GetLocalTime(&now);
    ak_cat_u(t, 48, (unsigned)cal_year, 4); ak_cat(t, 48, L"년 "); ak_cat_u(t, 48, (unsigned)cal_month, 1); ak_cat(t, 48, L"월");
    ak_text(&cv, 22, BAR + 12, 200, 34, t, 22, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, cv.w - 168, BAR + 13, 32, 32, CAL_PREV, AK_SYM_LEFT, NULL, AK_NORMAL);
    ak_button_add(&cv, &bs, cv.w - 130, BAR + 13, 72, 32, CAL_TODAY, L"오늘", AK_NORMAL, 13);
    ak_tool(&cv, &bs, cv.w - 52, BAR + 13, 32, 32, CAL_NEXT, AK_SYM_RIGHT, NULL, AK_NORMAL);
    ak_card(&cv, 16, BAR + 58, cv.w - 32, ch * 6 + 46, SHZ_RADIUS_CARD);
    for (i = 0; i < 7; ++i)
        ak_text(&cv, 22 + i * cw, BAR + 66, cw, 24, DAY[i], 12, AK_SEMIBOLD,
                i == 0 ? AK_DANGER : i == 6 ? AK_ACCENT : AK_MUTED, DT_CENTER);
    ak_rect(&cv, 30, BAR + 93, cv.w - 60, 1, 0, AK_LINE);
    first = weekday(cal_year, cal_month, 1);
    days = month_days(cal_year, cal_month);
    for (d = 1; d <= days; ++d) {
        int col = (first + d - 1) % 7, row = (first + d - 1) / 7, x = 22 + col * cw, y = BAR + 98 + row * ch;
        int today = cal_year == now.wYear && cal_month == now.wMonth && d == now.wDay;
        if (today) ak_circle(&cv, x + cw / 2.0f, y + ch / 2.0f, (ch < cw ? ch : cw) / 2.0f - 3, AK_ACCENT);
        t[0] = 0;
        ak_cat_u(t, 48, (unsigned)d, 1);
        ak_text(&cv, x, y, cw, ch, t, 15, today ? AK_BOLD : AK_REGULAR,
                today ? AK_ON_ACCENT : col == 0 ? AK_DANGER : AK_TEXT, DT_CENTER);
    }
}

static void paint_stopwatch(void)
{
    WCHAR t[48], line[96];
    int i, y = BAR + 196;
    span(t, 48, sw_now(), 1);
    ak_text(&cv, 0, BAR + 34, cv.w, 76, t, 62, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    ak_button_add(&cv, &bs, cv.w / 2 - 182, BAR + 130, 116, 42, SW_START, sw_running ? L"일시 정지" : L"시작", AK_PRIMARY, 15);
    ak_button_add(&cv, &bs, cv.w / 2 - 58, BAR + 130, 116, 42, SW_LAP, L"구간 기록", AK_NORMAL, 15);
    ak_button_add(&cv, &bs, cv.w / 2 + 66, BAR + 130, 116, 42, SW_RESET, L"초기화", AK_NORMAL, 15);
    if (lap_n) {
        int rows = (cv.h - y - 20) / 34;
        if (rows > lap_n) rows = lap_n;
        if (rows > 0) ak_card(&cv, 22, y, cv.w - 44, rows * 34 + 8, SHZ_RADIUS_CARD);
        for (i = lap_n - 1, y += 4; i >= 0 && rows > 0; --i, y += 34, --rows) {
            line[0] = 0;
            ak_cat(line, 96, L"구간 ");
            ak_cat_u(line, 96, (unsigned)(i + 1), 1);
            ak_text(&cv, 40, y, 120, 34, line, 14, 0, AK_MUTED, DT_LEFT);
            span(t, 48, laps[i], 1);
            ak_text(&cv, cv.w - 200, y, 160, 34, t, 16, AK_MEDIUM, AK_TEXT, DT_RIGHT);
            if (rows > 1 && i) ak_rect(&cv, 40, y + 33, cv.w - 80, 1, 0, AK_LINE);
        }
    }
}

static void ring(float cx, float cy, float r, float width, float part, uint32_t rgb)
{
    if (part <= 0) return;
    ak_color(&cv, rgb, 1.0f);
    plutovg_canvas_set_line_width(cv.vg, width);
    plutovg_canvas_set_line_cap(cv.vg, PLUTOVG_LINE_CAP_ROUND);
    plutovg_canvas_new_path(cv.vg);
    if (part >= 0.999f) plutovg_canvas_circle(cv.vg, cx, cy, r);
    else plutovg_canvas_arc(cv.vg, cx, cy, r, (float)(-TWO_PI / 4), (float)(-TWO_PI / 4 + part * TWO_PI), 0);
    plutovg_canvas_stroke(cv.vg);
}

static void paint_timer(void)
{
    WCHAR t[48];
    ULONGLONG left = tm_now();
    int size = cv.h - BAR - 190, y;
    float cx = cv.w / 2.0f, cy, r;
    if (size > cv.w - 100) size = cv.w - 100;
    if (size < 150) size = 150;
    r = size / 2.0f - 8;
    cy = BAR + 24 + size / 2.0f;
    ring(cx, cy, r, 11, 1.0f, AK_LINE);
    ring(cx, cy, r, 11, tm_total ? (float)left / (float)tm_total : 0, tm_rang ? AK_DANGER : AK_ACCENT);
    span(t, 48, left + 999, 0);
    ak_text(&cv, 0, (int)cy - 40, cv.w, 64, t, 50, AK_SEMIBOLD, tm_rang ? AK_DANGER : AK_TEXT, DT_CENTER);
    ak_text(&cv, 0, (int)cy + 28, cv.w, 24, tm_rang ? L"시간이 다 되었습니다" : tm_running ? L"남은 시간" : L"타이머", 13, 0,
            tm_rang ? AK_DANGER : AK_MUTED, DT_CENTER);
    y = BAR + 36 + size;
    ak_button_add(&cv, &bs, cv.w / 2 - 186, y, 68, 32, TM_SUB1, L"−1분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w / 2 - 110, y, 68, 32, TM_SEC, L"+10초", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w / 2 - 34, y, 68, 32, TM_ADD1, L"+1분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w / 2 + 42, y, 68, 32, TM_ADD5, L"+5분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w / 2 + 118, y, 68, 32, TM_ADD10, L"+10분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w / 2 - 126, y + 46, 122, 42, TM_START, tm_running ? L"일시 정지" : L"시작", AK_PRIMARY, 15);
    ak_button_add(&cv, &bs, cv.w / 2 + 4, y + 46, 122, 42, TM_RESET, L"다시 설정", AK_NORMAL, 15);
}

static void hm(WCHAR *t, int cap, int hour, int minute)
{
    t[0] = 0;
    ak_cat_u(t, cap, (unsigned)hour, 2);
    ak_cat(t, cap, L":");
    ak_cat_u(t, cap, (unsigned)minute, 2);
}

static void paint_alarm(void)
{
    WCHAR t[16];
    int i, y;
    const int mid = cv.w / 2;
    hm(t, 16, al_hour, al_minute);
    ak_text(&cv, 0, BAR + 14, cv.w, 64, t, 52, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    ak_button_add(&cv, &bs, mid - 178, BAR + 86, 84, 32, AL_HOUR_DOWN, L"−1시간", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, mid - 88, BAR + 86, 84, 32, AL_HOUR_UP, L"+1시간", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, mid + 4, BAR + 86, 84, 32, AL_MINUTE_DOWN, L"−5분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, mid + 94, BAR + 86, 84, 32, AL_MINUTE_UP, L"+5분", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, mid - 70, BAR + 130, 140, 40, AL_ADD, L"알람 추가", AK_PRIMARY, 15);
    ak_text(&cv, 22, BAR + 180, cv.w - 44, 22,
            alarm_failed ? L"알람을 저장할 수 없습니다" : alarm_n ? L"매일 울립니다. 시계를 닫아도 울립니다." : L"알람이 없습니다",
            12, 0, alarm_failed ? AK_DANGER : AK_MUTED, DT_CENTER);
    for (i = 0, y = BAR + 210; i < alarm_n; ++i, y += 46) {
        ak_card(&cv, 22, y, cv.w - 44, 40, 8);
        hm(t, 16, alarms[i].hour, alarms[i].minute);
        ak_text(&cv, 40, y, 120, 40, t, 20, AK_SEMIBOLD, alarms[i].on ? AK_TEXT : AK_MUTED, DT_LEFT);
        ak_button_add(&cv, &bs, cv.w - 178, y + 5, 70, 30, AL_TOGGLE + i, alarms[i].on ? L"켜짐" : L"꺼짐",
                      alarms[i].on ? AK_PRIMARY : AK_NORMAL, 13);
        ak_button_add(&cv, &bs, cv.w - 100, y + 5, 66, 30, AL_DELETE + i, L"삭제", AK_NORMAL, 13);
    }
}

static void paint(void)
{
    static const WCHAR *const names[6] = {L"시계", L"달력", L"스톱워치", L"타이머", L"알람", L"시간대"};
    static const int ids[6] = {TAB_CLOCK, TAB_CALENDAR, TAB_STOPWATCH, TAB_TIMER, TAB_ALARM, TAB_ZONE};
    int tw = cv.w - 40 > 420 ? 420 : cv.w - 40;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_toolbar(&cv, BAR);
    ak_segmented(&cv, &bs, (cv.w - tw) / 2, 11, tw, 36, 6, ids, names, tab);
    if (tab == TAB_CLOCK) paint_clock();
    else if (tab == TAB_CALENDAR) paint_calendar();
    else if (tab == TAB_STOPWATCH) paint_stopwatch();
    else if (tab == TAB_ZONE) paint_zone();
    else if (tab == TAB_ALARM) paint_alarm();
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
    if ((id >= TAB_CLOCK && id <= TAB_TIMER) || id == TAB_ZONE || id == TAB_ALARM) tab = id;
    else if (id == AL_HOUR_DOWN) al_hour = (al_hour + 23) % 24;
    else if (id == AL_HOUR_UP) al_hour = (al_hour + 1) % 24;
    else if (id == AL_MINUTE_DOWN) al_minute = (al_minute + 55) % 60;
    else if (id == AL_MINUTE_UP) al_minute = (al_minute + 5) % 60;
    else if (id == AL_ADD) {
        if (alarm_n < ALARMS) {
            alarms[alarm_n].hour = al_hour;
            alarms[alarm_n].minute = al_minute;
            alarms[alarm_n++].on = 1;
            alarms_save();
        }
    } else if (id >= AL_TOGGLE && id < AL_TOGGLE + alarm_n) {
        alarms[id - AL_TOGGLE].on ^= 1;
        alarms_save();
    } else if (id >= AL_DELETE && id < AL_DELETE + alarm_n) {
        int i;
        for (i = id - AL_DELETE; i + 1 < alarm_n; ++i) alarms[i] = alarms[i + 1];
        --alarm_n;
        alarms_save();
    }
    else if (id >= ZONE_FIRST && id < ZONE_FIRST + NZONES) {
        DYNAMIC_TIME_ZONE_INFORMATION d;
        memset(&d, 0, sizeof d);
        lstrcpynW(d.TimeZoneKeyName, ZONES[id - ZONE_FIRST].key, 128);
        zone_failed = !SetDynamicTimeZoneInformation(&d);
        GetLocalTime(&now);
        cal_year = now.wYear; cal_month = now.wMonth;
    }
    else if (id == SW_START) {
        if (sw_running) { sw_accum = sw_now(); sw_running = 0; }
        else { sw_base = GetTickCount64(); sw_running = 1; }
    } else if (id == SW_LAP) { if (sw_running && lap_n < 64) laps[lap_n++] = sw_now(); }
    else if (id == SW_RESET) { sw_running = 0; sw_accum = 0; lap_n = 0; }
    else if (id == TM_START) {
        if (tm_running) { tm_left = tm_now(); tm_running = 0; tm_end = 0; alarms_save(); }
        else if (tm_left) {
            tm_base = GetTickCount64(); tm_running = 1; tm_rang = 0;
            tm_end = unix_now() + (tm_left + 999) / 1000;
            alarms_save();
        }
    } else if (id == TM_RESET) { tm_running = 0; tm_left = tm_total; tm_rang = 0; tm_end = 0; alarms_save(); }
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
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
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
    alarms_load();
    if (!ak_window(L"ShzClock", L"시계", proc, 460, 560, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
