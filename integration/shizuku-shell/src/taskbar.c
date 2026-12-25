/*
 * ShizukuOS shell candidate: Shell_TrayWnd taskbar (start button, task buttons, status, clock).
 *
 * Structure adapted from ReactOS Explorer, pinned commit ce41f2e98e0450ce624c5fc6155fb671af7cc3b5:
 *   - base/shell/explorer/traywnd.cpp CTrayWindow::RegLoadSettings, non-themed minimum size (lines 1659-1686):
 *     taskbar height = start button height + 2 * (SM_CYEDGE + SM_CYDLGFRAME).
 *   - traywnd.cpp start button push/pop state (m_StartButton BM_SETSTATE, lines 1957, 1971; 821-824 approximate): here the
 *     button is painted by the tray itself and g_shell.start_open stands in for BST_PUSHED.
 *   - traywnd.cpp work-area reservation (ResizeWorkArea, line 1583, call at 1652): SPI_SETWORKAREA, restored on destroy.
 *   - taskswnd.cpp task button row model (see tasks.c).
 * Upstream notices: PROJECT ReactOS Explorer; LICENSE LGPL-2.1-or-later;
 *   COPYRIGHT Copyright 2006-2007 Thomas Weidenmueller <w3seek@reactos.org> and other ReactOS contributors.
 * Derived file is LGPL-2.1-or-later; see ../upstream/reactos/COPYING.LIB.
 *
 * Taskbar layout: Start, live task buttons with per-window pictograms, status, input language, clock with date,
 * show-desktop edge; one TrayGeometry() feeds paint, hover and click.
 *
 * Visual style: theme gradient with anti-aliased rounded buttons (gfx.c). Button fills are mixed from the taskbar
 * background and text colours so dark and light themes both work. No DWM, theme API or vendor resource.
 */
#include "shzcrt.h"
#include "shell.h"
#include "layout.h"
#include "icons.h"
#include "gfx.h"
#include "popup.h"
#include "winctl.h"
#include "calendar.h"
#include "center.h"
#include "catalog.h"
#include "shz_ime.h"
#include "dock.h"

/* Published theme metrics are scaled consistently for painting, hit testing
 * and work-area reservation. Start | live task windows | status/clock form
 * separate groups, independently inspired by Seelen's visibleGroupedItems
 * and panel edge spacing; no Seelen code is incorporated (AGPL-3.0). */
#define START_W  ShzPx(TH()->buttons_start_width)
#define START_H  ShzPx(TH()->buttons_height)
#define CLOCK_W  ShzPx(TH()->taskbar_clock_width)
#define STATUS_W ShzPx(TH()->taskbar_status_width)
#define OVF_W    ShzPx(TH()->taskbar_overflow_width)
#define BTN_H    ShzPx(TH()->buttons_height)
#define BTN_GAP  ShzPx(TH()->buttons_gap)
#define IME_W    ShzPx(36)
#define PEEK_W   ShzPx(10)
#define RADIUS   ShzPx(TH()->window_corner_radius)

static RECT g_old_workarea;
static BOOL g_workarea_changed;
static int  g_tray_h;
static int  g_hover_hidden;
static HANDLE g_ime;                      /* shared input-language state (shz_ime.h) */

enum { HIT_START = -1, HIT_NONE = -2, HIT_CLOCK = -3, HIT_IME = -4, HIT_PEEK = -5 };
static int g_hover = HIT_NONE;            /* 0..63 = task */

void ShzTaskbarInvalidate(void)
{
    if (ShzDockStyle()) ShzDockTick();
    else if (g_shell.tray) InvalidateRect(g_shell.tray, NULL, FALSE);
}

/* Single geometry source for paint, hover and click: Start | task buttons | [+N] | [status] | A | clock | edge.
 * The status box exists only while a real transient message is visible, and the overflow box only while task
 * buttons really do not fit. */
typedef struct {
    RECT start, area, overflow, status, ime, clock, peek;
    BOOL status_on;
    int task_count;
    HWND task_handles[SHZ_MAX_TASKS]; /* paint snapshot: live table compaction cannot retarget a click */
    SHZ_TASKLAYOUT lay;
} TRAYGEOM;
static TRAYGEOM g_painted_geometry;
static BOOL g_geometry_valid;
static int g_painted_width, g_painted_height;

static BOOL Hangul(void) { return g_ime && WaitForSingleObject(g_ime, 0) == WAIT_OBJECT_0; }

static void ToggleLanguage(void)
{
    if (!g_ime) return;
    if (Hangul()) ResetEvent(g_ime); else SetEvent(g_ime);
    ShzTaskbarInvalidate();
}

static void TaskLayout(int width, int count, SHZ_TASKLAYOUT *out)
{
    SHZ_TASK_ROW row = ShzTaskRow(width, count, ShzUiScale(), BTN_GAP);
    out->btn_w = row.width; out->per_line = row.shown;
    out->rows = row.shown ? 1 : 0; out->hidden = row.hidden;
}

static void TrayGeometry(const RECT *c, TRAYGEOM *g)
{
    int right = c->right, left, i;
    ZeroMemory(g, sizeof *g);
    g->task_count = ShzClamp(g_shell.ntasks, 0, SHZ_MAX_TASKS);
    for (i = 0; i < g->task_count; ++i) g->task_handles[i] = g_shell.tasks[i].hwnd;
    g->peek.left = right - PEEK_W; g->peek.right = right; g->peek.top = c->top; g->peek.bottom = c->bottom;
    right = g->peek.left - ShzPx(2);
    g->clock.left = right - CLOCK_W; g->clock.right = right;
    g->clock.top = c->top; g->clock.bottom = c->bottom;
    right = g->clock.left - ShzPx(2);
    g->ime.left = right - IME_W; g->ime.right = right;
    g->ime.top = (c->bottom - BTN_H) / 2; g->ime.bottom = g->ime.top + BTN_H;
    right = g->ime.left - ShzPx(4);
    g->status_on = g_shell.status[0] && GetTickCount() - g_shell.status_tick < 8000;
    if (g->status_on) {
        g->status.right = right; g->status.left = right - STATUS_W;
        g->status.top = c->top; g->status.bottom = c->bottom;
        right = g->status.left;
    }
    g->start.left = ShzPx(8); g->start.right = g->start.left + START_W;
    g->start.top = (c->bottom - START_H) / 2; g->start.bottom = g->start.top + START_H;
    left = g->start.right + ShzPx(10);
    g->area.left = left; g->area.right = right - ShzPx(6);
    g->area.top = (c->bottom - BTN_H) / 2; g->area.bottom = g->area.top + BTN_H;
    if (g->area.right < g->area.left) g->area.right = g->area.left;
    TaskLayout(g->area.right - g->area.left, g->task_count, &g->lay);
    if (g->lay.hidden > 0) {
        g->overflow = g->area; g->overflow.left = g->area.right - OVF_W;
        if (g->overflow.left < g->area.left) g->overflow.left = g->area.left;
        g->area.right = g->overflow.left;
        TaskLayout(g->area.right - g->area.left, g->task_count, &g->lay);
    }
}

/* Hit tests use what is visibly painted; the next timer paint updates expiry geometry. */
static void TrayInputGeometry(const RECT *c, TRAYGEOM *g)
{
    if (g_geometry_valid && g_painted_width == c->right && g_painted_height == c->bottom) *g = g_painted_geometry;
    else TrayGeometry(c, g);
}

static void TaskRect(const TRAYGEOM *g, int i, RECT *r)
{
    r->left = g->area.left + i * (g->lay.btn_w + BTN_GAP); r->right = r->left + g->lay.btn_w;
    r->top = g->area.top; r->bottom = g->area.bottom;
}

/* Returns HIT_* or 0..n for a task button. */
static int TrayHit(const TRAYGEOM *g, POINT pt)
{
    RECT r; int i;
    if (PtInRect(&g->start, pt)) return HIT_START;
    if (PtInRect(&g->clock, pt)) return HIT_CLOCK;
    if (PtInRect(&g->ime, pt)) return HIT_IME;
    if (PtInRect(&g->peek, pt)) return HIT_PEEK;
    for (i = 0; i < g->lay.per_line && i < g->task_count && i < SHZ_MAX_TASKS; ++i) {
        TaskRect(g, i, &r);
        if (PtInRect(&r, pt)) return i;
    }
    return HIT_NONE;
}

void ShzTaskbarGetStartRect(RECT *rc)
{
    RECT c; TRAYGEOM g;
    GetClientRect(g_shell.tray, &c);
    TrayInputGeometry(&c, &g);
    *rc = g.start;
}

/* A translucent-looking fill: the taskbar background moved "weight" (0..255) towards the text colour. */
static COLORREF Tone(int weight)
{
    const SHZ_THEME *th = TH();
    COLORREF base = TC(th->taskbar_bg_top), ink = TC(th->taskbar_text);
    return ShzTint(base, ink, weight * 100 / 255);
}

static void PaintPill(HDC dc, const RECT *r, int weight)
{
    ShzGfxRound(dc, r, RADIUS, Tone(weight + 8), Tone(weight), 255);
    if (weight >= 30) ShzGfxOutline(dc, r, RADIUS, TC(TH()->taskbar_text), 34);
}

static void PaintTask(HDC dc, RECT r, const WCHAR *text, int icon_kind, BOOL active, BOOL hover, BOOL minimized)
{
    const SHZ_THEME *th = TH();
    RECT icon, mark;
    PaintPill(dc, &r, active ? 46 : hover ? 34 : minimized ? 10 : 20);
    icon = r; icon.left += ShzPx(8); icon.top += (r.bottom - r.top - ShzPx(22)) / 2;
    icon.right = icon.left + ShzPx(22); icon.bottom = icon.top + ShzPx(22);
    ShzDrawIcon(dc, &icon, icon_kind, TC(th->border_focus));
    mark.bottom = r.bottom - ShzPx(2); mark.top = mark.bottom - ShzPx(3);
    mark.left = r.left + (r.right - r.left - ShzPx(active ? 28 : 10)) / 2;
    mark.right = mark.left + ShzPx(active ? 28 : 10);
    if (!minimized) ShzGfxRound(dc, &mark, ShzPx(2), TC(active ? th->border_focus : th->taskbar_text),
                                TC(active ? th->border_focus : th->taskbar_text), active ? 255 : 120);
    r.left += ShzPx(38); r.right -= ShzPx(8);
    SetTextColor(dc, minimized ? Tone(170) : TC(th->taskbar_text));
    ShzDrawText(dc, text, &r, DT_SINGLELINE|DT_VCENTER|DT_LEFT|DT_END_ELLIPSIS|DT_NOPREFIX);
}

static void TwoDigits(WCHAR *out, unsigned v)
{
    out[0] = (WCHAR)(L'0' + v / 10 % 10); out[1] = (WCHAR)(L'0' + v % 10); out[2] = 0;
}

static void PaintClock(HDC dc, const RECT *area)
{
    static const WCHAR *days[7] = { L"\uC77C", L"\uC6D4", L"\uD654", L"\uC218", L"\uBAA9", L"\uAE08", L"\uD1A0" };
    SYSTEMTIME st;
    WCHAR time[8], date[24], part[4];
    RECT r = *area;
    GetLocalTime(&st);
    ShzFormatTime(&st, time);
    TwoDigits(date, st.wMonth); ShzWcsCat(date, 24, L"/");
    TwoDigits(part, st.wDay); ShzWcsCat(date, 24, part);
    ShzWcsCat(date, 24, L" (");
    ShzWcsCat(date, 24, days[st.wDayOfWeek % 7]);
    ShzWcsCat(date, 24, L")");
    if (g_hover == HIT_CLOCK) { RECT h = r; h.top += ShzPx(5); h.bottom -= ShzPx(5); PaintPill(dc, &h, 26); }
    SetTextColor(dc, TC(TH()->taskbar_text));
    if (r.bottom - r.top >= ShzPx(40)) {
        int mid = (r.top + r.bottom) / 2;
        r.bottom = mid + ShzPx(1); r.top = r.bottom - ShzPx(20);
        ShzDrawTextPx(dc, time, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER, ShzPx(15));
        r.top = mid + ShzPx(1); r.bottom = r.top + ShzPx(18);
        SetTextColor(dc, TC(TH()->taskbar_status_text));
        ShzDrawTextPx(dc, date, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER, ShzPx(12));
    } else ShzDrawText(dc, time, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
}

static void OnPaint(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, icon;
    TRAYGEOM g;
    unsigned gen = (unsigned)ShzThemeGeneration();   /* captured before painting */
    HDC screen = BeginPaint(hwnd, &ps), dc;
    HWND fg = GetForegroundWindow();
    int i;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFillGradientV(dc, &c, TC(TH()->taskbar_bg_top), TC(TH()->taskbar_bg_bottom));
    r = c; r.bottom = r.top + 1;                                  /* hairline that separates bar and desktop */
    ShzFill(dc, &r, TC(TH()->taskbar_gloss_top));

    TrayGeometry(&c, &g);
    /* start button */
    PaintPill(dc, &g.start, g_shell.start_open ? 52 : g_hover == HIT_START ? 38 : 24);
    icon = g.start; icon.left += ShzPx(12); icon.top += (g.start.bottom - g.start.top - ShzPx(24)) / 2;
    icon.right = icon.left + ShzPx(24); icon.bottom = icon.top + ShzPx(24);
    ShzDrawIcon(dc, &icon, SHZ_ICON_DROP, TC(TH()->border_focus));
    r = g.start; r.left = icon.right + ShzPx(8);
    SetTextColor(dc, TC(TH()->taskbar_text));
    ShzDrawText(dc, ShzStr(IDS_START), &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);

    g_hover_hidden = g.lay.hidden;
    for (i = 0; i < g.lay.per_line && i < g.task_count && i < SHZ_MAX_TASKS; ++i) {
        TaskRect(&g, i, &r);
        PaintTask(dc, r, g_shell.tasks[i].title[0] ? g_shell.tasks[i].title : L"-",
                  ShzIconForWindow(g.task_handles[i]), g.task_handles[i] == fg, g_hover == i,
                  IsIconic(g.task_handles[i]));
    }
    if (g.lay.hidden > 0) {                             /* visible "+N": buttons that do not fit are not drawn */
        WCHAR n[24] = L"+";
        ShzFormatU64((unsigned long long)g.lay.hidden, n + 1, 22);
        SetTextColor(dc, TC(TH()->taskbar_overflow_text));
        ShzDrawText(dc, n, &g.overflow, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
    }
    if (g.status_on) {                                  /* real transient status only; no idle branding */
        SetTextColor(dc, TC(TH()->taskbar_warn_text));
        ShzDrawText(dc, g_shell.status, &g.status, DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_END_ELLIPSIS | DT_NOPREFIX);
    }
    PaintPill(dc, &g.ime, g_hover == HIT_IME ? 36 : 16);
    SetTextColor(dc, TC(TH()->taskbar_text));
    ShzDrawText(dc, Hangul() ? L"\uD55C" : L"A", &g.ime, DT_SINGLELINE | DT_VCENTER | DT_CENTER);   /* 한 / A */

    PaintClock(dc, &g.clock);
    r = g.peek; r.right = r.left + 1; r.top += ShzPx(8); r.bottom -= ShzPx(8);
    ShzFill(dc, &r, Tone(70));
    if (g_hover == HIT_PEEK) { r = g.peek; r.left += 2; ShzFill(dc, &r, Tone(60)); }
    ShzBackEnd(&back);
    if (EndPaint(hwnd, &ps)) {
        g_painted_geometry = g; g_painted_width = c.right; g_painted_height = c.bottom; g_geometry_valid = TRUE;
        static unsigned last_gen; static int have_last;   /* suppress identical idle repaints (clock ticks) */
        if (!have_last || last_gen != gen) { have_last = 1; last_gen = gen; printf("SHZ-SHELL UI tray gen=%u\n", gen); }
    }
    ShzMarkPainted(TRUE);
}

static void OnClick(HWND hwnd, int x, int y)
{
    RECT c, wr; TRAYGEOM g; POINT pt; int hit;
    pt.x = x; pt.y = y;
    GetClientRect(hwnd, &c);
    TrayInputGeometry(&c, &g);
    hit = TrayHit(&g, pt);
    ShzPopupClose();
    if (hit != HIT_CLOCK) ShzCalendarClose();
    if (hit == HIT_START) {
        /* A click that dismissed the menu by deactivating it must not reopen it at once (ReactOS tracks the
         * same race around the start button, traywnd.cpp ~lines 1950-1975). */
        if (!(g_shell.start_open == FALSE && GetTickCount() - g_shell.start_closed_tick < 250))
            ShzStartMenuToggle();
        return;
    }
    ShzStartMenuClose();
    if (hit == HIT_CLOCK) {
        if (GetWindowRect(hwnd, &wr)) ShzCalendarToggle(wr.left + g.peek.right - ShzPx(6), wr.top - ShzPx(6), FALSE);
    } else if (hit == HIT_IME) ToggleLanguage();
    else if (hit == HIT_PEEK) ShzShowDesktop();
    else if (hit >= 0 && hit < g.task_count && IsWindow(g.task_handles[hit])) {
        ShzTaskActivate(g.task_handles[hit]); ShzTasksRefresh(); ShzTaskbarInvalidate();
    }
}

enum { TB_DESKTOP = 1, TB_FILES, TB_SEARCH, TB_SETTINGS };

static void BarMenuDone(int id, LPARAM context)
{
    (void)context;
    if (id == TB_DESKTOP) ShzShowDesktop();
    else if (id == TB_FILES) ShzCommandInvoke(SHZ_CMD_FILES);
    else if (id == TB_SEARCH) ShzCommandInvoke(SHZ_CMD_SEARCH);
    else if (id == TB_SETTINGS) ShzCommandInvoke(SHZ_CMD_SETTINGS);
}

static void OnContext(HWND hwnd, int x, int y)
{
    static const SHZ_POPUP_ITEM bar[] = {
        { TB_DESKTOP, L"\uBC14\uD0D5 \uD654\uBA74 \uBCF4\uAE30", SHZ_ICON_COMPUTER, FALSE },   /* 바탕 화면 보기 */
        { TB_FILES, L"\uD30C\uC77C \uD0D0\uC0C9\uAE30", SHZ_ICON_FOLDER, FALSE },              /* 파일 탐색기 */
        { TB_SEARCH, L"\uAC80\uC0C9", SHZ_ICON_SEARCH, FALSE },                                /* 검색 */
        { 0, NULL, -1, FALSE },
        { TB_SETTINGS, L"\uC124\uC815", SHZ_ICON_SETTINGS, FALSE },                            /* 설정 */
    };
    RECT c; TRAYGEOM g; POINT pt = { x, y }, screen = { x, y }; int hit;
    GetClientRect(hwnd, &c); TrayInputGeometry(&c, &g);
    hit = TrayHit(&g, pt);
    ShzCalendarClose();
    ShzCenterClose();
    ClientToScreen(hwnd, &screen);
    if (hit >= 0 && hit < g.task_count && IsWindow(g.task_handles[hit])) ShzWindowMenu(g.task_handles[hit], screen.x, screen.y);
    else ShzPopupShow(bar, (int)(sizeof bar / sizeof bar[0]), screen.x, screen.y, BarMenuDone, 0);
}

static void OnHover(HWND hwnd, int x, int y)
{
    RECT c; TRAYGEOM g; POINT pt = { x, y }; int hover;
    TRACKMOUSEEVENT leave = { sizeof leave, TME_LEAVE, hwnd, 0 };
    GetClientRect(hwnd, &c); TrayInputGeometry(&c, &g);
    hover = TrayHit(&g, pt);
    if (hover != g_hover) { g_hover = hover; InvalidateRect(hwnd, NULL, FALSE); }
    TrackMouseEvent(&leave);
}

static LRESULT CALLBACK TrayProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: if (ShzDockStyle()) ShzDockPaint(hwnd); else OnPaint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE:
        if (ShzDockStyle()) ShzDockHover(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        else OnHover(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        return 0;
    case WM_MOUSELEAVE:
        if (ShzDockStyle()) ShzDockLeave(hwnd);
        else { g_hover = HIT_NONE; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        if (ShzDockStyle()) ShzDockClick(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        else OnClick(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        return 0;
    case WM_RBUTTONUP:
        if (ShzDockStyle()) ShzDockContext(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        else OnContext(hwnd, (short)LOWORD(lp), (short)HIWORD(lp));
        return 0;
    case WM_MBUTTONUP: {                                   /* middle click closes that window */
        if (ShzDockStyle()) { ShzDockMiddle(hwnd, (short)LOWORD(lp), (short)HIWORD(lp)); return 0; }
        RECT c; TRAYGEOM g; POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) }; int hit;
        GetClientRect(hwnd, &c); TrayInputGeometry(&c, &g); hit = TrayHit(&g, pt);
        if (hit >= 0 && hit < g.task_count && IsWindow(g.task_handles[hit])) PostMessageW(g.task_handles[hit], WM_CLOSE, 0, 0);
        return 0; }
    case WM_TIMER:
        if (wp == SHZ_TIMER_TASKS) ShzTasksRefresh();
        if (ShzDockStyle()) ShzDockTick();
        else InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (ShzGlobalKey((UINT)wp)) return 0;
        break;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_DESTROY:
        KillTimer(hwnd, SHZ_TIMER_CLOCK);
        KillTimer(hwnd, SHZ_TIMER_TASKS);
        if (g_ime) { CloseHandle(g_ime); g_ime = NULL; }
        ShzDockRemove();
        if (g_shell.tray == hwnd) g_shell.tray = NULL;      /* no dangling handle for ShzSetStatus/cleanup */
        if (g_workarea_changed)
            SystemParametersInfoW(SPI_SETWORKAREA, 0, &g_old_workarea, SPIF_SENDCHANGE);
        PostQuitMessage(0);                    /* the tray owns the shell lifetime, as Explorer's tray does */
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* Theme reload: new height/widths/colours. Same tray window and class; work area re-reserved (the ORIGINAL work area
 * saved at creation is still what WM_DESTROY restores). Position stays at the bottom: top/left/right/autohide
 * requests are retained and reported as unsupported (SHZ_CAP_TASKBAR_EDGE). */
static void Reserve(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    RECT wa, tr;
    wa.left = 0; wa.top = ShzMenuBarHeight(); wa.right = sw; wa.bottom = sh - g_tray_h;
    if (ShzDockStyle() && GetWindowRect(g_shell.tray, &tr)) wa.bottom = tr.top;
    if (SystemParametersInfoW(SPI_SETWORKAREA, 0, &wa, SPIF_SENDCHANGE)) g_workarea_changed = TRUE;
}

void ShzTaskbarRelayout(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    if (!g_shell.tray || sw <= 0 || sh <= 0) return;
    g_geometry_valid = FALSE;
    g_tray_h = ShzPx(TH()->taskbar_height);
    if (ShzDockStyle()) {
        if (!ShzDockRelayout()) ShzSetStatus(IDS_ERR_WINDOW, GetLastError());
    } else {
        ShzDockRemove();
        if (g_tray_h < START_H + 4) g_tray_h = START_H + 4;
        if (!SetWindowPos(g_shell.tray, HWND_TOPMOST, 0, sh - g_tray_h, sw, g_tray_h, SWP_NOACTIVATE))
            ShzSetStatus(IDS_ERR_WINDOW, GetLastError());
    }
    Reserve();
    InvalidateRect(g_shell.tray, NULL, FALSE);
    if (g_shell.desktop) InvalidateRect(g_shell.desktop, NULL, FALSE);
}

/* Where the Start panel hangs: above the Start button, or below the menu bar's logo. */
void ShzStartAnchor(int *x, int *y, BOOL *below)
{
    RECT sr, tr;
    if (ShzDockStyle()) { *x = ShzPx(8); *y = ShzMenuBarHeight() + ShzPx(4); *below = TRUE; return; }
    ShzTaskbarGetStartRect(&sr);
    if (!GetWindowRect(g_shell.tray, &tr)) SetRect(&tr, 0, GetSystemMetrics(SM_CYSCREEN), 0, 0);
    *x = tr.left + sr.left; *y = tr.top - ShzPx(6); *below = FALSE;
}

BOOL ShzTaskbarCreate(void)
{
    WNDCLASSEXW wc;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    BOOL wa_saved;
    if (sw <= 0 || sh <= 0) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return FALSE; }
    if (!ShzDockRegister()) { ShzSetStatus(IDS_ERR_CLASS, GetLastError()); return FALSE; }
    /* RegLoadSettings minimum height (traywnd.cpp 1659-1686) is replaced by the theme's taskbar.height, which the
     * schema bounds to >= buttons.height + 4 (the old formula gave 34 with the system metrics of the default scheme). */
    g_geometry_valid = FALSE;
    g_tray_h = ShzPx(TH()->taskbar_height);
    if (g_tray_h < START_H + 4) g_tray_h = START_H + 4;

    wc.cbSize = sizeof wc; wc.style = CS_DBLCLKS | CS_DROPSHADOW; wc.lpfnWndProc = TrayProc; wc.cbClsExtra = wc.cbWndExtra = 0;
    wc.hInstance = g_shell.inst; wc.hIcon = NULL; wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL; wc.lpszMenuName = NULL; wc.lpszClassName = SHZ_CLASS_TRAY; wc.hIconSm = NULL;
    if (!RegisterClassExW(&wc)) { ShzSetStatus(IDS_ERR_CLASS, GetLastError()); return FALSE; }

    g_shell.tray = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, SHZ_CLASS_TRAY, ShzStr(IDS_TASKBAR),
                                   WS_POPUP | WS_CLIPCHILDREN, 0, sh - g_tray_h, sw, g_tray_h,
                                   NULL, NULL, g_shell.inst, NULL);
    if (!g_shell.tray) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return FALSE; }

    wa_saved = SystemParametersInfoW(SPI_GETWORKAREA, 0, &g_old_workarea, 0);
    if (!SetTimer(g_shell.tray, SHZ_TIMER_CLOCK, 1000, NULL) || !SetTimer(g_shell.tray, SHZ_TIMER_TASKS, 1000, NULL)) {
        DWORD err = GetLastError();
        KillTimer(g_shell.tray, SHZ_TIMER_CLOCK);
        KillTimer(g_shell.tray, SHZ_TIMER_TASKS);
        ShzSetStatus(IDS_ERR_TIMER, err);
        return FALSE;       /* tray window/work area are released by ShzShellCleanup() (main.c) after the message is shown */
    }
    g_shell.timers_ok = TRUE;
    g_ime = CreateEventW(NULL, TRUE, FALSE, SHZ_IME_EVENT_NAME);   /* holds the mode while the shell runs */
    ShowWindow(g_shell.tray, SW_SHOWNOACTIVATE);
    if (ShzDockStyle() && !ShzDockRelayout()) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return FALSE; }
    if (wa_saved) Reserve();
    UpdateWindow(g_shell.tray);
    return TRUE;
}
