/* SPDX-License-Identifier: GPL-2.0-only
 * See dock.h. One BuildItems() feeds dock layout, painting, hovering and clicks; one BuildBar() does the same for the
 * menu bar. Flat surfaces only. Original ShizukuOS code; the arrangement (menu bar above, dock below) is a common
 * desktop convention and no third-party artwork is used. */
#include "shzcrt.h"
#include "shell.h"
#include "layout.h"
#include "icons.h"
#include "gfx.h"
#include "popup.h"
#include "winctl.h"
#include "calendar.h"
#include "catalog.h"
#include "shz_text_diag.h"
#include "dock.h"
#include "center.h"

#define CLASS_BAR  L"ShizukuMenuBar"          /* user32 finds the work area by this name and Shell_TrayWnd */
#define CLASS_TIP  L"ShizukuDockTip"
#define BAR_H      ShzPx(28)
#define DOCK_H     ShzPx(TH()->taskbar_height)
#define DOCK_GAP   ShzPx(6)                   /* between the dock and the screen edge */
#define ICON       ShzPx(44)
#define SLOT       ShzPx(54)
#define SIDE       ShzPx(10)
#define SEP_W      ShzPx(13)
#define MAX_ITEMS  40

typedef enum { D_APPS, D_PIN, D_WINDOW, D_SEP } DKIND;
typedef struct { DKIND kind; SHZ_COMMAND cmd; int icon; HWND win; const WCHAR *label; RECT r; } ITEM;

typedef enum { B_LOGO, B_APP, B_FILE, B_GO, B_WINDOW, B_LANG, B_SEARCH, B_CENTER, B_CLOCK, B_COUNT } BKIND;

static HWND g_bar, g_tip;
static ITEM g_item[MAX_ITEMS];
static int g_nitems, g_hover = -1, g_width;
static RECT g_cell[B_COUNT];
static int g_bar_hover = -1;
static HWND g_app;                              /* the window the menu bar speaks for */
static WCHAR g_tip_text[96];

static const struct { SHZ_COMMAND cmd; int icon; } pins[] = {
    { SHZ_CMD_FILES, SHZ_ICON_FOLDER }, { SHZ_CMD_BROWSER, SHZ_ICON_BROWSER }, { SHZ_CMD_TEXT, SHZ_ICON_EDITOR }, { SHZ_CMD_SAPPHIRE, SHZ_ICON_IMAGE },
    { SHZ_CMD_MUZIK, SHZ_ICON_MUSIC }, { SHZ_CMD_MEDIACENTER, SHZ_ICON_MEDIACENTER }, { SHZ_CMD_GAMES, SHZ_ICON_GAME }, { SHZ_CMD_SETTINGS, SHZ_ICON_SETTINGS },
};

int ShzMenuBarHeight(void) { return ShzDockStyle() ? BAR_H : 0; }

static HWND Window(int i) { return i >= 0 && i < g_shell.ntasks ? g_shell.tasks[i].hwnd : NULL; }

static void BuildItems(void)
{
    BOOL claimed[SHZ_MAX_TASKS];
    unsigned p;
    int i, x, extra = 0;
    int room = GetSystemMetrics(SM_CXSCREEN) - 2 * ShzPx(8);
    ZeroMemory(claimed, sizeof claimed);
    g_nitems = 0;
    g_item[g_nitems].kind = D_APPS; g_item[g_nitems].icon = SHZ_ICON_APPS; g_item[g_nitems].win = NULL;
    g_item[g_nitems].label = L"\uBAA8\uB4E0 \uC571"; ++g_nitems;                                     /* 모든 앱 */
    for (p = 0; p < sizeof pins / sizeof pins[0]; ++p) {
        const SHZ_COMMAND_INFO *c = ShzCommandFind(pins[p].cmd);
        ITEM *it = &g_item[g_nitems];
        if (!ShzCommandAvailable(c)) continue;
        it->kind = D_PIN; it->cmd = pins[p].cmd; it->icon = pins[p].icon; it->label = c->name; it->win = NULL;
        for (i = 0; i < g_shell.ntasks; ++i)
            if (!claimed[i] && ShzIconForWindow(Window(i)) == pins[p].icon) {
                claimed[i] = TRUE;                                  /* every window of the program sits under its pin */
                if (!it->win || Window(i) == GetForegroundWindow()) it->win = Window(i);
            }
        ++g_nitems;
    }
    for (i = 0; i < g_shell.ntasks && g_nitems < MAX_ITEMS; ++i) {
        ITEM *it;
        if (claimed[i]) continue;
        if (!extra) {
            if (g_nitems + 2 > MAX_ITEMS || 2 * SIDE + (g_nitems + 1) * SLOT + SEP_W > room) break;
            g_item[g_nitems].kind = D_SEP; g_item[g_nitems].win = NULL; g_item[g_nitems].label = NULL; ++g_nitems;
        } else if (2 * SIDE + g_nitems * SLOT + SEP_W > room) break;     /* the rest stay reachable by Alt+Tab */
        it = &g_item[g_nitems++];
        it->kind = D_WINDOW; it->icon = ShzIconForWindow(Window(i)); it->win = Window(i);
        it->label = g_shell.tasks[i].title[0] ? g_shell.tasks[i].title : L"-";
        ++extra;
    }
    x = SIDE;
    for (i = 0; i < g_nitems; ++i) {
        int w = g_item[i].kind == D_SEP ? SEP_W : SLOT;
        SetRect(&g_item[i].r, x, 0, x + w, DOCK_H);
        x += w;
    }
    g_width = x + SIDE;
}

static int DockHit(int x, int y)
{
    POINT p = { x, y };
    int i;
    for (i = 0; i < g_nitems; ++i) if (g_item[i].kind != D_SEP && PtInRect(&g_item[i].r, p)) return i;
    return -1;
}

static void HideTip(void) { if (g_tip) ShowWindow(g_tip, SW_HIDE); }

static void ShowTip(HWND tray, int i)
{
    SIZE ts = { 0, 0 };
    RECT wr;
    int w, h = ShzPx(28), x, y;
    if (i < 0 || !g_tip || !g_item[i].label || !ShzWcsCopy(g_tip_text, 96, g_item[i].label) || !GetWindowRect(tray, &wr)) {
        HideTip();
        return;
    }
    if (!ShzTextMeasurePxExW(g_tip_text, -1, ShzPx(13), &ts, NULL, NULL)) ts.cx = ShzPx(80);
    w = ts.cx + ShzPx(22);
    if (w > ShzPx(320)) w = ShzPx(320);
    x = wr.left + (g_item[i].r.left + g_item[i].r.right - w) / 2;
    y = wr.top - h - ShzPx(6);
    x = ShzClamp(x, 0, GetSystemMetrics(SM_CXSCREEN) - w);
    SetWindowPos(g_tip, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
    ShzRoundWindow(g_tip, w, h, ShzPx(8));
    ShowWindow(g_tip, SW_SHOWNOACTIVATE);
    InvalidateRect(g_tip, NULL, TRUE);
}

void ShzDockPaint(HWND tray)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, icon, dot;
    const SHZ_THEME *th = TH();
    unsigned gen = (unsigned)ShzThemeGeneration();
    HDC screen = BeginPaint(tray, &ps), dc;
    HWND fg = GetForegroundWindow();
    int i;
    if (!screen) return;
    GetClientRect(tray, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->taskbar_bg_top));
    ShzGfxOutline(dc, &c, ShzPx(18), TC(th->taskbar_gloss_top), 255);
    for (i = 0; i < g_nitems; ++i) {
        const ITEM *it = &g_item[i];
        r = it->r;
        if (it->kind == D_SEP) {
            r.left += SEP_W / 2; r.right = r.left + 1; r.top += ShzPx(12); r.bottom -= ShzPx(12);
            ShzFill(dc, &r, TC(th->taskbar_gloss_top));
            continue;
        }
        icon.left = r.left + (SLOT - ICON) / 2; icon.right = icon.left + ICON;
        icon.top = (c.bottom - ICON) / 2 - ShzPx(2); icon.bottom = icon.top + ICON;
        if (i == g_hover) OffsetRect(&icon, 0, -ShzPx(3));
        ShzDrawIcon(dc, &icon, it->icon, TC(th->border_focus));
        if (it->win) {                                              /* running; the active one gets a longer mark */
            const int wide = it->win == fg ? ShzPx(14) : ShzPx(5);
            dot.left = r.left + (SLOT - wide) / 2; dot.right = dot.left + wide;
            dot.bottom = c.bottom - ShzPx(3); dot.top = dot.bottom - ShzPx(5);
            ShzGfxRound(dc, &dot, ShzPx(2), TC(it->win == fg ? th->border_focus : th->taskbar_status_text),
                        TC(it->win == fg ? th->border_focus : th->taskbar_status_text), 255);
        }
    }
    ShzBackEnd(&back);
    if (EndPaint(tray, &ps)) {
        static unsigned last_gen; static int have_last;
        if (!have_last || last_gen != gen) { have_last = 1; last_gen = gen; printf("SHZ-SHELL UI tray gen=%u\n", gen); }
    }
    ShzMarkPainted(TRUE);
}

void ShzDockClick(HWND tray, int x, int y)
{
    int i = DockHit(x, y);
    ITEM it;
    (void)tray;
    ShzPopupClose();
    ShzCalendarClose();
    HideTip();
    if (i < 0) { ShzStartMenuClose(); return; }
    it = g_item[i];
    if (it.kind == D_APPS) {
        if (!(g_shell.start_open == FALSE && GetTickCount() - g_shell.start_closed_tick < 250)) ShzStartMenuToggle();
        return;
    }
    ShzStartMenuClose();
    if (it.win && IsWindow(it.win)) ShzTaskActivate(it.win);        /* restore, raise, or minimize if already active */
    else if (it.kind == D_PIN) ShzCommandInvoke(it.cmd);
    ShzTasksRefresh();
    ShzTaskbarInvalidate();
}

enum { DK_OPEN = 1, DK_DESKTOP, DK_SETTINGS };
static SHZ_COMMAND g_menu_cmd;

static void DockMenuDone(int id, LPARAM context)
{
    (void)context;
    if (id == DK_OPEN) ShzCommandInvoke(g_menu_cmd);
    else if (id == DK_DESKTOP) ShzShowDesktop();
    else if (id == DK_SETTINGS) ShzCommandInvoke(SHZ_CMD_SETTINGS);
}

void ShzDockContext(HWND tray, int x, int y)
{
    static SHZ_POPUP_ITEM items[4];
    POINT p = { x, y };
    int i = DockHit(x, y), n = 0;
    ShzCalendarClose();
    HideTip();
    ClientToScreen(tray, &p);
    if (i >= 0 && g_item[i].win && IsWindow(g_item[i].win)) { ShzWindowMenu(g_item[i].win, p.x, p.y); return; }
#define ADD(i_, text, pic) (items[n].id = (i_), items[n].label = (text), items[n].icon = (pic), items[n].disabled = FALSE, ++n)
    if (i >= 0 && g_item[i].kind == D_PIN) { g_menu_cmd = g_item[i].cmd; ADD(DK_OPEN, L"\uC5F4\uAE30", g_item[i].icon); ADD(0, NULL, -1); }
    ADD(DK_DESKTOP, L"\uBC14\uD0D5 \uD654\uBA74 \uBCF4\uAE30", SHZ_ICON_COMPUTER);                  /* 바탕 화면 보기 */
    ADD(DK_SETTINGS, L"\uC124\uC815", SHZ_ICON_SETTINGS);                                          /* 설정 */
#undef ADD
    ShzPopupShow(items, n, p.x, p.y, DockMenuDone, 0);
}

void ShzDockMiddle(HWND tray, int x, int y)
{
    int i = DockHit(x, y);
    (void)tray;
    if (i >= 0 && g_item[i].win && IsWindow(g_item[i].win)) PostMessageW(g_item[i].win, WM_CLOSE, 0, 0);
}

void ShzDockHover(HWND tray, int x, int y)
{
    TRACKMOUSEEVENT leave = { sizeof leave, TME_LEAVE, tray, 0 };
    int i = DockHit(x, y);
    if (i != g_hover) {
        g_hover = i;
        InvalidateRect(tray, NULL, FALSE);
        if (ShzPopupIsOpen() || g_shell.start_open) HideTip(); else ShowTip(tray, i);
    }
    TrackMouseEvent(&leave);
}

void ShzDockLeave(HWND tray)
{
    g_hover = -1;
    HideTip();
    InvalidateRect(tray, NULL, FALSE);
}

/* ---------------------------------------------------------------- menu bar */
static void TrackApp(void)
{
    HWND fg = GetForegroundWindow();
    if (fg && ShzIsTaskWnd(fg)) g_app = fg;
    else if (fg == g_shell.desktop) g_app = NULL;
    if (g_app && (!IsWindow(g_app) || IsIconic(g_app) || !IsWindowVisible(g_app))) g_app = NULL;
}

static void AppName(WCHAR out[40])
{
    if (!g_app || GetWindowTextW(g_app, out, 40) <= 0)
        ShzWcsCopy(out, 40, g_app ? L"\uCC3D" : L"\uBC14\uD0D5 \uD654\uBA74");                 /* 창 / 바탕 화면 */
}

static int TextW(const WCHAR *s, int px)
{
    SIZE ts = { 0, 0 };
    return ShzTextMeasurePxExW(s, -1, px, &ts, NULL, NULL) ? ts.cx : (int)ShzWcsLen(s) * px;
}

static void ClockText(WCHAR out[40])
{
    static const WCHAR *days[7] = { L"\uC77C", L"\uC6D4", L"\uD654", L"\uC218", L"\uBAA9", L"\uAE08", L"\uD1A0" };
    SYSTEMTIME st;
    WCHAR num[24], time[8];
    GetLocalTime(&st);
    ShzFormatU64(st.wMonth, out, 40); ShzWcsCat(out, 40, L"\uC6D4 ");                          /* 월 */
    ShzFormatU64(st.wDay, num, 24); ShzWcsCat(out, 40, num); ShzWcsCat(out, 40, L"\uC77C (");  /* 일 */
    ShzWcsCat(out, 40, days[st.wDayOfWeek % 7]); ShzWcsCat(out, 40, L")  ");
    ShzFormatTime(&st, time); ShzWcsCat(out, 40, time);
}

static const WCHAR *const k_menus[3] = { L"\uD30C\uC77C", L"\uC774\uB3D9", L"\uCC3D" };     /* 파일 이동 창 */

static void BuildBar(int width)
{
    WCHAR name[40], clock[40];
    const int px = ShzPx(14), pad = ShzPx(10);
    int x = ShzPx(8), right, w, i;
    AppName(name);
    ClockText(clock);
    SetRect(&g_cell[B_LOGO], x, 0, x + ShzPx(34), BAR_H); x = g_cell[B_LOGO].right;
    w = TextW(name, px) + 2 * pad;
    if (w > ShzPx(260)) w = ShzPx(260);
    SetRect(&g_cell[B_APP], x, 0, x + w, BAR_H); x += w;
    for (i = 0; i < 3; ++i) {
        w = TextW(k_menus[i], px) + 2 * pad;
        SetRect(&g_cell[B_FILE + i], x, 0, x + w, BAR_H); x += w;
    }
    right = width - ShzPx(8);
    w = TextW(clock, px) + 2 * pad;
    SetRect(&g_cell[B_CLOCK], right - w, 0, right, BAR_H); right -= w;
    SetRect(&g_cell[B_CENTER], right - ShzPx(32), 0, right, BAR_H); right -= ShzPx(32);
    SetRect(&g_cell[B_SEARCH], right - ShzPx(32), 0, right, BAR_H); right -= ShzPx(32);
    SetRect(&g_cell[B_LANG], right - ShzPx(32), 0, right, BAR_H);
}

static void PaintBar(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, icon;
    const SHZ_THEME *th = TH();
    HDC screen = BeginPaint(hwnd, &ps), dc;
    WCHAR text[40];
    int i;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    TrackApp();
    BuildBar(c.right);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->taskbar_bg_top));
    r = c; r.top = r.bottom - 1;
    ShzFill(dc, &r, TC(th->taskbar_gloss_top));
    if (g_bar_hover >= 0) {
        r = g_cell[g_bar_hover];
        InflateRect(&r, -ShzPx(1), -ShzPx(3));
        ShzGfxRound(dc, &r, ShzPx(6), TC(th->taskbar_text), TC(th->taskbar_text), 24);
    }
    icon = g_cell[B_LOGO];
    icon.left += ShzPx(9); icon.right = icon.left + ShzPx(16); icon.top = (BAR_H - ShzPx(16)) / 2; icon.bottom = icon.top + ShzPx(16);
    ShzDrawIcon(dc, &icon, SHZ_ICON_DROP, TC(th->border_focus));
    SetTextColor(dc, TC(th->taskbar_text));
    AppName(text);
    r = g_cell[B_APP]; r.left += ShzPx(10); r.right -= ShzPx(10);
    ShzDrawTextPx(dc, text, &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS, ShzPx(14));
    for (i = 0; i < 3; ++i) {
        r = g_cell[B_FILE + i];
        ShzDrawTextPx(dc, k_menus[i], &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER, ShzPx(14));
    }
    r = g_cell[B_LANG];
    ShzDrawTextPx(dc, ShzHangulOn() ? L"\uD55C" : L"A", &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER, ShzPx(14));   /* 한 / A */
    icon = g_cell[B_SEARCH];
    icon.left += ShzPx(8); icon.right = icon.left + ShzPx(16); icon.top = (BAR_H - ShzPx(16)) / 2; icon.bottom = icon.top + ShzPx(16);
    ShzDrawIcon(dc, &icon, SHZ_ICON_FIND, TC(th->taskbar_text));
    icon = g_cell[B_CENTER];
    icon.left += ShzPx(8); icon.right = icon.left + ShzPx(16); icon.top = (BAR_H - ShzPx(16)) / 2; icon.bottom = icon.top + ShzPx(16);
    ShzDrawIcon(dc, &icon, SHZ_ICON_CONTROLS, TC(th->taskbar_text));
    ClockText(text);
    r = g_cell[B_CLOCK];
    ShzDrawTextPx(dc, text, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER, ShzPx(14));
    if (g_shell.status[0] && GetTickCount() - g_shell.status_tick < 8000) {     /* real transient messages only */
        r = g_cell[B_LANG];
        r.right = r.left - ShzPx(8); r.left = g_cell[B_WINDOW].right + ShzPx(12);
        SetTextColor(dc, TC(th->taskbar_warn_text));
        ShzDrawTextPx(dc, g_shell.status, &r, DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_END_ELLIPSIS, ShzPx(13));
    }
    ShzBackEnd(&back);
    EndPaint(hwnd, &ps);
}

enum { M_APPS = 1, M_SETTINGS, M_FIND, M_RUN, M_EXIT, M_RESTART, M_SHUTDOWN, M_NEW_TEXT, M_FILES, M_COMPUTER, M_DOCUMENTS, M_DRIVE,
       M_CLOSE, M_MINIMIZE, M_ZOOM, M_LEFT, M_RIGHT, M_DESKTOP, M_SWITCH, M_WINDOW0 = 100 };

static HWND g_menu_target;
static HWND g_menu_windows[6];
static WCHAR g_menu_titles[6][64];

static void BarDone(int id, LPARAM context)
{
    (void)context;
    switch (id) {
    case M_APPS: ShzStartMenuToggle(); break;
    case M_SETTINGS: ShzCommandInvoke(SHZ_CMD_SETTINGS); break;
    case M_FIND: ShzCommandInvoke(SHZ_CMD_SEARCH); break;
    case M_RUN: ShzCommandInvoke(SHZ_CMD_RUN); break;
    case M_EXIT: ShzCommandInvoke(SHZ_CMD_EXIT); break;
    case M_RESTART: ShzCommandInvoke(SHZ_CMD_RESTART); break;
    case M_SHUTDOWN: ShzCommandInvoke(SHZ_CMD_SHUTDOWN); break;
    case M_NEW_TEXT: ShzCommandInvoke(SHZ_CMD_TEXT); break;
    case M_FILES: ShzCommandInvoke(SHZ_CMD_FILES); break;
    case M_COMPUTER: ShzFilesOpen(NULL); break;
    case M_DOCUMENTS: ShzCommandInvoke(SHZ_CMD_DOCUMENTS); break;
    case M_DRIVE: ShzFilesOpen(L"C:\\"); break;
    case M_CLOSE: if (IsWindow(g_menu_target)) PostMessageW(g_menu_target, WM_CLOSE, 0, 0); break;
    case M_MINIMIZE: if (IsWindow(g_menu_target)) ShowWindow(g_menu_target, SW_MINIMIZE); break;
    case M_ZOOM: if (IsWindow(g_menu_target)) ShzSnapWindow(g_menu_target, IsZoomed(g_menu_target) ? VK_DOWN : VK_UP); break;
    case M_LEFT: if (IsWindow(g_menu_target)) ShzSnapWindow(g_menu_target, VK_LEFT); break;
    case M_RIGHT: if (IsWindow(g_menu_target)) ShzSnapWindow(g_menu_target, VK_RIGHT); break;
    case M_DESKTOP: ShzShowDesktop(); break;
    default:
        if (id >= M_WINDOW0 && id < M_WINDOW0 + 6 && IsWindow(g_menu_windows[id - M_WINDOW0])) {
            HWND w = g_menu_windows[id - M_WINDOW0];
            if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
            SetForegroundWindow(w);
        }
    }
    ShzTasksRefresh();
    ShzTaskbarInvalidate();
}

static void OpenBarMenu(int which)
{
    SHZ_POPUP_ITEM items[SHZ_POPUP_MAX];
    POINT p;
    int n = 0, i;
#define ADD(i_, text, pic) (items[n].id = (i_), items[n].label = (text), items[n].icon = (pic), items[n].disabled = FALSE, ++n)
#define SEP() (items[n].id = 0, items[n].label = NULL, items[n].icon = -1, items[n].disabled = FALSE, ++n)
    g_menu_target = g_app;
    if (which == B_LOGO) {
        ADD(M_APPS, L"\uBAA8\uB4E0 \uC571", SHZ_ICON_APPS);                               /* 모든 앱 */
        ADD(M_FIND, L"\uD30C\uC77C \uAC80\uC0C9", SHZ_ICON_SEARCH);                       /* 파일 검색 */
        ADD(M_SETTINGS, L"\uC124\uC815", SHZ_ICON_SETTINGS);                              /* 설정 */
        SEP();
        ADD(M_EXIT, ShzStr(IDS_EXIT_SHELL), SHZ_ICON_POWER);
        ADD(M_RESTART, L"\uB2E4\uC2DC \uC2DC\uC791", SHZ_ICON_POWER);                     /* 다시 시작 */
        ADD(M_SHUTDOWN, L"\uCEF4\uD4E8\uD130 \uB044\uAE30", SHZ_ICON_POWER);             /* 컴퓨터 끄기 */
    } else if (which == B_FILE) {
        ADD(M_NEW_TEXT, L"\uC0C8 \uD14D\uC2A4\uD2B8 \uBB38\uC11C", SHZ_ICON_EDITOR);       /* 새 텍스트 문서 */
        ADD(M_FILES, L"\uC0C8 \uD30C\uC77C \uCC3D", SHZ_ICON_FOLDER);                     /* 새 파일 창 */
        ADD(M_RUN, L"\uC2E4\uD589\u2026", SHZ_ICON_RUN);                                  /* 실행… */
        if (g_app) { SEP(); ADD(M_CLOSE, L"\uCC3D \uB2EB\uAE30", -1); }                   /* 창 닫기 */
    } else if (which == B_GO) {
        ADD(M_COMPUTER, ShzStr(IDS_COMPUTER), SHZ_ICON_COMPUTER);
        ADD(M_DOCUMENTS, L"\uBB38\uC11C", SHZ_ICON_DOCUMENT);                             /* 문서 */
        ADD(M_DRIVE, L"C: \uB4DC\uB77C\uC774\uBE0C", SHZ_ICON_DRIVE);                     /* C: 드라이브 */
    } else {                                                                              /* B_APP and B_WINDOW */
        if (g_app) {
            ADD(M_MINIMIZE, L"\uCD5C\uC18C\uD654", -1);                                   /* 최소화 */
            ADD(M_ZOOM, IsZoomed(g_app) ? L"\uC774\uC804 \uD06C\uAE30\uB85C" : L"\uCD5C\uB300\uD654", -1);   /* 이전 크기로 / 최대화 */
            ADD(M_LEFT, L"\uC67C\uCABD\uC5D0 \uB9DE\uCD94\uAE30", -1);                    /* 왼쪽에 맞추기 */
            ADD(M_RIGHT, L"\uC624\uB978\uCABD\uC5D0 \uB9DE\uCD94\uAE30", -1);             /* 오른쪽에 맞추기 */
            ADD(M_CLOSE, L"\uB2EB\uAE30", -1);                                            /* 닫기 */
            SEP();
        }
        ADD(M_DESKTOP, L"\uBC14\uD0D5 \uD654\uBA74 \uBCF4\uAE30", SHZ_ICON_COMPUTER);     /* 바탕 화면 보기 */
        if (which == B_WINDOW && g_shell.ntasks) {
            SEP();
            for (i = 0; i < g_shell.ntasks && i < 6 && n < SHZ_POPUP_MAX; ++i) {
                g_menu_windows[i] = g_shell.tasks[i].hwnd;
                if (!ShzWcsCopy(g_menu_titles[i], 64, g_shell.tasks[i].title) || !g_menu_titles[i][0])
                    ShzWcsCopy(g_menu_titles[i], 64, L"-");
                ADD(M_WINDOW0 + i, g_menu_titles[i], ShzIconForWindow(g_menu_windows[i]));
            }
        }
    }
#undef ADD
#undef SEP
    p.x = g_cell[which].left; p.y = BAR_H + ShzPx(2);
    ClientToScreen(g_bar, &p);
    ShzPopupShow(items, n, p.x, p.y, BarDone, 0);
}

static int BarHit(int x, int y)
{
    POINT p = { x, y };
    int i;
    for (i = 0; i < B_COUNT; ++i) if (PtInRect(&g_cell[i], p)) return i;
    return -1;
}

static void BarClick(int x, int y)
{
    int hit = BarHit(x, y);
    POINT p;
    ShzPopupClose();
    if (hit != B_CLOCK) ShzCalendarClose();
    if (hit != B_CENTER) ShzCenterClose();
    ShzStartMenuClose();
    if (hit < 0) return;
    TrackApp();
    if (hit == B_CLOCK) {
        p.x = g_cell[B_CLOCK].right; p.y = BAR_H + ShzPx(4);
        ClientToScreen(g_bar, &p);
        ShzCalendarToggle(p.x, p.y, TRUE);
    } else if (hit == B_LANG) {
        ShzHangulToggle();
        InvalidateRect(g_bar, NULL, FALSE);
    } else if (hit == B_CENTER) {
        p.x = g_cell[B_CLOCK].right; p.y = BAR_H + ShzPx(6);
        ClientToScreen(g_bar, &p);
        ShzCenterToggle(p.x, p.y);
    } else if (hit == B_SEARCH) ShzStartMenuToggle();
    else OpenBarMenu(hit);
}

static LRESULT CALLBACK BarProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: PaintBar(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: BarClick((short)LOWORD(lp), (short)HIWORD(lp)); return 0;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT leave = { sizeof leave, TME_LEAVE, hwnd, 0 };
        int hit = BarHit((short)LOWORD(lp), (short)HIWORD(lp));
        if (hit != g_bar_hover) { g_bar_hover = hit; InvalidateRect(hwnd, NULL, FALSE); }
        TrackMouseEvent(&leave);
        return 0; }
    case WM_MOUSELEAVE: g_bar_hover = -1; InvalidateRect(hwnd, NULL, FALSE); return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (ShzGlobalKey((UINT)wp)) return 0;
        break;
    case WM_DESTROY:
        if (hwnd == g_bar) g_bar = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK TipProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT c;
        if (!dc) return 0;
        GetClientRect(hwnd, &c);
        ShzFill(dc, &c, TC(TH()->taskbar_bg_top));
        ShzGfxOutline(dc, &c, ShzPx(8), TC(TH()->taskbar_gloss_top), 255);
        InflateRect(&c, -ShzPx(8), 0);
        SetTextColor(dc, TC(TH()->taskbar_text));
        ShzDrawTextPx(dc, g_tip_text, &c, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS, ShzPx(13));
        EndPaint(hwnd, &ps);
        return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_DESTROY:
        if (hwnd == g_tip) g_tip = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL ShzDockRegister(void)
{
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_DBLCLKS; wc.lpfnWndProc = BarProc; wc.hInstance = g_shell.inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW); wc.lpszClassName = CLASS_BAR;
    if (!RegisterClassExW(&wc)) return FALSE;
    wc.style = 0; wc.lpfnWndProc = TipProc; wc.lpszClassName = CLASS_TIP;
    return RegisterClassExW(&wc) != 0;
}

BOOL ShzDockRelayout(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    if (!g_shell.tray || sw <= 0 || sh <= 0) return FALSE;
    if (!g_bar) {
        g_bar = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE, CLASS_BAR, L"", WS_POPUP,
                                0, 0, sw, BAR_H, NULL, NULL, g_shell.inst, NULL);
        if (!g_bar) return FALSE;
        ShowWindow(g_bar, SW_SHOWNOACTIVATE);
    } else SetWindowPos(g_bar, HWND_TOPMOST, 0, 0, sw, BAR_H, SWP_NOACTIVATE);
    if (!g_tip)
        g_tip = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE, CLASS_TIP, L"", WS_POPUP,
                                0, 0, 1, 1, NULL, NULL, g_shell.inst, NULL);
    BuildItems();
    SetWindowPos(g_shell.tray, HWND_TOPMOST, (sw - g_width) / 2, sh - DOCK_H - DOCK_GAP, g_width, DOCK_H, SWP_NOACTIVATE);
    ShzRoundWindow(g_shell.tray, g_width, DOCK_H, ShzPx(18));
    ShzDockInvalidate();
    return TRUE;
}

void ShzDockRemove(void)
{
    HideTip();
    if (g_tip) { DestroyWindow(g_tip); g_tip = NULL; }
    if (g_bar) { DestroyWindow(g_bar); g_bar = NULL; }
    g_hover = g_bar_hover = -1;
    if (g_shell.tray) SetWindowRgn(g_shell.tray, NULL, TRUE);
}

void ShzDockInvalidate(void)
{
    if (g_shell.tray) InvalidateRect(g_shell.tray, NULL, FALSE);
    if (g_bar) InvalidateRect(g_bar, NULL, FALSE);
}

/* Window set changes: rebuild the items and resize the dock only when its width changes. */
void ShzDockTick(void)
{
    RECT wr;
    int old = g_width;
    BuildItems();
    if (g_hover >= g_nitems) g_hover = -1;
    if (g_shell.tray && GetWindowRect(g_shell.tray, &wr) && (g_width != old || wr.right - wr.left != g_width))
        ShzDockRelayout();
    else ShzDockInvalidate();
}
