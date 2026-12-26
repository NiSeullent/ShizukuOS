/*
 * ShizukuOS shell candidate: start menu popup (search box, programs, places, session exit; keyboard + mouse).
 *
 * Lifecycle adapted from ReactOS Explorer (pinned commit ce41f2e98e0450ce624c5fc6155fb671af7cc3b5):
 *   - traywnd.cpp CTrayWindow popup positioning relative to the start button (lines ~2947-2990) and the
 *     "menu open <-> start button pushed" coupling (lines 1957-1971). ReactOS uses an IMenuBand/IDeskBand COM
 *     shell namespace menu (CreateStartMenu, lines 2376, 2567); that COM menu is NOT implemented here -- this is
 *     a plain owner-drawn Win32 window. Entries are static (programs) plus a live list of the task table.
 * Upstream notices: ReactOS Explorer, LGPL-2.1-or-later, Copyright ReactOS contributors
 * (traywnd.cpp: Thomas Weidenmueller et al.). Derived file is LGPL-2.1-or-later; see COPYING.LIB.
 */
#include "shzcrt.h"
#include "shell.h"
#include "dock.h"
#include "layout.h"
#include "icons.h"
#include "catalog.h"
#include "search.h"
#include "gfx.h"
#include "popup.h"
#include "calendar.h"
#include "center.h"
#include "shz_text_diag.h"

typedef enum { K_HEADER, K_COMMAND, K_FIND, K_LINE, K_EXIT } KIND;
typedef struct { KIND kind; SHZ_COMMAND id; int column; RECT r; const WCHAR *text; int icon; } ROW;

#define QUERY_CAP 128
#define MAX_ROWS 48
static const SHZ_COMMAND places[] = { SHZ_CMD_FILES, SHZ_CMD_DOCUMENTS, SHZ_CMD_SEARCH, SHZ_CMD_SETTINGS, SHZ_CMD_RUN };
static ROW g_rows[MAX_ROWS];
static int g_nrows, g_sel = -1, g_scroll, g_menu_w, g_menu_h, g_body_top, g_body_end, g_body_extent, g_split;
static WCHAR g_query[QUERY_CAP], g_find_label[QUERY_CAP + 32], g_line_label[QUERY_CAP + 32];
static int g_qlen;
static HWND g_previous;
static unsigned g_menu_epoch;   /* nonzero uint32, incremented per actual open (0 skipped on wrap) */

#define PAD ShzPx(12)
#define ROW_H ShzClamp(ShzPx(TH()->menu_row_height), ShzPx(30), ShzPx(48))
#define HEAD_H ShzPx(28)
#define SEARCH_H ShzPx(40)
#define BAR_H ShzPx(54)

static WCHAR Fold(WCHAR c) { return c >= L'A' && c <= L'Z' ? (WCHAR)(c + 32) : c; }

static BOOL Contains(const WCHAR *hay, const WCHAR *needle)
{
    for (; *hay; ++hay) {
        const WCHAR *a = hay, *b = needle;
        while (*b && Fold(*a) == Fold(*b)) { ++a; ++b; }
        if (!*b) return TRUE;
    }
    return !*needle;
}

static BOOL IsPlace(SHZ_COMMAND id)
{
    unsigned i;
    for (i = 0; i < sizeof places / sizeof places[0]; ++i) if (places[i] == id) return TRUE;
    return FALSE;
}

static ROW *Add(KIND kind, int column, const WCHAR *text, int icon, SHZ_COMMAND id)
{
    ROW *r;
    if (g_nrows >= MAX_ROWS) return NULL;
    r = &g_rows[g_nrows++];
    ZeroMemory(r, sizeof *r);
    r->kind = kind; r->column = column; r->text = text; r->icon = icon; r->id = id;
    return r;
}

static void AddCommand(const SHZ_COMMAND_INFO *c, int column)
{
    Add(K_COMMAND, column, c->name, c->icon, c->id);
}

static BOOL Selectable(int i) { return i >= 0 && i < g_nrows && g_rows[i].kind != K_HEADER; }

/* Rows for the current query, then their rectangles (one geometry source for paint, hit test and window size). */
static void BuildRows(void)
{
    unsigned n;
    int i, ly, ry, width, maxh, two;
    g_nrows = 0;
    g_menu_w = ShzClamp(ShzPx(TH()->start_width), 1, GetSystemMetrics(SM_CXSCREEN) > 8 ? GetSystemMetrics(SM_CXSCREEN) - 8 : 1);
    two = !g_qlen && g_menu_w >= ShzPx(400);
    if (!g_qlen) {
        Add(K_HEADER, 0, ShzStr(IDS_PROGRAMS), -1, 0);
        for (n = 0; n < ShzCommandCount(); ++n) {
            const SHZ_COMMAND_INFO *c = ShzCommandAt(n);
            if (c->id != SHZ_CMD_EXIT && c->id != SHZ_CMD_RESTART && c->id != SHZ_CMD_SHUTDOWN && !IsPlace(c->id) &&
                ShzCommandAvailable(c)) AddCommand(c, 0);
        }
        Add(K_HEADER, two, ShzStr(IDS_SHORTCUTS), -1, 0);
        for (n = 0; n < sizeof places / sizeof places[0]; ++n) {
            const SHZ_COMMAND_INFO *c = ShzCommandFind(places[n]);
            if (c) AddCommand(c, two);
        }
        AddCommand(ShzCommandFind(SHZ_CMD_RESTART), two);
        AddCommand(ShzCommandFind(SHZ_CMD_SHUTDOWN), two);
    } else {
        for (n = 0; n < ShzCommandCount() && g_nrows < MAX_ROWS - 4; ++n) {
            const SHZ_COMMAND_INFO *c = ShzCommandAt(n);
            if (ShzCommandAvailable(c) && (Contains(c->name, g_query) || Contains(c->keywords, g_query))) AddCommand(c, 0);
        }
        ShzWcsCopy(g_find_label, QUERY_CAP + 32, L"\uD30C\uC77C\uC5D0\uC11C \uCC3E\uAE30: ");   /* 파일에서 찾기: */
        ShzWcsCat(g_find_label, QUERY_CAP + 32, g_query);
        Add(K_FIND, 0, g_find_label, SHZ_ICON_SEARCH, 0);
        ShzWcsCopy(g_line_label, QUERY_CAP + 32, L"\uBA85\uB839 \uC2E4\uD589: ");              /* 명령 실행: */
        ShzWcsCat(g_line_label, QUERY_CAP + 32, g_query);
        Add(K_LINE, 0, g_line_label, SHZ_ICON_RUN, 0);
    }
    Add(K_EXIT, 0, ShzStr(IDS_EXIT_SHELL), SHZ_ICON_POWER, SHZ_CMD_EXIT);

    width = g_menu_w;
    g_body_top = PAD + SEARCH_H + ShzPx(6);
    g_split = two ? width * 56 / 100 : width;
    ly = ry = g_body_top;
    for (i = 0; i < g_nrows - 1; ++i) {
        ROW *r = &g_rows[i];
        int *y = two && r->column ? &ry : &ly, h = r->kind == K_HEADER ? HEAD_H : ROW_H;
        r->r.left = two && r->column ? g_split + ShzPx(4) : ShzPx(8);
        r->r.right = two && !r->column ? g_split - ShzPx(4) : width - ShzPx(8);
        r->r.top = *y; r->r.bottom = *y + h;
        *y += h;
    }
    g_body_extent = (ly > ry ? ly : ry) + ShzPx(8);
    maxh = GetSystemMetrics(SM_CYSCREEN) - ShzMenuBarHeight() - ShzPx(TH()->taskbar_height) - ShzPx(24);
    if (maxh < g_body_top + ROW_H + BAR_H) maxh = g_body_top + ROW_H + BAR_H;
    g_menu_h = g_body_extent + BAR_H;
    if (!g_qlen && g_menu_h < ShzPx(420)) g_menu_h = ShzPx(420);      /* stable size while browsing */
    if (g_menu_h > maxh) g_menu_h = maxh;
    g_body_end = g_menu_h - BAR_H;
    g_scroll = ShzClamp(g_scroll, 0, g_body_extent > g_body_end ? g_body_extent - g_body_end : 0);
    for (i = 0; i < g_nrows - 1; ++i) { g_rows[i].r.top -= g_scroll; g_rows[i].r.bottom -= g_scroll; }
    {
        ROW *e = &g_rows[g_nrows - 1];                              /* session exit lives in the bottom bar */
        e->r.right = width - ShzPx(10); e->r.left = e->r.right - ShzPx(150);
        e->r.top = g_body_end + (BAR_H - ShzPx(36)) / 2; e->r.bottom = e->r.top + ShzPx(36);
    }
}

static void SelectFirst(void)
{
    int i;
    for (i = 0; i < g_nrows; ++i) if (Selectable(i)) { g_sel = i; return; }
    g_sel = -1;
}

static void Reveal(void)
{
    if (g_sel < 0 || g_sel >= g_nrows - 1) return;
    if (g_rows[g_sel].r.top < g_body_top) g_scroll -= g_body_top - g_rows[g_sel].r.top;
    else if (g_rows[g_sel].r.bottom > g_body_end) g_scroll += g_rows[g_sel].r.bottom - g_body_end;
    else return;
    BuildRows();
}

/* The window keeps its bottom edge above the taskbar while its height follows the query. */
static void Place(void)
{
    int x, y;
    BOOL below;
    ShzStartAnchor(&x, &y, &below);
    if (x + g_menu_w > GetSystemMetrics(SM_CXSCREEN)) x = GetSystemMetrics(SM_CXSCREEN) - g_menu_w;
    if (x < 0) x = 0;
    if (!below) y -= g_menu_h;
    if (y < 0) y = 0;
    SetWindowPos(g_shell.startmenu, HWND_TOPMOST, x, y, g_menu_w, g_menu_h, SWP_NOACTIVATE);
    ShzRoundWindow(g_shell.startmenu, g_menu_w, g_menu_h, ShzPx(TH()->window_corner_radius) * 3 / 2);
}

static void QueryChanged(void)
{
    g_scroll = 0;
    BuildRows();
    SelectFirst();
    Place();
    InvalidateRect(g_shell.startmenu, NULL, FALSE);
}

static void Activate(int i)
{
    ROW chosen;
    WCHAR query[QUERY_CAP];
    if (!Selectable(i)) return;
    chosen = g_rows[i];
    ShzWcsCopy(query, QUERY_CAP, g_query);
    ShzStartMenuClose();
    if (chosen.kind == K_FIND) ShzSearchOpenQuery(query);
    else if (chosen.kind == K_LINE) ShzRunInput(query);
    else ShzCommandInvoke(chosen.id);
}

static void Step(int dir)
{
    int i = g_sel, n;
    for (n = 0; n < g_nrows; ++n) {
        i += dir;
        if (i < 0) i = g_nrows - 1;
        if (i >= g_nrows) i = 0;
        if (Selectable(i)) { g_sel = i; Reveal(); return; }
    }
}

/* Left/Right: nearest row in the other column. */
static void StepColumn(int dir)
{
    int i, best = -1, distance = 0x7fffffff, cy;
    if (g_qlen || !Selectable(g_sel)) return;
    cy = (g_rows[g_sel].r.top + g_rows[g_sel].r.bottom) / 2;
    for (i = 0; i < g_nrows - 1; ++i) {
        int dy;
        if (!Selectable(i) || g_rows[i].column != (dir > 0)) continue;
        dy = (g_rows[i].r.top + g_rows[i].r.bottom) / 2 - cy;
        if (dy < 0) dy = -dy;
        if (dy < distance) { distance = dy; best = i; }
    }
    if (best >= 0) { g_sel = best; Reveal(); }
}

static void PaintRow(HDC dc, int i)
{
    const SHZ_THEME *th = TH();
    const ROW *row = &g_rows[i];
    RECT r = row->r, icon;
    COLORREF ink;
    if (row->kind == K_HEADER) {
        r.left += ShzPx(10);
        SetTextColor(dc, TC(th->menu_header_text));
        ShzDrawTextPx(dc, row->text, &r, DT_SINGLELINE | DT_VCENTER, ShzPx(13));
        return;
    }
    if (i == g_sel) {
        ShzGfxRound(dc, &r, ShzPx(th->window_corner_radius), TC(th->selection_top), TC(th->selection_bottom), 255);
        ShzGfxOutline(dc, &r, ShzPx(th->window_corner_radius), TC(th->selection_border), 110);
    }
    ink = TC(i == g_sel ? th->selection_text : th->menu_text);
    icon.left = r.left + ShzPx(8); icon.top = r.top + (r.bottom - r.top - ShzPx(26)) / 2;
    icon.right = icon.left + ShzPx(26); icon.bottom = icon.top + ShzPx(26);
    ShzDrawIcon(dc, &icon, row->icon, TC(th->border_focus));
    r.left = icon.right + ShzPx(10); r.right -= ShzPx(8);
    SetTextColor(dc, ink);
    ShzDrawText(dc, row->text, &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
}

static void PaintSearch(HDC dc, int width)
{
    const SHZ_THEME *th = TH();
    RECT box = { PAD, PAD, width - PAD, PAD + SEARCH_H }, icon, text;
    ShzGfxRound(dc, &box, ShzPx(th->window_corner_radius), TC(th->background_input_bg), TC(th->background_input_bg), 255);
    ShzGfxOutline(dc, &box, ShzPx(th->window_corner_radius), TC(th->border_focus), 210);
    icon.left = box.left + ShzPx(12); icon.top = box.top + (SEARCH_H - ShzPx(20)) / 2;
    icon.right = icon.left + ShzPx(20); icon.bottom = icon.top + ShzPx(20);
    ShzDrawIcon(dc, &icon, SHZ_ICON_FIND, TC(th->menu_header_text));
    text = box; text.left = icon.right + ShzPx(10); text.right -= ShzPx(10);
    if (g_qlen) {
        SIZE size;
        SetTextColor(dc, TC(th->background_surface_text));
        ShzDrawText(dc, g_query, &text, DT_SINGLELINE | DT_VCENTER);
        if (ShzTextMeasurePxExW(g_query, g_qlen, ShzScaleMetric(th->typography_size, ShzUiScale()), &size, NULL, NULL)) {
            RECT caret = { text.left + size.cx + 1, box.top + ShzPx(10), text.left + size.cx + ShzPx(2) + 1, box.bottom - ShzPx(10) };
            if (caret.right < text.right) ShzFill(dc, &caret, TC(th->border_focus));
        }
    } else {
        SetTextColor(dc, TC(th->background_surface_dim_text));
        ShzDrawText(dc, L"\uC571, \uC124\uC815, \uD30C\uC77C \uAC80\uC0C9", &text,           /* 앱, 설정, 파일 검색 */
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }
}

static void Marker(HWND hwnd, unsigned gen)
{
    static unsigned l_ep, l_gen; static int l_fg = -1, l_focus = -1, l_sel = -2, l_kind = -1;   /* suppress identical repaints */
    static const char *const names[] = { "other", "files", "documents", "editor", "settings", "search", "run",
                                         "sapphire", "muzik", "games", "exit" };
    int fg = GetForegroundWindow() == hwnd ? 1 : 0, focus = GetFocus() == hwnd ? 1 : 0;
    int kind = !Selectable(g_sel) ? -1 : g_rows[g_sel].kind == K_FIND ? SHZ_CMD_SEARCH :
               g_rows[g_sel].kind == K_LINE ? SHZ_CMD_RUN : (int)g_rows[g_sel].id;
    if (l_ep == g_menu_epoch && l_fg == fg && l_focus == focus && l_sel == g_sel && l_kind == kind && l_gen == gen) return;
    l_ep = g_menu_epoch; l_fg = fg; l_focus = focus; l_sel = g_sel; l_kind = kind; l_gen = gen;
    printf("SHZ-SHELL UI menu epoch=%u open=1 foreground=%d focus=%d sel=%d kind=%s gen=%u\n", g_menu_epoch, fg, focus,
           g_sel, kind > 0 && kind <= SHZ_CMD_EXIT ? names[kind] : names[0], gen);
}

static void OnPaint(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, icon;
    unsigned gen = (unsigned)ShzThemeGeneration();   /* captured before painting */
    HDC screen = BeginPaint(hwnd, &ps), dc;
    const SHZ_THEME *th = TH();
    int i, saved;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFillGradientV(dc, &c, TC(th->start_bg_top), TC(th->start_bg_bottom));
    PaintSearch(dc, c.right);

    saved = SaveDC(dc);
    if (saved) IntersectClipRect(dc, 0, g_body_top, c.right, g_body_end);
    for (i = 0; i < g_nrows - 1; ++i) PaintRow(dc, i);
    if (saved) RestoreDC(dc, saved);

    if (g_body_extent > g_body_end) {                                /* more below: a thin scroll thumb says so */
        const int view = g_body_end - g_body_top, total = g_body_extent - g_body_top;
        const int thumb = ShzClamp((int)((long long)view * view / total), ShzPx(28), view);
        r.right = c.right - ShzPx(2); r.left = r.right - ShzPx(4);
        r.top = g_body_top + (int)((long long)(view - thumb) * g_scroll / (total - view)); r.bottom = r.top + thumb;
        ShzGfxRound(dc, &r, ShzPx(2), TC(th->menu_text), TC(th->menu_text), 80);
    }

    r = c; r.top = g_body_end;                                       /* bottom bar */
    ShzFill(dc, &r, ShzTint(TC(th->start_bg_bottom), TC(th->menu_text), 4));
    r.bottom = r.top + 1; ShzFill(dc, &r, TC(th->menu_separator));
    icon.left = PAD + ShzPx(4); icon.top = g_body_end + (BAR_H - ShzPx(30)) / 2;
    icon.right = icon.left + ShzPx(30); icon.bottom = icon.top + ShzPx(30);
    ShzDrawIcon(dc, &icon, SHZ_ICON_DROP, TC(th->border_focus));
    r.left = icon.right + ShzPx(10); r.right = g_rows[g_nrows - 1].r.left - ShzPx(8);
    r.top = g_body_end; r.bottom = c.bottom;
    SetTextColor(dc, TC(th->menu_text));
    ShzDrawText(dc, L"ShizukuOS", &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    PaintRow(dc, g_nrows - 1);
    ShzGfxOutline(dc, &c, ShzPx(th->window_corner_radius) * 3 / 2, TC(th->start_frame), 255);
    ShzBackEnd(&back);
    if (EndPaint(hwnd, &ps) && g_shell.start_open) Marker(hwnd, gen);
}

static int HitRow(int x, int y)
{
    POINT p = { x, y };
    int i;
    for (i = 0; i < g_nrows; ++i) {
        if (i < g_nrows - 1 && (y < g_body_top || y >= g_body_end)) continue;
        if (Selectable(i) && PtInRect(&g_rows[i].r, p)) return i;
    }
    return -1;
}

static void Type(WCHAR ch)
{
    if (ch == VK_BACK) {
        if (!g_qlen) return;
        --g_qlen;
        if (g_qlen && g_query[g_qlen] >= 0xDC00 && g_query[g_qlen] <= 0xDFFF) --g_qlen;
    } else {
        if (ch < 32 || ch == 127 || (ch == L' ' && !g_qlen) || g_qlen + 1 >= QUERY_CAP) return;
        g_query[g_qlen++] = ch;
    }
    g_query[g_qlen] = 0;
    QueryChanged();
}

static LRESULT CALLBACK MenuProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: OnPaint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: {
        int i = HitRow((short)LOWORD(lp), (short)HIWORD(lp));
        if (i >= 0 && i != g_sel) { g_sel = i; InvalidateRect(hwnd, NULL, FALSE); }
        return 0; }
    case WM_MOUSEWHEEL:
        g_scroll += (short)HIWORD(wp) > 0 ? -ROW_H * 2 : ROW_H * 2;
        BuildRows(); InvalidateRect(hwnd, NULL, FALSE); return 0;
    case WM_LBUTTONUP: Activate(HitRow((short)LOWORD(lp), (short)HIWORD(lp))); return 0;
    case WM_CHAR: if (wp != VK_RETURN && wp != VK_ESCAPE && wp != VK_TAB) Type((WCHAR)wp); return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        switch (wp) {
        case VK_ESCAPE:
            if (g_qlen) { g_qlen = 0; g_query[0] = 0; QueryChanged(); }
            else ShzStartMenuClose();
            return 0;
        case VK_LWIN: case VK_RWIN: ShzStartMenuClose(); return 0;
        case VK_UP: Step(-1); InvalidateRect(hwnd, NULL, FALSE); return 0;
        case VK_DOWN: Step(1); InvalidateRect(hwnd, NULL, FALSE); return 0;
        case VK_TAB: Step(GetKeyState(VK_SHIFT) < 0 ? -1 : 1); InvalidateRect(hwnd, NULL, FALSE); return 0;
        case VK_LEFT: StepColumn(-1); InvalidateRect(hwnd, NULL, FALSE); return 0;
        case VK_RIGHT: StepColumn(1); InvalidateRect(hwnd, NULL, FALSE); return 0;
        case VK_RETURN: Activate(g_sel); return 0;
        }
        break;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE && g_shell.start_open) ShzStartMenuClose();   /* click-away dismiss */
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* Theme reload: the popup size depends on theme metrics, so an open menu is closed (rebuilt at the next toggle) and
 * the hidden window is repainted on show (WM_PAINT always reads the current theme). */
void ShzStartMenuRelayout(void)
{
    ShzStartMenuClose();
    if (g_shell.startmenu) InvalidateRect(g_shell.startmenu, NULL, TRUE);
}

BOOL ShzStartMenuRegister(void)
{
    WNDCLASSEXW wc;
    wc.cbSize = sizeof wc; wc.style = CS_DROPSHADOW; wc.lpfnWndProc = MenuProc; wc.cbClsExtra = wc.cbWndExtra = 0;
    wc.hInstance = g_shell.inst; wc.hIcon = NULL; wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL; wc.lpszMenuName = NULL; wc.lpszClassName = SHZ_CLASS_START; wc.hIconSm = NULL;
    if (!RegisterClassExW(&wc)) { ShzSetStatus(IDS_ERR_CLASS, GetLastError()); return FALSE; }
    return TRUE;
}

void ShzStartMenuClose(void)
{
    if (!g_shell.start_open) return;
    g_shell.start_open = FALSE;
    g_shell.start_closed_tick = GetTickCount();
    ShzHideFlyout(g_shell.startmenu, g_previous);
    ShzTaskbarInvalidate();
}

void ShzStartMenuToggle(void)
{
    if (g_shell.start_open) { ShzStartMenuClose(); return; }
    ShzPopupClose();
    ShzCalendarClose();
    ShzCenterClose();
    g_qlen = 0; g_query[0] = 0; g_scroll = 0;
    BuildRows();
    SelectFirst();
    if (!g_shell.startmenu) {
        g_shell.startmenu = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, SHZ_CLASS_START, ShzStr(IDS_START),
                                            WS_POPUP, 0, 0, g_menu_w, g_menu_h, g_shell.tray, NULL,
                                            g_shell.inst, NULL);
        if (!g_shell.startmenu) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return; }
    }
    Place();
    g_previous = GetForegroundWindow();
    if (++g_menu_epoch == 0) g_menu_epoch = 1;
    g_shell.start_open = TRUE;
    ShowWindow(g_shell.startmenu, SW_SHOW);
    if (!SetForegroundWindow(g_shell.startmenu)) ShzSetStatus(IDS_ERR_FOCUS, GetLastError());
    SetFocus(g_shell.startmenu);
    InvalidateRect(g_shell.startmenu, NULL, TRUE);
    ShzTaskbarInvalidate();
}
