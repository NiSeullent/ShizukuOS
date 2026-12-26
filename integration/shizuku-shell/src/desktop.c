/*
 * ShizukuOS shell candidate: desktop window with icons.
 *
 * Adapted in role from ReactOS Explorer (pinned commit ce41f2e98e0450ce624c5fc6155fb671af7cc3b5): the desktop
 * window is the one other window besides the tray that IsTaskWnd must exclude (traywnd.cpp IsSpecialHWND,
 * lines 2239-2243, m_DesktopWnd). ReactOS hosts the desktop as an IShellView/DesktopWindow COM object; that
 * shell namespace is NOT implemented. This is a plain Win32 window with icons for the built-in places and the
 * catalogue's installed programs, a context menu and the wallpaper. It is a window on
 * the existing desktop, NOT a separate Win32 desktop object (CreateDesktopW is not used).
 * Shell registration: SetShellWindow (real user32 export, see shell.h) with this caller-owned window.
 * Upstream notices: ReactOS Explorer, LGPL-2.1-or-later, Copyright ReactOS contributors.
 * Derived file is LGPL-2.1-or-later; see ../upstream/reactos/COPYING.LIB.
 */
#include "shzcrt.h"
#include "shell.h"
#include "layout.h"
#include "icons.h"
#include "wallpaper.h"
#include "art.h"
#include "gfx.h"
#include "popup.h"
#include "calendar.h"
#include "center.h"
#include "catalog.h"
#include "winctl.h"
#include "dock.h"
#include "shz_text_diag.h" /* existing genuine Noto pixel measurement declaration */

#define ICON_W ShzPx(TH()->icons_cell_w)         /* theme metrics; paint and hit-test share IconRect */
#define ICON_H ShzPx(TH()->icons_cell_h)
#define MAX_ICONS 16

typedef enum { D_COMPUTER, D_DRIVE, D_COMMAND } DKIND;
typedef struct { DKIND kind; SHZ_COMMAND id; const WCHAR *label; int icon; } DICON;
static DICON g_icons[MAX_ICONS];
static int g_nicons, g_isel = 0, g_ihover = -1;

static void AddIcon(DKIND kind, SHZ_COMMAND id, const WCHAR *label, int icon)
{
    if (g_nicons >= MAX_ICONS) return;
    g_icons[g_nicons].kind = kind; g_icons[g_nicons].id = id; g_icons[g_nicons].label = label;
    g_icons[g_nicons].icon = icon; ++g_nicons;
}

/* The built-in places first, then every program of the one catalogue whose executable really exists. */
static void BuildIcons(void)
{
    static const SHZ_COMMAND commands[] = { SHZ_CMD_DOCUMENTS, SHZ_CMD_BROWSER, SHZ_CMD_TEXT, SHZ_CMD_SAPPHIRE, SHZ_CMD_MUZIK,
                                            SHZ_CMD_GAMES, SHZ_CMD_SEARCH, SHZ_CMD_SETTINGS, SHZ_CMD_RUN };
    unsigned i;
    g_nicons = 0;
    AddIcon(D_COMPUTER, 0, ShzStr(IDS_COMPUTER), SHZ_ICON_COMPUTER);
    AddIcon(D_DRIVE, 0, ShzStr(IDS_FILES), SHZ_ICON_FOLDER);
    for (i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        const SHZ_COMMAND_INFO *c = ShzCommandFind(commands[i]);
        if (ShzCommandAvailable(c)) AddIcon(D_COMMAND, c->id, c->name, c->icon);
    }
    if (g_isel >= g_nicons) g_isel = 0;
    g_ihover = -1;
}

static int IconsPerColumn(void)
{
    int usable = GetSystemMetrics(SM_CYSCREEN) - ShzMenuBarHeight() - ShzPx(TH()->taskbar_height) - ShzPx(16);
    int rows = usable / (ICON_H + ShzPx(4));
    return rows < 1 ? 1 : rows;
}

/* column-major: from the top left corner, or in the dock style from the top right below the menu bar */
static void IconRect(int i, RECT *r)
{
    int margin = ShzPx(10), gap = ShzPx(4), per = IconsPerColumn();
    r->left = margin + (i / per) * (ICON_W + gap);
    if (ShzDockStyle()) r->left = GetSystemMetrics(SM_CXSCREEN) - r->left - ICON_W;
    r->top = ShzMenuBarHeight() + margin + (i % per) * (ICON_H + gap);
    r->right = r->left + ICON_W; r->bottom = r->top + ICON_H;
}

static void IconOpen(int i)
{
    if (i < 0 || i >= g_nicons) return;
    if (g_icons[i].kind == D_COMPUTER) ShzFilesOpen(NULL);
    else if (g_icons[i].kind == D_DRIVE) ShzFilesOpen(L"C:\\");
    else ShzCommandInvoke(g_icons[i].id);
}

static void OnPaint(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, g;
    unsigned gen = (unsigned)ShzThemeGeneration();   /* captured before painting */
    HDC screen = BeginPaint(hwnd, &ps), dc;
    const SHZ_THEME *th = TH();
    int i;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    if (th->wallpaper_mode != SHZ_WP_IMAGE || !ShzWallpaperPaint(dc, &c)) {
        if (th->wallpaper_mode == SHZ_WP_IMAGE && ShzWallpaperStatus()->image_ready) {
            DWORD error = GetLastError();
            if (!error) error = ERROR_INVALID_DATA;
            ShzWallpaperRelease(); /* draw failure clears image capability; fallback erases any partial image */
            ShzSetStatus(IDS_THEME_REFUSED, error); /* actual draw failure stays visible in the existing tray error */
            printf("SHZ-SHELL WALLPAPER paint-failed gen=%u win32=0x%x fallback=gradient\n", gen, (unsigned)error);
        }
        if (th->wallpaper_mode == SHZ_WP_SOLID) ShzFill(dc, &c, TC(th->wallpaper_color));
        else if (!ShzArtPaint(dc, &c, TC(th->background_desktop_top), TC(th->background_desktop_bottom)))
            ShzFillGradientV(dc, &c, TC(th->background_desktop_top), TC(th->background_desktop_bottom));
    }
    for (i = 0; i < g_nicons; ++i) {
        int size = ShzPx(th->icons_size), x;
        COLORREF accent = TC(g_icons[i].icon == SHZ_ICON_COMPUTER ? th->icons_glyph_computer :
                             g_icons[i].icon == SHZ_ICON_RUN ? th->icons_glyph_run : th->icons_glyph_files);
        IconRect(i, &r);
        if (i == g_isel || i == g_ihover) {
            ShzGfxRound(dc, &r, ShzPx(th->window_corner_radius), RGB(255, 255, 255), RGB(255, 255, 255),
                        i == g_isel ? 58 : 30);
            if (i == g_isel) ShzGfxOutline(dc, &r, ShzPx(th->window_corner_radius), RGB(255, 255, 255), 90);
        }
        x = (ICON_W - size) / 2;
        g.left = r.left + x; g.right = g.left + size; g.top = r.top + ShzPx(10); g.bottom = g.top + size;
        if (g_icons[i].icon != SHZ_ICON_COMPUTER && g_icons[i].icon != SHZ_ICON_FOLDER) accent = TC(th->border_focus);
        ShzDrawIcon(dc, &g, g_icons[i].icon, accent);
        r.top = g.bottom + ShzPx(th->icons_label_gap); r.bottom -= ShzPx(2); r.left += ShzPx(2); r.right -= ShzPx(2);
        {   /* a one-pixel dark offset keeps the label readable on light parts of the wallpaper */
            RECT shadow = r;
            OffsetRect(&shadow, 1, 1);
            SetTextColor(dc, RGB(8, 14, 26));
            ShzDrawText(dc, g_icons[i].label, &shadow, DT_CENTER|DT_WORDBREAK|DT_NOPREFIX);
        }
        SetTextColor(dc, TC(th->background_desktop_text));
        ShzDrawText(dc, g_icons[i].label, &r, DT_CENTER|DT_WORDBREAK|DT_NOPREFIX);
    }
    ShzBackEnd(&back);
    if (EndPaint(hwnd, &ps)) {
        static unsigned last_gen; static int have_last;   /* suppress identical idle repaints */
        if (!have_last || last_gen != gen) { have_last = 1; last_gen = gen; printf("SHZ-SHELL UI desktop gen=%u\n", gen); }
    }
    ShzMarkPainted(FALSE);
}

static int HitIcon(int x, int y)
{
    int i; RECT r; POINT p; p.x = x; p.y = y;
    for (i = 0; i < g_nicons; ++i) {
        IconRect(i, &r);
        InflateRect(&r, -ShzPx(8), -ShzPx(2));
        if (PtInRect(&r, p)) return i;
    }
    return -1;
}

enum { DM_OPEN = 1, DM_REFRESH, DM_NEW_TEXT, DM_SEARCH, DM_SHOW, DM_PERSONALIZE };

static void Refresh(void)
{
    BuildIcons();
    ShzTasksRefresh();
    ShzTaskbarInvalidate();
    InvalidateRect(g_shell.desktop, NULL, FALSE);
}

static void MenuDone(int id, LPARAM context)
{
    switch (id) {
    case DM_OPEN: IconOpen((int)context); break;
    case DM_REFRESH: Refresh(); break;
    case DM_NEW_TEXT: ShzCommandInvoke(SHZ_CMD_TEXT); break;
    case DM_SEARCH: ShzCommandInvoke(SHZ_CMD_SEARCH); break;
    case DM_SHOW: ShzShowDesktop(); break;
    case DM_PERSONALIZE: ShzCommandInvoke(SHZ_CMD_SETTINGS); break;
    }
}

static void ContextMenu(HWND hwnd, int x, int y, int icon)
{
    SHZ_POPUP_ITEM items[8];
    POINT p = { x, y };
    int n = 0;
#define ITEM(i, text, pic) (items[n].id = (i), items[n].label = (text), items[n].icon = (pic), items[n].disabled = FALSE, ++n)
    if (icon >= 0) { ITEM(DM_OPEN, L"\uC5F4\uAE30", g_icons[icon].icon); ITEM(0, NULL, -1); }          /* 열기 */
    ITEM(DM_REFRESH, L"\uC0C8\uB85C \uACE0\uCE68", SHZ_ICON_REFRESH);                                /* 새로 고침 */
    ITEM(DM_NEW_TEXT, L"\uC0C8 \uD14D\uC2A4\uD2B8 \uBB38\uC11C", SHZ_ICON_EDITOR);                  /* 새 텍스트 문서 */
    ITEM(DM_SEARCH, L"\uAC80\uC0C9", SHZ_ICON_SEARCH);                                              /* 검색 */
    ITEM(0, NULL, -1);
    ITEM(DM_SHOW, L"\uCC3D \uBAA8\uB450 \uCD5C\uC18C\uD654", SHZ_ICON_WINDOW);                      /* 창 모두 최소화 */
    ITEM(DM_PERSONALIZE, L"\uAC1C\uC778 \uC124\uC815", SHZ_ICON_THEME);                             /* 개인 설정 */
#undef ITEM
    ClientToScreen(hwnd, &p);
    ShzPopupShow(items, n, p.x, p.y, MenuDone, (LPARAM)icon);
}

static void DismissFlyouts(void)
{
    ShzStartMenuClose();
    ShzPopupClose();
    ShzCalendarClose();
    ShzCenterClose();
}

static LRESULT CALLBACK DesktopProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    int i, per;
    switch (msg) {
    case WM_WINDOWPOSCHANGING: {        /* keep the desktop at the bottom of the z-order whatever the request */
        WINDOWPOS *wpos = (WINDOWPOS *)lp;
        wpos->hwndInsertAfter = HWND_BOTTOM;
        wpos->flags &= ~SWP_NOZORDER;
        wpos->flags |= SWP_NOACTIVATE;
        return 0; }
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;   /* clicking the desktop must not raise/activate it */
    case WM_PAINT: OnPaint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT leave = { sizeof leave, TME_LEAVE, hwnd, 0 };
        i = HitIcon((short)LOWORD(lp), (short)HIWORD(lp));
        if (i != g_ihover) { g_ihover = i; InvalidateRect(hwnd, NULL, FALSE); }
        TrackMouseEvent(&leave);
        return 0; }
    case WM_MOUSELEAVE:
        if (g_ihover != -1) { g_ihover = -1; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    case WM_LBUTTONDOWN:
        DismissFlyouts();
        SetFocus(hwnd);
        i = HitIcon((short)LOWORD(lp), (short)HIWORD(lp));
        if (i != g_isel) { g_isel = i; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    case WM_LBUTTONDBLCLK:
        i = HitIcon((short)LOWORD(lp), (short)HIWORD(lp));
        if (i >= 0) IconOpen(i);
        return 0;
    case WM_RBUTTONDOWN:
        DismissFlyouts();
        i = HitIcon((short)LOWORD(lp), (short)HIWORD(lp));
        if (i != g_isel) { g_isel = i; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    case WM_RBUTTONUP:
        ContextMenu(hwnd, (short)LOWORD(lp), (short)HIWORD(lp), HitIcon((short)LOWORD(lp), (short)HIWORD(lp)));
        return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (ShzGlobalKey((UINT)wp)) return 0;
        per = IconsPerColumn();
        if (wp == VK_DOWN) g_isel = g_isel < 0 ? 0 : (g_isel + 1) % g_nicons;
        else if (wp == VK_UP) g_isel = g_isel < 0 ? 0 : (g_isel + g_nicons - 1) % g_nicons;
        else if (wp == (ShzDockStyle() ? VK_LEFT : VK_RIGHT)) { if (g_isel >= 0 && g_isel + per < g_nicons) g_isel += per; }
        else if (wp == (ShzDockStyle() ? VK_RIGHT : VK_LEFT)) { if (g_isel >= per) g_isel -= per; }
        else if (wp == VK_RETURN) { IconOpen(g_isel); return 0; }
        else if (wp == VK_F5) { Refresh(); return 0; }
        else if (wp == VK_APPS && g_isel >= 0) {
            RECT r; IconRect(g_isel, &r);
            ContextMenu(hwnd, (r.left + r.right) / 2, (r.top + r.bottom) / 2, g_isel);
            return 0;
        }
        else break;
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        ShzArtRelease();
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void ShzDesktopRelayout(void)
{
    if (g_shell.desktop) {
        BuildIcons();
        InvalidateRect(g_shell.desktop, NULL, FALSE);   /* icon geometry/colours are read at paint and hit-test */
    }
}

BOOL ShzDesktopCreate(void)
{
    WNDCLASSEXW wc;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    BuildIcons();
    wc.cbSize = sizeof wc; wc.style = CS_DBLCLKS; wc.lpfnWndProc = DesktopProc; wc.cbClsExtra = wc.cbWndExtra = 0;
    wc.hInstance = g_shell.inst; wc.hIcon = NULL; wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL; wc.lpszMenuName = NULL; wc.lpszClassName = SHZ_CLASS_DESKTOP; wc.hIconSm = NULL;
    if (!RegisterClassExW(&wc)) { ShzSetStatus(IDS_ERR_CLASS, GetLastError()); return FALSE; }
    g_shell.desktop = CreateWindowExW(WS_EX_TOOLWINDOW, SHZ_CLASS_DESKTOP, ShzStr(IDS_DESKTOP), WS_POPUP,
                                      0, 0, sw, sh, NULL, NULL, g_shell.inst, NULL);
    if (!g_shell.desktop) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return FALSE; }
    /* Register the caller-owned top-level window as THE shell window (user32 SetShellWindow, backend-defined
     * scope; one shell only: a refusal, e.g. because a shell window already exists, is reported, not hidden).
     * The backend clears the registration when the window is destroyed. */
    SetLastError(0);
    if (!SetShellWindow(g_shell.desktop)) {
        DWORD err = GetLastError();
        DestroyWindow(g_shell.desktop);
        g_shell.desktop = NULL;
        ShzSetStatus(IDS_ERR_SHELL, err ? err : ERROR_ACCESS_DENIED);   /* ERROR_ACCESS_DENIED only if the API set no error */
        return FALSE;
    }
    g_shell.shell_registered = TRUE;
    ShowWindow(g_shell.desktop, SW_SHOWNOACTIVATE);
    SetWindowPos(g_shell.desktop, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    /* Keyboard: ask for focus on the desktop WITHOUT raising or activating it (no SetForegroundWindow/SetActiveWindow).
     * Whether this takes effect in a guest is unverified; the result is only recorded in the REGISTERED marker. */
    SetFocus(g_shell.desktop);
    g_shell.focus_on_desktop = (GetFocus() == g_shell.desktop);
    ShzMarkRegistered();
    UpdateWindow(g_shell.desktop);
    return TRUE;
}
