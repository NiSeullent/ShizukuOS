/* SPDX-License-Identifier: GPL-2.0-only
 * Full screen for fixed-size appkit programs. When a game launcher sets SHZ_GAME_FULLSCREEN=1 (shzgames.h),
 * ak_window opens a screen-filling window instead: the program keeps laying out and hit-testing in its own design size,
 * the canvas renders that at a larger scale (vectors and text stay sharp) and the pointer is mapped back. The program
 * itself needs no change. Included by appkit.h. */
#ifndef APPKIT_GAME_H
#define APPKIT_GAME_H

#define AK_GAME_TIMER 0xAC01u

static struct ak_game_state {
    int on, asked;                  /* asked: 0 not read, 1 yes, -1 no */
    int w, h;                       /* design size */
    int sw, sh;                     /* screen */
    int ox, oy;                     /* where the scaled picture starts */
    float zoom;
    WNDPROC proc;
} ak_game;

static inline int ak_to_px(int v, float z) { return z == 1.0f ? v : (int)(v * z + (v < 0 ? -0.5f : 0.5f)); }

static inline int ak_game_requested(void)
{
    if (!ak_game.asked) {
        WCHAR v[4];
        ak_game.asked = GetEnvironmentVariableW(L"SHZ_GAME_FULLSCREEN", v, 4) == 1 && v[0] == L'1' ? 1 : -1;
    }
    return ak_game.asked > 0;
}

/* A canvas asked to cover the whole screen belongs to the game window: give it the design size and the zoom. */
static inline float ak_game_design_size(int *w, int *h)
{
    if (!ak_game.on || *w != ak_game.sw || *h != ak_game.sh) return 1.0f;
    *w = ak_game.w;
    *h = ak_game.h;
    return ak_game.zoom;
}

/* the picture in the middle, the rest a darker shade of its background */
static inline void ak_game_present(HDC src, const uint32_t *px, int pw, int ph, HDC dst)
{
    uint32_t bg = px[0];
    HBRUSH shade = CreateSolidBrush(RGB((bg >> 16 & 255) * 2 / 5, (bg >> 8 & 255) * 2 / 5, (bg & 255) * 2 / 5));
    RECT r[4];
    int i;
    SetRect(&r[0], 0, 0, ak_game.sw, ak_game.oy);
    SetRect(&r[1], 0, ak_game.oy + ph, ak_game.sw, ak_game.sh);
    SetRect(&r[2], 0, ak_game.oy, ak_game.ox, ak_game.oy + ph);
    SetRect(&r[3], ak_game.ox + pw, ak_game.oy, ak_game.sw, ak_game.oy + ph);
    for (i = 0; i < 4; ++i)
        if (r[i].right > r[i].left && r[i].bottom > r[i].top) FillRect(dst, &r[i], shade);
    DeleteObject(shade);
    BitBlt(dst, ak_game.ox, ak_game.oy, pw, ph, src, 0, 0, SRCCOPY);
}

static inline LRESULT CALLBACK ak_game_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m >= WM_MOUSEMOVE && m <= WM_MBUTTONDBLCLK) {
        int x = (short)LOWORD(lp) - ak_game.ox, y = (short)HIWORD(lp) - ak_game.oy;
        /* floor, so the strip left of or above the picture stays outside it */
        x = x < 0 ? -(int)((-x) / ak_game.zoom) - 1 : (int)(x / ak_game.zoom);
        y = y < 0 ? -(int)((-y) / ak_game.zoom) - 1 : (int)(y / ak_game.zoom);
        lp = MAKELPARAM((WORD)(short)x, (WORD)(short)y);
    } else if (m == WM_TIMER && wp == AK_GAME_TIMER) {
        /* a taskbar or dock raises itself when the window list changes: stay over it while in front */
        /* but not over the snipping tool's "saved" note, which is up for a few seconds */
        if (GetForegroundWindow() == w && !FindWindowW(L"ShzSnipNote", NULL)) SetWindowPos(w, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        return 0;
    } else if (m == WM_ACTIVATE)
        SetWindowPos(w, LOWORD(wp) != WA_INACTIVE ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    return ak_game.proc(w, m, wp, lp);
}

static inline HWND ak_game_window(const WCHAR *cls, const WCHAR *title, WNDPROC proc, int client_w, int client_h)
{
    float zx, zy;
    HWND w;
    ak_game.proc = proc;
    ak_game.w = client_w;
    ak_game.h = client_h;
    ak_game.sw = GetSystemMetrics(SM_CXSCREEN);
    ak_game.sh = GetSystemMetrics(SM_CYSCREEN);
    zx = (float)ak_game.sw / client_w;
    zy = (float)ak_game.sh / client_h;
    ak_game.zoom = zx < zy ? zx : zy;
    ak_game.ox = (ak_game.sw - ak_to_px(client_w, ak_game.zoom)) / 2;
    ak_game.oy = (ak_game.sh - ak_to_px(client_h, ak_game.zoom)) / 2;
    ak_game.on = 1;
    w = CreateWindowExW(WS_EX_TOPMOST, cls, title, WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX, 0, 0, ak_game.sw, ak_game.sh,
                        NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (w) {
        ShowWindow(w, SW_SHOW);
        SetForegroundWindow(w);
        SetFocus(w);
        SetTimer(w, AK_GAME_TIMER, 400, NULL);
        UpdateWindow(w);
    }
    return w;
}
#endif
