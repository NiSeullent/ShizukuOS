/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Mines. Left click opens, right click flags, F2 or the button restarts with a fresh seed.
 * Seed comes from NtShzRandom (shz_random_bytes); if that is refused the tick count is used and the title says so.
 */
#include <windows.h>
#include "appkit.h"
#include "shz_rand.h"
#include "mines_core.h"

#define ID_NEW 1
static mn_game game;
static int seed_kernel, hover = -1;
static HWND wnd;
static ak_canvas cv;
static ak_buttons bs;

static const WCHAR *title(void) { return seed_kernel ? L"지뢰 찾기" : L"지뢰 찾기 (약한 시드)"; }

static void new_game(void)
{
    uint64_t s = 0;
    seed_kernel = shz_random_bytes(&s, sizeof s) != 0 && s;      /* shz_rand.h: 1 = success, 0 = failure */
    if (!seed_kernel) s = ((uint64_t)GetTickCount() << 32) ^ GetTickCount() ^ 0xA5A5A5A5u;
    mn_init(&game, 9, 9, 10, s);
    if (wnd) { SetWindowTextW(wnd, title()); InvalidateRect(wnd, NULL, FALSE); }
}

static void flag(float x, float y)
{
    ak_line(&cv, x - 4, y - 9, x - 4, y + 9, 2.2f, AK_TEXT);
    ak_color(&cv, AK_DANGER, 1.0f);
    plutovg_canvas_new_path(cv.vg);
    plutovg_canvas_move_to(cv.vg, x - 3, y - 9);
    plutovg_canvas_line_to(cv.vg, x + 8, y - 5);
    plutovg_canvas_line_to(cv.vg, x - 3, y);
    plutovg_canvas_close_path(cv.vg);
    plutovg_canvas_fill(cv.vg);
}

static void mine(float x, float y)
{
    int i;
    static const float d[8][2] = {{1, 0}, {.7f, .7f}, {0, 1}, {-.7f, .7f}, {-1, 0}, {-.7f, -.7f}, {0, -1}, {.7f, -.7f}};
    for (i = 0; i < 8; ++i) ak_line(&cv, x, y, x + d[i][0] * 11, y + d[i][1] * 11, 2.2f, 0x23262Fu);
    ak_circle(&cv, x, y, 7.5f, 0x23262Fu);
    ak_circle(&cv, x - 2.5f, y - 2.5f, 2.2f, 0xFFFFFFu);
}

static void paint(void)
{
    static const uint32_t light[9] = {0, 0x1F6FE5, 0x1E8A4A, 0xD93A3F, 0x5B3CC4, 0x9A4B12, 0x0C7C8C, 0x23262F, 0x6B7080};
    static const uint32_t dark[9] = {0, 0x66ADFF, 0x56D486, 0xFF7A7E, 0xB39CFF, 0xF0A562, 0x52D0DE, 0xF2F3F7, 0xA4A9B8};
    int x, y;
    WCHAR t[32] = L"";
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_card(&cv, 14, 14, 96, 40, SHZ_RADIUS_CARD);
    flag(38, 34);
    ak_cat_u(t, 32, (unsigned)(mn_flags_left(&game) < 0 ? 0 : mn_flags_left(&game)), 1);
    ak_text(&cv, 54, 14, 42, 40, t, 19, AK_BOLD, AK_TEXT, DT_RIGHT);
    ak_button_add(&cv, &bs, cv.w - 110, 16, 96, 36, ID_NEW, L"새 게임", AK_PRIMARY, 14);
    ak_text(&cv, 114, 14, cv.w - 228, 40,
            game.state == MN_WON ? L"성공!" : game.state == MN_LOST ? L"지뢰를 밟았습니다" : L"", 14, AK_BOLD,
            game.state == MN_WON ? AK_OK : AK_DANGER, DT_CENTER);
    ak_card(&cv, MN_ORGX - 6, MN_ORGY - 6, game.w * MN_CELL + 12, game.h * MN_CELL + 12, SHZ_RADIUS_CARD);
    for (y = 0; y < game.h; ++y)
        for (x = 0; x < game.w; ++x) {
            uint8_t f = game.f[y][x];
            int open = (f & MN_F_OPEN) != 0, show = open || (game.state == MN_LOST && (f & MN_F_MINE));
            int px = MN_ORGX + x * MN_CELL, py = MN_ORGY + y * MN_CELL;
            float cx = px + MN_CELL / 2.0f, cy = py + MN_CELL / 2.0f;
            if (show) {
                ak_rect(&cv, px + 1, py + 1, MN_CELL - 2, MN_CELL - 2, 7,
                        open && (f & MN_F_MINE) ? 0xFFB3B5u : ak_dark ? 0x26262Cu : 0xEEF0F6u);
                if (f & MN_F_MINE) mine(cx, cy);
                else if (game.n[y][x]) {
                    WCHAR d[2] = {(WCHAR)(L'0' + game.n[y][x]), 0};
                    ak_text(&cv, px, py, MN_CELL, MN_CELL, d, 18, AK_BOLD, (ak_dark ? dark : light)[game.n[y][x]], DT_CENTER);
                }
            } else {
                int hot = hover == y * MN_MAXW + x && game.state == MN_PLAY;
                ak_gradient(&cv, px + 1, py + 1, MN_CELL - 2, MN_CELL - 2, 7,
                            ak_dark ? (hot ? 0x6A6A74u : 0x55555Eu) : (hot ? 0xD5E6FFu : 0xDDE1ECu),
                            ak_dark ? (hot ? 0x55555Eu : 0x43434Bu) : (hot ? 0xBAD6FFu : 0xC6CCDBu));
                if (f & MN_F_FLAG) flag(cx, cy);
            }
        }
    ak_text(&cv, 14, MN_ORGY + game.h * MN_CELL + 14, cv.w - 28, 24, L"왼쪽 클릭: 열기 · 오른쪽 클릭: 깃발 · F2: 새 게임", 12,
            AK_REGULAR, AK_MUTED, DT_CENTER);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int cx, cy, id, x = (short)LOWORD(lp), y = (short)HIWORD(lp);
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        if (!dc) return 0;
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEMOVE:
        id = mn_hit(&game, x, y, &cx, &cy) ? cy * MN_MAXW + cx : -1;
        if (id != hover) { hover = id; InvalidateRect(w, NULL, FALSE); }
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSELEAVE:
        hover = -1;
        ak_mouse(&bs, w, m, lp);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
    case WM_RBUTTONUP:
        id = m == WM_LBUTTONUP ? ak_mouse(&bs, w, m, lp) : 0;
        if (id == ID_NEW) { new_game(); return 0; }
        if (mn_hit(&game, x, y, &cx, &cy)) {
            if (m == WM_LBUTTONUP) mn_open(&game, cx, cy);
            else mn_flag(&game, cx, cy);
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_F2 || ak_key(&bs, w, wp) == ID_NEW) new_game();
        return 0;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    new_game();
    wnd = ak_window(L"SHZ_MINES", title(), proc, MN_ORGX * 2 + 9 * MN_CELL, MN_ORGY + 9 * MN_CELL + 48,
                    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX);
    if (!wnd) return 1;
    return ak_run();
}
