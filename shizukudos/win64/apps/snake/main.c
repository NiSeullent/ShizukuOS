/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 뱀 게임: arrows or WASD steer, space pauses, Enter starts again. */
#include "appkit.h"

#define GW 24
#define GH 18
#define CELL 24
#define TOPBAR 52

static ak_canvas cv;
static int body_x[GW * GH], body_y[GW * GH], len, dx, dy, next_dx, next_dy;
static int food_x, food_y, score, best, over, paused;
static unsigned seed;

static unsigned rnd(void)
{
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed;
}

static int on_snake(int x, int y, int n)
{
    int i;
    for (i = 0; i < n; ++i)
        if (body_x[i] == x && body_y[i] == y) return 1;
    return 0;
}

static void place_food(void)
{
    int free_cells = GW * GH - len, pick, x, y;
    if (free_cells <= 0) { over = 2; return; }
    pick = (int)(rnd() % (unsigned)free_cells);
    for (y = 0; y < GH; ++y)
        for (x = 0; x < GW; ++x)
            if (!on_snake(x, y, len) && pick-- == 0) { food_x = x; food_y = y; return; }
}

static void restart(HWND w)
{
    int i;
    len = 4;
    for (i = 0; i < len; ++i) { body_x[i] = 8 - i; body_y[i] = GH / 2; }
    dx = next_dx = 1;
    dy = next_dy = 0;
    score = 0;
    over = 0;
    paused = 0;
    place_food();
    SetTimer(w, 1, 130, NULL);
    InvalidateRect(w, NULL, FALSE);
}

static void step(HWND w)
{
    int nx, ny, i, eats;
    if (over || paused) return;
    dx = next_dx;
    dy = next_dy;
    nx = body_x[0] + dx;
    ny = body_y[0] + dy;
    eats = nx == food_x && ny == food_y;
    if (nx < 0 || ny < 0 || nx >= GW || ny >= GH || on_snake(nx, ny, eats ? len : len - 1)) {
        over = 1;
        KillTimer(w, 1);
        InvalidateRect(w, NULL, FALSE);
        return;
    }
    if (eats && len < GW * GH) ++len;
    for (i = len - 1; i > 0; --i) { body_x[i] = body_x[i - 1]; body_y[i] = body_y[i - 1]; }
    body_x[0] = nx;
    body_y[0] = ny;
    if (eats) {
        score += 10;
        if (score > best) best = score;
        place_food();
        SetTimer(w, 1, score < 200 ? 130 - score / 4 : 80, NULL);
    }
    InvalidateRect(w, NULL, FALSE);
}

static void paint(void)
{
    WCHAR t[64] = L"점수 ";
    int i;
    ak_clear(&cv, AK_BG);
    ak_cat_u(t, 64, (unsigned)score, 1);
    ak_cat(t, 64, L"    최고 ");
    ak_cat_u(t, 64, (unsigned)best, 1);
    ak_text(&cv, 16, 8, 300, 36, t, 17, 1, AK_TEXT, DT_LEFT);
    ak_text(&cv, cv.w - 320, 8, 304, 36, L"방향키 · 스페이스 일시 정지", 13, 0, AK_MUTED, DT_RIGHT);
    ak_rect(&cv, 12, TOPBAR, GW * CELL + 8, GH * CELL + 8, 10, 0x1F2933);
    ak_circle(&cv, 16 + food_x * CELL + CELL / 2.0f, TOPBAR + 4 + food_y * CELL + CELL / 2.0f, CELL / 2.0f - 4, 0xF25F5C);
    for (i = len - 1; i >= 0; --i)
        ak_rect(&cv, 17 + body_x[i] * CELL, TOPBAR + 5 + body_y[i] * CELL, CELL - 2, CELL - 2, 7, i ? 0x4CC38A : 0x8EE3B5);
    if (over || paused) {
        ak_rect(&cv, cv.w / 2 - 140, TOPBAR + GH * CELL / 2 - 46, 280, 100, 12, AK_SURFACE);
        ak_text(&cv, cv.w / 2 - 140, TOPBAR + GH * CELL / 2 - 36, 280, 40,
                over == 2 ? L"판을 모두 채웠습니다!" : over ? L"게임 끝" : L"준비", 22, 1, AK_TEXT, DT_CENTER);
        ak_text(&cv, cv.w / 2 - 140, TOPBAR + GH * CELL / 2 + 8, 280, 30, over ? L"Enter를 눌러 다시 시작" : L"방향키나 스페이스로 시작",
                14, 0, AK_MUTED, DT_CENTER);
    }
}

static void turn(int x, int y)
{
    if (x == -dx && y == -dy) return;                      /* never straight back into the neck */
    next_dx = x;
    next_dy = y;
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: seed = GetTickCount() | 1; restart(w); paused = 1; return 0;   /* wait for the first key */
    case WM_TIMER: step(w); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_KEYDOWN:
        if (!over && paused && (wp == VK_LEFT || wp == VK_RIGHT || wp == VK_UP || wp == VK_DOWN || wp == 'A' || wp == 'D' ||
                                wp == 'W' || wp == 'S')) { paused = 0; InvalidateRect(w, NULL, FALSE); }
        if (wp == VK_LEFT || wp == 'A') turn(-1, 0);
        else if (wp == VK_RIGHT || wp == 'D') turn(1, 0);
        else if (wp == VK_UP || wp == 'W') turn(0, -1);
        else if (wp == VK_DOWN || wp == 'S') turn(0, 1);
        else if (wp == VK_SPACE && !over) { paused = !paused; InvalidateRect(w, NULL, FALSE); }
        else if (wp == VK_RETURN && over) restart(w);
        return 0;
    case WM_KILLFOCUS:
        if (!over) { paused = 1; InvalidateRect(w, NULL, FALSE); }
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
    if (!ak_window(L"ShzSnake", L"뱀 게임", proc, GW * CELL + 32, GH * CELL + TOPBAR + 20,
                   WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX)) return 1;
    return ak_run();
}
