/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 리버시: you play black, the computer (alpha-beta search with positional weights) plays white. */
#include "appkit.h"

#define CELL 56
#define BX 16
#define BY 60

static ak_canvas cv;
static ak_buttons bs;
static char board[64];                                     /* 0 empty, 1 black, 2 white */
static int turn = 1, level = 4, finished, last_move = -1;
static WCHAR message[96];

static const int weight[64] = {
    120, -20, 20,  5,  5, 20, -20, 120,
    -20, -40, -5, -5, -5, -5, -40, -20,
     20,  -5, 15,  3,  3, 15,  -5,  20,
      5,  -5,  3,  3,  3,  3,  -5,   5,
      5,  -5,  3,  3,  3,  3,  -5,   5,
     20,  -5, 15,  3,  3, 15,  -5,  20,
    -20, -40, -5, -5, -5, -5, -40, -20,
    120, -20, 20,  5,  5, 20, -20, 120};

/* Discs flipped when side plays at pos; with apply they are turned over and the disc placed. */
static int play(char *b, int pos, int side, int apply)
{
    int total = 0, dr, dc, other = 3 - side;
    if (b[pos]) return 0;
    for (dr = -1; dr <= 1; ++dr)
        for (dc = -1; dc <= 1; ++dc) {
            int r = pos / 8 + dr, c = pos % 8 + dc, n = 0;
            if (!dr && !dc) continue;
            while (r >= 0 && r < 8 && c >= 0 && c < 8 && b[r * 8 + c] == other) { r += dr; c += dc; ++n; }
            if (!n || r < 0 || r >= 8 || c < 0 || c >= 8 || b[r * 8 + c] != side) continue;
            total += n;
            if (apply)
                while (n) { r -= dr; c -= dc; b[r * 8 + c] = (char)side; --n; }
        }
    if (total && apply) b[pos] = (char)side;
    return total;
}

static int moves(char *b, int side)
{
    int i, n = 0;
    for (i = 0; i < 64; ++i)
        if (play(b, i, side, 0)) ++n;
    return n;
}

static void count(const char *b, int *black, int *white)
{
    int i;
    *black = *white = 0;
    for (i = 0; i < 64; ++i) { if (b[i] == 1) ++*black; if (b[i] == 2) ++*white; }
}

static int score_for(char *b, int side)
{
    int i, s = 0;
    for (i = 0; i < 64; ++i)
        if (b[i]) s += b[i] == side ? weight[i] : -weight[i];
    return s + 8 * (moves(b, side) - moves(b, 3 - side));
}

static int search(char *b, int side, int depth, int alpha, int beta, int passed)
{
    int i, any = 0;
    if (!depth) return score_for(b, side);
    for (i = 0; i < 64; ++i) {
        char copy[64];
        int v;
        if (!play(b, i, side, 0)) continue;
        any = 1;
        CopyMemory(copy, b, 64);
        play(copy, i, side, 1);
        v = -search(copy, 3 - side, depth - 1, -beta, -alpha, 0);
        if (v > alpha) alpha = v;
        if (alpha >= beta) return alpha;
    }
    if (!any) {
        if (passed) {                                      /* game over: the disc count decides */
            int bl, wh;
            count(b, &bl, &wh);
            return 10000 * ((side == 1 ? bl - wh : wh - bl));
        }
        return -search(b, 3 - side, depth - 1, -beta, -alpha, 1);
    }
    return alpha;
}

static void computer_move(void)
{
    int i, best = -1, best_v = -2000000000;
    for (i = 0; i < 64; ++i) {
        char copy[64];
        int v;
        if (!play(board, i, 2, 0)) continue;
        CopyMemory(copy, board, 64);
        play(copy, i, 2, 1);
        v = -search(copy, 1, level - 1, -2000000000, -best_v, 0);
        if (v > best_v) { best_v = v; best = i; }
    }
    if (best >= 0) { play(board, best, 2, 1); last_move = best; }
}

static void after_turn(HWND w)
{
    int bl, wh;
    message[0] = 0;
    if (!moves(board, turn)) {
        if (!moves(board, 3 - turn)) finished = 1;
        else {
            ak_copy(message, 96, turn == 1 ? L"둘 곳이 없어 차례를 넘깁니다" : L"컴퓨터가 차례를 넘겼습니다");
            turn = 3 - turn;
        }
    }
    if (finished) {
        count(board, &bl, &wh);
        ak_copy(message, 96, bl > wh ? L"이겼습니다!" : bl < wh ? L"컴퓨터가 이겼습니다" : L"비겼습니다");
    } else if (turn == 2) SetTimer(w, 1, 450, NULL);
    InvalidateRect(w, NULL, FALSE);
}

static void new_game(HWND w)
{
    KillTimer(w, 1);
    ZeroMemory(board, sizeof board);
    board[27] = board[36] = 2;
    board[28] = board[35] = 1;
    turn = 1;
    finished = 0;
    last_move = -1;
    message[0] = 0;
    InvalidateRect(w, NULL, FALSE);
}

static void disc(float cx, float cy, float r, int black)
{
    int x = (int)(cx - r), y = (int)(cy - r), d = (int)(2 * r);
    ak_shadow(&cv, x, y, d, d, d / 2, 7, 3, 120);
    ak_gradient(&cv, x, y, d, d, d / 2, black ? 0x565D6E : 0xFFFFFF, black ? 0x0F1117 : 0xC9CFDB);
    ak_color(&cv, 0xFFFFFF, black ? 0.14f : 0.55f);
    plutovg_canvas_set_line_width(cv.vg, 1.2f);
    plutovg_canvas_new_path(cv.vg);
    plutovg_canvas_circle(cv.vg, cx, cy, r - 1.5f);
    plutovg_canvas_stroke(cv.vg);
}

static void paint(void)
{
    int i, bl, wh;
    WCHAR t[64] = L"";
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    count(board, &bl, &wh);
    ak_card(&cv, 12, 12, 196, 36, SHZ_RADIUS_CARD);
    disc(30, 30, 10, 1);
    ak_cat_u(t, 64, (unsigned)bl, 1);
    ak_text(&cv, 46, 12, 50, 36, t, 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_text(&cv, 66, 12, 40, 36, L"나", 12, 0, AK_MUTED, DT_LEFT);
    disc(116, 30, 10, 0);
    t[0] = 0;
    ak_cat_u(t, 64, (unsigned)wh, 1);
    ak_text(&cv, 132, 12, 50, 36, t, 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_text(&cv, 152, 12, 56, 36, L"컴퓨터", 12, 0, AK_MUTED, DT_LEFT);
    ak_button_add(&cv, &bs, cv.w - 196, 13, 84, 34, 2, level == 2 ? L"쉬움" : level == 4 ? L"보통" : L"어려움", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, cv.w - 104, 13, 92, 34, 1, L"새 게임", AK_PRIMARY, 13);
    ak_shadow(&cv, BX - 8, BY - 4, 8 * CELL + 16, 8 * CELL + 16, SHZ_RADIUS_CARD, 14, 5, ak_dark ? 130 : 70);
    ak_gradient(&cv, BX - 8, BY - 4, 8 * CELL + 16, 8 * CELL + 16, SHZ_RADIUS_CARD, 0x1F7A52, 0x0E5236);
    for (i = 0; i < 64; ++i) {
        int x = BX + (i % 8) * CELL, y = BY + 4 + (i / 8) * CELL;
        float cx = x + CELL / 2.0f, cy = y + CELL / 2.0f;
        ak_rect(&cv, x + 1, y + 1, CELL - 2, CELL - 2, 7, i == last_move ? 0x3FA874 : 0x2A8C60);
        if (board[i]) disc(cx, cy, CELL / 2.0f - 6, board[i] == 1);
        else if (!finished && turn == 1 && play(board, i, 1, 0)) ak_circle(&cv, cx, cy, 6, 0x8FE0B8);
    }
    ak_text(&cv, 16, BY + 8 * CELL + 18, cv.w - 32, 28,
            message[0] ? message : turn == 1 ? L"당신의 차례입니다" : L"컴퓨터가 생각하는 중…", 14,
            finished ? AK_BOLD : AK_REGULAR, finished ? AK_TEXT : AK_MUTED, DT_CENTER);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, x, y;
    switch (m) {
    case WM_CREATE: new_game(w); return 0;
    case WM_TIMER:
        KillTimer(w, 1);
        if (turn == 2 && !finished) { computer_move(); turn = 1; after_turn(w); }
        return 0;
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
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        x = (short)LOWORD(lp) - BX;
        y = (short)HIWORD(lp) - BY - 4;
        if (x >= 0 && y >= 0 && x < 8 * CELL && y < 8 * CELL) {
            int pos = y / CELL * 8 + x / CELL;
            if (turn == 1 && !finished && play(board, pos, 1, 1)) { last_move = pos; turn = 2; after_turn(w); }
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id == 1) new_game(w);
        if (id == 2) { level = level == 2 ? 4 : level == 4 ? 6 : 2; InvalidateRect(w, NULL, FALSE); }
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
    if (!ak_window(L"ShzReversi", L"리버시", proc, 8 * CELL + 2 * BX, BY + 8 * CELL + 56,
                   WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX)) return 1;
    return ak_run();
}
