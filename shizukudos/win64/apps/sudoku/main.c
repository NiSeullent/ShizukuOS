/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 스도쿠: every puzzle is generated on the spot and has exactly one solution (checked by the solver). */
#include "appkit.h"

#define CELL 50
#define BX 16
#define BY 60

static ak_canvas cv;
static ak_buttons bs;
static char solution[81], given[81], grid[81];
static int selected = 40, level = 1, solved;
static unsigned seed;
static ULONGLONG started, finished_after;

static unsigned rnd(void)
{
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed;
}

static int allowed(const char *g, int pos, int v)
{
    int r = pos / 9, c = pos % 9, i;
    for (i = 0; i < 9; ++i)
        if (g[r * 9 + i] == v || g[i * 9 + c] == v || g[(r / 3 * 3 + i / 3) * 9 + c / 3 * 3 + i % 3] == v) return 0;
    return 1;
}

/* Counts solutions up to limit, always expanding the most constrained empty cell. With randomise the first solution
 * found is left in g. */
static int solve(char *g, int limit, int randomise)
{
    int best = -1, best_n = 10, i, v, k, found = 0, order[9];
    for (i = 0; i < 81 && best_n > 1; ++i) {
        int n = 0;
        if (g[i]) continue;
        for (v = 1; v <= 9; ++v) n += allowed(g, i, v);
        if (n < best_n) { best_n = n; best = i; }
    }
    if (best < 0) return 1;
    for (i = 0; i < 9; ++i) order[i] = i + 1;
    if (randomise)
        for (i = 8; i > 0; --i) { k = (int)(rnd() % (unsigned)(i + 1)); v = order[i]; order[i] = order[k]; order[k] = v; }
    for (i = 0; i < 9 && found < limit; ++i) {
        if (!allowed(g, best, order[i])) continue;
        g[best] = (char)order[i];
        found += solve(g, limit - found, randomise);
        if (randomise && found) return found;
        g[best] = 0;
    }
    return found;
}

static void new_puzzle(HWND w)
{
    static const int clues[3] = {42, 34, 28};
    int order[81], i, k, t, left = 81;
    ZeroMemory(solution, sizeof solution);
    solve(solution, 1, 1);
    CopyMemory(given, solution, 81);
    for (i = 0; i < 81; ++i) order[i] = i;
    for (i = 80; i > 0; --i) { k = (int)(rnd() % (unsigned)(i + 1)); t = order[i]; order[i] = order[k]; order[k] = t; }
    for (i = 0; i < 81 && left > clues[level]; ++i) {      /* remove while the answer stays unique */
        char copy[81], keep = given[order[i]];
        given[order[i]] = 0;
        CopyMemory(copy, given, 81);
        if (solve(copy, 2, 0) != 1) given[order[i]] = keep;
        else --left;
    }
    CopyMemory(grid, given, 81);
    solved = 0;
    started = GetTickCount64();
    InvalidateRect(w, NULL, FALSE);
}

static int clashes(int pos)
{
    char v = grid[pos], copy[81];
    if (!v) return 0;
    CopyMemory(copy, grid, 81);
    copy[pos] = 0;
    return !allowed(copy, pos, v);
}

static void enter(HWND w, int v)
{
    int i;
    if (solved || selected < 0 || given[selected]) return;
    grid[selected] = (char)v;
    for (i = 0; i < 81 && grid[i] == solution[i]; ++i) {}
    if (i == 81) { solved = 1; finished_after = GetTickCount64() - started; }
    InvalidateRect(w, NULL, FALSE);
}

static void paint(void)
{
    int i, n;
    WCHAR t[64] = L"";
    ULONGLONG s = (solved ? finished_after : GetTickCount64() - started) / 1000;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_cat_u(t, 64, s / 60, 2);
    ak_cat(t, 64, L":");
    ak_cat_u(t, 64, s % 60, 2);
    ak_text(&cv, 16, 12, 120, 34, t, 20, 1, AK_TEXT, DT_LEFT);
    ak_button_add(&cv, &bs, cv.w - 204, 12, 88, 34, 101, level == 0 ? L"쉬움" : level == 1 ? L"보통" : L"어려움", 0, 14);
    ak_button_add(&cv, &bs, cv.w - 108, 12, 92, 34, 100, L"새 문제", 0, 14);
    ak_rect(&cv, BX, BY, 9 * CELL, 9 * CELL, 0, AK_SURFACE);
    for (i = 0; i < 81; ++i) {
        int x = BX + (i % 9) * CELL, y = BY + (i / 9) * CELL;
        int related = selected >= 0 && (i / 9 == selected / 9 || i % 9 == selected % 9 ||
                                        (i / 27 == selected / 27 && i % 9 / 3 == selected % 9 / 3));
        int same = selected >= 0 && grid[selected] && grid[i] == grid[selected];
        if (i == selected) ak_rect(&cv, x, y, CELL, CELL, 0, 0xCFE0FF);
        else if (same) ak_rect(&cv, x, y, CELL, CELL, 0, 0xDDE9FF);
        else if (related) ak_rect(&cv, x, y, CELL, CELL, 0, 0xF0F4FC);
        if (grid[i]) {
            WCHAR d[2] = {(WCHAR)(L'0' + grid[i]), 0};
            ak_text(&cv, x, y, CELL, CELL, d, 24, given[i] != 0,
                    clashes(i) ? AK_DANGER : given[i] ? AK_TEXT : AK_ACCENT, DT_CENTER);
        }
    }
    for (i = 0; i <= 9; ++i) {
        int thick = i % 3 == 0 ? 2 : 1;
        uint32_t c = i % 3 == 0 ? AK_TEXT : AK_LINE;
        ak_rect(&cv, BX + i * CELL - thick / 2, BY, thick, 9 * CELL, 0, c);
        ak_rect(&cv, BX, BY + i * CELL - thick / 2, 9 * CELL, thick, 0, c);
    }
    for (n = 1; n <= 9; ++n) {
        static WCHAR label[10][2];
        label[n][0] = (WCHAR)(L'0' + n);
        ak_button_add(&cv, &bs, BX + (n - 1) * CELL + 2, BY + 9 * CELL + 10, CELL - 4, 40, n, label[n], 0, 18);
    }
    ak_button_add(&cv, &bs, BX, BY + 9 * CELL + 58, 100, 32, 102, L"지우기", 0, 14);
    if (solved) ak_text(&cv, BX + 110, BY + 9 * CELL + 58, 9 * CELL - 110, 32, L"모두 맞췄습니다!", 17, 1, AK_OK, DT_RIGHT);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, x, y;
    switch (m) {
    case WM_CREATE:
        seed = (GetTickCount() ^ (GetCurrentProcessId() << 16)) | 1;
        new_puzzle(w);
        SetTimer(w, 1, 1000, NULL);
        return 0;
    case WM_TIMER: if (!solved) InvalidateRect(w, NULL, FALSE); return 0;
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
        y = (short)HIWORD(lp) - BY;
        if (x >= 0 && y >= 0 && x < 9 * CELL && y < 9 * CELL) {
            selected = y / CELL * 9 + x / CELL;
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id >= 1 && id <= 9) enter(w, id);
        if (id == 100) new_puzzle(w);
        if (id == 101) { level = (level + 1) % 3; new_puzzle(w); }
        if (id == 102) enter(w, 0);
        return 0;
    case WM_CHAR:
        if (wp >= '1' && wp <= '9') enter(w, (int)wp - '0');
        else if (wp == '0' || wp == 8) enter(w, 0);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_LEFT && selected % 9) --selected;
        else if (wp == VK_RIGHT && selected % 9 < 8) ++selected;
        else if (wp == VK_UP && selected >= 9) selected -= 9;
        else if (wp == VK_DOWN && selected < 72) selected += 9;
        else if (wp == VK_DELETE) enter(w, 0);
        else return 0;
        InvalidateRect(w, NULL, FALSE);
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
    if (!ak_window(L"ShzSudoku", L"스도쿠", proc, 9 * CELL + 2 * BX, BY + 9 * CELL + 100,
                   WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX)) return 1;
    return ak_run();
}
