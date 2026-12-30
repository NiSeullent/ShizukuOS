/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 계산기: an expression calculator with operator precedence, parentheses, percent, square root and a history
 * list. Every result is computed from the expression text; keyboard and mouse enter the same characters. */
#include "appkit.h"

double strtod(const char *, char **);
double sqrt(double);

#define EXPR_CAP 200
#define HIST_CAP 24

static char expr[EXPR_CAP];
static char history[HIST_CAP][EXPR_CAP + 40];
static int hist_n, just_evaluated;
static WCHAR error_text[64];
static ak_canvas cv;
static ak_buttons bs;

/* "%.15g" through the UCRT entry point, which takes a va_list: built by this variadic helper. */
static void format_args(char *out, size_t cap, ...)
{
    va_list ap;
    va_start(ap, cap);
    __stdio_common_vsprintf(2 /* C99 snprintf */, out, cap, "%.15g", 0, ap);
    va_end(ap);
}

static void format_number(char *out, size_t cap, double v)
{
    if (v == 0) v = 0;                                     /* no "-0" */
    format_args(out, cap, v);
}

/* ---------------------------------------------------------------- evaluation */

static const char *cur;
static int bad;                                            /* 1 syntax, 2 division by zero, 3 range */

static double parse_sum(void);

static double parse_atom(void)
{
    double v;
    char *end;
    while (*cur == ' ') ++cur;
    if (*cur == '-') { ++cur; return -parse_atom(); }
    if (*cur == '+') { ++cur; return parse_atom(); }
    if (*cur == 'r') {                                     /* square root */
        ++cur;
        v = parse_atom();
        if (v < 0) { bad = 3; return 0; }
        return sqrt(v);
    }
    if (*cur == '(') {
        ++cur;
        v = parse_sum();
        if (*cur == ')') ++cur;                            /* a missing ")" at the end is accepted */
        else if (*cur) bad = 1;
    } else if ((*cur >= '0' && *cur <= '9') || *cur == '.') {
        v = strtod(cur, &end);
        if (end == cur) { bad = 1; return 0; }
        cur = end;
    } else {
        bad = 1;
        return 0;
    }
    while (*cur == 's' || *cur == '%') {                   /* postfix: square, percent */
        v = *cur == 's' ? v * v : v / 100.0;
        ++cur;
    }
    return v;
}

static double parse_product(void)
{
    double v = parse_atom();
    while (!bad && (*cur == '*' || *cur == '/' || *cur == '(' || *cur == 'r')) {
        char op = *cur;
        double r;
        if (op == '*' || op == '/') ++cur;
        r = parse_atom();
        if (op == '/') {
            if (r == 0) { bad = 2; return 0; }
            v /= r;
        } else v *= r;
    }
    return v;
}

static double parse_sum(void)
{
    double v = parse_product();
    while (!bad && (*cur == '+' || *cur == '-')) {
        char op = *cur++;
        double r = parse_product();
        v = op == '+' ? v + r : v - r;
    }
    return v;
}

static int evaluate(const char *text, double *out)
{
    cur = text;
    bad = 0;
    *out = parse_sum();
    if (!bad && *cur) bad = 1;
    if (!bad && (*out != *out || *out > 1e300 || *out < -1e300)) bad = 3;
    return bad;
}

/* ---------------------------------------------------------------- editing */

static int elen(void) { int n = 0; while (expr[n]) ++n; return n; }

static void append(char c)
{
    int n = elen();
    int op = c == '+' || c == '-' || c == '*' || c == '/' || c == 's' || c == '%';
    error_text[0] = 0;
    if (just_evaluated && !op) n = 0;                      /* a new number starts a new expression */
    just_evaluated = 0;
    if (n + 1 >= EXPR_CAP) return;
    expr[n] = c;
    expr[n + 1] = 0;
}

static void equals(void)
{
    double v;
    char result[40];
    int e, i, n;
    if (!expr[0]) return;
    e = evaluate(expr, &v);
    if (e) {
        ak_copy(error_text, 64, e == 2 ? L"0으로 나눌 수 없습니다" : e == 3 ? L"계산할 수 없는 값입니다" : L"수식을 확인하세요");
        return;
    }
    format_number(result, sizeof result, v);
    if (hist_n == HIST_CAP) {
        for (i = 1; i < HIST_CAP; ++i) CopyMemory(history[i - 1], history[i], sizeof history[0]);
        --hist_n;
    }
    n = 0;
    for (i = 0; expr[i]; ++i) history[hist_n][n++] = expr[i];
    history[hist_n][n++] = '=';
    for (i = 0; result[i]; ++i) history[hist_n][n++] = result[i];
    history[hist_n][n] = 0;
    ++hist_n;
    for (i = 0; result[i]; ++i) expr[i] = result[i];
    expr[i] = 0;
    just_evaluated = 1;
}

/* Internal spelling -> what the user sees. */
static void display(const char *s, WCHAR *out, int cap)
{
    int n = 0;
    for (; *s && n + 4 < cap; ++s) {
        if (*s == '*') out[n++] = L'×';
        else if (*s == '/') out[n++] = L'÷';
        else if (*s == '-') out[n++] = L'−';
        else if (*s == 'r') out[n++] = L'√';
        else if (*s == 's') out[n++] = L'²';
        else if (*s == '=') { out[n++] = L' '; out[n++] = L'='; out[n++] = L' '; }
        else out[n++] = (WCHAR)*s;
    }
    out[n] = 0;
}

static void press(int id)
{
    int n;
    if (id == 'C') { expr[0] = 0; error_text[0] = 0; just_evaluated = 0; }
    else if (id == 'H') { hist_n = 0; }
    else if (id == 'B') { n = elen(); if (n) expr[n - 1] = 0; error_text[0] = 0; just_evaluated = 0; }
    else if (id == '=') equals();
    else if (id == 'n') {                                  /* change sign of the whole expression */
        char t[EXPR_CAP];
        int i, j = 0;
        n = elen();
        if (!n || n + 4 >= EXPR_CAP) return;
        if (expr[0] == '-' && expr[1] == '(' && expr[n - 1] == ')') {
            for (i = 2; i < n - 1; ++i) t[j++] = expr[i];
        } else {
            t[j++] = '-'; t[j++] = '(';
            for (i = 0; i < n; ++i) t[j++] = expr[i];
            t[j++] = ')';
        }
        t[j] = 0;
        CopyMemory(expr, t, (size_t)j + 1);
    } else append((char)id);
}

/* A calculator key: digits are plain, functions are tinted, operators carry the accent. */
static void key(int x, int y, int w, int h, int id, const WCHAR *label, int kind)
{
    int hot = bs.hot == id, down = bs.down == id, r = (w < h ? w : h) * 2 / 5;
    uint32_t top, bot, ink = AK_TEXT;
    ak_hotspot(&bs, x, y, w, h, id);
    if (kind == 3) { top = 0xFFAF42; bot = 0xF7841A; ink = 0xFFFFFF; }             /* = */
    else if (kind == 2) {                                                          /* operators */
        top = bot = ak_dark ? 0x23406Au : 0xDCE9FEu;
        ink = ak_dark ? 0x8FC1FFu : SHZ_ACCENT_DOWN;
    } else if (kind == 1) { top = bot = ak_dark ? 0x4A4A52u : 0xDFE2EAu; }         /* functions */
    else { top = ak_dark ? 0x3C3C43u : 0xFFFFFFu; bot = ak_dark ? 0x35353Bu : 0xF8F9FBu; }
    if (hot && !down) { top = ak_dark ? top + 0x0A0A0Au : top - (kind == 0 ? 0x050503u : 0); bot = kind == 3 ? 0xFF9326u : bot; }
    if (down) { top = bot = kind == 3 ? 0xD96C0Cu : ak_dark ? 0x54545Du : 0xC9CDD8u; }
    ak_shadow(&cv, x, y, w, h, r, 5, 2, down ? 12 : ak_dark ? 90 : 34);
    ak_gradient(&cv, x, y, w, h, r, top, bot);
    ak_text(&cv, x, y, w, h, label, label[0] >= L'0' && label[0] <= L'9' ? 23 : 21, AK_MEDIUM, ink, DT_CENTER);
}

static void paint(void)
{
    static const struct { int id; const WCHAR *label; int kind; } keys[6][4] = {
        {{'C', L"C", 1}, {'(', L"(", 1}, {')', L")", 1}, {'B', L"⌫", 1}},
        {{'r', L"√", 1}, {'s', L"x²", 1}, {'%', L"%", 1}, {'/', L"÷", 2}},
        {{'7', L"7", 0}, {'8', L"8", 0}, {'9', L"9", 0}, {'*', L"×", 2}},
        {{'4', L"4", 0}, {'5', L"5", 0}, {'6', L"6", 0}, {'-', L"−", 2}},
        {{'1', L"1", 0}, {'2', L"2", 0}, {'3', L"3", 0}, {'+', L"+", 2}},
        {{'n', L"±", 0}, {'0', L"0", 0}, {'.', L".", 0}, {'=', L"=", 3}},
    };
    WCHAR text[EXPR_CAP + 40], preview[64] = L"";
    int w = cv.w, h = cv.h, side = w >= 560 ? 236 : 0, pad_w = w - side, row, col, i, y, px;
    int top = 148, gap = 9, bw = (pad_w - 28 - 3 * gap) / 4, bh = (h - top - 14 - 5 * gap) / 6;
    double v;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    display(expr[0] ? expr : "0", text, EXPR_CAP);
    for (px = 52; px > 20 && ak_text_width(text, px, AK_SEMIBOLD) > pad_w - 44; px -= 2) {}
    ak_text(&cv, 22, 34, pad_w - 44, 66, text, px, AK_SEMIBOLD, AK_TEXT, DT_RIGHT);
    if (error_text[0]) ak_text(&cv, 22, 106, pad_w - 44, 26, error_text, 15, 0, AK_DANGER, DT_RIGHT);
    else if (expr[0] && !just_evaluated && !evaluate(expr, &v)) {
        char r[40];
        format_number(r, sizeof r, v);
        ak_copy(preview, 64, L"= ");
        display(r, preview + 2, 60);
        ak_text(&cv, 22, 106, pad_w - 44, 26, preview, 17, 0, AK_MUTED, DT_RIGHT);
    }
    for (row = 0; row < 6; ++row)
        for (col = 0; col < 4; ++col)
            key(14 + col * (bw + gap), top + row * (bh + gap), bw, bh, keys[row][col].id, keys[row][col].label,
                keys[row][col].kind);
    if (side) {
        ak_card(&cv, pad_w, 14, side - 14, h - 28, SHZ_RADIUS_CARD);
        ak_text(&cv, pad_w + 16, 22, 100, 28, L"계산 기록", 14, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
        ak_tool(&cv, &bs, w - 58, 21, 30, 30, 'H', AK_SYM_TRASH, NULL, AK_FLAT);
        y = 62;
        if (!hist_n) ak_text(&cv, pad_w, h / 2 - 14, side - 14, 28, L"아직 기록이 없습니다", 13, 0, AK_FAINT, DT_CENTER);
        for (i = hist_n - 1; i >= 0 && y + 30 < h - 20; --i, y += 32) {
            display(history[i], text, EXPR_CAP + 40);
            ak_text(&cv, pad_w + 14, y, side - 42, 30, text, 14, 0, i == hist_n - 1 ? AK_TEXT : AK_MUTED,
                    DT_RIGHT | DT_END_ELLIPSIS);
            ak_rect(&cv, pad_w + 14, y + 31, side - 42, 1, 0, AK_LINE);
        }
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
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
    case WM_CHAR:
        id = 0;
        if ((wp >= '0' && wp <= '9') || wp == '.' || wp == '+' || wp == '-' || wp == '*' || wp == '/' || wp == '(' ||
            wp == ')' || wp == '%') id = (int)wp;
        else if (wp == '=' || wp == 13) id = '=';
        else if (wp == 8) id = 'B';
        else if (wp == 27) id = 'C';
        else if (wp == 'x' || wp == 'X') id = '*';
        if (id) { press(id); InvalidateRect(w, NULL, FALSE); }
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
    if (!ak_window(L"ShzCalc", L"계산기", proc, 600, 560, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
