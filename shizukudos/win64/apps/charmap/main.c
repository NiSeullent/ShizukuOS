/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 문자표: browse Unicode blocks (including Hangul), see each code point's number and category (utf8proc) and
 * collect characters to copy to the clipboard. */
#include "appkit.h"
#include <utf8proc.h>

#define COLS 16
#define CELL 36
#define GRID_X 196
#define GRID_Y 20
#define COLLECT_CAP 128

typedef struct block { const WCHAR *name; unsigned first, last; } block;
static const block blocks[] = {
    {L"기본 라틴", 0x0021, 0x007E}, {L"라틴 확장", 0x00A1, 0x024F}, {L"그리스 문자", 0x0391, 0x03C9},
    {L"키릴 문자", 0x0400, 0x045F}, {L"문장 부호", 0x2010, 0x205E}, {L"통화 기호", 0x20A0, 0x20C0},
    {L"화살표", 0x2190, 0x21FF}, {L"수학 기호", 0x2200, 0x22FF}, {L"원 문자", 0x2460, 0x24FF},
    {L"상자 그리기", 0x2500, 0x257F}, {L"도형", 0x25A0, 0x25FF}, {L"기타 기호", 0x2600, 0x26FF},
    {L"전각 문장 부호", 0x3001, 0x303F}, {L"히라가나", 0x3041, 0x309F}, {L"가타카나", 0x30A0, 0x30FF},
    {L"한글 자모", 0x3131, 0x318E}, {L"한글 음절", 0xAC00, 0xD7A3}, {L"한자", 0x4E00, 0x9FFF}};
#define BLOCKS ((int)(sizeof blocks / sizeof blocks[0]))

static ak_canvas cv;
static ak_buttons bs;
static int current = 15, scroll, selected = -1, collected_n;
static WCHAR collected[COLLECT_CAP + 1], notice[64];

static int grid_rows(void) { int v = (cv.h - GRID_Y - 126) / CELL; return v < 1 ? 1 : v; }
static int total_rows(void) { return (int)(blocks[current].last - blocks[current].first + COLS) / COLS; }

static void clamp_scroll(void)
{
    if (scroll > total_rows() - grid_rows()) scroll = total_rows() - grid_rows();
    if (scroll < 0) scroll = 0;
}

static const WCHAR *category(unsigned cp)
{
    switch (utf8proc_category((utf8proc_int32_t)cp)) {
    case UTF8PROC_CATEGORY_LU: return L"대문자";
    case UTF8PROC_CATEGORY_LL: return L"소문자";
    case UTF8PROC_CATEGORY_LT: case UTF8PROC_CATEGORY_LM: case UTF8PROC_CATEGORY_LO: return L"글자";
    case UTF8PROC_CATEGORY_ND: case UTF8PROC_CATEGORY_NL: case UTF8PROC_CATEGORY_NO: return L"숫자";
    case UTF8PROC_CATEGORY_PC: case UTF8PROC_CATEGORY_PD: case UTF8PROC_CATEGORY_PS: case UTF8PROC_CATEGORY_PE:
    case UTF8PROC_CATEGORY_PI: case UTF8PROC_CATEGORY_PF: case UTF8PROC_CATEGORY_PO: return L"문장 부호";
    case UTF8PROC_CATEGORY_SM: return L"수학 기호";
    case UTF8PROC_CATEGORY_SC: return L"통화 기호";
    case UTF8PROC_CATEGORY_SK: case UTF8PROC_CATEGORY_SO: return L"기호";
    case UTF8PROC_CATEGORY_CN: return L"할당되지 않음";
    default: return L"기타";
    }
}

static void copy_collected(HWND w)
{
    HGLOBAL h;
    WCHAR *t;
    if (!collected_n) { ak_copy(notice, 64, L"복사할 문자를 두 번 눌러 모으세요"); return; }
    h = GlobalAlloc(GMEM_MOVEABLE, (size_t)(collected_n + 1) * sizeof(WCHAR));
    if (!h) return;
    t = GlobalLock(h);
    if (!t) { GlobalFree(h); return; }
    CopyMemory(t, collected, (size_t)(collected_n + 1) * sizeof(WCHAR));
    GlobalUnlock(h);
    if (OpenClipboard(w)) {
        EmptyClipboard();
        if (SetClipboardData(CF_UNICODETEXT, h)) { h = NULL; ak_copy(notice, 64, L"복사했습니다"); }
        CloseClipboard();
    }
    if (h) GlobalFree(h);
}

static void paint(void)
{
    int i, r, c, y, step = (cv.h - 16) / BLOCKS;
    WCHAR t[96];
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, 172, cv.h, 0, AK_SIDEBAR);
    ak_rect(&cv, 172, 0, 1, cv.h, 0, AK_LINE);
    if (step > 30) step = 30;
    for (i = 0, y = 8; i < BLOCKS; ++i, y += step)
        ak_nav(&cv, &bs, 8, y, 156, step - 1, 100 + i, AK_SYM_NONE, blocks[i].name, i == current);
    ak_card(&cv, GRID_X - 10, GRID_Y - 8, COLS * CELL + 20, grid_rows() * CELL + 16, SHZ_RADIUS_CARD);
    clamp_scroll();
    for (r = 0; r < grid_rows(); ++r)
        for (c = 0; c < COLS; ++c) {
            unsigned cp = blocks[current].first + (unsigned)((scroll + r) * COLS + c);
            WCHAR ch[2] = {(WCHAR)cp, 0};
            int on = (int)cp == selected;
            if (cp > blocks[current].last) continue;
            if (on) ak_rect(&cv, GRID_X + c * CELL + 1, GRID_Y + r * CELL + 1, CELL - 2, CELL - 2, SHZ_RADIUS_CONTROL, AK_ACCENT);
            ak_text(&cv, GRID_X + c * CELL, GRID_Y + r * CELL, CELL, CELL, ch, 19, 0, on ? AK_ON_ACCENT : AK_TEXT, DT_CENTER);
        }
    ak_scrollbar(&cv, GRID_X + COLS * CELL + 2, GRID_Y, grid_rows() * CELL, total_rows(), grid_rows(), scroll);
    y = GRID_Y + grid_rows() * CELL + 22;
    ak_card(&cv, GRID_X - 10, y, 84, 84, SHZ_RADIUS_CARD);
    if (selected >= 0) {
        WCHAR ch[2] = {(WCHAR)selected, 0};
        unsigned v = (unsigned)selected, d;
        ak_text(&cv, GRID_X - 10, y, 84, 84, ch, 46, 0, AK_TEXT, DT_CENTER);
        ak_copy(t, 96, L"U+");
        for (i = 3; i >= 0; --i) {
            d = (v >> (i * 4)) & 15;
            ch[0] = (WCHAR)(d < 10 ? L'0' + d : L'A' + d - 10);
            ak_cat(t, 96, ch);
        }
        ak_text(&cv, GRID_X + 90, y + 4, 90, 28, t, 15, AK_BOLD, AK_TEXT, DT_LEFT);
        ak_text(&cv, GRID_X + 180, y + 4, 160, 28, category(v), 13, 0, AK_MUTED, DT_LEFT);
    } else
        ak_text(&cv, GRID_X + 90, y + 4, 260, 28, L"문자를 선택하세요", 13, 0, AK_MUTED, DT_LEFT);
    ak_rect(&cv, GRID_X + 90, y + 42, cv.w - GRID_X - 90 - 196, 38, SHZ_RADIUS_CONTROL, AK_SURFACE);
    ak_frame(&cv, GRID_X + 90, y + 42, cv.w - GRID_X - 90 - 196, 38, SHZ_RADIUS_CONTROL, AK_BORDER);
    ak_text(&cv, GRID_X + 102, y + 42, cv.w - GRID_X - 90 - 220, 38, collected_n ? collected : L"두 번 누르면 여기에 모입니다",
            collected_n ? 19 : 13, 0, collected_n ? AK_TEXT : AK_FAINT, DT_LEFT | DT_END_ELLIPSIS);
    ak_tool(&cv, &bs, cv.w - 96, y + 43, 84, 36, 1, AK_SYM_COPY, L"복사", AK_PRIMARY);
    ak_tool(&cv, &bs, cv.w - 138, y + 43, 36, 36, 2, AK_SYM_TRASH, NULL, AK_NORMAL);
    ak_text(&cv, GRID_X + 340, y + 4, cv.w - GRID_X - 352, 28, notice, 13, 0, AK_OK, DT_RIGHT);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, x, y;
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
    case WM_MOUSEWHEEL:
        scroll -= (short)HIWORD(wp) / 40;
        clamp_scroll();
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        x = (short)LOWORD(lp) - GRID_X;
        y = (short)HIWORD(lp) - GRID_Y;
        if (x >= 0 && y >= 0 && x < COLS * CELL && y < grid_rows() * CELL) {
            unsigned cp = blocks[current].first + (unsigned)((scroll + y / CELL) * COLS + x / CELL);
            if (cp <= blocks[current].last) {
                selected = (int)cp;
                notice[0] = 0;
                if (m == WM_LBUTTONDBLCLK && collected_n < COLLECT_CAP) {
                    collected[collected_n++] = (WCHAR)cp;
                    collected[collected_n] = 0;
                }
                InvalidateRect(w, NULL, FALSE);
            }
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id >= 100) { current = id - 100; scroll = 0; selected = -1; }
        if (id == 1) copy_collected(w);
        if (id == 2) { collected_n = 0; collected[0] = 0; notice[0] = 0; }
        if (id) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_NEXT) scroll += grid_rows();
        else if (wp == VK_PRIOR) scroll -= grid_rows();
        else if (wp == VK_DOWN) ++scroll;
        else if (wp == VK_UP) --scroll;
        else return 0;
        clamp_scroll();
        InvalidateRect(w, NULL, FALSE);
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
    if (!ak_window(L"ShzCharMap", L"문자표", proc, GRID_X + COLS * CELL + 22, 600, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
