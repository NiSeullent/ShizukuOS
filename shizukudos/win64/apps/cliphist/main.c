/* SPDX-License-Identifier: GPL-2.0-only
 * 클립보드 기록 (Win+V).
 *   CLIPHIST.EXE /watch   started at sign-in: remembers the last texts copied, in memory only.
 *   CLIPHIST.EXE          shows them; the one picked is pasted into the window that was in front.
 * Text marked for exclusion from clipboard history (password managers do that) is not kept, and the list is gone at
 * sign-out. */
#include "../../appkit/appkit.h"

#define CLASS_NAME L"ShzClipHist"
#define WM_SHOWLIST (WM_APP + 1)
#define KEPT 20
#define LONGEST 8192                            /* characters kept of one text */
#define ROW 48
#define TOP 52

static struct { WCHAR *text; int length; } items[KEPT];
static int count, first;
static DWORD seen;
static HWND previous;
static ak_canvas cv;
static ak_buttons bs;

/* ---------------------------------------------------------------- remembering */
static int excluded(void)
{
    static UINT monitor, history;
    HANDLE h;
    int no = 0;
    if (!monitor) monitor = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    if (!history) history = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    if (IsClipboardFormatAvailable(monitor)) return 1;
    if (IsClipboardFormatAvailable(history) && (h = GetClipboardData(history)) != NULL) {
        const DWORD *v = GlobalLock(h);
        no = v && !*v;
        GlobalUnlock(h);
    }
    return no;
}

static void remember(const WCHAR *text, int length)
{
    WCHAR *copy;
    int i, at;
    for (at = 0; at < count; ++at)                          /* copied again: move it to the front */
        if (items[at].length == length && !memcmp(items[at].text, text, (size_t)length * sizeof *text)) break;
    if (at < count) copy = items[at].text;
    else {
        copy = HeapAlloc(GetProcessHeap(), 0, ((size_t)length + 1) * sizeof *copy);
        if (!copy) return;
        memcpy(copy, text, (size_t)length * sizeof *copy);
        copy[length] = 0;
        if (count == KEPT) {
            SecureZeroMemory(items[KEPT - 1].text, (size_t)items[KEPT - 1].length * sizeof(WCHAR));
            HeapFree(GetProcessHeap(), 0, items[KEPT - 1].text);
            at = KEPT - 1;
        } else at = count++;
    }
    for (i = at; i > 0; --i) items[i] = items[i - 1];
    items[0].text = copy;
    items[0].length = length;
}

static void forget_all(void)
{
    while (count) {
        --count;
        SecureZeroMemory(items[count].text, (size_t)items[count].length * sizeof(WCHAR));
        HeapFree(GetProcessHeap(), 0, items[count].text);
    }
    first = 0;
}

static void watch(HWND w)
{
    const DWORD now = GetClipboardSequenceNumber();
    HANDLE h;
    if (now == seen || !OpenClipboard(w)) return;           /* held by another program: next time */
    seen = now;
    if (!excluded() && (h = GetClipboardData(CF_UNICODETEXT)) != NULL) {
        const WCHAR *text = GlobalLock(h);
        int n = 0;
        if (text) {
            const int limit = (int)(GlobalSize(h) / sizeof *text);
            while (n < limit && n < LONGEST && text[n]) ++n;
            if (n) remember(text, n);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
}

/* ---------------------------------------------------------------- pasting */
static void key(WORD vk, DWORD flags)
{
    INPUT in;
    ZeroMemory(&in, sizeof in);
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = flags;
    SendInput(1, &in, sizeof in);
}

static void pick(HWND w, int i)
{
    HGLOBAL h;
    WCHAR *to;
    if (i < 0 || i >= count) return;
    h = GlobalAlloc(GMEM_MOVEABLE, ((size_t)items[i].length + 1) * sizeof *to);
    if (!h || (to = GlobalLock(h)) == NULL) return;
    memcpy(to, items[i].text, ((size_t)items[i].length + 1) * sizeof *to);
    GlobalUnlock(h);
    if (!OpenClipboard(w)) { GlobalFree(h); return; }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
    CloseClipboard();
    ShowWindow(w, SW_HIDE);
    if (previous && IsWindow(previous)) {
        SetForegroundWindow(previous);
        Sleep(100);
        key(VK_CONTROL, 0);
        key('V', 0);
        key('V', KEYEVENTF_KEYUP);
        key(VK_CONTROL, KEYEVENTF_KEYUP);
    }
}

/* ---------------------------------------------------------------- the window */
static void paint(int w, int h)
{
    const int fit = (h - TOP - 8) / ROW;
    int i, y = TOP;
    ak_clear(&cv, AK_BG);
    ak_text(&cv, 20, 10, 200, 30, L"클립보드 기록", 17, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    if (count) ak_button_add(&cv, &bs, w - 112, 12, 96, 28, 1, L"모두 지우기", AK_NORMAL, 12);
    if (first > count - fit) first = count - fit;
    if (first < 0) first = 0;
    for (i = first; i < count && y + ROW <= h; ++i, y += ROW) {
        WCHAR line[121];
        int n, m = 0;
        for (n = 0; n < items[i].length && m < 120; ++n) {  /* one line, without runs of white space */
            WCHAR c = items[i].text[n];
            if (c == L'\r' || c == L'\n' || c == L'\t') c = L' ';
            if (c != L' ' || (m && line[m - 1] != L' ')) line[m++] = c;
        }
        line[m] = 0;
        ak_button_add(&cv, &bs, 12, y, w - 24, ROW - 6, 100 + i, L"", AK_NORMAL, 13);
        ak_text(&cv, 24, y, w - 52, ROW - 6, line, 13, AK_REGULAR, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
    }
    if (!count) ak_text(&cv, 20, TOP + 20, w - 40, 24, L"복사한 글이 여기에 쌓입니다.", 13, AK_REGULAR, AK_MUTED, DT_CENTER);
    ak_scrollbar(&cv, w - 8, TOP, fit * ROW, count, fit, first);
}

static void show(HWND w)
{
    const HWND front = GetForegroundWindow();
    const int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    RECT r;
    if (front != w) previous = front;
    watch(w);
    first = 0;
    GetWindowRect(w, &r);
    SetWindowPos(w, HWND_TOPMOST, (sw - (r.right - r.left)) / 2, (sh - (r.bottom - r.top)) / 2, 0, 0, SWP_NOSIZE);
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);
    SetFocus(w);
    InvalidateRect(w, NULL, FALSE);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_TIMER:
        id = count ? items[0].length : 0;
        watch(w);
        if (IsWindowVisible(w) && (count ? items[0].length : 0) != id) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_SHOWLIST: show(w); return 0;
    case WM_CLOSE: ShowWindow(w, SW_HIDE); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            ak_buttons_reset(&bs);
            paint(rc.right, rc.bottom);
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL:
        first -= GET_WHEEL_DELTA_WPARAM(wp) / WHEEL_DELTA * 2;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN: case WM_MOUSEMOVE: case WM_MOUSELEAVE:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id == 1) { forget_all(); InvalidateRect(w, NULL, FALSE); }
        else if (id >= 100) pick(w, id - 100);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) ShowWindow(w, SW_HIDE);
        else if (wp >= '1' && wp <= '9') pick(w, (int)wp - '1');
        else if (wp == VK_RETURN) pick(w, 0);
        else if (wp == VK_DOWN) { ++first; InvalidateRect(w, NULL, FALSE); }
        else if (wp == VK_UP) { --first; InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_DESTROY:
        forget_all();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WNDCLASSEXW wc;
    RECT r = { 0, 0, 420, 500 };
    WCHAR arg[16];
    const int watching = ak_argument(arg, 16) && !lstrcmpiW(arg, L"/watch");
    const HWND other = FindWindowW(CLASS_NAME, NULL);
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    HWND w;
    if (other) {
        if (!watching) PostMessageW(other, WM_SHOWLIST, 0, 0);
        return 0;
    }
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = CLASS_NAME;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc)) return 1;
    AdjustWindowRect(&r, style, FALSE);
    w = CreateWindowExW(0, CLASS_NAME, L"클립보드 기록", style, 0, 0, r.right - r.left, r.bottom - r.top, NULL, NULL,
                        wc.hInstance, NULL);
    if (!w) return 1;
    SetTimer(w, 1, 500, NULL);
    if (!watching) show(w);
    return ak_run();
}
