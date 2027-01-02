/* SPDX-License-Identifier: GPL-2.0-only
 * 이벤트 뷰어: the programs that crashed and the sign-ins, locks and account changes since the PC was turned on, from
 * the kernel's event log (SHZ_AUTH_EVENTS). A standard account sees its own events, an administrator every one. */
#include "../../appkit/appkit.h"
#include "../../../abi/shz_auth.h"

__declspec(dllimport) LONG __stdcall NtShzToken(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

#define ROW 52
#define TOP 58

static shz_auth_events log_;
static shz_auth_users people;
static ak_canvas cv;
static ak_buttons bs;
static int first, filter;                 /* first row shown (newest = 0); 0 all, 1 problems, 2 security */
static SYSTEMTIME read_at;

static void read_log(void)
{
    ZeroMemory(&log_, sizeof log_);
    if (NtShzToken(SHZ_AUTH_EVENTS, 0, sizeof log_, (ULONG_PTR)&log_) < 0) log_.count = 0;
    if (NtShzToken(SHZ_AUTH_USERS, 0, sizeof people, (ULONG_PTR)&people) < 0) ZeroMemory(&people, sizeof people);
    GetLocalTime(&read_at);
}

static int shown(const shz_auth_event *e)
{
    return filter == 0 || (filter == 1) == (e->kind == SHZ_EVENT_CRASH);
}

static const WCHAR *kind_text(unsigned kind)
{
    switch (kind) {
    case SHZ_EVENT_CRASH: return L"프로그램이 예기치 않게 종료됨";
    case SHZ_EVENT_SIGNED_IN: return L"로그인";
    case SHZ_EVENT_SIGN_IN_FAILED: return L"로그인 실패";
    case SHZ_EVENT_SIGNED_OUT: return L"로그아웃";
    case SHZ_EVENT_LOCKED: return L"화면 잠금";
    case SHZ_EVENT_UNLOCKED: return L"잠금 해제";
    case SHZ_EVENT_UNLOCK_FAILED: return L"잠금 해제 실패 (틀린 암호)";
    case SHZ_EVENT_PASSWORD_CHANGED: return L"암호 변경";
    case SHZ_EVENT_ACCOUNT_ADDED: return L"계정 추가";
    case SHZ_EVENT_ACCOUNT_REMOVED: return L"계정 삭제";
    default: return L"기타";
    }
}

/* "HH:MM:SS" of an event: the time the log was read, less its age. */
static void when(const shz_auth_event *e, WCHAR *out)
{
    long long s = read_at.wHour * 3600LL + read_at.wMinute * 60 + read_at.wSecond - (long long)(e->age_ms / 1000);
    const int days = s < 0 ? (int)((-s + 86399) / 86400) : 0;
    s += days * 86400LL;
    if (days) wsprintfW(out, L"%d일 전 %02d:%02d", days, (int)(s / 3600), (int)(s / 60 % 60));
    else wsprintfW(out, L"%02d:%02d:%02d", (int)(s / 3600), (int)(s / 60 % 60), (int)(s % 60));
}

static void who(unsigned uid, WCHAR *out, int cap)
{
    unsigned i;
    int n;
    out[0] = 0;
    for (i = 0; i < people.count && i < SHZ_AUTH_USER_LIMIT; ++i)
        if (people.user[i].uid == uid) {
            for (n = 0; n < cap - 1 && n < 31 && people.user[i].name[n]; ++n) out[n] = (WCHAR)people.user[i].name[n];
            out[n] = 0;
        }
}

static void detail(const shz_auth_event *e, WCHAR *out)
{
    WCHAR name[40], account[40];
    int n;
    for (n = 0; n < 31 && e->name[n]; ++n) name[n] = (unsigned char)e->name[n];
    name[n] = 0;
    who(e->uid, account, 40);
    if (e->kind == SHZ_EVENT_CRASH)
        wsprintfW(out, L"%s · 오류 0x%08X · 주소 0x%08X%08X · 계정 %s", name, e->code, (unsigned)(e->address >> 32),
                  (unsigned)e->address, account);
    else if (e->kind == SHZ_EVENT_ACCOUNT_ADDED || e->kind == SHZ_EVENT_ACCOUNT_REMOVED)
        wsprintfW(out, L"대상 %s · 작업한 계정 %s", name, account);
    else
        wsprintfW(out, L"계정 %s", account[0] ? account : name);
}

static int rows(void)
{
    unsigned i;
    int n = 0;
    for (i = 0; i < log_.count && i < SHZ_EVENT_LIMIT; ++i)
        n += shown(&log_.event[i]);
    return n;
}

static void paint(int w, int h)
{
    static const int ids[3] = { 1, 2, 3 };
    static const WCHAR *const labels[3] = { L"전체", L"문제", L"보안" };
    const int fit = (h - TOP - 8) / ROW, total = rows();
    int i, row = 0, y = TOP;
    ak_clear(&cv, AK_BG);
    ak_text(&cv, 24, 14, 260, 30, L"이벤트 뷰어", 20, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    ak_segmented(&cv, &bs, w - 264, 14, 240, 30, 3, ids, labels, filter + 1);
    if (first > total - fit) first = total - fit;
    if (first < 0) first = 0;
    for (i = (int)log_.count - 1; i >= 0 && y + ROW <= h; --i) {        /* newest first */
        const shz_auth_event *e = &log_.event[i];
        WCHAR time[32], text[160];
        uint32_t ink;
        if (!shown(e) || row++ < first) continue;
        ink = e->kind == SHZ_EVENT_CRASH || e->kind == SHZ_EVENT_SIGN_IN_FAILED || e->kind == SHZ_EVENT_UNLOCK_FAILED
                  ? AK_DANGER : AK_TEXT;
        when(e, time);
        detail(e, text);
        ak_card(&cv, 16, y, w - 32, ROW - 6, 8);
        ak_text(&cv, 28, y + 4, 110, ROW - 14, time, 13, AK_REGULAR, AK_MUTED, DT_LEFT);
        ak_text(&cv, 138, y + 4, w - 170, 20, kind_text(e->kind), 13, AK_SEMIBOLD, ink, DT_LEFT | DT_END_ELLIPSIS);
        ak_text(&cv, 138, y + 24, w - 170, 18, text, 12, AK_REGULAR, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
        y += ROW;
    }
    if (!total) ak_text(&cv, 24, TOP + 20, w - 48, 24, L"기록된 일이 없습니다.", 13, AK_REGULAR, AK_MUTED, DT_CENTER);
    ak_scrollbar(&cv, w - 10, TOP, fit * ROW, total, fit, first);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 2000, NULL); return 0;
    case WM_TIMER:
        read_log();
        InvalidateRect(w, NULL, FALSE);
        return 0;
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
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) DestroyWindow(w);
        else if (wp == VK_DOWN) ++first;
        else if (wp == VK_UP) --first;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN: case WM_MOUSEMOVE: case WM_MOUSELEAVE:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
        if ((id = ak_mouse(&bs, w, m, lp)) >= 1 && id <= 3) {
            filter = id - 1;
            first = 0;
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    read_log();
    if (!ak_window(L"ShzEvents", L"이벤트 뷰어", proc, 640, 520, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU)) return 1;
    return ak_run();
}
