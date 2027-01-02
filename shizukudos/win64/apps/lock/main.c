/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 잠금 화면, 암호 바꾸기 and 사용자 계정.
 *   LOCK.EXE --user NAME   the lock screen; the kernel starts it when a session is locked (LockWorkStation). While it
 *                          runs, only its windows are shown and get input, and only it can unlock, with the password.
 *   LOCK.EXE --password    changes the signed-in account's password.
 *   LOCK.EXE --accounts    lists the accounts; adds or removes one with an administrator's password; signs out.
 * The kernel checks passwords (kernel64/sysk32_auth.c); this program only collects them and wipes its copies.
 */
#include "appkit.h"
#include "../../../abi/shz_auth.h"

__declspec(dllimport) LONG __stdcall NtShzToken(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

#define TYPED_MAX 64
enum { ID_UNLOCK = 1, ID_CHANGE, ID_CLOSE, ID_ADD, ID_SIGNOUT, ID_KEYBOARD, ID_SHIFT, ID_SYMBOLS, ID_BACK,
       ID_REMOVE = 100, ID_KEY = 1000 };
enum { MODE_LOCK, MODE_PASSWORD, MODE_ACCOUNTS };
enum { F_NAME, F_NEW, F_AGAIN, F_ADMIN, F_ADMIN_PASSWORD, FIELDS };   /* accounts; lock uses 0, password 0..2 */

typedef struct {
    WCHAR text[TYPED_MAX + 1];
    int len;
} field;

static ak_canvas cv;
static ak_buttons bs;
static field fields[FIELDS];                              /* lock: [0] password; change: current, new, again */
static int focus, mode, failures, done_ok, armed = -1;    /* armed: the account whose removal is being confirmed */
static shz_auth_users people;
static const WCHAR *message = L"";
static int message_bad;
static WCHAR user[33];
/* The lock screen's own keyboard: the desktop's touch keyboard is not shown while the screen is locked, and a
 * tablet has no other way to type the password. */
static int keyboard, shifted, symbols;

static void wipe(field *f)
{
    SecureZeroMemory(f->text, sizeof f->text);
    f->len = 0;
}

static int to_utf8(const field *f, uint8_t out[128])
{
    int n;
    if (!f->len) return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, f->text, f->len, (char *)out, 128, NULL, NULL);
    return n > 0 ? n : 0;
}

static void say(HWND w, const WCHAR *s, int bad)
{
    message = s;
    message_bad = bad;
    RedrawWindow(w, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
}

static void unlock(HWND w)
{
    shz_auth_secret s;
    LONG st;
    if (!fields[0].len) return;
    ZeroMemory(&s, sizeof s);
    s.version = SHZ_AUTH_VERSION;
    s.current_bytes = (uint32_t)to_utf8(&fields[0], s.current);
    say(w, L"확인하는 중…", 0);
    st = NtShzToken(SHZ_AUTH_UNLOCK, (ULONG_PTR)&s, sizeof s, 0);
    SecureZeroMemory(&s, sizeof s);
    wipe(&fields[0]);
    if (st >= 0) {
        DestroyWindow(w);
        return;
    }
    say(w, ++failures >= 5 ? L"여러 번 틀려서 30초 동안 잠겼습니다. 잠시 후 다시 입력하세요."
                           : L"암호가 틀렸습니다. 다시 입력하세요.", 1);
    if (failures >= 5) failures = 0;
}

static void change_password(HWND w)
{
    shz_auth_secret s;
    LONG st;
    int i;
    if (fields[1].len != fields[2].len || lstrcmpW(fields[1].text, fields[2].text)) {
        say(w, L"새 암호 두 칸이 서로 다릅니다.", 1);
        return;
    }
    ZeroMemory(&s, sizeof s);
    s.version = SHZ_AUTH_VERSION;
    s.current_bytes = (uint32_t)to_utf8(&fields[0], s.current);
    s.next_bytes = (uint32_t)to_utf8(&fields[1], s.next);
    if (s.next_bytes < 8) say(w, L"새 암호는 8자 이상이어야 합니다.", 1);
    else {
        say(w, L"바꾸는 중…", 0);
        st = NtShzToken(SHZ_AUTH_PASSWORD, (ULONG_PTR)&s, sizeof s, 0);
        if (st >= 0) {
            done_ok = 1;
            for (i = 0; i < 3; ++i) wipe(&fields[i]);
            say(w, L"암호를 바꿨습니다.", 0);
        } else {
            wipe(&fields[0]);
            focus = 0;
            say(w, L"지금 암호가 틀렸거나 바꿀 수 없습니다.", 1);
        }
    }
    SecureZeroMemory(&s, sizeof s);
}

static void add_user(HWND w);

static void submit(HWND w)
{
    if (mode == MODE_ACCOUNTS) {
        if (focus == F_ADMIN_PASSWORD) add_user(w);
        else { ++focus; InvalidateRect(w, NULL, FALSE); }
    } else if (mode == MODE_LOCK) unlock(w);
    else if (done_ok) DestroyWindow(w);
    else if (focus < 2) { ++focus; InvalidateRect(w, NULL, FALSE); }
    else change_password(w);
}

/* A password box: one dot per character. */
static void box(int x, int y, int wide, const field *f, int focused, const WCHAR *hint, uint32_t face, uint32_t ink,
                uint32_t dim, int plain)
{
    int i, shown = f->len;
    ak_rect(&cv, x, y, wide, 40, 10, face);
    ak_frame(&cv, x, y, wide, 40, 10, focused ? AK_ACCENT : AK_BORDER);
    if (!shown) ak_text(&cv, x + 14, y, wide - 28, 40, hint, 14, 0, dim, DT_LEFT);
    if (plain) {
        ak_text(&cv, x + 14, y, wide - 28, 40, f->text, 14, 0, ink, DT_LEFT);
        return;
    }
    if (shown > (wide - 36) / 14) shown = (wide - 36) / 14;
    for (i = 0; i < shown; ++i) ak_circle(&cv, x + 19.0f + i * 14.0f, y + 20.0f, 4.5f, ink);
}

#define KEY_ROW 48

/* The rows of the two layers; every printable ASCII character is on one of them. */
static const char *const layers[2][2][4] = {
    { {"1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"}, {"1234567890", "QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"} },
    { {"!@#$%^&*()", "-_=+[]{}\\|", ";:'\",.<>/?", "`~"},   {"!@#$%^&*()", "-_=+[]{}\\|", ";:'\",.<>/?", "`~"} },
};

static void key(int x, int y, int wide, int id, const WCHAR *label, int style)
{
    ak_button_add(&cv, &bs, x + 3, y + 3, wide - 6, KEY_ROW - 6, id, label, style, 17);
}

static void paint_keyboard(int top)
{
    static WCHAR labels[128][2];
    const int unit = (cv.w < 760 ? cv.w - 16 : 744) / 10, left = (cv.w - unit * 10) / 2;
    int r, i, x, y;
    for (r = 0; r < 4; ++r) {
        const char *row = layers[symbols][shifted][r];
        const int n = (int)lstrlenA(row);
        y = top + r * KEY_ROW;
        x = left + (10 - n) * unit / 2;
        for (i = 0; i < n; ++i, x += unit) {
            const unsigned char c = (unsigned char)row[i];
            labels[c][0] = c;
            key(x, y, unit, ID_KEY + c, labels[c], AK_NORMAL);
        }
    }
    y = top + 4 * KEY_ROW;
    key(left, y, unit * 2, ID_SYMBOLS, symbols ? L"abc" : L"#+=", AK_NORMAL);
    key(left + unit * 2, y, unit * 2, ID_SHIFT, L"Shift", shifted ? AK_PRIMARY : AK_NORMAL);
    key(left + unit * 4, y, unit * 3, ID_KEY + ' ', L"간격", AK_NORMAL);
    key(left + unit * 7, y, unit * 3 / 2, ID_BACK, L"지움", AK_NORMAL);
    key(left + unit * 7 + unit * 3 / 2, y, unit * 3 - unit * 3 / 2, ID_UNLOCK, L"Enter", AK_PRIMARY);
}

static void paint_lock(void)
{
    static const WCHAR *const days = L"일월화수목금토";
    SYSTEMTIME t;
    WCHAR clock[8] = L"", date[32] = L"", day[2] = {0, 0}, initial[2] = {0, 0};
    const int cx = cv.w / 2, top = cv.h / 8;
    int y;
    GetLocalTime(&t);
    ak_cat_u(clock, 8, t.wHour, 2);
    ak_cat(clock, 8, L":");
    ak_cat_u(clock, 8, t.wMinute, 2);
    ak_cat_u(date, 32, t.wMonth, 1);
    ak_cat(date, 32, L"월 ");
    ak_cat_u(date, 32, t.wDay, 1);
    ak_cat(date, 32, L"일 ");
    day[0] = days[t.wDayOfWeek % 7];
    ak_cat(date, 32, day);
    ak_cat(date, 32, L"요일");

    ak_gradient(&cv, 0, 0, cv.w, cv.h, 0, 0x1B2340, 0x07080F);
    y = cv.h / 2;
    if (keyboard) {                                       /* the keys take the lower part; no clock */
        y = cv.h - 5 * KEY_ROW - 8 - 260;
        if (y < 48) y = 48;
        paint_keyboard(cv.h - 5 * KEY_ROW - 8);
    } else {
        ak_text(&cv, 0, top, cv.w, 100, clock, 88, AK_SEMIBOLD, 0xFFFFFF, DT_CENTER);
        ak_text(&cv, 0, top + 108, cv.w, 30, date, 20, 0, 0xC8CCDC, DT_CENTER);
        ak_button_add(&cv, &bs, cv.w - 160, cv.h - 56, 140, 38, ID_KEYBOARD, L"화면 키보드", AK_NORMAL, 14);
    }
    ak_circle(&cv, (float)cx, (float)y, 38.0f, 0x3A4670);
    initial[0] = user[0] >= 'a' && user[0] <= 'z' ? (WCHAR)(user[0] - 32) : user[0];
    ak_text(&cv, cx - 38, y - 38, 76, 76, initial, 32, AK_SEMIBOLD, 0xFFFFFF, DT_CENTER);
    ak_text(&cv, 0, y + 50, cv.w, 30, user, 20, AK_SEMIBOLD, 0xFFFFFF, DT_CENTER);
    box(cx - 150, y + 96, 300, &fields[0], 1, L"암호 입력 후 Enter", 0x222A46, 0xFFFFFF, 0x9AA0B8, 0);
    ak_button_add(&cv, &bs, cx - 75, y + 150, 150, 38, ID_UNLOCK, L"잠금 해제", AK_PRIMARY, 15);
    ak_text(&cv, 40, y + 200, cv.w - 80, 24, message, 14, 0, message_bad ? 0xFF8A80 : 0xC8CCDC, DT_CENTER);
    if (GetKeyState(VK_CAPITAL) & 1)
        ak_text(&cv, 40, y + 226, cv.w - 80, 24, L"Caps Lock이 켜져 있습니다", 13, 0, 0xFFD54F, DT_CENTER);
}

static void paint_change(void)
{
    static const WCHAR *const hints[3] = {L"지금 암호", L"새 암호 (8자 이상)", L"새 암호 다시"};
    int i;
    ak_clear(&cv, AK_SURFACE);
    ak_text(&cv, 24, 16, cv.w - 48, 28, L"암호 바꾸기", 18, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    for (i = 0; i < 3; ++i) box(24, 56 + i * 52, cv.w - 48, &fields[i], !done_ok && focus == i, hints[i], AK_SURFACE, AK_TEXT, AK_MUTED, 0);
    ak_text(&cv, 24, 214, cv.w - 48, 22, message, 13, 0, message_bad ? AK_DANGER : AK_MUTED, DT_LEFT);
    ak_button_add(&cv, &bs, cv.w - 224, 244, 96, 36, ID_CLOSE, L"닫기", AK_NORMAL, 14);
    ak_button_add(&cv, &bs, cv.w - 120, 244, 96, 36, ID_CHANGE, L"바꾸기", AK_PRIMARY, 14);
}

/* One typed character, from the keyboard or from the lock screen's own keys. */
static void type(HWND w, WPARAM c)
{
    field *f = &fields[mode == MODE_LOCK ? 0 : focus];
    if (mode == MODE_ACCOUNTS && (focus == F_NAME || focus == F_ADMIN) && c != '\b') {
        WCHAR ch = (WCHAR)c;
        if (ch >= 'A' && ch <= 'Z') ch += 32;
        if (((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') && f->len < 31) {
            f->text[f->len++] = ch;
            message = L"";
        }
    } else if (c >= 0x20 && c != 0x7F && f->len < TYPED_MAX) {
        f->text[f->len++] = (WCHAR)c;
        message = L"";
    } else if (c == '\b' && f->len) f->text[--f->len] = 0;
    InvalidateRect(w, NULL, FALSE);
}

static void load_people(void)
{
    if (NtShzToken(SHZ_AUTH_USERS, 0, sizeof people, (ULONG_PTR)&people) < 0) ZeroMemory(&people, sizeof people);
    armed = -1;
}

/* Field text as an account name (ASCII; the kernel accepts a-z 0-9 _ -). */
static void name_of(const field *f, char out[32])
{
    int i;
    ZeroMemory(out, 32);
    for (i = 0; i < f->len && i < 31; ++i) out[i] = (char)f->text[i];
}

static int admin_request(shz_auth_manage *m)
{
    ZeroMemory(m, sizeof *m);
    m->version = SHZ_AUTH_VERSION;
    name_of(&fields[F_ADMIN], m->admin);
    m->admin_bytes = (uint32_t)to_utf8(&fields[F_ADMIN_PASSWORD], m->admin_password);
    return m->admin[0] && m->admin_bytes;
}

static void add_user(HWND w)
{
    shz_auth_manage m;
    LONG st;
    if (!fields[F_NAME].len) say(w, L"새 사용자 이름을 입력하세요.", 1);
    else if (fields[F_NEW].len < 8) say(w, L"암호는 8자 이상이어야 합니다.", 1);
    else if (lstrcmpW(fields[F_NEW].text, fields[F_AGAIN].text)) say(w, L"암호 두 칸이 서로 다릅니다.", 1);
    else if (!admin_request(&m)) say(w, L"관리자 이름과 암호를 입력하세요.", 1);
    else {
        name_of(&fields[F_NAME], m.user);
        m.password_bytes = (uint32_t)to_utf8(&fields[F_NEW], m.password);
        say(w, L"만드는 중…", 0);
        st = NtShzToken(SHZ_AUTH_USER_ADD, (ULONG_PTR)&m, sizeof m, 0);
        wipe(&fields[F_ADMIN_PASSWORD]);
        if (st >= 0) {
            wipe(&fields[F_NAME]);
            wipe(&fields[F_NEW]);
            wipe(&fields[F_AGAIN]);
            load_people();
            say(w, L"사용자를 만들었습니다. 로그아웃하면 로그인할 수 있습니다.", 0);
        } else
            say(w, L"만들지 못했습니다. 관리자 암호와 이름(이미 있는지)을 확인하세요.", 1);
    }
    SecureZeroMemory(&m, sizeof m);
}

static void remove_user(HWND w, int at)
{
    shz_auth_manage m;
    LONG st;
    if (at < 0 || at >= (int)people.count) return;
    if (!admin_request(&m)) {
        armed = -1;
        focus = F_ADMIN_PASSWORD;
        say(w, L"삭제하려면 관리자 암호를 먼저 입력하세요.", 1);
    } else if (armed != at) {
        armed = at;
        say(w, L"한 번 더 누르면 삭제합니다. 파일은 디스크에 남습니다.", 0);
    } else {
        memcpy(m.user, people.user[at].name, 31);
        say(w, L"삭제하는 중…", 0);
        st = NtShzToken(SHZ_AUTH_USER_REMOVE, (ULONG_PTR)&m, sizeof m, 0);
        wipe(&fields[F_ADMIN_PASSWORD]);
        load_people();
        say(w, st >= 0 ? L"삭제했습니다." : L"삭제하지 못했습니다. 관리자 암호를 확인하세요.", st < 0);
    }
    SecureZeroMemory(&m, sizeof m);
}

static void paint_accounts(void)
{
    static const WCHAR *const hints[FIELDS] = {L"새 사용자 이름 (a-z, 0-9)", L"암호 (8자 이상)", L"암호 다시",
                                               L"관리자 이름", L"관리자 암호"};
    static const int tops[FIELDS] = {56, 104, 152, 236, 284};
    WCHAR name[32];
    int i, k, y;
    ak_clear(&cv, AK_SURFACE);
    ak_text(&cv, 24, 16, 220, 28, L"사용자 계정", 18, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    for (i = 0; i < (int)people.count && i < 16; ++i) {
        const int admin = people.user[i].roles & 1;
        y = 52 + i * 28;
        for (k = 0; k < 31 && people.user[i].name[k]; ++k) name[k] = (WCHAR)people.user[i].name[k];
        name[k] = 0;
        ak_text(&cv, 24, y, 110, 26, name, 14, people.user[i].uid == people.current_uid ? AK_SEMIBOLD : 0, AK_TEXT, DT_LEFT);
        ak_text(&cv, 136, y, 60, 26, people.user[i].uid == people.current_uid ? L"나" : admin ? L"관리자" : L"일반",
                12, 0, AK_MUTED, DT_LEFT);
        if (people.user[i].uid != people.current_uid && people.user[i].uid != people.owner_uid)
            ak_button_add(&cv, &bs, 192, y, 72, 24, ID_REMOVE + i, armed == i ? L"정말 삭제" : L"삭제",
                          armed == i ? AK_DESTRUCTIVE : AK_NORMAL, 12);
    }
    ak_text(&cv, 290, 16, cv.w - 314, 28, L"사용자 추가", 15, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    ak_text(&cv, 290, 204, cv.w - 314, 28, L"관리자 확인", 15, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    for (i = 0; i < FIELDS; ++i)
        box(290, tops[i], cv.w - 314, &fields[i], focus == i, hints[i], AK_SURFACE, AK_TEXT, AK_MUTED,
            i == F_NAME || i == F_ADMIN);
    ak_button_add(&cv, &bs, cv.w - 120, 336, 96, 36, ID_ADD, L"추가", AK_PRIMARY, 14);
    ak_text(&cv, 24, cv.h - 92, cv.w - 48, 22, message, 13, 0, message_bad ? AK_DANGER : AK_MUTED, DT_LEFT);
    ak_button_add(&cv, &bs, 24, cv.h - 56, 110, 36, ID_SIGNOUT, L"로그아웃", AK_NORMAL, 14);
    ak_button_add(&cv, &bs, cv.w - 120, cv.h - 56, 96, 36, ID_CLOSE, L"닫기", AK_NORMAL, 14);
}

static void command(HWND w, int id)
{
    if (id >= ID_KEY) { type(w, (WPARAM)(id - ID_KEY)); shifted = 0; return; }
    if (id == ID_BACK) { type(w, '\b'); return; }
    if (id == ID_KEYBOARD) keyboard = 1;
    else if (id == ID_SHIFT) shifted = !shifted;
    else if (id == ID_SYMBOLS) symbols = !symbols;
    if (id == ID_KEYBOARD || id == ID_SHIFT || id == ID_SYMBOLS) { InvalidateRect(w, NULL, FALSE); return; }
    if (id == ID_UNLOCK) unlock(w);
    else if (id == ID_CHANGE && !done_ok) change_password(w);
    else if (id == ID_ADD) add_user(w);
    else if (id >= ID_REMOVE) remove_user(w, id - ID_REMOVE);
    else if (id == ID_SIGNOUT) {
        if (!ExitWindowsEx(EWX_LOGOFF, 0)) say(w, L"로그아웃할 수 없습니다.", 1);
    } else if (id == ID_CLOSE) DestroyWindow(w);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, i;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 500, NULL); return 0;
    case WM_TIMER:
        if (mode == MODE_LOCK) {
            if (GetForegroundWindow() != w) { SetForegroundWindow(w); SetFocus(w); }
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            ak_buttons_reset(&bs);
            if (mode == MODE_PASSWORD) paint_change();
            else if (mode == MODE_ACCOUNTS) paint_accounts();
            else paint_lock();
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_CHAR:
        if (GetKeyState(VK_LWIN) < 0 || GetKeyState(VK_RWIN) < 0) return 0;   /* Win shortcuts type nothing */
        type(w, wp);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_RETURN) submit(w);
        else if (wp == VK_ESCAPE) {
            if (mode != MODE_LOCK) DestroyWindow(w);
            else { wipe(&fields[0]); message = L""; InvalidateRect(w, NULL, FALSE); }
        } else if (wp == VK_TAB && mode != MODE_LOCK) {
            const int n = mode == MODE_ACCOUNTS ? FIELDS : 3;
            focus = (focus + (GetKeyState(VK_SHIFT) < 0 ? n - 1 : 1)) % n;
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN:
        if (mode == MODE_PASSWORD)
            for (i = 0; i < 3; ++i)
                if ((short)HIWORD(lp) >= 56 + i * 52 && (short)HIWORD(lp) < 96 + i * 52) focus = i;
        if (mode == MODE_ACCOUNTS && (short)LOWORD(lp) >= 290) {
            static const int tops[FIELDS] = {56, 104, 152, 236, 284};
            for (i = 0; i < FIELDS; ++i)
                if ((short)HIWORD(lp) >= tops[i] && (short)HIWORD(lp) < tops[i] + 40) focus = i;
        }
        ak_mouse(&bs, w, m, lp);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
        if ((id = ak_mouse(&bs, w, m, lp)) != 0) command(w, id);
        return 0;
    case WM_CLOSE:
        if (mode != MODE_LOCK) DestroyWindow(w);      /* the lock screen does not close (Alt+F4) */
        return 0;
    case WM_DESTROY:
        for (i = 0; i < FIELDS; ++i) wipe(&fields[i]);
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    const WCHAR *line = GetCommandLineW(), *s;
    WCHAR arg[16];
    HWND w;
    int n = 0;
    if (!ak_argument(arg, 16)) return 2;
    if (!lstrcmpiW(arg, L"--accounts")) {
        int i;
        mode = MODE_ACCOUNTS;
        load_people();
        for (i = 0; i < (int)people.count; ++i)          /* suggest yourself if an administrator, else the first account */
            if (people.user[i].uid == people.current_uid && (people.user[i].roles & 1)) break;
        if (i == (int)people.count) i = 0;
        for (n = 0; people.count && n < 31 && people.user[i].name[n]; ++n) fields[F_ADMIN].text[n] = (WCHAR)people.user[i].name[n];
        fields[F_ADMIN].len = n;
        w = ak_window(L"ShzAccounts", L"사용자 계정", proc, 600, 560, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU);
        if (!w) return 1;
        return ak_run();
    }
    if (!lstrcmpiW(arg, L"--password")) {
        mode = MODE_PASSWORD;
        w = ak_window(L"ShzPassword", L"암호 바꾸기", proc, 420, 300, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU);
        if (!w) return 1;
        return ak_run();
    }
    if (lstrcmpiW(arg, L"--user")) return 2;
    for (s = line; *s; ++s)
        if (s[0] == '-' && s[1] == '-' && s[2] == 'u') {
            while (*s && *s != ' ') ++s;
            while (*s == ' ') ++s;
            while (*s && *s != ' ' && n < 32) user[n++] = *s++;
            break;
        }
    {
        WNDCLASSEXW wc;
        ZeroMemory(&wc, sizeof wc);
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        wc.lpszClassName = L"ShzLockScreen";
        RegisterClassExW(&wc);
        w = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"잠금", WS_POPUP, 0, 0, GetSystemMetrics(SM_CXSCREEN),
                            GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
    }
    if (!w) return 1;
    keyboard = GetSystemMetrics(SM_CONVERTIBLESLATEMODE) == 0;        /* tablet mode */
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);
    SetFocus(w);
    UpdateWindow(w);
    return ak_run();
}
