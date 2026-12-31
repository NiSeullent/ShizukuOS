/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 샌드박스 (SANDBOX.EXE): a separate space behind its own password, with its own files, programs, settings and
 * clipboard. Kernel64 enforces the walls (kernel64/box.c); vault.c keeps the files encrypted while it is locked.
 *
 * The files live in the box's RAM directory only while it is open. Every few seconds, and when it is locked, changed
 * files are encrypted into the vault. Keys and the password are only ever in this process's memory. */
#include "appkit.h"
#include <windowsx.h>
#include "mbedtls/platform_util.h"
#include "shzbox.h"
#include "store.h"

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x11
#endif
#define WIN_W 760
#define WIN_H 540
#define SIDE 168
#define ROW 34

enum { S_SETUP, S_RECOVERY, S_LOCKED, S_OPEN, S_PASSWORD, S_DELETE };
enum { T_APPS, T_FILES, T_SETTINGS };
enum { F_NONE, F_PW, F_PW2, F_CUR };
enum {
    ID_CREATE = 1, ID_RECOVERY_TOGGLE, ID_UNLOCK, ID_THROWAWAY, ID_NOTED, ID_LOCK,
    ID_TAB0, ID_TAB1, ID_TAB2, ID_F_PW, ID_F_PW2, ID_F_CUR,
    ID_IMPORT, ID_IMPORT_MOVE, ID_EXPORT, ID_OPEN, ID_REMOVE,
    ID_NET, ID_CLIP, ID_MINLOCK, ID_AUTO0, ID_AUTO1, ID_AUTO2, ID_AUTO3, ID_CHANGE, ID_HIDE, ID_DELETE,
    ID_OK, ID_CANCEL, ID_DISCARD, ID_NEWKEY,
    ID_APP = 100, ID_SHOW = 140, ID_END = 160, ID_ROW = 200
};

typedef struct { WCHAR text[65]; int n; } field;

static const struct app { const WCHAR *exe, *name; const char *icon; } APPS[] = {
    { L"EDITOR.EXE", L"편집기", "editor" }, { L"PAINT.EXE", L"그림판", "paint" }, { L"CALC.EXE", L"계산기", "calculator" },
    { L"CLOCK.EXE", L"시계", "clock" }, { L"MUSIC.EXE", L"음악", "music" }, { L"SAPPHIRE.EXE", L"Sapphire", "photos" },
    { L"ARCHIVE.EXE", L"압축", "archive" }, { L"CHARMAP.EXE", L"문자표", "charmap" }, { L"GAMES.EXE", L"지뢰 찾기", "mines" },
    { L"SNAKE.EXE", L"뱀 게임", "snake" }, { L"REVERSI.EXE", L"리버시", "reversi" }, { L"SUDOKU.EXE", L"스도쿠", "sudoku" },
    { L"CMD.EXE", L"터미널", "terminal" },
};
#define NAPPS ((int)(sizeof APPS / sizeof APPS[0]))

static HWND win;
static ak_canvas cv;
static ak_buttons bs;
static int state = S_LOCKED, tab = T_APPS, focus = F_PW;
static field pw, pw2, cur;
static int want_recovery = 1;
static char recovery[VAULT_RECOVERY_CHARS];
static const vault_io *io;
static vault *vlt;                      /* NULL while locked, and in a throwaway box */
static uint32_t box;                    /* 0 while locked */
static int throwaway;
static uint32_t box_flags;
static char box_root[64];
static WCHAR home[STORE_PATH];
static uint32_t pids[SHZ_BOX_MAX_PIDS], npids;
static WCHAR titles[SHZ_BOX_MAX_PIDS][48];
static HWND tops[SHZ_BOX_MAX_PIDS];
static const WCHAR *message;            /* the line under the fields, or the banner */
static int message_bad;
static int busy, failures, selected = -1, scroll, ticks, save_failed, screen_locked;
static DWORD wait_until;

/* ---------------------------------------------------------------- small helpers */
static void say(const WCHAR *s, int bad) { message = s; message_bad = bad; }
static void refresh(void) { InvalidateRect(win, NULL, FALSE); }
static void clear_field(field *f) { mbedtls_platform_zeroize(f, sizeof *f); }
static void clear_fields(void) { clear_field(&pw); clear_field(&pw2); clear_field(&cur); }

static int utf8(const field *f, char *out, int cap)
{
    const int n = f->n ? WideCharToMultiByte(CP_UTF8, 0, f->text, f->n, out, cap, NULL, NULL) : 0;
    return n;
}

static void working(const WCHAR *what)
{
    busy = 1;
    say(what, 0);
    refresh();
    UpdateWindow(win);
}

static int box_call(shz_box_request *r, uint32_t op)
{
    r->version = SHZ_BOX_VERSION;
    r->size = sizeof *r;
    r->op = op;
    r->box = op == SHZ_BOX_CREATE || op == SHZ_BOX_RAISE ? 0 : box;
    return NtShzBox(r, sizeof *r);
}

/* ---------------------------------------------------------------- the box */
static int box_start(uint32_t flags)
{
    shz_box_request r;
    ZeroMemory(&r, sizeof r);
    r.flags = flags;
    if (box_call(&r, SHZ_BOX_CREATE) < 0) return 0;
    box = r.box;
    box_flags = flags;
    CopyMemory(box_root, r.root, sizeof box_root);
    MultiByteToWideChar(CP_UTF8, 0, box_root, -1, home, STORE_PATH - 8);
    lstrcatW(home, L"\\Home");
    return 1;
}

static BOOL CALLBACK find_window(HWND h, LPARAM lp)
{
    DWORD pid = 0;
    uint32_t i;
    (void)lp;
    GetWindowThreadProcessId(h, &pid);
    if (!IsWindowVisible(h) && !IsIconic(h)) return TRUE;
    for (i = 0; i < npids; ++i)
        if (pids[i] == pid && !tops[i] && !GetWindow(h, GW_OWNER)) {
            tops[i] = h;
            GetWindowTextW(h, titles[i], 48);
        }
    return TRUE;
}

static int box_info(uint64_t *idle_ms)
{
    shz_box_request r;
    ZeroMemory(&r, sizeof r);
    if (!box || box_call(&r, SHZ_BOX_INFO) < 0) return 0;
    npids = r.count < SHZ_BOX_MAX_PIDS ? r.count : SHZ_BOX_MAX_PIDS;
    CopyMemory(pids, r.pids, sizeof pids);
    ZeroMemory(tops, sizeof tops);
    ZeroMemory(titles, sizeof titles);
    EnumWindows(find_window, 0);
    screen_locked = (r.flags & SHZ_BOXF_SCREEN_LOCKED) != 0;
    if (idle_ms) *idle_ms = r.idle_ms;
    return 1;
}

static void wait_programs(DWORD ms)
{
    const DWORD end = GetTickCount() + ms;
    while (box_info(NULL) && npids && (LONG)(end - GetTickCount()) > 0) {
        MSG m;
        while (PeekMessageW(&m, NULL, WM_PAINT, WM_PAINT, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(100);
    }
}

/* Asks the programs to close, then ends the ones that stay. */
static void box_quiet(void)
{
    shz_box_request r;
    uint32_t i;
    if (!box_info(NULL) || !npids) return;
    for (i = 0; i < npids; ++i)
        if (tops[i]) PostMessageW(tops[i], WM_CLOSE, 0, 0);
    wait_programs(3000);
    ZeroMemory(&r, sizeof r);
    box_call(&r, SHZ_BOX_STOP);
    wait_programs(3000);
}

static void box_end(void)
{
    shz_box_request r;
    int i;
    if (!box) return;
    for (i = 0; i < 50; ++i) {
        ZeroMemory(&r, sizeof r);
        if (box_call(&r, SHZ_BOX_DESTROY) != 0x103 /* STATUS_PENDING */) break;
        Sleep(100);
    }
    box = 0;
    npids = 0;
    store_forget();
}

static int launch(const WCHAR *exe, const WCHAR *argument)
{
    shz_box_request r;
    WCHAR command[512];
    ZeroMemory(&r, sizeof r);
    if (lstrlenW(exe) + (argument ? lstrlenW(argument) : 0) + 8 >= 512) return 0;
    lstrcpyW(command, L"\"");
    lstrcatW(command, exe);
    lstrcatW(command, L"\"");
    if (argument) { lstrcatW(command, L" \""); lstrcatW(command, argument); lstrcatW(command, L"\""); }
    if (!WideCharToMultiByte(CP_UTF8, 0, exe, -1, r.image, sizeof r.image, NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, 0, command, -1, r.command, sizeof r.command, NULL, NULL)) return 0;
    return box_call(&r, SHZ_BOX_LAUNCH) >= 0;
}

static void app_path(WCHAR *out, const WCHAR *exe)
{
    lstrcpyW(out, L"C:\\SHZ\\SYS64\\");
    lstrcatW(out, exe);
}

static int installed(int i)
{
    WCHAR p[MAX_PATH];
    app_path(p, APPS[i].exe);
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

/* ---------------------------------------------------------------- save, lock, unlock */
static int save(void)
{
    int st;
    if (!box) return 1;
    st = store_sync(vlt, home);
    if (st && vlt) {
        save_failed = 1;
        say(st == VAULT_ELIMIT || st == VAULT_EINVAL ? L"저장하지 못한 파일이 있어요(이름이나 개수 제한)."
                                                     : L"저장하지 못했어요. 남은 공간을 확인해 주세요.", 1);
        return 0;
    }
    if (save_failed) say(NULL, 0);
    save_failed = 0;
    return 1;
}

static void forget_vault(void)
{
    vault_close(vlt);
    vlt = NULL;
}

/* Returns 0 when the files could not be saved: the box then stays open so that nothing is lost. */
static int lock(int discard)
{
    if (box) {
        if (vlt && !discard) working(L"저장하고 잠그는 중…");
        box_quiet();
        if (vlt && !discard && !save()) { busy = 0; refresh(); return 0; }
        box_end();
    }
    forget_vault();
    clear_fields();
    mbedtls_platform_zeroize(recovery, sizeof recovery);
    throwaway = 0;
    selected = -1;
    scroll = 0;
    save_failed = 0;
    busy = 0;
    tab = T_APPS;
    state = vault_exists(io) ? S_LOCKED : S_SETUP;
    focus = F_PW;
    say(NULL, 0);
    refresh();
    return 1;
}

static int open_box(const vault_settings *s)
{
    const uint32_t flags = (s->flags & VAULT_SET_NET ? SHZ_BOXF_NET : 0) | (s->flags & VAULT_SET_CLIPBOARD ? SHZ_BOXF_CLIPBOARD : 0);
    if (!box_start(flags)) return 0;
    if (vlt && store_materialize(vlt, home)) {
        box_end();
        return 0;
    }
    if (!vlt) store_sync(NULL, home);
    return 1;
}

static void unlock(void)
{
    char secret[256];
    int n, st;
    vault_settings s;
    if (!pw.n) { say(L"비밀번호를 입력해 주세요.", 1); refresh(); return; }
    if ((LONG)(wait_until - GetTickCount()) > 0) { say(L"잠시 뒤에 다시 시도해 주세요.", 1); refresh(); return; }
    working(L"확인하는 중…");
    n = utf8(&pw, secret, sizeof secret);
    st = vault_open(io, &vlt, secret, (size_t)n);
    mbedtls_platform_zeroize(secret, sizeof secret);
    busy = 0;
    clear_fields();
    if (st) {
        if (st == VAULT_EAUTH) {
            if (++failures >= 5) wait_until = GetTickCount() + (failures > 10 ? 60000u : (DWORD)(failures - 4) * 5000u);
            say(L"비밀번호가 맞지 않아요.", 1);
        } else
            say(st == VAULT_ECORRUPT ? L"보관함이 손상되었어요. 파일은 지우지 않았어요." : L"보관함을 읽지 못했어요.", 1);
        refresh();
        return;
    }
    failures = 0;
    s = vault_get_settings(vlt);
    working(L"파일을 푸는 중…");
    if (!open_box(&s)) {
        forget_vault();
        busy = 0;
        say(L"샌드박스를 열지 못했어요. 파일이 손상되었거나 메모리가 부족해요.", 1);
        refresh();
        return;
    }
    busy = 0;
    state = S_OPEN;
    tab = T_APPS;
    focus = F_NONE;
    say(store_volatile() ? L"이 컴퓨터에는 저장 공간이 없어 전원을 끄면 샌드박스도 사라져요." : NULL, 0);
    refresh();
}

static void create(void)
{
    char secret[256], again[256];
    int n, m, st;
    vault_settings s;
    n = utf8(&pw, secret, sizeof secret);
    m = utf8(&pw2, again, sizeof again);
    if (pw.n < 4) say(L"비밀번호는 4자 이상이어야 해요.", 1);
    else if (n != m || memcmp(secret, again, (size_t)n)) say(L"두 비밀번호가 서로 달라요.", 1);
    else {
        working(L"보관함을 만드는 중…");
        st = vault_create(io, &vlt, secret, (size_t)n, want_recovery ? recovery : NULL, VAULT_ITERATIONS);
        busy = 0;
        clear_fields();
        if (st) say(L"보관함을 만들지 못했어요.", 1);
        else if (want_recovery) { state = S_RECOVERY; say(NULL, 0); }
        else {
            s = vault_get_settings(vlt);
            if (open_box(&s)) { state = S_OPEN; focus = F_NONE; say(NULL, 0); }
            else { forget_vault(); state = S_LOCKED; say(L"샌드박스를 열지 못했어요.", 1); }
        }
    }
    mbedtls_platform_zeroize(secret, sizeof secret);
    mbedtls_platform_zeroize(again, sizeof again);
    refresh();
}

static void start_throwaway(void)
{
    vault_settings s = { 0, 0 };
    clear_fields();
    throwaway = 1;
    if (!open_box(&s)) { throwaway = 0; say(L"샌드박스를 열지 못했어요.", 1); refresh(); return; }
    state = S_OPEN;
    tab = T_APPS;
    focus = F_NONE;
    say(L"일회용: 닫으면 여기서 만든 것은 모두 사라져요.", 0);
    refresh();
}

/* The current password again, before changing it or deleting everything. */
static int confirm_current(void)
{
    char secret[256];
    vault *probe = NULL;
    int n, st;
    if (!save()) return 0;
    working(L"확인하는 중…");
    n = utf8(&cur, secret, sizeof secret);
    st = vault_open(io, &probe, secret, (size_t)n);
    mbedtls_platform_zeroize(secret, sizeof secret);
    vault_close(probe);
    busy = 0;
    clear_field(&cur);
    if (st) { say(L"지금 비밀번호가 맞지 않아요.", 1); return 0; }
    say(NULL, 0);
    return 1;
}

static void change_password(int new_key)
{
    char secret[256], again[256];
    int n, m;
    n = utf8(&pw, secret, sizeof secret);
    m = utf8(&pw2, again, sizeof again);
    if (pw.n < 4) say(L"새 비밀번호는 4자 이상이어야 해요.", 1);
    else if (n != m || memcmp(secret, again, (size_t)n)) say(L"새 비밀번호가 서로 달라요.", 1);
    else if (confirm_current()) {
        working(L"바꾸는 중…");
        if (vault_change_password(vlt, secret, (size_t)n, new_key ? recovery : NULL)) say(L"바꾸지 못했어요.", 1);
        else {
            state = new_key ? S_RECOVERY : S_OPEN;
            focus = F_NONE;
            say(new_key ? NULL : L"비밀번호를 바꿨어요.", 0);
        }
        busy = 0;
        clear_fields();
    }
    mbedtls_platform_zeroize(secret, sizeof secret);
    mbedtls_platform_zeroize(again, sizeof again);
    refresh();
}

static void delete_all(void)
{
    if (!confirm_current()) { refresh(); return; }
    box_quiet();
    box_end();
    forget_vault();
    if (vault_destroy(io)) say(L"일부 파일을 지우지 못했어요.", 1);
    state = S_SETUP;
    focus = F_PW;
    refresh();
}

/* ---------------------------------------------------------------- files */
static const store_item *row_item(int row)
{
    uint32_t i;
    int n = 0;
    for (i = 0; i < store_count(); ++i) {
        const store_item *it = store_at(i);
        if (it->dir || !strncmp(it->path, "AppData/", 8)) continue;
        if (n++ == row) return it;
    }
    return NULL;
}

static int rows(void)
{
    int n = 0;
    while (row_item(n)) ++n;
    return n;
}

static void files_refresh(void)
{
    if (box) store_sync(vlt, home);
}

static void import_file(int move)
{
    WCHAR from[STORE_PATH], to[STORE_PATH], name[MAX_PATH];
    int i;
    if (!ak_pick_file(win, move ? L"샌드박스로 옮길 파일" : L"가져올 파일", NULL, 0, NULL, from, STORE_PATH)) return;
    if (!box) return;                                       /* it locked itself while the dialog was open */
    lstrcpynW(name, store_base_name(from), MAX_PATH - 8);
    wsprintfW(to, L"%s\\%s", home, name);
    for (i = 2; i < 100 && GetFileAttributesW(to) != INVALID_FILE_ATTRIBUTES; ++i) wsprintfW(to, L"%s\\(%d) %s", home, i, name);
    working(L"가져오는 중…");
    if (!CopyFileW(from, to, TRUE)) say(L"가져오지 못했어요.", 1);
    else if (!save()) { /* save() explains; the original stays */ }
    else if (move && vlt && !DeleteFileW(from)) say(L"복사했지만 원본은 지우지 못했어요.", 1);
    else say(move && vlt ? L"옮겨 왔어요." : L"가져왔어요.", 0);
    busy = 0;
    refresh();
}

static void with_selected(int id)
{
    const store_item *it = row_item(selected);
    WCHAR path[STORE_PATH], out[STORE_PATH], exe[MAX_PATH];
    const WCHAR *ext = L"", *p;
    if (!it) { say(L"먼저 파일을 골라 주세요.", 1); refresh(); return; }
    store_win_path(path, home, it->path);
    if (id == ID_EXPORT) {
        if (!ak_pick_file(win, L"샌드박스 밖으로 내보내기", NULL, 1, store_base_name(path), out, STORE_PATH)) return;
        if (!box) return;
        say(CopyFileW(path, out, FALSE) ? L"내보냈어요. 내보낸 파일은 암호화되지 않아요." : L"내보내지 못했어요.", 0);
    } else if (id == ID_REMOVE) {
        if (DeleteFileW(path)) { selected = -1; say(L"지웠어요.", 0); files_refresh(); }
        else say(L"지우지 못했어요. 열려 있는지 확인해 주세요.", 1);
    } else {
        for (p = path; *p; ++p) if (*p == L'.') ext = p;
        if (!lstrcmpiW(ext, L".exe")) { if (!launch(path, NULL)) say(L"실행하지 못했어요.", 1); }
        else {
            const WCHAR *app = !lstrcmpiW(ext, L".png") || !lstrcmpiW(ext, L".jpg") || !lstrcmpiW(ext, L".bmp") ? L"SAPPHIRE.EXE"
                             : !lstrcmpiW(ext, L".wav") || !lstrcmpiW(ext, L".mp3") ? L"MUSIC.EXE"
                             : !lstrcmpiW(ext, L".zip") ? L"ARCHIVE.EXE" : L"EDITOR.EXE";
            app_path(exe, app);
            if (!launch(exe, path)) say(L"열지 못했어요.", 1);
        }
    }
    refresh();
}

/* ---------------------------------------------------------------- settings */
static void toggle_setting(uint32_t bit)
{
    vault_settings s = { 0, 0 };
    shz_box_request r;
    if (vlt) s = vault_get_settings(vlt);
    else s.flags = (box_flags & SHZ_BOXF_NET ? VAULT_SET_NET : 0) | (box_flags & SHZ_BOXF_CLIPBOARD ? VAULT_SET_CLIPBOARD : 0);
    s.flags ^= bit;
    if (vlt) { vault_set_settings(vlt, &s); save(); }
    ZeroMemory(&r, sizeof r);
    r.flags = (s.flags & VAULT_SET_NET ? SHZ_BOXF_NET : 0) | (s.flags & VAULT_SET_CLIPBOARD ? SHZ_BOXF_CLIPBOARD : 0);
    if (box && box_call(&r, SHZ_BOX_SET_FLAGS) >= 0) box_flags = r.flags;
    refresh();
}

static int hidden_marker(WCHAR *out)
{
    DWORD n = GetEnvironmentVariableW(L"APPDATA", out, MAX_PATH - 40);
    if (!n || n >= MAX_PATH - 40) return 0;
    lstrcatW(out, L"\\macRust");
    CreateDirectoryW(out, NULL);
    lstrcatW(out, L"\\sandbox-hidden");
    return 1;
}

static int is_hidden(void)
{
    WCHAR p[MAX_PATH];
    return hidden_marker(p) && GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

static void toggle_hidden(void)
{
    WCHAR p[MAX_PATH];
    HANDLE h;
    if (!hidden_marker(p)) { say(L"로그인한 계정에서만 숨길 수 있어요.", 1); refresh(); return; }
    if (is_hidden()) {
        DeleteFileW(p);
        say(L"다음에 로그인할 때부터 다시 보여요.", 0);
    } else {
        h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        say(L"다음 로그인부터 숨겨요. 검색(Win+R)에 sandbox.exe를 입력하면 열려요.", 0);
    }
    refresh();
}

/* ---------------------------------------------------------------- drawing */
static void title(int y, const WCHAR *t, const WCHAR *sub)
{
    ak_text(&cv, 20, y, cv.w - 40, 34, t, 22, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    if (sub) ak_text(&cv, 80, y + 38, cv.w - 160, 40, sub, 13, AK_REGULAR, AK_MUTED, DT_CENTER | DT_WORDBREAK);
}

static void field_draw(int x, int y, int w, int id, int which, const field *f, const WCHAR *hint)
{
    WCHAR dots[66];
    int i;
    ak_rect(&cv, x, y, w, 36, 8, AK_SURFACE);
    ak_frame(&cv, x, y, w, 36, 8, focus == which ? AK_ACCENT : AK_BORDER);
    for (i = 0; i < f->n && i < 40; ++i) dots[i] = L'●';
    if (focus == which) dots[i++] = L'▏';
    dots[i] = 0;
    if (f->n || focus == which) ak_text(&cv, x + 12, y, w - 24, 36, dots, 14, AK_REGULAR, AK_TEXT, DT_LEFT);
    else ak_text(&cv, x + 12, y, w - 24, 36, hint, 14, AK_REGULAR, AK_FAINT, DT_LEFT);
    ak_hotspot(&bs, x, y, w, 36, id);
}

static void check_draw(int x, int y, int w, int id, const WCHAR *label, int on)
{
    ak_rect(&cv, x, y + 3, 20, 20, 6, on ? AK_ACCENT : AK_CONTROL);
    if (!on) ak_frame(&cv, x, y + 3, 20, 20, 6, AK_BORDER);
    else ak_symbol(&cv, AK_SYM_CHECK, x + 10.0f, y + 13.0f, 14, AK_ON_ACCENT);
    ak_text(&cv, x + 30, y, w - 30, 26, label, 13, AK_REGULAR, AK_TEXT, DT_LEFT);
    ak_hotspot(&bs, x, y, w, 26, id);
}

static void message_draw(int x, int y, int w)
{
    if (message) ak_text(&cv, x, y, w, 36, message, 13, AK_MEDIUM, message_bad ? AK_DANGER : AK_MUTED, DT_CENTER | DT_WORDBREAK);
}

static void paint_setup(void)
{
    const int x = (cv.w - 320) / 2;
    ak_app_icon(&cv, "sandbox", cv.w / 2 - 36, 22, 72);
    title(100, L"샌드박스 만들기", L"비밀번호 뒤에 따로 두는 공간이에요. 파일, 앱, 설정, 클립보드가 바깥과 나뉘어요.");
    field_draw(x, 190, 320, ID_F_PW, F_PW, &pw, L"새 비밀번호");
    field_draw(x, 234, 320, ID_F_PW2, F_PW2, &pw2, L"비밀번호 다시 입력");
    check_draw(x, 280, 320, ID_RECOVERY_TOGGLE, L"비밀번호를 잊을 때 쓸 복구 키 만들기", want_recovery);
    ak_text(&cv, x - 40, 312, 400, 40, want_recovery ? L"비밀번호와 복구 키를 모두 잃으면 안의 파일은 누구도 되살릴 수 없어요."
            : L"복구 키가 없으면, 비밀번호를 잊는 순간 안의 파일은 영영 사라져요.", 12, AK_REGULAR, AK_WARN, DT_CENTER | DT_WORDBREAK);
    ak_button_add(&cv, &bs, x, 362, 320, 40, ID_CREATE, L"만들기", AK_PRIMARY, 14);
    message_draw(x - 40, 408, 400);
    ak_button_add(&cv, &bs, x + 80, 452, 160, 32, ID_THROWAWAY, L"일회용으로 열기", AK_FLAT, 13);
}

static void paint_locked(void)
{
    const int x = (cv.w - 320) / 2;
    ak_app_icon(&cv, "sandbox", cv.w / 2 - 44, 56, 88);
    title(154, L"샌드박스가 잠겨 있어요", L"비밀번호 또는 복구 키를 입력하세요.");
    field_draw(x, 244, 320, ID_F_PW, F_PW, &pw, L"비밀번호");
    ak_button_add(&cv, &bs, x, 290, 320, 40, ID_UNLOCK, L"열기", AK_PRIMARY, 14);
    message_draw(x - 40, 340, 400);
    ak_button_add(&cv, &bs, x + 80, 430, 160, 32, ID_THROWAWAY, L"일회용으로 열기", AK_FLAT, 13);
}

static void paint_recovery(void)
{
    WCHAR key[VAULT_RECOVERY_CHARS];
    int i;
    for (i = 0; i < (int)VAULT_RECOVERY_CHARS; ++i) key[i] = (WCHAR)recovery[i];
    ak_app_icon(&cv, "sandbox", cv.w / 2 - 36, 50, 72);
    title(132, L"복구 키를 적어 두세요", L"이 키는 지금 한 번만 보여요. 비밀번호를 잊으면 이 키로 열 수 있어요.");
    ak_card(&cv, 120, 232, cv.w - 240, 96, 12);
    key[19] = 0;                                        /* two lines of four groups */
    ak_text(&cv, 120, 244, cv.w - 240, 34, key, 20, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    ak_text(&cv, 120, 282, cv.w - 240, 34, key + 20, 20, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    mbedtls_platform_zeroize(key, sizeof key);
    ak_button_add(&cv, &bs, (cv.w - 240) / 2, 360, 240, 40, ID_NOTED, L"적어 두었어요", AK_PRIMARY, 14);
}

static void paint_password(void)
{
    const int x = (cv.w - 320) / 2;
    title(56, state == S_PASSWORD ? L"비밀번호 바꾸기" : L"샌드박스 삭제",
          state == S_PASSWORD ? L"지금 비밀번호와 새 비밀번호를 입력하세요."
                              : L"안의 파일과 설정이 모두 지워지고 되돌릴 수 없어요.");
    field_draw(x, 160, 320, ID_F_CUR, F_CUR, &cur, L"지금 비밀번호");
    if (state == S_PASSWORD) {
        field_draw(x, 204, 320, ID_F_PW, F_PW, &pw, L"새 비밀번호");
        field_draw(x, 248, 320, ID_F_PW2, F_PW2, &pw2, L"새 비밀번호 다시 입력");
        ak_button_add(&cv, &bs, x, 300, 320, 40, ID_OK, L"바꾸기", AK_PRIMARY, 14);
        ak_button_add(&cv, &bs, x, 346, 320, 32, ID_NEWKEY, L"바꾸고 복구 키도 새로 만들기", AK_NORMAL, 13);
    } else
        ak_button_add(&cv, &bs, x, 300, 320, 40, ID_OK, L"모두 삭제", AK_DESTRUCTIVE, 14);
    ak_button_add(&cv, &bs, x + 80, 392, 160, 32, ID_CANCEL, L"취소", AK_FLAT, 13);
    message_draw(x - 40, 432, 400);
}

static void paint_apps(int x, int w)
{
    int i, n = 0, y;
    const int per = 4, cw = (w - 16) / per;
    for (i = 0; i < NAPPS; ++i) {
        if (!installed(i)) continue;
        const int cx = x + 8 + (n % per) * cw, cy = 56 + (n / per) * 84;
        ak_face(&cv, &bs, cx + 4, cy, cw - 8, 80, ID_APP + i, AK_FLAT, 12);
        ak_app_icon(&cv, APPS[i].icon, cx + cw / 2 - 22, cy + 8, 44);
        ak_text(&cv, cx, cy + 54, cw, 22, APPS[i].name, 12, AK_REGULAR, AK_TEXT, DT_CENTER);
        ++n;
    }
    y = 56 + ((n + per - 1) / per) * 84 + 8;
    ak_text(&cv, x + 16, y, w - 32, 24, npids ? L"실행 중" : L"실행 중인 앱이 없어요.", 13, AK_SEMIBOLD, AK_MUTED, DT_LEFT);
    y += 28;
    for (i = 0; i < (int)npids && y + ROW < cv.h - 36; ++i, y += ROW) {
        ak_text(&cv, x + 16, y, w - 180, ROW, titles[i][0] ? titles[i] : L"(창 없음)", 13, AK_REGULAR, AK_TEXT,
                DT_LEFT | DT_END_ELLIPSIS);
        if (tops[i]) {
            ak_button_add(&cv, &bs, x + w - 152, y + 3, 64, 28, ID_SHOW + i, L"보기", AK_NORMAL, 12);
            ak_button_add(&cv, &bs, x + w - 80, y + 3, 64, 28, ID_END + i, L"닫기", AK_NORMAL, 12);
        }
    }
}

static void paint_files(int x, int w)
{
    const int total = rows(), top = 100, visible = (cv.h - top - 40) / ROW;
    int i;
    ak_button_add(&cv, &bs, x + 16, 56, 84, 30, ID_IMPORT, L"가져오기", AK_PRIMARY, 12);
    ak_button_add(&cv, &bs, x + 106, 56, 84, 30, ID_IMPORT_MOVE, L"옮겨 오기", AK_NORMAL, 12);
    ak_button_add(&cv, &bs, x + 200, 56, 72, 30, ID_OPEN, L"열기", AK_NORMAL, 12);
    ak_button_add(&cv, &bs, x + 278, 56, 84, 30, ID_EXPORT, L"내보내기", AK_NORMAL, 12);
    ak_button_add(&cv, &bs, x + 368, 56, 64, 30, ID_REMOVE, L"삭제", AK_NORMAL, 12);
    if (scroll > total - visible) scroll = total - visible;
    if (scroll < 0) scroll = 0;
    if (!total) ak_text(&cv, x, 200, w, 30, L"아직 파일이 없어요.", 13, AK_REGULAR, AK_MUTED, DT_CENTER);
    for (i = 0; i < visible && scroll + i < total; ++i) {
        const store_item *it = row_item(scroll + i);
        const int y = top + i * ROW;
        WCHAR name[VAULT_PATH_MAX], size[32];
        if (!it) break;
        MultiByteToWideChar(CP_UTF8, 0, it->path, -1, name, VAULT_PATH_MAX);
        if (scroll + i == selected) ak_rect(&cv, x + 12, y, w - 24, ROW - 2, 8, AK_HOVER);
        ak_symbol(&cv, AK_SYM_FILE, x + 30.0f, y + ROW / 2.0f, 16, AK_MUTED);
        ak_text(&cv, x + 46, y, w - 170, ROW, name, 13, AK_REGULAR, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        size[0] = 0;
        ak_cat_size(size, 32, it->size);
        ak_text(&cv, x + w - 120, y, 100, ROW, size, 12, AK_REGULAR, AK_MUTED, DT_RIGHT);
        ak_hotspot(&bs, x + 12, y, w - 24, ROW - 2, ID_ROW + i);
    }
    ak_scrollbar(&cv, x + w - 8, top, visible * ROW, total, visible, scroll);
}

static void paint_settings(int x, int w)
{
    static const int ids[4] = { ID_AUTO0, ID_AUTO1, ID_AUTO2, ID_AUTO3 };
    static const WCHAR *const labels[4] = { L"30초", L"1분", L"5분", L"안 함" };
    vault_settings s = { 0, 0 };
    int y = 64;
    if (vlt) s = vault_get_settings(vlt);
    check_draw(x + 24, y, w - 48, ID_NET, L"샌드박스 앱이 네트워크를 쓰도록 허용", (box_flags & SHZ_BOXF_NET) != 0);
    y += 36;
    check_draw(x + 24, y, w - 48, ID_CLIP, L"바깥과 클립보드 함께 쓰기", (box_flags & SHZ_BOXF_CLIPBOARD) != 0);
    y += 36;
    if (throwaway) return;
    check_draw(x + 24, y, w - 48, ID_MINLOCK, L"이 창을 최소화하면 잠그기", (s.flags & VAULT_SET_LOCK_ON_MINIMIZE) != 0);
    y += 44;
    ak_text(&cv, x + 24, y, 200, 30, L"가만히 두면 자동 잠금", 13, AK_REGULAR, AK_TEXT, DT_LEFT);
    ak_segmented(&cv, &bs, x + w - 280, y - 1, 256, 32, 4, ids, labels,
                 s.autolock_seconds == 30 ? ID_AUTO0 : s.autolock_seconds == 60 ? ID_AUTO1
                 : s.autolock_seconds == 300 ? ID_AUTO2 : ID_AUTO3);
    y += 48;
    check_draw(x + 24, y, w - 48, ID_HIDE, L"앱 목록과 검색에서 숨기기", is_hidden());
    y += 48;
    ak_button_add(&cv, &bs, x + 24, y, 170, 32, ID_CHANGE, L"비밀번호 바꾸기", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, x + 204, y, 150, 32, ID_DELETE, L"샌드박스 삭제", AK_DESTRUCTIVE, 13);
}

static void paint_open(void)
{
    const int x = SIDE, w = cv.w - SIDE;
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    ak_app_icon(&cv, "sandbox", 16, 16, 32);
    ak_text(&cv, 56, 16, SIDE - 60, 32, throwaway ? L"일회용" : L"샌드박스", 15, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    ak_nav(&cv, &bs, 10, 64, SIDE - 20, 32, ID_TAB0, AK_SYM_LIBRARY, L"앱", tab == T_APPS);
    ak_nav(&cv, &bs, 10, 100, SIDE - 20, 32, ID_TAB1, AK_SYM_FOLDER, L"파일", tab == T_FILES);
    ak_nav(&cv, &bs, 10, 136, SIDE - 20, 32, ID_TAB2, AK_SYM_INFO, L"설정", tab == T_SETTINGS);
    ak_button_add(&cv, &bs, 12, cv.h - 52, SIDE - 24, 36, ID_LOCK, throwaway ? L"닫고 모두 지우기" : L"잠그기", AK_PRIMARY, 13);
    ak_text(&cv, x + 16, 12, w - 32, 32, tab == T_APPS ? L"앱" : tab == T_FILES ? L"파일" : L"설정", 20, AK_SEMIBOLD,
            AK_TEXT, DT_LEFT);
    if (tab == T_APPS) paint_apps(x, w);
    else if (tab == T_FILES) paint_files(x, w);
    else paint_settings(x, w);
    if (message) ak_text(&cv, x + 16, cv.h - 34, w - 32, 28, message, 12, AK_MEDIUM, message_bad ? AK_DANGER : AK_MUTED,
                         DT_LEFT | DT_END_ELLIPSIS);
    if (save_failed)
        ak_button_add(&cv, &bs, cv.w - 150, 12, 134, 28, ID_DISCARD, L"버리고 잠그기", AK_DESTRUCTIVE, 12);
}

static void paint(HWND w)
{
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(w, &ps);
    RECT r;
    GetClientRect(w, &r);
    if (ak_canvas_size(&cv, r.right, r.bottom)) {
        ak_clear(&cv, AK_BG);
        ak_buttons_reset(&bs);
        if (state == S_SETUP) paint_setup();
        else if (state == S_LOCKED) paint_locked();
        else if (state == S_RECOVERY) paint_recovery();
        else if (state == S_OPEN) paint_open();
        else paint_password();
        ak_present(&cv, dc);
    }
    EndPaint(w, &ps);
}

/* ---------------------------------------------------------------- input */
static void act(int id)
{
    vault_settings s;
    static const uint32_t autolock[4] = { 30, 60, 300, 0 };
    if (busy) return;
    if (id == ID_CREATE) create();
    else if (id == ID_UNLOCK) unlock();
    else if (id == ID_THROWAWAY) start_throwaway();
    else if (id == ID_RECOVERY_TOGGLE) want_recovery = !want_recovery;
    else if (id == ID_F_PW) focus = F_PW;
    else if (id == ID_F_PW2) focus = F_PW2;
    else if (id == ID_F_CUR) focus = F_CUR;
    else if (id == ID_NOTED) {
        mbedtls_platform_zeroize(recovery, sizeof recovery);
        if (box) { state = S_OPEN; focus = F_NONE; }
        else {
            s = vault_get_settings(vlt);
            if (open_box(&s)) { state = S_OPEN; focus = F_NONE; say(NULL, 0); }
            else { forget_vault(); state = S_LOCKED; focus = F_PW; say(L"샌드박스를 열지 못했어요.", 1); }
        }
    } else if (id == ID_LOCK) lock(0);
    else if (id == ID_DISCARD) lock(1);
    else if (id >= ID_TAB0 && id <= ID_TAB2) {
        tab = id - ID_TAB0;
        if (tab == T_FILES) files_refresh();
        if (!save_failed) say(NULL, 0);
    } else if (id == ID_IMPORT) import_file(0);
    else if (id == ID_IMPORT_MOVE) import_file(1);
    else if (id == ID_EXPORT || id == ID_OPEN || id == ID_REMOVE) with_selected(id);
    else if (id == ID_NET) toggle_setting(VAULT_SET_NET);
    else if (id == ID_CLIP) toggle_setting(VAULT_SET_CLIPBOARD);
    else if (id == ID_MINLOCK) toggle_setting(VAULT_SET_LOCK_ON_MINIMIZE);
    else if (id >= ID_AUTO0 && id <= ID_AUTO3 && vlt) {
        s = vault_get_settings(vlt);
        s.autolock_seconds = autolock[id - ID_AUTO0];
        vault_set_settings(vlt, &s);
        save();
    } else if (id == ID_HIDE) toggle_hidden();
    else if (id == ID_CHANGE || id == ID_DELETE) {
        state = id == ID_CHANGE ? S_PASSWORD : S_DELETE;
        clear_fields();
        focus = F_CUR;
        say(NULL, 0);
    } else if (id == ID_CANCEL) {
        state = S_OPEN;
        clear_fields();
        focus = F_NONE;
        say(NULL, 0);
    } else if (id == ID_OK) {
        if (state == S_PASSWORD) change_password(0);
        else delete_all();
    } else if (id == ID_NEWKEY) change_password(1);
    else if (id >= ID_APP && id < ID_APP + NAPPS) {
        WCHAR p[MAX_PATH];
        app_path(p, APPS[id - ID_APP].exe);
        if (!launch(p, NULL)) say(L"실행하지 못했어요.", 1);
        else say(NULL, 0);
    } else if (id >= ID_SHOW && id < ID_SHOW + (int)SHZ_BOX_MAX_PIDS && tops[id - ID_SHOW]) {
        ShowWindow(tops[id - ID_SHOW], SW_RESTORE);
        SetForegroundWindow(tops[id - ID_SHOW]);
    } else if (id >= ID_END && id < ID_END + (int)SHZ_BOX_MAX_PIDS && tops[id - ID_END])
        PostMessageW(tops[id - ID_END], WM_CLOSE, 0, 0);
    else if (id >= ID_ROW) selected = scroll + (id - ID_ROW);
    refresh();
}

static field *focused(void)
{
    return focus == F_PW ? &pw : focus == F_PW2 ? &pw2 : focus == F_CUR ? &cur : NULL;
}

static void next_field(void)
{
    if (state == S_SETUP) focus = focus == F_PW ? F_PW2 : F_PW;
    else if (state == S_PASSWORD) focus = focus == F_CUR ? F_PW : focus == F_PW ? F_PW2 : F_CUR;
}

static void enter(void)
{
    if (state == S_LOCKED) act(ID_UNLOCK);
    else if (state == S_SETUP) { if (focus == F_PW) next_field(); else act(ID_CREATE); }
    else if (state == S_PASSWORD) { if (focus != F_PW2) next_field(); else act(ID_OK); }
    else if (state == S_DELETE) act(ID_OK);
    else if (state == S_OPEN && tab == T_FILES && selected >= 0) act(ID_OPEN);
    refresh();
}

static void character(WCHAR c)
{
    field *f = focused();
    if (busy || !f) return;
    if (c == 8 || c == 0x7F) { if (f->n) f->text[--f->n] = 0; }
    else if (c >= 0x20 && f->n < 64) f->text[f->n++] = c;
    refresh();
}

static void tick(void)
{
    uint64_t idle = 0;
    vault_settings s;
    const uint32_t before = npids;
    if (busy || !box) return;
    ++ticks;
    box_info(&idle);
    if (vlt && state != S_RECOVERY) {
        s = vault_get_settings(vlt);
        /* The screen lock locks this too; so does being left alone. */
        if (!save_failed && (screen_locked || (s.autolock_seconds && idle >= (uint64_t)s.autolock_seconds * 1000))) {
            lock(0);
            return;
        }
        if (ticks % 3 == 0) save();
    } else if (ticks % 3 == 0)
        store_sync(NULL, home);
    if (state == S_OPEN && (tab != T_SETTINGS || npids != before)) refresh();
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_PAINT: paint(w); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id) act(id);
        return 0;
    case WM_LBUTTONDBLCLK:
        id = ak_hit(&bs, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        if (id >= ID_ROW) { selected = scroll + (id - ID_ROW); act(ID_OPEN); }
        return 0;
    case WM_MOUSEWHEEL:
        scroll -= (short)HIWORD(wp) / WHEEL_DELTA * 3;
        refresh();
        return 0;
    case WM_CHAR:
        if (wp == 13) enter();
        else if (wp == 9) { next_field(); refresh(); }
        else if (wp != 27) character((WCHAR)wp);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE && (state == S_PASSWORD || state == S_DELETE)) act(ID_CANCEL);
        return 0;
    case WM_TIMER: tick(); return 0;
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED && vlt && state == S_OPEN &&
            (vault_get_settings(vlt).flags & VAULT_SET_LOCK_ON_MINIMIZE))
            lock(0);
        refresh();
        return 0;
    case WM_QUERYENDSESSION: return lock(0);
    case WM_CLOSE:
        if (busy) return 0;
        if (!lock(0)) return 0;                             /* the files could not be saved: stay, and say why */
        DestroyWindow(w);
        return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    shz_box_request r;
    WCHAR profile[MAX_PATH];
    HANDLE single;
    WCHAR lockname[STORE_PATH];
    /* A running Sandbox cannot be seen or restored by any other program; the kernel brings it forward for us. */
    ZeroMemory(&r, sizeof r);
    if (box_call(&r, SHZ_BOX_RAISE) >= 0) return 0;
    io = store_open();
    lstrcpyW(lockname, store_dir());
    lstrcatW(lockname, L"\\lock");
    single = CreateFileW(lockname, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (single == INVALID_HANDLE_VALUE) return 1;           /* another Sandbox is writing this vault */
    if (GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH)) SetCurrentDirectoryW(profile);
    state = vault_exists(io) ? S_LOCKED : S_SETUP;
    win = ak_window(L"ShzSandbox", L"샌드박스", proc, WIN_W, WIN_H, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX);
    if (!win) return 1;
    SetWindowDisplayAffinity(win, WDA_EXCLUDEFROMCAPTURE);
    SetTimer(win, 1, 1000, NULL);
    return ak_run();
}
