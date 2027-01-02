/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 복구와 백업: system updates and rollback, and backup/restore of the signed-in account's folder.
 * The boot menu's recovery entry (key R) starts this instead of the desktop.
 *   SHZRECOVERY.EXE                       the window
 *   SHZRECOVERY.EXE recovery              the window, after a recovery start
 *   SHZRECOVERY.EXE backup SRC ZIP        (also: verify ZIP, restore ZIP DEST) without a window, output on the console */
#include "appkit.h"
#include "shzcrt.h"
#include "nt.h"
#include "backup.h"
#include "../shzupdate/update_client.h"
#include "../../../abi/shz_auth.h"

NTSTATUS NTAPI NtShutdownSystem(ULONG action);


enum { PAGE_UPDATE, PAGE_BACKUP, PAGE_RESTORE, PAGE_COUNT };
enum { ID_NAV = 1, ID_RESTART = 9, ID_ELEVATE = 10, ID_INSTALL = 11, ID_ROLLBACK = 12, ID_REFRESH = 13,
       ID_BACKUP_OTHER = 14, ID_RESTORE_OTHER = 15, ID_CANCEL = 16, ID_DRIVE = 100, ID_FOUND = 200 };
enum { JOB_NONE, JOB_BACKUP, JOB_RESTORE, JOB_UPDATE };
#define SIDE 180
#define MAX_FOUND 12
#define WM_JOB_DONE (WM_APP + 1)

static ak_canvas cv;
static ak_buttons bs;
static HWND win;
static int page, admin, recovery;
static shz_update_status_t upd;
static LONG upd_status;
static WCHAR profile[BK_PATH], message[300];
static int message_bad;

static int job;
static bk_state js;
static volatile LONG job_percent;
static WCHAR job_from[BK_PATH], job_to[BK_PATH];
static int job_ok;

static struct drive { WCHAR letter; WCHAR label[40]; WCHAR fs[16]; unsigned long long free, total; } drives[26];
static int drive_n;
static WCHAR found[MAX_FOUND][BK_PATH];
static int found_n;

/* ---------------------------------------------------------------- system */

static int is_admin(void)
{
    shz_auth_reply r;
    ZeroMemory(&r, sizeof r);
    if (NtShzToken(SHZ_AUTH_QUERY, 0, sizeof r, (ULONG_PTR)&r)) return 0;
    if (!r.accounts) return 1;                            /* a system without accounts (development boot) */
    return !r.subject.flags && r.subject.roles == SHZ_ROLE_ADMIN && r.subject.integrity >= 0x3000;
}

static void say(const WCHAR *text, int bad)
{
    lstrcpynW(message, text, 300);
    message_bad = bad;
}

static const WCHAR *slot_name(unsigned s) { return s == SHZ_SLOT_A ? L"시스템 A" : s == SHZ_SLOT_B ? L"시스템 B" : L"처음 설치한 시스템"; }

static const WCHAR *update_refusal(LONG st)
{
    switch ((ULONG)st) {
    case 0xC0000022: return L"관리자 권한이 필요합니다.";
    case 0xC00000BB: return L"이 설치에는 업데이트 공간이 없습니다. 새로 설치한 UEFI 시스템에서만 쓸 수 있습니다.";
    case 0xC000A000: return L"이 시스템의 서명 키로 서명된 업데이트가 아닙니다.";
    case 0xC0000059: return L"지금 시스템보다 새로운 업데이트가 아닙니다.";
    case 0x80000011: return L"이전 업데이트를 시험하는 중입니다. 한 번 다시 시작하거나 되돌리세요.";
    case 0xC000007F: return L"업데이트가 업데이트 공간보다 큽니다.";
    case 0xC0000221: return L"업데이트 파일이 손상되었습니다.";
    case 0xC000000F: return L"파일을 열 수 없습니다.";
    case 0xC0000185: return L"디스크를 읽거나 쓰지 못했습니다.";
    case 0xC0000225: return L"되돌아갈 이전 시스템이 없습니다.";
    default: return L"시스템이 요청을 거절했습니다.";
    }
}

static void read_drives(void)
{
    const DWORD mask = GetLogicalDrives();
    int i;
    drive_n = 0;
    for (i = 2; i < 26; ++i) {
        WCHAR root[4] = {0, L':', L'\\', 0};
        ULARGE_INTEGER avail, total;
        struct drive *d = &drives[drive_n];
        if (!(mask & (1u << i))) continue;
        root[0] = (WCHAR)(L'A' + i);
        if (root[0] == L'C' || (profile[0] && (profile[0] | 32) == (root[0] | 32))) continue;
        ZeroMemory(d, sizeof *d);
        d->letter = root[0];
        if (!GetDiskFreeSpaceExW(root, &avail, &total, NULL)) continue;
        d->free = avail.QuadPart;
        d->total = total.QuadPart;
        {
            DWORD flags = 0;
            GetVolumeInformationW(root, d->label, 40, NULL, NULL, &flags, d->fs, 16);
            if (flags & FILE_READ_ONLY_VOLUME) continue;    /* the boot partition, a write-protected stick */
        }
        ++drive_n;
    }
}

/* "ShizukuOS 백업*.zip" at the top of every drive */
static void find_backups(void)
{
    const DWORD mask = GetLogicalDrives();
    int i;
    found_n = 0;
    for (i = 2; i < 26 && found_n < MAX_FOUND; ++i) {
        WCHAR pattern[64] = L"?:\\ShizukuOS 백업*.zip";
        WIN32_FIND_DATAW fd;
        HANDLE h;
        if (!(mask & (1u << i))) continue;
        pattern[0] = (WCHAR)(L'A' + i);
        h = FindFirstFileW(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            WCHAR root[4] = {pattern[0], L':', L'\\', 0};
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && bk_join(found[found_n], root, fd.cFileName)) ++found_n;
        } while (found_n < MAX_FOUND && FindNextFileW(h, &fd));
        FindClose(h);
    }
}

static void refresh(void)
{
    admin = is_admin();
    ZeroMemory(&upd, sizeof upd);
    upd_status = NtShzUpdate(SHZ_UPDATE_QUERY, 0, &upd, sizeof upd);
    read_drives();
    find_backups();
}

/* "<drive>:\ShizukuOS 백업 2026-12-31.zip", or " (2)" and on when it exists */
static void backup_name(WCHAR drive_letter, WCHAR *out)
{
    SYSTEMTIME t;
    int n;
    GetLocalTime(&t);
    for (n = 1; n < 100; ++n) {
        WCHAR name[80] = L"ShizukuOS 백업 ";
        WCHAR root[4] = {drive_letter, L':', L'\\', 0};
        ak_cat_u(name, 80, t.wYear, 4); ak_cat(name, 80, L"-");
        ak_cat_u(name, 80, t.wMonth, 2); ak_cat(name, 80, L"-");
        ak_cat_u(name, 80, t.wDay, 2);
        if (n > 1) { ak_cat(name, 80, L" ("); ak_cat_u(name, 80, (unsigned)n, 1); ak_cat(name, 80, L")"); }
        ak_cat(name, 80, L".zip");
        bk_join(out, root, name);
        if (GetFileAttributesW(out) == INVALID_FILE_ATTRIBUTES) return;
    }
}

/* ---------------------------------------------------------------- jobs */

static void update_progress(void *ctx, unsigned part, unsigned long long done, unsigned long long total)
{
    (void)ctx; (void)part;
    job_percent = total ? (LONG)(done * 100 / total) : 100;
}

static DWORD WINAPI job_thread(void *arg)
{
    (void)arg;
    if (job == JOB_BACKUP) job_ok = bk_backup(job_from, job_to, &js);
    else if (job == JOB_RESTORE) job_ok = bk_restore(job_from, job_to, &js);
    else if (job == JOB_UPDATE) {
        HANDLE f = CreateFileW(job_from, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        LONG st = f == INVALID_HANDLE_VALUE ? UPD_E_OPEN : upd_send(f, update_progress, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        job_ok = !st;
        if (st) lstrcpynW(js.error, update_refusal(st), 200);
    }
    PostMessageW(win, WM_JOB_DONE, 0, 0);
    return 0;
}

static void start_job(int kind, const WCHAR *from, const WCHAR *to)
{
    HANDLE t;
    if (job) return;
    ZeroMemory(&js, sizeof js);
    job_percent = 0;
    lstrcpynW(job_from, from, BK_PATH);
    lstrcpynW(job_to, to ? to : L"", BK_PATH);
    job = kind;
    t = CreateThread(NULL, 0, job_thread, NULL, 0, NULL);
    if (!t) { job = JOB_NONE; say(L"작업을 시작하지 못했습니다.", 1); return; }
    CloseHandle(t);
    say(L"", 0);
    SetTimer(win, 1, 300, NULL);
}

static void job_done(void)
{
    WCHAR text[300] = L"";
    KillTimer(win, 1);
    if (!job_ok) say(js.error[0] ? js.error : L"작업에 실패했습니다.", 1);
    else if (job == JOB_BACKUP) {
        ak_copy(text, 300, L"백업하고 다시 읽어 확인했습니다. 파일 ");
        ak_cat_u(text, 300, (unsigned)js.files, 1);
        ak_cat(text, 300, L"개, ");
        ak_cat_size(text, 300, (unsigned long long)js.bytes);
        if (js.failed) { ak_cat(text, 300, L". 읽지 못해 빠진 파일 "); ak_cat_u(text, 300, (unsigned)js.failed, 1); ak_cat(text, 300, L"개"); }
        ak_cat(text, 300, L"\n드라이브를 뽑기 전에 잠시 기다리세요.");
        say(text, js.failed != 0);
    } else if (job == JOB_RESTORE) {
        ak_copy(text, 300, L"복원했습니다. 파일 ");
        ak_cat_u(text, 300, (unsigned)js.files, 1);
        ak_cat(text, 300, L"개");
        if (js.skipped) { ak_cat(text, 300, L", 이미 있어 건드리지 않은 파일 "); ak_cat_u(text, 300, (unsigned)js.skipped, 1); ak_cat(text, 300, L"개"); }
        if (js.failed) { ak_cat(text, 300, L", 실패 "); ak_cat_u(text, 300, (unsigned)js.failed, 1); ak_cat(text, 300, L"개"); }
        ak_cat(text, 300, L"\n위치: ");
        ak_cat(text, 300, job_to);
        say(text, js.failed != 0);
    } else
        say(L"업데이트를 설치했습니다. 다시 시작하면 새 시스템을 시험하고, 켜지지 않으면 지금 시스템으로 돌아옵니다.", 0);
    job = JOB_NONE;
    refresh();
    InvalidateRect(win, NULL, FALSE);
}

/* Restores into "<profile>\복원\<backup name>". */
static void restore_from(const WCHAR *zip)
{
    WCHAR dest[BK_PATH], name[BK_PATH], q[BK_PATH + 200];
    const WCHAR *base = zip, *p;
    int n;
    for (p = zip; *p; ++p)
        if (*p == L'\\') base = p + 1;
    lstrcpynW(name, base, BK_PATH);
    n = bk_len(name);
    if (n > 4 && !lstrcmpiW(name + n - 4, L".zip")) name[n - 4] = 0;
    if (!bk_join(dest, profile, L"복원") || !bk_cat(dest, L"\\") || !bk_cat(dest, name)) return;
    ak_copy(q, BK_PATH + 200, L"백업을 다음 폴더에 복원할까요? 이미 있는 파일은 바꾸지 않습니다.\n");
    ak_cat(q, BK_PATH + 200, dest);
    if (MessageBoxW(win, q, L"복원", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    {
        WCHAR parent[BK_PATH];
        bk_join(parent, profile, L"복원");
        CreateDirectoryW(parent, NULL);
    }
    start_job(JOB_RESTORE, zip, dest);
}

/* Opens this program again with administrator rights; the password is asked by ELEVATE.EXE. */
static void elevate(void)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[] = L"ELEVATE.EXE --self C:\\SHZ\\SYS64\\SHZRECOVERY.EXE \"SHZRECOVERY.EXE\"";
    WCHAR cmd_rec[] = L"ELEVATE.EXE --self C:\\SHZ\\SYS64\\SHZRECOVERY.EXE \"SHZRECOVERY.EXE recovery\"";
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(L"C:\\SHZ\\SYS64\\ELEVATE.EXE", recovery ? cmd_rec : cmd, NULL, NULL, FALSE, 0, NULL, L"C:\\SHZ", &si, &pi)) {
        say(L"관리자 확인 창을 열지 못했습니다.", 1);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---------------------------------------------------------------- painting */

static void line(int x, int y, int w, const WCHAR *s, int size, int weight, COLORREF color)
{
    ak_text(&cv, x, y, w, 24, s, size, weight, color, DT_LEFT | DT_END_ELLIPSIS);
}

static void paint_update(int x, int y, int w)
{
    WCHAR t[200];
    line(x, y, w, L"시스템 업데이트", 20, AK_BOLD, AK_TEXT);
    y += 40;
    ak_card(&cv, x, y, w, 126, SHZ_RADIUS_CARD);
    if (upd_status) {
        line(x + 16, y + 12, w - 32, L"업데이트 상태를 읽지 못했습니다.", 13, AK_REGULAR, AK_DANGER);
    } else {
        ak_copy(t, 200, L"실행 중: 릴리스 ");
        ak_cat_u(t, 200, upd.release, 1);
        ak_cat(t, 200, L" · ");
        ak_cat(t, 200, slot_name(upd.booted));
        if (upd.flags & SHZ_UPDATE_F_TRIAL) ak_cat(t, 200, L" (시험 중)");
        line(x + 16, y + 12, w - 32, t, 14, AK_SEMIBOLD, AK_TEXT);
        if (!(upd.flags & SHZ_UPDATE_F_SLOTS))
            line(x + 16, y + 42, w - 32, L"이 설치에는 업데이트 공간이 없습니다.", 13, AK_REGULAR, AK_MUTED);
        else {
            ak_copy(t, 200, L"확정된 시스템: ");
            ak_cat(t, 200, slot_name(upd.active));
            line(x + 16, y + 42, w - 32, t, 13, AK_REGULAR, AK_TEXT);
            if (upd.pending && upd.tries) { ak_copy(t, 200, L"다음 시작 때 시험: "); ak_cat(t, 200, slot_name(upd.pending)); }
            else if (upd.pending) { ak_copy(t, 200, L"켜지지 않아 쓰지 않음: "); ak_cat(t, 200, slot_name(upd.pending)); }
            else ak_copy(t, 200, L"대기 중인 업데이트 없음");
            line(x + 16, y + 68, w - 32, t, 13, AK_REGULAR, AK_TEXT);
            ak_copy(t, 200, L"되돌리면: ");
            ak_cat(t, 200, slot_name(upd.previous));
            line(x + 16, y + 94, w - 32, t, 13, AK_REGULAR, AK_MUTED);
        }
    }
    y += 144;
    if (!admin) {
        line(x, y, w, L"업데이트와 되돌리기는 관리자 권한이 필요합니다.", 13, AK_REGULAR, AK_MUTED);
        ak_button_add(&cv, &bs, x, y + 32, 160, 34, ID_ELEVATE, L"관리자 권한으로 열기", AK_PRIMARY, 13);
        return;
    }
    if ((upd.flags & SHZ_UPDATE_F_SLOTS) && (upd.flags & SHZ_UPDATE_F_KEY))
        ak_button_add(&cv, &bs, x, y, 170, 34, ID_INSTALL, L"업데이트 파일 설치…", AK_PRIMARY, 13);
    else if (upd.flags & SHZ_UPDATE_F_SLOTS)
        line(x, y + 6, w, L"이 빌드에는 업데이트 서명 키가 없습니다.", 13, AK_REGULAR, AK_MUTED);
    if (upd.flags & SHZ_UPDATE_F_SLOTS)
        ak_button_add(&cv, &bs, x + 182, y, 200, 34, ID_ROLLBACK, L"이전 시스템으로 되돌리기", AK_NORMAL, 13);
}

static void paint_backup(int x, int y, int w)
{
    WCHAR t[BK_PATH + 40];
    int i;
    line(x, y, w, L"백업", 20, AK_BOLD, AK_TEXT);
    ak_copy(t, BK_PATH + 40, L"내 폴더 전체(");
    ak_cat(t, BK_PATH + 40, profile);
    ak_cat(t, BK_PATH + 40, L")를 ZIP 파일 하나로 저장합니다.");
    line(x, y + 32, w, t, 13, AK_REGULAR, AK_MUTED);
    y += 68;
    for (i = 0; i < drive_n && i < 6; ++i, y += 62) {
        const struct drive *d = &drives[i];
        ak_card(&cv, x, y, w, 54, SHZ_RADIUS_CARD);
        t[0] = d->letter; t[1] = L':'; t[2] = 0;
        ak_cat(t, 80, L"  ");
        ak_cat(t, 80, d->label[0] ? d->label : L"드라이브");
        line(x + 16, y + 6, w - 180, t, 14, AK_SEMIBOLD, AK_TEXT);
        ak_copy(t, 80, d->fs);
        ak_cat(t, 80, L" · 남은 공간 ");
        ak_cat_size(t, 80, d->free);
        line(x + 16, y + 28, w - 180, t, 12, AK_REGULAR, AK_MUTED);
        ak_button_add(&cv, &bs, x + w - 140, y + 11, 124, 32, ID_DRIVE + i, L"여기에 백업", AK_PRIMARY, 13);
    }
    if (!drive_n) { line(x, y, w, L"USB 드라이브를 연결하고 새로 고침을 누르세요.", 13, AK_REGULAR, AK_TEXT); y += 34; }
    ak_button_add(&cv, &bs, x, y + 4, 140, 34, ID_BACKUP_OTHER, L"다른 위치…", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, x + 152, y + 4, 110, 34, ID_REFRESH, L"새로 고침", AK_NORMAL, 13);
}

static void paint_restore(int x, int y, int w)
{
    int i;
    line(x, y, w, L"복원", 20, AK_BOLD, AK_TEXT);
    line(x, y + 32, w, L"백업을 먼저 끝까지 확인한 뒤 '복원' 폴더에 풉니다. 이미 있는 파일은 바꾸지 않습니다.", 13, AK_REGULAR, AK_MUTED);
    y += 68;
    for (i = 0; i < found_n && i < 6; ++i, y += 48) {
        ak_card(&cv, x, y, w, 40, SHZ_RADIUS_CARD);
        ak_text(&cv, x + 16, y + 8, w - 130, 24, found[i], 13, AK_REGULAR, AK_TEXT, DT_LEFT | DT_PATH_ELLIPSIS);
        ak_button_add(&cv, &bs, x + w - 96, y + 5, 80, 30, ID_FOUND + i, L"복원", AK_PRIMARY, 13);
    }
    if (!found_n) { line(x, y, w, L"드라이브 맨 위에서 백업을 찾지 못했습니다.", 13, AK_REGULAR, AK_TEXT); y += 34; }
    ak_button_add(&cv, &bs, x, y + 4, 140, 34, ID_RESTORE_OTHER, L"파일 선택…", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, x + 152, y + 4, 110, 34, ID_REFRESH, L"새로 고침", AK_NORMAL, 13);
}

static void paint(void)
{
    static const WCHAR *const nav[PAGE_COUNT] = {L"업데이트", L"백업", L"복원"};
    int i, x = SIDE + 28, w = cv.w - SIDE - 56, y = 20;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    line(16, 18, SIDE - 24, L"복구와 백업", 15, AK_BOLD, AK_TEXT);
    for (i = 0; i < PAGE_COUNT; ++i)
        ak_nav(&cv, &bs, 8, 56 + i * 38, SIDE - 16, 34, ID_NAV + i, 0, nav[i], page == i);
    ak_button_add(&cv, &bs, 12, cv.h - 46, SIDE - 24, 34, ID_RESTART, L"다시 시작", AK_NORMAL, 13);
    if (recovery) {
        ak_rect(&cv, x, y, w, 34, SHZ_RADIUS_CONTROL, ak_dark ? 0x4A3A14u : 0xFFF2CCu);
        line(x + 12, y + 5, w - 24, L"복구 모드입니다. 처음 설치한 시스템으로 시작했습니다.", 13, AK_SEMIBOLD, AK_TEXT);
        y += 46;
    }
    if (job) {
        WCHAR t[200];
        line(x, y, w, job == JOB_BACKUP ? L"백업 중" : job == JOB_RESTORE ? L"복원 중" : L"업데이트 설치 중", 20, AK_BOLD, AK_TEXT);
        if (job == JOB_UPDATE) { ak_copy(t, 200, L""); ak_cat_u(t, 200, (unsigned)job_percent, 1); ak_cat(t, 200, L"%"); }
        else {
            ak_copy(t, 200, L"파일 ");
            ak_cat_u(t, 200, (unsigned)js.files, 1);
            ak_cat(t, 200, L"개 · ");
            ak_cat_size(t, 200, (unsigned long long)js.bytes);
        }
        line(x, y + 40, w, t, 14, AK_REGULAR, AK_TEXT);
        line(x, y + 68, w, L"끝날 때까지 전원을 끄거나 드라이브를 뽑지 마세요.", 13, AK_REGULAR, AK_MUTED);
        if (job != JOB_UPDATE) ak_button_add(&cv, &bs, x, y + 104, 100, 34, ID_CANCEL, L"취소", AK_NORMAL, 13);
        return;
    }
    if (page == PAGE_UPDATE) paint_update(x, y, w);
    else if (page == PAGE_BACKUP) paint_backup(x, y, w);
    else paint_restore(x, y, w);
    if (message[0])
        ak_text(&cv, x, cv.h - 64, w, 56, message, 13, AK_SEMIBOLD, message_bad ? AK_DANGER : AK_ACCENT, DT_LEFT | DT_WORDBREAK);
}

/* ---------------------------------------------------------------- input */

static void command(int id)
{
    WCHAR path[BK_PATH];
    if (id == ID_CANCEL) { js.cancel = 1; return; }
    if (job) return;
    if (id >= ID_NAV && id < ID_NAV + PAGE_COUNT) { page = id - ID_NAV; say(L"", 0); refresh(); }
    else if (id == ID_REFRESH) { say(L"", 0); refresh(); }
    else if (id == ID_ELEVATE) elevate();
    else if (id == ID_RESTART) {
        if (MessageBoxW(win, L"지금 다시 시작할까요?", L"다시 시작", MB_YESNO | MB_ICONQUESTION) == IDYES) NtShutdownSystem(1);
    } else if (id == ID_INSTALL) {
        if (ak_pick_file(win, L"업데이트 파일", L";.shzup;.shz;", 0, NULL, path, MAX_PATH)) start_job(JOB_UPDATE, path, NULL);
    } else if (id == ID_ROLLBACK) {
        if (MessageBoxW(win, L"다음 시작부터 이전 시스템을 쓸까요?", L"되돌리기", MB_YESNO | MB_ICONQUESTION) == IDYES) {
            const LONG st = NtShzUpdate(SHZ_UPDATE_ROLLBACK, 0, NULL, 0);
            say(st ? update_refusal(st) : L"되돌렸습니다. 다음 시작부터 적용됩니다.", st != 0);
            refresh();
        }
    } else if (id >= ID_DRIVE && id < ID_DRIVE + drive_n) {
        backup_name(drives[id - ID_DRIVE].letter, path);
        start_job(JOB_BACKUP, profile, path);
    } else if (id == ID_BACKUP_OTHER) {
        if (ak_pick_file(win, L"백업 저장 위치", L";.zip;", 1, L"ShizukuOS 백업.zip", path, MAX_PATH)) {
            if (!ak_ext_match(path, L";.zip;")) ak_cat(path, MAX_PATH, L".zip");
            start_job(JOB_BACKUP, profile, path);
        }
    } else if (id >= ID_FOUND && id < ID_FOUND + found_n) restore_from(found[id - ID_FOUND]);
    else if (id == ID_RESTORE_OTHER) {
        if (ak_pick_file(win, L"백업 파일", L";.zip;", 0, NULL, path, MAX_PATH)) restore_from(path);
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
    case WM_TIMER: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_JOB_DONE: job_done(); return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
        id = ak_mouse(&bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYDOWN:
        id = ak_key(&bs, w, wp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_CLOSE:
        if (job) { MessageBoxW(w, L"작업이 끝난 뒤 닫아 주세요.", L"복구와 백업", MB_OK); return 0; }
        break;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

/* ---------------------------------------------------------------- start */

static int split(WCHAR *s, WCHAR **argv, int cap)
{
    int n = 0;
    while (*s && n < cap) {
        WCHAR *out;
        int quoted = 0;
        while (*s == L' ' || *s == L'\t') ++s;
        if (!*s) break;
        argv[n++] = out = s;
        while (*s && (quoted || (*s != L' ' && *s != L'\t'))) {
            if (*s == L'"') quoted = !quoted;
            else *out++ = *s;
            ++s;
        }
        if (*s) ++s;
        *out = 0;
    }
    return n;
}

static int console(int argc, WCHAR **argv)
{
    bk_state st;
    char why[600] = "";
    int ok = 0;
    ZeroMemory(&st, sizeof st);
    if (argc == 3 && !lstrcmpW(argv[0], L"backup")) ok = bk_backup(argv[1], argv[2], &st);
    else if (argc == 2 && !lstrcmpW(argv[0], L"verify")) ok = bk_verify(argv[1], &st);
    else if (argc == 3 && !lstrcmpW(argv[0], L"restore")) ok = bk_restore(argv[1], argv[2], &st);
    else { printf("shzrecovery [recovery | backup SRC ZIP | verify ZIP | restore ZIP DEST]\n"); return 2; }
    WideCharToMultiByte(CP_UTF8, 0, st.error, -1, why, sizeof why, NULL, NULL);
    printf("shzrecovery: %s files=%lu bytes=%llu failed=%lu skipped=%lu %s\n", ok ? "ok" : "FAILED", (unsigned long)st.files,
           (unsigned long long)st.bytes, (unsigned long)st.failed, (unsigned long)st.skipped, why);
    return ok ? 0 : 1;
}

int main(void)
{
    static WCHAR cmd[2048];
    WCHAR *argv[8];
    int argc;
    lstrcpynW(cmd, GetCommandLineW(), 2048);
    argc = split(cmd, argv, 8);
    if (argc > 1 && lstrcmpW(argv[1], L"recovery")) return console(argc - 1, argv + 1);
    recovery = argc > 1;
    if (!GetEnvironmentVariableW(L"USERPROFILE", profile, BK_PATH)) ak_copy(profile, BK_PATH, L"C:\\Users");
    page = recovery ? PAGE_UPDATE : PAGE_BACKUP;
    refresh();
    win = ak_window(L"ShzRecovery", L"복구와 백업", proc, 760, 560, WS_OVERLAPPEDWINDOW);
    if (!win) return 1;
    return ak_run();
}
