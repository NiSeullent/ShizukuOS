/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 디스크: the disks of this computer, a read-only check of FAT32 volumes, safe removal and formatting of USB
 * drives, and copying files off exFAT and NTFS volumes, which the system does not mount. Those are only ever read.
 * Raw block access needs administrator rights (kernel64/sysblk.c); the window asks for them through ELEVATE.EXE.
 *   SHZDISKS.EXE                the window
 *   SHZDISKS.EXE list           the disks and volumes on the console */
#include "appkit.h"
#include "shzcrt.h"
#include "nt.h"
#include "exfat.h"
#include "ntfs.h"
#include "fatck.h"
#include "../../setup/fat32fmt.h"
#include "../../../abi/shz_auth.h"

/* NtShzBlkQuery layout and the control operations, as in kernel64/sysblk.c and blk.h. */
typedef struct blk_info {
    uint64_t sectors, start_lba;
    uint64_t read_sectors, write_sectors, read_ops, write_ops, flushes, discards, errors;
    uint32_t sector_size, flags, queue_depth, max_sectors;
    uint32_t reg_index, parent, part_index, part_scheme;
    uint32_t scan_notes;
    int32_t scan_result;
    char name[16], driver[8], irq_mode[8];
    char model[41], serial[21], part_name[37];
    uint8_t mbr_type;
    uint8_t type_guid[16];
} blk_info;
_Static_assert(sizeof(blk_info) == 264, "shz_blk_info layout");
#define BF_READONLY 1u
#define BF_PARTITION 2u
#define BF_REMOVABLE 4u
#define BF_MOUNTED 8u
#define CTL_EJECT 8u
#define CTL_MOUNT 9u

NTSTATUS NTAPI NtShzBlkQuery(ULONG index, void *info, ULONG len, ULONG *ret);
NTSTATUS NTAPI NtShzBlkRead(ULONG index, ULONG64 lba, ULONG count, void *buf);
NTSTATUS NTAPI NtShzBlkWrite(ULONG index, ULONG64 lba, ULONG count, const void *buf);
NTSTATUS NTAPI NtShzBlkFlush(ULONG index);
NTSTATUS NTAPI NtShzBlkControl(ULONG index, ULONG op, ULONG64 arg, ULONG64 *out);

enum { FS_UNKNOWN, FS_FAT32, FS_EXFAT, FS_NTFS, FS_SHZFS, FS_TABLE, FS_EMPTY };
#define MAX_DISKS 24
typedef struct disk {
    blk_info info;
    int fs;
    int removable_usb;                       /* safe removal and formatting are offered */
} disk;

enum { PAGE_DISKS, PAGE_BROWSE };
enum { ID_ELEVATE = 1, ID_REFRESH = 2, ID_CHECK = 3, ID_EJECT = 4, ID_REMOUNT = 5, ID_FORMAT = 6, ID_OPEN = 7,
       ID_BACK = 8, ID_UP = 9, ID_COPY = 10, ID_CANCEL = 11, ID_PREV = 12, ID_NEXT = 13, ID_DISK = 100, ID_ROW = 200 };
enum { JOB_NONE, JOB_CHECK, JOB_COPY, JOB_FORMAT, JOB_EJECT, JOB_REMOUNT };
#define WM_JOB_DONE (WM_APP + 1)
#define ROWS_MAX 4096
#define DEPTH_MAX 32

static ak_canvas cv;
static ak_buttons bs;
static HWND win;
static int admin, page;
static disk disks[MAX_DISKS];
static int disk_n, selected = -1;
static WCHAR message[600];
static int message_bad;

static int job;
static volatile LONG job_cancel, job_files;
static volatile LONGLONG job_bytes;
static int job_disk;

/* The volume being browsed. */
typedef struct volume_ctx { ULONG index; uint32_t sector_size; uint8_t *bounce; } volume_ctx;
static volume_ctx vctx;
static dv_src vsrc;
static exfat_vol ex;
static ntfs_vol nt;
static int browse_fs;
static fsx_entry *rows;
static int row_n, row_top, row_sel = -1, rows_cut;
static fsx_entry path_stack[DEPTH_MAX];
static int depth;
static uint32_t skipped;

/* ---------------------------------------------------------------- the block layer */

#define BOUNCE 65536u

static int vol_read(void *ctx, uint64_t off, void *buf, uint32_t len)
{
    volume_ctx *v = ctx;
    uint8_t *out = buf;
    while (len) {
        const uint64_t lba = off / v->sector_size;
        const uint32_t in = (uint32_t)(off % v->sector_size);
        uint32_t n = BOUNCE - in < len ? BOUNCE - in : len;
        const uint32_t sectors = (in + n + v->sector_size - 1) / v->sector_size;
        if (NtShzBlkRead(v->index, lba, sectors, v->bounce)) return -1;
        memcpy(out, v->bounce + in, n);
        out += n;
        off += n;
        len -= n;
    }
    return 0;
}

static int vol_open(const disk *d, volume_ctx *v, dv_src *src)
{
    v->index = d->info.reg_index;
    v->sector_size = d->info.sector_size;
    if (!v->bounce) v->bounce = malloc(BOUNCE + 4096);
    if (!v->bounce || v->sector_size < 512 || v->sector_size > 4096) return -1;
    src->ctx = v;
    src->read = vol_read;
    src->size = d->info.sectors * d->info.sector_size;
    return 0;
}

static int detect(const disk *d)
{
    volume_ctx v = {0};
    dv_src src;
    uint8_t b[2048];
    int fs = FS_UNKNOWN, i;
    if (!d->info.sectors) return FS_EMPTY;
    if (!vol_open(d, &v, &src) && !dv_get(&src, 0, b, sizeof b)) {
        if (exfat_is(b)) fs = FS_EXFAT;
        else if (ntfs_is(b)) fs = FS_NTFS;
        else if (b[510] == 0x55 && b[511] == 0xaa && !memcmp(b + 82, "FAT32   ", 8)) fs = FS_FAT32;
        else if (fsx16(b + 1080) == 0xef53) fs = FS_SHZFS;
        else if (!(d->info.flags & BF_PARTITION) && d->info.scan_result > 0) fs = FS_TABLE;
        else {
            for (i = 0; i < 2048 && !b[i]; ++i) ;
            if (i == 2048) fs = FS_EMPTY;
        }
    }
    free(v.bounce);
    return fs;
}

static const WCHAR *fs_name(int fs)
{
    switch (fs) {
    case FS_FAT32: return L"FAT32";
    case FS_EXFAT: return L"exFAT";
    case FS_NTFS: return L"NTFS";
    case FS_SHZFS: return L"ShizukuFS";
    case FS_TABLE: return L"파티션 있음";
    case FS_EMPTY: return L"비어 있음";
    default: return L"알 수 없는 형식";
    }
}

static int is_admin(void)
{
    shz_auth_reply r;
    ZeroMemory(&r, sizeof r);
    if (NtShzToken(SHZ_AUTH_QUERY, 0, sizeof r, (ULONG_PTR)&r)) return 0;
    if (!r.accounts) return 1;
    return !r.subject.flags && r.subject.roles == SHZ_ROLE_ADMIN && r.subject.integrity >= 0x3000;
}

static void say(const WCHAR *text, int bad)
{
    lstrcpynW(message, text, 600);
    message_bad = bad;
}

static void refresh(void)
{
    ULONG index, ret;
    const uint32_t keep = selected >= 0 && selected < disk_n ? disks[selected].info.reg_index : 0xffffffffu;
    admin = is_admin();
    disk_n = 0;
    selected = -1;
    if (!admin) return;
    for (index = 0; disk_n < MAX_DISKS; ++index) {
        disk *d = &disks[disk_n];
        if (NtShzBlkQuery(index, &d->info, sizeof d->info, &ret)) break;
        if (!d->info.sectors) continue;                  /* the emptied partition of a medium that was changed */
        d->info.name[sizeof d->info.name - 1] = 0;
        d->info.driver[sizeof d->info.driver - 1] = 0;
        d->info.model[sizeof d->info.model - 1] = 0;
        d->fs = detect(d);
        d->removable_usb = (d->info.flags & BF_REMOVABLE) && !strncmp(d->info.driver, "usb-sto", 7)   /* "usb-storage", cut to 7 */;
        if (d->info.reg_index == keep) selected = disk_n;
        ++disk_n;
    }
    if (selected < 0 && disk_n) selected = 0;
}

/* The whole disk of a partition. */
static const disk *whole_of(const disk *d)
{
    int i;
    if (!(d->info.flags & BF_PARTITION)) return d;
    for (i = 0; i < disk_n; ++i)
        if (disks[i].info.reg_index == d->info.parent) return &disks[i];
    return d;
}

static int any_mounted(const disk *whole)
{
    int i;
    for (i = 0; i < disk_n; ++i)
        if ((disks[i].info.flags & BF_MOUNTED) && whole_of(&disks[i]) == whole) return 1;
    return 0;
}

static void ascii_w(WCHAR *out, int cap, const char *s)
{
    int i = 0;
    for (; s[i] && i + 1 < cap; ++i) out[i] = (unsigned char)s[i] < 0x80 ? (WCHAR)s[i] : L'?';
    out[i] = 0;
}

/* ---------------------------------------------------------------- jobs */

static void report_check(const fatck_report *r, int rc)
{
    WCHAR t[600];
    uint32_t i;
    if (rc == FSX_EFORMAT) { say(L"FAT32 형식이 아니라서 검사할 수 없습니다.", 1); return; }
    if (rc == FSX_EUNSUPPORTED) { say(L"볼륨이 너무 커서 검사할 수 없습니다.", 1); return; }
    if (rc) { say(rc == FSX_EIO ? L"디스크를 읽지 못했습니다." : L"부팅 섹터가 손상되어 검사할 수 없습니다.", 1); return; }
    if (!fatck_problems(r)) {
        ak_copy(t, 600, r->incomplete ? L"확인한 범위에서는 문제가 없습니다. " : L"문제가 없습니다. ");
        ak_cat(t, 600, L"파일 "); ak_cat_u(t, 600, r->files, 1);
        ak_cat(t, 600, L"개, 폴더 "); ak_cat_u(t, 600, r->dirs, 1);
        ak_cat(t, 600, L"개");
        if (r->dirty) ak_cat(t, 600, L"\n지난번에 안전하게 제거하지 않은 표시가 있습니다.");
        say(t, 0);
        return;
    }
    ak_copy(t, 600, L"손상이 있습니다. 중요한 파일을 먼저 다른 곳에 복사해 두세요. 이 도구는 아무것도 고치지 않았습니다.\n");
    if (r->cross_linked) { ak_cat(t, 600, L"겹친 파일 "); ak_cat_u(t, 600, r->cross_linked, 1); ak_cat(t, 600, L"  "); }
    if (r->bad_links) { ak_cat(t, 600, L"끊긴 연결 "); ak_cat_u(t, 600, r->bad_links, 1); ak_cat(t, 600, L"  "); }
    if (r->size_mismatch) { ak_cat(t, 600, L"크기가 맞지 않는 파일 "); ak_cat_u(t, 600, r->size_mismatch, 1); ak_cat(t, 600, L"  "); }
    if (r->bad_entries) { ak_cat(t, 600, L"잘못된 항목 "); ak_cat_u(t, 600, r->bad_entries, 1); ak_cat(t, 600, L"  "); }
    if (r->lost_clusters) { ak_cat(t, 600, L"주인 없는 클러스터 "); ak_cat_u(t, 600, r->lost_clusters, 1); ak_cat(t, 600, L"  "); }
    if (r->fat_mismatch) { ak_cat(t, 600, L"FAT 사본 불일치 "); ak_cat_u(t, 600, r->fat_mismatch, 1); }
    for (i = 0; i < r->named && i < 4; ++i) {
        WCHAR n[16];
        ascii_w(n, 16, r->names[i]);
        ak_cat(t, 600, i ? L", " : L"\n예: ");
        ak_cat(t, 600, n);
    }
    say(t, 1);
}

static void check_progress(void *ctx, uint32_t files, uint32_t dirs)
{
    (void)ctx; (void)dirs;
    job_files = (LONG)files;
}

typedef struct fmt_ctx { ULONG index; } fmt_ctx;
static int fmt_write(void *ctx, uint64_t sector, uint32_t count, const void *buf)
{
    return NtShzBlkWrite(((fmt_ctx *)ctx)->index, sector, count, buf) ? -1 : 0;
}

/* The whole drive becomes one FAT32 volume without a partition table, which every system reads. */
static int format_drive(const disk *d)
{
    static uint8_t zero[65536];
    fmt_ctx c = {d->info.reg_index};
    const fat32_io io = {&c, fmt_write};
    fat32_params p;
    uint64_t s, sectors = d->info.sectors;
    SYSTEMTIME t;
    int rc;
    if (d->info.sector_size != 512 || (d->info.flags & BF_READONLY) || sectors < 66600 || sectors > 0xffffffffull)
        return -1;
    if (NtShzBlkControl(d->info.reg_index, CTL_EJECT, 0, NULL)) return -2;
    /* Old partition tables and the GPT backup at the end must not be read as the drive's layout afterwards. */
    for (s = 0; s < 2048; s += 128)
        if (NtShzBlkWrite(d->info.reg_index, s, 128, zero)) return -3;
    if (NtShzBlkWrite(d->info.reg_index, sectors - 64, 64, zero)) return -3;
    ZeroMemory(&p, sizeof p);
    p.sectors = sectors;
    GetLocalTime(&t);
    p.volume_id = (uint32_t)GetTickCount() ^ ((uint32_t)t.wYear << 16 | (uint32_t)t.wMonth << 8 | t.wDay) * 2654435761u;
    memcpy(p.label, "USB DRIVE  ", 11);
    rc = fat32_format(&io, &p, NULL);
    if (rc) return rc == -1 ? -1 : -3;
    if (NtShzBlkFlush(d->info.reg_index)) return -3;
    return NtShzBlkControl(d->info.reg_index, CTL_MOUNT, 0, NULL) ? -4 : 0;
}

/* ---- copying files off a volume ---- */

static WCHAR copy_root[MAX_PATH];
static int copy_failed, copy_done;

static int join(WCHAR *out, const WCHAR *dir, const uint16_t *name, uint32_t len)
{
    const int n = ak_len(dir);
    if (n + 1 + (int)len >= MAX_PATH) return 0;
    memcpy(out, dir, n * sizeof(WCHAR));
    out[n] = L'\\';
    memcpy(out + n + 1, name, len * sizeof(WCHAR));
    out[n + 1 + len] = 0;
    return 1;
}

/* "name", or "name (2)" before the extension when it exists: nothing is overwritten. */
static int free_name(WCHAR *path, const WCHAR *dir, const fsx_entry *e)
{
    int n, len, dot, i;
    if (!join(path, dir, e->name, e->name_len)) return 0;
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return 1;
    len = ak_len(path);
    for (dot = len - 1; dot > 0 && path[dot] != L'.' && path[dot] != L'\\'; --dot) ;
    if (dot <= 0 || path[dot] != L'.' || (e->flags & FSX_DIR)) dot = len;
    for (n = 2; n < 100; ++n) {
        WCHAR alt[MAX_PATH], num[8] = L" (";
        ak_cat_u(num, 8, (unsigned)n, 1);
        ak_cat(num, 8, L")");
        if (len + ak_len(num) >= MAX_PATH) return 0;
        for (i = 0; i < dot; ++i) alt[i] = path[i];
        alt[i] = 0;
        ak_cat(alt, MAX_PATH, num);
        ak_cat(alt, MAX_PATH, path + dot);
        if (GetFileAttributesW(alt) == INVALID_FILE_ATTRIBUTES) { lstrcpynW(path, alt, MAX_PATH); return 1; }
    }
    return 0;
}

static void copy_file(const fsx_entry *e, const WCHAR *to)
{
    static uint8_t buf[65536];
    uint64_t off = 0;
    HANDLE f;
    int ok = 1;
    if (e->flags & (FSX_UNREADABLE | FSX_LINK)) { ++copy_failed; return; }
    f = CreateFileW(to, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { ++copy_failed; return; }
    while (ok && !job_cancel) {
        uint32_t got = 0;
        DWORD wrote;
        const int r = browse_fs == FS_NTFS ? ntfs_read(&nt, e, off, buf, sizeof buf, &got)
                                           : exfat_read(&ex, e, off, buf, sizeof buf, &got);
        if (r) ok = 0;
        else if (!got) break;
        else if (!WriteFile(f, buf, got, &wrote, NULL) || wrote != got) ok = 0;
        off += got;
        job_bytes += got;
    }
    if (!CloseHandle(f)) ok = 0;
    if (!ok || job_cancel) { DeleteFileW(to); if (!job_cancel) ++copy_failed; return; }
    ++copy_done;
    job_files = copy_done;
}

typedef struct tree_ctx { fsx_entry *list; int n, cap, cut; } tree_ctx;
static int collect(void *ctx, const fsx_entry *e)
{
    tree_ctx *t = ctx;
    if (t->n == t->cap) {
        const int cap = t->cap ? t->cap * 2 : 64;
        fsx_entry *grown = cap > 65536 ? NULL : realloc(t->list, (size_t)cap * sizeof *grown);
        if (!grown) { t->cut = 1; return 1; }
        t->list = grown;
        t->cap = cap;
    }
    t->list[t->n++] = *e;
    return 0;
}

static int list_dir(const fsx_entry *dir, fsx_cb cb, void *ctx, uint32_t *skip)
{
    return browse_fs == FS_NTFS ? ntfs_list(&nt, dir, cb, ctx, skip) : exfat_list(&ex, dir, cb, ctx, skip);
}

static void copy_tree(const fsx_entry *e, const WCHAR *to, int level)
{
    tree_ctx t = {0};
    int i;
    if (job_cancel) return;
    if (!(e->flags & FSX_DIR)) { copy_file(e, to); return; }
    if (level >= DEPTH_MAX || (e->flags & FSX_LINK) || !CreateDirectoryW(to, NULL)) { ++copy_failed; return; }
    if (list_dir(e, collect, &t, NULL) || t.cut) ++copy_failed;
    for (i = 0; i < t.n && !job_cancel; ++i) {
        WCHAR child[MAX_PATH];
        if (!join(child, to, t.list[i].name, t.list[i].name_len)) { ++copy_failed; continue; }
        copy_tree(&t.list[i], child, level + 1);
    }
    free(t.list);
}

static fsx_entry copy_entry;

static DWORD WINAPI job_thread(void *arg)
{
    static fatck_report rep;
    static int rc;
    const disk *d = &disks[job_disk];
    (void)arg;
    if (job == JOB_CHECK) {
        volume_ctx v = {0};
        dv_src src;
        rc = vol_open(d, &v, &src) ? FSX_EIO : fatck_run(&src, &rep, check_progress, NULL);
        free(v.bounce);
        PostMessageW(win, WM_JOB_DONE, (WPARAM)rc, (LPARAM)&rep);
        return 0;
    }
    if (job == JOB_EJECT) rc = NtShzBlkControl(whole_of(d)->info.reg_index, CTL_EJECT, 0, NULL) ? -1 : 0;
    else if (job == JOB_REMOUNT) rc = NtShzBlkControl(whole_of(d)->info.reg_index, CTL_MOUNT, 0, NULL) ? -1 : 0;
    else if (job == JOB_FORMAT) rc = format_drive(whole_of(d));
    else if (job == JOB_COPY) {
        WCHAR target[MAX_PATH];
        copy_done = copy_failed = 0;
        if (free_name(target, copy_root, &copy_entry)) copy_tree(&copy_entry, target, 0);
        else copy_failed = 1;
        rc = 0;
    }
    PostMessageW(win, WM_JOB_DONE, (WPARAM)rc, 0);
    return 0;
}

static void start_job(int kind)
{
    HANDLE t;
    if (job || selected < 0) return;
    job = kind;
    job_disk = selected;
    job_cancel = 0;
    job_files = 0;
    job_bytes = 0;
    say(L"", 0);
    t = CreateThread(NULL, 0, job_thread, NULL, 0, NULL);
    if (!t) { job = JOB_NONE; say(L"작업을 시작하지 못했습니다.", 1); return; }
    CloseHandle(t);
    SetTimer(win, 1, 300, NULL);
}

static void job_done(int rc, const fatck_report *rep)
{
    const int kind = job;
    WCHAR t[600];
    KillTimer(win, 1);
    job = JOB_NONE;
    if (kind == JOB_CHECK) report_check(rep, rc);
    else if (kind == JOB_EJECT) {
        refresh();
        say(rc ? L"제거하지 못했습니다. 드라이브를 뽑기 전에 컴퓨터를 끄세요." : L"이제 드라이브를 뽑아도 됩니다.", rc != 0);
    } else if (kind == JOB_REMOUNT) {
        refresh();
        say(rc ? L"다시 연결하지 못했습니다." : L"다시 연결했습니다.", rc != 0);
    } else if (kind == JOB_FORMAT) {
        selected = (int)(whole_of(&disks[job_disk]) - disks);   /* the partition that was selected is gone */
        refresh();
        if (!rc) say(L"FAT32로 포맷했습니다.", 0);
        else if (rc == -1) say(L"이 드라이브는 FAT32로 포맷할 수 없습니다(쓰기 금지이거나 너무 작거나 큽니다).", 1);
        else if (rc == -2) say(L"드라이브를 사용 중이라 포맷하지 못했습니다.", 1);
        else if (rc == -4) say(L"포맷은 끝났지만 다시 연결하지 못했습니다. 뽑았다가 다시 꽂으세요.", 1);
        else say(L"드라이브에 쓰지 못해 포맷이 끝나지 않았습니다.", 1);
    } else if (kind == JOB_COPY) {
        ak_copy(t, 600, job_cancel ? L"복사를 멈췄습니다. 복사한 파일 " : L"복사했습니다. 파일 ");
        ak_cat_u(t, 600, (unsigned)copy_done, 1);
        ak_cat(t, 600, L"개");
        if (copy_failed) { ak_cat(t, 600, L", 복사하지 못한 항목 "); ak_cat_u(t, 600, (unsigned)copy_failed, 1); ak_cat(t, 600, L"개(압축·암호화 파일 등)"); }
        ak_cat(t, 600, L"\n위치: ");
        ak_cat(t, 600, copy_root);
        say(t, copy_failed != 0);
    }
    InvalidateRect(win, NULL, FALSE);
}

/* ---------------------------------------------------------------- browsing */

static int name_cmp(const void *a, const void *b)
{
    const fsx_entry *x = a, *y = b;
    if ((x->flags ^ y->flags) & FSX_DIR) return (x->flags & FSX_DIR) ? -1 : 1;
    return CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, (const WCHAR *)x->name, (int)x->name_len,
                          (const WCHAR *)y->name, (int)y->name_len) - CSTR_EQUAL;
}

static int add_row(void *ctx, const fsx_entry *e)
{
    (void)ctx;
    if (row_n == ROWS_MAX) { rows_cut = 1; return 1; }
    rows[row_n++] = *e;
    return 0;
}

static void load_dir(void)
{
    int r;
    row_n = 0;
    row_top = 0;
    row_sel = -1;
    rows_cut = 0;
    r = list_dir(depth ? &path_stack[depth - 1] : NULL, add_row, NULL, &skipped);
    if (r && !row_n) say(r == FSX_EUNSUPPORTED ? L"이 폴더는 읽을 수 없는 형식입니다." : L"폴더를 읽지 못했습니다. 볼륨이 손상되었을 수 있습니다.", 1);
    else if (r) say(L"폴더의 일부만 읽었습니다.", 1);
    else if (rows_cut) say(L"항목이 많아 일부만 보입니다.", 1);
    qsort(rows, (size_t)row_n, sizeof *rows, name_cmp);
}

static void browse_close(void)
{
    if (browse_fs == FS_NTFS) ntfs_close(&nt);
    browse_fs = 0;
    page = PAGE_DISKS;
    say(L"", 0);
}

static void browse_open(const disk *d)
{
    int r;
    if (!rows) rows = malloc(ROWS_MAX * sizeof *rows);
    if (!rows || vol_open(d, &vctx, &vsrc)) { say(L"열지 못했습니다.", 1); return; }
    browse_fs = d->fs;
    r = browse_fs == FS_NTFS ? ntfs_open(&nt, &vsrc) : exfat_open(&ex, &vsrc);
    if (r) { say(L"파일 시스템을 읽지 못했습니다. 손상되었을 수 있습니다.", 1); browse_fs = 0; return; }
    page = PAGE_BROWSE;
    depth = 0;
    say(L"", 0);
    load_dir();
}

static void copy_selected(void)
{
    if (row_sel < 0 || row_sel >= row_n) { say(L"복사할 항목을 먼저 고르세요.", 1); return; }
    copy_entry = rows[row_sel];
    if (!GetEnvironmentVariableW(L"USERPROFILE", copy_root, MAX_PATH)) ak_copy(copy_root, MAX_PATH, L"C:\\Users");
    ak_cat(copy_root, MAX_PATH, L"\\가져온 파일");
    CreateDirectoryW(copy_root, NULL);
    start_job(JOB_COPY);
}

/* ---------------------------------------------------------------- painting */

#define SIDE 250
#define ROW_H 30

static void line(int x, int y, int w, const WCHAR *s, int size, int weight, COLORREF color)
{
    ak_text(&cv, x, y, w, 22, s, size, weight, color, DT_LEFT | DT_END_ELLIPSIS);
}

static void disk_title(const disk *d, WCHAR *out, int cap)
{
    WCHAR n[48];
    ascii_w(n, 48, d->info.name);
    ak_copy(out, cap, (d->info.flags & BF_PARTITION) ? L"    " : L"");
    ak_cat(out, cap, n);
    ak_cat(out, cap, L"  ");
    ak_cat_size(out, cap, d->info.sectors * d->info.sector_size);
}

static int visible_rows(void)
{
    const int n = (cv.h - 190) / ROW_H;
    return n < 1 ? 1 : n;
}

static void paint_browse(void)
{
    WCHAR t[MAX_PATH + 64];
    const int x = 20, w = cv.w - 40, shown = visible_rows();
    int i, y;
    ak_button_add(&cv, &bs, x, 16, 90, 32, ID_BACK, L"디스크 목록", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, x + 100, 16, 90, 32, ID_UP, L"위 폴더", AK_NORMAL, 13);
    ak_copy(t, MAX_PATH + 64, browse_fs == FS_NTFS ? L"NTFS (읽기 전용)  \\" : L"exFAT (읽기 전용)  \\");
    for (i = 0; i < depth; ++i) {
        ak_cat(t, MAX_PATH + 64, (const WCHAR *)path_stack[i].name);
        ak_cat(t, MAX_PATH + 64, L"\\");
    }
    ak_text(&cv, x + 204, 20, w - 204, 24, t, 13, AK_SEMIBOLD, AK_TEXT, DT_LEFT | DT_PATH_ELLIPSIS);
    ak_card(&cv, x, 60, w, shown * ROW_H + 8, SHZ_RADIUS_CARD);
    for (i = row_top, y = 64; i < row_n && i < row_top + shown; ++i, y += ROW_H) {
        const fsx_entry *e = &rows[i];
        if (i == row_sel) ak_rect(&cv, x + 4, y, w - 8, ROW_H, SHZ_RADIUS_CONTROL, ak_dark ? 0x2A4A78u : 0xD6E6FFu);
        ak_app_icon(&cv, ak_file_icon((const WCHAR *)e->name, (e->flags & FSX_DIR) != 0), x + 12, y + 4, 22);
        ak_text(&cv, x + 42, y + 4, w - 180, 22, (const WCHAR *)e->name, 13, AK_REGULAR,
                (e->flags & (FSX_UNREADABLE | FSX_LINK)) ? AK_MUTED : AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        if (!(e->flags & FSX_DIR)) {
            t[0] = 0;
            ak_cat_size(t, 64, e->size);
            ak_text(&cv, x + w - 120, y + 4, 104, 22, t, 12, AK_REGULAR, AK_MUTED, DT_RIGHT);
        }
        ak_hotspot(&bs, x + 4, y, w - 8, ROW_H, ID_ROW + (i - row_top));
    }
    if (!row_n) line(x + 16, 72, w - 32, L"비어 있습니다.", 13, AK_REGULAR, AK_MUTED);
    y = cv.h - 116;
    if (job) {
        ak_copy(t, 64, L"복사 중: 파일 ");
        ak_cat_u(t, 64, (unsigned)job_files, 1);
        ak_cat(t, 64, L"개, ");
        ak_cat_size(t, 64, (unsigned long long)job_bytes);
        line(x, y + 8, w - 120, t, 14, AK_SEMIBOLD, AK_TEXT);
        ak_button_add(&cv, &bs, x + w - 100, y, 100, 34, ID_CANCEL, L"멈추기", AK_NORMAL, 13);
    } else {
        ak_button_add(&cv, &bs, x, y, 130, 34, ID_COPY, L"내 폴더로 복사", AK_PRIMARY, 13);
        ak_button_add(&cv, &bs, x + 142, y, 110, 34, ID_OPEN, L"폴더 열기", AK_NORMAL, 13);
        if (row_n > shown) {
            ak_button_add(&cv, &bs, x + w - 200, y, 94, 34, ID_PREV, L"이전", AK_NORMAL, 13);
            ak_button_add(&cv, &bs, x + w - 94, y, 94, 34, ID_NEXT, L"다음", AK_NORMAL, 13);
        }
    }
    if (message[0])
        ak_text(&cv, x, cv.h - 70, w, 60, message, 13, AK_SEMIBOLD, message_bad ? AK_DANGER : AK_ACCENT, DT_LEFT | DT_WORDBREAK);
}

static void paint_disks(void)
{
    WCHAR t[200], n[48];
    const int x = SIDE + 24, w = cv.w - SIDE - 48;
    int i, y;
    const disk *d, *whole;
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    line(16, 16, SIDE - 24, L"디스크", 15, AK_BOLD, AK_TEXT);
    for (i = 0; i < disk_n && 48 + i * 34 < cv.h - 90; ++i) {
        disk_title(&disks[i], t, 200);
        ak_nav(&cv, &bs, 8, 48 + i * 34, SIDE - 16, 32, ID_DISK + i, 0, t, selected == i);
    }
    ak_button_add(&cv, &bs, 12, cv.h - 46, SIDE - 24, 34, ID_REFRESH, L"새로 고침", AK_NORMAL, 13);
    if (!admin) {
        line(x, 40, w, L"디스크를 보려면 관리자 권한이 필요합니다.", 14, AK_REGULAR, AK_TEXT);
        ak_button_add(&cv, &bs, x, 76, 170, 34, ID_ELEVATE, L"관리자 권한으로 열기", AK_PRIMARY, 13);
        return;
    }
    if (selected < 0) { line(x, 40, w, L"디스크가 없습니다.", 14, AK_REGULAR, AK_TEXT); return; }
    d = &disks[selected];
    whole = whole_of(d);
    ascii_w(n, 48, whole->info.model[0] ? whole->info.model : whole->info.name);
    line(x, 20, w, n, 19, AK_BOLD, AK_TEXT);
    ak_card(&cv, x, 56, w, 112, SHZ_RADIUS_CARD);
    disk_title(d, t, 200);
    line(x + 16, 66, w - 32, t[0] == L' ' ? t + 4 : t, 14, AK_SEMIBOLD, AK_TEXT);
    ak_copy(t, 200, L"형식: ");
    ak_cat(t, 200, fs_name(d->fs));
    line(x + 16, 92, w - 32, t, 13, AK_REGULAR, AK_TEXT);
    ak_copy(t, 200, (d->info.flags & BF_MOUNTED) ? L"사용 중" : L"연결되어 있지 않음");
    if (d->info.flags & BF_READONLY) ak_cat(t, 200, L" · 쓰기 금지");
    if (whole->info.flags & BF_REMOVABLE) ak_cat(t, 200, L" · 이동식");
    line(x + 16, 116, w - 32, t, 13, AK_REGULAR, AK_MUTED);
    if (d->fs == FS_EXFAT || d->fs == FS_NTFS)
        line(x + 16, 140, w - 32, L"이 형식은 읽기만 지원합니다. 파일을 내 폴더로 복사할 수 있습니다.", 12, AK_REGULAR, AK_MUTED);
    y = 184;
    if (job) {
        ak_copy(t, 200, job == JOB_CHECK ? L"검사 중: 파일 " : job == JOB_FORMAT ? L"포맷 중입니다. 드라이브를 뽑지 마세요." : L"처리 중…");
        if (job == JOB_CHECK) { ak_cat_u(t, 200, (unsigned)job_files, 1); ak_cat(t, 200, L"개"); }
        line(x, y + 6, w, t, 14, AK_SEMIBOLD, AK_TEXT);
        return;
    }
    i = x;
    if (d->fs == FS_FAT32) { ak_button_add(&cv, &bs, i, y, 90, 34, ID_CHECK, L"검사", AK_PRIMARY, 13); i += 100; }
    if (d->fs == FS_EXFAT || d->fs == FS_NTFS) { ak_button_add(&cv, &bs, i, y, 100, 34, ID_OPEN, L"파일 보기", AK_PRIMARY, 13); i += 110; }
    if (whole->removable_usb) {
        if (any_mounted(whole)) ak_button_add(&cv, &bs, i, y, 120, 34, ID_EJECT, L"안전하게 제거", AK_NORMAL, 13);
        else {
            ak_button_add(&cv, &bs, i, y, 120, 34, ID_EJECT, L"안전하게 제거", AK_NORMAL, 13);
            i += 130;
            ak_button_add(&cv, &bs, i, y, 100, 34, ID_REMOUNT, L"다시 연결", AK_NORMAL, 13);
        }
        ak_button_add(&cv, &bs, x, y + 46, 150, 34, ID_FORMAT, L"FAT32로 포맷…", AK_DESTRUCTIVE, 13);
    }
    if (message[0])
        ak_text(&cv, x, y + 96, w, cv.h - y - 104, message, 13, AK_SEMIBOLD, message_bad ? AK_DANGER : AK_ACCENT,
                DT_LEFT | DT_WORDBREAK);
}

static void paint(void)
{
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    if (page == PAGE_BROWSE) paint_browse();
    else paint_disks();
}

/* ---------------------------------------------------------------- input */

static void elevate(void)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[] = L"ELEVATE.EXE --self C:\\SHZ\\SYS64\\SHZDISKS.EXE \"SHZDISKS.EXE\"";
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(L"C:\\SHZ\\SYS64\\ELEVATE.EXE", cmd, NULL, NULL, FALSE, 0, NULL, L"C:\\SHZ", &si, &pi)) {
        say(L"관리자 확인 창을 열지 못했습니다.", 1);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    PostMessageW(win, WM_CLOSE, 0, 0);
}

static void confirm_format(void)
{
    const disk *whole = whole_of(&disks[selected]);
    WCHAR q[300], n[48];
    ascii_w(n, 48, whole->info.model[0] ? whole->info.model : whole->info.name);
    ak_copy(q, 300, n);
    ak_cat(q, 300, L" (");
    ak_cat_size(q, 300, whole->info.sectors * whole->info.sector_size);
    ak_cat(q, 300, L")의 파티션과 파일이 모두 지워집니다. 되돌릴 수 없습니다.\n정말 포맷할까요?");
    if (MessageBoxW(win, q, L"FAT32로 포맷", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES) start_job(JOB_FORMAT);
}

static void open_row(int i)
{
    if (i < 0 || i >= row_n) return;
    if (!(rows[i].flags & FSX_DIR)) return;
    if (rows[i].flags & FSX_LINK) { say(L"바로 가기(링크) 폴더는 열지 않습니다.", 1); return; }
    if (depth == DEPTH_MAX) { say(L"폴더가 너무 깊습니다.", 1); return; }
    path_stack[depth++] = rows[i];
    say(L"", 0);
    load_dir();
}

static void command(int id)
{
    if (id == ID_CANCEL) { job_cancel = 1; return; }
    if (job) return;
    if (page == PAGE_BROWSE) {
        if (id == ID_BACK) browse_close();
        else if (id == ID_UP) { if (depth) { --depth; say(L"", 0); load_dir(); } else browse_close(); }
        else if (id == ID_COPY) copy_selected();
        else if (id == ID_OPEN) open_row(row_sel);
        else if (id == ID_PREV) row_top = row_top > visible_rows() ? row_top - visible_rows() : 0;
        else if (id == ID_NEXT) { if (row_top + visible_rows() < row_n) row_top += visible_rows(); }
        else if (id >= ID_ROW) {
            const int i = row_top + id - ID_ROW;
            if (i == row_sel) open_row(i);
            else if (i < row_n) row_sel = i;
        }
        return;
    }
    if (id >= ID_DISK && id < ID_DISK + disk_n) { selected = id - ID_DISK; say(L"", 0); }
    else if (id == ID_REFRESH) { say(L"", 0); refresh(); }
    else if (id == ID_ELEVATE) elevate();
    else if (selected < 0) return;
    else if (id == ID_CHECK) start_job(JOB_CHECK);
    else if (id == ID_EJECT) start_job(JOB_EJECT);
    else if (id == ID_REMOUNT) start_job(JOB_REMOUNT);
    else if (id == ID_FORMAT) confirm_format();
    else if (id == ID_OPEN) browse_open(&disks[selected]);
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
    case WM_JOB_DONE: job_done((int)wp, (const fatck_report *)lp); return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
        id = ak_mouse(&bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_MOUSEWHEEL:
        if (page == PAGE_BROWSE && row_n > visible_rows()) {
            row_top -= (short)HIWORD(wp) / WHEEL_DELTA * 3;
            if (row_top > row_n - visible_rows()) row_top = row_n - visible_rows();
            if (row_top < 0) row_top = 0;
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_KEYDOWN:
        if (page == PAGE_BROWSE && (wp == VK_DOWN || wp == VK_UP) && row_n) {
            row_sel += wp == VK_DOWN ? 1 : -1;
            if (row_sel < 0) row_sel = 0;
            if (row_sel >= row_n) row_sel = row_n - 1;
            if (row_sel < row_top) row_top = row_sel;
            if (row_sel >= row_top + visible_rows()) row_top = row_sel - visible_rows() + 1;
            bs.focus = 0;
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        if (page == PAGE_BROWSE && wp == VK_BACK) { command(ID_UP); InvalidateRect(w, NULL, FALSE); return 0; }
        if (page == PAGE_BROWSE && wp == VK_RETURN && !bs.focus) { open_row(row_sel); InvalidateRect(w, NULL, FALSE); return 0; }
        id = ak_key(&bs, w, wp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_CLOSE:
        if (job) { MessageBoxW(w, L"작업이 끝난 뒤 닫아 주세요.", L"디스크", MB_OK); return 0; }
        break;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static int console_list(void)
{
    int i;
    refresh();
    if (!admin) { printf("shzdisks: administrator rights needed\n"); return 1; }
    for (i = 0; i < disk_n; ++i) {
        const disk *d = &disks[i];
        char fs[32] = "";
        WideCharToMultiByte(CP_UTF8, 0, fs_name(d->fs), -1, fs, sizeof fs, NULL, NULL);
        printf("shzdisks: %s driver=%s sectors=%llu flags=%x fs=%s\n", d->info.name, d->info.driver,
               (unsigned long long)d->info.sectors, d->info.flags, fs);
    }
    return 0;
}

int main(void)
{
    WCHAR arg[16];
    if (ak_argument(arg, 16) && !lstrcmpiW(arg, L"list")) return console_list();
    refresh();
    win = ak_window(L"ShzDisks", L"디스크", proc, 760, 540, WS_OVERLAPPEDWINDOW);
    if (!win) return 1;
    return ak_run();
}
