/* SPDX-License-Identifier: GPL-2.0-only
 * System updates into the A/B slots of the installed EFI System Partition (format: abi/shz_slot.h).
 *
 * The program that downloads or opens an update package is user space; the kernel only accepts a header that carries
 * a valid Ed25519 signature of the built-in key, writes the payload into the slot that is not in use, reads it back,
 * checks the signed SHA-256 values and only then marks the slot pending. A running system whose slot is on trial
 * confirms it once its desktop has stayed up.
 *
 * Writing never changes the FAT or a directory of the ESP: the slot files are preallocated by the installer, and only
 * their own data sectors are overwritten, found once through a read-only FAT32 walk. The slot record is two sectors
 * written alternately, so a power cut at any point leaves a system that boots.
 *
 * Build options (kbuild.py): SHZ_RELEASE, this kernel's release number, and SHZ_UPDATE_PUBKEY_HEX, the 32-byte
 * public key in hex. Without a key every update is refused.
 */
#include "k64.h"
#include "ntsys.h"
#include "proc_internal.h"
#include "blk.h"
#include "fat32.h"
#include "ed25519.h"
#include "install_identity.h"
#include "update_slots.h"
#include "../supervisor/src/boot_manifest.h"
#include "../accounts/sha256.h"

#ifndef SHZ_RELEASE
#define SHZ_RELEASE 1
#endif
#ifndef SHZ_UPDATE_PUBKEY_HEX
#define SHZ_UPDATE_PUBKEY_HEX ""
#endif

#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND ((int32_t)0xC0000225)
#endif
#ifndef STATUS_INVALID_DEVICE_STATE
#define STATUS_INVALID_DEVICE_STATE ((int32_t)0xC0000184)
#endif
#define STATUS_INVALID_SIGNATURE ((int32_t)0xC000A000)
#define STATUS_REVISION_MISMATCH ((int32_t)0xC0000059)
#define STATUS_DEVICE_BUSY ((int32_t)0x80000011)
#define STATUS_IMAGE_CHECKSUM_MISMATCH ((int32_t)0xC0000221)
#define STATUS_IO_DEVICE_ERROR ((int32_t)0xC0000185)

#define CONFIRM_MS 60000u
#define MAX_RUNS 16
#define IO_BYTES (64u * 1024u)
#define WRITE_MAX (1u << 20)

typedef struct { uint64_t lba; uint32_t sectors; } run_t;
typedef struct { run_t run[MAX_RUNS]; unsigned nrun; uint32_t size; } slot_file_t;

static struct {
    kmutex_t lock;
    int ready;
    int located;                      /* 0 not tried, 1 found, -1 no slots on this installation */
    blk_dev_t *esp;
    slot_file_t record;               /* \SHZDOS\UPDATE\SLOT.BIN */
    slot_file_t part[2][3];           /* [A, B][kernel, runtime, manifest] */
    uint8_t *io;                      /* IO_BYTES, sector aligned */
    int booted, trial;
    int desktop_pid;
    struct {
        int open, owner, target;      /* target: SHZ_SLOT_A or SHZ_SLOT_B */
        shz_update_header_t header;
        uint64_t done[3];
    } s;
} u;

static const char *const part_name[3] = { "KERNEL64S.BIN", "WIN64.IMG", "SHZBOOT.MAN" };
static const uint32_t part_cap[3] = { SHZ_SLOT_KERNEL_CAP, SHZ_SLOT_INITRD_CAP, SHZ_SLOT_MANIFEST_CAP };

static int key_bytes(uint8_t key[32])
{
    static const char hex[] = SHZ_UPDATE_PUBKEY_HEX;
    unsigned i;
    if (sizeof hex != 65) return 0;
    for (i = 0; i < 64; ++i) {
        const char c = hex[i];
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0) return 0;
        key[i / 2] = (uint8_t)(i & 1 ? key[i / 2] | v : v << 4);
    }
    return 1;
}

/* ------------------------------------------------------------------ locating the slot files on the booted ESP */
static int esp_read(void *ctx, uint64_t lba, void *buf) { return blk_read((blk_dev_t *)ctx, lba, 1, buf); }
static void *esp_alloc(void *ctx, uint64_t bytes) { (void)ctx; return kzalloc((size_t)bytes); }
static void esp_free(void *ctx, void *p, uint64_t bytes) { (void)ctx; (void)bytes; kfree(p); }
#define MAX_FAT_PAGES 1024
typedef struct { blk_dev_t *dev; uint64_t page[MAX_FAT_PAGES]; unsigned npages; } walk_t;
static int walk_read(void *ctx, uint64_t lba, void *buf) { return esp_read(((walk_t *)ctx)->dev, lba, buf); }
static void *walk_page(void *ctx)
{
    walk_t *w = ctx;
    uint64_t pa;
    if (w->npages >= MAX_FAT_PAGES) return 0;
    pa = pmm_alloc();
    if (!pa) return 0;
    w->page[w->npages++] = pa;
    return (void *)p2v(pa);
}

static void walk_free_page(void *ctx, void *page) { (void)ctx; (void)page; }   /* try_volume frees them all */

static int name_is(const fat32_dirent_t *e, const char *name)
{
    unsigned i;
    for (i = 0; name[i]; ++i) {
        uint16_t c = i < e->name_len ? e->name[i] : 0;
        if (c >= 'a' && c <= 'z') c = (uint16_t)(c - 32);
        if (c != (uint16_t)name[i]) return 0;
    }
    return i == e->name_len;
}

/* Looks up one upper-case path component in the directory at `dir` (0 = root). */
static int find(fat32_vol_t *v, uint32_t dir, const char *name, fat32_dirent_t *e)
{
    fat32_dir_t d;
    int rc;
    fat32_dir_open(v, dir, &d);
    while ((rc = fat32_dir_next(v, &d, e)) == 1)
        if (name_is(e, name)) return 0;
    return -1;
}

static int map_file(fat32_vol_t *v, const fat32_dirent_t *e, slot_file_t *f)
{
    fat32_chain_t c;
    uint32_t i, left;
    int rc = -1;
    memset(f, 0, sizeof *f);
    memset(&c, 0, sizeof c);
    if (e->attr & FAT32_ATTR_DIR || !e->size || fat32_chain_build(v, e->first_cluster, &c)) return -1;
    f->size = e->size;
    left = (e->size + FAT32_SECTOR - 1) / FAT32_SECTOR;
    for (i = 0; i < c.nruns && left && f->nrun < MAX_RUNS; ++i) {
        uint32_t n = c.runs[i].count * v->spc;
        if (n > left) n = left;
        f->run[f->nrun].lba = fat32_cluster_lba(v, c.runs[i].start);
        f->run[f->nrun].sectors = n;
        ++f->nrun;
        left -= n;
    }
    if (!left) rc = 0;
    fat32_chain_free(v, &c);
    return rc;
}

/* The manifest's install id, read through the directory walk: the ESP of the system that is running. */
static int same_target(fat32_vol_t *v, uint32_t shzdos, const uint8_t id[16])
{
    fat32_dirent_t e;
    fat32_chain_t c;
    shz_bman_header_t h;
    uint64_t done = 0;
    int same = 0;
    memset(&c, 0, sizeof c);
    if (find(v, shzdos, "SHZBOOT.MAN", &e) || e.size < sizeof h || fat32_chain_build(v, e.first_cluster, &c)) return 0;
    if (!fat32_read(v, &c, e.size, 0, &h, sizeof h, &done) && done == sizeof h && h.magic == SHZ_BMAN_MAGIC)
        same = !memcmp(h.install_id, id, 16);
    fat32_chain_free(v, &c);
    return same;
}

/* 0: `dev` is the booted ESP and its slot files are mapped into `u`; 1: another volume; -1: ours but unusable. */
static int try_volume(blk_dev_t *dev, const uint8_t id[16])
{
    fat32_vol_t *v = kzalloc(sizeof *v);
    walk_t *w = kzalloc(sizeof *w);
    fat32_dirent_t shzdos, update, slot, e;
    unsigned i, k;
    int rc = 1, mounted = 0;
    if (!v || !w || dev->sector_size != FAT32_SECTOR) goto out;
    w->dev = dev;
    v->read = walk_read;
    v->alloc = esp_alloc;
    v->free = esp_free;
    v->alloc_page = walk_page;
    v->free_page = walk_free_page;
    v->ctx = w;
    v->disk_sectors = dev->sectors;
    if (fat32_mount(v)) goto out;
    mounted = 1;
    if (find(v, 0, "SHZDOS", &shzdos) || !same_target(v, shzdos.first_cluster, id)) goto out;
    rc = -1;
    if (find(v, shzdos.first_cluster, "UPDATE", &update) || find(v, update.first_cluster, "SLOT.BIN", &e) ||
        map_file(v, &e, &u.record) || u.record.size != SHZ_SLOT_FILE_BYTES)
        goto out;
    for (i = 0; i < 2; ++i) {
        if (find(v, update.first_cluster, i ? "B" : "A", &slot)) goto out;
        for (k = 0; k < 3; ++k)
            if (find(v, slot.first_cluster, part_name[k], &e) || map_file(v, &e, &u.part[i][k])) goto out;
    }
    rc = 0;
out:
    if (mounted) fat32_unmount(v);
    if (w) {
        for (i = 0; i < w->npages; ++i) pmm_free(w->page[i]);
        kfree(w);
    }
    kfree(v);
    return rc;
}

/* Lock held. */
static int locate(void)
{
    const shz_install_identity_t *id = k64_install_identity();
    blk_dev_t *d, *found = 0;
    unsigned i, matches = 0;
    if (u.located) return u.located > 0 ? 0 : -1;
    u.located = -1;
    if (!id || id->flags != SHZ_INSTID_UEFI_DIRECT) return -1;     /* only the UEFI boot manager picks slots */
    for (i = 0; (d = blk_get(i)) != 0; ++i) {
        int rc;
        if (!d->parent || !d->write || (d->flags & BLK_F_READONLY)) continue;
        rc = try_volume(d, id->install_id);
        if (rc <= 0) ++matches;
        if (!rc) found = d;
    }
    if (matches != 1 || !found) {
        if (matches > 1) kprintf("K64 update: %u disks carry this installation; updates are off\n", matches);
        return -1;
    }
    /* try_volume filled u.record and u.part for the one match */
    u.esp = found;
    if (!u.io) {
        const uint64_t pa = pmm_alloc_contig(IO_BYTES / PAGE_SIZE);
        if (!pa) return -1;
        u.io = (uint8_t *)p2v(pa);
    }
    u.located = 1;
    return 0;
}

/* Sector-aligned transfer of a slot file; the tail of the last sector of a write is zero filled from `buf`'s caller. */
static int file_io(const slot_file_t *f, int write, uint64_t sector, uint32_t count, uint8_t *buf)
{
    uint32_t i;
    for (i = 0; i < f->nrun && count; ++i) {
        uint32_t n;
        if (sector >= f->run[i].sectors) {
            sector -= f->run[i].sectors;
            continue;
        }
        n = f->run[i].sectors - (uint32_t)sector;
        if (n > count) n = count;
        if (write ? blk_write(u.esp, f->run[i].lba + sector, n, buf) : blk_read(u.esp, f->run[i].lba + sector, n, buf))
            return -1;
        buf += (size_t)n * FAT32_SECTOR;
        count -= n;
        sector = 0;
    }
    return count ? -1 : 0;
}

/* ------------------------------------------------------------------ the slot record */
static int record_load(shz_slot_record_t copy[2], int *cur)
{
    if (file_io(&u.record, 0, 0, 2, u.io)) return -1;
    memcpy(copy, u.io, SHZ_SLOT_FILE_BYTES);
    *cur = shz_slot_current(copy);
    return 0;
}

/* Writes `next` as the successor of the current record and flushes it. */
static int record_store(shz_slot_record_t *next, const shz_slot_record_t copy[2], int cur)
{
    const int at = shz_slot_seal(next, copy, cur);
    memcpy(u.io, next, sizeof *next);
    if (file_io(&u.record, 1, (uint64_t)at, 1, u.io) || blk_flush(u.esp)) return -1;
    return 0;
}

static int current_record(shz_slot_record_t *r, shz_slot_record_t copy[2], int *cur)
{
    if (record_load(copy, cur)) return -1;
    if (*cur < 0) shz_slot_empty(r);
    else *r = copy[*cur];
    return 0;
}

/* ------------------------------------------------------------------ confirming the running system */
static int confirm_locked(void)
{
    shz_slot_record_t copy[2], r;
    int cur;
    if (!u.trial || locate() || current_record(&r, copy, &cur)) return -1;
    if (r.pending != u.booted) {                     /* rolled back meanwhile: nothing to keep */
        u.trial = 0;
        return -1;
    }
    r.previous = r.active;
    r.active = (uint8_t)u.booted;
    r.pending = 0;
    r.tries = 0;
    if (record_store(&r, copy, cur)) return -1;
    u.trial = 0;
    kprintf("K64 update: slot %c confirmed\n", u.booted == SHZ_SLOT_A ? 'A' : 'B');
    return 0;
}

static void confirm_thread(void *arg)
{
    process_t *p;
    (void)arg;
    thread_sleep_ms(CONFIRM_MS);
    mutex_lock(&u.lock);
    p = process_by_pid(u.desktop_pid);
    if (u.trial && p && !p->terminated) confirm_locked();
    mutex_unlock(&u.lock);
}

void k64_update_init(void)
{
    char slot[4];
    mutex_init(&u.lock);
    u.ready = 1;
    u.booted = SHZ_SLOT_FACTORY;
    if (!k64_cmdline_value("shz.slot", slot, sizeof slot))
        u.booted = !strcmp(slot, "a") ? SHZ_SLOT_A : !strcmp(slot, "b") ? SHZ_SLOT_B : SHZ_SLOT_FACTORY;
    u.trial = u.booted && k64_cmdline_has("shz.slot.trial");
    if (u.booted)
        kprintf("K64 update: running slot %c%s, release %llu\n", u.booted == SHZ_SLOT_A ? 'A' : 'B',
                u.trial ? " on trial" : "", (unsigned long long)SHZ_RELEASE);
}

void k64_update_desktop_started(int pid)
{
    if (!u.ready || !u.trial) return;
    u.desktop_pid = pid;
    if (!thread_create("update-confirm", confirm_thread, 0))
        kprintf("K64 update: cannot start the confirm timer\n");
}

void k64_update_session_started(void)
{
    if (!u.ready || !u.trial) return;
    mutex_lock(&u.lock);
    confirm_locked();
    mutex_unlock(&u.lock);
}

/* ------------------------------------------------------------------ NtShzUpdate */
static int32_t op_query(process_t *p, uint64_t uout, uint64_t len)
{
    shz_update_status_t st;
    shz_slot_record_t copy[2], r;
    uint8_t key[32];
    int cur;
    if (len != sizeof st) return STATUS_INFO_LENGTH_MISMATCH;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    st.release = SHZ_RELEASE;
    if (key_bytes(key)) st.flags |= SHZ_UPDATE_F_KEY;
    st.booted = (uint8_t)u.booted;
    if (u.trial) st.flags |= SHZ_UPDATE_F_TRIAL;
    if (k64_cmdline_has("shz.recovery")) st.flags |= SHZ_UPDATE_F_RECOVERY;
    if (!locate() && !current_record(&r, copy, &cur)) {
        st.flags |= SHZ_UPDATE_F_SLOTS;
        st.active = r.active;
        st.pending = r.pending;
        st.previous = r.previous;
        st.tries = r.tries;
        st.release_a = r.slot[0].release;
        st.release_b = r.slot[1].release;
    }
    return copy_to_user(p, uout, &st, sizeof st) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int32_t op_begin(process_t *p, uint64_t ubuf, uint64_t len)
{
    uint8_t in[sizeof(shz_update_header_t) + SHZ_UPDATE_SIG_BYTES], key[32];
    shz_update_header_t h;
    shz_slot_record_t copy[2], r;
    unsigned k, target;
    int cur;
    if (len != sizeof in) return STATUS_INFO_LENGTH_MISMATCH;
    if (copy_from_user(p, in, ubuf, sizeof in)) return STATUS_ACCESS_VIOLATION;
    memcpy(&h, in, sizeof h);
    u.s.open = 0;
    if (!shz_update_header_ok(&h)) return STATUS_INVALID_PARAMETER;
    if (!key_bytes(key) || shz_ed25519_verify(in + sizeof h, in, sizeof h, key)) {
        kprintf("K64 update: package signature refused\n");
        return STATUS_INVALID_SIGNATURE;
    }
    if (h.release <= SHZ_RELEASE) return STATUS_REVISION_MISMATCH;       /* never a downgrade */
    if (u.trial) return STATUS_DEVICE_BUSY;                              /* confirm or roll back first */
    if (locate()) return STATUS_NOT_SUPPORTED;
    if (current_record(&r, copy, &cur)) return STATUS_IO_DEVICE_ERROR;
    target = r.active == SHZ_SLOT_A ? SHZ_SLOT_B : SHZ_SLOT_A;
    if (target == (unsigned)u.booted) return STATUS_DEVICE_BUSY;
    for (k = 0; k < 3; ++k) {
        const uint64_t want = k == 0 ? h.kernel_bytes : k == 1 ? h.initrd_bytes : h.manifest_bytes;
        if (want > u.part[target - 1][k].size || want > part_cap[k]) return STATUS_DISK_FULL;
    }
    /* The target stops being anything the boot manager or a rollback may pick before its first sector changes. */
    r.pending = 0;
    r.tries = 0;
    if (r.previous == target) r.previous = SHZ_SLOT_FACTORY;
    memset(&r.slot[target - 1], 0, sizeof r.slot[0]);
    if (record_store(&r, copy, cur)) return STATUS_IO_DEVICE_ERROR;
    u.s.header = h;
    u.s.target = (int)target;
    u.s.owner = p->pid;
    memset(u.s.done, 0, sizeof u.s.done);
    u.s.open = 1;
    kprintf("K64 update: release %llu into slot %c\n", (unsigned long long)h.release, target == SHZ_SLOT_A ? 'A' : 'B');
    return STATUS_SUCCESS;
}

static uint64_t part_bytes(unsigned k)
{
    return k == 0 ? u.s.header.kernel_bytes : k == 1 ? u.s.header.initrd_bytes : u.s.header.manifest_bytes;
}

static int32_t op_write(process_t *p, uint64_t arg, uint64_t ubuf, uint64_t len)
{
    const unsigned k = (unsigned)(arg >> 56);
    const uint64_t off = arg & 0x00ffffffffffffffull;
    const slot_file_t *f;
    uint64_t at = 0;
    if (!u.s.open || u.s.owner != p->pid) return STATUS_INVALID_DEVICE_STATE;
    /* sequential only, whole sectors except the last piece */
    if (k > 2 || off != u.s.done[k] || !len || len > WRITE_MAX || len > part_bytes(k) - off ||
        (off + len != part_bytes(k) && (len & (FAT32_SECTOR - 1))))
        return STATUS_INVALID_PARAMETER;
    f = &u.part[u.s.target - 1][k];
    while (at < len) {
        const uint32_t n = len - at > IO_BYTES ? IO_BYTES : (uint32_t)(len - at);
        const uint32_t sectors = (n + FAT32_SECTOR - 1) / FAT32_SECTOR;
        memset(u.io + n, 0, (size_t)sectors * FAT32_SECTOR - n);
        if (copy_from_user(p, u.io, ubuf + at, n)) return STATUS_ACCESS_VIOLATION;
        if (file_io(f, 1, (off + at) / FAT32_SECTOR, sectors, u.io)) return STATUS_IO_DEVICE_ERROR;
        at += n;
    }
    u.s.done[k] += len;
    return STATUS_SUCCESS;
}

/* Hashes `bytes` of slot file `f` as read back from the disk. */
static int hash_part(const slot_file_t *f, uint64_t bytes, uint8_t out[32])
{
    sha256_ctx c;
    uint64_t at = 0;
    sha256_init(&c);
    while (at < bytes) {
        const uint32_t n = bytes - at > IO_BYTES ? IO_BYTES : (uint32_t)(bytes - at);
        if (file_io(f, 0, at / FAT32_SECTOR, (n + FAT32_SECTOR - 1) / FAT32_SECTOR, u.io)) return -1;
        sha256_update(&c, u.io, n);
        at += n;
    }
    sha256_final(&c, out);
    return 0;
}

/* The unstamped manifest of the package must describe exactly the signed kernel and runtime image; it then gets this
 * installation's identity, like the installer stamps the factory one. `man` holds the manifest padded to sectors. */
static int stamp_manifest(uint8_t *man, uint64_t bytes)
{
    const shz_install_identity_t *id = k64_install_identity();
    shz_bman_header_t *h = (shz_bman_header_t *)man;
    const shz_bman_entry_t *e = (const shz_bman_entry_t *)(man + sizeof *h);
    uint8_t digest[32];
    sha256_ctx c;
    unsigned i, seen = 0;
    if (!id || bytes < sizeof *h || h->magic != SHZ_BMAN_MAGIC || h->version != SHZ_BMAN_VERSION ||
        h->header_size != sizeof *h || h->entry_size != sizeof *e || !h->entry_count ||
        h->entry_count > SHZ_BMAN_MAX_ENTRIES || h->total_size != bytes ||
        bytes != sizeof *h + (uint64_t)h->entry_count * sizeof *e || h->install_generation)
        return -1;
    sha256_init(&c);
    sha256_update(&c, e, (size_t)h->entry_count * sizeof *e);
    sha256_final(&c, digest);
    if (memcmp(digest, h->entries_sha256, 32)) return -1;
    for (i = 0; i < h->entry_count; ++i) {
        const int kernel = !memcmp(e[i].blob, "KERNEL64S.BIN", 14), runtime = !memcmp(e[i].blob, "WIN64.IMG", 10);
        if (kernel && e[i].size == u.s.header.kernel_bytes && !memcmp(e[i].sha256, u.s.header.kernel_sha256, 32)) seen |= 1;
        else if (runtime && e[i].size == u.s.header.initrd_bytes && !memcmp(e[i].sha256, u.s.header.initrd_sha256, 32)) seen |= 2;
        else if (kernel || runtime) return -1;
    }
    if (seen != 3) return -1;
    h->install_generation = id->install_generation + 1;
    memcpy(h->install_id, id->install_id, 16);
    return 0;
}

static int32_t op_commit(process_t *p)
{
    shz_slot_record_t copy[2], r;
    const slot_file_t *man;
    shz_slot_info_t *info;
    uint8_t digest[32];
    unsigned k;
    uint32_t sectors;
    int cur;
    if (!u.s.open || u.s.owner != p->pid) return STATUS_INVALID_DEVICE_STATE;
    for (k = 0; k < 3; ++k)
        if (u.s.done[k] != part_bytes(k)) return STATUS_INVALID_DEVICE_STATE;
    u.s.open = 0;
    if (blk_flush(u.esp)) return STATUS_IO_DEVICE_ERROR;
    for (k = 0; k < 3; ++k) {
        const uint8_t *want = k == 0 ? u.s.header.kernel_sha256 : k == 1 ? u.s.header.initrd_sha256
                                                                         : u.s.header.manifest_sha256;
        if (hash_part(&u.part[u.s.target - 1][k], part_bytes(k), digest)) return STATUS_IO_DEVICE_ERROR;
        if (memcmp(digest, want, 32)) {
            kprintf("K64 update: %s does not match the signed hash\n", part_name[k]);
            return STATUS_IMAGE_CHECKSUM_MISMATCH;
        }
    }
    man = &u.part[u.s.target - 1][2];
    sectors = (uint32_t)((u.s.header.manifest_bytes + FAT32_SECTOR - 1) / FAT32_SECTOR);
    if (file_io(man, 0, 0, sectors, u.io)) return STATUS_IO_DEVICE_ERROR;
    if (stamp_manifest(u.io, u.s.header.manifest_bytes)) {
        kprintf("K64 update: the boot manifest does not describe this package\n");
        return STATUS_IMAGE_CHECKSUM_MISMATCH;
    }
    if (file_io(man, 1, 0, sectors, u.io) || blk_flush(u.esp)) return STATUS_IO_DEVICE_ERROR;
    if (current_record(&r, copy, &cur)) return STATUS_IO_DEVICE_ERROR;
    info = &r.slot[u.s.target - 1];
    info->release = u.s.header.release;
    info->kernel_bytes = (uint32_t)u.s.header.kernel_bytes;
    info->initrd_bytes = (uint32_t)u.s.header.initrd_bytes;
    info->manifest_bytes = (uint32_t)u.s.header.manifest_bytes;
    r.pending = (uint8_t)u.s.target;
    r.tries = SHZ_SLOT_TRIES;
    if (record_store(&r, copy, cur)) return STATUS_IO_DEVICE_ERROR;
    kprintf("K64 update: release %llu is ready; the next start tries it\n", (unsigned long long)info->release);
    return STATUS_SUCCESS;
}

static int32_t op_rollback(void)
{
    shz_slot_record_t copy[2], r;
    int cur;
    if (locate()) return STATUS_NOT_SUPPORTED;
    if (current_record(&r, copy, &cur)) return STATUS_IO_DEVICE_ERROR;
    u.s.open = 0;
    if (r.pending) {                                   /* not yet confirmed: simply drop it */
        r.pending = 0;
        r.tries = 0;
    } else {
        if (r.previous == r.active) return STATUS_NOT_FOUND;
        if (r.previous && !shz_slot_info_ok(&r.slot[r.previous - 1])) r.previous = SHZ_SLOT_FACTORY;
        const uint8_t from = r.active;
        r.active = r.previous;
        r.previous = from;
    }
    if (record_store(&r, copy, cur)) return STATUS_IO_DEVICE_ERROR;
    u.trial = 0;
    kprintf("K64 update: rolled back; the next start uses %s\n",
            r.active == SHZ_SLOT_FACTORY ? "the factory system" : r.active == SHZ_SLOT_A ? "slot A" : "slot B");
    return STATUS_SUCCESS;
}

int32_t k64_update_syscall(process_t *p, uint32_t op, uint64_t arg, uint64_t ubuf, uint64_t len)
{
    int32_t st;
    if (!u.ready) return STATUS_NOT_SUPPORTED;
    if (op != SHZ_UPDATE_QUERY && !shz_auth_update_allowed(p)) return STATUS_ACCESS_DENIED;
    mutex_lock(&u.lock);
    switch (op) {
    case SHZ_UPDATE_QUERY: st = op_query(p, ubuf, len); break;
    case SHZ_UPDATE_BEGIN: st = op_begin(p, ubuf, len); break;
    case SHZ_UPDATE_WRITE: st = op_write(p, arg, ubuf, len); break;
    case SHZ_UPDATE_COMMIT: st = op_commit(p); break;
    case SHZ_UPDATE_ROLLBACK: st = op_rollback(); break;
    case SHZ_UPDATE_CONFIRM: st = confirm_locked() ? STATUS_INVALID_DEVICE_STATE : STATUS_SUCCESS; break;
    default: st = STATUS_INVALID_PARAMETER;
    }
    mutex_unlock(&u.lock);
    return st;
}
