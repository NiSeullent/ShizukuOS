/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 disk bring-up: block drivers -> partition scan -> first FAT32 volume mounted as D:\ (read/write when the
 * block device can write).
 * Called once from kmain() after the RAM file system and the initrd are up. STANDALONE PROFILE ONLY in practice:
 * under the Supervisor no disk device is passed through, the registry stays empty and C:\ remains alone.
 *
 * The FAT32 reader (fat32.c) only sees a blk_dev_t (blk.h): a partition device or a superfloppy whole device.
 * Its nodes appear in the common fs.c name space (FSB_DISK backing): directories are enumerated into fsnodes on
 * first use, file reads go through a per-file extent list. Writes (fat32.c) create files and directories with long
 * names, extend/overwrite/truncate files and update the directory entry (size, first cluster, write time from the
 * RTC), delete files and empty directories and rename/move within the volume; every call leaves the on-disk FAT and
 * directories consistent. NtFlushBuffersFile issues FLUSH CACHE EXT.
 * Not supported on D: (documented): writing, deleting or renaming a file while it backs a mapped image (kwin view).
 *
 * Removable media (USB sticks, usb_storage.c) use the same code with one disk_vol_t per insertion, taking the next
 * free drive letter. After the medium is gone the volume is marked dead and loses its letter; its memory stays, so
 * handles that are still open fail cleanly instead of pointing at freed nodes. FAT32 only.
 *
 * Evidence (parsed by tests/run_k64_disk.py):
 *   slot 13: (sector count << 32) | CRC-32 of sector 0 of the first whole device, computed from the DMA'd bytes
 *   slot 14: (root entries << 32) | FAT32 volume id when D: is mounted
 */
#include "fs.h"
#include "blk.h"
#include "fat32.h"
#include "vfs_mounts.h"
#include "disk_policy.h"

typedef struct {
    fat32_vol_t fat;
    blk_dev_t *dev;
    kmutex_t lock;                              /* fat32_vol_t has one bounce buffer: one operation at a time */
    fsvol_t vol;
    fsnode_t root;
    uint32_t nodes;
    uint64_t flushed_writes;                    /* fat.sector_writes at the last periodic cache flush */
    int dead;                                   /* the medium is gone (set under lock) */
    struct disk_page *pages;                    /* removable volumes: the FAT copy, freed when the medium goes */
    int removable;
} disk_vol_t;
struct disk_page { struct disk_page *next; uint64_t pa; };

static disk_vol_t dvol;
static int fat_volume_info(fsvol_t *fv, fs_volume_info_t *out);

/* Every operation starts here: 0 with the lock held, -1 (not held) when the medium is gone. */
static int vol_enter(disk_vol_t *d)
{
    mutex_lock(&d->lock);
    if (!d->dead) return 0;
    mutex_unlock(&d->lock);
    return -1;
}

uint32_t k64_crc32(const void *data, uint64_t n)
{
    const uint8_t *p = data;
    uint32_t c = 0xffffffffu;
    uint64_t i;
    int k;
    for (i = 0; i < n; ++i) {
        c ^= p[i];
        for (k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/* ---------------------------------------------------------------- fat32 callbacks */
static blk_dev_t *cb_dev(void *ctx) { return ((disk_vol_t *)ctx)->dev; }
static int cb_read(void *ctx, uint64_t lba, void *buf) { return blk_read(cb_dev(ctx), lba, 1, buf); }
static int cb_read_many(void *ctx, uint64_t lba, unsigned count, void *buf)
{ return blk_read(cb_dev(ctx), lba, count, buf); }
static int cb_write(void *ctx, uint64_t lba, const void *buf) { return blk_write(cb_dev(ctx), lba, 1, buf); }
static void *cb_alloc(void *ctx, uint64_t bytes) { (void)ctx; return kzalloc((size_t)bytes); }
static void cb_free(void *ctx, void *p, uint64_t bytes) { (void)ctx; (void)bytes; kfree(p); }
static void *cb_page(void *ctx)
{
    disk_vol_t *d = ctx;
    struct disk_page *keep = 0;
    uint64_t pa;
    if (d->removable && !(keep = kmalloc(sizeof *keep))) return 0;
    pa = pmm_alloc();
    if (!pa) { kfree(keep); return 0; }
    if (keep) { keep->pa = pa; keep->next = d->pages; d->pages = keep; }
    return (void *)p2v(pa);                     /* the boot volume never goes away: its pages are not tracked */
}
/* A FAT page comes from the page allocator, not the heap: a failed mount (a damaged or unreadable volume) gives it back. */
static void cb_free_page(void *ctx, void *page)
{
    disk_vol_t *d = ctx;
    const uint64_t pa = (uint64_t)page - p2v(0);
    struct disk_page **k;
    for (k = &d->pages; *k; k = &(*k)->next)
        if ((*k)->pa == pa) {
            struct disk_page *gone = *k;
            *k = gone->next;
            kfree(gone);
            break;
        }
    pmm_free(pa);
}

/* "NAME~1.EXT" from an 11-byte short entry name (stored only for entries that also have a long name); bytes of the
 * OEM code page (>= 0x80, including the 0x05 escape for a leading 0xE5) become '_' as in fat32.c's 8.3 names. */
static void set_alias(fsnode_t *c, const uint8_t *sn)
{
    unsigned i, n = 0;
    for (i = 0; i < 8 && sn[i] != ' '; ++i) c->alias[n++] = sn[i] >= 0x80 || (i == 0 && sn[0] == 0x05) ? '_' : (char)sn[i];
    if (sn[8] != ' ') {
        c->alias[n++] = '.';
        for (i = 8; i < 11 && sn[i] != ' '; ++i) c->alias[n++] = sn[i] >= 0x80 ? '_' : (char)sn[i];
    }
    c->alias[n] = 0;
}

/* ---------------------------------------------------------------- fsvol operations */
/* Extent list of a file, built on first use (caller holds d->lock). */
static fat32_chain_t *node_chain(disk_vol_t *d, fsnode_t *n)
{
    if (!n->chain) {
        fat32_chain_t *c = kzalloc(sizeof *c);
        int rc;
        if (!c) return 0;
        rc = fat32_chain_build(&d->fat, n->first_cluster, c);
        if (rc) { kprintf("K64 disk: %s: broken cluster chain (%d)\n", n->name, rc); kfree(c); return 0; }
        n->chain = c;
    }
    return n->chain;
}

static int vol_read(fsvol_t *v, fsnode_t *n, uint64_t off, void *buf, uint64_t len, uint64_t *done)
{
    disk_vol_t *d = v->priv;
    fat32_chain_t *c;
    int rc;
    *done = 0;
    if (vol_enter(d)) return -1;
    c = node_chain(d, n);
    rc = c ? fat32_read(&d->fat, c, (uint32_t)n->size, off, buf, len, done) : -1;
    mutex_unlock(&d->lock);
    return rc ? -1 : 0;
}

static uint32_t writes_ok, creates_ok, removes_ok, renames_ok;
extern uint32_t ahci_blk_flushes(void);         /* ahci_blk.c diagnostics (kept out of the shared blk.h) */

/* Current time as a FAT date/time (the RTC is UTC; FAT stores local time, UTC is used as the local zone). */
static void now_dos(uint16_t *date, uint16_t *time)
{
    hcreg_t secs = 0;
    shz_hcall(SHZ_HC_WALLTIME, 0, 0, &secs);
    fat32_dostime(secs, date, time);
}

/* After a size/extent change: record first cluster, size and write time in the directory entry and the node. */
static int commit_entry(disk_vol_t *d, fsnode_t *n, uint32_t first, uint32_t size)
{
    uint16_t date, time;
    int rc;
    now_dos(&date, &time);
    rc = fat32_set_entry(&d->fat, n->dir_cluster, n->dir_offset, first, size, date, time);
    if (!rc) {
        n->first_cluster = first;
        n->size = size;
        n->ftime_m = fat32_filetime(date, time, 0);
        n->attrs = (n->attrs & ~(uint32_t)FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_ARCHIVE;
    }
    return rc;
}

static int vol_write(fsvol_t *v, fsnode_t *n, uint64_t off, const void *buf, uint64_t len)
{
    disk_vol_t *d = v->priv;
    fat32_chain_t *c;
    uint32_t first, size;
    int rc, rc2;
    if (n->view) return -1;                         /* the file backs a mapped image: its cached pages must not change */
    if (vol_enter(d)) return -1;
    if (d->fat.recovery_required) { mutex_unlock(&d->lock); return -1; }
    c = node_chain(d, n);
    if (!c) { mutex_unlock(&d->lock); return -1; }
    first = n->first_cluster; size = (uint32_t)n->size;
    rc = fat32_write(&d->fat, c, &first, &size, off, buf, len);
    rc2 = rc == FAT32_E_RECOVERY ? rc : commit_entry(d, n, first, size); /* ordinary partial failure keeps allocated clusters reachable */
    if (!rc && !rc2) ++writes_ok;
    mutex_unlock(&d->lock);
    if (rc || rc2) kprintf("K64 disk: write %s at %llu (+%llu) failed (%d/%d)\n", n->name, off, len, rc, rc2);
    return rc == FAT32_E_FULL ? -2 : (rc || rc2) ? -1 : 0;
}

static int vol_truncate(fsvol_t *v, fsnode_t *n, uint64_t new_size)
{
    disk_vol_t *d = v->priv;
    fat32_chain_t *c;
    uint32_t first, size;
    int rc, rc2;
    if (n->view) return -1;
    if (new_size > 0xffffffffull) return -2;
    if (vol_enter(d)) return -1;
    if (d->fat.recovery_required) { mutex_unlock(&d->lock); return -1; }
    c = node_chain(d, n);
    if (!c) { mutex_unlock(&d->lock); return -1; }
    first = n->first_cluster; size = (uint32_t)n->size;
    rc = fat32_truncate(&d->fat, c, &first, &size, (uint32_t)new_size);
    rc2 = rc == FAT32_E_RECOVERY ? rc : commit_entry(d, n, first, size);
    mutex_unlock(&d->lock);
    return rc == FAT32_E_FULL ? -2 : (rc || rc2) ? -1 : 0;
}

static fsnode_t *vol_create(fsvol_t *v, fsnode_t *dir, const char *name, int is_dir)
{
    disk_vol_t *d = v->priv;
    uint16_t wname[256], date, time;
    fat32_dirent_t *e = kmalloc(sizeof *e);
    fsnode_t *c = 0;
    int n, rc;
    if (!e) return 0;
    n = utf8_to_utf16(name, wname, 256);
    if (n <= 0) { kfree(e); return 0; }
    now_dos(&date, &time);
    if (vol_enter(d)) { kfree(e); return 0; }
    rc = fat32_create(&d->fat, dir->first_cluster, wname, (unsigned)n, is_dir, date, time, e);
    if (!rc) {
        c = fs_new_child(dir, name, is_dir);
        if (c) {
            c->first_cluster = e->first_cluster;
            c->size = 0;
            c->attrs = is_dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
            c->ftime_c = c->ftime_m = fat32_filetime(date, time, 0);
            c->dir_cluster = e->dir_cluster;
            c->dir_offset = e->dir_offset;
            if (e->has_lfn) set_alias(c, e->short_name);
            c->populated = 1;                       /* a new directory holds only "." and ".." */
            ++creates_ok;
            ++d->nodes;
        }
    } else {
        kprintf("K64 disk: create %s in %s failed (%d)\n", name, dir->name[0] ? dir->name : "\\", rc);
    }
    mutex_unlock(&d->lock);
    kfree(e);
    return c;
}

static int vol_remove(fsvol_t *v, fsnode_t *n)
{
    disk_vol_t *d = v->priv;
    int rc;
    if (!n->parent || n->view) return -1;
    if (n->is_dir && n->child) return -3;               /* known entries: not empty */
    if (vol_enter(d)) return -1;
    rc = fat32_remove(&d->fat, n->parent->first_cluster, n->dir_cluster, n->dir_offset);
    if (!rc) {
        if (n->chain) { fat32_chain_free(&d->fat, n->chain); kfree(n->chain); n->chain = 0; }
        ++removes_ok;
    }
    mutex_unlock(&d->lock);
    if (rc) kprintf("K64 disk: delete %s failed (%d)\n", n->name, rc);
    return rc == FAT32_E_NOTEMPTY ? -3 : rc ? -1 : 0;
}

static int vol_rename(fsvol_t *v, fsnode_t *n, fsnode_t *newdir, const char *newname, int replace)
{
    disk_vol_t *d = v->priv;
    uint16_t wname[256];
    fat32_dirent_t *e;
    int len, rc;
    if (!n->parent || n->view) return -1;
    len = utf8_to_utf16(newname, wname, 256);
    if (len <= 0) return -1;
    e = kmalloc(sizeof *e);
    if (!e) return -1;
    if (vol_enter(d)) { kfree(e); return -1; }
    rc = fat32_rename(&d->fat, n->parent->first_cluster, n->dir_cluster, n->dir_offset, newdir->first_cluster, wname,
                      (unsigned)len, replace, e);
    if (!rc) {
        n->dir_cluster = e->dir_cluster;
        n->dir_offset = e->dir_offset;
        if (e->has_lfn) set_alias(n, e->short_name); else n->alias[0] = 0;
        ++renames_ok;
    }
    mutex_unlock(&d->lock);
    kfree(e);
    if (rc) kprintf("K64 disk: rename %s -> %s failed (%d)\n", n->name, newname, rc);
    return rc == FAT32_E_EXISTS ? -3 : rc == FAT32_E_FULL ? -2 : rc ? -1 : 0;
}

/* Flushes the device write cache and logs the disk counters (the evidence line tests/run_k64_disk.py reads). */
static int vol_flush(fsvol_t *v)
{
    disk_vol_t *d = v->priv;
    blk_dev_t *w;
    int rc;
    if (vol_enter(d)) return -1;
    if (d->fat.recovery_required) { mutex_unlock(&d->lock); return -1; }
    rc = blk_flush(d->dev);
    for (w = d->dev; w->parent; w = w->parent) ;
    kprintf("K64 disk: flush %s: rc %d; %s: %llu sectors read, %llu written, %u cache flush(es); D: %u write(s), "
            "%u create(s), %u delete(s), %u rename(s), %u sector writes, %u free clusters\n", d->dev->name, rc, w->name,
            w->reads, w->writes, ahci_blk_flushes(), writes_ok, creates_ok, removes_ok, renames_ok, d->fat.sector_writes,
            d->fat.free_clusters);
    mutex_unlock(&d->lock);
    return rc;
}

/* FAT is written through to the device; only the device's own write cache needs periodic flushing. */
static int vol_writeback(fsvol_t *v)
{
    disk_vol_t *d = v->priv;
    int rc = 0;
    if (vol_enter(d)) return 0;
    if (d->fat.sector_writes != d->flushed_writes) {
        rc = blk_flush(d->dev);
        if (!rc) d->flushed_writes = d->fat.sector_writes;
    }
    mutex_unlock(&d->lock);
    return rc;
}

static int vol_freeze(fsvol_t *v)
{
    disk_vol_t *d = v->priv;
    if (vol_enter(d)) return 0;                             /* kept until power off */
    return blk_flush(d->dev);
}

static int vol_populate(fsvol_t *v, fsnode_t *dir)
{
    disk_vol_t *d = v->priv;
    fat32_dir_t it;
    fat32_dirent_t *e = kmalloc(sizeof *e);
    int rc, n = 0;
    if (!e) return -1;
    if (vol_enter(d)) { kfree(e); return -1; }
    fat32_dir_open(&d->fat, dir->first_cluster, &it);
    while ((rc = fat32_dir_next(&d->fat, &it, e)) == 1) {
        char name[FS_NAME_MAX];
        fsnode_t *c;
        if (utf16_to_utf8(e->name, e->name_len, name, sizeof name) < 0) {
            kprintf("K64 disk: name too long in %s, entry skipped\n", dir->name[0] ? dir->name : "\\");
            continue;
        }
        c = fs_new_child(dir, name, (e->attr & FAT32_ATTR_DIR) != 0);
        if (!c) { rc = -1; break; }
        c->first_cluster = e->first_cluster;
        c->dir_cluster = e->dir_cluster;
        c->dir_offset = e->dir_offset;
        if (e->has_lfn) set_alias(c, e->short_name);
        c->size = c->is_dir ? 0 : e->size;
        if (e->attr & FAT32_ATTR_RO) c->readonly = 1;
        c->attrs = e->attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE);
        if (c->is_dir) c->attrs |= FILE_ATTRIBUTE_DIRECTORY;
        else if (!c->attrs) c->attrs = FILE_ATTRIBUTE_NORMAL;
        c->ftime_c = fat32_filetime(e->cdate, e->ctime, e->ctenth);
        c->ftime_m = fat32_filetime(e->mdate, e->mtime, 0);
        c->ctime = c->mtime = 0;
        ++n;
        ++d->nodes;
    }
    mutex_unlock(&d->lock);
    kfree(e);
    if (rc < 0) kprintf("K64 disk: enumeration of %s failed (%d) after %d entries\n", dir->name[0] ? dir->name : "\\", rc, n);
    return rc < 0 ? -1 : n;
}

/* ---------------------------------------------------------------- mount */
/* Fills the fresh volume `d` from `dev`: 0 and a drive letter, or nonzero with nothing published. */
static int mount_volume(disk_vol_t *d, blk_dev_t *dev, int writable)
{
    int rc;
    if (dev->sector_size != FAT32_SECTOR) return -1;    /* fat32.c reads 512-byte sectors (4 KiB NVMe formats: no) */
    memset(&d->fat, 0, sizeof d->fat);
    d->dev = dev;
    d->fat.read = cb_read; d->fat.alloc = cb_alloc; d->fat.free = cb_free; d->fat.alloc_page = cb_page; d->fat.free_page = cb_free_page;
    d->fat.read_many = dev->max_sectors > 1 ? cb_read_many : 0;
    d->fat.write = writable && dev->write && !(dev->flags & BLK_F_READONLY) ? cb_write : 0;
    d->fat.ctx = d; d->fat.disk_sectors = dev->sectors;
    rc = fat32_mount(&d->fat);
    if (rc) return rc;
    mutex_init(&d->lock);
    d->vol.read = vol_read;
    d->vol.populate = vol_populate;
    if (d->fat.write) {                           /* fat32_mount clears it for volumes it will not modify */
        d->vol.write = vol_write;
        d->vol.truncate = vol_truncate;
        d->vol.create = vol_create;
        d->vol.remove = vol_remove;
        d->vol.rename = vol_rename;
    }
    d->vol.flush = vol_flush;
    d->vol.freeze = vol_freeze;
    if (d->fat.write) d->vol.writeback = vol_writeback;
    d->vol.priv = d;
    d->vol.volume_info = fat_volume_info;
    memset(&d->root, 0, sizeof d->root);
    d->root.is_dir = 1;
    d->root.readonly = !d->fat.write;
    d->root.attrs = FILE_ATTRIBUTE_DIRECTORY;
    d->root.backing = FSB_DISK;
    d->root.vol = &d->vol;
    d->root.first_cluster = d->fat.root_cluster;
    /* FAT must participate in the common volume flush/shutdown hooks too.
     * Mounting only the fs.c namespace would leave vfs_flush_all() unaware
     * of this writable device. disk_init runs before ShizukuFS, so D: is free. */
    if (!vfs_mount_next(&d->root, &d->vol, "FAT32", dev->name, 0)) return -1;
    dev->flags |= BLK_F_MOUNTED;                        /* raw user-mode writes to it are refused (sysblk.c) */
    kprintf("K64 disk: %c: = %s, FAT32 \"%s\" id %x, %u clusters of %u bytes, %u free, %u FAT page(s), %u sector reads, %s\n",
            d->vol.letter, dev->name, d->fat.label, d->fat.volume_id, d->fat.cluster_count, d->fat.bytes_per_cluster,
            d->fat.free_clusters, d->fat.fat_npages, d->fat.sector_reads, d->fat.write ? "read/write" : "read-only");
    return 0;
}

static int try_mount(blk_dev_t *dev, int writable) { return mount_volume(&dvol, dev, writable); }

/* A FAT32 volume on a removable device. Returns a handle for disk_unmount_removable and the letter, or 0. */
void *disk_mount_removable(blk_dev_t *dev, int writable, char *letter)
{
    disk_vol_t *d = kzalloc(sizeof *d);
    if (!d) return 0;
    d->removable = 1;
    if (mount_volume(d, dev, writable)) {
        while (d->pages) { struct disk_page *p = d->pages; d->pages = p->next; pmm_free(p->pa); kfree(p); }
        kfree(d);
        return 0;
    }
    *letter = d->vol.letter;
    return d;
}

/* The medium is gone (or about to be given up): no further access, the letter is free again. */
void disk_unmount_removable(void *handle)
{
    disk_vol_t *d = handle;
    mutex_lock(&d->lock);                       /* an operation in progress fails or finishes first */
    d->dead = 1;
    while (d->pages) { struct disk_page *p = d->pages; d->pages = p->next; pmm_free(p->pa); kfree(p); }
    mutex_unlock(&d->lock);
    kprintf("K64 disk: %c: removed (%s)\n", d->vol.letter, d->dev->name);
    vfs_unmount(d->vol.letter);
    d->dev->flags &= ~(uint32_t)BLK_F_MOUNTED;
}

void disk_init(void)
{
    blk_dev_t *d, *whole = 0;
    uint8_t *sector;
    int mounted = -1;
    const int ahci = ahci_blk_init();
    const int nvme = nvme_blk_init(), sd = sdhci_blk_init();   /* storage track: nvme.c, sdhci.c */
    if (ahci && nvme <= 0 && sd <= 0) return;
    for (d = blk_first(); d; d = d->next)
        if (!(d->flags & BLK_F_PARTITION)) { whole = d; break; }
    if (!whole) return;
    sector = kmalloc(whole->sector_size);
    KASSERT(sector);
    if (blk_read(whole, 0, 1, sector) == 0) {
        const uint32_t crc = k64_crc32(sector, whole->sector_size);
        kprintf("K64 disk: %s sector 0 crc32 %x, bytes 510..511 %x %x\n", whole->name, crc, sector[510], sector[511]);
        shz_evidence(13, (whole->sectors << 32) | crc);
    }
    kfree(sector);
    for (d = blk_first(); d; d = d->next)
        if (!(d->flags & BLK_F_PARTITION)) {
            const int n = blk_scan_partitions(d);
            kprintf("K64 disk: %s: %d partition(s)\n", d->name, n);
        }
    /* Formatting a mounted target would let its old FAT/journal flush corrupt
     * the new installation later. The interactive installer operates on raw
     * disks; defer file-system mounting to the installed system's next boot. */
    if (k64_cmdline_has("shz.setup=interactive")) {
        kprintf("K64 disk: interactive installer profile; file systems are not mounted\n");
        return;
    }
    /* D: goes to a data volume when there is one. An EFI system or vendor partition is still
     * readable as D: otherwise, but never written (disk_policy.h). */
    for (d = blk_first(); d && mounted; d = d->next)
        if ((d->flags & BLK_F_PARTITION) && shz_fat_writable(1, d->mbr_type, d->type_guid))
            mounted = try_mount(d, 1);
    for (d = blk_first(); d && mounted; d = d->next)   /* superfloppy: the whole device holds the volume */
        if (!(d->flags & BLK_F_PARTITION))
            mounted = try_mount(d, 1);
    for (d = blk_first(); d && mounted; d = d->next)
        if ((d->flags & BLK_F_PARTITION) && !shz_fat_writable(1, d->mbr_type, d->type_guid))
            mounted = try_mount(d, 0);
    {   /* ShizukuFS (ext4 format) volumes on the other partitions: next free drive letters (sfs_mount.c) */
        extern int sfs_probe_all(blk_dev_t *skip);
        sfs_probe_all(mounted ? 0 : dvol.dev);
    }
    if (mounted) { kprintf("K64 disk: no FAT32 volume found\n"); return; }
    fs_populate(&dvol.root);
    {
        fsnode_t *c;
        uint32_t n = 0;
        for (c = dvol.root.child; c; c = c->sibling) ++n;
        shz_evidence(14, ((uint64_t)n << 32) | dvol.fat.volume_id);
    }
}

/* Volume properties for NtQueryVolumeInformationFile (sysk32.c). Returns 0 when `n` lives on a disk volume. */
int disk_volume_info(const fsnode_t *n, uint32_t *serial, char label[12], uint64_t *total_clusters, uint64_t *free_clusters,
                     uint32_t *sectors_per_cluster, int *writable)
{
    disk_vol_t *d;
    /* FSB_DISK is shared by FAT32 and ShizukuFS; their private layouts differ. */
    if (!n || n->backing != FSB_DISK || !n->vol || n->vol->volume_info != fat_volume_info) return -1;
    d = n->vol->priv;
    if (vol_enter(d)) return -1;
    *serial = d->fat.volume_id;
    memcpy(label, d->fat.label, 12);
    label[11] = 0;
    *total_clusters = d->fat.cluster_count;
    *free_clusters = d->fat.free_clusters;
    *sectors_per_cluster = d->fat.spc;
    *writable = n->vol->write && d->fat.write && !d->fat.recovery_required;
    mutex_unlock(&d->lock);
    return 0;
}

static int fat_volume_info(fsvol_t *fv, fs_volume_info_t *out)
{
    unsigned i, used = 0;
    disk_vol_t *d;
    if (!fv || fv->volume_info != fat_volume_info || !out) return -1;
    d = fv->priv;
    if (vol_enter(d)) return -1;
    memset(out, 0, sizeof *out);
    out->removable = d->removable;
    out->serial = d->fat.volume_id;
    /* Preserve the earlier byte-to-UTF16 FAT label mapping through the shared
     * UTF-8 contract; this does not claim an OEM code-page conversion. */
    for (i = 0; i < 11 && d->fat.label[i]; ++i) {
        const unsigned c = (uint8_t)d->fat.label[i];
        if (c >= 0x80) {
            out->label[used++] = (char)(0xc0u | (c >> 6));
            out->label[used++] = (char)(0x80u | (c & 0x3fu));
        } else out->label[used++] = (char)c;
    }
    memcpy(out->filesystem, "FAT32", 6);
    out->total_units = d->fat.cluster_count;
    out->free_units = d->fat.free_clusters;
    out->sectors_per_unit = d->fat.spc;
    out->bytes_per_sector = FAT32_SECTOR;
    out->attributes = 0x2u | 0x4u;       /* case-preserved names, Unicode on disk */
    out->writable = fv->write && d->fat.write && !d->fat.recovery_required;
    mutex_unlock(&d->lock);
    return 0;
}
