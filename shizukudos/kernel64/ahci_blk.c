/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 AHCI driver: the original AHCI core (drivers/ahci_native/ahci.c, linked as is into the
 * SHZ_STANDALONE kernel only), one block device per SATA disk ("ahci0", "ahci1", ... in controller then port order)
 * in the generic registry (blk.h), for every AHCI controller on any PCI bus.
 * STANDALONE PROFILE ONLY: under the Supervisor no disk is passed through and port I/O is trapped, so
 * ahci_blk_init() reports "no device" there. QEMU fixture: -device ahci + ide-hd (ICH9 8086:2922, class 010601).
 *
 * ahci_native's contract: callbacks return nonzero on success; the core polls PxCI/PxTFD with now_us() as its
 * deadline clock (the TSC here, so it also works with interrupts masked) and never touches memory outside the one DMA
 * block it was given. Each disk has its own core instance, DMA block and lock. Commands carry up to 64 KiB (a
 * contiguous 68 KiB block per disk); if that block cannot be had, the disk runs with the 4 KiB one (2 KiB commands).
 * Intel controllers in RAID mode are driven as AHCI (the disks, not the firmware's volumes). A disk carrying Intel
 * RAID (IMSM) metadata is registered read-only: writing to one member would corrupt the array. VMD, and NVMe drives
 * remapped behind a RAID-mode controller, are not supported and are reported in the log.
 * Errors: the core closes a port after any failed command. The next request reopens it (checked against the disk's
 * serial number and size); a failed read or write is retried once that way, a failed flush is only reported. After
 * AHCI_REOPEN_LIMIT reopen attempts in a row have failed the disk is left alone.
 * Disks are opened with allow_write=1: blk_write() issues bounded WRITE DMA EXT and blk_flush() FLUSH CACHE EXT when
 * IDENTIFY advertises it (QEMU's disks do); without that command blk_flush() has nothing to issue and returns success
 * (the legacy FLUSH CACHE is not used). Optical drives and port multipliers are skipped.
 */
#include "blk.h"
#include "pci.h"
#ifdef SHZ_STANDALONE
#include "../../drivers/ahci_native/ahci.h"
#include "../../drivers/ahci_native/ahci_clock.h"

#define AHCI_MAX_CTRL 4
#define AHCI_MAX_DISKS 16
#define AHCI_REOPEN_LIMIT 3
/* A disk in standby has to spin up first and a drive retrying a weak sector can take many seconds: the core's
 * maximum, as Linux uses for disks. */
#define AHCI_COMMAND_TIMEOUT_US 30000000u

typedef struct {
    volatile uint32_t *abar;
    uint32_t abar_bytes;
    pci_dev_t pci;
    struct ahci_config cfg;
} ahci_hba_t;

typedef struct {
    struct ahci_device disk;
    ahci_hba_t *hba;
    uint64_t dma_pa;
    unsigned dma_pages;
    kmutex_t lock;                                  /* one command at a time: the core is not reentrant */
    unsigned port;
    unsigned reopen_failures;                       /* in a row; AHCI_REOPEN_LIMIT ends the attempts */
    blk_dev_t dev;
} ahci_disk_t;

static ahci_hba_t hbas[AHCI_MAX_CTRL];
static ahci_disk_t disks[AHCI_MAX_DISKS];
static unsigned nhba, ndisk;
static uint64_t tsc_per_ms;

static int mmio_read(void *ctx, uint32_t off, uint32_t *v)
{
    const ahci_hba_t *h = ((ahci_disk_t *)ctx)->hba;
    if ((off & 3) || off > h->abar_bytes - 4 || !v) return 0;
    *v = h->abar[off / 4];
    return 1;
}
static int mmio_write(void *ctx, uint32_t off, uint32_t v)
{
    const ahci_hba_t *h = ((ahci_disk_t *)ctx)->hba;
    if ((off & 3) || off > h->abar_bytes - 4) return 0;
    h->abar[off / 4] = v;
    return 1;
}
static void free_dma(ahci_disk_t *a)
{
    if (a->dma_pages == 1) pmm_free(a->dma_pa);
    else pmm_free_contig(a->dma_pa, a->dma_pages);
    a->dma_pa = 0;
    a->dma_pages = 0;
}
static int dma_allocate(void *ctx, size_t bytes, size_t align, uint64_t max_bus, struct ahci_dma *b)
{
    ahci_disk_t *a = ctx;
    unsigned pages;
    if (!b || a->dma_pa || !bytes || bytes > ahci_dma_bytes(AHCI_LARGE_MAX_SECTORS) || !align || (align & (align - 1)) ||
        align > PAGE_SIZE)
        return 0;
    pages = (unsigned)((bytes + PAGE_SIZE - 1) / PAGE_SIZE);
    /* zeroed, 4 KiB aligned, physical == bus (no IOMMU programmed) */
    a->dma_pa = pages == 1 ? pmm_alloc() : pmm_alloc_contig(pages);
    if (!a->dma_pa) return 0;
    a->dma_pages = pages;
    if (a->dma_pa + bytes - 1 > max_bus) { free_dma(a); return 0; }
    b->cpu = (void *)p2v(a->dma_pa);
    b->bus = a->dma_pa;
    b->bytes = bytes;
    return 1;
}
static void dma_release(void *ctx, struct ahci_dma *b)
{
    ahci_disk_t *a = ctx;
    if (b && a->dma_pa && b->bus == a->dma_pa) free_dma(a);
}
static int dma_sync(void *ctx, const struct ahci_dma *b, size_t off, size_t bytes, int to_device)
{
    const ahci_disk_t *a = ctx;
    (void)to_device;
    const size_t arena = (size_t)a->dma_pages * PAGE_SIZE;
    if (!b || !a->dma_pa || off > arena || bytes > arena - off) return 0;
    __asm__ volatile("mfence" ::: "memory");        /* coherent DMA under QEMU: ordering only */
    return 1;
}
static uint64_t tsc_now_us(void *ctx)
{
    uint32_t lo, hi;
    (void)ctx;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ahci_ticks_to_us(((uint64_t)hi << 32) | lo, tsc_per_ms);
}
static void relax(void *ctx) { (void)ctx; __asm__ volatile("pause" ::: "memory"); }

static void log_failure(const ahci_disk_t *a, const char *what, uint64_t lba, unsigned count, int rc)
{
    const struct ahci_device *d = &a->disk;
    kprintf("K64 ahci: %s: %s lba %llu count %u failed (%d) is=%x tfd=%x serr=%x deadline_reason=%u elapsed_us=%llu "
            "polls=%u limit_us=%u\n", a->dev.name, what, lba, count, rc, d->last_is, d->last_tfd, d->last_serr,
            d->last_wait_reason, d->last_wait_elapsed_us, d->last_wait_polls, d->timeout_us);
}

static struct ahci_ops disk_ops(ahci_disk_t *a);

static int open_disk(ahci_disk_t *a)
{
    struct ahci_config cfg = a->hba->cfg;
    struct ahci_ops ops = disk_ops(a);
    int rc;
    cfg.port = a->port;
    cfg.max_sectors = AHCI_LARGE_MAX_SECTORS;
    rc = ahci_open_port(&a->disk, &ops, &cfg);
    if (rc == AHCI_NO_MEMORY) {                     /* no contiguous block: the single page */
        cfg.max_sectors = 0;
        rc = ahci_open_port(&a->disk, &ops, &cfg);
    }
    return rc;
}

/* Called with the lock held: AHCI_OK when the port is usable, reopening it if an earlier error closed it. A port the
 * core could not quiesce (AHCI_RETAINED) is never touched again. */
static int usable(ahci_disk_t *a)
{
    int rc;
    if (a->disk.state == AHCI_READY) return AHCI_OK;
    if (a->disk.state == AHCI_RETAINED || a->reopen_failures >= AHCI_REOPEN_LIMIT) return AHCI_NO_DEVICE;
    rc = open_disk(a);
    if (rc == AHCI_OK && (a->disk.identity.sectors != a->dev.sectors ||
                          memcmp(a->disk.identity.serial, a->dev.serial, sizeof a->dev.serial))) {
        ahci_close(&a->disk);                       /* a different disk is in the bay now */
        rc = AHCI_NO_DEVICE;
    }
    if (rc != AHCI_OK) {
        ++a->reopen_failures;
        kprintf("K64 ahci: %s: port %u cannot be reopened (%d), attempt %u of %u\n", a->dev.name, a->port, rc,
                a->reopen_failures, AHCI_REOPEN_LIMIT);
        return rc;
    }
    a->reopen_failures = 0;
    kprintf("K64 ahci: %s: port %u reopened after an error\n", a->dev.name, a->port);
    return AHCI_OK;
}

static int ahci_rw(ahci_disk_t *a, int write, uint64_t lba, unsigned count, uint8_t *b)
{
    int rc = AHCI_OK, retried = 0;
    mutex_lock(&a->lock);
    while (count) {
        unsigned n;
        if ((rc = usable(a)) != AHCI_OK) break;
        n = count < a->disk.max_sectors ? count : a->disk.max_sectors;
        rc = write ? ahci_write_sectors(&a->disk, lba, n, b, (size_t)n * AHCI_SECTOR_BYTES)
                   : ahci_read_sectors(&a->disk, lba, n, b, (size_t)n * AHCI_SECTOR_BYTES);
        if (rc != AHCI_OK) {
            log_failure(a, write ? "write" : "read", lba, n, rc);
            /* the core closed the port: the same command once more (same data to the same LBA) */
            if (a->disk.state != AHCI_READY && !retried++) continue;
            break;
        }
        lba += n;
        b += (size_t)n * AHCI_SECTOR_BYTES;
        count -= n;
    }
    mutex_unlock(&a->lock);
    return rc == AHCI_OK ? 0 : -1;
}
static int ahci_read(blk_dev_t *d, uint64_t lba, unsigned count, void *buf) { return ahci_rw(d->priv, 0, lba, count, buf); }
static int ahci_write(blk_dev_t *d, uint64_t lba, unsigned count, const void *buf)
{ return ahci_rw(d->priv, 1, lba, count, (uint8_t *)(uintptr_t)buf); }

static uint32_t flushes;
static int ahci_flush_dev(blk_dev_t *d)
{
    ahci_disk_t *a = d->priv;
    int rc;
    mutex_lock(&a->lock);
    rc = usable(a);
    if (rc == AHCI_OK && (a->disk.identity.features & AHCI_FEATURE_FLUSH_EXT)) {
        rc = ahci_flush(&a->disk);
        if (rc != AHCI_OK) log_failure(a, "FLUSH CACHE EXT", 0, 0, rc);  /* not retried: cached data may be gone */
        else ++flushes;
    }
    mutex_unlock(&a->lock);
    return rc == AHCI_OK ? 0 : -1;
}
uint32_t ahci_blk_flushes(void) { return flushes; }

/* 1: the disk must not be written. */
static int raid_member(ahci_disk_t *a)
{
    static uint8_t sector[512];                     /* disk_init() only: one thread */
    if (a->disk.identity.sectors < 3) return 0;
    if (ahci_rw(a, 0, a->disk.identity.sectors - 2, 1, sector)) {
        kprintf("K64 ahci: %s: cannot read the RAID metadata sector, registered read-only\n", a->dev.name);
        return 1;
    }
    if (!ahci_is_imsm_anchor(sector)) return 0;
    kprintf("K64 ahci: %s: Intel RAID (IMSM) member disk, registered read-only; arrays are not assembled\n",
            a->dev.name);
    return 1;
}

/* Opens port `port` of `h` as the next disk and registers it. */
static void add_disk(ahci_hba_t *h, unsigned port)
{
    ahci_disk_t *a = &disks[ndisk];
    int rc;
    memset(a, 0, sizeof *a);
    a->hba = h;
    a->port = port;
    mutex_init(&a->lock);
    rc = open_disk(a);
    if (rc != AHCI_OK) {
        kprintf("K64 ahci: %x:%x.%x port %u: %s (%d) is=%x tfd=%x serr=%x\n", h->pci.bus, h->pci.dev, h->pci.fn, port,
                rc == AHCI_UNSUPPORTED ? "not a usable disk (optical drive, port multiplier or 4 KiB sectors)"
                                       : "cannot open",
                rc, a->disk.last_is, a->disk.last_tfd, a->disk.last_serr);
        return;
    }
    memcpy(a->dev.name, "ahci", 4);
    if (ndisk >= 10) { a->dev.name[4] = (char)('0' + ndisk / 10); a->dev.name[5] = (char)('0' + ndisk % 10); }
    else a->dev.name[4] = (char)('0' + ndisk);
    kprintf("K64 ahci: %x:%x.%x %x:%x port %u: \"%s\" %llu sectors (%llu MiB), flush-ext %u, write cache %u\n",
            h->pci.bus, h->pci.dev, h->pci.fn, h->pci.vendor, h->pci.device, port, a->disk.identity.model,
            a->disk.identity.sectors, a->disk.identity.sectors / 2048,
            (a->disk.identity.features & AHCI_FEATURE_FLUSH_EXT) != 0,
            (a->disk.identity.features & AHCI_FEATURE_WRITE_CACHE) != 0);
    a->dev.sector_size = 512;
    a->dev.sectors = a->disk.identity.sectors;
    a->dev.read = ahci_read;
    a->dev.write = ahci_write;
    a->dev.flush = ahci_flush_dev;
    a->dev.priv = a;
    a->dev.storage.version = SHZ_STORAGE_VERSION; a->dev.storage.size = sizeof a->dev.storage;
    a->dev.storage.transport = SHZ_STORAGE_SATA; a->dev.storage.bus = h->pci.bus;
    a->dev.storage.device = h->pci.dev; a->dev.storage.function = h->pci.fn;
    a->dev.storage.unit = port; a->dev.storage.multiplier = 0xffff;
    a->dev.storage.sectors = a->dev.sectors; a->dev.storage.block_size = a->dev.sector_size;
    memcpy(a->dev.model, a->disk.identity.model, sizeof a->dev.model);
    memcpy(a->dev.serial, a->disk.identity.serial, sizeof a->dev.serial);
    a->dev.flags = (a->disk.identity.features & AHCI_FEATURE_FLUSH_EXT) ? BLK_F_FLUSH : 0;
    a->dev.driver = "ahci";                         /* storage-track metadata (blk.h extensions) */
    a->dev.irq_mode = "poll";
    a->dev.queue_depth = 1;
    a->dev.max_sectors = a->disk.max_sectors;
    if (raid_member(a)) { a->dev.write = 0; a->dev.flags |= BLK_F_READONLY; }
    if (blk_register(&a->dev)) { ahci_close(&a->disk); return; }
    ++ndisk;
}

static struct ahci_ops disk_ops(ahci_disk_t *a)
{
    const struct ahci_ops ops = { a, mmio_read, mmio_write, dma_allocate, dma_release, dma_sync, tsc_now_us, relax };
    return ops;
}

/* Takes one controller over and opens every port with a link. */
static void add_controller(const pci_dev_t *d, int kind)
{
    ahci_hba_t *h = &hbas[nhba];
    ahci_disk_t probe;                              /* register access for the takeover: owns no memory */
    struct ahci_ops ops;
    uint64_t bar, size;
    uint32_t linked = 0;
    unsigned port, first = ndisk;
    int is_io, rc;
    bar = pci_bar(d, 5, &size, &is_io);
    if (!bar || is_io || size < 0x180 || size > (1u << 20)) {
        kprintf("K64 ahci: %x:%x.%x: BAR5 unusable (%llx, %llu)\n", d->bus, d->dev, d->fn, bar, size);
        return;
    }
    pci_enable(d, 0, 1, 1);
    memset(h, 0, sizeof *h);
    h->pci = *d;
    h->abar = mmio_map(bar, size);
    if (!h->abar) { kprintf("K64 ahci: %x:%x.%x: cannot map ABAR\n", d->bus, d->dev, d->fn); return; }
    h->abar_bytes = (uint32_t)size;
    h->cfg.pci_class = kind == AHCI_PCI_INTEL_RAID ? 0x010400 : 0x010601;
    h->cfg.pci_command = pci_cfg_read32(d, 4) & 0xffff;
    h->cfg.abar_bytes = h->abar_bytes;
    h->cfg.port = AHCI_AUTO_PORT;
    h->cfg.command_timeout_us = AHCI_COMMAND_TIMEOUT_US;
    h->cfg.exclusive = 1;
    h->cfg.allow_write = 1;
    memset(&probe, 0, sizeof probe);
    probe.hba = h;
    ops = disk_ops(&probe);
    rc = ahci_takeover(&probe.disk, &ops, &h->cfg, &linked);
    if (rc != AHCI_OK) {
        kprintf("K64 ahci: %x:%x.%x: takeover failed (%d)\n", d->bus, d->dev, d->fn, rc);
        return;
    }
    ++nhba;
    kprintf("K64 ahci: %x:%x.%x %x:%x abar %llx%s, ports implemented %x, with a link %x\n", d->bus, d->dev, d->fn,
            d->vendor, d->device, bar, kind == AHCI_PCI_INTEL_RAID ? " (Intel RAID mode)" : "", probe.disk.ports, linked);
    /* RST remapping: NVMe drives hidden inside this function's BAR5 (vendor capability register 0xa4, bit 0) */
    if (kind == AHCI_PCI_INTEL_RAID && h->abar_bytes >= 0x80000 && (h->abar[0xa4 / 4] & 1))
        kprintf("K64 ahci: %x:%x.%x: NVMe drives are remapped behind this controller and are not reachable; set the "
                "SATA mode to AHCI in the firmware setup\n", d->bus, d->dev, d->fn);
    for (port = 0; port < 32 && ndisk < AHCI_MAX_DISKS; ++port)
        if (linked & (1u << port)) add_disk(h, port);
    if (ndisk != first) pci_claim(d, "ahci_blk (AHCI SATA)");
}

int ahci_blk_init(void)
{
    pci_dev_t d;
    unsigned cursor = 0, seen = 0;
    tsc_per_ms = blk_tsc_per_ms();                 /* existing PIT measurement also works with interrupts off */
    while (nhba < AHCI_MAX_CTRL && !pci_next(&cursor, &d)) {
        const uint32_t class_code = (uint32_t)d.class_code << 16 | (uint32_t)d.subclass << 8 | d.prog_if;
        const int kind = ahci_pci_kind(class_code, d.vendor,
                                       d.class_code == 1 && d.subclass == 4 ? pci_cfg_read32(&d, 0x20) : 0);
        if (kind == AHCI_PCI_INTEL_VMD)
            kprintf("K64 ahci: %x:%x.%x %x:%x: Intel VMD is not supported, drives behind it are not reachable; "
                    "disable VMD in the firmware setup\n", d.bus, d.dev, d.fn, d.vendor, d.device);
        if (kind != AHCI_PCI_AHCI && kind != AHCI_PCI_INTEL_RAID) continue;
        ++seen;
        add_controller(&d, kind);
    }
    if (!seen) kprintf("K64 ahci: no AHCI controller (class 010601, or Intel 010400)\n");
    return ndisk ? 0 : -1;
}
#else
int ahci_blk_init(void) { return -1; }              /* Supervisor profile: no passed-through disk */
uint32_t ahci_blk_flushes(void) { return 0; }
#endif
