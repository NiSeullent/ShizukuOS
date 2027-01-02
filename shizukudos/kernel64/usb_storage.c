/* SPDX-License-Identifier: GPL-2.0-only
 * USB sticks, disks and card readers: Bulk-Only mass storage (drivers/xhci_usb/usb_msc.c) as removable block devices
 * "usb0".."usb3" whose FAT32 volumes get the next free drive letters.
 *
 * Threads. The xHCI host belongs to the USB thread, so every SCSI command runs there: a block request from any other
 * thread is put into the unit's mailbox, the USB thread is woken, carries it out and posts the answer. The USB thread
 * takes no file system or block layer lock (a caller of blk_read holds one while it waits). Registering, partition
 * scanning, mounting and unmounting therefore run on a second thread, "usbdisk".
 *
 * Removal. FAT is written through; the periodic writeback flushes the device's own cache within seconds. Pulling a
 * stick during a copy loses that copy, as on any system without "safely remove".
 *
 * Limits: LUN 0 only (one slot of a multi-slot card reader), FAT32 only, 512-byte sectors for mounting, and no
 * endpoint state reset after a protocol reset (real devices that need it stay unusable until replugged). */
#ifdef SHZ_STANDALONE            /* the Supervisor profile passes no USB controller through */
#include "k64.h"
#include "blk.h"
#include "vfs_mounts.h"
#include "disk_policy.h"
#include "usb_storage.h"
#include "../../drivers/xhci_usb/usb_msc.h"

#define UNITS 4u
#define VOLUMES 4u
#define BOUNCE 65536u
#define COMMAND_TIMEOUT_US 10000000u
#define PROBE_MS 200u                   /* between tries while a new device gets ready */
#define MEDIA_MS 2000u                  /* between "is the medium still there?" while idle */
#define PROBE_LIMIT 100u                /* a device that has a medium and never gets ready is given up after 20 s */

enum { U_FREE, U_PROBING, U_READY, U_FAILED, U_GONE };      /* owned by the USB thread; U_GONE -> FREE by usbdisk */
enum { OP_READ, OP_WRITE, OP_FLUSH };

struct unit {
    /* USB thread */
    struct xhcih_function *fn;          /* NULL: unplugged */
    struct shzmsc msc;
    uint8_t in, out, interface, inquired;
    unsigned probes;
    uint64_t next_ms;
    /* shared */
    volatile int state;
    volatile int mount_wanted;          /* a new medium is ready for usbdisk */
    volatile int unmount_wanted;        /* the medium went away */
    volatile int ctl_wanted;            /* BLK_CTL_EJECT or BLK_CTL_MOUNT asked for by a program */
    int ctl_result;
    volatile int pending;               /* a request waits in the mailbox */
    int op, result;
    uint64_t lba;
    uint32_t count;
    void *buffer;
    ksem_t done;
    kmutex_t request_lock;
    /* usbdisk thread */
    blk_dev_t dev;
    uint8_t registered;
    void *volume[VOLUMES];
    uint32_t volumes;
};

static struct unit units[UNITS];
static ksem_t usb_wake, disk_wake, ctl_done;
static kmutex_t ctl_lock;                /* one eject or mount at a time */
static int started, initialised;

static uint64_t now_ms(void) { return shz_time_ns() / 1000000u; }

void k64_ums_init(void)
{
    unsigned i;
    if (initialised) return;
    sem_init(&usb_wake, 0);
    sem_init(&disk_wake, 0);
    sem_init(&ctl_done, 0);
    mutex_init(&ctl_lock);
    for (i = 0; i < UNITS; ++i) { sem_init(&units[i].done, 0); mutex_init(&units[i].request_lock); }
    initialised = 1;
}

void k64_ums_idle(uint32_t ms) { (void)sem_wait_timeout(&usb_wake, ms); }

/* ---------------------------------------------------------------- block operations (any thread but the USB thread) */
static int request(struct unit *u, int op, uint64_t lba, uint32_t count, void *buffer)
{
    int result = -1;
    mutex_lock(&u->request_lock);
    if (u->state == U_READY) {
        u->op = op; u->lba = lba; u->count = count; u->buffer = buffer;
        __atomic_store_n(&u->pending, 1, __ATOMIC_RELEASE);
        sem_post(&usb_wake);
        sem_wait(&u->done);             /* k64_ums_service answers every mailbox, also after an unplug */
        result = u->result;
    }
    mutex_unlock(&u->request_lock);
    return result;
}

static int transfer(blk_dev_t *d, int op, uint64_t lba, unsigned count, void *buffer)
{
    struct unit *u = d->priv;
    const uint32_t most = BOUNCE / d->sector_size;
    uint8_t *at = buffer;
    while (count) {
        const uint32_t n = count > most ? most : count;
        if (request(u, op, lba, n, at)) return -1;
        lba += n; count -= n; at += (size_t)n * d->sector_size;
    }
    return 0;
}
static int ums_read(blk_dev_t *d, uint64_t lba, unsigned count, void *buf) { return transfer(d, OP_READ, lba, count, buf); }
static int ums_write(blk_dev_t *d, uint64_t lba, unsigned count, const void *buf)
{ return transfer(d, OP_WRITE, lba, count, (void *)buf); }
static int ums_flush(blk_dev_t *d) { return request(d->priv, OP_FLUSH, 0, 0, 0); }

/* ---------------------------------------------------------------- USB thread */
static int bulk(void *context, int in, void *data, uint32_t length, uint32_t *actual)
{
    struct unit *u = context;
    if (!u->fn) return -1;
    return xhcih_fn_bulk(u->fn, in ? u->in : u->out, data, length, actual, COMMAND_TIMEOUT_US);
}
static void recover(void *context)
{
    struct unit *u = context;
    if (!u->fn) return;
    (void)xhcih_fn_control(u->fn, 0x21, 0xff, 0, u->interface, 0, 0, 0);        /* Bulk-Only Mass Storage Reset */
    (void)xhcih_fn_control(u->fn, 0x02, 1, 0, u->in, 0, 0, 0);                  /* CLEAR_FEATURE(ENDPOINT_HALT) */
    (void)xhcih_fn_control(u->fn, 0x02, 1, 0, u->out, 0, 0, 0);
}

static void wake_disk(volatile int *flag)
{
    __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
    sem_post(&disk_wake);
}

/* The medium (or the device) is gone. No request is carried out until usbdisk has taken its volumes down, so nothing
 * meant for the old medium can reach a new one. */
static void withdraw(struct unit *u, int next_state)
{
    u->state = next_state;
    wake_disk(&u->unmount_wanted);
}

static void probe(struct unit *u)
{
    int r;
    if (now_ms() < u->next_ms) return;
    u->next_ms = now_ms() + PROBE_MS;
    if (!u->inquired) {
        r = shzmsc_inquiry(&u->msc);
        if (r != SHZMSC_OK) goto again;
        if (u->msc.type != 0x00 && u->msc.type != 0x0e) {       /* direct access only: no optical drives */
            kprintf("K64 usb-storage: device type %u is not a disk\n", u->msc.type);
            u->state = U_FAILED;
            return;
        }
        u->inquired = 1;
    }
    r = shzmsc_ready(&u->msc);
    if (r != SHZMSC_OK) {
        if (shzmsc_no_medium(&u->msc)) { u->probes = 0; u->next_ms = now_ms() + MEDIA_MS; return; }
        goto again;
    }
    if (shzmsc_capacity(&u->msc) != SHZMSC_OK) goto again;
    shzmsc_write_protect(&u->msc);
    u->probes = 0;
    u->next_ms = now_ms() + MEDIA_MS;
    u->state = U_READY;
    wake_disk(&u->mount_wanted);
    return;
again:
    if (++u->probes >= PROBE_LIMIT) {
        kprintf("K64 usb-storage: device does not get ready (sense %x/%x/%x), given up\n", u->msc.sense_key,
                u->msc.asc, u->msc.ascq);
        u->state = U_FAILED;
    }
}

static void execute(struct unit *u)
{
    int r = SHZMSC_INVALID;
    if (u->state == U_READY && u->fn) {
        r = u->op == OP_READ ? shzmsc_read(&u->msc, u->lba, u->count, u->buffer)
          : u->op == OP_WRITE ? shzmsc_write(&u->msc, u->lba, u->count, u->buffer)
          : shzmsc_flush(&u->msc);
        if (r == SHZMSC_CHANGED || (r == SHZMSC_CHECK && shzmsc_no_medium(&u->msc))) withdraw(u, U_PROBING);
        else if (r != SHZMSC_OK)
            kprintf("K64 usb-storage: %s of %u block(s) at %llu failed (%d, sense %x/%x/%x)\n",
                    u->op == OP_READ ? "read" : u->op == OP_WRITE ? "write" : "flush", u->count, u->lba, r,
                    u->msc.sense_key, u->msc.asc, u->msc.ascq);
    }
    u->result = r == SHZMSC_OK ? 0 : -1;
    u->pending = 0;
    sem_post(&u->done);
}

void k64_ums_service(void)
{
    unsigned i;
    for (i = 0; i < UNITS; ++i) {
        struct unit *u = &units[i];
        if (__atomic_load_n(&u->pending, __ATOMIC_ACQUIRE)) execute(u);
        if (!u->fn) continue;
        if (u->state == U_PROBING && !u->unmount_wanted) probe(u);
        else if (u->state == U_READY && now_ms() >= u->next_ms && !u->pending) {
            /* a card pulled from a reader does not unplug anything */
            const int r = shzmsc_ready(&u->msc);
            u->next_ms = now_ms() + MEDIA_MS;
            if (r == SHZMSC_CHANGED || (r == SHZMSC_CHECK && shzmsc_no_medium(&u->msc))) withdraw(u, U_PROBING);
        }
    }
}

/* ---------------------------------------------------------------- eject and mount, asked for by a program */
int k64_ums_control(blk_dev_t *whole, unsigned op)
{
    struct unit *u;
    int result;
    if (!whole || whole->read != ums_read) return -2;
    u = whole->priv;
    mutex_lock(&ctl_lock);
    u->ctl_result = -1;
    __atomic_store_n(&u->ctl_wanted, (int)op, __ATOMIC_RELEASE);
    sem_post(&disk_wake);
    sem_wait(&ctl_done);                        /* usbdisk answers every request; its USB requests time out */
    result = u->ctl_result;
    mutex_unlock(&ctl_lock);
    return result;
}

/* ---------------------------------------------------------------- usbdisk thread */
static void unmount_unit(struct unit *u)
{
    while (u->volumes) disk_unmount_removable(u->volume[--u->volumes]);
}

static void mount_on(struct unit *u, blk_dev_t *d, int writable)
{
    char letter;
    void *v;
    if (u->volumes >= VOLUMES) return;
    v = disk_mount_removable(d, writable, &letter);
    if (v) u->volume[u->volumes++] = v;
}

static void mount_unit(struct unit *u)
{
    blk_dev_t *d = &u->dev, *p;
    const uint32_t size = u->msc.block_size;
    d->sector_size = size;
    d->sectors = u->msc.blocks;
    d->flags = BLK_F_REMOVABLE | BLK_F_FLUSH | (u->msc.write_protected ? BLK_F_READONLY : 0);
    d->max_sectors = BOUNCE / size;
    memcpy(d->model, u->msc.model, sizeof u->msc.model);
    if (!u->registered) {
        d->name[0] = 'u'; d->name[1] = 's'; d->name[2] = 'b'; d->name[3] = (char)('0' + (u - units)); d->name[4] = 0;
        d->priv = u;
        d->read = ums_read; d->write = ums_write; d->flush = ums_flush;
        d->driver = "usb-storage";
        d->irq_mode = "poll";
        d->queue_depth = 1;
        if (blk_register(d)) { kprintf("K64 usb-storage: %s: not registered\n", d->name); return; }
        u->registered = 1;
    } else if (blk_media_change(d)) {
        kprintf("K64 usb-storage: %s: new medium refused\n", d->name);
        return;
    }
    kprintf("K64 usb-storage: %s: \"%s\", %llu blocks of %u bytes%s\n", d->name, d->model, d->sectors, size,
            d->flags & BLK_F_READONLY ? ", write protected" : "");
    if (blk_scan_partitions(d) < 0) { kprintf("K64 usb-storage: %s: cannot read the partition table\n", d->name); return; }
    if (k64_cmdline_has("shz.setup=interactive")) return;       /* as disk_init: the installer works on raw disks */
    if (d->scan_result > 0) {
        for (p = blk_first(); p; p = p->next)
            if (p->parent == d && p->sectors)
                mount_on(u, p, shz_fat_writable(1, p->mbr_type, p->type_guid));
    } else mount_on(u, d, 1);                                   /* no partition table: the whole stick is the volume */
    if (!u->volumes) kprintf("K64 usb-storage: %s: no FAT32 volume\n", d->name);
}

static void control_unit(struct unit *u, int op)
{
    int result = -1;
    if (u->state == U_READY && u->registered) {
        if (op == BLK_CTL_EJECT) {
            /* FAT is written through; the device's own cache is what still has to reach the medium. */
            const int flushed = blk_flush(&u->dev);
            unmount_unit(u);
            result = flushed ? -1 : 0;
            kprintf("K64 usb-storage: %s: ejected%s\n", u->dev.name, flushed ? ", but the cache flush failed" : "");
        } else if (op == BLK_CTL_MOUNT) {
            unmount_unit(u);
            mount_unit(u);
            result = 0;
        }
    }
    u->ctl_result = result;
    sem_post(&ctl_done);
}

static void disk_main(void *arg)
{
    unsigned i;
    (void)arg;
    for (;;) {
        sem_wait(&disk_wake);
        for (i = 0; i < UNITS; ++i) {
            struct unit *u = &units[i];
            if (__atomic_load_n(&u->unmount_wanted, __ATOMIC_ACQUIRE)) {
                unmount_unit(u);
                /* cleared only now: the USB thread does not look for a new medium while volumes are still up */
                __atomic_store_n(&u->unmount_wanted, 0, __ATOMIC_RELEASE);
                if (u->state == U_GONE) u->state = U_FREE;
            }
            if (__atomic_exchange_n(&u->mount_wanted, 0, __ATOMIC_ACQ_REL) && u->state == U_READY) {
                unmount_unit(u);
                mount_unit(u);
            }
            {
                const int op = __atomic_exchange_n(&u->ctl_wanted, 0, __ATOMIC_ACQ_REL);
                if (op) control_unit(u, op);
            }
        }
    }
}

/* ---------------------------------------------------------------- the USB class (USB thread) */
static int claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *intf)
{
    (void)context; (void)id;
    /* mass storage, SCSI transparent command set, Bulk-Only Transport (UAS devices offer it as alternate 0) */
    return intf->klass == 8 && intf->subclass == 6 && intf->protocol == 0x50;
}

static int attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                  const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    struct unit *u = 0;
    struct shzmsc_io io;
    uint8_t in = 0, out = 0;
    unsigned i;
    (void)context; (void)config; (void)length;
    for (i = 0; i < intf->endpoint_count; ++i) {
        const struct xhcih_usb_endpoint *e = &intf->endpoint[i];
        if ((e->attributes & 3u) != 2u) continue;
        if (e->address & 0x80u) in = e->address; else out = e->address;
    }
    if (!in || !out) return -1;
    for (i = 0; i < UNITS; ++i)
        if (units[i].state == U_FREE && !units[i].unmount_wanted && !units[i].pending) { u = &units[i]; break; }
    if (!u) { kprintf("K64 usb-storage: more than %u storage devices, %04x:%04x ignored\n", UNITS, id->vendor, id->product); return -1; }
    if (!started) {
        if (!thread_create("usbdisk", disk_main, 0)) return -1;
        started = 1;
    }
    u->fn = fn; u->in = in; u->out = out; u->interface = intf->number;
    u->inquired = 0; u->probes = 0;
    u->next_ms = 0;
    io.context = u; io.bulk = bulk; io.reset = recover;
    shzmsc_init(&u->msc, &io, 0);
    u->state = U_PROBING;
    xhcih_fn_set_user(fn, u);
    kprintf("K64 usb-storage: %04x:%04x attached\n", id->vendor, id->product);
    return 0;
}

static void detach(void *context, struct xhcih_function *fn)
{
    struct unit *u = xhcih_fn_user(fn);
    (void)context;
    if (!u || u->fn != fn) return;
    u->fn = 0;
    withdraw(u, U_GONE);            /* usbdisk makes the unit free again */
}

const struct xhcih_class k64_ums_class = { "usb-storage", claim, attach, 0, detach, 0, 0, 0 };
#else
typedef int k64_usb_storage_is_standalone_only;
#include "usb_storage.h"
int k64_ums_control(blk_dev_t *whole, unsigned op)
{
    (void)whole; (void)op;
    return -2;
}
#endif
