/* SPDX-License-Identifier: GPL-2.0-only
 * Two IDE channels in compatibility mode: a hard disk as primary master, an ATAPI CD-ROM as secondary master.
 * Programmed I/O only (ATA/ATAPI-6 register model, MMC packet commands as Linux and PC firmware issue them). */
#include "vmm.h"

#define S (dev.ide)

#define ST_BSY 0x80
#define ST_DRDY 0x40
#define ST_DSC 0x10
#define ST_DRQ 0x08
#define ST_ERR 0x01

static disk_t *disk_of(const ide_drive *d) { return d->atapi ? &disk_cd : &disk_hdd; }

static void raise(ide_channel *c)
{
    if (!c->nien) irq_level(c == &S.ch[0] ? 14 : 15, 0, 1);
}

static void lower(ide_channel *c) { irq_level(c == &S.ch[0] ? 14 : 15, 0, 0); }

static void signature(ide_drive *d)
{
    d->count[0] = 1; d->lba0[0] = 1;
    d->lba1[0] = d->atapi ? 0x14 : 0;
    d->lba2[0] = d->atapi ? 0xeb : 0;
    d->device = 0;
    d->error = 1;
    d->status = d->atapi ? 0 : ST_DRDY | ST_DSC;
    d->len = d->pos = d->remaining = 0;
    d->packet_phase = d->atapi_reading = d->writing = 0;
}

void ide_init(int have_disk, int have_cd)
{
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned k = 0; k < 2; ++k) {
            ide_drive *d = &S.ch[i].drive[k];
            d->present = k == 0 && (i == 0 ? have_disk : have_cd);
            d->atapi = i == 1 && k == 0;
            d->multiple = 0;
            if (d->present) signature(d);
        }
}

static void abort_command(ide_channel *c, ide_drive *d)
{
    d->error = 0x04;
    d->status = ST_DRDY | ST_ERR;
    d->len = d->remaining = 0;
    d->writing = d->packet_phase = d->atapi_reading = 0;
    raise(c);
}

static void done(ide_channel *c, ide_drive *d)
{
    d->status = ST_DRDY | ST_DSC;
    d->error = 0;
    d->len = d->remaining = 0;
    d->writing = d->packet_phase = d->atapi_reading = 0;
    raise(c);
}

/* offers `len` bytes of buf to the guest (data in) or waits for them (data out) */
static void window(ide_drive *d, uint32_t len)
{
    d->pos = 0;
    d->len = len;
    d->status = ST_DRDY | ST_DSC | ST_DRQ;
}

static void put_words(uint8_t *buf, unsigned word, uint16_t v)
{
    buf[2 * word] = (uint8_t)v;
    buf[2 * word + 1] = (uint8_t)(v >> 8);
}

static void put_string(uint8_t *buf, unsigned word, unsigned words, const char *s)
{
    for (unsigned i = 0; i < words * 2; ++i)
        buf[2 * word + (i ^ 1)] = (uint8_t)(*s ? *s++ : ' ');   /* ATA strings are byte swapped */
}

static void identify(ide_drive *d)
{
    uint8_t *b = d->buf;
    for (unsigned i = 0; i < 512; ++i) b[i] = 0;
    put_string(b, 10, 10, "SHZVM0001");
    put_string(b, 23, 4, "1.0");
    if (d->atapi) {
        put_words(b, 0, 0x85c0);                                /* ATAPI CD-ROM, removable, 12-byte packets */
        put_string(b, 27, 20, "ShizukuVM DVD-ROM");
        put_words(b, 49, 0x0200);
        put_words(b, 53, 0x0006);
        put_words(b, 64, 0x0003);
        put_words(b, 80, 0x001e);
    } else {
        const uint64_t sectors = disk_of(d)->bytes / SECTOR;
        const uint32_t lba28 = sectors > 0x0fffffffu ? 0x0fffffffu : (uint32_t)sectors;
        uint32_t cyl = (uint32_t)(sectors / (16 * 63));
        if (cyl > 16383) cyl = 16383;
        put_words(b, 0, 0x0040);
        put_words(b, 1, (uint16_t)cyl);
        put_words(b, 3, 16);
        put_words(b, 6, 63);
        put_string(b, 27, 20, "ShizukuVM HARDDISK");
        put_words(b, 47, 0x8010);                               /* READ MULTIPLE up to 16 sectors */
        put_words(b, 49, 0x0200);                               /* LBA */
        put_words(b, 53, 0x0007);
        put_words(b, 54, (uint16_t)cyl);
        put_words(b, 55, 16);
        put_words(b, 56, 63);
        put_words(b, 59, d->multiple ? (uint16_t)(0x100 | d->multiple) : 0);
        put_words(b, 60, (uint16_t)lba28);
        put_words(b, 61, (uint16_t)(lba28 >> 16));
        put_words(b, 64, 0x0003);
        put_words(b, 80, 0x007e);
        put_words(b, 83, 0x7400);                               /* LBA48, FLUSH CACHE (EXT) */
        put_words(b, 84, 0x4000);
        put_words(b, 86, 0x3400);
        put_words(b, 87, 0x4000);
        for (unsigned i = 0; i < 4; ++i) put_words(b, 100 + i, (uint16_t)(sectors >> (16 * i)));
    }
    d->remaining = 0;
    window(d, 512);
}

/* ---------------------------------------------------------------- ATA */
static uint64_t address(const ide_drive *d, int ext)
{
    if (ext)
        return (uint64_t)d->lba0[0] | (uint64_t)d->lba1[0] << 8 | (uint64_t)d->lba2[0] << 16 |
               (uint64_t)d->lba0[1] << 24 | (uint64_t)d->lba1[1] << 32 | (uint64_t)d->lba2[1] << 40;
    if (d->device & 0x40)
        return (uint64_t)d->lba0[0] | (uint64_t)d->lba1[0] << 8 | (uint64_t)d->lba2[0] << 16 |
               (uint64_t)(d->device & 0x0f) << 24;
    const uint32_t cyl = d->lba1[0] | (uint32_t)d->lba2[0] << 8;
    return (uint64_t)(cyl * 16 + (d->device & 0x0f)) * 63 + (d->lba0[0] ? d->lba0[0] - 1u : 0);
}

static void ata_next(ide_channel *c, ide_drive *d)
{
    const uint32_t n = d->remaining < d->per_irq ? d->remaining : d->per_irq;
    if (!d->writing) {
        if (disk_read(&disk_hdd, d->lba * SECTOR, d->buf, n * SECTOR)) { abort_command(c, d); return; }
        d->lba += n;
        d->remaining -= n;
        window(d, n * SECTOR);
        raise(c);
    } else
        window(d, n * SECTOR);
}

static void ata_transfer(ide_channel *c, ide_drive *d, int write, int ext, unsigned per_irq)
{
    uint32_t n = ext ? (uint32_t)d->count[0] | (uint32_t)d->count[1] << 8 : d->count[0];
    if (!n) n = ext ? 65536 : 256;
    d->lba = address(d, ext);
    if (d->lba + n > disk_hdd.bytes / SECTOR || !per_irq) { abort_command(c, d); return; }
    d->remaining = n;
    d->per_irq = per_irq;
    d->writing = (uint8_t)write;
    ata_next(c, d);
}

static void ata_command(ide_channel *c, ide_drive *d, uint8_t cmd)
{
    d->error = 0;
    d->writing = d->packet_phase = d->atapi_reading = 0;
    d->len = d->remaining = 0;
    switch (cmd) {
    case 0x20: case 0x21: ata_transfer(c, d, 0, 0, 1); break;
    case 0x24: ata_transfer(c, d, 0, 1, 1); break;
    case 0x30: case 0x31: ata_transfer(c, d, 1, 0, 1); break;
    case 0x34: ata_transfer(c, d, 1, 1, 1); break;
    case 0xc4: ata_transfer(c, d, 0, 0, d->multiple); break;
    case 0x29: ata_transfer(c, d, 0, 1, d->multiple); break;
    case 0xc5: ata_transfer(c, d, 1, 0, d->multiple); break;
    case 0x39: ata_transfer(c, d, 1, 1, d->multiple); break;
    case 0x40: case 0x41: case 0x42: done(c, d); break;         /* verify */
    case 0xc6:                                                  /* SET MULTIPLE */
        if (d->count[0] > 16 || (d->count[0] & (d->count[0] - 1))) { abort_command(c, d); break; }
        d->multiple = d->count[0];
        done(c, d);
        break;
    case 0xec: identify(d); raise(c); break;
    case 0xef: case 0x91: case 0xe0: case 0xe1: case 0xe2: case 0xe3: case 0x70: case 0x10: done(c, d); break;
    case 0xe5: d->count[0] = 0xff; done(c, d); break;
    case 0xe7: case 0xea:
        if (disk_flush(&disk_hdd)) abort_command(c, d);
        else done(c, d);
        break;
    case 0xf8: case 0x27: {                                     /* READ NATIVE MAX */
        const uint64_t max = disk_hdd.bytes / SECTOR - 1;
        d->lba0[0] = (uint8_t)max; d->lba1[0] = (uint8_t)(max >> 8); d->lba2[0] = (uint8_t)(max >> 16);
        d->lba0[1] = (uint8_t)(max >> 24); d->lba1[1] = (uint8_t)(max >> 32); d->lba2[1] = (uint8_t)(max >> 40);
        done(c, d);
        break;
    }
    default: abort_command(c, d); break;
    }
}

/* ---------------------------------------------------------------- ATAPI */
static void atapi_interrupt_reason(ide_drive *d, uint8_t reason) { d->count[0] = reason; }

static void atapi_done(ide_channel *c, ide_drive *d)
{
    d->sense_key = d->asc = 0;
    atapi_interrupt_reason(d, 3);                               /* command complete */
    done(c, d);
}

static void atapi_fail(ide_channel *c, ide_drive *d, uint8_t key, uint8_t asc)
{
    d->sense_key = key;
    d->asc = asc;
    d->error = (uint8_t)(key << 4) | 4;
    d->status = ST_DRDY | ST_ERR;
    d->len = d->remaining = 0;
    d->packet_phase = d->atapi_reading = 0;
    atapi_interrupt_reason(d, 3);
    raise(c);
}

/* the next data block of the command in progress, at most byte_limit bytes */
static void atapi_next(ide_channel *c, ide_drive *d)
{
    uint32_t n;
    if (!d->remaining) { atapi_done(c, d); return; }
    if (d->atapi_reading) {
        n = d->remaining < d->byte_limit ? d->remaining : d->byte_limit;
        n &= ~(ISO_SECTOR - 1);
        if (!n) n = ISO_SECTOR;                                 /* byte limit below a sector: not used by any driver */
        if (n > IDE_BUF) n = IDE_BUF;
        if (disk_read(&disk_cd, d->lba * ISO_SECTOR, d->buf, n)) { atapi_fail(c, d, 3, 0x11); return; }
        d->lba += n / ISO_SECTOR;
    } else
        n = d->remaining;
    d->remaining -= n;
    d->lba1[0] = (uint8_t)n;
    d->lba2[0] = (uint8_t)(n >> 8);
    atapi_interrupt_reason(d, 2);                               /* data to host */
    window(d, n);
    raise(c);
}

/* a reply built in buf, cut to what the guest asked for */
static void atapi_reply(ide_channel *c, ide_drive *d, uint32_t len, uint32_t allocation)
{
    if (len > allocation) len = allocation;
    if (!len) { atapi_done(c, d); return; }
    d->atapi_reading = 0;
    d->remaining = len;
    d->sense_key = d->asc = 0;
    atapi_next(c, d);
}

static void be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32(uint8_t *p, uint32_t v) { be16(p, (uint16_t)(v >> 16)); be16(p + 2, (uint16_t)v); }

static void atapi_packet(ide_channel *c, ide_drive *d)
{
    uint8_t p[12];
    for (unsigned i = 0; i < 12; ++i) p[i] = d->buf[i];
    uint8_t *b = d->buf;
    for (unsigned i = 0; i < 1024; ++i) b[i] = 0;
    const uint32_t sectors = (uint32_t)(disk_cd.bytes / ISO_SECTOR);
    const uint32_t lba = (uint32_t)p[2] << 24 | (uint32_t)p[3] << 16 | (uint32_t)p[4] << 8 | p[5];
    d->packet_phase = 0;
    if (d->media_changed && p[0] != 0x03 && p[0] != 0x12) {
        d->media_changed = 0;
        atapi_fail(c, d, 6, 0x28);
        return;
    }
    switch (p[0]) {
    case 0x00: case 0x1b: case 0x1e: case 0x2b: atapi_done(c, d); break;
    case 0x03:                                                  /* REQUEST SENSE */
        b[0] = 0x70; b[2] = d->sense_key; b[7] = 10; b[12] = d->asc;
        atapi_reply(c, d, 18, p[4]);
        break;
    case 0x12:                                                  /* INQUIRY */
        b[0] = 5; b[1] = 0x80; b[3] = 0x21; b[4] = 31;
        {
            const char *id = "ShzVM   DVD-ROM         1.0 ";
            for (unsigned i = 0; i < 28; ++i) b[8 + i] = (uint8_t)id[i];
        }
        atapi_reply(c, d, 36, p[4]);
        break;
    case 0x25:                                                  /* READ CAPACITY */
        be32(b, sectors - 1);
        be32(b + 4, ISO_SECTOR);
        atapi_reply(c, d, 8, 8);
        break;
    case 0x28: case 0xa8: case 0xbe: {                          /* READ(10), READ(12), READ CD (2048-byte data) */
        uint32_t count;
        if (p[0] == 0x28) count = (uint32_t)p[7] << 8 | p[8];
        else if (p[0] == 0xa8) count = (uint32_t)p[6] << 24 | (uint32_t)p[7] << 16 | (uint32_t)p[8] << 8 | p[9];
        else count = (uint32_t)p[6] << 16 | (uint32_t)p[7] << 8 | p[8];
        if (!count) { atapi_done(c, d); break; }
        if (lba >= sectors || count > sectors - lba) { atapi_fail(c, d, 5, 0x21); break; }
        d->lba = lba;
        d->remaining = count * ISO_SECTOR;
        d->atapi_reading = 1;
        d->sense_key = d->asc = 0;
        atapi_next(c, d);
        break;
    }
    case 0x43: {                                                /* READ TOC */
        const int msf = p[1] & 2;
        const unsigned format = p[2] & 0x0f, alloc = (unsigned)p[7] << 8 | p[8];
        if (format == 1 || (p[9] >> 6) == 1) {                  /* session info */
            be16(b, 10); b[2] = 1; b[3] = 1; b[5] = 0x14; b[6] = 1;
            atapi_reply(c, d, 12, alloc);
            break;
        }
        uint32_t n = 4;
        b[2] = 1; b[3] = 1;
        if (p[6] <= 1) { b[n + 1] = 0x14; b[n + 2] = 1; if (msf) b[n + 6] = 2; n += 8; }
        b[n + 1] = 0x14; b[n + 2] = 0xaa;
        if (msf) {
            const uint32_t t = sectors + 150;
            b[n + 5] = (uint8_t)(t / 75 / 60); b[n + 6] = (uint8_t)(t / 75 % 60); b[n + 7] = (uint8_t)(t % 75);
        } else
            be32(b + n + 4, sectors);
        n += 8;
        be16(b, (uint16_t)(n - 2));
        atapi_reply(c, d, n, alloc);
        break;
    }
    case 0x46:                                                  /* GET CONFIGURATION: DVD-ROM profile */
        be32(b, 8); be16(b + 6, 0x10);
        atapi_reply(c, d, 12, (uint32_t)p[7] << 8 | p[8]);
        break;
    case 0x4a:                                                  /* GET EVENT STATUS: media present */
        be16(b, 6); b[2] = 4; b[3] = 0x10; b[5] = 2;
        atapi_reply(c, d, 8, (uint32_t)p[7] << 8 | p[8]);
        break;
    case 0x5a: {                                                /* MODE SENSE(10): capabilities page */
        const unsigned page = p[2] & 0x3f;
        if (page != 0x2a && page != 0x3f) { atapi_fail(c, d, 5, 0x24); break; }
        be16(b, 26); b[2] = 0x70;
        b[8] = 0x2a; b[9] = 0x12; b[10] = 0x3b; b[13] = 0x71; b[14] = 0x29;
        be16(b + 16, 706); be16(b + 18, 256); be16(b + 20, 512); be16(b + 22, 706);
        atapi_reply(c, d, 28, (uint32_t)p[7] << 8 | p[8]);
        break;
    }
    case 0xbd:                                                  /* MECHANISM STATUS */
        atapi_reply(c, d, 8, (uint32_t)p[8] << 8 | p[9]);
        break;
    case 0x51: case 0x52: atapi_fail(c, d, 5, 0x20); break;
    default: atapi_fail(c, d, 5, 0x20); break;
    }
}

static void command(ide_channel *c, uint8_t cmd)
{
    ide_drive *d = &c->drive[c->sel];
    lower(c);
    if (!d->present) return;
    if (!d->atapi) { ata_command(c, d, cmd); return; }
    d->writing = 0;
    switch (cmd) {
    case 0x08: signature(d); d->error = 1; break;               /* DEVICE RESET */
    case 0xa0:                                                  /* PACKET: wait for the 12 command bytes */
        d->byte_limit = (uint16_t)(d->lba1[0] | d->lba2[0] << 8);
        if (!d->byte_limit || d->byte_limit == 0xffff) d->byte_limit = 0xfffe;
        d->packet_phase = 1;
        d->error = 0;
        atapi_interrupt_reason(d, 1);
        window(d, 12);
        break;
    case 0xa1: identify(d); raise(c); break;
    case 0xec: signature(d); abort_command(c, d); break;        /* how software tells ATAPI from ATA */
    case 0xef: case 0xe0: case 0xe1: case 0xe5: case 0x90: done(c, d); break;
    default: abort_command(c, d); break;
    }
}

/* the guest moved the last byte of the current window */
static void window_done(ide_channel *c, ide_drive *d)
{
    d->status = ST_DRDY | ST_DSC;
    d->len = 0;
    if (d->packet_phase) { atapi_packet(c, d); return; }
    if (d->atapi) {
        if (d->remaining || d->atapi_reading) atapi_next(c, d);
        else atapi_done(c, d);
        return;
    }
    if (d->writing) {
        const uint32_t n = d->pos / SECTOR;
        if (disk_write(&disk_hdd, d->lba * SECTOR, d->buf, n * SECTOR)) { abort_command(c, d); return; }
        d->lba += n;
        d->remaining -= n;
        if (d->remaining) { ata_next(c, d); raise(c); }
        else done(c, d);
    } else if (d->remaining)
        ata_next(c, d);
}

static uint32_t data_in(ide_channel *c, unsigned size)
{
    ide_drive *d = &c->drive[c->sel];
    uint32_t v = 0;
    if (!d->present || !(d->status & ST_DRQ) || d->writing || d->packet_phase) return 0xffffffffu;
    for (unsigned i = 0; i < size && d->pos < d->len; ++i) v |= (uint32_t)d->buf[d->pos++] << (8 * i);
    if (d->pos >= d->len) window_done(c, d);
    return v;
}

static void data_out(ide_channel *c, uint32_t v, unsigned size)
{
    ide_drive *d = &c->drive[c->sel];
    if (!d->present || !(d->status & ST_DRQ) || !(d->writing || d->packet_phase)) return;
    for (unsigned i = 0; i < size && d->pos < d->len; ++i) d->buf[d->pos++] = (uint8_t)(v >> (8 * i));
    if (d->pos >= d->len) window_done(c, d);
}

void ide_data_block(uint16_t port, void *buf, unsigned size, unsigned count, int in)
{
    ide_channel *c = &S.ch[port == 0x170];
    uint8_t *p = buf;
    uint32_t bytes = size * count;
    while (bytes) {
        ide_drive *d = &c->drive[c->sel];
        const int ready = d->present && (d->status & ST_DRQ) &&
                          (in ? !(d->writing || d->packet_phase) : (d->writing || d->packet_phase));
        if (!ready) {
            if (in) while (bytes--) *p++ = 0xff;
            return;
        }
        uint32_t n = d->len - d->pos;
        if (n > bytes) n = bytes;
        if (in) memcpy(p, d->buf + d->pos, n);
        else memcpy(d->buf + d->pos, p, n);
        d->pos += n; p += n; bytes -= n;
        if (d->pos >= d->len) window_done(c, d);
    }
}

/* ---------------------------------------------------------------- registers */
int ide_port(uint16_t port)
{
    return (port >= 0x1f0 && port <= 0x1f7) || (port >= 0x170 && port <= 0x177) || port == 0x3f6 || port == 0x376;
}

uint32_t ide_in(uint16_t port, unsigned size)
{
    ide_channel *c = &S.ch[!(port >= 0x1f0 && port <= 0x1f7) && port != 0x3f6];
    ide_drive *d = &c->drive[c->sel];
    const unsigned reg = port & 7;
    const int alt = port == 0x3f6 || port == 0x376;
    if (!c->drive[0].present && !c->drive[1].present) return 0xffffffffu >> (32 - 8 * size);
    if (!alt && reg == 0) return data_in(c, size);
    if (!d->present) return alt || reg == 7 ? 0 : 0xff;
    const unsigned hob = c->srst & 0x80 ? 1 : 0;                /* device control bit 7 selects the older values */
    if (alt) return d->status;
    switch (reg) {
    case 1: return d->error;
    case 2: return d->count[hob];
    case 3: return d->lba0[hob];
    case 4: return d->lba1[hob];
    case 5: return d->lba2[hob];
    case 6: return d->device;
    default: lower(c); return d->status;
    }
}

void ide_out(uint16_t port, uint32_t v, unsigned size)
{
    ide_channel *c = &S.ch[!(port >= 0x1f0 && port <= 0x1f7) && port != 0x3f6];
    const unsigned reg = port & 7;
    const uint8_t b = (uint8_t)v;
    if (port == 0x3f6 || port == 0x376) {                       /* device control */
        const int was = c->srst & 4;
        c->nien = (b >> 1) & 1;
        c->srst = b & 0x84;
        if (was && !(b & 4)) {
            c->sel = 0;
            for (unsigned k = 0; k < 2; ++k)
                if (c->drive[k].present) signature(&c->drive[k]);
        } else if (b & 4) {
            for (unsigned k = 0; k < 2; ++k)
                if (c->drive[k].present) c->drive[k].status = ST_BSY;
        }
        if (c->nien) lower(c);
        return;
    }
    if (reg == 0) { data_out(c, v, size); return; }
    if (reg == 7) { command(c, b); return; }
    c->srst &= 4;                                               /* a register write clears HOB */
    for (unsigned k = 0; k < 2; ++k) {                          /* both drives latch the task file */
        ide_drive *d = &c->drive[k];
        switch (reg) {
        case 1: d->features = b; break;
        case 2: d->count[1] = d->count[0]; d->count[0] = b; break;
        case 3: d->lba0[1] = d->lba0[0]; d->lba0[0] = b; break;
        case 4: d->lba1[1] = d->lba1[0]; d->lba1[0] = b; break;
        case 5: d->lba2[1] = d->lba2[0]; d->lba2[0] = b; break;
        case 6: d->device = b; break;
        default: break;
        }
    }
    if (reg == 6) c->sel = (b >> 4) & 1;
}
