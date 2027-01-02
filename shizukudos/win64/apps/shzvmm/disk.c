/* SPDX-License-Identifier: GPL-2.0-only
 * Virtual disks. A SHZVDSK1 file holds only the 64 KiB blocks the guest has written: a 4 KiB header, a table with one
 * entry per block (0 = never written, else data block number + 1), then the data blocks in the order they were first
 * written. A block is written before its table entry, so a crash leaves at worst an unused block at the end. Any other
 * file is used as a raw image (ISO images always read this way). */
#include "vmm.h"

typedef struct {
    char magic[8];
    uint32_t version, block;
    uint64_t bytes;
    uint32_t blocks, table_off, data_off;
} disk_header;

static uint8_t scratch[DISK_BLOCK];

int disk_create(const char *path, uint64_t bytes)
{
    disk_header h;
    memset(&h, 0, sizeof h);
    memcpy(h.magic, "SHZVDSK1", 8);
    h.version = 1;
    h.block = DISK_BLOCK;
    h.bytes = bytes;
    h.blocks = (uint32_t)((bytes + DISK_BLOCK - 1) / DISK_BLOCK);
    h.table_off = 4096;
    h.data_off = (uint32_t)((4096 + (uint64_t)h.blocks * 4 + 4095) & ~4095ull);
    plat_file *f = plat_open(path, 1, 1);
    if (!f) return -1;
    memset(scratch, 0, sizeof scratch);
    int bad = plat_pwrite(f, 0, scratch, 4096);
    for (uint64_t at = 4096; !bad && at < h.data_off; at += 4096) bad = plat_pwrite(f, at, scratch, 4096);
    if (!bad) bad = plat_pwrite(f, 0, &h, sizeof h);
    if (!bad) bad = plat_flush(f);
    plat_close(f);
    if (bad) plat_remove(path);
    return bad ? -1 : 0;
}

int disk_open(disk_t *d, const char *path, int readonly)
{
    disk_header h;
    memset(d, 0, sizeof *d);
    d->readonly = readonly;
    d->f = plat_open(path, !readonly, 0);
    if (!d->f) return -1;
    const uint64_t size = plat_size(d->f);
    if (size >= sizeof h && !plat_pread(d->f, 0, &h, sizeof h) && !memcmp(h.magic, "SHZVDSK1", 8)) {
        if (h.version != 1 || h.block != DISK_BLOCK || !h.blocks || h.blocks > (1u << 24) || h.table_off != 4096 ||
            h.bytes > (uint64_t)h.blocks * DISK_BLOCK || h.data_off < 4096 + (uint64_t)h.blocks * 4)
            goto bad;
        d->bytes = h.bytes;
        d->blocks = h.blocks;
        d->data_off = h.data_off;
        d->table = malloc((size_t)h.blocks * 4);
        if (!d->table || plat_pread(d->f, 4096, d->table, h.blocks * 4)) goto bad;
        for (uint32_t i = 0; i < d->blocks; ++i)
            if (d->table[i] > d->used) d->used = d->table[i];
        if (d->used > d->blocks) goto bad;
    } else {
        d->raw = 1;
        d->bytes = size;
        if (!size) goto bad;
    }
    return 0;
bad:
    disk_close(d);
    return -1;
}

void disk_close(disk_t *d)
{
    if (d->f) plat_close(d->f);
    if (d->table) free(d->table);
    memset(d, 0, sizeof *d);
}

int disk_read(disk_t *d, uint64_t off, void *buf, uint32_t n)
{
    uint8_t *p = buf;
    if (!d->f || off > d->bytes || n > d->bytes - off) return -1;
    if (d->raw) return plat_pread(d->f, off, buf, n);
    while (n) {
        const uint32_t block = (uint32_t)(off / DISK_BLOCK), at = (uint32_t)(off % DISK_BLOCK);
        const uint32_t take = n < DISK_BLOCK - at ? n : DISK_BLOCK - at;
        if (!d->table[block])
            memset(p, 0, take);
        else if (plat_pread(d->f, d->data_off + (uint64_t)(d->table[block] - 1) * DISK_BLOCK + at, p, take))
            return -1;
        p += take; off += take; n -= take;
    }
    return 0;
}

int disk_write(disk_t *d, uint64_t off, const void *buf, uint32_t n)
{
    const uint8_t *p = buf;
    if (!d->f || d->readonly || off > d->bytes || n > d->bytes - off) return -1;
    if (d->raw) return plat_pwrite(d->f, off, buf, n);
    while (n) {
        const uint32_t block = (uint32_t)(off / DISK_BLOCK), at = (uint32_t)(off % DISK_BLOCK);
        const uint32_t take = n < DISK_BLOCK - at ? n : DISK_BLOCK - at;
        if (d->table[block]) {
            if (plat_pwrite(d->f, d->data_off + (uint64_t)(d->table[block] - 1) * DISK_BLOCK + at, p, take)) return -1;
        } else {
            memset(scratch, 0, sizeof scratch);
            memcpy(scratch + at, p, take);
            const uint32_t entry = d->used + 1;
            if (plat_pwrite(d->f, d->data_off + (uint64_t)d->used * DISK_BLOCK, scratch, DISK_BLOCK)) return -1;
            if (plat_pwrite(d->f, 4096 + (uint64_t)block * 4, &entry, 4)) return -1;
            d->table[block] = entry;
            d->used = entry;
        }
        p += take; off += take; n -= take;
    }
    return 0;
}

int disk_flush(disk_t *d) { return d->f && !d->readonly ? plat_flush(d->f) : 0; }
