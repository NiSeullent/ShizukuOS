/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only exFAT reader, from Microsoft's published "exFAT File System Specification". Every cluster number is
 * checked against the cluster count and every chain is bounded by it, so a damaged volume ends in FSX_ECORRUPT. */
#ifndef SHZ_EXFAT_H
#define SHZ_EXFAT_H
#include "fsx.h"

#define EXFAT_END 0xffffffffu
#define EXFAT_SET_MAX 19u                /* file + stream + 17 name entries */
#define EXFAT_DIR_MAX (256u << 20)       /* the specification's directory size limit */

typedef struct exfat_vol {
    dv_src src;
    uint64_t fat_off, heap_off;
    uint32_t cluster_bytes, clusters, root;
    uint64_t fat_cached;                 /* byte offset of fat_cache, or ~0 */
    uint8_t fat_cache[4096];
    /* where the last file read stopped, so copying a chained file stays linear */
    uint64_t pos_first, pos_index;
    uint32_t pos_cluster;
} exfat_vol;

static inline int exfat_is(const uint8_t *boot) { return !memcmp(boot + 3, "EXFAT   ", 8) && boot[510] == 0x55 && boot[511] == 0xaa; }

static inline int exfat_open(exfat_vol *v, const dv_src *src)
{
    uint8_t b[512];
    uint32_t bps_shift, spc_shift;
    uint64_t fat_off, fat_len, heap_off;
    memset(v, 0, sizeof *v);
    v->src = *src;
    v->fat_cached = ~(uint64_t)0;
    if (dv_get(src, 0, b, sizeof b)) return FSX_EIO;
    if (!exfat_is(b)) return FSX_EFORMAT;
    bps_shift = b[108];
    spc_shift = b[109];
    if (bps_shift < 9 || bps_shift > 12 || spc_shift > 25 - bps_shift) return FSX_ECORRUPT;
    v->cluster_bytes = 1u << (bps_shift + spc_shift);
    fat_off = (uint64_t)fsx32(b + 80) << bps_shift;
    fat_len = (uint64_t)fsx32(b + 84) << bps_shift;
    heap_off = (uint64_t)fsx32(b + 88) << bps_shift;
    v->clusters = fsx32(b + 92);
    v->root = fsx32(b + 96);
    if (!v->clusters || v->clusters > 0xfffffff5u || fat_len < ((uint64_t)v->clusters + 2) * 4 || fat_off < 512 ||
        fat_off > src->size || fat_len > src->size - fat_off || heap_off > src->size ||
        (uint64_t)v->clusters > (src->size - heap_off) / v->cluster_bytes ||
        v->root < 2 || v->root - 2 >= v->clusters)
        return FSX_ECORRUPT;
    v->fat_off = fat_off;
    v->heap_off = heap_off;
    return FSX_OK;
}

static inline int exfat_cluster_ok(const exfat_vol *v, uint32_t c) { return c >= 2 && c - 2 < v->clusters; }

/* The cluster after c: another cluster, or EXFAT_END. */
static inline int exfat_next(exfat_vol *v, uint32_t c, uint32_t *next)
{
    const uint64_t at = v->fat_off + (uint64_t)c * 4, block = at & ~(uint64_t)(sizeof v->fat_cache - 1);
    uint32_t n;
    if (block != v->fat_cached) {
        const uint64_t left = v->src.size - block;
        const uint32_t len = left < sizeof v->fat_cache ? (uint32_t)left : (uint32_t)sizeof v->fat_cache;
        v->fat_cached = ~(uint64_t)0;
        memset(v->fat_cache, 0, sizeof v->fat_cache);
        if (dv_get(&v->src, block, v->fat_cache, len)) return FSX_EIO;
        v->fat_cached = block;
    }
    n = fsx32(v->fat_cache + (at - block));
    if (n != EXFAT_END && !exfat_cluster_ok(v, n)) return FSX_ECORRUPT;
    *next = n;
    return FSX_OK;
}

static inline uint64_t exfat_cluster_off(const exfat_vol *v, uint32_t c) { return v->heap_off + (uint64_t)(c - 2) * v->cluster_bytes; }

/* Cluster number `index` of an entry's data. */
static inline int exfat_at(exfat_vol *v, const fsx_entry *e, uint64_t index, uint32_t *cluster)
{
    const uint32_t first = (uint32_t)e->id;
    uint64_t i = 0;
    uint32_t c = first;
    int r;
    if (!exfat_cluster_ok(v, first) || index >= v->clusters) return FSX_ECORRUPT;
    if (e->flags & FSX_CONTIGUOUS) {
        if (index >= v->clusters - (first - 2)) return FSX_ECORRUPT;
        *cluster = first + (uint32_t)index;
        return FSX_OK;
    }
    if (v->pos_first == first && v->pos_cluster && v->pos_index <= index) { i = v->pos_index; c = v->pos_cluster; }
    for (; i < index; ++i) {
        if ((r = exfat_next(v, c, &c))) return r;
        if (c == EXFAT_END) return FSX_ECORRUPT;       /* shorter than its size says */
    }
    v->pos_first = first;
    v->pos_index = index;
    v->pos_cluster = c;
    *cluster = c;
    return FSX_OK;
}

/* Reads up to len bytes at off; *got receives the count (0 at the end of the file). */
static inline int exfat_read(exfat_vol *v, const fsx_entry *e, uint64_t off, void *buf, uint32_t len, uint32_t *got)
{
    uint8_t *out = buf;
    int r;
    *got = 0;
    if (e->flags & FSX_DIR) return FSX_EFORMAT;
    if (off >= e->size) return FSX_OK;
    if (len > e->size - off) len = (uint32_t)(e->size - off);
    while (len) {
        uint32_t c, n, in = (uint32_t)(off % v->cluster_bytes);
        n = v->cluster_bytes - in < len ? v->cluster_bytes - in : len;
        if (off >= e->valid) memset(out, 0, n);
        else {
            if (n > e->valid - off) n = (uint32_t)(e->valid - off);
            if ((r = exfat_at(v, e, off / v->cluster_bytes, &c))) return r;
            if (dv_get(&v->src, exfat_cluster_off(v, c) + in, out, n)) return FSX_EIO;
        }
        out += n;
        off += n;
        len -= n;
        *got += n;
    }
    return FSX_OK;
}

static inline uint16_t exfat_set_checksum(const uint8_t *set, uint32_t entries)
{
    uint32_t i;
    uint16_t sum = 0;
    for (i = 0; i < entries * 32; ++i) {
        if (i == 2 || i == 3) continue;
        sum = (uint16_t)(((sum & 1) << 15) + (sum >> 1) + set[i]);
    }
    return sum;
}

/* One complete entry set (file, stream extension, names). Returns 1 and fills `e` when it is valid. */
static inline int exfat_decode(exfat_vol *v, const uint8_t *set, uint32_t entries, fsx_entry *e)
{
    const uint8_t *st = set + 32;
    uint32_t i, k, n, flags;
    if (entries < 3 || st[0] != 0xc0 || exfat_set_checksum(set, entries) != fsx16(set + 2)) return 0;
    n = st[3];
    if (!n || n > 255 || (n + 14) / 15 > entries - 2) return 0;
    memset(e, 0, sizeof *e);
    for (i = 0, k = 0; k < n; ++i) {
        const uint8_t *nm = set + 64 + i * 32;
        uint32_t j;
        if (nm[0] != 0xc1) return 0;
        for (j = 0; j < 15 && k < n; ++j, ++k) e->name[k] = fsx16(nm + 2 + j * 2);
    }
    e->name_len = n;
    if (!fsx_name_ok(e->name, n)) return 0;
    flags = fsx16(set + 4);
    if (flags & 0x10) e->flags |= FSX_DIR;
    if (st[1] & 2) e->flags |= FSX_CONTIGUOUS;
    e->valid = fsx64(st + 8);
    e->size = fsx64(st + 24);
    e->id = fsx32(st + 20);
    if (e->valid > e->size || e->size > (uint64_t)v->clusters * v->cluster_bytes) return 0;
    if (e->size) {
        const uint64_t need = (e->size - 1) / v->cluster_bytes + 1;
        if (!exfat_cluster_ok(v, (uint32_t)e->id)) return 0;
        if ((e->flags & FSX_CONTIGUOUS) && need > v->clusters - ((uint32_t)e->id - 2)) return 0;
    }
    return 1;
}

/* Lists a directory (dir == NULL: the root). *skipped counts entry sets that are damaged or unusable. */
static inline int exfat_list(exfat_vol *v, const fsx_entry *dir, fsx_cb cb, void *ctx, uint32_t *skipped)
{
    uint8_t *buf, *set;
    uint32_t c, have = 0, want = 0, at;
    uint64_t index = 0, bytes, done = 0;
    const uint32_t chunk = v->cluster_bytes < 65536 ? v->cluster_bytes : 65536;
    fsx_entry e, self;
    int r = FSX_OK;
    if (skipped) *skipped = 0;
    if (dir) {
        if (!(dir->flags & FSX_DIR)) return FSX_EFORMAT;
        self = *dir;
        if (!self.size) return FSX_OK;
        bytes = self.size < EXFAT_DIR_MAX ? self.size : EXFAT_DIR_MAX;
    } else {
        memset(&self, 0, sizeof self);
        self.id = v->root;
        bytes = EXFAT_DIR_MAX;               /* the root has no size: its chain ends it */
    }
    buf = malloc(chunk + EXFAT_SET_MAX * 32);
    if (!buf) return FSX_ENOMEM;
    set = buf + chunk;
    c = (uint32_t)self.id;
    if (!exfat_cluster_ok(v, c)) { free(buf); return FSX_ECORRUPT; }
    while (done < bytes) {
        for (at = 0; at < v->cluster_bytes && done < bytes; at += chunk) {
            uint32_t i;
            if (dv_get(&v->src, exfat_cluster_off(v, c) + at, buf, chunk)) { r = FSX_EIO; goto out; }
            for (i = 0; i < chunk && done < bytes; i += 32, done += 32) {
                const uint8_t *d = buf + i;
                if (d[0] == 0) goto out;                  /* end of directory */
                if (have && (d[0] & 0xc0) == 0xc0) {      /* in use, secondary */
                    memcpy(set + have * 32, d, 32);
                    if (++have == want) {
                        if (exfat_decode(v, set, have, &e)) { if (cb(ctx, &e)) goto out; }
                        else if (skipped) ++*skipped;
                        have = 0;
                    }
                    continue;
                }
                if (have) { if (skipped) ++*skipped; have = 0; }  /* a set cut short */
                if (d[0] == 0x85) {
                    want = 1u + d[1];
                    if (want < 3 || want > EXFAT_SET_MAX) { if (skipped) ++*skipped; continue; }
                    memcpy(set, d, 32);
                    have = 1;
                }
            }
        }
        if (self.flags & FSX_CONTIGUOUS) {
            ++index;
            if (index >= v->clusters - ((uint32_t)self.id - 2)) break;
            c = (uint32_t)self.id + (uint32_t)index;
        } else {
            if (++index > v->clusters) { r = FSX_ECORRUPT; break; }      /* a looping chain */
            if ((r = exfat_next(v, c, &c))) break;
            if (c == EXFAT_END) break;
        }
    }
out:
    free(buf);
    return r;
}
#endif
