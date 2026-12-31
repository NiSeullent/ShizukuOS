/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only FAT32 consistency check (Microsoft "FAT: General Overview of On-Disk Format" 1.03). It reports damage and
 * changes nothing: a repair that guesses wrong loses files, so fixing is left out until it is proven safe. */
#ifndef SHZ_FATCK_H
#define SHZ_FATCK_H
#include "fsx.h"

#define FATCK_CLUSTERS_MAX (32u << 20)   /* 128 MiB of FAT: 1 TiB at 32 KiB clusters */
#define FATCK_DIRS_MAX 65536u
#define FATCK_ENTRIES_MAX (4u << 20)
#define FATCK_NAMES 8u

typedef struct fatck_report {
    uint32_t files, dirs;
    uint32_t cross_linked;               /* two chains share a cluster, or a chain loops */
    uint32_t bad_links;                  /* a chain points to a free, bad or nonexistent cluster */
    uint32_t size_mismatch;              /* a file's size does not match the length of its chain */
    uint32_t bad_entries;                /* a directory entry that cannot be right */
    uint32_t lost_clusters;              /* allocated, but in no file */
    uint32_t fat_mismatch;               /* sectors in which the two FAT copies differ */
    uint32_t free_clusters, clusters;
    int dirty;                           /* not cleanly removed: the volume's own flag */
    int free_count_wrong;                /* FSInfo's free count differs (harmless, rewritten by any system) */
    int incomplete;                      /* too large or too deep to check entirely */
    char names[FATCK_NAMES][13];         /* 8.3 names of the first damaged files */
    uint32_t named;
} fatck_report;

typedef void (*fatck_progress)(void *ctx, uint32_t files, uint32_t dirs);

typedef struct fatck_state {
    const dv_src *src;
    uint32_t cluster_bytes, clusters;
    uint64_t data_off;
    uint32_t *fat;
    uint8_t *used;
    uint32_t *dirs;
    uint32_t ndirs, entries;
    fatck_report *r;
} fatck_state;

static inline int fatck_problems(const fatck_report *r)
{
    return r->cross_linked || r->bad_links || r->size_mismatch || r->bad_entries || r->lost_clusters || r->fat_mismatch;
}

static inline void fatck_name(fatck_report *r, const uint8_t *de)
{
    char *out;
    int i, n = 0;
    if (r->named >= FATCK_NAMES) return;
    out = r->names[r->named++];
    for (i = 0; i < 8 && de[i] != ' '; ++i) out[n++] = (char)(de[i] >= 0x20 && de[i] < 0x7f ? de[i] : '?');
    if (de[8] != ' ') out[n++] = '.';
    for (i = 8; i < 11 && de[i] != ' '; ++i) out[n++] = (char)(de[i] >= 0x20 && de[i] < 0x7f ? de[i] : '?');
    out[n] = 0;
}

static inline int fatck_taken(fatck_state *s, uint32_t c)
{
    if (s->used[c / 8] & (1u << (c % 8))) return 1;
    s->used[c / 8] |= (uint8_t)(1u << (c % 8));
    return 0;
}

/* Claims the chain at `first`. Returns its length in clusters and *ok = 0 when it is damaged. */
static inline uint32_t fatck_chain(fatck_state *s, uint32_t first, int *ok)
{
    uint32_t c = first, n = 0;
    *ok = 1;
    for (;;) {
        uint32_t next;
        if (c < 2 || c - 2 >= s->clusters) { ++s->r->bad_links; *ok = 0; return n; }
        if (fatck_taken(s, c)) { ++s->r->cross_linked; *ok = 0; return n; }
        ++n;
        next = s->fat[c] & 0x0fffffffu;
        if (next >= 0x0ffffff8u) return n;
        if (next == 0 || next == 0x0ffffff7u) { ++s->r->bad_links; *ok = 0; return n; }
        c = next;
    }
}

/* The entries of one directory whose chain has been claimed. */
static inline int fatck_dir(fatck_state *s, uint32_t first, uint8_t *buf)
{
    uint32_t c = first, steps = 0;
    while (c >= 2 && c - 2 < s->clusters && steps++ < s->clusters) {
        uint32_t i, next;
        if (dv_get(s->src, s->data_off + (uint64_t)(c - 2) * s->cluster_bytes, buf, s->cluster_bytes)) return FSX_EIO;
        for (i = 0; i < s->cluster_bytes; i += 32) {
            const uint8_t *de = buf + i;
            uint32_t head, size, n;
            int ok, is_dir;
            if (de[0] == 0) return FSX_OK;
            if (de[0] == 0xe5 || (de[11] & 0x3f) == 0x0f || (de[11] & 0x08)) continue;   /* deleted, long name, label */
            if (de[0] == '.') continue;
            if (++s->entries > FATCK_ENTRIES_MAX) { s->r->incomplete = 1; return FSX_OK; }
            head = (uint32_t)fsx16(de + 20) << 16 | fsx16(de + 26);
            head &= 0x0fffffffu;
            size = fsx32(de + 28);
            is_dir = (de[11] & 0x10) != 0;
            if (is_dir) {
                ++s->r->dirs;
                if (size || head < 2) { ++s->r->bad_entries; fatck_name(s->r, de); continue; }
                fatck_chain(s, head, &ok);
                if (!ok) { fatck_name(s->r, de); continue; }
                if (s->ndirs == FATCK_DIRS_MAX) { s->r->incomplete = 1; continue; }
                s->dirs[s->ndirs++] = head;
                continue;
            }
            ++s->r->files;
            if (!head) {
                if (size) { ++s->r->size_mismatch; fatck_name(s->r, de); }
                continue;
            }
            n = fatck_chain(s, head, &ok);
            if (!ok) { fatck_name(s->r, de); continue; }
            if (!size || (uint64_t)n != ((uint64_t)size + s->cluster_bytes - 1) / s->cluster_bytes) {
                ++s->r->size_mismatch;
                fatck_name(s->r, de);
            }
        }
        next = s->fat[c] & 0x0fffffffu;
        if (next >= 0x0ffffff8u) break;
        c = next;
    }
    return FSX_OK;
}

/* Returns FSX_OK with the report filled (which may describe damage), or why the check could not run. */
static inline int fatck_run(const dv_src *src, fatck_report *r, fatck_progress progress, void *ctx)
{
    fatck_state s;
    uint8_t b[512], *buf = 0, *chunk = 0;
    uint32_t bps, spc, rsvd, nfats, fatsz, root, fsinfo, i, done = 0;
    uint64_t total, data_sectors, fat_off, fat_bytes;
    int ok, ret = FSX_OK;
    memset(r, 0, sizeof *r);
    memset(&s, 0, sizeof s);
    s.src = src;
    s.r = r;
    if (dv_get(src, 0, b, sizeof b)) return FSX_EIO;
    bps = fsx16(b + 11);
    spc = b[13];
    rsvd = fsx16(b + 14);
    nfats = b[16];
    total = fsx16(b + 19) ? fsx16(b + 19) : fsx32(b + 32);
    fatsz = fsx32(b + 36);
    root = fsx32(b + 44);
    fsinfo = fsx16(b + 48);
    if (b[510] != 0x55 || b[511] != 0xaa || bps < 512 || bps > 4096 || !fsx_pow2(bps) || !fsx_pow2(spc) || !rsvd ||
        !nfats || nfats > 4 || fsx16(b + 17) || fsx16(b + 22) || !fatsz || memcmp(b + 82, "FAT32   ", 8))
        return FSX_EFORMAT;
    if (total > src->size / bps || total <= rsvd + (uint64_t)nfats * fatsz) return FSX_ECORRUPT;
    data_sectors = total - rsvd - (uint64_t)nfats * fatsz;
    if (data_sectors / spc > FATCK_CLUSTERS_MAX) return FSX_EUNSUPPORTED;
    s.clusters = (uint32_t)(data_sectors / spc);
    s.cluster_bytes = bps * spc;
    fat_off = (uint64_t)rsvd * bps;
    fat_bytes = ((uint64_t)s.clusters + 2) * 4;
    if (!s.clusters || fat_bytes > (uint64_t)fatsz * bps || s.cluster_bytes > 65536) return FSX_ECORRUPT;
    s.data_off = (rsvd + (uint64_t)nfats * fatsz) * bps;
    r->clusters = s.clusters;
    s.fat = malloc(fat_bytes);
    s.used = calloc(1, (s.clusters + 2) / 8 + 1);
    s.dirs = malloc(FATCK_DIRS_MAX * sizeof *s.dirs);
    buf = malloc(s.cluster_bytes);
    chunk = malloc(65536);
    if (!s.fat || !s.used || !s.dirs || !buf || !chunk) { ret = FSX_ENOMEM; goto out; }
    for (i = 0; i < fat_bytes; i += 65536) {
        const uint32_t n = fat_bytes - i < 65536 ? (uint32_t)(fat_bytes - i) : 65536;
        uint32_t k, j;
        if (dv_get(src, fat_off + i, (uint8_t *)s.fat + i, n)) { ret = FSX_EIO; goto out; }
        for (k = 1; k < nfats; ++k) {
            if (dv_get(src, fat_off + (uint64_t)k * fatsz * bps + i, chunk, n)) { ret = FSX_EIO; goto out; }
            for (j = 0; j < n; j += bps)
                if (memcmp(chunk + j, (uint8_t *)s.fat + i + j, n - j < bps ? n - j : bps)) ++r->fat_mismatch;
        }
    }
    r->dirty = !(s.fat[1] & 0x08000000u);
    fatck_chain(&s, root, &ok);
    if (ok) s.dirs[s.ndirs++] = root;
    else ++r->bad_entries;
    while (s.ndirs && !r->incomplete) {
        const uint32_t d = s.dirs[--s.ndirs];
        if ((ret = fatck_dir(&s, d, buf))) goto out;
        if (progress && !(++done % 16)) progress(ctx, r->files, r->dirs);
    }
    for (i = 2; i < s.clusters + 2; ++i) {
        const uint32_t v = s.fat[i] & 0x0fffffffu;
        if (!v) ++r->free_clusters;
        else if (v != 0x0ffffff7u && !(s.used[i / 8] & (1u << (i % 8))) && !r->incomplete) ++r->lost_clusters;
    }
    if (fsinfo && fsinfo < rsvd && !dv_get(src, (uint64_t)fsinfo * bps, b, sizeof b) && fsx32(b) == 0x41615252u &&
        fsx32(b + 484) == 0x61417272u && fsx32(b + 488) != 0xffffffffu)
        r->free_count_wrong = fsx32(b + 488) != r->free_clusters;
out:
    free(s.fat);
    free(s.used);
    free(s.dirs);
    free(buf);
    free(chunk);
    return ret;
}
#endif
