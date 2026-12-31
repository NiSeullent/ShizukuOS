/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only NTFS reader, from the publicly documented on-disk format (boot sector, MFT file records with update
 * sequence fixups, attributes, data runs, $I30 directory indexes, attribute lists). Nothing is ever written. All
 * offsets and lengths read from the volume are checked against the structure that holds them. Compressed and
 * encrypted data is refused rather than returned wrong. */
#ifndef SHZ_NTFS_H
#define SHZ_NTFS_H
#include "fsx.h"

#define NTFS_RUNS_MAX (1u << 20)
#define NTFS_AL_MAX (1u << 20)            /* attribute list bytes */
#define NTFS_INDEX_MAX (1u << 30)         /* $INDEX_ALLOCATION bytes */
#define NTFS_REC_MASK 0x0000ffffffffffffull

typedef struct ntfs_run { uint64_t vcn, len, lcn; int sparse; } ntfs_run;

/* The value of one attribute: resident bytes, or cluster runs gathered from the base and extension records. */
typedef struct ntfs_stream {
    uint8_t *resident;
    ntfs_run *runs;
    uint32_t nruns, cap;
    uint64_t size, init, next_vcn;
    uint16_t flags;
    int present, is_resident;
} ntfs_stream;

typedef struct ntfs_vol {
    dv_src src;
    uint32_t cluster_bytes, rec_size, index_size;
    uint64_t clusters;
    ntfs_stream mft;
    /* the last file read, so copying it does not parse its records again for every block */
    ntfs_stream file;
    uint64_t file_id;
    int file_valid;
} ntfs_vol;

static inline int ntfs_is(const uint8_t *boot) { return !memcmp(boot + 3, "NTFS    ", 8) && boot[510] == 0x55 && boot[511] == 0xaa; }

static inline void ntfs_stream_free(ntfs_stream *s) { free(s->resident); free(s->runs); memset(s, 0, sizeof *s); }

static inline void ntfs_close(ntfs_vol *v) { ntfs_stream_free(&v->mft); ntfs_stream_free(&v->file); v->file_valid = 0; }

static inline int ntfs_fixup(uint8_t *rec, uint32_t size)
{
    const uint32_t off = fsx16(rec + 4), count = fsx16(rec + 6);
    uint32_t i;
    if (count != size / 512 + 1 || off < 8 || (off & 1) || off + count * 2 > 510) return FSX_ECORRUPT;
    for (i = 1; i < count; ++i) {
        uint8_t *tail = rec + i * 512 - 2;
        if (tail[0] != rec[off] || tail[1] != rec[off + 1]) return FSX_ECORRUPT;   /* a torn write */
        tail[0] = rec[off + i * 2];
        tail[1] = rec[off + i * 2 + 1];
    }
    return FSX_OK;
}

/* Bytes [off, off + len) of a stream; past the initialised size and in sparse runs they are zeros. */
static inline int ntfs_stream_read(ntfs_vol *v, const ntfs_stream *s, uint64_t off, void *buf, uint32_t len)
{
    uint8_t *out = buf;
    if (off > s->size || len > s->size - off) return FSX_ECORRUPT;
    if (s->is_resident) { memcpy(out, s->resident + off, len); return FSX_OK; }
    while (len) {
        uint64_t vcn = off / v->cluster_bytes, run_end;
        uint32_t in = (uint32_t)(off % v->cluster_bytes), n;
        const ntfs_run *r = 0;
        uint32_t lo = 0, hi = s->nruns;
        if (off >= s->init) { memset(out, 0, len); return FSX_OK; }
        while (lo < hi) {                                    /* runs are contiguous and ascending in vcn */
            const uint32_t mid = lo + (hi - lo) / 2;
            if (vcn < s->runs[mid].vcn) hi = mid;
            else if (vcn >= s->runs[mid].vcn + s->runs[mid].len) lo = mid + 1;
            else { r = &s->runs[mid]; break; }
        }
        if (!r) return FSX_ECORRUPT;
        run_end = (r->vcn + r->len) * v->cluster_bytes;
        n = run_end - off < len ? (uint32_t)(run_end - off) : len;
        if (n > s->init - off) n = (uint32_t)(s->init - off);
        if (r->sparse) memset(out, 0, n);
        else if (dv_get(&v->src, (r->lcn + (vcn - r->vcn)) * v->cluster_bytes + in, out, n)) return FSX_EIO;
        out += n;
        off += n;
        len -= n;
    }
    return FSX_OK;
}

/* Appends the mapping pairs of one non-resident attribute piece. */
static inline int ntfs_runs_add(ntfs_vol *v, ntfs_stream *s, const uint8_t *attr, uint32_t alen)
{
    const uint64_t start = fsx64(attr + 16);
    uint32_t p = fsx16(attr + 32);
    uint64_t vcn = start;
    int64_t lcn = 0;
    if (p < 64 || p >= alen || start != s->next_vcn) return FSX_ECORRUPT;
    while (p < alen && attr[p]) {
        const uint32_t lb = attr[p] & 15, ob = attr[p] >> 4;
        uint64_t len = 0, raw = 0;
        uint32_t i;
        ntfs_run *r;
        ++p;
        if (!lb || lb > 8 || ob > 8 || lb + ob > alen - p) return FSX_ECORRUPT;
        for (i = 0; i < lb; ++i) len |= (uint64_t)attr[p + i] << (8 * i);
        for (i = 0; i < ob; ++i) raw |= (uint64_t)attr[p + lb + i] << (8 * i);
        p += lb + ob;
        if (!len || len > v->clusters || vcn > v->clusters * 64 - len) return FSX_ECORRUPT;
        if (ob) {
            if (ob < 8 && (raw >> (ob * 8 - 1))) raw |= ~(uint64_t)0 << (ob * 8);     /* sign extend */
            lcn = (int64_t)((uint64_t)lcn + raw);
            if (lcn < 0 || (uint64_t)lcn >= v->clusters || len > v->clusters - (uint64_t)lcn) return FSX_ECORRUPT;
        }
        if (s->nruns == s->cap) {
            const uint32_t cap = s->cap ? s->cap * 2 : 16;
            ntfs_run *grown;
            if (cap > NTFS_RUNS_MAX) return FSX_EUNSUPPORTED;
            grown = realloc(s->runs, cap * sizeof *grown);
            if (!grown) return FSX_ENOMEM;
            s->runs = grown;
            s->cap = cap;
        }
        r = &s->runs[s->nruns++];
        r->vcn = vcn;
        r->len = len;
        r->lcn = ob ? (uint64_t)lcn : 0;
        r->sparse = !ob;
        vcn += len;
    }
    s->next_vcn = vcn;
    return FSX_OK;
}

/* Reads file record n (in use, fixups applied). */
static inline int ntfs_record(ntfs_vol *v, uint64_t n, uint8_t *rec)
{
    int r;
    if (n >= v->mft.size / v->rec_size) return FSX_ECORRUPT;
    if ((r = ntfs_stream_read(v, &v->mft, n * v->rec_size, rec, v->rec_size))) return r;
    if (memcmp(rec, "FILE", 4) || ntfs_fixup(rec, v->rec_size) || !(fsx16(rec + 22) & 1) ||
        fsx32(rec + 24) > v->rec_size || fsx16(rec + 20) >= fsx32(rec + 24) || (fsx16(rec + 20) & 7))
        return FSX_ECORRUPT;
    return FSX_OK;
}

/* Steps through a record's attributes: *at starts at 0. Returns 1 with an attribute, 0 at the end, < 0 if damaged. */
static inline int ntfs_attr(const uint8_t *rec, uint32_t *at, const uint8_t **attr, uint32_t *alen)
{
    const uint32_t used = fsx32(rec + 24);
    uint32_t p = *at ? *at : fsx16(rec + 20), len;
    const uint8_t *a;
    if (p > used || used - p < 4) return FSX_ECORRUPT;
    a = rec + p;
    if (fsx32(a) == 0xffffffffu) return 0;
    if (used - p < 24) return FSX_ECORRUPT;
    len = fsx32(a + 4);
    if (len < 24 || (len & 7) || len > used - p) return FSX_ECORRUPT;
    if (a[8]) { if (len < 64) return FSX_ECORRUPT; }
    else if (fsx16(a + 20) > len || fsx32(a + 16) > len - fsx16(a + 20)) return FSX_ECORRUPT;
    if ((uint32_t)a[9] * 2 > len || fsx16(a + 10) > len - (uint32_t)a[9] * 2) return FSX_ECORRUPT;
    *attr = a;
    *alen = len;
    *at = p + len;
    return 1;
}

static inline int ntfs_attr_named(const uint8_t *a, const char *name)
{
    const uint32_t n = a[9];
    const uint8_t *p = a + fsx16(a + 10);
    uint32_t i;
    for (i = 0; i < n; ++i)
        if (!name[i] || fsx16(p + i * 2) != (uint8_t)name[i]) return 0;
    return !name[n];
}

/* Adds one attribute piece (resident value or runs) to a stream. */
static inline int ntfs_piece(ntfs_vol *v, ntfs_stream *s, const uint8_t *a, uint32_t alen)
{
    if (!a[8]) {
        const uint32_t n = fsx32(a + 16);
        if (s->present) return FSX_ECORRUPT;
        s->resident = malloc(n ? n : 1);
        if (!s->resident) return FSX_ENOMEM;
        memcpy(s->resident, a + fsx16(a + 20), n);
        s->size = s->init = n;
        s->is_resident = 1;
        s->present = 1;
        s->flags = fsx16(a + 12);
        return FSX_OK;
    }
    if (s->is_resident) return FSX_ECORRUPT;
    if (!fsx64(a + 16)) {                                   /* the first piece carries the sizes */
        const uint64_t size = fsx64(a + 48), init = fsx64(a + 56);
        if (s->present || init > size || size > v->clusters * v->cluster_bytes * 64) return FSX_ECORRUPT;
        s->size = size;
        s->init = init;
        s->flags = fsx16(a + 12);
        s->present = 1;
    } else if (!s->present) return FSX_ECORRUPT;
    return ntfs_runs_add(v, s, a, alen);
}

/* The attribute of the given type and name of file record n, following an attribute list into extension records. */
static inline int ntfs_gather(ntfs_vol *v, uint64_t n, uint32_t type, const char *name, ntfs_stream *s)
{
    uint8_t *rec, *ext = 0, *list = 0;
    const uint8_t *a;
    uint32_t at = 0, alen;
    ntfs_stream al;
    int r;
    memset(s, 0, sizeof *s);
    memset(&al, 0, sizeof al);
    rec = malloc(v->rec_size);
    if (!rec) return FSX_ENOMEM;
    if ((r = ntfs_record(v, n, rec))) goto out;
    while ((r = ntfs_attr(rec, &at, &a, &alen)) == 1)
        if (fsx32(a) == 0x20) {                             /* $ATTRIBUTE_LIST: it names every piece */
            if ((r = ntfs_piece(v, &al, a, alen))) goto out;
        }
    if (r < 0) goto out;
    if (!al.present) {
        at = 0;
        while ((r = ntfs_attr(rec, &at, &a, &alen)) == 1)
            if (fsx32(a) == type && ntfs_attr_named(a, name) && (r = ntfs_piece(v, s, a, alen))) goto out;
    } else {
        uint32_t p = 0, len;
        if (al.size > NTFS_AL_MAX) { r = FSX_EUNSUPPORTED; goto out; }
        list = malloc(al.size ? al.size : 1);
        ext = malloc(v->rec_size);
        if (!list || !ext) { r = FSX_ENOMEM; goto out; }
        if ((r = ntfs_stream_read(v, &al, 0, list, (uint32_t)al.size))) goto out;
        for (; al.size - p >= 26; p += len) {
            const uint8_t *e = list + p;
            uint64_t ref, vcn;
            const uint8_t *src;
            uint32_t i, eat = 0, elen;
            int found = 0;
            len = fsx16(e + 4);
            if (len < 26 || len > al.size - p || (uint32_t)e[7] + e[6] * 2u > len) { r = FSX_ECORRUPT; goto out; }
            if (fsx32(e) != type) continue;
            for (i = 0; i < e[6] && name[i] && fsx16(e + e[7] + i * 2) == (uint8_t)name[i]; ++i) ;
            if (i != e[6] || name[i]) continue;
            vcn = fsx64(e + 8);
            ref = fsx64(e + 16) & NTFS_REC_MASK;
            if (ref == n) src = rec;
            else {
                if ((r = ntfs_record(v, ref, ext))) goto out;
                if ((fsx64(ext + 32) & NTFS_REC_MASK) != n) { r = FSX_ECORRUPT; goto out; }
                src = ext;
            }
            while ((r = ntfs_attr(src, &eat, &a, &elen)) == 1)
                if (fsx32(a) == type && ntfs_attr_named(a, name) && fsx16(a + 14) == fsx16(e + 24) &&
                    (!a[8] || fsx64(a + 16) == vcn)) {
                    if ((r = ntfs_piece(v, s, a, elen))) goto out;
                    found = 1;
                    break;
                }
            if (r < 0) goto out;
            if (!found) { r = FSX_ECORRUPT; goto out; }
        }
    }
    if (r > 0) r = 0;
    /* every byte below the initialised size must be mapped */
    if (!r && s->present && !s->is_resident && s->init &&
        (s->next_vcn < (s->init - 1) / v->cluster_bytes + 1))
        r = FSX_ECORRUPT;
out:
    ntfs_stream_free(&al);
    free(rec);
    free(ext);
    free(list);
    if (r) ntfs_stream_free(s);
    return r < 0 ? r : FSX_OK;
}

static inline int ntfs_size_code(uint8_t raw, uint32_t cluster_bytes, uint32_t *out)
{
    const int8_t c = (int8_t)raw;
    uint64_t n;
    if (c > 0) n = (uint64_t)c * cluster_bytes;
    else if (c < 0 && c >= -20) n = 1u << -c;
    else return -1;
    if (n < 512 || n > 65536 || !fsx_pow2((uint32_t)n)) return -1;
    *out = (uint32_t)n;
    return 0;
}

static inline int ntfs_open(ntfs_vol *v, const dv_src *src)
{
    uint8_t b[512], *rec = 0;
    uint32_t bps, spc, at = 0, alen;
    uint64_t sectors, mft_lcn;
    const uint8_t *a;
    ntfs_stream first;
    int r;
    memset(v, 0, sizeof *v);
    v->src = *src;
    if (dv_get(src, 0, b, sizeof b)) return FSX_EIO;
    if (!ntfs_is(b)) return FSX_EFORMAT;
    bps = fsx16(b + 11);
    spc = b[13] <= 0x80 ? b[13] : 256 - b[13] < 16 ? 1u << (256 - b[13]) : 0;
    if (bps < 512 || bps > 4096 || !fsx_pow2(bps) || !fsx_pow2(spc) || (uint64_t)bps * spc > (2u << 20))
        return FSX_ECORRUPT;
    v->cluster_bytes = bps * spc;
    sectors = fsx64(b + 40);
    if (sectors > src->size / bps) return FSX_ECORRUPT;
    v->clusters = sectors / spc;
    mft_lcn = fsx64(b + 48);
    if (!v->clusters || mft_lcn >= v->clusters || ntfs_size_code(b[64], v->cluster_bytes, &v->rec_size) ||
        ntfs_size_code(b[68], v->cluster_bytes, &v->index_size))
        return FSX_ECORRUPT;
    /* Record 0 is $MFT itself and lies at the start of it; its $DATA maps the rest. */
    rec = malloc(v->rec_size);
    if (!rec) return FSX_ENOMEM;
    if (dv_get(src, mft_lcn * v->cluster_bytes, rec, v->rec_size)) { r = FSX_EIO; goto out; }
    if (memcmp(rec, "FILE", 4) || ntfs_fixup(rec, v->rec_size) || fsx32(rec + 24) > v->rec_size ||
        fsx16(rec + 20) >= fsx32(rec + 24)) { r = FSX_ECORRUPT; goto out; }
    memset(&first, 0, sizeof first);
    while ((r = ntfs_attr(rec, &at, &a, &alen)) == 1)
        if (fsx32(a) == 0x80 && !a[9] && a[8]) { r = ntfs_piece(v, &first, a, alen); break; }
    if (r < 0 || !first.present || first.size < 16 * v->rec_size) {
        ntfs_stream_free(&first);
        r = r < 0 ? r : FSX_ECORRUPT;
        goto out;
    }
    /* A very fragmented MFT continues in extension records that its first piece already maps. */
    v->mft = first;
    if (v->mft.init > v->mft.next_vcn * v->cluster_bytes) v->mft.init = v->mft.next_vcn * v->cluster_bytes;
    memset(&first, 0, sizeof first);
    r = ntfs_gather(v, 0, 0x80, "", &first);
    if (!r) {
        if (!first.present || first.is_resident) r = FSX_ECORRUPT;
        else { ntfs_stream_free(&v->mft); v->mft = first; }
    }
    if (r) ntfs_stream_free(&first);
out:
    free(rec);
    if (r) ntfs_close(v);
    return r;
}

/* One $FILE_NAME index entry to an fsx_entry. Returns 1 to report it. */
static inline int ntfs_entry(const uint8_t *ent, uint32_t key_len, int in_root, fsx_entry *e)
{
    const uint8_t *k = ent + 16;
    uint32_t n, i, attrs;
    if (key_len < 66) return -1;
    n = k[64];
    if (!n || 66 + n * 2 > key_len) return -1;
    if (k[65] == 2) return 0;                       /* the 8.3 alias of a long name */
    memset(e, 0, sizeof *e);
    e->id = fsx64(ent) & NTFS_REC_MASK;
    if (e->id < 16) return 0;                       /* $MFT, $Bitmap, ... and the root itself */
    for (i = 0; i < n; ++i) e->name[i] = fsx16(k + 66 + i * 2);
    e->name_len = n;
    if (!fsx_name_ok(e->name, n) || (in_root && e->name[0] == '$')) return 0;
    attrs = fsx32(k + 56);
    if (attrs & 0x10000000u) e->flags |= FSX_DIR;
    if (attrs & 0x400u) e->flags |= FSX_LINK;
    if (attrs & (0x800u | 0x4000u) && !(e->flags & FSX_DIR)) e->flags |= FSX_UNREADABLE;
    e->size = e->valid = (e->flags & FSX_DIR) ? 0 : fsx64(k + 48);
    return 1;
}

typedef struct ntfs_walk {
    ntfs_vol *v;
    fsx_cb cb;
    void *ctx;
    uint32_t *skipped;
    uint64_t *stack;                /* index block VCNs still to read */
    uint32_t top, cap;
    uint8_t *seen;                  /* one bit per index block: each is read once */
    uint64_t blocks;
    uint32_t vcn_bytes;
    int in_root, stop;
} ntfs_walk;

/* The entries of one index node: `h` is its header, `room` the bytes from it to the end of the buffer. */
static inline int ntfs_node(ntfs_walk *w, const uint8_t *h, uint32_t room)
{
    uint32_t p, end;
    if (room < 16) return FSX_ECORRUPT;
    p = fsx32(h);
    end = fsx32(h + 4);
    if (p < 16 || end > room || p > end) return FSX_ECORRUPT;
    while (end - p >= 16) {
        const uint8_t *e = h + p;
        const uint32_t len = fsx16(e + 8), key = fsx16(e + 10), flags = fsx32(e + 12);
        fsx_entry out;
        if (len < 16 || (len & 7) || len > end - p) return FSX_ECORRUPT;
        if (flags & 1) {                                 /* a child block */
            const uint64_t vcn = fsx64(e + len - 8);
            const uint64_t byte = vcn * w->vcn_bytes, block = byte / w->v->index_size;
            if (len < 24 || byte % w->v->index_size || block >= w->blocks) return FSX_ECORRUPT;
            if (!(w->seen[block / 8] & (1u << (block % 8)))) {
                w->seen[block / 8] |= (uint8_t)(1u << (block % 8));
                if (w->top == w->cap) return FSX_ECORRUPT;
                w->stack[w->top++] = block;
            } else return FSX_ECORRUPT;                  /* two parents: not a tree */
        }
        if (flags & 2) break;                            /* the last entry has no key */
        if (key > len - 16) return FSX_ECORRUPT;
        {
            const int r = ntfs_entry(e, key, w->in_root, &out);
            if (r < 0) return FSX_ECORRUPT;
            if (r && w->cb(w->ctx, &out)) { w->stop = 1; return FSX_OK; }
            if (!r && w->skipped && (fsx64(e) & NTFS_REC_MASK) >= 16 && e[16 + 65] != 2) ++*w->skipped;
        }
        p += len;
    }
    return FSX_OK;
}

/* Lists a directory (dir == NULL: the root, record 5). */
static inline int ntfs_list(ntfs_vol *v, const fsx_entry *dir, fsx_cb cb, void *ctx, uint32_t *skipped)
{
    const uint64_t rec = dir ? dir->id : 5;
    ntfs_stream root, alloc;
    ntfs_walk w;
    uint8_t *block = 0;
    int r;
    if (skipped) *skipped = 0;
    if (dir && !(dir->flags & FSX_DIR)) return FSX_EFORMAT;
    if (dir && (dir->flags & FSX_LINK)) return FSX_EUNSUPPORTED;
    memset(&w, 0, sizeof w);
    memset(&alloc, 0, sizeof alloc);
    if ((r = ntfs_gather(v, rec, 0x90, "$I30", &root))) return r;
    if (!root.present || !root.is_resident || root.size < 32) { r = FSX_ECORRUPT; goto out; }
    if ((r = ntfs_gather(v, rec, 0xa0, "$I30", &alloc))) goto out;
    if (alloc.present && (alloc.is_resident || alloc.size > NTFS_INDEX_MAX)) { r = FSX_ECORRUPT; goto out; }
    w.v = v;
    w.cb = cb;
    w.ctx = ctx;
    w.skipped = skipped;
    w.in_root = rec == 5;
    w.vcn_bytes = v->index_size >= v->cluster_bytes ? v->cluster_bytes : 512;
    w.blocks = alloc.present ? alloc.size / v->index_size : 0;
    if (w.blocks) {
        w.cap = (uint32_t)w.blocks;
        w.stack = malloc(w.cap * sizeof *w.stack);
        w.seen = calloc(1, (size_t)(w.blocks / 8 + 1));
        block = malloc(v->index_size);
        if (!w.stack || !w.seen || !block) { r = FSX_ENOMEM; goto out; }
    }
    if ((r = ntfs_node(&w, root.resident + 16, (uint32_t)root.size - 16))) goto out;
    while (w.top && !w.stop) {
        const uint64_t b = w.stack[--w.top];
        if ((r = ntfs_stream_read(v, &alloc, b * v->index_size, block, v->index_size))) goto out;
        if (memcmp(block, "INDX", 4) || ntfs_fixup(block, v->index_size) ||
            fsx64(block + 16) * w.vcn_bytes != b * v->index_size) { r = FSX_ECORRUPT; goto out; }
        if ((r = ntfs_node(&w, block + 24, v->index_size - 24))) goto out;
    }
out:
    ntfs_stream_free(&root);
    ntfs_stream_free(&alloc);
    free(w.stack);
    free(w.seen);
    free(block);
    return r;
}

/* Reads up to len bytes at off; *got receives the count (0 at the end of the file). */
static inline int ntfs_read(ntfs_vol *v, const fsx_entry *e, uint64_t off, void *buf, uint32_t len, uint32_t *got)
{
    int r;
    *got = 0;
    if (e->flags & FSX_DIR) return FSX_EFORMAT;
    if (e->flags & (FSX_UNREADABLE | FSX_LINK)) return FSX_EUNSUPPORTED;
    if (!v->file_valid || v->file_id != e->id) {
        ntfs_stream_free(&v->file);
        v->file_valid = 0;
        if ((r = ntfs_gather(v, e->id, 0x80, "", &v->file))) return r;
        if (!v->file.present) return FSX_ECORRUPT;
        v->file_id = e->id;
        v->file_valid = 1;
    }
    if (v->file.flags & (0x00ffu | 0x4000u)) return FSX_EUNSUPPORTED;    /* compressed or encrypted */
    if (off >= v->file.size) return FSX_OK;
    if (len > v->file.size - off) len = (uint32_t)(v->file.size - off);
    if ((r = ntfs_stream_read(v, &v->file, off, buf, len))) return r;
    *got = len;
    return FSX_OK;
}
#endif
