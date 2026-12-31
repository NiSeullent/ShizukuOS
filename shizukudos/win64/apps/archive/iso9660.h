/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only ISO 9660 (with Joliet long names) for opening disc images in the archive program. Written from ECMA-119.
 * A disc image is an untrusted file: every read is bounds checked by the caller's read callback, directory records
 * are checked against their sector, depth, entry and directory counts are limited, and a directory is walked once.
 * Pure C; tests/test_iso9660.c fuzzes it on the host. */
#ifndef ISO9660_H
#define ISO9660_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ISO_SECTOR 2048u
#define ISO_NAME 260
#define ISO_MAX_DEPTH 16
#define ISO_MAX_DIRS 1024
#define ISO_MAX_DIR_BYTES (4u * 1024 * 1024)

typedef struct iso_entry {
    uint16_t path[ISO_NAME];       /* "folder/name", UTF-16 units; a folder ends in '/' */
    uint64_t offset;               /* bytes from the start of the image */
    uint32_t size;
    int is_dir;
} iso_entry;

/* 1 = exactly len bytes at off were read */
typedef int (*iso_read_fn)(void *ctx, uint64_t off, void *buf, uint32_t len);
typedef int (*iso_entry_fn)(void *ctx, const iso_entry *e);    /* 0 stops the walk */

typedef struct iso_walk {
    iso_read_fn read;
    iso_entry_fn entry;
    void *ctx;
    uint64_t size;                 /* of the image */
    int joliet;
    uint32_t seen[ISO_MAX_DIRS];
    int nseen;
    int skipped;                   /* records left out: bad, too deep, too long, or multi-extent */
    iso_entry e;                   /* e.path also holds the folder prefix during the walk */
} iso_walk;

static inline uint32_t iso_le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Appends one record's name to the folder prefix of length at; returns the new length or 0. */
static inline int iso_name(iso_walk *w, int at, const uint8_t *id, int idlen)
{
    int i, n = at, step = w->joliet ? 2 : 1;
    if (w->joliet && (idlen & 1)) return 0;
    for (i = 0; i + step <= idlen; i += step) {
        uint16_t c = w->joliet ? (uint16_t)(id[i] << 8 | id[i + 1]) : id[i];
        if (c == ';') break;                                /* version number */
        if (c < 32 || c == '/' || c == '\\') return 0;
        if (n >= ISO_NAME - 2) return 0;
        w->e.path[n++] = c;
    }
    if (!w->joliet && n > at + 1 && w->e.path[n - 1] == '.') --n;    /* "NAME." has no extension */
    if (n == at || (n == at + 1 && w->e.path[at] == '.') ||
        (n == at + 2 && w->e.path[at] == '.' && w->e.path[at + 1] == '.')) return 0;
    w->e.path[n] = 0;
    return n;
}

static inline int iso_dir(iso_walk *w, uint32_t lba, uint32_t bytes, int at, int depth)
{
    uint8_t s[ISO_SECTOR];
    uint32_t done;
    int i;
    if (depth > ISO_MAX_DEPTH || bytes > ISO_MAX_DIR_BYTES || (uint64_t)lba * ISO_SECTOR + bytes > w->size) {
        ++w->skipped;
        return 1;
    }
    for (i = 0; i < w->nseen; ++i)
        if (w->seen[i] == lba) return 1;
    if (w->nseen == ISO_MAX_DIRS) { ++w->skipped; return 1; }
    w->seen[w->nseen++] = lba;
    for (done = 0; done < bytes; done += ISO_SECTOR) {
        uint32_t p = 0;
        if (!w->read(w->ctx, (uint64_t)lba * ISO_SECTOR + done, s, ISO_SECTOR)) { ++w->skipped; return 1; }
        while (p + 33 < ISO_SECTOR && s[p]) {                /* records do not cross sectors */
            uint32_t len = s[p], extent, size;
            int idlen = s[p + 32], flags = s[p + 25], n;
            if (len < 34 || p + len > ISO_SECTOR || 33u + idlen > len) { ++w->skipped; break; }
            if (idlen == 1 && s[p + 33] <= 1) { p += len; continue; }    /* "." and ".." */
            extent = iso_le32(s + p + 2) + s[p + 1];
            size = iso_le32(s + p + 10);
            n = iso_name(w, at, s + p + 33, idlen);
            if (!n || (flags & 0x80) || (uint64_t)extent * ISO_SECTOR + size > w->size) {
                ++w->skipped;
            } else {
                w->e.is_dir = (flags & 2) != 0;
                w->e.offset = (uint64_t)extent * ISO_SECTOR;
                w->e.size = w->e.is_dir ? 0 : size;
                if (w->e.is_dir) { w->e.path[n++] = '/'; w->e.path[n] = 0; }
                if (!w->entry(w->ctx, &w->e)) return 0;
                if (w->e.is_dir && !iso_dir(w, extent, size, n, depth + 1)) return 0;
            }
            p += len;
        }
    }
    return 1;
}

/* 0 = not an ISO 9660 image; 1 = listed (w->skipped tells whether something was left out). The caller sets read,
 * entry, ctx and size in a zeroed *w. */
static inline int iso_list(iso_walk *w)
{
    uint8_t s[ISO_SECTOR];
    uint32_t root = 0, root_len = 0, jroot = 0, jroot_len = 0;
    int i;
    for (i = 16; i < 32; ++i) {                             /* volume descriptors */
        if (!w->read(w->ctx, (uint64_t)i * ISO_SECTOR, s, ISO_SECTOR) || memcmp(s + 1, "CD001", 5)) break;
        if (s[0] == 255) break;
        if (s[0] == 1 && !root) {
            root = iso_le32(s + 158) + s[157];
            root_len = iso_le32(s + 166);
        } else if (s[0] == 2 && s[88] == '%' && s[89] == '/' && (s[90] == '@' || s[90] == 'C' || s[90] == 'E')) {
            jroot = iso_le32(s + 158) + s[157];
            jroot_len = iso_le32(s + 166);
        }
    }
    if (!root) return 0;
    w->joliet = jroot != 0;
    iso_dir(w, jroot ? jroot : root, jroot ? jroot_len : root_len, 0, 0);
    return 1;
}
#endif
