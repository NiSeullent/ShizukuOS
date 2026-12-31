/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only access to file systems the kernel does not mount (exFAT, NTFS). The parsers run in user space, never write,
 * and reach the medium only through dv_get, which refuses any range outside the volume. */
#ifndef SHZ_FSX_H
#define SHZ_FSX_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct dv_src {
    void *ctx;
    int (*read)(void *ctx, uint64_t off, void *buf, uint32_t len);   /* 0 ok; off + len <= size is already checked */
    uint64_t size;                                                   /* bytes in the volume */
} dv_src;

static inline int dv_get(const dv_src *s, uint64_t off, void *buf, uint32_t len)
{
    if (off > s->size || len > s->size - off) return -1;
    return len ? s->read(s->ctx, off, buf, len) : 0;
}

static inline uint16_t fsx16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t fsx32(const uint8_t *p) { return fsx16(p) | (uint32_t)fsx16(p + 2) << 16; }
static inline uint64_t fsx64(const uint8_t *p) { return fsx32(p) | (uint64_t)fsx32(p + 4) << 32; }
static inline int fsx_pow2(uint32_t v) { return v && !(v & (v - 1)); }

#define FSX_NAME 256u
#define FSX_DIR 1u
#define FSX_CONTIGUOUS 2u            /* exFAT: the data is one run, the FAT is not used */
#define FSX_UNREADABLE 4u            /* compressed or encrypted: listed, never copied */
#define FSX_LINK 8u                  /* reparse point or symbolic link: listed, never followed */

typedef struct fsx_entry {
    uint16_t name[FSX_NAME];         /* UTF-16, terminated */
    uint32_t name_len, flags;
    uint64_t size, valid;            /* bytes; exFAT data past `valid` reads as zeros */
    uint64_t id;                     /* exFAT: first cluster. NTFS: MFT record number */
} fsx_entry;

typedef int (*fsx_cb)(void *ctx, const fsx_entry *e);                /* nonzero stops the listing */

enum { FSX_OK = 0, FSX_EIO = -1, FSX_EFORMAT = -2, FSX_ECORRUPT = -3, FSX_ENOMEM = -4, FSX_EUNSUPPORTED = -5 };

/* A name a copy may create on a Windows volume: no separators, device punctuation or control characters, not . or .. */
static inline int fsx_name_ok(const uint16_t *n, uint32_t len)
{
    uint32_t i;
    if (!len || len >= FSX_NAME) return 0;
    if (n[0] == '.' && (len == 1 || (len == 2 && n[1] == '.'))) return 0;
    for (i = 0; i < len; ++i)
        if (n[i] < 0x20 || n[i] == '\\' || n[i] == '/' || n[i] == ':' || n[i] == '*' || n[i] == '?' || n[i] == '"' ||
            n[i] == '<' || n[i] == '>' || n[i] == '|')
            return 0;
    return 1;
}
#endif
