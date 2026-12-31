/* SPDX-License-Identifier: GPL-2.0-only
 * A/B system slots on the installed EFI System Partition, and the signed update package that fills them.
 *
 * ESP layout of an installed disk:
 *   \SHZDOS\KERNEL64S.BIN, WIN64.IMG, SHZBOOT.MAN        the factory system (written by the installer, never
 *                                                         rewritten; BIOS boot and recovery use it)
 *   \SHZDOS\UPDATE\SLOT.BIN                               two copies of shz_slot_record_t
 *   \SHZDOS\UPDATE\A\ and \B\ KERNEL64S.BIN, WIN64.IMG,   update slots, preallocated at their full capacity by the
 *                             SHZBOOT.MAN                 installer: an update only overwrites their data sectors,
 *                                                         never the FAT or a directory
 * The loader boots the pending slot while it has tries left, else the active one, else the factory system. The
 * running system confirms a pending slot; an unconfirmed one is dropped after SHZ_SLOT_TRIES boots.
 *
 * Record updates are power-loss safe: a writer overwrites the older of the two copies with a higher sequence number,
 * and readers take the valid copy with the highest one. All fields are little endian.
 */
#ifndef SHZ_SLOT_H
#define SHZ_SLOT_H
#include <stdint.h>
#include <stddef.h>

enum { SHZ_SLOT_FACTORY = 0, SHZ_SLOT_A = 1, SHZ_SLOT_B = 2 };
#define SHZ_SLOT_TRIES 3u
#define SHZ_SLOT_RECORD_BYTES 512u
#define SHZ_SLOT_FILE_BYTES (2u * SHZ_SLOT_RECORD_BYTES)
#define SHZ_SLOT_KERNEL_CAP (3u << 20)          /* K64_KERNEL_MAX */
#define SHZ_SLOT_INITRD_CAP (128u << 20)        /* K64_INITRD_MAX */
#define SHZ_SLOT_MANIFEST_CAP 4096u

typedef struct {
    uint64_t release;            /* release number of the installed update, 0: slot empty */
    uint32_t kernel_bytes, initrd_bytes, manifest_bytes, reserved;
} shz_slot_info_t;               /* 24 */

typedef struct {
    uint8_t magic[8];            /* "SHZSLOT1" */
    uint32_t version;            /* 1 */
    uint32_t bytes;              /* 512 */
    uint64_t sequence;           /* higher wins */
    uint8_t active;              /* confirmed system: SHZ_SLOT_* */
    uint8_t pending;             /* 0, or the slot an update was written to */
    uint8_t tries;               /* boots left for `pending` */
    uint8_t previous;            /* what a rollback returns to */
    uint32_t reserved0;
    shz_slot_info_t slot[2];     /* [0] = A, [1] = B */
    uint8_t reserved[428];
    uint32_t crc32;              /* of bytes [0, 508) */
} shz_slot_record_t;
_Static_assert(sizeof(shz_slot_record_t) == SHZ_SLOT_RECORD_BYTES, "slot record layout");
_Static_assert(offsetof(shz_slot_record_t, slot) == 32, "slot record layout");

static inline uint32_t shz_slot_crc32(const void *p, size_t n)
{
    const uint8_t *s = (const uint8_t *)p;
    uint32_t c = 0xffffffffu;
    size_t i;
    int k;
    for (i = 0; i < n; ++i) {
        c ^= s[i];
        for (k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    }
    return ~c;
}
static inline int shz_slot_id_ok(unsigned s) { return s <= SHZ_SLOT_B; }
static inline int shz_slot_info_ok(const shz_slot_info_t *i)
{
    return i->release && i->kernel_bytes >= 64 && i->kernel_bytes <= SHZ_SLOT_KERNEL_CAP && i->initrd_bytes &&
           i->initrd_bytes <= SHZ_SLOT_INITRD_CAP && i->manifest_bytes >= 96 && i->manifest_bytes <= SHZ_SLOT_MANIFEST_CAP;
}
static inline int shz_slot_record_valid(const shz_slot_record_t *r)
{
    static const char magic[8] = { 'S', 'H', 'Z', 'S', 'L', 'O', 'T', '1' };
    unsigned i;
    for (i = 0; i < 8; ++i)
        if (r->magic[i] != (uint8_t)magic[i]) return 0;
    if (r->version != 1 || r->bytes != SHZ_SLOT_RECORD_BYTES || r->crc32 != shz_slot_crc32(r, 508)) return 0;
    if (!shz_slot_id_ok(r->active) || !shz_slot_id_ok(r->pending) || !shz_slot_id_ok(r->previous)) return 0;
    if (r->active && !shz_slot_info_ok(&r->slot[r->active - 1])) return 0;
    if (r->pending && !shz_slot_info_ok(&r->slot[r->pending - 1])) return 0;
    return 1;
}
/* The record to use from the two copies in SLOT.BIN: index 0 or 1, or -1 when neither is valid (factory boot). */
static inline int shz_slot_current(const shz_slot_record_t copy[2])
{
    const int a = shz_slot_record_valid(&copy[0]), b = shz_slot_record_valid(&copy[1]);
    if (a && b) return copy[1].sequence > copy[0].sequence;
    return a ? 0 : b ? 1 : -1;
}
/* A fresh record that boots the factory system. */
static inline void shz_slot_empty(shz_slot_record_t *r)
{
    static const char magic[8] = { 'S', 'H', 'Z', 'S', 'L', 'O', 'T', '1' };
    uint8_t *p = (uint8_t *)r;
    size_t i;
    for (i = 0; i < sizeof *r; ++i) p[i] = 0;
    for (i = 0; i < 8; ++i) r->magic[i] = (uint8_t)magic[i];
    r->version = 1;
    r->bytes = SHZ_SLOT_RECORD_BYTES;
}
/* Finishes `next` (a changed copy of the current record) as the successor of `copy[cur]` (cur -1: none yet) and
 * returns the index of the copy to overwrite with it. */
static inline int shz_slot_seal(shz_slot_record_t *next, const shz_slot_record_t copy[2], int cur)
{
    next->sequence = cur < 0 ? 1 : copy[cur].sequence + 1;
    next->crc32 = shz_slot_crc32(next, 508);
    return cur < 0 ? 0 : 1 - cur;
}

/* ------------------------------------------------------------ update package ------------------------------------
 * File: shz_update_header_t (256 bytes), Ed25519 signature of those 256 bytes (64 bytes), zero padding to
 * SHZ_UPDATE_PAYLOAD_OFFSET, then the kernel, runtime image and unstamped boot manifest, each padded to 512 bytes. */
#define SHZ_UPDATE_PAYLOAD_OFFSET 512u
#define SHZ_UPDATE_SIG_BYTES 64u

typedef struct {
    uint8_t magic[8];            /* "SHZUPD01" */
    uint32_t version;            /* 1 */
    uint32_t bytes;              /* 256 */
    uint64_t release;            /* must exceed the running system's release */
    uint64_t kernel_bytes, initrd_bytes, manifest_bytes;
    uint8_t kernel_sha256[32], initrd_sha256[32], manifest_sha256[32];
    char version_name[32];       /* for people; NUL padded */
    uint8_t reserved[80];
} shz_update_header_t;
_Static_assert(sizeof(shz_update_header_t) == 256, "update header layout");

static inline int shz_update_header_ok(const shz_update_header_t *h)
{
    static const char magic[8] = { 'S', 'H', 'Z', 'U', 'P', 'D', '0', '1' };
    unsigned i;
    for (i = 0; i < 8; ++i)
        if (h->magic[i] != (uint8_t)magic[i]) return 0;
    for (i = 0; i < sizeof h->reserved; ++i)
        if (h->reserved[i]) return 0;
    return h->version == 1 && h->bytes == sizeof *h && h->release &&
           h->kernel_bytes >= 64 && h->kernel_bytes <= SHZ_SLOT_KERNEL_CAP &&
           h->initrd_bytes && h->initrd_bytes <= SHZ_SLOT_INITRD_CAP &&
           h->manifest_bytes >= 96 && h->manifest_bytes <= SHZ_SLOT_MANIFEST_CAP;
}

/* ------------------------------------------------------------ NtShzUpdate (kernel64/update_slots.c) --------------
 * NtShzUpdate(op, arg, buffer, length). Anyone may query; everything else needs an elevated administrator once
 * accounts exist, and no sandbox. */
enum {
    SHZ_UPDATE_QUERY = 0,        /* buffer <- shz_update_status_t */
    SHZ_UPDATE_BEGIN = 1,        /* buffer: header (256) + signature (64); verified, a slot is chosen */
    SHZ_UPDATE_WRITE = 2,        /* arg: SHZ_UPDATE_PART(part, byte offset, a multiple of 512); buffer, length */
    SHZ_UPDATE_COMMIT = 3,       /* reads the slot back, checks the hashes, makes it pending */
    SHZ_UPDATE_ROLLBACK = 4,     /* the next boot uses the previous system (or drops a pending one) */
    SHZ_UPDATE_CONFIRM = 5,      /* the running pending system works: keep it */
};
enum { SHZ_UPDATE_PART_KERNEL = 0, SHZ_UPDATE_PART_INITRD = 1, SHZ_UPDATE_PART_MANIFEST = 2 };
#define SHZ_UPDATE_PART(part, off) (((uint64_t)(part) << 56) | (uint64_t)(off))

enum {
    SHZ_UPDATE_F_SLOTS = 1,      /* this installation has update slots */
    SHZ_UPDATE_F_KEY = 2,        /* the kernel carries a key to verify updates with */
    SHZ_UPDATE_F_TRIAL = 4,      /* running a pending system that is not confirmed yet */
    SHZ_UPDATE_F_RECOVERY = 8,   /* started from the boot menu's recovery entry */
};
typedef struct {
    uint32_t size;               /* 64 */
    uint32_t flags;              /* SHZ_UPDATE_F_* */
    uint64_t release;            /* of the running kernel */
    uint8_t booted, active, pending, previous, tries, reserved0[3];
    uint64_t release_a, release_b;
    uint8_t reserved[24];
} shz_update_status_t;
_Static_assert(sizeof(shz_update_status_t) == 64, "update status layout");
#endif
