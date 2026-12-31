/* SPDX-License-Identifier: GPL-2.0-only -- USB mass storage: SCSI commands over the Bulk-Only Transport.
 *
 * The protocol only: the two bulk pipes and the reset are callbacks, so the same code runs on the kernel's USB thread
 * and against the host model in test_usb_msc.c. Everything a device sends is checked before it is used. */
#ifndef SHIZUKU_USB_MSC_H
#define SHIZUKU_USB_MSC_H
#include <stdint.h>

#define SHZMSC_OK 0
#define SHZMSC_CHECK 1          /* the device refused the command; sense_key/asc/ascq say why */
#define SHZMSC_TRANSPORT (-1)   /* the pipes failed or the device broke the protocol (a reset was attempted) */
#define SHZMSC_CHANGED (-2)     /* the medium may have been exchanged: nothing more may be written to it */
#define SHZMSC_INVALID (-3)

struct shzmsc_io {
    void *context;
    /* One transfer on the bulk IN (in != 0) or OUT pipe. 0 on success; a short IN is success with *actual < length.
     * A stalled pipe is already cleared when this returns nonzero. */
    int (*bulk)(void *context, int in, void *data, uint32_t length, uint32_t *actual);
    void (*reset)(void *context);               /* Bulk-Only Mass Storage Reset, then clear both halts */
};

struct shzmsc {
    struct shzmsc_io io;
    uint32_t tag;
    uint8_t lun, sense_key, asc, ascq;
    uint8_t type, removable, write_protected;
    uint32_t block_size;
    uint64_t blocks;
    char model[25];                             /* vendor and product from INQUIRY, printable ASCII */
};

void shzmsc_init(struct shzmsc *m, const struct shzmsc_io *io, uint8_t lun);
/* One command with its data stage. *residue (when given) is the number of bytes NOT transferred. */
int shzmsc_command(struct shzmsc *m, const uint8_t *cdb, uint32_t cdb_length, void *data, uint32_t length, int in,
                   uint32_t *residue);
int shzmsc_inquiry(struct shzmsc *m);           /* sets type, removable, model */
int shzmsc_ready(struct shzmsc *m);             /* TEST UNIT READY */
int shzmsc_capacity(struct shzmsc *m);          /* sets block_size, blocks; SHZMSC_INVALID for values it cannot use */
void shzmsc_write_protect(struct shzmsc *m);    /* MODE SENSE: sets write_protected (stays 0 when unsupported) */
/* Whole blocks. length = count * block_size <= 65536. Success only when every byte moved. */
int shzmsc_read(struct shzmsc *m, uint64_t lba, uint32_t count, void *data);
int shzmsc_write(struct shzmsc *m, uint64_t lba, uint32_t count, const void *data);
int shzmsc_flush(struct shzmsc *m);             /* SYNCHRONIZE CACHE; a device without the command counts as flushed */
/* Nonzero when the last refusal said there is no medium (an empty card reader). */
int shzmsc_no_medium(const struct shzmsc *m);
#endif
