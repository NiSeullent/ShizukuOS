/* SPDX-License-Identifier: GPL-2.0-only -- USB mass storage (usb_storage.c). */
#ifndef K64_USB_STORAGE_H
#define K64_USB_STORAGE_H
#include "../../drivers/xhci_usb/usb_function.h"
#include "blk.h"

extern const struct xhcih_class k64_ums_class;
void k64_ums_init(void);                /* before the USB thread starts */
void k64_ums_service(void);             /* USB thread, every turn: pending block requests and medium checks */
void k64_ums_idle(uint32_t ms);         /* USB thread: sleep until the next poll or the next block request */
/* BLK_CTL_EJECT / BLK_CTL_MOUNT on a whole USB disk, carried out by the usbdisk thread and waited for. The caller holds
 * no block-layer lock. 0 ok, -1 failed, -2 not a USB disk. */
int k64_ums_control(blk_dev_t *whole, unsigned op);
#endif
