/* SPDX-License-Identifier: GPL-2.0-only -- USB mass storage (usb_storage.c). */
#ifndef K64_USB_STORAGE_H
#define K64_USB_STORAGE_H
#include "../../drivers/xhci_usb/usb_function.h"

extern const struct xhcih_class k64_ums_class;
void k64_ums_init(void);                /* before the USB thread starts */
void k64_ums_service(void);             /* USB thread, every turn: pending block requests and medium checks */
void k64_ums_idle(uint32_t ms);         /* USB thread: sleep until the next poll or the next block request */
#endif
