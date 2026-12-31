/* SPDX-License-Identifier: GPL-2.0-only -- USB game controllers with vendor protocols (Xbox 360, Xbox One/Series),
 * as a function class of the xHCI host. HID controllers go through hid_input.c instead. */
#ifndef K64_USB_XPAD_H
#define K64_USB_XPAD_H
#include "../../drivers/xhci_usb/usb_function.h"
extern const struct xhcih_class k64_xpad_class;
#endif
