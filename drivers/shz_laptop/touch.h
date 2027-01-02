/* SPDX-License-Identifier: GPL-2.0-only -- HID touch screen reports (digitizer page), every finger on the glass.
 * Pure functions: the kernel's HID input layer calls them, and test_touch.c checks them on the host. */
#ifndef SHZ_TOUCH_H
#define SHZ_TOUCH_H
#include <stdint.h>
#include "laptop.h"

struct shztouch_contact {
    uint8_t down;               /* 0: this finger has lifted */
    uint16_t id;                /* the device's contact identifier */
    uint16_t x, y;              /* 0..65535 across the screen */
};

struct shztouch_state {
    uint8_t remaining;          /* contacts still to come in later reports of a split frame */
    uint8_t count;              /* fingers on the glass */
    struct shztouch_contact finger[SHZ_HID_CONTACTS];
};

/* Applies one input report (with its report ID byte when the device numbers reports). Writes the fingers that landed,
 * moved or lifted to out[SHZ_HID_CONTACTS] and returns how many; 0 for reports of other collections, frames that change
 * nothing and anything malformed. */
uint32_t shztouch_report(const struct shz_hid_layout *, const uint8_t *report, uint32_t length, struct shztouch_state *,
                         struct shztouch_contact *out);
/* How many fingers the screen reports: the finger collections of its descriptor. */
uint32_t shztouch_fingers(const struct shz_hid_layout *);
#endif
