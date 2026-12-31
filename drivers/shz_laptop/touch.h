/* SPDX-License-Identifier: GPL-2.0-only -- HID touch screen reports (digitizer page), one finger followed as a pointer.
 * A pure function: the kernel's HID input layer calls it, and test_touch.c checks it on the host. */
#ifndef SHZ_TOUCH_H
#define SHZ_TOUCH_H
#include <stdint.h>
#include "laptop.h"

struct shztouch_state {
    uint8_t down;               /* the followed finger is on the glass */
    uint8_t wait_lift;          /* it lifted while others stayed: ignore them until the glass is clear */
    uint16_t id;                /* its contact identifier while down */
    uint16_t x, y;              /* 0..65535 across the screen; the last position stays after lifting */
};

/* Applies one input report (with its report ID byte when the device numbers reports). Returns 1 when `state` changed,
 * 0 for reports of other collections, other fingers and anything malformed. The first finger down is followed until it
 * lifts. Fingers that come later are ignored, also after the first one lifted: the next press needs a clear glass,
 * so a resting second finger never clicks. */
int shztouch_report(const struct shz_hid_layout *, const uint8_t *report, uint32_t length, struct shztouch_state *);
#endif
