/* SPDX-License-Identifier: GPL-2.0-only -- original USB boot-keyboard to PS/2 set 1 translation. */
#ifndef SHIZUKU_XHCI_HID_KEYBOARD_H
#define SHIZUKU_XHCI_HID_KEYBOARD_H
#include <stdint.h>

#define HIDKBD_REPEAT_DELAY_US 500000u
#define HIDKBD_REPEAT_PERIOD_US 33000u
#define HIDKBD_PLAIN 0u
#define HIDKBD_E0 1u            /* E0-prefixed scan code */
#define HIDKBD_PAUSE 2u         /* the E1 1D 45 Pause sequence; scan is 0x45 */

/* One state per keyboard interface, zero initialized. A USB keyboard does not
 * repeat keys by itself, so hidkbd_tick() produces the typematic repeats. */
struct hidkbd {
    uint8_t modifiers,keys[6],repeat;
    uint64_t repeat_at_us;
};
struct hidkbd_sink {
    void *context;
    void (*key)(void *,uint8_t scan,uint32_t prefix,int up);
};
/* report: modifiers, reserved, six usage codes (the HID boot report). */
void hidkbd_report(struct hidkbd *,const uint8_t report[8],uint64_t now_us,const struct hidkbd_sink *);
void hidkbd_tick(struct hidkbd *,uint64_t now_us,const struct hidkbd_sink *);
void hidkbd_release(struct hidkbd *,const struct hidkbd_sink *);
/* Scan code and prefix of a keyboard-page usage; 0 if the key has none. */
int hidkbd_scan(uint8_t usage,uint8_t *scan,uint32_t *prefix);
#endif
