/* SPDX-License-Identifier: GPL-2.0-only -- game controller report formats (original code from published report layouts).
 * Pure functions, no I/O: the kernel's USB and HID input layers call them, and test_gamepad.c checks them on the host.
 * Every format is translated to XInput's state: buttons with XInput's bit values, triggers 0..255, sticks
 * -32768..32767 with right and up positive. */
#ifndef SHZ_GAMEPAD_H
#define SHZ_GAMEPAD_H
#include <stdint.h>
#include "laptop.h"

#define SHZPAD_UP 0x0001u
#define SHZPAD_DOWN 0x0002u
#define SHZPAD_LEFT 0x0004u
#define SHZPAD_RIGHT 0x0008u
#define SHZPAD_START 0x0010u
#define SHZPAD_BACK 0x0020u
#define SHZPAD_LS 0x0040u
#define SHZPAD_RS 0x0080u
#define SHZPAD_LB 0x0100u
#define SHZPAD_RB 0x0200u
#define SHZPAD_GUIDE 0x0400u
#define SHZPAD_A 0x1000u
#define SHZPAD_B 0x2000u
#define SHZPAD_X 0x4000u
#define SHZPAD_Y 0x8000u

struct shzpad_state {
    uint16_t buttons;
    uint8_t lt, rt;
    int16_t lx, ly, rx, ry;
};
#define SHZPAD_OUT_MAX 48u       /* longest output report any builder below writes */

/* Input parsers return 1 when `report` was an input report of that format and *state was updated, else 0.
 * *state is only written on success. */

/* Xbox 360 wired protocol (interface class FF/5D/01). */
int shzpad_x360_input(const uint8_t *report, uint32_t length, struct shzpad_state *state);
uint32_t shzpad_x360_rumble(uint8_t *out, uint16_t low, uint16_t high);
uint32_t shzpad_x360_led(uint8_t *out, unsigned slot);                  /* ring light: player slot+1 */

/* Xbox One / Series (GIP, class FF/47/D0). The guide button arrives in its own report, so *state is in/out. */
int shzpad_gip_input(const uint8_t *report, uint32_t length, struct shzpad_state *state);
uint32_t shzpad_gip_power_on(uint8_t *out);
/* The acknowledgement a guide-button report asks for; 0 when none is needed. */
uint32_t shzpad_gip_ack(const uint8_t *report, uint32_t length, uint8_t *out);
uint32_t shzpad_gip_rumble(uint8_t *out, uint8_t sequence, uint16_t low, uint16_t high);

/* Sony DualShock 4 and DualSense, over USB or Bluetooth's basic report 0x01. */
enum { SHZPAD_NOT_SONY = 0, SHZPAD_DS4 = 1, SHZPAD_DUALSENSE = 2 };
int shzpad_sony_kind(uint16_t vendor, uint16_t product);
int shzpad_sony_input(int kind, const uint8_t *report, uint32_t length, struct shzpad_state *state);
/* USB output report (starts with its report ID). */
uint32_t shzpad_sony_rumble(int kind, uint8_t *out, uint16_t low, uint16_t high);

/* Any other HID gamepad or joystick, through its parsed report descriptor. Sticks: X/Y left; Rx/Ry right when the
 * pad also has Z, else Z/Rz right. Buttons 1..13 = A B X Y LB RB LT RT Back Start LS RS Guide. */
int shzpad_hid_input(const struct shz_hid_layout *layout, const uint8_t *report, uint32_t length,
                     struct shzpad_state *state);
#endif
