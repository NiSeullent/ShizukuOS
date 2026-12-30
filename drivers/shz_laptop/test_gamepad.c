/* SPDX-License-Identifier: GPL-2.0-only -- host checks of the game controller report formats. */
#include "gamepad.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define C(x) do { ++checks; assert(x); } while(0)

/* A plain HID pad: 12 buttons, a 4-bit hat with a null state, X Y Z Rz bytes; report ID 1. */
static const uint8_t generic[] = {
    0x05,0x01,0x09,0x05,0xa1,0x01,0x85,0x01,
    0x05,0x09,0x19,0x01,0x29,0x0c,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x0c,0x81,0x02,
    0x05,0x01,0x09,0x39,0x15,0x00,0x25,0x07,0x75,0x04,0x95,0x01,0x81,0x42,
    0x09,0x30,0x09,0x31,0x09,0x32,0x09,0x35,0x15,0x00,0x26,0xff,0x00,0x75,0x08,0x95,0x04,0x81,0x02,
    0x85,0x02,0x06,0x00,0xff,0x09,0x01,0x75,0x08,0x95,0x01,0x81,0x02,
    0xc0 };
/* An Xbox-like HID pad: Rx Ry right stick, Z and Rz triggers. */
static const uint8_t xlike[] = {
    0x05,0x01,0x09,0x05,0xa1,0x01,
    0x09,0x30,0x09,0x31,0x09,0x33,0x09,0x34,0x09,0x32,0x09,0x35,
    0x15,0x00,0x27,0xff,0xff,0x00,0x00,0x75,0x10,0x95,0x06,0x81,0x02,
    0x05,0x09,0x19,0x01,0x29,0x08,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
    0xc0 };

int main(void)
{
    struct shzpad_state s;
    struct shz_hid_layout l;
    uint8_t out[SHZPAD_OUT_MAX];

    {   /* Xbox 360: A + d-pad up + guide, full left trigger, stick left/up */
        const uint8_t r[20] = { 0x00, 0x14, 0x01, 0x14, 0xff, 0x40, 0x00, 0x80, 0xff, 0x7f, 0x01, 0x00, 0xfe, 0xff };
        memset(&s, 0, sizeof s);
        C(shzpad_x360_input(r, 20, &s) == 1);
        C(s.buttons == (SHZPAD_UP | SHZPAD_GUIDE | SHZPAD_A));
        C(s.lt == 255 && s.rt == 64 && s.lx == -32768 && s.ly == 32767 && s.rx == 1 && s.ry == -2);
        C(shzpad_x360_input(r, 13, &s) == 0);
        C(shzpad_x360_input((const uint8_t[14]){ 0x08, 0x14 }, 14, &s) == 0);     /* a status message */
        C(shzpad_x360_rumble(out, 0x1234, 0xabcd) == 8 && out[1] == 8 && out[3] == 0x12 && out[4] == 0xab);
        C(shzpad_x360_led(out, 1) == 3 && out[2] == 0x07);
    }
    {   /* Xbox One */
        uint8_t r[18] = { 0x20, 0x00, 0x01, 0x0e, 0x14, 0x31, 0xff, 0x03, 0x00, 0x00, 0x00, 0x40, 0x00, 0xc0 };
        const uint8_t guide[6] = { 0x07, 0x30, 0x05, 0x02, 0x01, 0x5b };
        memset(&s, 0, sizeof s);
        C(shzpad_gip_input(r, 18, &s) == 1);
        C(s.buttons == (SHZPAD_START | SHZPAD_A | SHZPAD_UP | SHZPAD_LB | SHZPAD_RB));
        C(s.lt == 255 && s.rt == 0 && s.lx == 0x4000 && s.ly == -0x4000);
        C(shzpad_gip_input(guide, 6, &s) == 1 && (s.buttons & SHZPAD_GUIDE) && (s.buttons & SHZPAD_A));
        C(shzpad_gip_input(r, 18, &s) == 1 && (s.buttons & SHZPAD_GUIDE));         /* kept until its own report */
        C(shzpad_gip_ack(guide, 6, out) == 13 && out[0] == 0x01 && out[2] == 0x05 && out[5] == 0x07);
        C(shzpad_gip_ack(r, 18, out) == 0);
        C(shzpad_gip_power_on(out) == 5 && out[0] == 0x05);
        C(shzpad_gip_rumble(out, 3, 65535, 0) == 13 && out[2] == 3 && out[8] == 100 && out[9] == 0);
    }
    {   /* DualShock 4 */
        uint8_t r[64] = { 0x01, 0x00, 0x00, 0xff, 0xff, 0x28 /* hat released + cross */, 0x21, 0x01, 0x80, 0xff };
        r[5] = 0x28;
        memset(&s, 0, sizeof s);
        C(shzpad_sony_kind(0x054c, 0x09cc) == SHZPAD_DS4 && shzpad_sony_kind(0x054c, 0x0ce6) == SHZPAD_DUALSENSE);
        C(shzpad_sony_kind(0x045e, 0x028e) == SHZPAD_NOT_SONY);
        C(shzpad_sony_input(SHZPAD_DS4, r, 64, &s) == 1);
        C(s.buttons == (SHZPAD_A | SHZPAD_LB | SHZPAD_START | SHZPAD_GUIDE));
        C(s.lt == 0x80 && s.rt == 0xff && s.lx == -32768 && s.ly == 32767 && s.rx == 32767 && s.ry == -32768);
        r[5] = 0x02;                                                              /* hat right, no face button */
        C(shzpad_sony_input(SHZPAD_DS4, r, 64, &s) == 1 && (s.buttons & SHZPAD_RIGHT) && !(s.buttons & SHZPAD_A));
        C(shzpad_sony_input(SHZPAD_DS4, r, 9, &s) == 0);
        C(shzpad_sony_rumble(SHZPAD_DS4, out, 0xff00, 0x8000) == 32 && out[0] == 5 && out[4] == 0x80 && out[5] == 0xff);
    }
    {   /* DualSense: full report, then Bluetooth's basic one */
        uint8_t r[64] = { 0x01, 0x80, 0x80, 0x80, 0x80, 0x10, 0x20, 0x07, 0x88, 0x40, 0x00 };
        memset(&s, 0, sizeof s);
        C(shzpad_sony_input(SHZPAD_DUALSENSE, r, 64, &s) == 1);
        C(s.buttons == (SHZPAD_Y | SHZPAD_LS) && s.lt == 0x10 && s.rt == 0x20);
        C(s.lx > -300 && s.lx < 300 && s.ly > -300 && s.ly < 300);
        C(shzpad_sony_input(SHZPAD_DUALSENSE, r, 10, &s) == 1 && s.lt == r[8]);
        C(shzpad_sony_rumble(SHZPAD_DUALSENSE, out, 0x4000, 0x2000) == 48 && out[0] == 2 && out[3] == 0x20 && out[4] == 0x40);
    }
    {   /* generic HID */
        const uint8_t rest[7] = { 1, 0x00, 0x80 /* hat null */, 128, 128, 128, 128 };
        const uint8_t busy[7] = { 1, 0x41, 0x22 /* buttons 10; hat right */, 255, 0, 0, 255 };
        const uint8_t vendor[2] = { 2, 9 };
        C(shz_hid_parse_report(generic, sizeof generic, &l) == SHZ_DRIVER_OK && l.gamepad && !l.pointer && !l.keyboard);
        memset(&s, 0x55, sizeof s);
        C(shzpad_hid_input(&l, rest, 7, &s) == 1);
        C(s.buttons == 0 && s.lt == 0 && s.rt == 0 && s.lx < 300 && s.lx > -300 && s.ry < 300 && s.ry > -300);
        C(shzpad_hid_input(&l, busy, 7, &s) == 1);
        C(s.buttons == (SHZPAD_A | SHZPAD_START | SHZPAD_RIGHT));
        C(s.lt == 255 && s.lx == 32767 && s.ly == 32767 && s.rx == -32768 && s.ry == -32768);
        C(shzpad_hid_input(&l, vendor, 2, &s) == 0);
        C(shzpad_hid_input(&l, busy, 6, &s) == 0);
    }
    {
        const uint8_t r[13] = { 0xff,0xff, 0x00,0x00, 0x00,0x80, 0xff,0xff, 0xff,0xff, 0x00,0x00, 0x81 };
        C(shz_hid_parse_report(xlike, sizeof xlike, &l) == SHZ_DRIVER_OK && l.gamepad);
        C(shzpad_hid_input(&l, r, 13, &s) == 1);
        C(s.lx == 32767 && s.ly == 32767 && s.rx == 0 && s.ry == -32768 && s.lt == 255 && s.rt == 0);
        C(s.buttons == SHZPAD_A);                                                  /* button 8 is the digital RT */
    }
    printf("gamepad formats: %u assertions PASS\n", checks);
    return 0;
}
