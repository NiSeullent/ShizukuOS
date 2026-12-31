/* SPDX-License-Identifier: GPL-2.0-only -- host checks of touch.c against a two-finger touch screen descriptor. */
#include "touch.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define CHECK(x) do { assert(x); ++checks; } while (0)

#define FINGER 0x05,0x0d, 0x09,0x22, 0xa1,0x02, \
    0x09,0x42, 0x15,0x00, 0x25,0x01, 0x75,0x01, 0x95,0x01, 0x81,0x02, 0x95,0x07, 0x81,0x03, \
    0x09,0x51, 0x26,0xff,0x00, 0x75,0x08, 0x95,0x01, 0x81,0x02, \
    0x05,0x01, 0x26,0xff,0x0f, 0x75,0x10, 0x09,0x30, 0x81,0x02, 0x26,0xb7,0x0b, 0x09,0x31, 0x81,0x02, \
    0xc0

static const uint8_t screen[] = {
    0x05,0x0d, 0x09,0x04, 0xa1,0x01, 0x85,0x01,
    FINGER, FINGER,
    0x05,0x0d, 0x09,0x54, 0x15,0x00, 0x25,0x0a, 0x75,0x08, 0x95,0x01, 0x81,0x02,
    0xc0,
    /* the compatibility mouse many screens also describe */
    0x05,0x01, 0x09,0x02, 0xa1,0x01, 0x85,0x02, 0x05,0x09, 0x19,0x01, 0x29,0x01, 0x15,0x00, 0x25,0x01,
    0x75,0x01, 0x95,0x01, 0x81,0x02, 0x95,0x07, 0x81,0x03, 0x05,0x01, 0x09,0x30, 0x09,0x31, 0x26,0xff,0x7f,
    0x75,0x10, 0x95,0x02, 0x81,0x02, 0xc0
};

struct contact { int tip, id, x, y; };
static uint32_t frame(uint8_t *out, struct contact a, struct contact b, int count)
{
    const struct contact c[2] = { a, b };
    unsigned i, n = 0;
    out[n++] = 1;
    for (i = 0; i < 2; ++i) {
        out[n++] = (uint8_t)c[i].tip; out[n++] = (uint8_t)c[i].id;
        out[n++] = (uint8_t)c[i].x; out[n++] = (uint8_t)(c[i].x >> 8);
        out[n++] = (uint8_t)c[i].y; out[n++] = (uint8_t)(c[i].y >> 8);
    }
    out[n++] = (uint8_t)count;
    return n;
}

int main(void)
{
    static struct shz_hid_layout l;
    struct shztouch_state s;
    const struct contact none = { 0, 0, 0, 0 };
    uint8_t r[64];
    uint32_t n, i, seed = 1;
    CHECK(shz_hid_parse_report(screen, sizeof screen, &l) == SHZ_DRIVER_OK);
    CHECK(l.touchscreen && !l.touchpad && l.pointer && l.numbered);
    memset(&s, 0, sizeof s);

    n = frame(r, (struct contact){ 1, 3, 0, 2999 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && s.down && s.id == 3 && s.x == 0 && s.y == 0xffff);
    CHECK(shztouch_report(&l, r, n, &s) == 0);                              /* nothing moved */
    n = frame(r, (struct contact){ 1, 3, 4095, 0 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && s.down && s.x == 0xffff && s.y == 0);
    n = frame(r, (struct contact){ 1, 3, 2048, 1500 }, (struct contact){ 1, 7, 10, 10 }, 2);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && s.id == 3 && s.x > 32000 && s.x < 33500);
    n = frame(r, (struct contact){ 1, 7, 20, 20 }, none, 0);                /* later part of a split frame */
    CHECK(shztouch_report(&l, r, n, &s) == 0 && s.down && s.id == 3);
    n = frame(r, (struct contact){ 0, 3, 2048, 1500 }, (struct contact){ 1, 7, 30, 30 }, 2);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && !s.down && s.x > 32000);    /* position stays */
    CHECK(shztouch_report(&l, r, n, &s) == 0 && !s.down);                   /* the resting finger does not click */
    n = frame(r, (struct contact){ 1, 7, 900, 900 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 0 && !s.down);                   /* nor when it moves alone */
    n = frame(r, (struct contact){ 0, 7, 900, 900 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 0 && !s.down && !s.wait_lift);   /* the glass is clear again */
    /* an unused slot (id 0, count says one finger) never lifts contact 0 */
    n = frame(r, (struct contact){ 1, 0, 100, 100 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && s.down && s.id == 0);
    CHECK(shztouch_report(&l, r, n, &s) == 0 && s.down);
    n = frame(r, (struct contact){ 0, 0, 100, 100 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 1 && !s.down);

    n = frame(r, (struct contact){ 1, 1, 100, 100 }, none, 1);
    CHECK(shztouch_report(&l, r, n - 1, &s) == 0 && !s.down);               /* short report */
    n = frame(r, (struct contact){ 1, 1, 5000, 100 }, none, 1);
    CHECK(shztouch_report(&l, r, n, &s) == 0 && !s.down);                   /* outside the logical range */
    r[0] = 2;
    CHECK(shztouch_report(&l, r, 6, &s) == 0);                              /* the mouse report */
    CHECK(shztouch_report(&l, r, 0, &s) == 0);

    for (i = 0; i < 100000; ++i) {
        uint32_t k;
        for (k = 0; k < sizeof r; ++k) { seed = seed * 1103515245u + 12345u; r[k] = (uint8_t)(seed >> 16); }
        if (i & 1) r[0] = 1;
        (void)shztouch_report(&l, r, (i % 3u) ? 14u : seed % sizeof r, &s);
    }
    printf("HID touch screen: %u assertions PASS\n", checks);
    return 0;
}
