/* SPDX-License-Identifier: GPL-2.0-only -- game controller report formats (see gamepad.h). */
#include "gamepad.h"
#include "internal.h"

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static int16_t rds16(const uint8_t *p) { return (int16_t)rd16(p); }

/* Position of value within [min,max] scaled to 0..top, in 32-bit arithmetic (top <= 65535). */
static uint32_t scaled(int32_t value, int32_t min, int32_t max, uint32_t top)
{
    uint32_t span, offset;
    if (max <= min) return 0;
    if (value < min) value = min;
    if (value > max) value = max;
    span = (uint32_t)max - (uint32_t)min;
    offset = (uint32_t)value - (uint32_t)min;
    while (span > 0xffffu) { span >>= 1; offset >>= 1; }
    return offset * top / span;
}
/* value in [min,max] to -32768..32767 */
static int16_t axis(int32_t value, int32_t min, int32_t max)
{
    return max <= min ? 0 : (int16_t)((int32_t)scaled(value, min, max, 65535u) - 32768);
}
/* Screen-style down-positive axis to up-positive. */
static int16_t flip(int16_t v) { return (int16_t)(-1 - v); }
static uint8_t trigger(int32_t value, int32_t min, int32_t max) { return (uint8_t)scaled(value, min, max, 255u); }
/* Eight-way hat: 0 = up, clockwise; anything else is centred. */
static uint16_t hat(uint32_t direction)
{
    static const uint16_t bits[8] = {
        SHZPAD_UP, SHZPAD_UP | SHZPAD_RIGHT, SHZPAD_RIGHT, SHZPAD_DOWN | SHZPAD_RIGHT,
        SHZPAD_DOWN, SHZPAD_DOWN | SHZPAD_LEFT, SHZPAD_LEFT, SHZPAD_UP | SHZPAD_LEFT };
    return direction < 8u ? bits[direction] : 0;
}

/* ---------------------------------------------------------------- Xbox 360 */
int shzpad_x360_input(const uint8_t *r, uint32_t n, struct shzpad_state *s)
{
    if (n < 14u || r[0] != 0x00u || r[1] < 0x0eu) return 0;
    s->buttons = (uint16_t)(rd16(r + 2) & 0xf7ffu);           /* the report uses XInput's own bits; 0x0800 is unused */
    s->lt = r[4];
    s->rt = r[5];
    s->lx = rds16(r + 6);
    s->ly = rds16(r + 8);
    s->rx = rds16(r + 10);
    s->ry = rds16(r + 12);
    return 1;
}
uint32_t shzpad_x360_rumble(uint8_t *o, uint16_t low, uint16_t high)
{
    shz_zero(o, 8);
    o[1] = 0x08;
    o[3] = (uint8_t)(low >> 8);
    o[4] = (uint8_t)(high >> 8);
    return 8;
}
uint32_t shzpad_x360_led(uint8_t *o, unsigned slot)
{
    o[0] = 0x01;
    o[1] = 0x03;
    o[2] = (uint8_t)(0x06u + (slot & 3u));
    return 3;
}

/* ---------------------------------------------------------------- Xbox One / Series (GIP) */
int shzpad_gip_input(const uint8_t *r, uint32_t n, struct shzpad_state *s)
{
    uint16_t b;
    if (n >= 5u && r[0] == 0x07u) {
        s->buttons = (uint16_t)((s->buttons & ~SHZPAD_GUIDE) | ((r[4] & 1u) ? SHZPAD_GUIDE : 0u));
        return 1;
    }
    if (n < 18u || r[0] != 0x20u) return 0;
    b = (uint16_t)(s->buttons & SHZPAD_GUIDE);
    if (r[4] & 0x04u) b |= SHZPAD_START;
    if (r[4] & 0x08u) b |= SHZPAD_BACK;
    if (r[4] & 0x10u) b |= SHZPAD_A;
    if (r[4] & 0x20u) b |= SHZPAD_B;
    if (r[4] & 0x40u) b |= SHZPAD_X;
    if (r[4] & 0x80u) b |= SHZPAD_Y;
    b |= (uint16_t)(r[5] & 0x0fu);                              /* d-pad: same order as XInput */
    if (r[5] & 0x10u) b |= SHZPAD_LB;
    if (r[5] & 0x20u) b |= SHZPAD_RB;
    if (r[5] & 0x40u) b |= SHZPAD_LS;
    if (r[5] & 0x80u) b |= SHZPAD_RS;
    s->buttons = b;
    s->lt = trigger(rd16(r + 6), 0, 1023);
    s->rt = trigger(rd16(r + 8), 0, 1023);
    s->lx = rds16(r + 10);
    s->ly = rds16(r + 12);
    s->rx = rds16(r + 14);
    s->ry = rds16(r + 16);
    return 1;
}
uint32_t shzpad_gip_power_on(uint8_t *o)
{
    o[0] = 0x05; o[1] = 0x20; o[2] = 0x00; o[3] = 0x01; o[4] = 0x00;
    return 5;
}
uint32_t shzpad_gip_ack(const uint8_t *r, uint32_t n, uint8_t *o)
{
    if (n < 5u || r[0] != 0x07u || r[1] != 0x30u) return 0;
    shz_zero(o, 13);
    o[0] = 0x01; o[1] = 0x20; o[2] = r[2]; o[3] = 0x09; o[5] = 0x07; o[6] = 0x20; o[7] = 0x02;
    return 13;
}
uint32_t shzpad_gip_rumble(uint8_t *o, uint8_t sequence, uint16_t low, uint16_t high)
{
    shz_zero(o, 13);
    o[0] = 0x09;
    o[2] = sequence;
    o[3] = 0x09;                                                /* payload length */
    o[5] = 0x0f;                                                /* all four motors */
    o[8] = (uint8_t)((uint32_t)low * 100u / 65535u);
    o[9] = (uint8_t)((uint32_t)high * 100u / 65535u);
    o[10] = 0xff;                                               /* duration: until the next command */
    o[12] = 0xff;                                               /* repeat */
    return 13;
}

/* ---------------------------------------------------------------- Sony */
int shzpad_sony_kind(uint16_t vendor, uint16_t product)
{
    if (vendor != 0x054cu) return SHZPAD_NOT_SONY;
    if (product == 0x05c4u || product == 0x09ccu || product == 0x0ba0u) return SHZPAD_DS4;
    if (product == 0x0ce6u || product == 0x0df2u) return SHZPAD_DUALSENSE;
    return SHZPAD_NOT_SONY;
}
int shzpad_sony_input(int kind, const uint8_t *r, uint32_t n, struct shzpad_state *s)
{
    const uint8_t *sticks, *keys;
    uint8_t lt, rt;
    uint16_t b;
    if (kind == SHZPAD_NOT_SONY || n < 10u || r[0] != 0x01u) return 0;
    sticks = r + 1;
    if (kind == SHZPAD_DUALSENSE && n >= 64u) {                 /* full USB report: triggers before the buttons */
        lt = r[5]; rt = r[6]; keys = r + 8;
    } else {                                                    /* DualShock 4, and either pad's basic report */
        keys = r + 5; lt = r[8]; rt = r[9];
    }
    b = hat(keys[0] & 0x0fu);
    if (keys[0] & 0x10u) b |= SHZPAD_X;                         /* square */
    if (keys[0] & 0x20u) b |= SHZPAD_A;                         /* cross */
    if (keys[0] & 0x40u) b |= SHZPAD_B;                         /* circle */
    if (keys[0] & 0x80u) b |= SHZPAD_Y;                         /* triangle */
    if (keys[1] & 0x01u) b |= SHZPAD_LB;
    if (keys[1] & 0x02u) b |= SHZPAD_RB;
    if (keys[1] & 0x10u) b |= SHZPAD_BACK;                      /* share / create */
    if (keys[1] & 0x20u) b |= SHZPAD_START;                     /* options */
    if (keys[1] & 0x40u) b |= SHZPAD_LS;
    if (keys[1] & 0x80u) b |= SHZPAD_RS;
    if (keys[2] & 0x01u) b |= SHZPAD_GUIDE;
    s->buttons = b;
    s->lt = lt;
    s->rt = rt;
    s->lx = axis(sticks[0], 0, 255);
    s->ly = flip(axis(sticks[1], 0, 255));
    s->rx = axis(sticks[2], 0, 255);
    s->ry = flip(axis(sticks[3], 0, 255));
    return 1;
}
uint32_t shzpad_sony_rumble(int kind, uint8_t *o, uint16_t low, uint16_t high)
{
    if (kind == SHZPAD_DS4) {
        shz_zero(o, 32);
        o[0] = 0x05;
        o[1] = 0x01;                                            /* motors only: leave the light bar alone */
        o[4] = (uint8_t)(high >> 8);                            /* small motor */
        o[5] = (uint8_t)(low >> 8);                             /* large motor */
        return 32;
    }
    if (kind == SHZPAD_DUALSENSE) {
        shz_zero(o, 48);
        o[0] = 0x02;
        o[1] = 0x03;                                            /* compatible vibration */
        o[3] = (uint8_t)(high >> 8);
        o[4] = (uint8_t)(low >> 8);
        return 48;
    }
    return 0;
}

/* ---------------------------------------------------------------- generic HID */
int shzpad_hid_input(const struct shz_hid_layout *l, const uint8_t *r, uint32_t n, struct shzpad_state *s)
{
    static const uint16_t button_map[13] = {
        SHZPAD_A, SHZPAD_B, SHZPAD_X, SHZPAD_Y, SHZPAD_LB, SHZPAD_RB, 0, 0,
        SHZPAD_BACK, SHZPAD_START, SHZPAD_LS, SHZPAD_RS, SHZPAD_GUIDE };
    struct shz_hid_value v[SHZ_HID_FIELDS];
    struct shzpad_state out;
    size_t count = 0, i;
    int has_z = 0, has_rx = 0, has_ry = 0, has_lt = 0, has_rt = 0, rx_is_right, relevant = 0;
    uint8_t id;
    unsigned k;
    if (!l || !r || !n || shz_hid_decode(l, r, n, v, SHZ_HID_FIELDS, &count) != SHZ_DRIVER_OK) return 0;
    id = l->numbered ? r[0] : 0;
    for (k = 0; k < l->count; ++k) {
        const struct shz_hid_field *f = l->fields + k;
        if (f->report != id) continue;
        if (f->page == 1u && f->usage == 0x32u) has_z = 1;
        if (f->page == 1u && f->usage == 0x33u) has_rx = 1;
        if (f->page == 1u && f->usage == 0x34u) has_ry = 1;
        if ((f->page == 1u && (f->usage == 0x30u || f->usage == 0x31u || f->usage == 0x39u)) || f->page == 9u)
            relevant = 1;
    }
    if (!relevant) return 0;                                    /* another report of this device (battery, vendor) */
    rx_is_right = has_z && has_rx && has_ry;
    shz_zero(&out, sizeof out);
    for (i = 0; i < count; ++i) {
        const struct shz_hid_value *x = v + i;
        int32_t min = 0, max = 0;
        for (k = 0; k < l->count; ++k)
            if (l->fields[k].report == id && l->fields[k].page == x->page &&
                ((l->fields[k].flags & 128u) || l->fields[k].usage == x->usage)) {
                min = l->fields[k].minimum;
                max = l->fields[k].maximum;
                break;
            }
        if (x->page == 9u) {
            if (!x->value || x->usage < 1u || x->usage > 13u) continue;
            out.buttons |= button_map[x->usage - 1u];
            continue;
        }
        if (x->page == 2u && x->usage == 0xc5u) { out.lt = trigger(x->value, min, max); has_lt = 1; continue; }
        if (x->page == 2u && x->usage == 0xc4u) { out.rt = trigger(x->value, min, max); has_rt = 1; continue; }
        if (x->page != 1u) continue;
        switch (x->usage) {
        case 0x30: out.lx = axis(x->value, min, max); break;
        case 0x31: out.ly = flip(axis(x->value, min, max)); break;
        case 0x32:
            if (rx_is_right) { out.lt = trigger(x->value, min, max); has_lt = 1; }
            else out.rx = axis(x->value, min, max);
            break;
        case 0x35:
            if (rx_is_right) { out.rt = trigger(x->value, min, max); has_rt = 1; }
            else out.ry = flip(axis(x->value, min, max));
            break;
        case 0x33: if (rx_is_right || !has_z) out.rx = axis(x->value, min, max); break;
        case 0x34: if (rx_is_right || !has_z) out.ry = flip(axis(x->value, min, max)); break;
        case 0x39: {
            int32_t d = x->value - min;
            if (x->value >= min && x->value <= max) out.buttons |= hat((uint32_t)(max - min == 3 ? d * 2 : d));
            break;
        }
        case 0x90: if (x->value) out.buttons |= SHZPAD_UP; break;          /* d-pad as four usages */
        case 0x91: if (x->value) out.buttons |= SHZPAD_DOWN; break;
        case 0x92: if (x->value) out.buttons |= SHZPAD_RIGHT; break;
        case 0x93: if (x->value) out.buttons |= SHZPAD_LEFT; break;
        default: break;
        }
    }
    /* Digital triggers (buttons 7 and 8) when there is no analogue one. */
    for (i = 0; i < count; ++i) {
        if (v[i].page != 9u || !v[i].value) continue;
        if (v[i].usage == 7u && !has_lt) out.lt = 255;
        if (v[i].usage == 8u && !has_rt) out.rt = 255;
    }
    *s = out;
    return 1;
}
