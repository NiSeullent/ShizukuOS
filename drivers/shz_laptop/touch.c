/* SPDX-License-Identifier: GPL-2.0-only -- see touch.h. */
#include "touch.h"
#include "internal.h"

struct finger { uint8_t seen, tip, has_tip, axes; uint16_t id, x, y; };

/* A coordinate in the field's own logical range, stretched to 0..65535. 0 when the range is unusable. */
static int normalise(const struct shz_hid_layout *l, uint8_t report, uint8_t group, uint16_t usage, int32_t value,
                     uint16_t *out)
{
    uint32_t i;
    for (i = 0; i < l->count; ++i) {
        const struct shz_hid_field *f = &l->fields[i];
        uint32_t range, offset;
        if (f->report != report || f->group != group || f->page != 1u || f->usage != usage) continue;
        if (f->maximum <= f->minimum || value < f->minimum || value > f->maximum) return 0;
        range = (uint32_t)f->maximum - (uint32_t)f->minimum;
        offset = (uint32_t)value - (uint32_t)f->minimum;
        while (range > 0xffffu) { range >>= 1; offset >>= 1; }    /* no 64-bit division here */
        *out = (uint16_t)(offset * 0xffffu / range);
        return 1;
    }
    return 0;
}

int shztouch_report(const struct shz_hid_layout *l, const uint8_t *report, uint32_t length, struct shztouch_state *s)
{
    struct shz_hid_value v[SHZ_HID_FIELDS];
    struct finger finger[SHZ_HID_CONTACTS + 1u];
    size_t count = 0, i;
    int expected = -1, taken = 0;
    uint8_t report_id;
    unsigned g, fingers = 0, touching = 0;
    struct finger *follow = 0;
    if (!l || !s || !report || !length || !l->touchscreen) return 0;
    if (shz_hid_decode(l, report, length, v, SHZ_HID_FIELDS, &count) != SHZ_DRIVER_OK) return 0;
    report_id = l->numbered ? report[0] : 0;
    shz_zero(finger, sizeof finger);
    for (i = 0; i < count; ++i) {
        struct finger *f;
        if (v[i].group > SHZ_HID_CONTACTS) return 0;
        f = &finger[v[i].group];
        if (v[i].page == 0x0du && v[i].usage == 0x42u) { f->tip = v[i].value != 0; f->has_tip = 1; }
        else if (v[i].page == 0x0du && v[i].usage == 0x51u) f->id = (uint16_t)v[i].value;
        else if (v[i].page == 0x0du && v[i].usage == 0x54u) expected = v[i].value;
        else if (v[i].page == 1u && v[i].usage == 0x30u &&
                 normalise(l, report_id, v[i].group, 0x30u, v[i].value, &f->x)) f->axes |= 1u;
        else if (v[i].page == 1u && v[i].usage == 0x31u &&
                 normalise(l, report_id, v[i].group, 0x31u, v[i].value, &f->y)) f->axes |= 2u;
    }
    /* Contact Count says how many of the finger slots mean anything; 0 marks the later parts of a split frame. */
    for (g = 0; g <= SHZ_HID_CONTACTS; ++g) {
        struct finger *f = &finger[g];
        if (!f->has_tip) continue;
        ++fingers;
        if (expected > 0 && taken >= expected) continue;
        ++taken;
        f->seen = 1;
        touching += f->tip;
    }
    if (!fingers) return 0;                     /* a report of another collection */
    if (s->down) {
        for (g = 0; g <= SHZ_HID_CONTACTS; ++g) {
            struct finger *f = &finger[g];
            if (!f->seen || f->id != s->id) continue;
            if (!follow || (f->tip && !follow->tip)) follow = f;
        }
        if (!follow) return 0;                  /* this report is about other fingers */
        if (!follow->tip) {
            if (expected == 0) return 0;        /* an unused slot of a split frame, not this finger lifting */
            s->down = 0;
            s->wait_lift = touching != 0;
            return 1;
        }
    } else {
        if (s->wait_lift) {
            if (!touching && expected != 0) s->wait_lift = 0;   /* a split frame's later part proves nothing */
            return 0;
        }
        for (g = 0; g <= SHZ_HID_CONTACTS && !follow; ++g)
            if (finger[g].seen && finger[g].tip && finger[g].axes == 3u) follow = &finger[g];
        if (!follow) return 0;
        s->down = 1;
        s->id = follow->id;
        s->x = follow->x;
        s->y = follow->y;
        return 1;
    }
    if (follow->axes != 3u || (follow->x == s->x && follow->y == s->y)) return 0;
    s->x = follow->x;
    s->y = follow->y;
    return 1;
}
