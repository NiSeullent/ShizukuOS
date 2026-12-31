/* SPDX-License-Identifier: GPL-2.0-only -- see touch.h. */
#include "touch.h"
#include "internal.h"

struct finger { uint8_t tip, has_tip, axes; uint16_t id, x, y; };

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

uint32_t shztouch_fingers(const struct shz_hid_layout *l)
{
    uint32_t i, n = 0;
    uint8_t report = 0;
    if (!l || !l->touchscreen) return 0;
    for (i = 0; i < l->count; ++i) {
        const struct shz_hid_field *f = &l->fields[i];
        if (f->page != 0x0du || f->usage != 0x42u || (n && f->report != report)) continue;
        report = f->report;
        ++n;
    }
    return n > SHZ_HID_CONTACTS ? SHZ_HID_CONTACTS : n;
}

static int held(const struct shztouch_state *s, uint16_t id)
{
    int i;
    for (i = 0; i < s->count; ++i)
        if (s->finger[i].id == id) return i;
    return -1;
}

uint32_t shztouch_report(const struct shz_hid_layout *l, const uint8_t *report, uint32_t length, struct shztouch_state *s,
                         struct shztouch_contact *out)
{
    struct shz_hid_value v[SHZ_HID_FIELDS];
    struct finger finger[SHZ_HID_CONTACTS + 1u];
    size_t count = 0, i;
    int expected = -1;
    uint8_t report_id;
    uint32_t n = 0, g, take;
    if (!l || !s || !out || !report || !length || !l->touchscreen) return 0;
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
    for (g = 0; g <= SHZ_HID_CONTACTS; ++g)
        if (finger[g].has_tip) break;
    if (g > SHZ_HID_CONTACTS) return 0;         /* a report of another collection */
    /* Contact Count says how many finger slots of the frame mean anything; 0 marks the later parts of a split one.
     * A device without the field fills only slots that do. */
    if (expected > 0) s->remaining = (uint8_t)(expected > (int)SHZ_HID_CONTACTS ? (int)SHZ_HID_CONTACTS : expected);
    take = expected < 0 ? SHZ_HID_CONTACTS : s->remaining;
    for (g = 0; g <= SHZ_HID_CONTACTS && take; ++g) {
        const struct finger *f = &finger[g];
        struct shztouch_contact *c;
        int at;
        if (!f->has_tip) continue;
        --take;
        if (expected >= 0) --s->remaining;
        at = held(s, f->id);
        if (f->tip) {
            if (f->axes != 3u) continue;
            if (at < 0) {
                if (s->count >= SHZ_HID_CONTACTS) continue;
                at = s->count++;
            } else if (s->finger[at].x == f->x && s->finger[at].y == f->y) continue;
            c = &s->finger[at];
            c->down = 1;
            c->id = f->id;
            c->x = f->x;
            c->y = f->y;
            if (n < SHZ_HID_CONTACTS) out[n++] = *c;
        } else if (at >= 0) {                   /* lifted where it last was */
            if (n < SHZ_HID_CONTACTS) {
                out[n] = s->finger[at];
                out[n++].down = 0;
            }
            s->finger[at] = s->finger[--s->count];
        }
    }
    return n;
}
