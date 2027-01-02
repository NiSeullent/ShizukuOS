/* SPDX-License-Identifier: GPL-2.0-only
 * Bus-independent HID input (see hid_input.h): keyboards, mice, game controllers and touch screens from their report
 * descriptors. A touch screen's fingers go to gfx_touch.c, which turns them into pointer messages, gestures and clicks.
 * Media keys (Consumer page), of a keyboard or of headphones, are passed on as the keys a PS/2 keyboard sends for them. */
#include "hid_input.h"

#ifdef SHZ_STANDALONE
#include "pad.h"
#include "laptop_input_native.h"
#include "gfx_touch.h"
#include "../../drivers/shz_laptop/gamepad.h"
#include "../../drivers/shz_laptop/touch.h"
#include "../../drivers/xhci_usb/hid_keyboard.h"

#define HID_DEVICES 8u

struct hid_device {
    uint8_t used, keyboard, mouse, sony, numbered, touch;     /* touch: fingers the screen reports, 0: no screen */
    uint8_t consumer, media;            /* has media keys; which of g_media[] are held */
    struct shztouch_state finger;
    uint8_t buttons;                    /* mouse buttons held */
    uint8_t leds, keyboard_report;      /* what was last sent; the report ID keys arrive on */
    int slot;                           /* game controller slot, -1: not a controller */
    struct shzpad_state pad;
    struct hidkbd kbd;
    struct k64_hid_transport transport;
    struct shz_hid_layout layout;
};
static struct hid_device g_hid[HID_DEVICES];
static kmutex_t g_hid_lock;             /* slot allocation between transports */

/* Fingers of the attached touch screens: the most one of them reports. */
static int touch_fingers(void)
{
    unsigned i;
    int n = 0;
    for (i = 0; i < HID_DEVICES; ++i)
        if (g_hid[i].used && g_hid[i].touch > n) n = g_hid[i].touch;
    return n;
}
/* Contact identifiers of two screens never meet. */
static uint32_t touch_id(const struct hid_device *d, uint16_t id) { return ((uint32_t)(d - g_hid + 1) << 16) | id; }

static void key_out(void *c, uint8_t scan, uint32_t prefix, int up)
{
    (void)c;
    gin_hw_key(scan, prefix == HIDKBD_E0, prefix == HIDKBD_PAUSE, up);
}
static const struct hidkbd_sink g_keys = { 0, key_out };

#define HID_CONSUMER 0x0cu
/* Consumer usage to the E0-prefixed set 1 scan code of the same key (shzkbd.h). */
static const struct { uint16_t usage; uint8_t scan; } g_media[] = {
    { 0xcd, 0x22 }, { 0xb5, 0x19 }, { 0xb6, 0x10 }, { 0xb7, 0x24 },     /* play/pause, next, previous, stop */
    { 0xe9, 0x30 }, { 0xea, 0x2e }, { 0xe2, 0x20 },                     /* volume up, volume down, mute */
};
#define MEDIA_KEYS (sizeof g_media / sizeof g_media[0])

static struct hid_device *device(int id)
{
    return id > 0 && id <= (int)HID_DEVICES && g_hid[id - 1].used ? &g_hid[id - 1] : 0;
}

uint8_t k64_hid_buttons(void)
{
    unsigned i;
    uint8_t b = 0;
    for (i = 0; i < HID_DEVICES; ++i)
        if (g_hid[i].used) b |= g_hid[i].buttons;
    return b;
}
int k64_hid_numbered(int id)
{
    const struct hid_device *d = device(id);
    return d ? d->numbered : 0;
}

/* Does the descriptor declare an input field on this usage page (and usage, unless 0)? */
static int has_field(const struct shz_hid_layout *l, uint16_t page, uint16_t usage)
{
    unsigned i;
    for (i = 0; i < l->count; ++i)
        if (l->fields[i].page == page && (!usage || l->fields[i].usage == usage)) return 1;
    return 0;
}

int k64_hid_attach(const uint8_t *descriptor, uint32_t length, uint16_t vendor, uint16_t product,
                   const struct k64_hid_transport *transport)
{
    struct hid_device *d = 0;
    unsigned i;
    int parsed, sony;
    mutex_lock(&g_hid_lock);
    for (i = 0; i < HID_DEVICES && !d; ++i)
        if (!g_hid[i].used) d = &g_hid[i];
    if (d) {
        memset(d, 0, sizeof *d);
        d->slot = -1;
        d->used = 1;
    }
    mutex_unlock(&g_hid_lock);
    if (!d) return -1;
    if (transport) d->transport = *transport;
    sony = shzpad_sony_kind(vendor, product);
    parsed = descriptor && length && length <= SHZ_HID_DESCRIPTOR_MAX &&
             shz_hid_parse_report(descriptor, length, &d->layout) == SHZ_DRIVER_OK;
    if (parsed) {
        d->numbered = d->layout.numbered;
        d->keyboard = d->layout.keyboard && has_field(&d->layout, 7u, 0);
        d->mouse = d->layout.pointer && has_field(&d->layout, 1u, 0x30u) && has_field(&d->layout, 1u, 0x31u);
        d->touch = d->layout.touchscreen && has_field(&d->layout, 0x0du, 0x42u) && has_field(&d->layout, 1u, 0x30u)
                       ? (uint8_t)shztouch_fingers(&d->layout) : 0;
        d->consumer = has_field(&d->layout, HID_CONSUMER, 0);
    } else if (sony) d->numbered = 1;
    if (sony || (parsed && d->layout.gamepad)) {
        const uint8_t type = sony ? SHZ_PAD_PLAYSTATION : SHZ_PAD_HID;
        d->sony = (uint8_t)sony;
        d->slot = k64_pad_attach(vendor, product, type, sony && d->transport.output);
        if (d->slot < 0) kprintf("K64 hid: controller %04x:%04x ignored, all %u slots are taken\n",
                                 vendor, product, (unsigned)SHZ_PADS);
    }
    if (!d->keyboard && !d->mouse && !d->touch && !d->consumer && d->slot < 0) {
        d->used = 0;
        return -1;
    }
    if (d->keyboard) gin_hw_present(1);
    if (d->mouse || d->touch) gin_hw_present(0);
    if (d->touch) {
        kprintf("K64 hid: touch screen %04x:%04x, %u fingers\n", vendor, product, (unsigned)d->touch);
        gin_touch_present(touch_fingers());
    }
    d->leds = 0xff;
    if (d->slot >= 0)
        kprintf("K64 hid: controller %04x:%04x in slot %d\n", vendor, product, d->slot);
    return (int)(d - g_hid) + 1;
}

static int keyboard_input(struct hid_device *d, const struct shz_hid_value *v, size_t count)
{
    uint8_t boot[8];
    unsigned keys = 2;
    int seen = 0;
    size_t i;
    memset(boot, 0, sizeof boot);
    for (i = 0; i < count; ++i) {
        if (v[i].page != 7u) continue;
        seen = 1;
        if (!v[i].value) continue;
        if (v[i].usage >= 0xe0u && v[i].usage <= 0xe7u) boot[0] |= (uint8_t)(1u << (v[i].usage - 0xe0u));
        else if (v[i].usage && v[i].usage < 0xe0u && keys < 8u) boot[keys++] = (uint8_t)v[i].usage;
    }
    if (seen) hidkbd_report(&d->kbd, boot, shz_time_ns() / 1000u, &g_keys);
    return seen;
}
static void media_keys(struct hid_device *d, uint8_t held)
{
    unsigned i;
    for (i = 0; i < MEDIA_KEYS; ++i)
        if ((held ^ d->media) & (1u << i)) gin_hw_key(g_media[i].scan, 1, 0, !(held & (1u << i)));
    d->media = held;
}
static void media_input(struct hid_device *d, uint8_t report_id, const struct shz_hid_value *v, size_t count)
{
    uint8_t held = 0;
    unsigned i;
    size_t k;
    /* A report without media fields says nothing about them; an array with nothing pressed has no values at all. */
    for (i = 0; i < d->layout.count; ++i)
        if (d->layout.fields[i].page == HID_CONSUMER && d->layout.fields[i].report == report_id) break;
    if (i == d->layout.count) return;
    for (k = 0; k < count; ++k) {
        if (v[k].page != HID_CONSUMER || !v[k].value) continue;
        for (i = 0; i < MEDIA_KEYS; ++i)
            if (v[k].usage == g_media[i].usage) held |= (uint8_t)(1u << i);
    }
    media_keys(d, held);
}
/* Absolute positions cover the whole screen. */
static int32_t screen(const struct shz_hid_layout *l, uint16_t usage, int32_t value, uint32_t pixels)
{
    unsigned i;
    for (i = 0; i < l->count; ++i) {
        const struct shz_hid_field *f = &l->fields[i];
        if (f->page == 1u && f->usage == usage) {
            if (f->maximum <= f->minimum || !pixels) break;
            return (int32_t)(((int64_t)value - f->minimum) * (int64_t)(pixels - 1u) /
                             ((int64_t)f->maximum - f->minimum));
        }
    }
    return 0;
}
static void mouse_input(struct hid_device *d, const struct shz_hid_value *v, size_t count)
{
    int32_t x = 0, y = 0, wheel = 0;
    int axes = 0, absolute = 0;
    uint8_t buttons = 0;
    size_t i;
    for (i = 0; i < count; ++i) {
        if (v[i].page == 1u && v[i].usage == 0x30u) { x = v[i].value; absolute = !(v[i].flags & 4u); axes |= 1; }
        else if (v[i].page == 1u && v[i].usage == 0x31u) { y = v[i].value; axes |= 2; }
        else if (v[i].page == 1u && v[i].usage == 0x38u) wheel = v[i].value;
        else if (v[i].page == 9u && v[i].usage >= 1u && v[i].usage <= 5u && v[i].value)
            buttons |= (uint8_t)(1u << (v[i].usage - 1u));
    }
    if (axes != 3) return;              /* another report of this device */
    d->buttons = buttons;
    if (absolute) {
        int32_t px = screen(&d->layout, 0x30u, x, g_fb.phys_w);      /* panel coordinates */
        int32_t py = screen(&d->layout, 0x31u, y, g_fb.phys_h);
        gfx_fb_from_physical(&px, &py);
        x = px;
        y = py;
    }
    gin_hw_pointer(x, y, absolute, k64_lin_buttons(), wheel);
}
static void pad_publish(struct hid_device *d)
{
    shz_pad_t s;
    memset(&s, 0, sizeof s);
    s.buttons = d->pad.buttons;
    s.left_trigger = d->pad.lt;
    s.right_trigger = d->pad.rt;
    s.lx = d->pad.lx; s.ly = d->pad.ly; s.rx = d->pad.rx; s.ry = d->pad.ry;
    k64_pad_report(d->slot, &s);
}

void k64_hid_input(int id, const uint8_t *report, uint32_t length)
{
    struct hid_device *d = device(id);
    struct shz_hid_value v[SHZ_HID_FIELDS];
    size_t count = 0, i;
    uint8_t report_id, app = 0;
    if (!d || !report || !length || length > SHZ_HID_REPORT_MAX) return;
    if (d->slot >= 0) {
        const int got = d->sony ? shzpad_sony_input(d->sony, report, length, &d->pad)
                                : shzpad_hid_input(&d->layout, report, length, &d->pad);
        if (got) { pad_publish(d); if (d->sony) return; }
    }
    if (d->touch) {
        struct shztouch_contact c[SHZ_HID_CONTACTS];
        const uint32_t n = shztouch_report(&d->layout, report, length, &d->finger, c);
        for (i = 0; i < n; ++i)
            gin_touch_report(touch_id(d, c[i].id), (int32_t)((uint32_t)c[i].x * (g_fb.phys_w - 1u) / 0xffffu),
                             (int32_t)((uint32_t)c[i].y * (g_fb.phys_h - 1u) / 0xffffu), c[i].down);
        if (n) return;
    }
    if (!d->keyboard && !d->mouse && !d->consumer) return;
    if (shz_hid_decode(&d->layout, report, length, v, SHZ_HID_FIELDS, &count) != SHZ_DRIVER_OK) return;
    report_id = d->numbered ? report[0] : 0;
    for (i = 0; i < d->layout.report_count; ++i)
        if (d->layout.reports[i].id == report_id) { app = d->layout.reports[i].pointer_class; break; }
    if (d->keyboard && keyboard_input(d, v, count)) d->keyboard_report = report_id;
    if (d->mouse && (app & 1u)) mouse_input(d, v, count);
    if (d->consumer) media_input(d, report_id, v, count);
}

void k64_hid_poll(int id)
{
    struct hid_device *d = device(id);
    uint8_t out[SHZPAD_OUT_MAX];
    uint16_t low, high;
    if (!d) return;
    if (d->keyboard) {
        const uint8_t leds = (uint8_t)gin_lock_leds();
        hidkbd_tick(&d->kbd, shz_time_ns() / 1000u, &g_keys);
        if (leds != d->leds && d->transport.output) {
            unsigned n = 0;
            d->leds = leds;
            if (d->numbered) out[n++] = d->keyboard_report ? d->keyboard_report : 1u;
            out[n++] = leds;
            (void)d->transport.output(d->transport.context, out, n);
        }
    }
    if (d->slot >= 0 && d->sony && d->transport.output && k64_pad_rumble(d->slot, &low, &high)) {
        const uint32_t n = shzpad_sony_rumble(d->sony, out, low, high);
        if (n) (void)d->transport.output(d->transport.context, out, n);
    }
}

void k64_hid_detach(int id)
{
    struct hid_device *d = device(id);
    if (!d) return;
    if (d->keyboard) hidkbd_release(&d->kbd, &g_keys);
    media_keys(d, 0);
    if (d->buttons) {
        d->buttons = 0;
        gin_hw_pointer(0, 0, 0, k64_lin_buttons(), 0);
    }
    if (d->slot >= 0) k64_pad_detach(d->slot);
    d->used = 0;
    if (d->touch) {
        unsigned i;
        for (i = 0; i < d->finger.count; ++i) gin_touch_cancel(touch_id(d, d->finger.finger[i].id));
        gin_touch_present(touch_fingers());
    }
}

#else  /* Supervisor profile: no devices are passed through */
int k64_hid_numbered(int id) { (void)id; return 0; }
uint8_t k64_hid_buttons(void) { return 0; }
int k64_hid_attach(const uint8_t *r, uint32_t n, uint16_t v, uint16_t p, const struct k64_hid_transport *t)
{ (void)r; (void)n; (void)v; (void)p; (void)t; return -1; }
void k64_hid_input(int id, const uint8_t *r, uint32_t n) { (void)id; (void)r; (void)n; }
void k64_hid_poll(int id) { (void)id; }
void k64_hid_detach(int id) { (void)id; }
#endif
