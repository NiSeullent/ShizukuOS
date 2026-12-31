/* SPDX-License-Identifier: GPL-2.0-only
 * Xbox 360 wired protocol (also what most PC "XInput" pads speak) and the Xbox One / Series GIP protocol over the
 * xHCI host's function classes. Report formats: drivers/shz_laptop/gamepad.c. Runs on the USB thread only. */
#include "usb_xpad.h"

#ifdef SHZ_STANDALONE
#include "pad.h"
#include "../../drivers/shz_laptop/gamepad.h"

#define XPADS 4u
#define XPAD_OUT_US 100000u

struct xpad {
    uint8_t used, gip, sequence, in, out;
    int slot;
    struct shzpad_state state;
};
static struct xpad g_xpad[XPADS];       /* one USB thread owns them */

static int x360(const struct xhcih_usb_interface *i) { return i->subclass == 0x5du && i->protocol == 0x01u; }
static int gip(const struct xhcih_usb_interface *i)
{
    return i->subclass == 0x47u && i->protocol == 0xd0u && !i->number;   /* interfaces 1 and 2 are audio */
}
static uint8_t endpoint_of(const struct xhcih_usb_interface *i, unsigned in)
{
    unsigned k;
    for (k = 0; k < i->endpoint_count; ++k)
        if ((i->endpoint[k].attributes & 3u) == 3u && (unsigned)(i->endpoint[k].address >> 7) == in)
            return i->endpoint[k].address;
    return 0;
}
static int xpad_claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *intf)
{
    (void)context;
    (void)id;
    return intf->klass == 0xffu && (x360(intf) || gip(intf)) && endpoint_of(intf, 1) != 0;
}
static void send(struct xhcih_function *fn, struct xpad *p, uint8_t *data, uint32_t length)
{
    uint32_t actual;
    if (p->out && length) (void)xhcih_fn_bulk(fn, p->out, data, length, &actual, XPAD_OUT_US);
}
static int xpad_attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                       const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    struct xpad *p = 0;
    uint8_t out[SHZPAD_OUT_MAX];
    unsigned i;
    (void)context; (void)config; (void)length;
    for (i = 0; i < XPADS && !p; ++i)
        if (!g_xpad[i].used) p = &g_xpad[i];
    if (!p) return 1;
    memset(p, 0, sizeof *p);
    p->gip = (uint8_t)gip(intf);
    p->in = endpoint_of(intf, 1);
    p->out = endpoint_of(intf, 0);
    p->slot = k64_pad_attach(id->vendor, id->product, p->gip ? SHZ_PAD_XBOXONE : SHZ_PAD_XBOX360, p->out != 0);
    if (p->slot < 0) return 1;
    xhcih_fn_set_user(fn, p);
    if (xhcih_fn_listen(fn, p->in)) {
        k64_pad_detach(p->slot);
        return 1;
    }
    p->used = 1;
    if (p->gip) send(fn, p, out, shzpad_gip_power_on(out));       /* it sends nothing before this */
    else send(fn, p, out, shzpad_x360_led(out, (unsigned)p->slot));
    kprintf("K64 usb-input: %s controller %04x:%04x in slot %d\n", p->gip ? "Xbox One" : "Xbox 360",
            id->vendor, id->product, p->slot);
    return 0;
}
static void xpad_data(void *context, struct xhcih_function *fn, uint8_t endpoint, const uint8_t *data, uint32_t length)
{
    struct xpad *p = xhcih_fn_user(fn);
    uint8_t out[SHZPAD_OUT_MAX];
    shz_pad_t s;
    (void)context;
    if (!p || endpoint != p->in) return;
    if (p->gip) send(fn, p, out, shzpad_gip_ack(data, length, out));
    if (!(p->gip ? shzpad_gip_input(data, length, &p->state) : shzpad_x360_input(data, length, &p->state))) return;
    memset(&s, 0, sizeof s);
    s.buttons = p->state.buttons;
    s.left_trigger = p->state.lt;
    s.right_trigger = p->state.rt;
    s.lx = p->state.lx; s.ly = p->state.ly; s.rx = p->state.rx; s.ry = p->state.ry;
    k64_pad_report(p->slot, &s);
}
static void xpad_poll(void *context, struct xhcih_function *fn)
{
    struct xpad *p = xhcih_fn_user(fn);
    uint8_t out[SHZPAD_OUT_MAX];
    uint16_t low, high;
    (void)context;
    if (!p || !k64_pad_rumble(p->slot, &low, &high)) return;
    send(fn, p, out, p->gip ? shzpad_gip_rumble(out, ++p->sequence, low, high) : shzpad_x360_rumble(out, low, high));
}
static void xpad_detach(void *context, struct xhcih_function *fn)
{
    struct xpad *p = xhcih_fn_user(fn);
    (void)context;
    if (!p) return;
    k64_pad_detach(p->slot);
    p->used = 0;
    kprintf("K64 usb-input: Xbox controller removed\n");
}
const struct xhcih_class k64_xpad_class = { "xpad", xpad_claim, xpad_attach, xpad_data, xpad_detach, xpad_poll, 0, 0 };

#else  /* Supervisor profile: no USB host */
const struct xhcih_class k64_xpad_class = { "xpad", 0, 0, 0, 0, 0, 0, 0 };
#endif
