/* SPDX-License-Identifier: GPL-2.0-only -- Kernel64 USB keyboard/pointer thread over the original xHCI host
 * (drivers/xhci_native, drivers/xhci_usb/hid_host.c), and the PS/2 Synaptics route. */
#include "laptop_input_native.h"

#ifdef SHZ_STANDALONE
#include "pci.h"
#include "gfx.h"
#include "../../drivers/xhci_usb/hid_host.h"
#include "../../drivers/xhci_usb/hid_keyboard.h"
#include "../../drivers/shz_laptop/ps2_touchpad.h"
#include "i2c_touchpad_native.h"
#include "gfx_touch.h"
#include "../../drivers/shz_laptop/touchpad_i2c.h"
#include "hid_input.h"
#include "usb_xpad.h"
#include "usb_sound.h"
#include "bt_usb.h"
#include "midi.h"
#include "camera.h"
#include "usb_storage.h"

#define LIN_MAX_CONTROLLERS 4u
#define LIN_POLL_MS 2
#define LIN_SLOTS 32u
#define LIN_SOURCES 24u          /* keyboards and pointers with something to release */
#define LIN_HID 16u              /* other HID interfaces handed to hid_input.c */

struct lin_controller {
    volatile uint32_t *regs;
    uint32_t bytes;
    struct xhci_device x;
    struct xhcih *h;             /* NULL: not running */
    uint32_t base;               /* makes interface ids unique across controllers */
};
struct lin_source {
    uint32_t id;                 /* 0: free */
    uint8_t keyboard, buttons;
    struct hidkbd kbd;
};
static struct lin_controller g_controller[LIN_MAX_CONTROLLERS];
static struct lin_source g_source[LIN_SOURCES];
struct lin_hid {
    struct lin_controller *k;    /* NULL: free */
    uint32_t id;
    int handle;
};
static struct lin_hid g_hid_if[LIN_HID];
/* Function drivers for interfaces that are not HID (drivers/xhci_usb/usb_function.h), asked in this order. */
static const struct xhcih_class *const g_classes[] = { &k64_xpad_class, &k64_ums_class, &k64_usbsound_class,
                                                        &k64_usbmidi_class, &k64_usbvideo_class, &k64_bt_usb_class };
static struct k64_lin_status g_status;
static volatile uint8_t g_i2c_buttons;            /* held on the I2C touchpad */

/* ---------------------------------------------------------------- xhci_ops: MMIO, coherent contiguous DMA, clock */
static int op_read32(void *c, uint32_t off, uint32_t *v)
{
    struct lin_controller *k = c;
    if ((off & 3u) || off > k->bytes - 4u) return 0;
    *v = k->regs[off / 4u];
    return 1;
}
static int op_write32(void *c, uint32_t off, uint32_t v)
{
    struct lin_controller *k = c;
    if ((off & 3u) || off > k->bytes - 4u) return 0;
    k->regs[off / 4u] = v;
    return 1;
}
static int op_write8(void *c, uint32_t off, uint8_t v)
{
    struct lin_controller *k = c;
    if (off >= k->bytes) return 0;
    ((volatile uint8_t *)k->regs)[off] = v;
    return 1;
}
static int op_allocate(void *c, size_t bytes, size_t align, uint64_t limit, struct xhci_dma *out)
{
    const unsigned pages = (unsigned)((bytes + 4095u) / 4096u);
    uint64_t pa;
    (void)c;
    if (!bytes || align > 4096u) return 0;
    pa = pmm_alloc_contig(pages);
    if (!pa) return 0;
    if (pa > limit || bytes - 1u > limit - pa) { pmm_free_contig(pa, pages); return 0; }
    out->cpu = (void *)p2v(pa);
    out->bus = pa;
    out->bytes = bytes;
    return 1;
}
static void op_release(void *c, struct xhci_dma *d)
{
    (void)c;
    pmm_free_contig(d->bus, (unsigned)((d->bytes + 4095u) / 4096u));
}
static int op_sync(void *c, const struct xhci_dma *d, size_t off, size_t n, int to_device)
{
    (void)c; (void)d; (void)off; (void)n; (void)to_device;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);                  /* x86 DMA is cache coherent; order CPU accesses vs MMIO */
    return 1;
}
static uint64_t op_now_us(void *c) { (void)c; return shz_time_ns() / 1000u; }
static void op_relax(void *c) { (void)c; __asm__ volatile("pause"); }

/* ---------------------------------------------------------------- reports -> gin */
static struct lin_source *source(uint32_t id)
{
    unsigned i;
    for (i = 0; i < LIN_SOURCES; ++i)
        if (g_source[i].id == id) return &g_source[i];
    return 0;
}
static void key_out(void *c, uint8_t scan, uint32_t prefix, int up)
{
    (void)c;
    gin_hw_key(scan, prefix == HIDKBD_E0, prefix == HIDKBD_PAUSE, up);
}
static const struct hidkbd_sink g_keys = { 0, key_out };
static uint8_t all_buttons(void)
{
    unsigned i;
    uint8_t b = (uint8_t)(g_i2c_buttons | k64_hid_buttons());
    for (i = 0; i < LIN_SOURCES; ++i)
        if (g_source[i].id) b |= g_source[i].buttons;
    return b;
}
static void on_keyboard(void *c, uint32_t id, const uint8_t report[8])
{
    struct lin_controller *k = c;
    struct lin_source *s = source(k->base + id);
    if (!s) return;
    ++g_status.reports;
    hidkbd_report(&s->kbd, report, shz_time_ns() / 1000u, &g_keys);
}
static void on_i2c_pointer(int32_t dx, int32_t dy, uint8_t buttons, int32_t wheel)
{
    g_i2c_buttons = buttons;
    gin_hw_pointer(dx, dy, 0, all_buttons(), wheel);
}
static void on_i2c_touch(uint16_t id, uint16_t x, uint16_t y, uint8_t state)
{
    const uint32_t contact = 0x7F000000u | id;              /* apart from the USB screens' (device + 1) << 16 */
    if (!g_fb.width || !g_fb.height) return;
    if (state == SHZ_I2CTP_LOST) gin_touch_cancel(contact);
    else gin_touch_report(contact, (int32_t)((uint32_t)x * (g_fb.phys_w - 1u) / 0xffffu),
                          (int32_t)((uint32_t)y * (g_fb.phys_h - 1u) / 0xffffu), state);
}
/* Absolute devices (tablets, touch screens) cover the whole screen. */
static int32_t scale(int32_t v, int32_t min, int32_t max, uint32_t pixels)
{
    if (max <= min || !pixels) return 0;
    return (int32_t)(((int64_t)v - min) * (int64_t)(pixels - 1u) / ((int64_t)max - min));
}
static void on_pointer(void *c, uint32_t id, const struct xhcih_pointer *p)
{
    struct lin_controller *k = c;
    struct lin_source *s = source(k->base + id);
    int32_t x = p->x, y = p->y;
    if (!s) return;
    ++g_status.reports;
    s->buttons = p->buttons;
    if (p->absolute) {
        x = scale(x, p->x_min, p->x_max, g_fb.phys_w);          /* the digitiser covers the panel */
        y = scale(y, p->y_min, p->y_max, g_fb.phys_h);
        gfx_fb_from_physical(&x, &y);                          /* to the scaled or rotated desktop */
    }
    gin_hw_pointer(x, y, p->absolute, all_buttons(), p->wheel);
}
static void on_attached(void *c, uint32_t id, uint32_t keyboard, uint32_t port, uint32_t vendor, uint32_t product)
{
    struct lin_controller *k = c;
    struct lin_source *s = source(0);
    kprintf("K64 usb-input: %s %04x:%04x on root port %u\n", keyboard ? "keyboard" : "pointer", vendor, product, port);
    if (!s) return;
    memset(s, 0, sizeof *s);
    s->id = k->base + id;
    s->keyboard = keyboard != 0;
    ++g_status.opens;
    gin_hw_present(keyboard != 0);
}
static void on_detached(void *c, uint32_t id)
{
    struct lin_controller *k = c;
    struct lin_source *s = source(k->base + id);
    if (!s) return;
    if (s->keyboard) {
        hidkbd_release(&s->kbd, &g_keys);
        gin_hw_keyboard_gone();
    } else if (s->buttons) {
        s->buttons = 0;
        gin_hw_pointer(0, 0, 0, all_buttons(), 0);
    }
    s->id = 0;
    kprintf("K64 usb-input: %s removed\n", s->keyboard ? "keyboard" : "pointer");
}
static void on_failed(void *c, uint32_t port, int error, uint32_t stage)
{
    (void)c;
    ++g_status.refused;
    g_status.last_error = error;
    kprintf("K64 usb-input: device on root port %u not usable (error %d, stage %u)\n", port, error, stage);
}
static void on_sleep(void *c, uint32_t us)
{
    (void)c;
    if (us >= 1000u) thread_sleep_ms(us / 1000u);
    else __asm__ volatile("pause");
}

uint8_t k64_lin_buttons(void) { return all_buttons(); }

/* ---------------------------------------------------------------- other HID interfaces -> hid_input.c */
static int hid_output(void *c, const uint8_t *report, uint32_t length)
{
    const struct lin_hid *e = c;
    if (!e->k || !e->k->h) return -1;
    return xhcih_hid_output(e->k->h, e->id, k64_hid_numbered(e->handle), report, length);
}
static int on_hid_attach(void *c, const uint8_t *descriptor, uint32_t length, uint16_t vendor, uint16_t product,
                         uint32_t id)
{
    struct lin_hid *e = 0;
    struct k64_hid_transport t;
    unsigned i;
    int handle;
    for (i = 0; i < LIN_HID && !e; ++i)
        if (!g_hid_if[i].k) e = &g_hid_if[i];
    if (!e) return -1;
    t.context = e;
    t.output = hid_output;
    handle = k64_hid_attach(descriptor, length, vendor, product, &t);
    if (handle <= 0) return -1;
    e->k = c;
    e->id = id;
    e->handle = handle;
    ++g_status.opens;
    return handle;
}
static void on_hid_input(void *c, int handle, const uint8_t *report, uint32_t length)
{
    (void)c;
    ++g_status.reports;
    k64_hid_input(handle, report, length);
}
static void on_hid_poll(void *c, int handle) { (void)c; k64_hid_poll(handle); }
static void on_hid_detach(void *c, int handle)
{
    unsigned i;
    (void)c;
    k64_hid_detach(handle);
    for (i = 0; i < LIN_HID; ++i)
        if (g_hid_if[i].k && g_hid_if[i].handle == handle) g_hid_if[i].k = 0;
}

/* ---------------------------------------------------------------- PS/2 Synaptics absolute route (i8042 aux, via gfx_input.c) */
#define LIN_PS2_TIMEOUT_US 100000u
#define LIN_PS2_TOUCH_Z 25u
static struct shz_ps2_device g_ps2;
static struct shz_pointer_adapter g_ps2_adapter;
static volatile uint64_t g_ps2_live;             /* generation allowed to publish; 0 = none */
static uint64_t g_ps2_generation;
static volatile int g_ps2_route;                 /* 1 only while Synaptics absolute mode owns the aux stream */
static int ps2_validate(void *c, uint64_t owner, uint64_t generation)
{
    (void)c;
    return owner == K64_LIN_OWNER && generation == g_ps2_live && generation ? SHZ_DRIVER_OK : SHZ_REVOKED;
}
static int ps2_emit(void *c, int32_t x, int32_t y, uint8_t buttons)
{
    (void)c;
    return gin_pointer_inject_locked(x, y, buttons) == 0 ? SHZ_DRIVER_OK : SHZ_IO;   /* gfx_lock is already held by gin_main */
}
int k64_laptop_ps2_open(const struct k64_lin_ps2_transport *t)
{
    struct shz_ps2_ops ops;
    struct shz_pointer_sink ps = { 0, ps2_validate, ps2_emit };
    int r;
    if (!t || !t->write_aux || !t->read_aux || !t->drain || g_ps2_route) return SHZ_INVALID;
    if (g_ps2.state == SHZ_PS2_POISONED) return SHZ_QUARANTINED;
    ops.context = t->context; ops.validate = ps2_validate; ops.write_aux = t->write_aux; ops.read_aux = t->read_aux; ops.drain = t->drain;
    g_ps2_live = ++g_ps2_generation;
    r = shz_ps2_open(&g_ps2, &ops, K64_LIN_OWNER, g_ps2_generation, LIN_PS2_TIMEOUT_US, LIN_PS2_TOUCH_Z);
    if (r) { g_ps2_live = 0; g_status.ps2_state = 3; g_status.ps2_touchpad = "failed: aux transport error during probe; device left in unknown mode, needs FF reset"; return r; }
    if (g_ps2.kind != SHZ_PS2_SYNAPTICS) {
        g_ps2_live = 0;                                           /* standard mouse: the gin relative decoder keeps the stream */
        g_status.ps2_state = 2;
        g_status.ps2_touchpad = "standard PS/2 relative mouse: absolute route not taken";
        return 1;
    }
    memset(&g_ps2_adapter, 0, sizeof g_ps2_adapter);
    /* Touchpad-style relative motion from absolute deltas: a fixed 4 pad units per pointer pixel (a ~6000 unit pad spans ~1500
     * px); per-device calibration from the reported units/mm is not claimed. */
    {
        const uint32_t ux = 4u, uy = 4u;
        if (shz_pointer_adapter_bind(&g_ps2_adapter, &ps, K64_LIN_OWNER, g_ps2_generation, ux, uy) != SHZ_DRIVER_OK) {
            g_ps2_live = 0; g_status.ps2_state = 3; g_status.ps2_touchpad = "failed: pointer adapter bind refused";
            return SHZ_IO;
        }
    }
    g_ps2_route = 1;
    g_status.ps2_state = 1;
    g_status.ps2_touchpad = "Synaptics absolute mode active (aux bytes routed to ps2_touchpad -> pointer adapter -> gin)";
    return 0;
}
int k64_laptop_ps2_feed(uint8_t byte)
{
    int r;
    if (!g_ps2_route) return 0;
    r = shz_ps2_feed_adapter(&g_ps2, &g_ps2_adapter, byte);
    if (r == SHZ_DRIVER_OK) ++g_status.ps2_reports;
    else if (r == SHZ_REVOKED || r == SHZ_STALE) g_ps2_route = 0;  /* stop consuming; bytes fall back to the standard decoder, which will discard them by sync */
    else if (r != SHZ_NO_EVENT) ++g_status.ps2_refused;            /* resync / unsupported frame: this frame only */
    return 1;                                                      /* the byte belonged to the absolute stream either way */
}
void k64_laptop_ps2_revoke(void)
{
    g_ps2_live = 0;
    g_ps2_route = 0;
    shz_pointer_adapter_close(&g_ps2_adapter);
    g_status.ps2_state = 3;
    g_status.ps2_touchpad = "revoked: the device may still be in absolute mode until an FF reset";
}

/* Intel 7/8/9-series chipsets leave USB 2 ports on the EHCI controllers until the OS routes them to xHCI. */
static void route_intel_ports(const pci_dev_t *pd)
{
    if (pd->vendor != 0x8086u) return;
    switch (pd->device) {
    case 0x1e31u: case 0x8c31u: case 0x9c31u: case 0x8cb1u: case 0x9cb1u:
        pci_cfg_write32(pd, 0xd8u, pci_cfg_read32(pd, 0xdcu));      /* USB3_PSSEN <- USB3PRM */
        pci_cfg_write32(pd, 0xd0u, pci_cfg_read32(pd, 0xd4u));      /* XUSB2PR <- XUSB2PRM */
        break;
    default: break;
    }
}
static int open_controller(struct lin_controller *k, const pci_dev_t *pd)
{
    struct xhci_ops ops = { 0, op_read32, op_write32, op_allocate, op_release, op_sync, op_now_us, op_relax, op_write8 };
    struct xhcih_sink sink = { 0, on_keyboard, on_pointer, on_detached, on_attached, on_failed, on_sleep,
                               on_hid_attach, on_hid_input, on_hid_poll, on_hid_detach,
                               g_classes, (uint32_t)(sizeof g_classes / sizeof g_classes[0]) };
    struct xhci_config cfg;
    struct xhcih *h;
    uint64_t bar, size;
    int is_io, r;
    bar = pci_bar(pd, 0, &size, &is_io);
    if (!bar || is_io || size < 0x400u || size > 0x1000000u) return XHCI_UNSUPPORTED;
    pci_enable(pd, 0, 1, 1);
    route_intel_ports(pd);
    k->regs = mmio_map(bar, size);
    k->bytes = (uint32_t)size;
    if (!k->regs) return XHCI_NO_MEMORY;
    h = kzalloc(sizeof *h);
    if (!h) return XHCI_NO_MEMORY;
    ops.context = k;
    sink.context = k;
    cfg.pci_class = ((uint32_t)pd->class_code << 16) | ((uint32_t)pd->subclass << 8) | pd->prog_if;
    cfg.pci_command = pci_cfg_read32(pd, 4) & 0xffffu;
    cfg.mmio_bytes = k->bytes;
    cfg.timeout_us = 1000000u;
    cfg.exclusive = 1;
    memset(&k->x, 0, sizeof k->x);
    if ((r = xhci_open_host(&k->x, &ops, &cfg, LIN_SLOTS)) != 0) {
        if (r != XHCI_QUARANTINED) kfree(h);
        return r;
    }
    pci_claim(pd, "xhci-usb-input");
    k->h = h;                                                   /* callbacks run from inside xhcih_open */
    if ((r = xhcih_open(h, &k->x, &sink)) != 0) {
        k->h = 0;
        if (xhcih_close(h) != XHCI_QUARANTINED) kfree(h);
        return r;
    }
    return 0;
}
static void open_controllers(void)
{
    unsigned cursor = 0, n = 0;
    pci_dev_t pd;
    while (n < LIN_MAX_CONTROLLERS && !pci_next(&cursor, &pd)) {
        struct lin_controller *k;
        int r;
        if (pd.class_code != 0x0c || pd.subclass != 0x03 || pd.prog_if != 0x30 || pci_claimed_by(&pd)) continue;
        k = &g_controller[n];
        k->base = (uint32_t)n++ << 24;
        g_status.have_controller = 1; g_status.bus = pd.bus; g_status.dev = pd.dev; g_status.fn = pd.fn;
        r = open_controller(k, &pd);
        if (r) {
            g_status.last_error = r;
            kprintf("K64 usb-input: xHCI %02x:%02x.%x not started (error %d)\n", pd.bus, pd.dev, pd.fn, r);
        } else {
            kprintf("K64 usb-input: xHCI %02x:%02x.%x running, %u ports\n", pd.bus, pd.dev, pd.fn, k->x.max_ports);
        }
    }
    if (!n) g_status.state = K64_LIN_NO_CONTROLLER;
}
static void lin_main(void *arg)
{
    unsigned i, running;
    (void)arg;
    g_status.state = K64_LIN_SCANNING;
    open_controllers();
    for (;;) {
        const uint32_t leds = gin_lock_leds();
        unsigned keys = 0;
        running = 0;
        for (i = 0; i < LIN_MAX_CONTROLLERS; ++i) {
            struct lin_controller *k = &g_controller[i];
            int r;
            if (!k->h) continue;
            ++running;
            xhcih_set_leds(k->h, leds);
            r = xhcih_poll(k->h);
            ++g_status.polls;
            if (r) {
                g_status.last_error = r;
                kprintf("K64 usb-input: xHCI controller failed (error %d), USB input on it stopped\n", r);
                if (xhcih_close(k->h) != XHCI_QUARANTINED) kfree(k->h);
                k->h = 0;                                       /* a quarantined context stays allocated */
            }
        }
        k64_ums_service();
        if (!running) break;
        for (i = 0; i < LIN_SOURCES; ++i) {
            if (!g_source[i].id) continue;
            if (g_source[i].keyboard) hidkbd_tick(&g_source[i].kbd, shz_time_ns() / 1000u, &g_keys);
            ++keys;
        }
        g_status.state = keys ? K64_LIN_STREAMING : K64_LIN_NO_DEVICE;
        k64_ums_idle(LIN_POLL_MS);
    }
    if (g_status.state != K64_LIN_NO_CONTROLLER) g_status.state = K64_LIN_FAILED;
}

void k64_laptop_input_init(void)
{
    g_status.ps2_touchpad = "not probed: absolute route is implemented (k64_laptop_ps2_open/feed) but gin_init does not yet call "
                            "gin_ps2_touchpad_probe (core integrator call site); Synaptics pads work as standard relative mice";
    k64_i2c_touchpad_start(on_i2c_pointer, on_i2c_touch);                  /* before the USB thread: both walk PCI configuration space */
    g_status.state = K64_LIN_IDLE;
    k64_ums_init();
    if (!thread_create("usbinput", lin_main, 0)) kprintf("K64 usb-input: cannot start the input thread\n");
}
void k64_laptop_input_status(struct k64_lin_status *out)
{
    if (!out) return;
    *out = g_status;
    out->i2c_touchpad = k64_i2c_touchpad_status();
}

#else  /* Supervisor profile: no PCI devices are passed through */
void k64_laptop_input_init(void) {}
void k64_laptop_input_status(struct k64_lin_status *out) { if (out) memset(out, 0, sizeof *out); }
int k64_laptop_ps2_open(const struct k64_lin_ps2_transport *t) { (void)t; return -1; }
int k64_laptop_ps2_feed(uint8_t byte) { (void)byte; return 0; }
void k64_laptop_ps2_revoke(void) {}
#endif
