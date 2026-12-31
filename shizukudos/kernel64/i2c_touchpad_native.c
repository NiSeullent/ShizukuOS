/* SPDX-License-Identifier: GPL-2.0-only -- see i2c_touchpad_native.h. Evidence level: host model only; QEMU emulates no
 * LPSS I2C controller. */
#include "i2c_touchpad_native.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "pci.h"
#include "laptop_input_native.h"
#include "acpi_power.h"
#include "gfx_touch.h"
#include "../../drivers/shz_laptop/touchpad_i2c.h"
#include "../../drivers/shz_laptop/acpi_i2c.h"

#define I2C_MAX_CONTROLLERS 8u
#define I2C_MAX_SESSIONS 4u      /* a touchpad, a touch screen, and spares */
#define I2C_PROBE_ROUNDS 3u      /* a device may still be powering up */
#define I2C_REOPENS 3u
#define I2C_POLL_ACTIVE_MS 8u
#define I2C_POLL_IDLE_MS 24u
#define I2C_ACTIVE_NS 1000000000ull
#define AML_MAX (4u << 20)

struct i2c_controller {
    volatile uint8_t *regs;
    struct shz_lpss_i2c bus;
    uint8_t bus_no, dev, fn, ready;
};
struct i2c_session {
    struct shz_i2ctp hid;
    struct i2c_controller *ctl;   /* 0: free */
    int declared;                 /* index into the firmware's list, -1 when found by probing */
    unsigned reopens;
};
static struct i2c_controller g_ctl[I2C_MAX_CONTROLLERS];
static unsigned g_count;
/* Both are large and only laptops with these controllers need them: not in the kernel image. */
static struct i2c_session *g_session;
static struct shz_acpi_i2c_device g_declared[SHZ_ACPI_I2C_DEVICES];
static unsigned g_declared_count;
static k64_i2c_publish_fn g_publish;
static k64_i2c_touch_fn g_touch;
static const char *volatile g_state = "not started";

struct acpi_reader {
    int (*read)(void *, uint64_t, void *, uint32_t);
    void *ctx;
    struct shz_acpi_i2c_table *table;
};
static void add_table(void *context, uint64_t pa, uint32_t length)
{
    const struct acpi_reader *r = context;
    uint8_t *copy;
    if (length <= 36u || length > AML_MAX || !(copy = kmalloc_large(length))) return;
    if (!r->read(r->ctx, pa, copy, length)) shz_acpi_i2c_add(r->table, copy + 36, length - 36u);
    kfree_large(copy);
}
void k64_i2c_acpi_collect(int (*read)(void *, uint64_t, void *, uint32_t), void *ctx, uint64_t rsdp)
{
    struct acpi_reader r = { read, ctx, kmalloc_large(sizeof(struct shz_acpi_i2c_table)) };
    unsigned i;
    if (!r.table) return;
    k64_acpi_each_aml(read, ctx, rsdp, add_table, &r);
    shz_acpi_i2c_resolve(r.table);
    g_declared_count = r.table->count;
    memcpy(g_declared, r.table->device, sizeof g_declared);
    for (i = 0; i < g_declared_count; ++i) {
        const struct shz_acpi_i2c_device *d = &g_declared[i];
        if (d->has_adr)
            kprintf("K64 i2c-hid: firmware declares %s at address %02x on %s (PCI %02x.%x)\n", d->name, d->address,
                    d->controller, d->adr >> 16, d->adr & 7u);
        else
            kprintf("K64 i2c-hid: firmware declares %s at address %02x on %s (controller not on PCI)\n", d->name,
                    d->address, d->controller);
    }
    if (r.table->computed)
        kprintf("K64 i2c-hid: %u declared device(s) have an address only firmware code knows\n", r.table->computed);
    kfree_large(r.table);
}

static uint32_t op_read32(void *c, uint32_t off)
{
    struct i2c_controller *k = c;
    return off <= SHZ_LPSS_MMIO_BYTES - 4u ? *(volatile uint32_t *)(k->regs + off) : 0xffffffffu;
}
static void op_write32(void *c, uint32_t off, uint32_t v)
{
    struct i2c_controller *k = c;
    if (off <= SHZ_LPSS_MMIO_BYTES - 4u) *(volatile uint32_t *)(k->regs + off) = v;
}
static uint64_t op_now_us(void *c) { (void)c; return shz_time_ns() / 1000u; }
static void op_relax(void *c) { (void)c; thread_yield(); }
static void op_sleep_us(void *c, uint32_t us) { (void)c; thread_sleep_ms((us + 999u) / 1000u); }

static void on_event(void *c, int32_t dx, int32_t dy, uint8_t buttons, int32_t wheel)
{
    (void)c;
    g_publish(dx, dy, buttons, wheel);
}
static void on_touch(void *c, uint16_t id, uint16_t x, uint16_t y, uint8_t state)
{
    (void)c;
    g_touch(id, x, y, state);
}

static struct i2c_session *free_session(void)
{
    unsigned i;
    for (i = 0; i < I2C_MAX_SESSIONS; ++i) if (!g_session[i].ctl) return &g_session[i];
    return 0;
}
/* The controller a declared device hangs off: only the one firmware names. */
static struct i2c_controller *controller_of(const struct shz_acpi_i2c_device *d)
{
    unsigned i;
    for (i = 0; d->has_adr && i < g_count; ++i)
        if (g_ctl[i].ready && !g_ctl[i].bus_no && g_ctl[i].dev == d->adr >> 16 && g_ctl[i].fn == (d->adr & 7u))
            return &g_ctl[i];
    return 0;
}
static void opened(struct i2c_session *s, struct i2c_controller *k, int declared)
{
    s->ctl = k;
    s->declared = declared;
    kprintf("K64 i2c-hid: %s %04x:%04x at address %02x on %02x:%02x.%x, polled\n",
            s->hid.screen ? "touch screen" : "touchpad", s->hid.hid.descriptor.vendor, s->hid.hid.descriptor.product,
            s->hid.address, k->bus_no, k->dev, k->fn);
    gin_hw_present(0);
    if (s->hid.screen) gin_touch_present((int)shztouch_fingers(&s->hid.hid.layout));
}
/* Returns 1 when the declared device `n` is open now or cannot ever be. */
static int open_declared(unsigned n)
{
    const struct shz_i2ctp_sink sink = { 0, on_event, on_touch };
    const struct shz_acpi_i2c_device *d = &g_declared[n];
    struct i2c_controller *k = controller_of(d);
    struct i2c_session *s = free_session();
    unsigned i;
    int r;
    if (!k || !s) return 1;
    for (i = 0; i < I2C_MAX_SESSIONS; ++i)
        if (g_session[i].ctl == k && g_session[i].hid.address == d->address) return 1;
    r = shz_i2ctp_open_declared(&s->hid, &k->bus, &sink, d->address);
    if (!r) { opened(s, k, (int)n); return 1; }
    if (r == SHZ_UNSUPPORTED) {
        kprintf("K64 i2c-hid: %s answers but is neither a mouse nor a touch screen\n", d->name);
        return 1;
    }
    return 0;
}
static int have_touchpad(void)
{
    unsigned i;
    for (i = 0; i < I2C_MAX_SESSIONS; ++i) if (g_session[i].ctl && !g_session[i].hid.screen) return 1;
    return 0;
}
/* Looks for a touchpad at the usual addresses on every controller (firmware that computes addresses). */
static void probe_touchpad(void)
{
    const struct shz_i2ctp_sink sink = { 0, on_event, 0 };
    unsigned i, j;
    int unusable = 0, answered = 0;
    for (i = 0; i < g_count && !have_touchpad(); ++i) {
        struct i2c_controller *k = &g_ctl[i];
        struct i2c_session *s = free_session();
        int r, busy = 0;
        if (!k->ready || !s) continue;
        for (j = 0; j < I2C_MAX_SESSIONS; ++j)          /* never reopen a device that is already in use */
            if (g_session[j].ctl == k && (g_session[j].hid.address == 0x15 || g_session[j].hid.address == 0x2c)) busy = 1;
        if (busy) continue;
        ++answered;
        r = shz_i2ctp_probe(&s->hid, &k->bus, &sink);
        if (!r) opened(s, k, -1);
        else if (r == SHZ_UNSUPPORTED) unusable = 1;
        else if (r != SHZ_NOT_FOUND)
            kprintf("K64 i2c-hid: %02x:%02x.%x bus error %d while probing\n", k->bus_no, k->dev, k->fn, r);
    }
    if (have_touchpad()) return;
    if (unusable) g_state = "refused: a HID-I2C device answered but offers no usable relative mouse report";
    else if (answered)
        g_state = "no HID-I2C device found where the firmware declares one or at 15h/2Ch (devices that need ACPI power-on "
                  "and THC-attached pads are not found)";
    else g_state = "refused: the Intel LPSS I2C functions did not expose a usable I2C register block";
}
static void open_controller(struct i2c_controller *k)
{
    const struct shz_lpss_ops ops = { k, op_read32, op_write32, op_now_us, op_relax, op_sleep_us };
    const int r = shz_lpss_i2c_open(&k->bus, &ops);
    k->ready = !r;
    if (r) kprintf("K64 i2c-hid: %02x:%02x.%x is not a usable LPSS I2C controller (error %d)\n", k->bus_no, k->dev,
                   k->fn, r);
}
static void i2c_main(void *arg)
{
    unsigned i, round, pending = 0;
    uint64_t active = 0;
    (void)arg;
    if (!(g_session = kmalloc_large(I2C_MAX_SESSIONS * sizeof *g_session))) {
        g_state = "failed: no memory for the I2C sessions";
        return;
    }
    for (i = 0; i < g_count; ++i) open_controller(&g_ctl[i]);
    for (i = 0; i < g_declared_count; ++i) pending |= 1u << i;
    for (round = 0; round < I2C_PROBE_ROUNDS; ++round) {
        if (round) thread_sleep_ms(500);
        for (i = 0; i < g_declared_count; ++i)
            if ((pending & (1u << i)) && open_declared(i)) pending &= ~(1u << i);
        if (!have_touchpad()) probe_touchpad();
        if (!pending && have_touchpad()) break;
    }
    for (;;) {
        unsigned open = 0;
        for (i = 0; i < I2C_MAX_SESSIONS; ++i) {
            struct i2c_session *s = &g_session[i];
            int r;
            if (!s->ctl) continue;
            ++open;
            r = shz_i2ctp_poll(&s->hid);
            if (r == SHZ_DRIVER_OK) active = shz_time_ns();
            else if (r != SHZ_NO_EVENT) {
                struct i2c_controller *k = s->ctl;
                const int declared = s->declared;
                unsigned j;
                int shared = 0;
                kprintf("K64 i2c-hid: device at address %02x lost (error %d)\n", s->hid.address, r);
                shz_i2ctp_close(&s->hid);
                s->ctl = 0;
                for (j = 0; j < I2C_MAX_SESSIONS; ++j) if (g_session[j].ctl == k) shared = 1;
                if (!shared) { shz_lpss_i2c_close(&k->bus); open_controller(k); }
                if (s->reopens++ < I2C_REOPENS && k->ready) {
                    if (declared >= 0) (void)open_declared((unsigned)declared);
                    else probe_touchpad();
                }
            }
        }
        if (!open) break;
        g_state = "active: HID-over-I2C input polled (no interrupt, no gestures)";
        thread_sleep_ms(active && shz_time_ns() - active < I2C_ACTIVE_NS ? I2C_POLL_ACTIVE_MS : I2C_POLL_IDLE_MS);
    }
    if (g_state[0] == 'a') g_state = "failed: the I2C devices stopped answering";
}

/* LPSS functions may be left in D3hot; nothing behind BAR0 answers there. Leaving D3hot needs 10 ms before the next
 * access and may reset the function, so the BAR is written back. PME_Status (bit 15) is write-one-to-clear. */
static void power_on(const pci_dev_t *pd)
{
    const unsigned cap = pci_find_cap(pd, 0x01);
    uint32_t pmcsr, bar_low, bar_high;
    uint64_t start;
    if (!cap) return;
    pmcsr = pci_cfg_read32(pd, cap + 4u);
    if (!(pmcsr & 3u)) return;
    bar_low = pci_cfg_read32(pd, 0x10u);
    bar_high = pci_cfg_read32(pd, 0x14u);
    pci_cfg_write32(pd, cap + 4u, pmcsr & ~0x8003u);
    for (start = shz_time_ns(); shz_time_ns() - start < 10000000ull;) __asm__ volatile("pause");
    pci_cfg_write32(pd, 0x10u, bar_low);
    pci_cfg_write32(pd, 0x14u, bar_high);
}
void k64_i2c_touchpad_start(k64_i2c_publish_fn publish, k64_i2c_touch_fn touch)
{
    unsigned cursor = 0;
    int unusable = 0;
    pci_dev_t pd;
    if (g_publish || !publish || !touch) return;
    g_publish = publish;
    g_touch = touch;
    while (g_count < I2C_MAX_CONTROLLERS && !pci_next(&cursor, &pd)) {
        struct i2c_controller *k = &g_ctl[g_count];
        uint64_t bar, size;
        int is_io;
        if (pd.class_code != 0x0c || pd.subclass != 0x80 || !shz_lpss_i2c_supported(pd.vendor, pd.device) ||
            pci_claimed_by(&pd))
            continue;
        power_on(&pd);
        bar = pci_bar(&pd, 0, &size, &is_io);
        if (!bar || is_io || size < SHZ_LPSS_MMIO_BYTES) { unusable = 1; continue; }
        pci_enable(&pd, 0, 1, 0);                              /* programmed I/O: no bus mastering */
        k->regs = mmio_map(bar, SHZ_LPSS_MMIO_BYTES);
        if (!k->regs) { unusable = 1; continue; }
        k->bus_no = pd.bus; k->dev = pd.dev; k->fn = pd.fn;
        pci_claim(&pd, "lpss-i2c");
        ++g_count;
    }
    if (!g_count) {
        g_state = unusable ? "refused: an Intel LPSS I2C function has no usable memory BAR"
                           : "refused: no supported Intel LPSS I2C PCI function (AMD and ACPI-enumerated controllers are "
                             "not supported)";
        return;
    }
    g_state = "looking for HID devices on the Intel LPSS I2C buses";
    if (!thread_create("i2ctouch", i2c_main, 0)) g_state = "failed: cannot start the touchpad thread";
}
const char *k64_i2c_touchpad_status(void) { return g_state; }
#endif
