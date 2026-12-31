/* SPDX-License-Identifier: GPL-2.0-only -- see i2c_touchpad_native.h. Evidence level: host model only; QEMU emulates no
 * LPSS I2C controller. */
#include "i2c_touchpad_native.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "pci.h"
#include "laptop_input_native.h"
#include "../../drivers/shz_laptop/touchpad_i2c.h"

#define I2C_MAX_CONTROLLERS 8u
#define I2C_PROBE_ROUNDS 3u      /* a pad may still be powering up */
#define I2C_REOPENS 3u
#define I2C_POLL_ACTIVE_MS 8u
#define I2C_POLL_IDLE_MS 24u
#define I2C_ACTIVE_NS 1000000000ull

struct i2c_controller {
    volatile uint8_t *regs;
    struct shz_lpss_i2c bus;
    uint8_t bus_no, dev, fn;
};
static struct i2c_controller g_ctl[I2C_MAX_CONTROLLERS];
static unsigned g_count;
static struct shz_i2ctp g_pad;
static k64_i2c_publish_fn g_publish;
static const char *volatile g_state = "not started";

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

/* Probes every controller once; returns the one whose pad is now open. */
static struct i2c_controller *probe_all(void)
{
    const struct shz_i2ctp_sink sink = { 0, on_event };
    unsigned i;
    int unusable = 0, answered = 0;
    for (i = 0; i < g_count; ++i) {
        struct i2c_controller *k = &g_ctl[i];
        const struct shz_lpss_ops ops = { k, op_read32, op_write32, op_now_us, op_relax, op_sleep_us };
        int r = shz_lpss_i2c_open(&k->bus, &ops);
        if (r) {
            kprintf("K64 i2c-touchpad: %02x:%02x.%x is not a usable LPSS I2C controller (error %d)\n", k->bus_no, k->dev, k->fn, r);
            continue;
        }
        ++answered;
        r = shz_i2ctp_probe(&g_pad, &k->bus, &sink);
        if (!r) return k;
        if (r == SHZ_UNSUPPORTED) unusable = 1;
        else if (r != SHZ_NOT_FOUND)
            kprintf("K64 i2c-touchpad: %02x:%02x.%x bus error %d while probing\n", k->bus_no, k->dev, k->fn, r);
        shz_lpss_i2c_close(&k->bus);
    }
    if (unusable) g_state = "refused: a HID-I2C device answered but offers no usable relative mouse report";
    else if (answered)
        g_state = "no HID-I2C touchpad answered at 15h/2Ch (other addresses or descriptor registers, devices that need ACPI "
                  "power-on and THC-attached pads are not found)";
    else g_state = "refused: the Intel LPSS I2C functions did not expose a usable I2C register block";
    return 0;
}
static void i2c_main(void *arg)
{
    unsigned round, reopens;
    (void)arg;
    for (reopens = 0; reopens <= I2C_REOPENS; ++reopens) {
        struct i2c_controller *k = 0;
        uint64_t active = 0;
        int r;
        for (round = 0; round < I2C_PROBE_ROUNDS && !k; ++round) {
            if (round) thread_sleep_ms(500);
            k = probe_all();
        }
        if (!k) break;
        g_state = "active: HID-over-I2C touchpad polled in mouse mode (no interrupt, no gestures)";
        kprintf("K64 i2c-touchpad: %04x:%04x at address %02x on %02x:%02x.%x, polled\n", g_pad.hid.descriptor.vendor,
                g_pad.hid.descriptor.product, g_pad.address, k->bus_no, k->dev, k->fn);
        gin_hw_present(0);
        for (;;) {
            r = shz_i2ctp_poll(&g_pad);
            if (r == SHZ_DRIVER_OK) active = shz_time_ns();
            else if (r != SHZ_NO_EVENT) break;
            thread_sleep_ms(active && shz_time_ns() - active < I2C_ACTIVE_NS ? I2C_POLL_ACTIVE_MS : I2C_POLL_IDLE_MS);
        }
        kprintf("K64 i2c-touchpad: device lost (error %d)\n", r);
        shz_i2ctp_close(&g_pad);
        shz_lpss_i2c_close(&k->bus);
        g_state = "failed: the touchpad stopped answering";
    }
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
void k64_i2c_touchpad_start(k64_i2c_publish_fn publish)
{
    unsigned cursor = 0;
    int unusable = 0;
    pci_dev_t pd;
    if (g_publish || !publish) return;
    g_publish = publish;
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
    g_state = "probing the Intel LPSS I2C buses for a HID touchpad";
    if (!thread_create("i2ctouch", i2c_main, 0)) g_state = "failed: cannot start the touchpad thread";
}
const char *k64_i2c_touchpad_status(void) { return g_state; }
#endif
