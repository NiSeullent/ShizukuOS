/* SPDX-License-Identifier: GPL-2.0-only
 * Interface selection and the nic_* interface of net.h. Only the SHZ_STANDALONE profile has a NIC: under the Supervisor no
 * device is passed through and PCI port I/O traps, so there this file is a "no NIC" stub and touches no hardware.
 *
 * All PCI buses are scanned here (pci_enumerate() covers bus 0 only, while PCIe controllers on real PCs sit behind root
 * ports). At most one wired controller and one radio are kept: of each kind the first function a driver matches and
 * initialises. The stack sees one interface: the wired one while its link is up, otherwise the radio once wlan_core.c has
 * an authorized port. A change of interface is shown as link down, then link up (nic_get_mac() then answers for the new
 * one), so that the stack starts DHCP over.
 *
 * Interrupts are an accelerator, not a requirement: legacy INTx often is not routed to the 8259 on UEFI machines, so the
 * net thread drains the receive ring every 10 ms whether or not an interrupt ever fired. MSI is not used.
 */
#include "wlan.h"

ksem_t g_nic_kick;
uint32_t g_nic_stats[6];

#ifndef SHZ_STANDALONE
int nic_probe_init(uint8_t mac[6]) { (void)mac; return -1; }
int nic_send(const uint8_t *frame, uint32_t len) { (void)frame; (void)len; return -1; }
int nic_link_up(void) { return 0; }
void nic_get_mac(uint8_t mac[6]) { memset(mac, 0, 6); }
unsigned nic_rx_drain(void (*cb)(const uint8_t *, uint32_t)) { (void)cb; return 0; }
void nic_wlan_deliver(const uint8_t *frame, uint32_t len) { (void)frame; (void)len; }
void nic_wlan_port_closed(void) { }
int nic_radio_present(void) { return 0; }
#else

const nic_ops_t *const nic_wired_drivers[] = { &nic_ops_e1000, &nic_ops_igc, &nic_ops_rtl8168, &nic_ops_rtl8125,
                                              &nic_ops_virtio, &nic_ops_rtl8139 };
const unsigned nic_wired_driver_count = sizeof nic_wired_drivers / sizeof nic_wired_drivers[0];
/* The Intel driver lives in nic_iwx.c; the weak reference is NULL while that file is not part of the build. */
extern const wlan_ops_t wlan_ops_iwx __attribute__((weak));
static const wlan_ops_t *const radios[] = { &wlan_ops_wlansim, &wlan_ops_iwx };
static const nic_ops_t *wired;
static uint8_t wired_mac[6];
static int use_wlan;                                /* which of the two the stack is on */
static int switching, down_seen;                    /* link held down until the stack has looked at it */
static void (*wlan_rx_cb)(const uint8_t *frame, uint32_t len);
static unsigned wlan_delivered;
static volatile int kick_pending;

void nic_kick(void)
{
    if (!kick_pending) {
        kick_pending = 1;
        sem_post(&g_nic_kick);
    }
}

void nic_udelay(uint32_t us)
{
    while (us--)
        k_outb(0x80, 0);                            /* POST port: about 1 us per write on PC hardware */
}

void nic_msleep(uint32_t ms) { thread_sleep_ms(ms); }

int nic_irq_attach(const pci_dev_t *d, pci_irq_fn fn)
{
    /* A vector that already has a handler may belong to a driver that registered it directly; chaining onto it could
     * replace that handler, so such a line is left alone and this NIC is polled. */
    if (d->irq_line && d->irq_line < 16 && pci_intx_ready() && !irq_handler_get(standalone_irq_vector(d->irq_line)) &&
        pci_intx_attach(d, fn, 0) >= 0)
        return 0;
    pci_intx_disable(d, 1);                         /* never leave a level-triggered line asserted without a handler */
    return -1;
}

volatile uint8_t *nic_map_bar(const pci_dev_t *d, unsigned bar, uint32_t need, uint32_t want)
{
    uint64_t size = 0, base;
    int is_io = 0;
    base = pci_bar(d, bar, &size, &is_io);
    if (!base || is_io || size < need)
        return 0;
    return mmio_map(base, size < want ? size : want);
}

int nic_alloc_bufs(uint8_t **va, uint64_t *pa, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i += 2) {
        const uint64_t page = pmm_alloc();
        if (!page)
            return -1;                              /* a failed probe leaks the pages: it happens at most once per boot */
        pa[i] = page;
        va[i] = (uint8_t *)p2v(page);
        if (i + 1 < n) {
            pa[i + 1] = page + NIC_BUF_SIZE;
            va[i + 1] = va[i] + NIC_BUF_SIZE;
        }
    }
    return 0;
}

/* Firmware may hand the function over in D3 or with PCIe ASPM enabled, and may leave bridges above an unused NIC without
 * bus mastering. */
static void prepare_function(const pci_dev_t *d)
{
    unsigned cap = pci_find_cap(d, 0x01), bus, dev, fn;
    if (cap) {
        const uint32_t pmcsr = pci_cfg_read32(d, cap + 4);
        if (pmcsr & 3) {
            pci_cfg_write32(d, cap + 4, pmcsr & ~0x8003u);     /* D0; bit 15 (PME status) is write-1-to-clear */
            nic_msleep(20);
        }
    }
    cap = pci_find_cap(d, 0x10);
    if (cap) {                                                  /* link control: ASPM L0s/L1 off */
        const uint32_t lc = pci_cfg_read32(d, cap + 0x10);
        if (lc & 3)
            pci_cfg_write32(d, cap + 0x10, lc & 0x0000fffcu);   /* upper half is link status (write-1-to-clear bits) */
    }
    if (!d->bus)
        return;
    for (bus = 0; bus < d->bus; ++bus)
        for (dev = 0; dev < 32; ++dev)
            for (fn = 0; fn < 8; ++fn) {
                pci_dev_t b = { .bus = (uint8_t)bus, .dev = (uint8_t)dev, .fn = (uint8_t)fn };
                uint32_t hdr, buses;
                if ((pci_cfg_read32(&b, 0) & 0xffff) == 0xffff)
                    continue;
                hdr = pci_cfg_read32(&b, 0x0c) >> 16 & 0x7f;
                if (hdr != 1)
                    continue;
                buses = pci_cfg_read32(&b, 0x18);
                if (d->bus >= (buses >> 8 & 0xff) && d->bus <= (buses >> 16 & 0xff))
                    pci_enable(&b, 0, 1, 1);
            }
}

int nic_wired_in_use(const nic_ops_t *w) { return w == wired; }

static int try_radio(const pci_dev_t *d)
{
    unsigned i;
    uint8_t mac[6];
    for (i = 0; i < sizeof radios / sizeof radios[0]; ++i) {
        const wlan_ops_t *r = radios[i];
        if (!r || !r->match(d))
            continue;
        prepare_function(d);
        if (r->probe(d, mac)) {
            wlan_probe_failed(r->name);
            kprintf("K64 net: %s: %x:%x at %x:%x.%x did not initialise\n", r->name, d->vendor, d->device, d->bus, d->dev, d->fn);
            continue;
        }
        wlan_attach(r, mac);
        pci_claim(d, r->name);
        return 0;
    }
    return -1;
}

/* Every PCI function in turn until `visit` returns non-zero; that value, else 0. */
static int for_each_function(int (*visit)(const pci_dev_t *d))
{
    unsigned bus, dev, fn;
    for (bus = 0; bus < 256; ++bus)
        for (dev = 0; dev < 32; ++dev)
            for (fn = 0; fn < 8; ++fn) {
                pci_dev_t d = { .bus = (uint8_t)bus, .dev = (uint8_t)dev, .fn = (uint8_t)fn };
                const uint32_t id = pci_cfg_read32(&d, 0);
                uint32_t cls;
                int r;
                if ((id & 0xffff) == 0xffff) {
                    if (!fn) break;
                    continue;
                }
                d.vendor = (uint16_t)id;
                d.device = (uint16_t)(id >> 16);
                cls = pci_cfg_read32(&d, 8);
                d.class_code = (uint8_t)(cls >> 24);
                d.subclass = (uint8_t)(cls >> 16);
                d.prog_if = (uint8_t)(cls >> 8);
                d.irq_line = (uint8_t)pci_cfg_read32(&d, 0x3c);
                r = visit(&d);
                if (r)
                    return r;
                if (!fn && !(pci_cfg_read32(&d, 0x0c) >> 16 & 0x80))
                    break;                          /* single-function device */
            }
    return 0;
}

static int matches_radio(const pci_dev_t *d)
{
    unsigned i;
    for (i = 0; i < sizeof radios / sizeof radios[0]; ++i)
        if (radios[i] && radios[i]->match(d))
            return 1;
    return 0;
}

int nic_radio_present(void) { return wlan_present() || for_each_function(matches_radio); }

static int try_function(const pci_dev_t *d)
{
    unsigned i;
    uint8_t mac[6];
    if (!wlan_present() && !try_radio(d))
        return wired && wlan_present();
    if (wired)
        return wlan_present();
    for (i = 0; i < nic_wired_driver_count; ++i) {
        const nic_ops_t *w = nic_wired_drivers[i];
        /* a driver holds one controller: never probe the one that carries the test radio again */
        if (!w->match(d) || w == wlansim_transport())
            continue;
        prepare_function(d);
        if (w->probe(d, mac)) {
            kprintf("K64 net: %s: %x:%x at %x:%x.%x did not initialise\n", w->name, d->vendor, d->device, d->bus, d->dev, d->fn);
            continue;
        }
        wired = w;
        memcpy(wired_mac, mac, 6);
        pci_claim(d, w->name);
        return wlan_present();
    }
    return 0;
}

int nic_probe_init(uint8_t mac[6])
{
    if (wired || wlan_present())
        return 0;
    for_each_function(try_function);                /* stops once there is one of each kind */
    if (!wired && !wlan_present())
        return -1;
    use_wlan = !wired;
    nic_get_mac(mac);
    return 0;
}

static int link_of(int wlan) { return wlan ? wlan_link_up() : wired && wired->link_up(); }

static void hold_link_down(void)
{
    switching = 1;
    down_seen = 0;
}

static void select_interface(void)
{
    int want = use_wlan;
    if (wired && wired->link_up())
        want = 0;
    else if (wlan_link_up())
        want = 1;
    if (want != use_wlan) {
        use_wlan = want;
        hold_link_down();
        kprintf("K64 net: now on the %s interface\n", want ? "wireless" : "wired");
    }
}

int nic_send(const uint8_t *frame, uint32_t len)
{
    static uint8_t runt[60];
    if (len < ETH_HLEN || len > 1514 || switching || (use_wlan ? !wlan_present() : !wired))
        return -1;
    if (use_wlan) {                                 /* no padding: it would become part of the 802.11 payload */
        if (wlan_send_eth(frame, len)) {
            ++g_nic_stats[NIC_ST_TX_DROP];
            return -1;
        }
        ++g_nic_stats[NIC_ST_TX];
        return 0;
    }
    if (len < 60) {                                 /* pad here: not every controller does */
        memcpy(runt, frame, len);
        memset(runt + len, 0, 60 - len);
        frame = runt;
        len = 60;
    }
    if (wired->send(frame, len)) {
        ++g_nic_stats[NIC_ST_TX_DROP];
        return -1;
    }
    ++g_nic_stats[NIC_ST_TX];
    return 0;
}

int nic_link_up(void)
{
    if (switching) {
        if (net_lock_held())
            down_seen = 1;                          /* the caller is the stack: it has now seen the link down */
        return 0;
    }
    return link_of(use_wlan);
}

void nic_get_mac(uint8_t mac[6])
{
    if (use_wlan)
        wlan_get_mac(mac);
    else
        memcpy(mac, wired_mac, 6);
}

void nic_wlan_deliver(const uint8_t *frame, uint32_t len)
{
    if (use_wlan && !switching && wlan_rx_cb) {
        ++wlan_delivered;
        wlan_rx_cb(frame, len);
    }
}

void nic_wlan_port_closed(void)
{
    if (use_wlan)
        hold_link_down();
}

static void discard(const uint8_t *frame, uint32_t len) { (void)frame; (void)len; }

unsigned nic_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    uint64_t f;
    unsigned n = 0, total = 0;
    if (!wired && !wlan_present())
        return 0;
    f = irq_save();
    kick_pending = 0;                               /* an interrupt from here on posts a fresh kick */
    irq_restore(f);
    if (switching && down_seen)
        switching = 0;
    if (wired) {
        const int mine = !use_wlan && !switching;
        n = wired->rx_drain(mine ? cb : discard);   /* the unused interface's ring is still emptied */
        if (mine)
            total = n;
    }
    if (wlan_present()) {
        unsigned m;
        wlan_rx_cb = cb;
        wlan_delivered = 0;
        m = wlan_poll();
        wlan_rx_cb = 0;
        total += wlan_delivered;
        if (m > n)
            n = m;
    }
    select_interface();
    g_nic_stats[NIC_ST_RX] += total;
    if (n >= NIC_RX_BUDGET)
        nic_kick();                                 /* more may be waiting: come back after releasing the lock */
    return total;
}
#endif

uint32_t nic_stat(unsigned which) { return which < 6 ? g_nic_stats[which] : 0; }
