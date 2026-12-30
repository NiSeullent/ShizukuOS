/* SPDX-License-Identifier: GPL-2.0-only
 * NIC selection and the nic_* interface of net.h. Only the SHZ_STANDALONE profile has a NIC: under the Supervisor no
 * device is passed through and PCI port I/O traps, so there this file is a "no NIC" stub and touches no hardware.
 *
 * All PCI buses are scanned here (pci_enumerate() covers bus 0 only, while PCIe controllers on real PCs sit behind root
 * ports). The first function a driver matches and initialises becomes the one interface.
 *
 * Interrupts are an accelerator, not a requirement: legacy INTx often is not routed to the 8259 on UEFI machines, so the
 * net thread drains the receive ring every 10 ms whether or not an interrupt ever fired. MSI is not used.
 */
#include "nic.h"

ksem_t g_nic_kick;
uint32_t g_nic_stats[6];

#ifndef SHZ_STANDALONE
int nic_probe_init(uint8_t mac[6]) { (void)mac; return -1; }
int nic_send(const uint8_t *frame, uint32_t len) { (void)frame; (void)len; return -1; }
int nic_link_up(void) { return 0; }
void nic_get_mac(uint8_t mac[6]) { memset(mac, 0, 6); }
unsigned nic_rx_drain(void (*cb)(const uint8_t *, uint32_t)) { (void)cb; return 0; }
#else

static const nic_ops_t *const drivers[] = { &nic_ops_e1000, &nic_ops_igc, &nic_ops_rtl8168, &nic_ops_rtl8125,
                                           &nic_ops_virtio, &nic_ops_rtl8139 };
static const nic_ops_t *active;
static uint8_t active_mac[6];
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

static int try_function(const pci_dev_t *d, uint8_t mac[6])
{
    unsigned i;
    for (i = 0; i < sizeof drivers / sizeof drivers[0]; ++i) {
        if (!drivers[i]->match(d))
            continue;
        prepare_function(d);
        if (drivers[i]->probe(d, mac)) {
            kprintf("K64 net: %s: %x:%x at %x:%x.%x did not initialise\n", drivers[i]->name, d->vendor, d->device, d->bus,
                    d->dev, d->fn);
            continue;
        }
        active = drivers[i];
        memcpy(active_mac, mac, 6);
        pci_claim(d, drivers[i]->name);
        return 0;
    }
    return -1;
}

int nic_probe_init(uint8_t mac[6])
{
    unsigned bus, dev, fn;
    if (active)
        return 0;
    for (bus = 0; bus < 256; ++bus)
        for (dev = 0; dev < 32; ++dev)
            for (fn = 0; fn < 8; ++fn) {
                pci_dev_t d = { .bus = (uint8_t)bus, .dev = (uint8_t)dev, .fn = (uint8_t)fn };
                const uint32_t id = pci_cfg_read32(&d, 0);
                uint32_t cls;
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
                if (!try_function(&d, mac))
                    return 0;
                if (!fn && !(pci_cfg_read32(&d, 0x0c) >> 16 & 0x80))
                    break;                          /* single-function device */
            }
    return -1;
}

int nic_send(const uint8_t *frame, uint32_t len)
{
    static uint8_t runt[60];
    if (!active || len < ETH_HLEN || len > 1514)
        return -1;
    if (len < 60) {                                 /* pad here: not every controller does */
        memcpy(runt, frame, len);
        memset(runt + len, 0, 60 - len);
        frame = runt;
        len = 60;
    }
    if (active->send(frame, len)) {
        ++g_nic_stats[NIC_ST_TX_DROP];
        return -1;
    }
    ++g_nic_stats[NIC_ST_TX];
    return 0;
}

int nic_link_up(void) { return active ? active->link_up() : 0; }

void nic_get_mac(uint8_t mac[6]) { memcpy(mac, active_mac, 6); }

unsigned nic_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    uint64_t f;
    unsigned n;
    if (!active)
        return 0;
    f = irq_save();
    kick_pending = 0;                               /* an interrupt from here on posts a fresh kick */
    irq_restore(f);
    n = active->rx_drain(cb);
    g_nic_stats[NIC_ST_RX] += n;
    if (n >= NIC_RX_BUDGET)
        nic_kick();                                 /* more may be waiting: come back after releasing the lock */
    return n;
}
#endif

uint32_t nic_stat(unsigned which) { return which < 6 ? g_nic_stats[which] : 0; }
