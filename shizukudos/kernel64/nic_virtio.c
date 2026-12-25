/* SPDX-License-Identifier: GPL-2.0-only
 * virtio-net (Virtio 1.2, OASIS, section 5.1) over the modern PCI transport (virtio_pci.c, virtq.c). One receive and one
 * transmit queue; features taken: VERSION_1, MAC, STATUS. Without MRG_RXBUF every received frame arrives in one buffer
 * behind a 12-byte virtio_net_hdr; transmit uses an all-zero header (no offloads).
 * Limit: virtio_pci_find() looks at PCI bus 0 only, so a virtio-net behind a PCIe root port is not driven.
 */
#include "nic.h"

#ifdef SHZ_STANDALONE
#include "virtio_pci.h"

#define VNET_F_MAC (1ull << 5)
#define VNET_F_STATUS (1ull << 16)
#define VNET_HDR 12u
#define RX_N 256u
#define TX_N 64u

static virtio_dev_t dev;
static virtq_t *rxq, *txq;
static uint8_t *rx_va[RX_N], *tx_va[TX_N];
static uint64_t rx_pa[RX_N], tx_pa[TX_N];
static uint8_t tx_busy[TX_N];
static int has_status;

/* cookie = buffer index + 1 (NULL means "no completion") */
static void rx_post(unsigned i)
{
    const virtq_sg_t sg = { rx_pa[i], NIC_BUF_SIZE };
    virtq_add(rxq, 0, 0, &sg, 1, (void *)(uintptr_t)(i + 1));
}

static void kick(virtq_t *q)
{
    if (virtq_kick_prepare(q))
        virtio_pci_notify(&dev, q);
}

static void virtio_net_irq(void *ctx)
{
    (void)ctx;
    if (!*dev.isr)                                      /* read to clear; deasserts INTx. 0: shared line, not ours */
        return;
    ++g_nic_stats[NIC_ST_IRQ];
    nic_kick();
}

/* The transport's own handler, used when another virtio function already owns the line (it has read the ISR byte). */
static void virtio_net_transport_irq(void *arg, uint8_t isr)
{
    (void)arg;
    (void)isr;
    ++g_nic_stats[NIC_ST_IRQ];
    nic_kick();
}

static int virtio_net_match(const pci_dev_t *d) { return nic_is_virtio_net(d->vendor, d->device); }

static int virtio_net_link_up(void)
{
    /* status is the 16-bit field at config offset 6 */
    return !has_status || (virtio_pci_cfg_read32(&dev, 4) >> 16 & 1);
}

static int virtio_net_probe(const pci_dev_t *d, uint8_t mac[6])
{
    unsigned i;
    int polled = 1;
    if (virtio_pci_find(VIRTIO_ID_NET, &dev) || dev.pci.bus != d->bus || dev.pci.dev != d->dev || dev.pci.fn != d->fn) {
        kprintf("K64 net: virtio-net: no modern virtio transport on bus 0\n");
        return -1;
    }
    if (virtio_pci_negotiate(&dev, VNET_F_MAC | VNET_F_STATUS))
        return -1;
    rxq = virtio_pci_queue_setup(&dev, 0, RX_N);
    txq = virtio_pci_queue_setup(&dev, 1, TX_N);
    if (!rxq || !txq || nic_alloc_bufs(rx_va, rx_pa, RX_N) || nic_alloc_bufs(tx_va, tx_pa, TX_N)) {
        kprintf("K64 net: virtio-net: queue or buffer allocation failed\n");
        virtio_pci_reset(&dev);
        return -1;
    }
    has_status = (dev.driver_features & VNET_F_STATUS) != 0 && dev.device_len >= 8;
    if ((dev.driver_features & VNET_F_MAC) && dev.device_len >= 8) {
        const uint32_t lo = virtio_pci_cfg_read32(&dev, 0), hi = virtio_pci_cfg_read32(&dev, 4);
        for (i = 0; i < 6; ++i)
            mac[i] = (uint8_t)(i < 4 ? lo >> (8 * i) : hi >> (8 * (i - 4)));
    } else {                                            /* locally administered address */
        const uint32_t r = net_rand32();
        mac[0] = 0x02; mac[1] = 0x53;
        for (i = 2; i < 6; ++i)
            mac[i] = (uint8_t)(r >> (8 * (i - 2)));
    }
    virtq_suppress_interrupts(txq, 1);                  /* transmit buffers are reclaimed on the next send */
    /* Chained INTx like the other NICs; if the vector belongs to the virtio transport (virtio-gpu), share through it. */
    if (!nic_irq_attach(d, virtio_net_irq)) {
        polled = 0;
    } else if (pci_intx_ready() && !virtio_pci_irq_enable(&dev, virtio_net_transport_irq, 0)) {
        pci_intx_disable(&dev.pci, 0);
        polled = 0;
    } else {
        virtq_suppress_interrupts(rxq, 1);
    }
    virtio_pci_driver_ok(&dev);
    for (i = 0; i < rxq->size && i < RX_N; ++i)
        rx_post(i);
    kick(rxq);
    kprintf("K64 net: virtio-net %x:%x irq=%u%s mac=%x:%x:%x:%x:%x:%x link=%d\n", d->vendor, d->device,
            (unsigned)d->irq_line, polled ? " (polled)" : "", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            virtio_net_link_up());
    return 0;
}

static void tx_reclaim(void)
{
    void *c;
    uint32_t written;
    while ((c = virtq_get_used(txq, &written)) != 0)
        tx_busy[(uintptr_t)c - 1] = 0;
}

static int virtio_net_send(const uint8_t *frame, uint32_t len)
{
    const uint64_t t0 = ticks_now();
    virtq_sg_t sg;
    unsigned i;
    for (;;) {
        tx_reclaim();
        for (i = 0; i < TX_N && tx_busy[i]; ++i)
            ;
        if (i < TX_N && virtq_num_free(txq))
            break;
        if (ticks_now() - t0 > 20)
            return -1;
        thread_yield();
    }
    memset(tx_va[i], 0, VNET_HDR);
    memcpy(tx_va[i] + VNET_HDR, frame, len);
    sg.pa = tx_pa[i];
    sg.len = VNET_HDR + len;
    tx_busy[i] = 1;
    virtq_add(txq, &sg, 1, 0, 0, (void *)(uintptr_t)(i + 1));
    kick(txq);
    return 0;
}

static unsigned virtio_net_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    unsigned n = 0, seen = 0;
    while (seen < NIC_RX_BUDGET && virtq_has_used(rxq)) {
        uint32_t written = 0;
        void *c = virtq_get_used(rxq, &written);
        unsigned i;
        ++seen;
        if (!c)
            continue;
        i = (unsigned)(uintptr_t)c - 1;
        if (written >= VNET_HDR + ETH_HLEN && written <= NIC_BUF_SIZE) {
            cb(rx_va[i] + VNET_HDR, written - VNET_HDR);
            ++n;
        } else {
            ++g_nic_stats[NIC_ST_RX_ERROR];
        }
        rx_post(i);
    }
    if (seen)
        kick(rxq);
    return n;
}

const nic_ops_t nic_ops_virtio = { "net_virtio", virtio_net_match, virtio_net_probe, virtio_net_send, virtio_net_link_up,
                                   virtio_net_rx_drain };
#endif
