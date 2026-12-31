/* SPDX-License-Identifier: GPL-2.0-only
 * Realtek RTL8111/8168/8411 PCIe Gigabit Ethernet (and the RTL810x siblings with the same programming model). Register
 * layout and the RTL8168G-and-later start-up follow the GPL-2.0 Linux r8169 driver; no code is copied.
 * QEMU does not emulate this family: the driver has only been compiled, never run.
 *
 * One transmit and one receive descriptor ring, copy in and out, optional INTx (polled otherwise). The station address is
 * what the chip loaded into IDR0-5.
 * NOT implemented: the PHY firmware patches (rtl_nic firmware files) and per-revision PHY/PCIe tuning of r8169, RTL8125/6
 * 2.5GbE (a different register map), jumbo frames, VLAN, checksum offload, power management.
 */
#include "nic.h"

#ifdef SHZ_STANDALONE

enum {
    R_IDR0 = 0x00, R_TNPDS = 0x20, R_CR = 0x37, R_TPPOLL = 0x38, R_IMR = 0x3c, R_ISR = 0x3e, R_TCR = 0x40, R_RCR = 0x44,
    R_9346CR = 0x50, R_PHYAR = 0x60, R_PHYSTATUS = 0x6c, R_OCPDR = 0xb0, R_GPHY_OCP = 0xb8, R_MCU = 0xd3, R_RMS = 0xda,
    R_CPLUSCMD = 0xe0, R_INTRMIT = 0xe2, R_RDSAR = 0xe4, R_MTPS = 0xec, R_MISC = 0xf0
};

enum { CR_TE = 0x04, CR_RE = 0x08, CR_RST = 0x10 };
enum { ISR_ROK = 0x01, ISR_RER = 0x02, ISR_RDU = 0x10, ISR_LINKCHG = 0x20, ISR_FOVW = 0x40, ISR_SERR = 0x8000 };
#define ISR_WANTED (ISR_ROK | ISR_RER | ISR_RDU | ISR_LINKCHG | ISR_FOVW | ISR_SERR)
#define D_OWN 0x80000000u
#define D_EOR 0x40000000u
#define D_FS 0x20000000u
#define D_LS 0x10000000u
#define D_RES 0x00200000u
#define MCU_NOW_IS_OOB 0x80u
#define MCU_LINK_LIST_RDY 0x02u
#define MISC_RXDV_GATED 0x00080000u
#define OCP_FLAG 0x80000000u

#define RX_N 256u
#define TX_N 64u

typedef struct { volatile uint32_t opts1, opts2; volatile uint64_t addr; } desc_t;

static volatile uint8_t *regs;
static int ocp_phy;                             /* RTL8168g and later: PHY behind GPHY_OCP, RX gate, OOB state */
static desc_t *rx_ring, *tx_ring;
static uint64_t rx_ring_pa, tx_ring_pa, rx_pa[RX_N], tx_pa[TX_N];
static uint8_t *rx_va[RX_N], *tx_va[TX_N];
static uint32_t rx_cur, tx_cur;

static uint8_t r8(unsigned r) { return regs[r]; }
static uint16_t r16(unsigned r) { return *(volatile uint16_t *)(regs + r); }
static uint32_t r32(unsigned r) { return *(volatile uint32_t *)(regs + r); }
static void w8(unsigned r, uint8_t v) { regs[r] = v; }
static void w16(unsigned r, uint16_t v) { *(volatile uint16_t *)(regs + r) = v; }
static void w32(unsigned r, uint32_t v) { *(volatile uint32_t *)(regs + r) = v; }

/* ---------------------------------------------------------------- PHY and MAC OCP access */
static int phy_read(unsigned reg, uint16_t *val)
{
    unsigned i;
    if (ocp_phy) {
        w32(R_GPHY_OCP, (0xa400u + reg * 2) << 15);
        for (i = 0; i < 100; ++i) {
            nic_udelay(10);
            if (r32(R_GPHY_OCP) & OCP_FLAG) {
                *val = (uint16_t)r32(R_GPHY_OCP);
                return 0;
            }
        }
        return -1;
    }
    w32(R_PHYAR, (reg & 0x1f) << 16);
    for (i = 0; i < 100; ++i) {
        nic_udelay(10);
        if (r32(R_PHYAR) & OCP_FLAG) {
            *val = (uint16_t)r32(R_PHYAR);
            nic_udelay(20);
            return 0;
        }
    }
    return -1;
}

static void phy_write(unsigned reg, uint16_t val)
{
    unsigned i;
    if (ocp_phy) {
        w32(R_GPHY_OCP, OCP_FLAG | (0xa400u + reg * 2) << 15 | val);
        for (i = 0; i < 100 && (r32(R_GPHY_OCP) & OCP_FLAG); ++i)
            nic_udelay(10);
        return;
    }
    w32(R_PHYAR, OCP_FLAG | (reg & 0x1f) << 16 | val);
    for (i = 0; i < 100 && (r32(R_PHYAR) & OCP_FLAG); ++i)
        nic_udelay(10);
    nic_udelay(20);
}

static void mac_ocp_modify(uint32_t reg, uint16_t clear, uint16_t bits)
{
    uint32_t v;
    w32(R_OCPDR, reg << 15);
    v = r32(R_OCPDR) & 0xffff;
    w32(R_OCPDR, OCP_FLAG | reg << 15 | (uint16_t)((v & ~clear) | bits));
}

static void wait_link_list_ready(void)
{
    unsigned i;
    for (i = 0; i < 50 && !(r8(R_MCU) & MCU_LINK_LIST_RDY); ++i)
        nic_udelay(100);
}

/* 8168g and later may still be run by the out-of-band (DASH/WoL) firmware path: close the receive gate, stop the rings,
 * leave OOB mode and rebuild the internal link list. */
static void exit_oob(void)
{
    w32(R_MISC, r32(R_MISC) | MISC_RXDV_GATED);
    nic_msleep(2);
    w8(R_CR, r8(R_CR) & (uint8_t)~(CR_TE | CR_RE));
    nic_msleep(1);
    w8(R_MCU, r8(R_MCU) & (uint8_t)~MCU_NOW_IS_OOB);
    mac_ocp_modify(0xe8de, 0x4000, 0);
    wait_link_list_ready();
    mac_ocp_modify(0xe8de, 0, 0x8000);
    wait_link_list_ready();
}

static int rtl8168_link_up(void)
{
    const uint8_t s = r8(R_PHYSTATUS);
    return s != 0xff && (s & 0x02) != 0;
}

static void rtl8168_irq(void *ctx)
{
    const uint16_t s = r16(R_ISR);
    (void)ctx;
    if (!(s & ISR_WANTED) || s == 0xffff)
        return;
    w16(R_ISR, s);                              /* write 1 to clear; deasserts INTx */
    ++g_nic_stats[NIC_ST_IRQ];
    if (s & (ISR_RDU | ISR_FOVW))
        ++g_nic_stats[NIC_ST_RX_OVERFLOW];
    nic_kick();
}

static int rtl8168_match(const pci_dev_t *d) { return nic_is_rtl8168(d->vendor, d->device); }

static int rtl8168_probe(const pci_dev_t *d, uint8_t mac[6])
{
    uint64_t page_rx, page_tx;
    uint32_t xid, rcr, tcr;
    uint16_t v;
    unsigned i, bar;
    int polled, evl_up;

    pci_enable(d, 0, 1, 1);
    for (bar = 1, regs = 0; bar <= 2 && !regs; ++bar)   /* first memory BAR: BAR2 on PCIe parts (BAR1 is unused) */
        regs = nic_map_bar(d, bar, 0x100, 0x1000);
    if (!regs) {
        kprintf("K64 net: rtl8168: no memory BAR\n");
        return -1;
    }
    xid = (r32(R_TCR) >> 20) & 0xfcf;
    if (r32(R_TCR) == 0xffffffffu) {
        kprintf("K64 net: rtl8168: registers read all ones (device powered off?)\n");
        return -1;
    }
    switch (xid & 0x7cf) {
    case 0x4c0: case 0x4c1: case 0x502: case 0x509: case 0x540: case 0x541: case 0x54a: case 0x54b: case 0x5c8: case 0x6c0:
        ocp_phy = 1;                                    /* 8168g, gu, h, ep, fp, 8411b */
        break;
    case 0x608: case 0x609: case 0x641: case 0x649: case 0x64a:
        kprintf("K64 net: rtl8168: XID %x is a 2.5GbE RTL8125/8126, not supported\n", xid);
        return -1;
    default:
        ocp_phy = 0;
        break;
    }
    evl_up = ocp_phy || (xid & 0x7c8) == 0x2c8 || (xid & 0x7cf) == 0x480 || (xid & 0x7cf) == 0x481 || (xid & 0x7c8) == 0x488;

    w16(R_IMR, 0);
    w16(R_ISR, 0xffff);
    page_rx = pmm_alloc();
    page_tx = pmm_alloc();
    if (!page_rx || !page_tx || nic_alloc_bufs(rx_va, rx_pa, RX_N) || nic_alloc_bufs(tx_va, tx_pa, TX_N)) {
        kprintf("K64 net: rtl8168: DMA memory allocation failed\n");
        return -1;
    }
    rx_ring = (desc_t *)p2v(page_rx);
    rx_ring_pa = page_rx;
    tx_ring = (desc_t *)p2v(page_tx);
    tx_ring_pa = page_tx;

    w32(R_RCR, r32(R_RCR) & ~0x3fu);                    /* accept nothing while reconfiguring */
    if (ocp_phy)
        exit_oob();
    w8(R_CR, CR_RST);
    for (i = 0; i < 100 && (r8(R_CR) & CR_RST); ++i)
        nic_udelay(100);
    if (r8(R_CR) & CR_RST) {
        kprintf("K64 net: rtl8168: reset did not complete\n");
        return -1;
    }
    for (i = 0; i < 6; ++i)
        mac[i] = r8(R_IDR0 + i);
    if ((mac[0] & 1) || !(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5])) {
        kprintf("K64 net: rtl8168: no station address\n");
        return -1;
    }

    for (i = 0; i < RX_N; ++i) {
        rx_ring[i].addr = rx_pa[i];
        rx_ring[i].opts2 = 0;
        rx_ring[i].opts1 = D_OWN | (i == RX_N - 1 ? D_EOR : 0) | NIC_BUF_SIZE;
    }
    for (i = 0; i < TX_N; ++i) {
        tx_ring[i].addr = tx_pa[i];
        tx_ring[i].opts2 = 0;
        tx_ring[i].opts1 = i == TX_N - 1 ? D_EOR : 0;
    }
    rx_cur = 0;
    tx_cur = 0;
    __asm__ volatile("sfence" ::: "memory");

    w8(R_9346CR, 0xc0);                                 /* unlock configuration registers */
    w16(R_CPLUSCMD, r16(R_CPLUSCMD) & 0x2003u);         /* no VLAN stripping, no checksum offload */
    w8(R_MTPS, evl_up ? 0x27 : 0x3f);
    w16(R_RMS, 1536);                                   /* a frame always fits one buffer */
    w16(R_INTRMIT, 0);
    w32(R_TNPDS + 4, (uint32_t)(tx_ring_pa >> 32));
    w32(R_TNPDS, (uint32_t)tx_ring_pa);
    w32(R_RDSAR + 4, (uint32_t)(rx_ring_pa >> 32));
    w32(R_RDSAR, (uint32_t)rx_ring_pa);
    w8(R_9346CR, 0x00);
    (void)r8(R_CR);
    w8(R_CR, CR_TE | CR_RE);

    if (ocp_phy)
        rcr = 1u << 15 | 1u << 14 | 7u << 8 | 1u << 11; /* RX128, multi, unlimited burst, no early receive */
    else if ((xid & 0x7c8) == 0x380)
        rcr = 7u << 13 | 7u << 8;                       /* 8168b: FIFO threshold, unlimited burst */
    else
        rcr = 1u << 15 | 7u << 8;
    w32(0x08, 0xffffffffu);                             /* MAR0-7: every multicast hash bucket (IPv6) */
    w32(0x0c, 0xffffffffu);
    w32(R_RCR, rcr | 0x08u | 0x04u | 0x02u);            /* broadcast, multicast, our unicast */
    tcr = 7u << 8 | 3u << 24 | (evl_up ? 1u << 7 : 0);  /* unlimited burst, standard inter-frame gap */
    w32(R_TCR, tcr);
    if (evl_up)
        w32(R_MISC, r32(R_MISC) & ~MISC_RXDV_GATED);

    if (!ocp_phy)
        phy_write(31, 0);                               /* PHY page 0 */
    if (!phy_read(0, &v) && v != 0xffff)                /* BMCR: power up, restart autonegotiation */
        phy_write(0, (uint16_t)((v & ~(0x0800u | 0x0400u | 0x4000u)) | 0x1000u | 0x0200u));
    else
        kprintf("K64 net: rtl8168: PHY not readable; relying on firmware link setup\n");

    polled = nic_irq_attach(d, rtl8168_irq);
    w16(R_IMR, polled ? 0 : ISR_WANTED);
    kprintf("K64 net: rtl8168 %x:%x xid=%x irq=%u%s mac=%x:%x:%x:%x:%x:%x link=%d\n", d->vendor, d->device, xid,
            (unsigned)d->irq_line, polled ? " (polled)" : "", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            rtl8168_link_up());
    return 0;
}

static int rtl8168_send(const uint8_t *frame, uint32_t len)
{
    const uint32_t i = tx_cur;
    const uint64_t t0 = ticks_now();
    while (tx_ring[i].opts1 & D_OWN) {                  /* ring full until the chip catches up */
        if (ticks_now() - t0 > 20)
            return -1;
        thread_yield();
    }
    memcpy(tx_va[i], frame, len);
    tx_ring[i].opts2 = 0;
    __asm__ volatile("sfence" ::: "memory");
    tx_ring[i].opts1 = D_OWN | D_FS | D_LS | (i == TX_N - 1 ? D_EOR : 0) | len;
    tx_cur = (i + 1) % TX_N;
    __asm__ volatile("sfence" ::: "memory");
    w8(R_TPPOLL, 0x40);                                 /* normal-priority queue has work */
    return 0;
}

static unsigned rtl8168_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    unsigned n = 0, seen = 0;
    while (seen < NIC_RX_BUDGET && !(rx_ring[rx_cur].opts1 & D_OWN)) {
        const uint32_t i = rx_cur;
        uint32_t st, len;
        __asm__ volatile("lfence" ::: "memory");
        st = rx_ring[i].opts1;
        len = st & 0x3fff;                              /* includes the 4-byte FCS */
        if ((st & (D_FS | D_LS)) == (D_FS | D_LS) && !(st & D_RES) && len >= ETH_HLEN + 4 && len <= NIC_BUF_SIZE) {
            cb(rx_va[i], len - 4);
            ++n;
        } else {
            ++g_nic_stats[NIC_ST_RX_ERROR];
        }
        rx_ring[i].opts2 = 0;
        __asm__ volatile("sfence" ::: "memory");
        rx_ring[i].opts1 = D_OWN | (i == RX_N - 1 ? D_EOR : 0) | NIC_BUF_SIZE;
        rx_cur = (i + 1) % RX_N;
        ++seen;
    }
    return n;
}

const nic_ops_t nic_ops_rtl8168 = { "net_rtl8168", rtl8168_match, rtl8168_probe, rtl8168_send, rtl8168_link_up,
                                    rtl8168_rx_drain };
#endif
