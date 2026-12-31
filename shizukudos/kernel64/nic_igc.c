/* SPDX-License-Identifier: GPL-2.0-only
 * Intel Ethernet controllers with the "advanced" descriptor model: the copper 82575/82576/82580/I350/I210/I211 gigabit
 * parts (igb family) and the I220-V/I221-V/I225/I226 2.5GbE parts (igc family). Ids are in nic_ids.h.
 *
 * Register names and the reset, semaphore, PHY and ring sequences follow OpenBSD's if_em (82575 and later) and if_igc
 * with the Intel shared code they carry, and Intel's 82576 and I225 datasheets; no code is copied.
 * QEMU emulates the 82576 ("igb"), which tests/run_k64_net.py --nic igb runs. Every other id, the whole igc family
 * included, has only been compiled: nothing here has run on hardware.
 *
 * One receive ring (advanced one-buffer descriptors) and one transmit ring (advanced data descriptors), copy in and out,
 * no checksum or segmentation offload, no VLAN, optional INTx (polled otherwise). The station address is what hardware
 * loaded into receive address register 0 from NVM. DMA addresses are 64-bit on every supported part, so no mask is needed.
 * NOT implemented: fibre/SerDes/SGMII link setup, NVM parsing and checksum, the I210 flash-less PLL workaround, EEE and
 * DMA coalescing configuration, LTR, MSI/MSI-X, several queues, jumbo frames, power management.
 */
#include "nic.h"

#ifdef SHZ_STANDALONE

enum {
    CTRL = 0x0000, STATUS = 0x0008, EECD = 0x0010, CTRL_EXT = 0x0018, MDIC = 0x0020, RCTL = 0x0100, TCTL = 0x0400,
    MDICNFG = 0x0e04, PHPM = 0x0e14, EIMC = 0x1528, EITR0 = 0x1680,
    RDBAL = 0x2800, RDBAH = 0x2804, RDLEN = 0x2808, SRRCTL = 0x280c, RDH = 0x2810, RDT = 0x2818, RXDCTL = 0x2828,
    TDBAL = 0x3800, TDBAH = 0x3804, TDLEN = 0x3808, TDH = 0x3810, TDT = 0x3818, TXDCTL = 0x3828, RXCSUM = 0x5000,
    MTA = 0x5200, RAL0 = 0x5400, RAH0 = 0x5404, MRQC = 0x5818, SWSM = 0x5b50, SW_FW_SYNC = 0x5b5c, UTA = 0xa000
};
#define BAR_NEED 0xa200u                        /* up to the unicast hash table */
/* Interrupt cause and mask: the 82575-I210 decode them at the 8254x offsets, the I225/I226 at 0x15xx. */
#define IGB_ICR 0x00c0u
#define IGB_IMS 0x00d0u
#define IGB_IMC 0x00d8u
#define IGC_ICR 0x1500u
#define IGC_IMS 0x1508u
#define IGC_IMC 0x150cu

#define CTRL_GIO_MASTER_DISABLE 0x00000004u
#define CTRL_LRST 0x00000008u
#define CTRL_SLU 0x00000040u
#define CTRL_ILOS 0x00000080u
#define CTRL_FRCSPD 0x00000800u
#define CTRL_FRCDPX 0x00001000u
#define CTRL_RST 0x04000000u
#define CTRL_DEV_RST 0x20000000u
#define CTRL_PHY_RST 0x80000000u
#define STATUS_LU 0x00000002u
#define STATUS_GIO_MASTER_ENABLE 0x00080000u
#define EECD_AUTO_RD 0x00000200u
#define CTRL_EXT_DRV_LOAD 0x10000000u           /* tells the management firmware a host driver owns the port */
#define RCTL_EN 0x00000002u
#define RCTL_BAM 0x00008000u
#define RCTL_MPE 0x00000010u                     /* every multicast frame: IPv6 neighbour discovery needs them */
#define RCTL_SECRC 0x04000000u
#define TCTL_EN 0x00000002u
#define TCTL_PSP 0x00000008u
#define TCTL_RTLC 0x01000000u
#define XDCTL_ENABLE 0x02000000u
#define SRRCTL_BSIZE_2K 2u                      /* packet buffer size in KiB */
#define SRRCTL_ADV_ONEBUF 0x02000000u
#define ICR_LSC 0x00000004u
#define ICR_RXDMT0 0x00000010u
#define ICR_RXO 0x00000040u
#define ICR_RXDW 0x00000080u
#define RAH_AV 0x80000000u
#define SWSM_SMBI 0x00000001u
#define SWSM_SWESMBI 0x00000002u
#define PHPM_GO_LINKD 0x00000020u
#define MDIC_READY 0x10000000u
#define MDIC_ERROR 0x40000000u

/* transmit descriptor, read format cmd_type_len / olinfo_status, and the written-back status */
#define TXD_DTYP_DATA 0x00300000u
#define TXD_EOP 0x01000000u
#define TXD_IFCS 0x02000000u
#define TXD_RS 0x08000000u
#define TXD_DEXT 0x20000000u
#define TXD_PAYLEN_SHIFT 14
#define TXD_STAT_DD 0x00000001u
/* receive descriptor, written-back status_error */
#define RXD_DD 0x00000001u
#define RXD_EOP 0x00000002u
#define RXD_ERRORS 0x97000000u                  /* CRC, symbol, sequence, carrier extension and data errors */

#define MII_BMCR 0
#define MII_PHYSID1 2
#define MII_ANAR 4
#define MII_GTCR 9
#define MII_MMDAC 13
#define MII_MMDAAD 14
#define BMCR_RESTART_AN 0x0200u
#define BMCR_ISOLATE 0x0400u
#define BMCR_PDOWN 0x0800u
#define BMCR_ANENABLE 0x1000u
#define BMCR_LOOPBACK 0x4000u
#define ANAR_ALL_10_100_PAUSE 0x0de1u           /* 802.3, 10/100 half and full, symmetric and asymmetric pause */
#define GTCR_1000_FD 0x0200u
#define MMD_AN 7
#define MMD_AN_MULTIGBT_CTRL 0x0020
#define MMD_AN_ADV_2500 0x0080u

#define RX_N 256u
#define TX_N 64u

typedef struct { volatile uint64_t addr, hdr_addr; } rxd_read_t;
typedef struct { volatile uint32_t info, rss, status_error; volatile uint16_t length, vlan; } rxd_wb_t;
typedef union { rxd_read_t read; rxd_wb_t wb; } rxd_t;
typedef struct { volatile uint64_t addr; volatile uint32_t cmd_type_len, olinfo_status; } txd_t; /* status aliases olinfo */
_Static_assert(sizeof(rxd_t) == 16 && sizeof(txd_t) == 16, "advanced descriptors are 16 bytes");

static volatile uint8_t *regs;
static enum nic_igc_family family;
static unsigned pci_func, phy_addr;
static uint32_t reg_icr, reg_ims, reg_imc;
static rxd_t *rx_ring;
static txd_t *tx_ring;
static uint64_t rx_ring_pa, tx_ring_pa, rx_pa[RX_N], tx_pa[TX_N];
static uint8_t *rx_va[RX_N], *tx_va[TX_N];
static uint32_t rx_cur, tx_cur;

static uint32_t rd(uint32_t r) { return *(volatile uint32_t *)(regs + r); }
static void wr(uint32_t r, uint32_t v) { *(volatile uint32_t *)(regs + r) = v; }
static void set(uint32_t r, uint32_t bits) { wr(r, rd(r) | bits); }
static void clr(uint32_t r, uint32_t bits) { wr(r, rd(r) & ~bits); }
static void flush(void) { (void)rd(STATUS); }
static void wmb(void) { __asm__ volatile("sfence" ::: "memory"); }

/* ---------------------------------------------------------------- PHY */
/* Software/firmware semaphore: SWSM guards SW_FW_SYNC, whose low bits are driver owners and high half firmware owners. */
static int swsm_get(void)
{
    unsigned i;
    for (i = 0; i < 2000 && (rd(SWSM) & SWSM_SMBI); ++i)    /* a read that returns SMBI clear has set it */
        nic_udelay(50);
    if (i == 2000) {                                        /* left behind by an earlier owner: release once */
        clr(SWSM, SWSM_SMBI | SWSM_SWESMBI);
        if (rd(SWSM) & SWSM_SMBI)
            return -1;
    }
    for (i = 0; i < 2000; ++i) {
        set(SWSM, SWSM_SWESMBI);
        if (rd(SWSM) & SWSM_SWESMBI)
            return 0;
        nic_udelay(50);
    }
    clr(SWSM, SWSM_SMBI | SWSM_SWESMBI);
    return -1;
}
static void swsm_put(void) { clr(SWSM, SWSM_SMBI | SWSM_SWESMBI); }

static uint32_t phy_sem_mask(void)
{
    static const uint32_t mask[4] = { 0x02, 0x04, 0x20, 0x40 };
    return mask[pci_func & 3];
}

static int phy_acquire(void)
{
    const uint32_t m = phy_sem_mask();
    unsigned i;
    for (i = 0; i < 200; ++i) {
        uint32_t s;
        if (swsm_get())
            return -1;
        s = rd(SW_FW_SYNC);
        if (!(s & (m | m << 16))) {
            wr(SW_FW_SYNC, s | m);
            swsm_put();
            return 0;
        }
        swsm_put();
        nic_msleep(5);
    }
    return -1;
}

static void phy_release(void)
{
    if (!swsm_get()) {
        clr(SW_FW_SYNC, phy_sem_mask());
        swsm_put();
    }
}

static int mdic(unsigned reg, int write, uint16_t *val)
{
    uint32_t v = 0;
    unsigned i;
    wr(MDIC, (write ? *val : 0u) | (reg & 0x1f) << 16 | phy_addr << 21 | (write ? 1u : 2u) << 26);
    for (i = 0; i < 2000; ++i) {
        nic_udelay(50);
        v = rd(MDIC);
        if (v & MDIC_READY)
            break;
    }
    if (!(v & MDIC_READY) || (v & MDIC_ERROR) || ((v >> 16) & 0x1f) != (reg & 0x1f))
        return -1;
    if (!write)
        *val = (uint16_t)v;
    return 0;
}

static int phy_wr(unsigned reg, uint16_t val) { return mdic(reg, 1, &val); }

/* Clause 45 register behind the clause 22 access registers 13/14 (the 2.5G advertisement of the igc PHY). */
static int mmd_modify(unsigned devad, uint16_t addr, uint16_t bits)
{
    uint16_t v = 0;
    int bad = phy_wr(MII_MMDAC, (uint16_t)devad) | phy_wr(MII_MMDAAD, addr) |
              phy_wr(MII_MMDAC, (uint16_t)(0x4000 | devad)) | mdic(MII_MMDAAD, 0, &v);
    if (!bad)
        bad = phy_wr(MII_MMDAAD, (uint16_t)(v | bits));
    phy_wr(MII_MMDAC, 0);
    return bad;
}

/* The igb copper PHY is at address 1, or where MDICNFG says (82580/I350); the igc PHY is addressed as 0. */
static int phy_find(void)
{
    unsigned cand[3] = { 1, 1, 0 }, i;
    uint16_t id;
    if (family == NIC_IGC_I225)
        cand[0] = cand[1] = 0;
    else if (family == NIC_IGC_82580 || family == NIC_IGC_I350)
        cand[1] = rd(MDICNFG) >> 21 & 0x1f;
    for (i = 0; i < 3; ++i) {
        phy_addr = cand[i];
        if (!mdic(MII_PHYSID1, 0, &id) && id != 0 && id != 0xffff)
            return 0;
    }
    return -1;
}

/* Powers the PHY up, restores the full advertisement (firmware may have left a wake-on-LAN speed) and restarts
 * autonegotiation. The MAC follows the speed and duplex the internal PHY negotiates. */
static void phy_start(void)
{
    uint16_t v;
    if (phy_acquire()) {
        kprintf("K64 net: igc: PHY semaphore not granted; relying on firmware link setup\n");
        return;
    }
    if (family == NIC_IGC_I225)
        clr(PHPM, PHPM_GO_LINKD);
    if (phy_find()) {
        kprintf("K64 net: igc: no PHY answers; relying on firmware link setup\n");
    } else {
        if (!mdic(MII_BMCR, 0, &v) && v != 0xffff) {
            uint16_t g = 0;
            phy_wr(MII_ANAR, ANAR_ALL_10_100_PAUSE);
            if (!mdic(MII_GTCR, 0, &g))
                phy_wr(MII_GTCR, (uint16_t)(g | GTCR_1000_FD));
            if (family == NIC_IGC_I225 && mmd_modify(MMD_AN, MMD_AN_MULTIGBT_CTRL, MMD_AN_ADV_2500))
                kprintf("K64 net: igc: 2.5G advertisement not written\n");
            v = (uint16_t)((v & ~(BMCR_PDOWN | BMCR_ISOLATE | BMCR_LOOPBACK)) | BMCR_ANENABLE | BMCR_RESTART_AN);
            phy_wr(MII_BMCR, v);
        }
    }
    phy_release();
}

/* ---------------------------------------------------------------- MAC */
static int mac_from_rar(uint8_t m[6])
{
    const uint32_t lo = rd(RAL0), hi = rd(RAH0);
    unsigned i;
    if (lo == 0xffffffffu)
        return 0;
    for (i = 0; i < 6; ++i)
        m[i] = (uint8_t)(i < 4 ? lo >> (8 * i) : hi >> (8 * (i - 4)));
    return !(m[0] & 1) && (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]);
}

static int mac_reset(void)
{
    const uint32_t rst = family == NIC_IGC_I225 ? CTRL_DEV_RST : CTRL_RST;
    unsigned i;
    set(CTRL, CTRL_GIO_MASTER_DISABLE);             /* no new bus-master requests, wait for the pending ones */
    for (i = 0; i < 800 && (rd(STATUS) & STATUS_GIO_MASTER_ENABLE); ++i)
        nic_udelay(100);
    if (i == 800)
        kprintf("K64 net: igc: PCIe master requests still pending at reset\n");
    wr(reg_imc, 0xffffffffu);
    wr(EIMC, 0xffffffffu);
    wr(RCTL, 0);
    wr(TCTL, TCTL_PSP);
    flush();
    nic_msleep(10);
    wr(CTRL, rd(CTRL) | rst);
    nic_msleep(10);                                 /* no register access right after the reset */
    for (i = 0; i < 100 && (rd(CTRL) & rst); ++i)
        nic_msleep(1);
    if (rd(CTRL) == 0xffffffffu || (rd(CTRL) & rst))
        return -1;
    for (i = 0; i < 20 && !(rd(EECD) & EECD_AUTO_RD); ++i)
        nic_msleep(1);                              /* NVM auto-load; parts without NVM never set it */
    nic_msleep(5);
    wr(reg_imc, 0xffffffffu);
    wr(EIMC, 0xffffffffu);
    (void)rd(reg_icr);
    clr(CTRL, CTRL_GIO_MASTER_DISABLE);
    return 0;
}

/* Sets a queue's enable bit and waits for the hardware to report it. */
static int queue_enable(uint32_t reg, uint32_t thresholds)
{
    unsigned i;
    wr(reg, thresholds | XDCTL_ENABLE);
    for (i = 0; i < 100 && !(rd(reg) & XDCTL_ENABLE); ++i)
        nic_udelay(100);
    return (rd(reg) & XDCTL_ENABLE) ? 0 : -1;
}

static int rings_start(void)
{
    unsigned i;
    memset(rx_ring, 0, RX_N * sizeof *rx_ring);
    memset(tx_ring, 0, TX_N * sizeof *tx_ring);
    for (i = 0; i < RX_N; ++i)
        rx_ring[i].read.addr = rx_pa[i];
    for (i = 0; i < TX_N; ++i)
        tx_ring[i].olinfo_status = TXD_STAT_DD;     /* free */
    rx_cur = 0;
    tx_cur = 0;
    wmb();

    wr(TDLEN, TX_N * sizeof *tx_ring);
    wr(TDBAL, (uint32_t)tx_ring_pa);
    wr(TDBAH, (uint32_t)(tx_ring_pa >> 32));
    wr(TDH, 0);
    wr(TDT, 0);
    if (queue_enable(TXDCTL, 8u | 1u << 8 | 1u << 16))     /* prefetch, host, write-back thresholds */
        return -1;
    wr(TCTL, TCTL_PSP | TCTL_RTLC | TCTL_EN | 0x0fu << 4 | 0x3fu << 12);

    wr(MRQC, 0);                                    /* one queue, no RSS */
    wr(RXCSUM, 0);                                  /* no checksum offload */
    wr(SRRCTL, SRRCTL_BSIZE_2K | SRRCTL_ADV_ONEBUF);
    wr(RDLEN, RX_N * sizeof *rx_ring);
    wr(RDBAL, (uint32_t)rx_ring_pa);
    wr(RDBAH, (uint32_t)(rx_ring_pa >> 32));
    wr(RDH, 0);
    wr(RDT, 0);
    if (queue_enable(RXDCTL, 8u | 8u << 8 | 1u << 16))
        return -1;
    wr(RCTL, RCTL_EN | RCTL_BAM | RCTL_MPE | RCTL_SECRC); /* unicast to RAR0, broadcast and multicast */
    wmb();
    wr(RDT, RX_N - 1);
    return 0;
}

static int igc_link_up(void)
{
    const uint32_t s = rd(STATUS);
    return s != 0xffffffffu && (s & STATUS_LU) != 0;
}

static void igc_irq(void *ctx)
{
    const uint32_t icr = rd(reg_icr);
    (void)ctx;
    if (!icr || icr == 0xffffffffu)
        return;                                     /* shared line: not ours */
    wr(reg_icr, icr);                                   /* write 1 to clear; deasserts INTx */
    ++g_nic_stats[NIC_ST_IRQ];
    if (icr & ICR_RXO)
        ++g_nic_stats[NIC_ST_RX_OVERFLOW];
    nic_kick();
}

static int igc_match(const pci_dev_t *d) { return nic_igc_family_of(d->vendor, d->device) != NIC_IGC_NONE; }

static int igc_probe(const pci_dev_t *d, uint8_t mac[6])
{
    uint8_t saved[6] = { 0 };
    uint64_t page_rx, page_tx;
    unsigned i;
    int have_saved, polled;

    family = nic_igc_family_of(d->vendor, d->device);
    pci_func = d->fn;
    reg_icr = family == NIC_IGC_I225 ? IGC_ICR : IGB_ICR;
    reg_ims = family == NIC_IGC_I225 ? IGC_IMS : IGB_IMS;
    reg_imc = family == NIC_IGC_I225 ? IGC_IMC : IGB_IMC;
    pci_enable(d, 0, 1, 1);                         /* memory space + bus mastering (DMA) */
    regs = nic_map_bar(d, 0, BAR_NEED, 0x20000);
    if (!regs) {
        kprintf("K64 net: igc: BAR0 is not a usable memory BAR\n");
        return -1;
    }
    if (rd(STATUS) == 0xffffffffu) {
        kprintf("K64 net: igc: registers read all ones (device powered off?)\n");
        return -1;
    }
    wr(reg_imc, 0xffffffffu);
    page_rx = pmm_alloc();
    page_tx = pmm_alloc();
    if (!page_rx || !page_tx || nic_alloc_bufs(rx_va, rx_pa, RX_N) || nic_alloc_bufs(tx_va, tx_pa, TX_N)) {
        kprintf("K64 net: igc: DMA memory allocation failed\n");
        return -1;
    }
    rx_ring = (rxd_t *)p2v(page_rx);
    rx_ring_pa = page_rx;
    tx_ring = (txd_t *)p2v(page_tx);
    tx_ring_pa = page_tx;

    have_saved = mac_from_rar(saved);
    if (mac_reset()) {
        kprintf("K64 net: igc: reset did not complete\n");
        return -1;
    }
    set(CTRL_EXT, CTRL_EXT_DRV_LOAD);
    if (!mac_from_rar(mac)) {
        if (!have_saved) {
            kprintf("K64 net: igc: no station address\n");
            return -1;
        }
        memcpy(mac, saved, 6);
    }
    wr(RAL0, (uint32_t)mac[0] | (uint32_t)mac[1] << 8 | (uint32_t)mac[2] << 16 | (uint32_t)mac[3] << 24);
    wr(RAH0, (uint32_t)mac[4] | (uint32_t)mac[5] << 8 | RAH_AV);
    for (i = 0; i < 128; ++i) {
        wr(MTA + 4 * i, 0);
        wr(UTA + 4 * i, 0);
    }

    wr(CTRL, (rd(CTRL) | CTRL_SLU) & ~(CTRL_LRST | CTRL_ILOS | CTRL_FRCSPD | CTRL_FRCDPX | CTRL_PHY_RST));
    if (rings_start()) {
        kprintf("K64 net: igc: a descriptor queue did not enable\n");
        wr(RCTL, 0);
        wr(TCTL, TCTL_PSP);
        wr(RXDCTL, 0);
        wr(TXDCTL, 0);
        return -1;
    }
    phy_start();

    polled = nic_irq_attach(d, igc_irq);
    if (!polled) {
        wr(EITR0, 50u << 2);                        /* at most one interrupt per ~50 us */
        (void)rd(reg_icr);
        wr(reg_ims, ICR_RXDW | ICR_RXDMT0 | ICR_RXO | ICR_LSC);
        flush();
    }
    kprintf("K64 net: igc %x:%x family %u irq=%u%s mac=%x:%x:%x:%x:%x:%x link=%d\n", d->vendor, d->device,
            (unsigned)family, (unsigned)d->irq_line, polled ? " (polled)" : "", mac[0], mac[1], mac[2], mac[3], mac[4],
            mac[5], igc_link_up());
    return 0;
}

static int igc_send(const uint8_t *frame, uint32_t len)
{
    const uint32_t i = tx_cur;
    const uint64_t t0 = ticks_now();
    while (!(tx_ring[i].olinfo_status & TXD_STAT_DD)) {     /* ring full until the MAC catches up */
        if (ticks_now() - t0 > 20)
            return -1;
        thread_yield();
    }
    memcpy(tx_va[i], frame, len);
    tx_ring[i].addr = tx_pa[i];                     /* write-back format overwrote it */
    tx_ring[i].cmd_type_len = len | TXD_DTYP_DATA | TXD_DEXT | TXD_EOP | TXD_IFCS | TXD_RS;
    tx_ring[i].olinfo_status = len << TXD_PAYLEN_SHIFT;     /* clears DD */
    tx_cur = (i + 1) % TX_N;
    wmb();
    wr(TDT, tx_cur);
    return 0;
}

static unsigned igc_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    unsigned n = 0, seen = 0;
    while (seen < NIC_RX_BUDGET && (rx_ring[rx_cur].wb.status_error & RXD_DD)) {
        const uint32_t i = rx_cur;
        uint32_t st;
        uint16_t len;
        __asm__ volatile("lfence" ::: "memory");    /* read the rest of the write-back after DD */
        st = rx_ring[i].wb.status_error;
        len = rx_ring[i].wb.length;
        if ((st & RXD_EOP) && !(st & RXD_ERRORS) && len >= ETH_HLEN && len <= NIC_BUF_SIZE) {
            cb(rx_va[i], len);
            ++n;
        } else {
            ++g_nic_stats[NIC_ST_RX_ERROR];
        }
        rx_ring[i].read.addr = rx_pa[i];            /* back to the read format; hdr_addr = 0 also clears DD */
        rx_ring[i].read.hdr_addr = 0;
        rx_cur = (i + 1) % RX_N;
        wmb();
        wr(RDT, i);                                 /* descriptor back to the MAC */
        ++seen;
    }
    return n;
}

const nic_ops_t nic_ops_igc = { "net_igc", igc_match, igc_probe, igc_send, igc_link_up, igc_rx_drain };
#endif
