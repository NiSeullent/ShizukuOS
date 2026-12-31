/* SPDX-License-Identifier: GPL-2.0-only
 * Intel Gigabit Ethernet: 8254x (e1000), 8257x/82583 (e1000e) and the MACs integrated in ICH/PCH chipsets including
 * I217, I218 and I219. Ids are in nic_ids.h. Register names and the PCH PHY/ULP sequences follow Intel's software
 * developer manuals and the GPL-2.0 Linux e1000e driver (ich8lan.c, phy.c, netdev.c); no code is copied.
 *
 * Programming model used for every family: legacy receive and transmit descriptors, one ring each, copy in and out,
 * optional INTx (polled otherwise). The MAC address is what hardware/firmware loaded into receive address register 0
 * (EERD EEPROM read as a fallback on 8254x). The PHY is left to autonegotiate.
 * PCH parts share the PHY with the management engine: before the MAC reset the PHY is taken out of Ultra Low Power mode
 * and the MAC-PHY link is moved off SMBus, under the software/firmware semaphore (EXTCNF_CTRL.SWFLAG).
 * NOT implemented: the per-speed link workarounds of e1000e (K1, beacon duration, inter-packet gap, EEE), NVM parsing,
 * jumbo frames, VLAN, checksum offload, fibre/SerDes variants, power management, 82542/82543 and 80003ES2LAN.
 */
#include "nic.h"

#ifdef SHZ_STANDALONE

enum {
    CTRL = 0x0000, STATUS = 0x0008, EERD = 0x0014, CTRL_EXT = 0x0018, MDIC = 0x0020, FEXTNVM3 = 0x003c, ICR = 0x00c0,
    ITR = 0x00c4, IOSFPC = 0x0f28, IMS = 0x00d0, IMC = 0x00d8, FEXTNVM7 = 0x00e4, RCTL = 0x0100, TCTL = 0x0400, TIPG = 0x0410,
    EXTCNF_CTRL = 0x0f00, PBECCSTS = 0x100c, RDBAL = 0x2800, RDBAH = 0x2804, RDLEN = 0x2808, RDH = 0x2810,
    RDT = 0x2818, RDTR = 0x2820, KABGTXD = 0x3004, TDBAL = 0x3800, TDBAH = 0x3804, TDLEN = 0x3808, TDH = 0x3810,
    TDT = 0x3818, TIDV = 0x3820, TXDCTL0 = 0x3828, TARC0 = 0x3840, TXDCTL1 = 0x3928, TARC1 = 0x3940, RXCSUM = 0x5000,
    RFCTL = 0x5008, MTA = 0x5200, RAL0 = 0x5400, RAH0 = 0x5404, MRQC = 0x5818, H2ME = 0x5b50, FWSM = 0x5b54,
    FEXTNVM11 = 0x5bbc, FFLT_DBG = 0x5f04
};

#define CTRL_GIO_MASTER_DISABLE 0x00000004u
#define CTRL_LRST 0x00000008u
#define CTRL_ASDE 0x00000020u
#define CTRL_SLU 0x00000040u
#define CTRL_ILOS 0x00000080u
#define CTRL_FRCSPD 0x00000800u
#define CTRL_FRCDPX 0x00001000u
#define CTRL_LANPHYPC_OVERRIDE 0x00010000u
#define CTRL_LANPHYPC_VALUE 0x00020000u
#define CTRL_MEHE 0x00080000u
#define CTRL_RST 0x04000000u
#define CTRL_PHY_RST 0x80000000u
#define STATUS_LU 0x00000002u
#define STATUS_LAN_INIT_DONE 0x00000200u
#define STATUS_PHYRA 0x00000400u
#define STATUS_GIO_MASTER_ENABLE 0x00080000u
#define CTRL_EXT_LPCD 0x00000004u
#define CTRL_EXT_FORCE_SMBUS 0x00000800u
#define CTRL_EXT_PHYPDEN 0x00100000u
#define CTRL_EXT_DRV_LOAD 0x10000000u            /* tells the management engine a host driver owns the MAC */
#define EXTCNF_SWFLAG 0x00000020u
#define EXTCNF_GATE_PHY_CFG 0x00000080u
#define FWSM_RSPCIPHY 0x00000040u                /* PHY reset allowed (not blocked by the management engine) */
#define FWSM_ULP_CFG_DONE 0x00000400u
#define FWSM_FW_VALID 0x00008000u
#define H2ME_ULP 0x00000800u
#define H2ME_ENFORCE_SETTINGS 0x00001000u
#define RCTL_EN 0x00000002u
#define RCTL_BAM 0x00008000u
#define RCTL_MPE 0x00000010u                     /* every multicast frame: IPv6 neighbour discovery needs them */
#define RCTL_SECRC 0x04000000u
#define TCTL_EN 0x00000002u
#define TCTL_PSP 0x00000008u
#define ICR_LSC 0x00000004u
#define ICR_RXDMT0 0x00000010u
#define ICR_RXO 0x00000040u
#define ICR_RXT0 0x00000080u
#define RAH_AV 0x80000000u
#define MDIC_READY 0x10000000u
#define MDIC_ERROR 0x40000000u

/* MII registers, and PCH PHY registers as (page, register) */
#define MII_BMCR 0
#define MII_PHYSID1 2
#define MII_PHYSID2 3
#define BMCR_RESTART_AN 0x0200u
#define BMCR_ISOLATE 0x0400u
#define BMCR_PDOWN 0x0800u
#define BMCR_ANENABLE 0x1000u
#define BMCR_LOOPBACK 0x4000u
#define HV(page, reg) (((uint32_t)(page) << 5) | (reg))
#define HV_OEM_BITS HV(768, 25)
#define BM_PORT_GEN_CFG HV(769, 17)
#define CV_SMB_CTRL HV(769, 23)
#define HV_PM_CTRL HV(770, 17)
#define I218_ULP_CONFIG1 HV(779, 16)

#define RX_N 256u
#define TX_N 64u

typedef struct { volatile uint64_t addr; volatile uint16_t len, csum; volatile uint8_t status, errors; volatile uint16_t special; } rxd_t;
typedef struct { volatile uint64_t addr; volatile uint16_t len; volatile uint8_t cso, cmd, status, css; volatile uint16_t special; } txd_t;

static volatile uint8_t *regs;
static enum nic_e1000_family family;
static uint16_t device_id;
static pci_dev_t pdev;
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

static int is_pch(void) { return family >= NIC_E1000_PCH; }
static int is_ich_or_pch(void) { return family >= NIC_E1000_ICH; }
static int is_pcie(void) { return family >= NIC_E1000_8257X; }

/* ---------------------------------------------------------------- PHY management */
static int mdic(unsigned phy, unsigned reg, int write, uint16_t *val)
{
    uint32_t v = 0;
    unsigned i;
    wr(MDIC, (write ? *val : 0u) | (reg & 0x1f) << 16 | phy << 21 | (write ? 1u : 2u) << 26);
    for (i = 0; i < 2000; ++i) {
        nic_udelay(20);
        v = rd(MDIC);
        if (v & MDIC_READY)
            break;
    }
    if (family == NIC_E1000_PCH2)
        nic_udelay(100);
    if (!(v & MDIC_READY) || (v & MDIC_ERROR) || ((v >> 16) & 0x1f) != (reg & 0x1f))
        return -1;
    if (!write)
        *val = (uint16_t)v;
    return 0;
}

/* PCH PHYs answer at address 2 for the standard page and at address 1 for pages from 768; registers above 15 are
 * reached by writing the page to register 31. */
static int hv(uint32_t offset, int write, uint16_t *val)
{
    const unsigned page = offset >> 5, reg = offset & 0x1f, phy = page >= 768 ? 1 : 2;
    if (reg > 15) {
        uint16_t sel = (uint16_t)((page == 768 ? 0 : page) << 5);
        if (mdic(1, 31, 1, &sel))
            return -1;
    }
    return mdic(phy, reg, write, val);
}

static int swflag_acquire(void)
{
    unsigned i;
    for (i = 0; i < 100 && (rd(EXTCNF_CTRL) & EXTCNF_SWFLAG); ++i)
        nic_msleep(1);
    if (i == 100)
        return -1;
    set(EXTCNF_CTRL, EXTCNF_SWFLAG);
    for (i = 0; i < 1000; ++i) {
        if (rd(EXTCNF_CTRL) & EXTCNF_SWFLAG)
            return 0;
        nic_msleep(1);
    }
    clr(EXTCNF_CTRL, EXTCNF_SWFLAG);
    return -1;
}
static void swflag_release(void) { clr(EXTCNF_CTRL, EXTCNF_SWFLAG); }

static int phy_reset_blocked(void)
{
    unsigned i;
    for (i = 0; i < 30; ++i) {
        if (rd(FWSM) & FWSM_RSPCIPHY)
            return 0;
        nic_msleep(10);
    }
    return 1;
}

/* Power-cycles the PHY through the LANPHYPC pin: forces the MAC-PHY interconnect back to PCIe. */
static void toggle_lanphypc(void)
{
    uint32_t c;
    unsigned i;
    wr(FEXTNVM3, (rd(FEXTNVM3) & ~0x0c000000u) | 0x08000000u);      /* PHY config counter 50 ms */
    c = (rd(CTRL) | CTRL_LANPHYPC_OVERRIDE) & ~CTRL_LANPHYPC_VALUE;
    wr(CTRL, c);
    flush();
    nic_udelay(20);
    wr(CTRL, c & ~CTRL_LANPHYPC_OVERRIDE);
    flush();
    if (family < NIC_E1000_LPT) {
        nic_msleep(50);
        return;
    }
    for (i = 0; i < 20 && !(rd(CTRL_EXT) & CTRL_EXT_LPCD); ++i)
        nic_msleep(5);
    nic_msleep(30);
}

/* After a PHY reset: wait for the MAC to finish loading the PHY configuration from NVM. */
static void phy_cfg_done(void)
{
    unsigned i;
    nic_msleep(10);
    if (is_ich_or_pch()) {
        for (i = 0; i < 1500 && !(rd(STATUS) & STATUS_LAN_INIT_DONE); ++i)
            nic_udelay(150);
        clr(STATUS, STATUS_LAN_INIT_DONE);
        clr(STATUS, STATUS_PHYRA);
    }
}

static void phy_hw_reset(void)
{
    uint32_t c;
    if (phy_reset_blocked() || swflag_acquire())
        return;
    c = rd(CTRL);
    wr(CTRL, c | CTRL_PHY_RST);
    flush();
    nic_udelay(100);
    wr(CTRL, c);
    flush();
    nic_udelay(300);
    swflag_release();
    phy_cfg_done();
}

/* I218 (LM3/V3 and later) and I219 may have been left in Ultra Low Power mode by firmware or another OS. */
static void disable_ulp(void)
{
    uint16_t v;
    unsigned i;
    if (family < NIC_E1000_LPT || device_id == 0x153a || device_id == 0x153b || device_id == 0x15a0 || device_id == 0x15a1)
        return;
    if (rd(FWSM) & FWSM_FW_VALID) {                     /* the management engine owns the PHY: ask it */
        wr(H2ME, (rd(H2ME) & ~H2ME_ULP) | H2ME_ENFORCE_SETTINGS);
        for (i = 0; i < 250 && (rd(FWSM) & FWSM_ULP_CFG_DONE); ++i)
            nic_msleep(10);
        if (i == 250)
            kprintf("K64 net: e1000: management engine did not leave ULP\n");
        clr(H2ME, H2ME_ENFORCE_SETTINGS);
        return;
    }
    if (swflag_acquire())
        return;
    toggle_lanphypc();
    if (hv(CV_SMB_CTRL, 0, &v)) {                       /* PHY still on SMBus: move the MAC there to reach it */
        set(CTRL_EXT, CTRL_EXT_FORCE_SMBUS);
        nic_msleep(50);
    }
    if (!hv(CV_SMB_CTRL, 0, &v)) {
        v &= ~1u;                                       /* unforce SMBus in the PHY */
        hv(CV_SMB_CTRL, 1, &v);
    }
    clr(CTRL_EXT, CTRL_EXT_FORCE_SMBUS);
    if (!hv(HV_PM_CTRL, 0, &v)) {                       /* ULP entry disabled K1: enable it again */
        v |= 0x4000;
        hv(HV_PM_CTRL, 1, &v);
    }
    if (!hv(I218_ULP_CONFIG1, 0, &v)) {
        v &= (uint16_t)~(0x0004u | 0x0010u | 0x0020u | 0x0040u | 0x0100u | 0x0400u | 0x0800u | 0x1000u);
        hv(I218_ULP_CONFIG1, 1, &v);
        v |= 0x0001;                                    /* commit */
        hv(I218_ULP_CONFIG1, 1, &v);
    }
    clr(FEXTNVM7, 0x00000020u);                         /* allow SMBus release on PERST# again */
    swflag_release();
    phy_hw_reset();
    nic_msleep(50);
}

static int phy_accessible(void)
{
    uint16_t id1 = 0xffff, id2 = 0xffff;
    unsigned i;
    for (i = 0; i < 2; ++i)
        if (!hv(MII_PHYSID1, 0, &id1) && !hv(MII_PHYSID2, 0, &id2) && id1 != 0xffff && id2 != 0xffff && (id1 | id2))
            break;
    if (i == 2)
        return 0;
    if (family >= NIC_E1000_LPT && !(rd(FWSM) & FWSM_FW_VALID)) {
        uint16_t v;
        if (!hv(CV_SMB_CTRL, 0, &v)) {
            v &= ~1u;
            hv(CV_SMB_CTRL, 1, &v);
        }
        clr(CTRL_EXT, CTRL_EXT_FORCE_SMBUS);
    }
    return 1;
}

static void pch_phy_workarounds(void)
{
    const int gate = family >= NIC_E1000_PCH2;
    int ok;
    if (gate)
        set(EXTCNF_CTRL, EXTCNF_GATE_PHY_CFG);
    disable_ulp();
    if (swflag_acquire()) {
        kprintf("K64 net: e1000: PHY semaphore not granted\n");
    } else {
        ok = phy_accessible();
        if (!ok && family >= NIC_E1000_LPT) {           /* the interconnect may be in SMBus mode */
            set(CTRL_EXT, CTRL_EXT_FORCE_SMBUS);
            nic_msleep(50);
            ok = phy_accessible();
        }
        if (!ok && !(family == NIC_E1000_PCH && (rd(FWSM) & FWSM_FW_VALID)) && !phy_reset_blocked()) {
            toggle_lanphypc();
            ok = phy_accessible();
            if (!ok && family >= NIC_E1000_LPT) {
                clr(CTRL_EXT, CTRL_EXT_FORCE_SMBUS);
                ok = phy_accessible();
            }
        }
        swflag_release();
        if (ok)
            phy_hw_reset();
        else
            kprintf("K64 net: e1000: PHY not accessible\n");
    }
    if (gate && !(rd(FWSM) & FWSM_FW_VALID)) {
        nic_msleep(10);
        clr(EXTCNF_CTRL, EXTCNF_GATE_PHY_CFG);
    }
}

/* Powers the PHY up and restarts autonegotiation. */
static void phy_start(void)
{
    uint16_t v;
    unsigned phy = 1;
    if (is_pch()) {
        if (swflag_acquire())
            return;
        if (!hv(BM_PORT_GEN_CFG, 0, &v)) {              /* clear the host wake-up bit */
            v &= (uint16_t)~0x0010u;
            hv(BM_PORT_GEN_CFG, 1, &v);
        }
        if (!hv(HV_OEM_BITS, 0, &v)) {                  /* no low-power link-up, gigabit not disabled */
            v = (uint16_t)((v & ~(0x0004u | 0x0040u)) | 0x0400u);
            hv(HV_OEM_BITS, 1, &v);
        }
        phy = 2;
    } else if (family == NIC_E1000_ICH) {
        if (swflag_acquire())
            return;
        if (mdic(1, MII_PHYSID1, 0, &v) || v == 0xffff)
            phy = 2;
    }
    if (!mdic(phy, MII_BMCR, 0, &v) && v != 0xffff) {
        v = (uint16_t)((v & ~(BMCR_PDOWN | BMCR_ISOLATE | BMCR_LOOPBACK)) | BMCR_ANENABLE | BMCR_RESTART_AN);
        mdic(phy, MII_BMCR, 1, &v);
    } else {
        kprintf("K64 net: e1000: no PHY at address %u; relying on firmware link setup\n", phy);
    }
    if (is_ich_or_pch())
        swflag_release();
}

/* ---------------------------------------------------------------- MAC */
static int mac_valid(const uint8_t m[6])
{
    return !(m[0] & 1) && (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]);
}

static int mac_from_rar(uint8_t m[6])
{
    const uint32_t lo = rd(RAL0), hi = rd(RAH0);
    unsigned i;
    if (lo == 0xffffffffu)
        return 0;
    for (i = 0; i < 6; ++i)
        m[i] = (uint8_t)(i < 4 ? lo >> (8 * i) : hi >> (8 * (i - 4)));
    return mac_valid(m);
}

static int mac_from_eeprom(uint8_t m[6])                /* 8254x EERD layout */
{
    unsigned w, i;
    for (w = 0; w < 3; ++w) {
        uint32_t v = 0;
        wr(EERD, 1u | w << 8);
        for (i = 0; i < 2000 && !((v = rd(EERD)) & 0x10); ++i)
            nic_udelay(5);
        if (!(v & 0x10))
            return 0;
        m[2 * w] = (uint8_t)(v >> 16);
        m[2 * w + 1] = (uint8_t)(v >> 24);
    }
    return mac_valid(m);
}

/* I219 (Skylake on): descriptors left in a ring by firmware must be flushed before the reset or the unit hangs. */
static void flush_stale_rings(void)
{
    set(FEXTNVM11, 0x00002000u);
    if (!(pci_cfg_read32(&pdev, 0xe4) & 0x100) || !rd(TDLEN))
        return;
    memset(tx_ring, 0, TX_N * sizeof *tx_ring);
    wr(TDBAL, (uint32_t)tx_ring_pa);
    wr(TDBAH, (uint32_t)(tx_ring_pa >> 32));
    wr(TDLEN, TX_N * sizeof *tx_ring);
    wr(TDH, 0);
    wr(TDT, 0);
    set(TCTL, TCTL_EN);
    tx_ring[0].addr = tx_ring_pa;
    tx_ring[0].len = 512;
    tx_ring[0].cmd = 0x02;                              /* insert FCS */
    __asm__ volatile("sfence" ::: "memory");
    wr(TDT, 1);
    nic_udelay(250);
    if (pci_cfg_read32(&pdev, 0xe4) & 0x100) {          /* the receive ring still holds descriptors */
        clr(RCTL, RCTL_EN);
        flush();
        nic_udelay(150);
        wr(0x2828, (rd(0x2828) & 0xffffc000u) | 0x1fu | 1u << 8 | 0x01000000u);
        set(RCTL, RCTL_EN);
        flush();
        nic_udelay(150);
        clr(RCTL, RCTL_EN);
    }
}

static int mac_reset(void)
{
    uint32_t ctrl;
    unsigned i;
    int phy_too = 0, locked = 0;
    if (is_pcie()) {
        set(CTRL, CTRL_GIO_MASTER_DISABLE);
        for (i = 0; i < 800 && (rd(STATUS) & STATUS_GIO_MASTER_ENABLE); ++i)
            nic_udelay(100);
    }
    wr(IMC, 0xffffffffu);
    wr(RCTL, 0);
    wr(TCTL, TCTL_PSP);
    flush();
    nic_msleep(10);
    ctrl = rd(CTRL);
    if (is_ich_or_pch()) {
        if (!phy_reset_blocked()) {                     /* MAC and PHY together keeps their interconnect consistent */
            ctrl |= CTRL_PHY_RST;
            phy_too = 1;
        }
        locked = !swflag_acquire();
    }
    wr(CTRL, ctrl | CTRL_RST);
    nic_msleep(20);                                     /* no register access right after RST (PCH hangs on a flush) */
    if (locked)
        swflag_release();
    for (i = 0; i < 100 && (rd(CTRL) & CTRL_RST); ++i)
        nic_msleep(1);
    if (rd(CTRL) == 0xffffffffu || (rd(CTRL) & CTRL_RST))
        return -1;
    if (phy_too)
        phy_cfg_done();
    else
        nic_msleep(5);                                  /* EEPROM reload */
    wr(IMC, 0xffffffffu);
    (void)rd(ICR);
    if (is_ich_or_pch())
        set(KABGTXD, 0x00050000u);
    return 0;
}

/* Bits e1000e requires for the PCIe MACs (descriptor handling and receive-hang errata). */
static void pcie_hw_bits(void)
{
    set(CTRL_EXT, 1u << 22);
    if (is_pch())
        set(CTRL_EXT, CTRL_EXT_PHYPDEN);
    set(TXDCTL0, 1u << 22);
    set(TXDCTL1, 1u << 22);
    if (is_ich_or_pch()) {
        set(TARC0, 1u << 23 | 1u << 24 | 1u << 26 | 1u << 27 |
                       (family == NIC_E1000_ICH ? 1u << 28 | 1u << 29 : 0));
        set(TARC1, 1u << 24 | 1u << 26 | 1u << 30 | 1u << 28);
        set(RFCTL, 0x000000c0u);                        /* no NFS filtering */
    }
    if (family >= NIC_E1000_LPT) {
        set(PBECCSTS, 0x00010000u);                     /* packet buffer ECC */
        set(CTRL, CTRL_MEHE);
    }
    if (family >= NIC_E1000_TGP)
        set(FFLT_DBG, 0x00001000u);                     /* do not gate the DMA clock */
}

/* e1000e's "pch_spt" MAC type: the first I219 generation (and two Comet Lake ids built on it). */
static int is_skylake_i219(void)
{
    switch (device_id) {
    case 0x156f: case 0x1570: case 0x15b7: case 0x15b8: case 0x15b9: case 0x15d6: case 0x15d7: case 0x15d8: case 0x15e3:
    case 0x0d53: case 0x0d55:
        return 1;
    default:
        return 0;
    }
}

static void rings_start(void)
{
    unsigned i;
    memset(rx_ring, 0, RX_N * sizeof *rx_ring);
    memset(tx_ring, 0, TX_N * sizeof *tx_ring);
    for (i = 0; i < RX_N; ++i)
        rx_ring[i].addr = rx_pa[i];
    for (i = 0; i < TX_N; ++i) {
        tx_ring[i].addr = tx_pa[i];
        tx_ring[i].status = 1;                          /* free */
    }
    rx_cur = 0;
    tx_cur = 0;
    __asm__ volatile("sfence" ::: "memory");

    wr(RFCTL, rd(RFCTL) & ~0x00008000u);                /* legacy (not extended) receive descriptors */
    wr(MRQC, 0);
    wr(RXCSUM, 0);
    wr(RDBAL, (uint32_t)rx_ring_pa);
    wr(RDBAH, (uint32_t)(rx_ring_pa >> 32));
    wr(RDLEN, RX_N * sizeof *rx_ring);
    wr(RDH, 0);
    wr(RDTR, 0);
    wr(RCTL, RCTL_EN | RCTL_BAM | RCTL_MPE | RCTL_SECRC); /* 2 KiB buffers, unicast to RAR0, broadcast, multicast */
    wr(RDT, RX_N - 1);

    wr(TDBAL, (uint32_t)tx_ring_pa);
    wr(TDBAH, (uint32_t)(tx_ring_pa >> 32));
    wr(TDLEN, TX_N * sizeof *tx_ring);
    wr(TDH, 0);
    wr(TDT, 0);
    wr(TIDV, 0);
    if (is_pcie()) {                                    /* write every descriptor back, full prefetch */
        wr(TXDCTL0, (rd(TXDCTL0) & ~0x003f003fu) | 0x01010000u | 0x0100001fu);
        wr(TXDCTL1, (rd(TXDCTL1) & ~0x003f003fu) | 0x01010000u | 0x0100001fu);
    }
    wr(TIPG, is_pcie() ? 0x00602008u : 0x0060200au);
    wr(TCTL, TCTL_EN | TCTL_PSP | 0x0fu << 4 | 0x3fu << 12);
    if (is_skylake_i219()) {                            /* Skylake/Kaby Lake errata: data corruption and TX hang */
        set(IOSFPC, 0x00010000u);
        wr(TARC0, (rd(TARC0) & ~0x30000000u) | 0x20000000u);    /* 2 outstanding TX requests, not 3 */
    }
}

static int e1000_link_up(void)
{
    const uint32_t s = rd(STATUS);
    return s != 0xffffffffu && (s & STATUS_LU) != 0;
}

static void e1000_irq(void *ctx)
{
    const uint32_t icr = rd(ICR);                       /* read to clear; deasserts INTx */
    (void)ctx;
    if (!icr || icr == 0xffffffffu)
        return;                                         /* shared line: not ours */
    ++g_nic_stats[NIC_ST_IRQ];
    if (icr & ICR_RXO)
        ++g_nic_stats[NIC_ST_RX_OVERFLOW];
    nic_kick();
}

static int e1000_match(const pci_dev_t *d) { return nic_e1000_family_of(d->vendor, d->device) != NIC_E1000_NONE; }

static int e1000_probe(const pci_dev_t *d, uint8_t mac[6])
{
    uint8_t saved[6] = { 0 };
    uint64_t page_rx, page_tx;
    unsigned i, mta;
    int have_saved, polled;

    pdev = *d;
    device_id = d->device;
    family = nic_e1000_family_of(d->vendor, d->device);
    pci_enable(d, 0, 1, 1);                             /* memory space + bus mastering (DMA) */
    regs = nic_map_bar(d, 0, 0x6000, 0x20000);
    if (!regs) {
        kprintf("K64 net: e1000: BAR0 is not a usable memory BAR\n");
        return -1;
    }
    if (rd(STATUS) == 0xffffffffu) {
        kprintf("K64 net: e1000: registers read all ones (device powered off?)\n");
        return -1;
    }
    wr(IMC, 0xffffffffu);
    page_rx = pmm_alloc();
    page_tx = pmm_alloc();
    if (!page_rx || !page_tx || nic_alloc_bufs(rx_va, rx_pa, RX_N) || nic_alloc_bufs(tx_va, tx_pa, TX_N)) {
        kprintf("K64 net: e1000: DMA memory allocation failed\n");
        return -1;
    }
    rx_ring = (rxd_t *)p2v(page_rx);
    rx_ring_pa = page_rx;
    tx_ring = (txd_t *)p2v(page_tx);
    tx_ring_pa = page_tx;

    have_saved = mac_from_rar(saved);
    if (is_ich_or_pch())
        set(CTRL_EXT, CTRL_EXT_DRV_LOAD);
    if (is_pch())
        pch_phy_workarounds();
    if (family >= NIC_E1000_SPT)
        flush_stale_rings();
    if (mac_reset()) {
        kprintf("K64 net: e1000: reset did not complete\n");
        return -1;
    }
    if (is_ich_or_pch())
        set(CTRL_EXT, CTRL_EXT_DRV_LOAD);

    if (!mac_from_rar(mac)) {
        if (have_saved)
            memcpy(mac, saved, 6);
        else if (family != NIC_E1000_8254X || !mac_from_eeprom(mac)) {
            kprintf("K64 net: e1000: no station address\n");
            return -1;
        }
    }
    wr(RAL0, (uint32_t)mac[0] | (uint32_t)mac[1] << 8 | (uint32_t)mac[2] << 16 | (uint32_t)mac[3] << 24);
    wr(RAH0, (uint32_t)mac[4] | (uint32_t)mac[5] << 8 | RAH_AV);
    mta = is_ich_or_pch() ? 32 : 128;
    for (i = 0; i < mta; ++i)
        wr(MTA + 4 * i, 0);

    if (is_pcie())
        pcie_hw_bits();
    wr(CTRL, (rd(CTRL) | CTRL_SLU | (family == NIC_E1000_8254X ? CTRL_ASDE : 0)) &
                 ~(CTRL_LRST | CTRL_ILOS | CTRL_FRCSPD | CTRL_FRCDPX | CTRL_PHY_RST | CTRL_GIO_MASTER_DISABLE));
    rings_start();
    phy_start();

    polled = nic_irq_attach(d, e1000_irq);
    if (!polled) {
        wr(ITR, 200);                                   /* at most one interrupt per ~50 us */
        (void)rd(ICR);
        wr(IMS, ICR_RXT0 | ICR_RXDMT0 | ICR_RXO | ICR_LSC);
    }
    kprintf("K64 net: e1000 %x:%x family %u irq=%u%s mac=%x:%x:%x:%x:%x:%x link=%d\n", d->vendor, d->device,
            (unsigned)family, (unsigned)d->irq_line, polled ? " (polled)" : "", mac[0], mac[1], mac[2], mac[3], mac[4],
            mac[5], e1000_link_up());
    return 0;
}

static int e1000_send(const uint8_t *frame, uint32_t len)
{
    const uint32_t i = tx_cur;
    const uint64_t t0 = ticks_now();
    while (!(tx_ring[i].status & 1)) {                  /* DD: ring full until the MAC catches up */
        if (ticks_now() - t0 > 20)
            return -1;
        thread_yield();
    }
    memcpy(tx_va[i], frame, len);
    tx_ring[i].len = (uint16_t)len;
    tx_ring[i].cso = 0;
    tx_ring[i].css = 0;
    tx_ring[i].status = 0;
    tx_ring[i].cmd = 0x01 | 0x02 | 0x08;                /* end of packet, insert FCS, report status */
    tx_cur = (i + 1) % TX_N;
    __asm__ volatile("sfence" ::: "memory");
    wr(TDT, tx_cur);
    return 0;
}

static unsigned e1000_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    unsigned n = 0, seen = 0;
    while (seen < NIC_RX_BUDGET && (rx_ring[rx_cur].status & 1)) {
        const uint32_t i = rx_cur;
        uint16_t len;
        __asm__ volatile("lfence" ::: "memory");
        len = rx_ring[i].len;
        if ((rx_ring[i].status & 2) && !rx_ring[i].errors && len >= ETH_HLEN && len <= NIC_BUF_SIZE) {
            cb(rx_va[i], len);
            ++n;
        } else {
            ++g_nic_stats[NIC_ST_RX_ERROR];
        }
        rx_ring[i].status = 0;
        rx_cur = (i + 1) % RX_N;
        __asm__ volatile("sfence" ::: "memory");
        wr(RDT, i);                                     /* descriptor back to the MAC */
        ++seen;
    }
    return n;
}

const nic_ops_t nic_ops_e1000 = { "net_e1000", e1000_match, e1000_probe, e1000_send, e1000_link_up, e1000_rx_drain };
#endif
