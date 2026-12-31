/* SPDX-License-Identifier: GPL-2.0-only
 * Realtek RTL8125 (2.5GbE: 8125A, 8125B, 8125BP, 8125D, Killer E3000) and RTL8126 (5GbE).
 * QEMU emulates none of these: the driver has only been compiled, never run.
 *
 * The register map, descriptor layouts and start-up sequence follow OpenBSD's if_rge.c / if_rgereg.h:
 *
 *   Copyright (c) 2019, 2020, 2023-2026 Kevin Lo <kevlo@openbsd.org>
 *
 *   Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby
 *   granted, provided that the above copyright notice and this permission notice appear in all copies.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING
 *   ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL,
 *   DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
 *   WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE
 *   USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * One transmit and one receive descriptor ring, copy in and out, no checksum offload, no VLAN, optional INTx (polled
 * otherwise). The station address is the one the chip loaded from its efuse/EEPROM. DMA addresses are 64-bit.
 * NOT implemented, because it needs what is not here:
 *  - the MAC and PHY microcode patches of OpenBSD's rge-rtl8125* / rge-rtl8126* firmware files (none is embedded or
 *    loaded; the MAC MCU breakpoints are cleared and the chip runs its ROM code),
 *  - the per-revision PHY analogue tuning tables and PCIe PHY (EPHY) tuning. Link quality, and on some boards link at
 *    2.5/5GbE at all, may depend on either.
 *  - PCI extended configuration writes (not reachable through mechanism #1), jumbo frames, RSS, MSI/MSI-X, WoL,
 *    RTL8127.
 */
#include "nic.h"

#ifdef SHZ_STANDALONE

enum {
    R_MAC0 = 0x00, R_MAC4 = 0x04, R_MAR0 = 0x08, R_MAR4 = 0x0c, R_TXDESC_LO = 0x20, R_TXDESC_HI = 0x24,
    R_INT_CFG0 = 0x34, R_CMD = 0x37, R_IMR = 0x38, R_ISR = 0x3c, R_TXCFG = 0x40, R_RXCFG = 0x44, R_EECMD = 0x50,
    R_CFG1 = 0x52, R_CFG2 = 0x53, R_CFG5 = 0x56, R_TDFNR = 0x57, R_TIMERINT0 = 0x58, R_TIMERINT1 = 0x5c,
    R_CSIDR = 0x64, R_CSIAR = 0x68, R_PHYSTAT = 0x6c, R_PMCH = 0x6f, R_INT_CFG1 = 0x7a, R_TIMERINT2 = 0x8c,
    R_TXSTART = 0x90, R_MACOCP = 0xb0, R_PHYOCP = 0xb8, R_DLLPR = 0xd0, R_TWICMD = 0xd2, R_MCUCMD = 0xd3,
    R_RXDESC_TYPE = 0xd8, R_RXMAXSIZE = 0xda, R_CPLUSCMD = 0xe0, R_IM = 0xe2, R_RXDESC_LO = 0xe4,
    R_RXDESC_HI = 0xe8, R_PPSW = 0xf2, R_TIMERINT3 = 0xf4, R_INTMITI = 0x0a00, R_ADDR0 = 0x19e0, R_ADDR1 = 0x19e4,
    R_RSS_CTRL = 0x4500, R_RXQUEUE_CTRL = 0x4800, R_EEE_TXIDLE = 0x6048
};
#define BAR_NEED 0x6100u

enum { CMD_TXENB = 0x04, CMD_RXENB = 0x08, CMD_RESET = 0x10, CMD_STOPREQ = 0x80 };
enum {
    ISR_RX_OK = 0x01, ISR_RX_ERR = 0x02, ISR_RX_DESC_UNAVAIL = 0x10, ISR_LINKCHG = 0x20, ISR_RX_FIFO_OFLOW = 0x40,
    ISR_PCS_TIMEOUT = 0x4000, ISR_SYSTEM_ERR = 0x8000
};
#define ISR_WANTED (ISR_RX_OK | ISR_RX_ERR | ISR_RX_DESC_UNAVAIL | ISR_LINKCHG | ISR_RX_FIFO_OFLOW | \
                    ISR_PCS_TIMEOUT | ISR_SYSTEM_ERR)

#define TXCFG_HWREV 0x7cf00000u
#define TXCFG_CONFIG 0x03000700u
#define RXCFG_ACCEPT_MASK 0x0000003fu
#define RXCFG_INDIV 0x00000002u
#define RXCFG_BROAD 0x00000008u
#define RXCFG_MULTI 0x00000004u
#define RXCFG_ENBDESCV1 0x01000000u
#define EECMD_WRITECFG 0xc0u
#define MCUCMD_FIFOS_EMPTY 0x30u
#define MCUCMD_IS_OOB 0x80u
#define RX_FRAME_MAX 1536u                   /* RxMaxSize: a frame always fits one 2 KiB buffer */

#define D_OWN 0x80000000u
#define D_EOR 0x40000000u
#define TD_SOF 0x20000000u
#define TD_EOF 0x10000000u
/* receive status differs between the 32-byte ("v1") and 16-byte ("v2") descriptor formats */
#define RD_V1_SOF 0x02000000u
#define RD_V1_EOF 0x01000000u
#define RD_V1_ERRSUM 0x00100000u
#define RD_V2_SOF 0x20000000u
#define RD_V2_EOF 0x10000000u
#define RD_V2_ERRSUM 0x00400000u
#define RD_LEN 0x00003fffu

enum rtl_type { R25, R25B, R25BP, R25D_1, R25D_2, R26_1, R26_2 };

static const struct { uint32_t hwrev; uint8_t type; const char *name; } revs[] = {
    { 0x60900000u, R25, "RTL8125A" }, { 0x64100000u, R25B, "RTL8125B" }, { 0x68100000u, R25BP, "RTL8125BP" },
    { 0x68800000u, R25D_1, "RTL8125D" }, { 0x68900000u, R25D_2, "RTL8125D" }, { 0x64900000u, R26_1, "RTL8126" },
    { 0x64a00000u, R26_2, "RTL8126" }
};

/* 128 entries of 32 bytes are one page. */
#define RX_N 128u
#define TX_N 64u

static volatile uint8_t *regs;
static enum rtl_type type;
static uint8_t *rx_ring, *tx_ring;              /* descriptor memory; layout depends on the revision */
static uint64_t rx_ring_pa, tx_ring_pa, rx_pa[RX_N], tx_pa[TX_N];
static uint8_t *rx_va[RX_N], *tx_va[TX_N];
static uint32_t rx_cur, tx_cur;
static unsigned rx_stride, rx_addr_off, rx_ext_off, tx_stride;
static uint32_t rx_sof, rx_eof, rx_errsum;

static uint8_t r8(unsigned r) { return regs[r]; }
static uint16_t r16(unsigned r) { return *(volatile uint16_t *)(regs + r); }
static uint32_t r32(unsigned r) { return *(volatile uint32_t *)(regs + r); }
static void w8(unsigned r, uint8_t v) { regs[r] = v; }
static void w16(unsigned r, uint16_t v) { *(volatile uint16_t *)(regs + r) = v; }
static void w32(unsigned r, uint32_t v) { *(volatile uint32_t *)(regs + r) = v; }
static void set8(unsigned r, uint8_t b) { w8(r, (uint8_t)(r8(r) | b)); }
static void clr8(unsigned r, uint8_t b) { w8(r, (uint8_t)(r8(r) & ~b)); }
static void wmb(void) { __asm__ volatile("sfence" ::: "memory"); }

static int is_r25d(void) { return type == R25D_1 || type == R25D_2; }
static int is_r26(void) { return type == R26_1 || type == R26_2; }
static int rx_v2(void) { return type != R25 && type != R25B; }
static int tx_v2(void) { return is_r26(); }

/* ---------------------------------------------------------------- indirect register spaces */
static void mac_wr(uint16_t reg, uint16_t val) { w32(R_MACOCP, 0x80000000u | (uint32_t)(reg >> 1) << 16 | val); }
static uint16_t mac_rd(uint16_t reg)
{
    w32(R_MACOCP, (uint32_t)(reg >> 1) << 16);
    return (uint16_t)r32(R_MACOCP);
}
static void mac_mod(uint16_t reg, uint16_t clear, uint16_t bits)
{
    mac_wr(reg, (uint16_t)((mac_rd(reg) & ~clear) | bits));
}

static void phy_wr(uint16_t reg, uint16_t val)
{
    unsigned i;
    w32(R_PHYOCP, 0x80000000u | (uint32_t)(reg >> 1) << 16 | val);
    for (i = 0; i < 20000 && (r32(R_PHYOCP) & 0x80000000u); ++i)
        nic_udelay(1);
}
static uint16_t phy_rd(uint16_t reg)
{
    uint32_t v = 0;
    unsigned i;
    w32(R_PHYOCP, (uint32_t)(reg >> 1) << 16);
    for (i = 0; i < 20000; ++i) {
        nic_udelay(1);
        v = r32(R_PHYOCP);
        if (v & 0x80000000u)
            break;
    }
    return (uint16_t)v;
}
static void phy_mod(uint16_t reg, uint16_t clear, uint16_t bits)
{
    phy_wr(reg, (uint16_t)((phy_rd(reg) & ~clear) | bits));
}
/* Standard (clause 22) PHY register n as seen through the PHY's OCP window. */
#define PHY_MII(n) ((uint16_t)(0xa400 + 2 * (n)))

static void csi_wr(uint32_t reg, uint32_t val)
{
    unsigned i;
    w32(R_CSIDR, val);
    w32(R_CSIAR, (reg & 0xfff) | 0xfu << 12 | 0x80000000u);
    for (i = 0; i < 20000 && (r32(R_CSIAR) & 0x80000000u); ++i)
        nic_udelay(1);
    nic_udelay(20);
}
static uint32_t csi_rd(uint32_t reg)
{
    unsigned i;
    w32(R_CSIAR, (reg & 0xfff) | 0xfu << 12);
    for (i = 0; i < 20000 && !(r32(R_CSIAR) & 0x80000000u); ++i)
        nic_udelay(1);
    nic_udelay(20);
    return r32(R_CSIDR);
}

/* ---------------------------------------------------------------- reset and chip initialisation */
static void disable_aspm_clkreq(void)
{
    const int unlock = (r8(R_EECMD) & EECMD_WRITECFG) != EECMD_WRITECFG;
    if (unlock)
        set8(R_EECMD, EECMD_WRITECFG);
    if (is_r26())
        clr8(R_INT_CFG0, 0x08);
    else
        clr8(R_CFG2, 0x80);
    clr8(R_CFG5, 0x01);
    if (unlock)
        clr8(R_EECMD, EECMD_WRITECFG);
}

static int reset(void)
{
    unsigned i;
    w32(R_RXCFG, r32(R_RXCFG) & ~RXCFG_ACCEPT_MASK);
    set8(R_PPSW, 0x08);                         /* close the receive data gate */
    set8(R_CMD, CMD_STOPREQ);
    nic_udelay(200);
    for (i = 0; i < 3000 && (r8(R_MCUCMD) & MCUCMD_FIFOS_EMPTY) != MCUCMD_FIFOS_EMPTY; ++i)
        nic_udelay(50);
    if (type != R25)
        for (i = 0; i < 3000 && (r16(R_IM) & 0x0103) != 0x0103; ++i)
            nic_udelay(50);
    w8(R_CMD, r8(R_CMD) & (CMD_TXENB | CMD_RXENB));
    w8(R_CMD, CMD_RESET);
    for (i = 0; i < 100; ++i) {
        nic_udelay(100);
        if (!(r8(R_CMD) & CMD_RESET))
            return 0;
    }
    return -1;
}

static void wait_twicmd(void)
{
    unsigned i;
    for (i = 0; i < 10; ++i) {
        nic_udelay(100);
        if (r16(R_TWICMD) & 0x0200)
            break;
    }
}

static void wait_phy_state(uint16_t state)
{
    unsigned i;
    for (i = 0; i < 100 && (phy_rd(0xa420) & 0x0007) != state; ++i)
        nic_msleep(1);
}

/* Takes the MAC back from the out-of-band (DASH / wake-on-LAN) firmware and rebuilds its packet buffer. */
static int exit_oob(void)
{
    mac_wr(0xc0bc, 0x00ff);                     /* RealWoW off */
    if (reset())
        return -1;
    clr8(R_MCUCMD, MCUCMD_IS_OOB);
    mac_mod(0xe8de, 0x4000, 0);
    wait_twicmd();
    if (is_r26()) {                             /* receive FIFO thresholds for a 1500-byte MTU */
        mac_wr(0xc0aa, 0x107c);
        mac_wr(0xc0a6, (uint16_t)((14447 + 1500) >> 4));
    } else {
        mac_wr(0xc0aa, 0x06be);
        mac_wr(0xc0a6, (uint16_t)((14125 + 1500) >> 4));
    }
    mac_wr(0xc01e, 0x5555);
    wait_twicmd();
    if (mac_rd(0xd42c) & 0x0100) {
        wait_phy_state(2);
        mac_mod(0xd42c, 0x0100, 0);
        if (type != R25)
            phy_mod(0xa466, 0x0001, 0);
        phy_mod(0xa468, 0x000a, 0);
    }
    return 0;
}

static void patch_request(int on)
{
    unsigned i;
    phy_mod(0xb820, on ? 0 : 0x0010, on ? 0x0010 : 0);
    for (i = 0; i < 1000 && !(phy_rd(0xb800) & 0x0040) == !!on; ++i)
        nic_udelay(100);
}

static int chip_init(void)
{
    uint16_t reg;
    if (exit_oob())
        return -1;
    set8(R_PMCH, 0xc0);                         /* PHY power on */
    phy_wr(PHY_MII(0), 0x1000);
    wait_phy_state(3);

    disable_aspm_clkreq();
    clr8(0xf1, 0x80);
    if (is_r25d())
        mac_mod(0xd434, 0, 0x0002);
    mac_mod(0xd40a, 0x0010, 0);                 /* UPS off */
    mac_wr(0xfc48, 0);                          /* MAC MCU breakpoints off: no microcode patch is loaded */
    for (reg = 0xfc28; reg < 0xfc48; reg += 2)
        mac_wr(reg, 0);
    nic_msleep(3);
    mac_wr(0xfc26, 0);
    if (type == R25 && phy_rd(0xc416) != 0x0500) {  /* PHY OCP power saving off */
        patch_request(1);
        phy_wr(0xc416, 0);
        phy_wr(0xc416, 0x0500);
        patch_request(0);
    }

    w32(R_IMR, 0);
    w32(R_ISR, r32(R_ISR));
    w32(R_TIMERINT0, 0);
    w32(R_TIMERINT1, 0);
    w32(R_TIMERINT2, 0);
    w32(R_TIMERINT3, 0);
    return reset();
}

/* PHY reset, EEE off and autonegotiation of every speed up to the part's maximum. */
static int phy_config(void)
{
    const uint16_t fast = (uint16_t)(0x0080 | (is_r26() ? 0x0100 : 0)); /* 2.5G (and 5G) full duplex, reg 0xa5d4 */
    unsigned i;
    phy_wr(PHY_MII(4), 0x0001);                                     /* advertise nothing during the reset */
    phy_wr(PHY_MII(9), 0);
    phy_mod(0xa5d4, fast, 0);
    phy_wr(PHY_MII(0), 0x8000 | 0x1000 | 0x0200);                  /* reset, autoneg enable, restart */
    for (i = 0; i < 2500 && (phy_rd(PHY_MII(0)) & 0x8000); ++i)
        nic_msleep(1);
    if (i == 2500)
        return -1;

    phy_mod(0xa5b4, 0x8000, 0);
    mac_mod(0xe040, 0x0003, 0);                                     /* EEE off (MAC and PHY) */
    if (type == R25) {
        mac_mod(0xeb62, 0x0006, 0);
        phy_mod(0xa432, 0x0010, 0);
    } else if (type == R25B || type == R25BP || is_r25d()) {
        phy_mod(0xa432, 0, 0x0010);
    }
    phy_mod(0xa5d0, 0x0006, 0);
    phy_mod(0xa6d4, is_r26() ? 0x0003 : 0x0001, 0);
    phy_mod(0xa6d8, 0x0010, 0);
    phy_mod(0xa428, 0x0080, 0);
    phy_mod(0xa4a2, 0x0200, 0);
    mac_mod(0xe052, 0x0001, 0);                                     /* advanced EEE off */
    phy_mod(0xa442, 0x3000, 0);
    phy_mod(0xa430, 0x8000, 0);

    phy_mod(0xa5ea, is_r26() ? 0x0007 : 0x0001, 0);
    phy_wr(PHY_MII(4), 0x0001 | 0x0de0);                            /* 10/100 half and full, pause */
    phy_wr(PHY_MII(9), 0x0300);                                     /* 1000 half and full */
    phy_mod(0xa5d4, 0, fast);
    phy_wr(PHY_MII(0), 0x8000 | 0x1000 | 0x0200);
    return 0;
}

/* MAC set-up after chip_init() and phy_config(); ring addresses first, transmit and receive still disabled. */
static void mac_config(void)
{
    uint32_t rxcfg;
    uint16_t v;
    unsigned i, miti;

    set8(R_EECMD, EECMD_WRITECFG);              /* unlock the configuration registers */
    clr8(0xf1, 0x80);
    disable_aspm_clkreq();
    w16(R_EEE_TXIDLE, 9 * 1024 + 14 + 32);

    w32(R_RXDESC_LO, (uint32_t)rx_ring_pa);
    w32(R_RXDESC_HI, (uint32_t)(rx_ring_pa >> 32));
    w32(R_TXDESC_LO, (uint32_t)tx_ring_pa);
    w32(R_TXDESC_HI, (uint32_t)(tx_ring_pa >> 32));

    if (type == R25)
        rxcfg = 0x41000400u;
    else if (type == R25B)
        rxcfg = 0x41000c00u;
    else if (type == R25BP || is_r25d())
        rxcfg = 0x41200c00u;
    else
        rxcfg = 0x41200d00u;
    if (rx_v2())
        rxcfg &= ~RXCFG_ENBDESCV1;
    w32(R_RXCFG, rxcfg);
    w32(R_TXCFG, TXCFG_CONFIG);

    if (type == R25 || type == R25B)
        w16(0x0382, 0x221b);
    w32(R_RSS_CTRL, 0);
    w16(R_RXQUEUE_CTRL, r16(R_RXQUEUE_CTRL) & (uint16_t)~0x001c);
    clr8(R_CFG1, 0x10);                         /* no speed-down */

    mac_wr(0xc140, 0xffff);
    mac_wr(0xc142, 0xffff);
    if (tx_v2())
        mac_mod(0xeb58, 0x0003, 0x0002);
    else
        mac_mod(0xeb58, 0, 0x0001);
    if (rx_v2()) {
        set8(R_RXDESC_TYPE, 0x02);
        clr8(R_RXDESC_TYPE, 0x01);              /* keep the CRC, as the v1 parts do */
    }
    mac_mod(0xe614, 0x0700, type == R25B ? 0x0200 : 0x0300);
    mac_mod(0xe63e, 0x0c00, 0);                 /* one transmit queue */
    mac_mod(0xe63e, 0x0030, 0x0020);
    mac_mod(0xc0b4, 0x0001, 0);
    mac_mod(0xc0b4, 0, 0x0001);
    mac_mod(0xc0b4, 0, 0x000c);
    mac_mod(0xeb6a, 0x00ff, 0x0033);
    mac_mod(0xeb50, 0x03e0, 0x0040);
    mac_mod(0xe056, 0x00f0, 0);
    w8(R_TDFNR, 0x10);
    mac_mod(0xe040, 0x1000, 0);
    mac_mod(0xea1c, 0x0003, 0x0001);
    if (type == R25 || type == R25B || type == R25BP)
        mac_wr(0xe0c0, 0x4400);
    else if (is_r25d())
        mac_wr(0xe0c0, 0x4403);
    else
        mac_wr(0xe0c0, 0x4000);
    mac_mod(0xe052, 0, 0x0060);
    mac_mod(0xe052, 0x0088, 0);
    mac_mod(0xd430, 0x0fff, 0x045f);
    set8(R_DLLPR, 0x40 | 0x80);
    set8(R_PPSW, 0x40);
    if (type == R25)
        set8(R_MCUCMD, 0x01);
    mac_mod(0xe080, 0x0002, 0);                 /* EEE plus off */
    mac_mod(0xea1c, is_r26() ? 0x0304 : 0x0004, 0);
    mac_mod(0xeb54, 0, 0x0001);                 /* clear the TCAM */
    nic_udelay(1);
    mac_mod(0xeb54, 0x0001, 0);
    w16(0x1880, r16(0x1880) & (uint16_t)~0x0030);

    if (type != R25) {                          /* no multi-vector interrupts */
        v = r8(R_INT_CFG0);
        v &= (uint16_t)~0x01u;
        if (type == R25BP || is_r25d())
            v &= (uint16_t)~0x20u;
        w8(R_INT_CFG0, (uint8_t)v);
    }
    miti = (type == R25B || is_r26()) ? 32 : 64;
    for (i = 0; i < miti; ++i)
        w32(R_INTMITI + 4 * i, 0);
    if (type == R25B || is_r26()) {
        clr8(R_INT_CFG0, (uint8_t)(0x02 | 0x04 | (is_r26() ? 0x10 : 0)));
        w16(R_INT_CFG1, 0);
    }

    mac_mod(0xc0ac, 0, 0x1f80);
    mac_wr(0xe098, 0xc302);
    mac_mod(0xe032, 0x0003, 0);
    csi_wr(0x98, csi_rd(0x98) & ~0x0000ff00u);
    nic_udelay(20);
    mac_mod(0xe092, 0x00ff, 0);
    if (is_r25d()) {
        mac_mod(0xd3f0, 0x0001, 0);
        mac_mod(0xd3f2, 0x0001, 0);
        mac_mod(0xe85a, 0x0040, 0);
    }

    w16(R_CPLUSCMD, r16(R_CPLUSCMD) & (uint16_t)~0x0020u);      /* no receive checksum offload */
    (void)r16(R_CPLUSCMD);
    w16(R_RXMAXSIZE, (uint16_t)(RX_FRAME_MAX | (type == R25 || type == R25B ? 0 : 0x8000u)));
    clr8(R_PPSW, 0x08);                         /* open the receive data gate */
    w32(R_MAR0, 0xffffffffu);                            /* every multicast hash bucket (IPv6) */
    w32(R_MAR4, 0xffffffffu);
    w32(R_RXCFG, r32(R_RXCFG) | RXCFG_INDIV | RXCFG_BROAD | RXCFG_MULTI);
    disable_aspm_clkreq();
    clr8(R_EECMD, EECMD_WRITECFG);
    nic_udelay(10);
}

/* ---------------------------------------------------------------- rings */
static volatile uint32_t *dw(uint8_t *p) { return (volatile uint32_t *)p; }

/* Hands receive descriptor i to the chip: address first, ownership last. */
static void rx_give(unsigned i)
{
    uint8_t *d = rx_ring + i * rx_stride;
    volatile uint32_t *ext = dw(d + rx_ext_off);
    *(volatile uint64_t *)(d + rx_addr_off) = rx_pa[i];
    ext[0] = 0;
    wmb();
    ext[1] = D_OWN | (i == RX_N - 1 ? D_EOR : 0) | NIC_BUF_SIZE;
}

static void rings_init(void)
{
    unsigned i;
    rx_stride = rx_v2() ? 16 : 32;
    rx_addr_off = rx_v2() ? 0 : 16;
    rx_ext_off = rx_v2() ? 8 : 24;              /* extsts, then cmdsts */
    rx_sof = rx_v2() ? RD_V2_SOF : RD_V1_SOF;
    rx_eof = rx_v2() ? RD_V2_EOF : RD_V1_EOF;
    rx_errsum = rx_v2() ? RD_V2_ERRSUM : RD_V1_ERRSUM;
    tx_stride = tx_v2() ? 16 : 32;
    memset(rx_ring, 0, RX_N * rx_stride);
    memset(tx_ring, 0, TX_N * tx_stride);
    for (i = 0; i < RX_N; ++i)
        rx_give(i);
    dw(tx_ring + (TX_N - 1) * tx_stride)[0] = D_EOR;
    rx_cur = 0;
    tx_cur = 0;
    wmb();
}

static int rtl8125_link_up(void)
{
    const uint16_t s = r16(R_PHYSTAT);
    return s != 0xffff && (s & 0x0002) != 0;
}

static void rtl8125_irq(void *ctx)
{
    const uint32_t s = r32(R_ISR);
    (void)ctx;
    if (!(s & ISR_WANTED) || s == 0xffffffffu)
        return;
    w32(R_ISR, s);                              /* write 1 to clear; deasserts INTx */
    ++g_nic_stats[NIC_ST_IRQ];
    if (s & (ISR_RX_DESC_UNAVAIL | ISR_RX_FIFO_OFLOW))
        ++g_nic_stats[NIC_ST_RX_OVERFLOW];
    nic_kick();
}

static int rtl8125_match(const pci_dev_t *d) { return nic_is_rtl8125(d->vendor, d->device); }

static int mac_valid(const uint8_t m[6])
{
    return !(m[0] & 1) && (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]);
}

static int rtl8125_probe(const pci_dev_t *d, uint8_t mac[6])
{
    uint64_t page_rx, page_tx;
    uint32_t txcfg, lo, hi;
    const char *name = 0;
    unsigned i;
    int polled;

    pci_enable(d, 0, 1, 1);
    regs = nic_map_bar(d, 2, BAR_NEED, 0x10000);        /* 64-bit memory BAR2 on every PCIe part */
    if (!regs)
        regs = nic_map_bar(d, 1, BAR_NEED, 0x10000);
    if (!regs) {
        kprintf("K64 net: rtl8125: no memory BAR\n");
        return -1;
    }
    txcfg = r32(R_TXCFG);
    if (txcfg == 0xffffffffu) {
        kprintf("K64 net: rtl8125: registers read all ones (device powered off?)\n");
        return -1;
    }
    for (i = 0; i < sizeof revs / sizeof revs[0]; ++i)
        if ((txcfg & TXCFG_HWREV) == revs[i].hwrev) {
            type = (enum rtl_type)revs[i].type;
            name = revs[i].name;
        }
    if (!name) {
        kprintf("K64 net: rtl8125: unknown hardware revision %x\n", txcfg & TXCFG_HWREV);
        return -1;
    }
    w32(R_IMR, 0);
    w32(R_ISR, 0xffffffffu);

    lo = r32(R_ADDR0);                                  /* factory address */
    hi = r16(R_ADDR1);
    for (i = 0; i < 6; ++i)
        mac[i] = (uint8_t)(i < 4 ? lo >> (8 * i) : hi >> (8 * (i - 4)));
    if (!mac_valid(mac) || lo == 0xffffffffu) {
        for (i = 0; i < 6; ++i)
            mac[i] = r8(R_MAC0 + i);
    }
    if (!mac_valid(mac)) {
        kprintf("K64 net: rtl8125: no station address\n");
        return -1;
    }

    page_rx = pmm_alloc();
    page_tx = pmm_alloc();
    if (!page_rx || !page_tx || nic_alloc_bufs(rx_va, rx_pa, RX_N) || nic_alloc_bufs(tx_va, tx_pa, TX_N)) {
        kprintf("K64 net: rtl8125: DMA memory allocation failed\n");
        return -1;
    }
    rx_ring = (uint8_t *)p2v(page_rx);
    rx_ring_pa = page_rx;
    tx_ring = (uint8_t *)p2v(page_tx);
    tx_ring_pa = page_tx;

    if (chip_init()) {
        kprintf("K64 net: rtl8125: reset did not complete\n");
        return -1;
    }
    if (phy_config()) {
        kprintf("K64 net: rtl8125: PHY reset did not complete\n");
        return -1;
    }
    rings_init();

    set8(R_EECMD, EECMD_WRITECFG);
    w32(R_MAC0, (uint32_t)mac[0] | (uint32_t)mac[1] << 8 | (uint32_t)mac[2] << 16 | (uint32_t)mac[3] << 24);
    w32(R_MAC4, (uint32_t)mac[4] | (uint32_t)mac[5] << 8);
    clr8(R_EECMD, EECMD_WRITECFG);
    mac_config();
    w8(R_CMD, CMD_TXENB | CMD_RXENB);

    polled = nic_irq_attach(d, rtl8125_irq);
    w32(R_IMR, polled ? 0 : ISR_WANTED);
    kprintf("K64 net: rtl8125 %x:%x %s irq=%u%s mac=%x:%x:%x:%x:%x:%x link=%d (no microcode patch)\n", d->vendor,
            d->device, name, (unsigned)d->irq_line, polled ? " (polled)" : "", mac[0], mac[1], mac[2], mac[3], mac[4],
            mac[5], rtl8125_link_up());
    return 0;
}

/* OpenBSD's workaround: RTL8125A/B hang on a short UDP datagram to port 319 or 320 (PTP), or one shorter than a UDP
 * header. Returns the length to send, the extra bytes being zero Ethernet padding outside the IP packet. */
static uint32_t short_udp_pad(const uint8_t *f, uint32_t len)
{
    uint32_t l4, udp;
    if ((type != R25 && type != R25B) || len >= 128 + 47 || len < 34)
        return len;
    if (f[12] == 0x08 && f[13] == 0x00 && f[23] == 17)
        l4 = 14 + (f[14] & 15u) * 4;
    else if (len >= 54 && f[12] == 0x86 && f[13] == 0xdd && f[20] == 17)
        l4 = 14 + 40;
    else
        return len;
    if (l4 > len)
        return len;
    udp = len - l4;
    if (udp > 3 && udp < 47 && f[l4 + 2] == 0x01 && (f[l4 + 3] == 0x3f || f[l4 + 3] == 0x40))
        return l4 + 47;
    return udp < 8 ? l4 + 8 : len;
}

static int rtl8125_send(const uint8_t *frame, uint32_t len)
{
    const uint32_t pad = short_udp_pad(frame, len);
    const uint32_t i = tx_cur;
    uint8_t *d = tx_ring + i * tx_stride;
    const uint64_t t0 = ticks_now();
    while (dw(d)[0] & D_OWN) {                          /* ring full until the chip catches up */
        if (ticks_now() - t0 > 20)
            return -1;
        thread_yield();
    }
    memcpy(tx_va[i], frame, len);
    if (pad > len) {
        memset(tx_va[i] + len, 0, pad - len);
        len = pad;
    }
    dw(d)[1] = 0;                                       /* no VLAN, no offload */
    *(volatile uint64_t *)(d + 8) = tx_pa[i];
    wmb();
    dw(d)[0] = D_OWN | TD_SOF | TD_EOF | (i == TX_N - 1 ? D_EOR : 0) | len;
    tx_cur = (i + 1) % TX_N;
    wmb();
    w16(R_TXSTART, 0x0001);
    return 0;
}

static unsigned rtl8125_rx_drain(void (*cb)(const uint8_t *, uint32_t))
{
    unsigned n = 0, seen = 0;
    while (seen < NIC_RX_BUDGET) {
        const uint32_t i = rx_cur;
        volatile uint32_t *sts = dw(rx_ring + i * rx_stride + rx_ext_off) + 1;
        uint32_t st, len;
        if (*sts & D_OWN)
            break;
        __asm__ volatile("lfence" ::: "memory");
        st = *sts;
        len = st & RD_LEN;                              /* includes the 4-byte FCS */
        if ((st & (rx_sof | rx_eof)) == (rx_sof | rx_eof) && !(st & rx_errsum) && len >= ETH_HLEN + 4 &&
            len <= NIC_BUF_SIZE) {
            cb(rx_va[i], len - 4);
            ++n;
        } else {
            ++g_nic_stats[NIC_ST_RX_ERROR];
        }
        rx_give(i);
        rx_cur = (i + 1) % RX_N;
        ++seen;
    }
    return n;
}

const nic_ops_t nic_ops_rtl8125 = { "net_rtl8125", rtl8125_match, rtl8125_probe, rtl8125_send, rtl8125_link_up,
                                    rtl8125_rx_drain };
#endif
