/* SPDX-License-Identifier: GPL-2.0-only
 * PCI ids of the Ethernet controllers Kernel64 drives (nic_e1000.c, nic_rtl8168.c, nic_virtio.c, net_rtl8139.c). One list
 * shared by the drivers and by the binding tables (ntdrv_catalog.c, ntdrv_catalog_import.c, ntdrv_pnp.c).
 * Freestanding and header-only: the catalogue files are also built as host tests.
 * The Intel ids are the copper parts listed by the GPL-2.0 Linux e1000/e1000e drivers (e1000e/hw.h).
 */
#ifndef K64_NIC_IDS_H
#define K64_NIC_IDS_H
#include <stdint.h>

/* shz_bringup_driver values of these drivers, continuing drivers/common/shz_bringup.h (which ends at PLATFORM = 10). */
#define SHZ_BRINGUP_DRV_NET_E1000 11u
#define SHZ_BRINGUP_DRV_NET_RTL8168 12u
#define SHZ_BRINGUP_DRV_NET_VIRTIO 13u

/* Ordered: later families include the quirks of earlier PCH ones where the driver compares with >=. */
enum nic_e1000_family {
    NIC_E1000_NONE = 0,
    NIC_E1000_8254X,            /* PCI / PCI-X (QEMU "e1000") */
    NIC_E1000_8257X,            /* PCIe discrete 82571/2/3/4 and 82583 (QEMU "e1000e") */
    NIC_E1000_ICH,              /* ICH8/9/10 integrated MAC */
    NIC_E1000_PCH,              /* 82577 / 82578 */
    NIC_E1000_PCH2,             /* 82579 */
    NIC_E1000_LPT,              /* I217 / I218 */
    NIC_E1000_SPT,              /* I219, Skylake to Comet Lake */
    NIC_E1000_TGP               /* I219, Tiger Lake and later */
};

#define NIC_E1000_ID_LIST(X) \
    X(100E, 8254X) X(100F, 8254X) X(1008, 8254X) X(100C, 8254X) X(100D, 8254X) X(1010, 8254X) X(1013, 8254X) \
    X(1015, 8254X) X(1016, 8254X) X(1017, 8254X) X(1018, 8254X) X(1019, 8254X) X(101D, 8254X) X(101E, 8254X) \
    X(1026, 8254X) X(1075, 8254X) X(1076, 8254X) X(1077, 8254X) X(1078, 8254X) X(1079, 8254X) X(107C, 8254X) \
    X(105E, 8257X) X(10A4, 8257X) X(10BC, 8257X) X(10D5, 8257X) X(107D, 8257X) X(10B9, 8257X) X(108B, 8257X) \
    X(108C, 8257X) X(109A, 8257X) X(10D3, 8257X) X(10F6, 8257X) X(150C, 8257X) \
    X(1501, ICH) X(1049, ICH) X(104A, ICH) X(104B, ICH) X(104C, ICH) X(10C4, ICH) X(10C5, ICH) X(104D, ICH) \
    X(10BD, ICH) X(10E5, ICH) X(10F5, ICH) X(10BF, ICH) X(10CB, ICH) X(294C, ICH) X(10C0, ICH) X(10C3, ICH) \
    X(10C2, ICH) X(10CC, ICH) X(10CD, ICH) X(10CE, ICH) X(10DE, ICH) X(10DF, ICH) X(1525, ICH) \
    X(10EA, PCH) X(10EB, PCH) X(10EF, PCH) X(10F0, PCH) \
    X(1502, PCH2) X(1503, PCH2) \
    X(153A, LPT) X(153B, LPT) X(155A, LPT) X(1559, LPT) X(15A0, LPT) X(15A1, LPT) X(15A2, LPT) X(15A3, LPT) \
    X(156F, SPT) X(1570, SPT) X(15B7, SPT) X(15B8, SPT) X(15B9, SPT) X(15D7, SPT) X(15D8, SPT) X(15E3, SPT) \
    X(15D6, SPT) X(15BD, SPT) X(15BE, SPT) X(15BB, SPT) X(15BC, SPT) X(15DF, SPT) X(15E0, SPT) X(15E1, SPT) \
    X(15E2, SPT) X(0D4E, SPT) X(0D4F, SPT) X(0D4C, SPT) X(0D4D, SPT) X(0D53, SPT) X(0D55, SPT) \
    X(15FB, TGP) X(15FC, TGP) X(15F9, TGP) X(15FA, TGP) X(15F4, TGP) X(15F5, TGP) X(0DC5, TGP) X(0DC6, TGP) \
    X(1A1E, TGP) X(1A1F, TGP) X(1A1C, TGP) X(1A1D, TGP) X(0DC7, TGP) X(0DC8, TGP) X(550A, TGP) X(550B, TGP) \
    X(550C, TGP) X(550D, TGP) X(550E, TGP) X(550F, TGP) X(5510, TGP) X(5511, TGP) X(57A0, TGP) X(57A1, TGP) \
    X(57B3, TGP) X(57B4, TGP) X(57B5, TGP) X(57B6, TGP) X(57B7, TGP) X(57B8, TGP) X(57B9, TGP) X(57BA, TGP)

static inline enum nic_e1000_family nic_e1000_family_of(uint16_t vendor, uint16_t device)
{
    if (vendor != 0x8086)
        return NIC_E1000_NONE;
    switch (device) {
#define NIC_E1000_CASE(id, fam) case 0x##id: return NIC_E1000_##fam;
    NIC_E1000_ID_LIST(NIC_E1000_CASE)
#undef NIC_E1000_CASE
    default:
        return NIC_E1000_NONE;
    }
}

/* RTL8111/8168/8411 (8168, 8161) and the 10/100 RTL810x siblings (8136) that share the programming model. */
static inline int nic_is_rtl8168(uint16_t vendor, uint16_t device)
{
    return vendor == 0x10ec && (device == 0x8168 || device == 0x8161 || device == 0x8136);
}

/* virtio-net: modern id 1af4:1041, transitional 1af4:1000. */
static inline int nic_is_virtio_net(uint16_t vendor, uint16_t device)
{
    return vendor == 0x1af4 && (device == 0x1041 || device == 0x1000);
}
#endif
