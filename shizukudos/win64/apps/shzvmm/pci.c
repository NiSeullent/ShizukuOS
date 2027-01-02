/* SPDX-License-Identifier: GPL-2.0-only
 * PCI bus 0 through configuration mechanism #1: the i440FX host bridge, the PIIX3 ISA bridge and IDE controller, a
 * VGA adapter, a virtio network card and an AC'97 audio controller. */
#include "vmm.h"

#define P (dev.pci)

static const uint8_t slot_of[PCI_COUNT] = { 0x00, 0x08, 0x09, 0x10, 0x18, 0x20 };      /* device << 3 | function */

static void put16(uint8_t *c, unsigned o, uint16_t v) { c[o] = (uint8_t)v; c[o + 1] = (uint8_t)(v >> 8); }

static void define(unsigned i, uint16_t vendor, uint16_t device, uint32_t class_rev, uint16_t sub_vendor, uint16_t sub)
{
    pci_dev *d = &P.dev[i];
    put16(d->cfg, 0, vendor);
    put16(d->cfg, 2, device);
    d->cfg[8] = (uint8_t)class_rev;
    d->cfg[9] = (uint8_t)(class_rev >> 8);
    d->cfg[10] = (uint8_t)(class_rev >> 16);
    d->cfg[11] = (uint8_t)(class_rev >> 24);
    put16(d->cfg, 0x2c, sub_vendor);
    put16(d->cfg, 0x2e, sub);
}

void pci_init(int net, int sound)
{
    define(PCI_HOST, 0x8086, 0x1237, 0x06000002u, 0x1af4, 0x1100);
    define(PCI_ISA, 0x8086, 0x7000, 0x06010000u, 0x1af4, 0x1100);
    P.dev[PCI_ISA].cfg[0x0e] = 0x80;                            /* multifunction */
    P.dev[PCI_ISA].cfg[0x60] = P.dev[PCI_ISA].cfg[0x61] = P.dev[PCI_ISA].cfg[0x62] = P.dev[PCI_ISA].cfg[0x63] = 0x80;
    define(PCI_IDE, 0x8086, 0x7010, 0x01010000u, 0x1af4, 0x1100);    /* compatibility ports, no bus master */
    define(PCI_VGA, 0x1234, 0x1111, 0x03000002u, 0x1af4, 0x1100);
    P.dev[PCI_VGA].bar_size[0] = VRAM_BYTES;
    P.dev[PCI_VGA].cfg[0x10] = 0x08;                            /* prefetchable memory */
    P.dev[PCI_VGA].bar_size[6] = 0x10000;
    if (net) {
        define(PCI_NET, 0x1af4, 0x1000, 0x02000000u, 0x1af4, 0x0001);
        P.dev[PCI_NET].bar_size[0] = 0x40;
        P.dev[PCI_NET].bar_io = 1;
        P.dev[PCI_NET].cfg[0x10] = 1;
        P.dev[PCI_NET].cfg[0x3d] = 1;
    }
    if (sound) {
        define(PCI_AUDIO, 0x8086, 0x2415, 0x04010001u, 0x8086, 0x0000);
        P.dev[PCI_AUDIO].bar_size[0] = 0x100;
        P.dev[PCI_AUDIO].bar_size[1] = 0x80;
        P.dev[PCI_AUDIO].bar_io = 3;
        P.dev[PCI_AUDIO].cfg[0x10] = 1;
        P.dev[PCI_AUDIO].cfg[0x14] = 1;
        P.dev[PCI_AUDIO].cfg[0x3d] = 1;
    }
}

static int find(unsigned devfn)
{
    for (unsigned i = 0; i < PCI_COUNT; ++i)
        if (slot_of[i] == devfn && (P.dev[i].cfg[0] | P.dev[i].cfg[1])) return (int)i;
    return -1;
}

uint32_t pci_in(uint16_t port, unsigned size)
{
    if (port == 0xcf8) return size == 4 ? P.address : 0xffffffffu;
    if (!(P.address & 0x80000000u) || ((P.address >> 16) & 0xff)) return 0xffffffffu;
    const int i = find((P.address >> 8) & 0xff);
    if (i < 0) return 0xffffffffu;
    const unsigned off = (P.address & 0xfc) + (port & 3);
    uint32_t v = 0;
    for (unsigned k = 0; k < size && off + k < 256; ++k) v |= (uint32_t)P.dev[i].cfg[off + k] << (8 * k);
    return v;
}

static void write_bar(pci_dev *d, unsigned bar, unsigned reg, uint32_t v)
{
    const uint32_t size = d->bar_size[bar];
    uint32_t value = 0;
    if (size) {
        if (bar == 6) value = (v & ~(size - 1)) | (v & 1);
        else if (d->bar_io & (1u << bar)) value = (v & ~(size - 1)) | 1;
        else value = (v & ~(size - 1)) | (d->cfg[reg] & 0x0f);
    }
    for (unsigned k = 0; k < 4; ++k) d->cfg[reg + k] = (uint8_t)(value >> (8 * k));
}

void pci_out(uint16_t port, uint32_t v, unsigned size)
{
    if (port == 0xcf8) { if (size == 4) P.address = v; return; }
    if (port == 0xcf9) { if (v & 4) machine_request_reset(); return; }
    if (!(P.address & 0x80000000u) || ((P.address >> 16) & 0xff)) return;
    const int i = find((P.address >> 8) & 0xff);
    if (i < 0) return;
    pci_dev *d = &P.dev[i];
    const unsigned off = (P.address & 0xfc) + (port & 3);
    if (off + size > 256) return;
    if (size == 4 && ((off >= 0x10 && off < 0x28) || off == 0x30)) {
        write_bar(d, off == 0x30 ? 6 : (off - 0x10) / 4, off, v);
        pci_bars_changed();
        return;
    }
    for (unsigned k = 0; k < size; ++k) {
        const unsigned o = off + k;
        const uint8_t b = (uint8_t)(v >> (8 * k));
        if (o == 4) d->cfg[o] = b & 0x07;
        else if (o == 5) d->cfg[o] = b & 0x04;
        else if (o == 0x0c || o == 0x0d || o == 0x3c) d->cfg[o] = b;
        else if (o >= 0x40 && (i == PCI_HOST || i == PCI_ISA || i == PCI_IDE)) d->cfg[o] = b;
    }
    if (off < 8) pci_bars_changed();
}

uint32_t pci_bar(unsigned i, unsigned bar)
{
    const pci_dev *d = &P.dev[i];
    if (bar > 6 || !d->bar_size[bar]) return 0;
    const unsigned reg = bar == 6 ? 0x30 : 0x10 + 4 * bar;
    uint32_t v = 0;
    for (unsigned k = 0; k < 4; ++k) v |= (uint32_t)d->cfg[reg + k] << (8 * k);
    const int io = bar != 6 && (d->bar_io & (1u << bar));
    if (!(d->cfg[4] & (io ? 1 : 2)) || (bar == 6 && !(v & 1))) return 0;
    return v & ~(d->bar_size[bar] - 1);
}

void pci_irq(unsigned i, int on)
{
    /* INTA of device d is wired to PIRQ (d - 1) mod 4; the PIIX3 registers 60h-63h choose the ISA line */
    const unsigned slot = slot_of[i] >> 3, pirq = (slot - 1) & 3;
    const uint8_t route = P.dev[PCI_ISA].cfg[0x60 + pirq];
    for (unsigned line = 3; line < 16; ++line)                  /* a route change must not leave a line stuck */
        irq_level(line, i + 1, on && !(route & 0x80) && (route & 15u) == line);
}
