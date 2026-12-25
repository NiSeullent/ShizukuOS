/* SPDX-License-Identifier: GPL-2.0-only
 * kernel64/pci.c (-DPCI_HOST_TEST) against a model of PCI configuration space laid out like a real machine: several
 * host-bridge functions, root ports with NVMe/SATA behind them, a bridge behind a bridge, a second root bus that no
 * bridge leads to, and far more than 32 functions (tests/run_pci_host.py). */
#include "pci.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, failures;
#define CHECK(x, what) do { ++checks; if (!(x)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, what); } \
                            else printf("PASS: %s\n", what); } while (0)

#define MAX_FN 128
struct fn { uint16_t bdf; uint8_t cfg[256]; uint32_t bar_mask[6]; };
static struct fn fns[MAX_FN];
static unsigned nfns;

static uint16_t bdf(unsigned b, unsigned d, unsigned f) { return (uint16_t)(b << 8 | d << 3 | f); }
static struct fn *lookup(unsigned id)
{
    unsigned i;
    for (i = 0; i < nfns; ++i) if (fns[i].bdf == id) return &fns[i];
    return 0;
}
static void put32(struct fn *f, unsigned off, uint32_t v) { memcpy(f->cfg + off, &v, 4); }
static uint32_t get32(const struct fn *f, unsigned off) { uint32_t v; memcpy(&v, f->cfg + off, 4); return v; }

static struct fn *add(unsigned b, unsigned d, unsigned f, uint32_t id, uint32_t class24, unsigned hdr)
{
    struct fn *x = &fns[nfns++];
    if (nfns > MAX_FN) abort();
    memset(x, 0, sizeof *x);
    x->bdf = bdf(b, d, f);
    put32(x, 0, id);
    put32(x, 8, class24 << 8);
    put32(x, 0x0c, (uint32_t)hdr << 16);
    return x;
}
static struct fn *add_bridge(unsigned b, unsigned d, unsigned f, unsigned secondary, unsigned subordinate, unsigned multi)
{
    struct fn *x = add(b, d, f, 0x9a0d8086, 0x060400, 1 | (multi ? 0x80 : 0));
    put32(x, 0x18, b | secondary << 8 | subordinate << 16);
    return x;
}

uint32_t pci_cfg_read32(const pci_dev_t *d, unsigned off)
{
    const struct fn *f = lookup(bdf(d->bus, d->dev, d->fn));
    return f ? get32(f, off & 0xfc) : 0xffffffffu;
}
static unsigned decoding_writes;        /* all-ones written to a BAR while the function still decoded */
void pci_cfg_write32(const pci_dev_t *d, unsigned off, uint32_t v)
{
    struct fn *f = lookup(bdf(d->bus, d->dev, d->fn));
    if (!f) return;
    off &= 0xfc;
    if (off >= 0x10 && off < 0x28) {                    /* a BAR: hardwired low bits, size by write-ones */
        const unsigned i = (off - 0x10) / 4;
        const uint32_t low = get32(f, off) & ~f->bar_mask[i];
        if (v == 0xffffffffu && (get32(f, 4) & 3)) ++decoding_writes;
        v = (v & f->bar_mask[i]) | low;
    }
    put32(f, off, v);
}

static int listed(const pci_dev_t *all, unsigned n, unsigned b, unsigned d, unsigned f)
{
    unsigned i;
    for (i = 0; i < n; ++i) if (all[i].bus == b && all[i].dev == d && all[i].fn == f) return 1;
    return 0;
}

static void machine(void)
{
    unsigned i;
    nfns = 0;
    add(0, 0, 0, 0x14801022, 0x060000, 0x80);                   /* host bridge, multifunction */
    for (i = 1; i < 8; ++i) add(0, 0, i, 0x14811022, 0x060000, 0);
    for (i = 0; i < 8; ++i) add(0, 0x18, i, 0x14401022, 0x060000, i ? 0 : 0x80);   /* data fabric functions */
    for (i = 0; i < 8; ++i) add(0, 0x19, i, 0x14411022, 0x060000, i ? 0 : 0x80);
    for (i = 0; i < 8; ++i) add(0, 0x1a, i, 0x14421022, 0x060000, i ? 0 : 0x80);
    add(0, 1, 0, 0x14821022, 0x060000, 0x80);                   /* dummy host bridge: function 0 of the root ports */
    add(0, 0x14, 0, 0x790b1022, 0x0c0500, 0x80);
    add(0, 0x14, 3, 0x790e1022, 0x060100, 0);                   /* function numbers need not be contiguous */
    add_bridge(0, 1, 1, 1, 1, 1);                               /* root port -> NVMe on bus 1 */
    add(1, 0, 0, 0xa808144d, 0x010802, 0);
    add_bridge(0, 1, 2, 2, 4, 0);                               /* root port -> switch -> SATA on bus 4 */
    add_bridge(2, 0, 0, 3, 4, 0);
    add_bridge(3, 0, 0, 4, 4, 0);
    add(4, 0, 0, 0x06121b21, 0x010601, 0);
    add(0x40, 0, 0, 0x14801022, 0x060000, 0);                   /* second root bus: no bridge on bus 0 leads here */
    add(0x40, 3, 0, 0xa808144d, 0x010802, 0);
    add(0, 0x1c, 1, 0xdead1234, 0x010601, 0);                   /* ghost: function 1 in a slot without function 0 */
}

static void test_walk(void)
{
    pci_dev_t all[MAX_FN], d;
    unsigned n, cursor = 0, nvme = 0, found = 0;
    machine();
    pci_rescan();
    n = pci_enumerate(all, MAX_FN);
    CHECK(listed(all, n, 1, 0, 0), "NVMe behind a root port (bus 1) is enumerated");
    CHECK(listed(all, n, 4, 0, 0), "SATA controller behind a switch (bus 4) is enumerated");
    CHECK(listed(all, n, 0x40, 3, 0), "device on a second root bus (0x40) is enumerated");
    CHECK(listed(all, n, 0, 0x14, 3), "non-contiguous function of a multifunction device is enumerated");
    CHECK(!listed(all, n, 0, 0x1c, 1), "a slot without function 0 is empty");
    CHECK(n == nfns - 1 && n > 32, "every function is listed, more than 32 of them");
    CHECK(all[0].bus == 0 && all[n - 1].bus == 0x40, "bus order: bus 0 first");
    while (!pci_next(&cursor, &d))
        if (d.class_code == 1 && d.subclass == 8 && d.prog_if == 2) ++nvme;
    CHECK(nvme == 2, "pci_next() reaches both NVMe controllers past the 32nd function");
    found = pci_find(0x1b21, 0x0612, &d) == 0;
    CHECK(found && d.bus == 4 && d.class_code == 1 && d.subclass == 6, "pci_find() sees past bus 0");
    CHECK(pci_enumerate(all, 5) == 5, "pci_enumerate() still honours the caller's capacity");
}

static unsigned command(unsigned b, unsigned d, unsigned f) { return get32(lookup(bdf(b, d, f)), 4) & 0xffffu; }

static void test_enable(void)
{
    pci_dev_t nvme = { .bus = 1 }, sata = { .bus = 4 };
    machine();
    pci_rescan();
    put32(lookup(bdf(0, 1, 2)), 4, 0x00100400);                 /* status CAP_LIST, INTx disabled: both must survive */
    pci_enable(&nvme, 0, 1, 1);
    CHECK((command(1, 0, 0) & 6) == 6 && (command(0, 1, 1) & 6) == 6, "device and its root port get memory + bus master");
    CHECK(!(command(0, 1, 2) & 6), "an unrelated root port is left alone");
    pci_enable(&sata, 0, 1, 1);
    CHECK((command(3, 0, 0) & 6) == 6 && (command(2, 0, 0) & 6) == 6 && (command(0, 1, 2) & 6) == 6,
          "every bridge of a switch path gets memory + bus master");
    CHECK(command(0, 1, 2) == 0x406 && !(command(0, 1, 2) & 1), "other command bits kept, I/O not enabled unasked");
}

static void test_bar(void)
{
    pci_dev_t nvme = { .bus = 1 };
    struct fn *f;
    uint64_t size, base;
    int io = -1;
    machine();
    pci_rescan();
    f = lookup(bdf(1, 0, 0));
    put32(f, 4, 6);
    put32(f, 0x10, 0x00000004); f->bar_mask[0] = 0xffffc000u;   /* 64-bit memory BAR, 16 KiB, above 4 GiB */
    put32(f, 0x14, 0x00000040); f->bar_mask[1] = 0xffffffffu;
    put32(f, 0x24, 0xfebf0000); f->bar_mask[5] = 0xffffe000u;   /* 32-bit memory BAR, 8 KiB */
    decoding_writes = 0;
    base = pci_bar(&nvme, 0, &size, &io);
    CHECK(base == 0x4000000000ull && size == 0x4000 && io == 0, "64-bit BAR above 4 GiB: base and size");
    base = pci_bar(&nvme, 5, &size, &io);
    CHECK(base == 0xfebf0000u && size == 0x2000, "32-bit BAR: base and size");
    CHECK(!decoding_writes, "BARs are sized with memory and I/O decoding off");
    CHECK(command(1, 0, 0) == 6 && get32(f, 0x10) == 4 && get32(f, 0x14) == 0x40 && get32(f, 0x24) == 0xfebf0000u,
          "command register and BARs are restored");
}

static void test_empty(void)
{
    pci_dev_t all[4];
    nfns = 0;
    pci_rescan();
    CHECK(pci_enumerate(all, 4) == 0, "no configuration space: nothing enumerated");
}

int main(void)
{
    test_walk();
    test_enable();
    test_bar();
    test_empty();
    printf("test_pci_walk: %u checks, %u failed\n", checks, failures);
    return failures ? 1 : 0;
}
