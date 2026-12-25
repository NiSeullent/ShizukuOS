/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 PCI configuration space access and MMIO mapping (see pci.h). */
#include "pci.h"

#ifndef PCI_HOST_TEST                                   /* tests/test_pci_walk.c models the configuration space instead */
static uint32_t cfg_addr(const pci_dev_t *d, unsigned off)
{
    return 0x80000000u | ((uint32_t)d->bus << 16) | ((uint32_t)d->dev << 11) | ((uint32_t)d->fn << 8) | (off & 0xfc);
}
uint32_t pci_cfg_read32(const pci_dev_t *d, unsigned off)
{
    k_outl(0xcf8, cfg_addr(d, off));
    return k_inl(0xcfc);
}
void pci_cfg_write32(const pci_dev_t *d, unsigned off, uint32_t v)
{
    k_outl(0xcf8, cfg_addr(d, off));
    k_outl(0xcfc, v);
}

#endif

/* Real machines put NVMe, add-on SATA and often USB controllers behind PCIe root ports, i.e. on secondary buses, and
 * may have several host bridges whose bus numbers only ACPI names. All 256 buses of segment 0 are therefore probed
 * once (function 0 of every slot) and the populated ones remembered; bus numbers are the firmware's. */
static uint8_t bus_present[32];
static int bus_scanned;

static int id_present(uint32_t id)
{
    const uint16_t vendor = (uint16_t)id;
    return vendor != 0xffff && vendor != 0;
}

void pci_rescan(void) { bus_scanned = 0; }

static void scan_buses(void)
{
    unsigned bus, dev;
    if (bus_scanned) return;
    memset(bus_present, 0, sizeof bus_present);
    bus_present[0] = 1;                                     /* bit 0: bus 0 */
    for (bus = 0; bus < 256; ++bus) {
        for (dev = 0; dev < 32; ++dev) {
            const pci_dev_t d = { .bus = (uint8_t)bus, .dev = (uint8_t)dev };
            if (id_present(pci_cfg_read32(&d, 0))) {
                bus_present[bus / 8] |= (uint8_t)(1u << (bus % 8));
                break;
            }
        }
        if (!bus && dev == 32) break;                       /* nothing at all on bus 0: no configuration space */
    }
    bus_scanned = 1;
}

/* Next present function at or after *cursor = bus << 8 | device << 3 | function (start at 0). 0 = found. */
int pci_next(unsigned *cursor, pci_dev_t *out)
{
    scan_buses();
    while (*cursor < 0x10000u) {
        const unsigned bus = *cursor >> 8, dev = (*cursor >> 3) & 31, fn = *cursor & 7;
        pci_dev_t d = { .bus = (uint8_t)bus, .dev = (uint8_t)dev, .fn = (uint8_t)fn };
        uint32_t id, cls;
        if (!(bus_present[bus / 8] & (1u << (bus % 8)))) { *cursor = (bus + 1) << 8; continue; }
        id = pci_cfg_read32(&d, 0);
        if (!id_present(id)) {
            *cursor += fn ? 1 : 8;                          /* no function 0: no device in this slot */
            continue;
        }
        *cursor += fn || (pci_cfg_read32(&d, 0x0c) >> 16) & 0x80 ? 1 : 8;    /* single-function device */
        cls = pci_cfg_read32(&d, 8);
        d.vendor = (uint16_t)id;
        d.device = (uint16_t)(id >> 16);
        d.class_code = (uint8_t)(cls >> 24);
        d.subclass = (uint8_t)(cls >> 16);
        d.prog_if = (uint8_t)(cls >> 8);
        d.irq_line = (uint8_t)pci_cfg_read32(&d, 0x3c);
        *out = d;
        return 0;
    }
    return -1;
}

unsigned pci_enumerate(pci_dev_t *out, unsigned max)
{
    unsigned n = 0, cursor = 0;
    while (n < max && !pci_next(&cursor, &out[n])) ++n;
    return n;
}

int pci_find(uint16_t vendor, uint16_t device, pci_dev_t *out)
{
    unsigned cursor = 0;
    pci_dev_t d;
    while (!pci_next(&cursor, &d))
        if (d.vendor == vendor && d.device == device) {
            *out = d;
            return 0;
        }
    return -1;
}

#ifdef PCI_HOST_TEST
#define PCI_IRQ_OFF() 0u                                /* user mode: no interrupt flag to clear */
#define PCI_IRQ_BACK(f) ((void)(f))
#else
#define PCI_IRQ_OFF() irq_save()
#define PCI_IRQ_BACK(f) irq_restore(f)
#endif

uint64_t pci_bar(const pci_dev_t *d, unsigned idx, uint64_t *size, int *is_io)
{
    const unsigned off = 0x10 + idx * 4;
    const uint32_t orig = pci_cfg_read32(d, off);
    uint32_t probe, hi_orig = 0, hi_probe = 0;
    uint64_t base, mask, f;
    uint32_t cmd;
    const int io = orig & 1, mem64 = !io && ((orig >> 1) & 3) == 2;
    if (is_io) *is_io = io;
    /* While a BAR holds all ones the function decodes whatever address that is; with real RAM and devices mapped
     * there, decoding must be off (and nothing may touch the device) until the address is back. */
    f = PCI_IRQ_OFF();
    cmd = pci_cfg_read32(d, 4) & 0xffffu;
    if (cmd & 3) pci_cfg_write32(d, 4, cmd & ~3u);
    pci_cfg_write32(d, off, 0xffffffffu);
    probe = pci_cfg_read32(d, off);
    pci_cfg_write32(d, off, orig);
    if (mem64) {
        hi_orig = pci_cfg_read32(d, off + 4);
        pci_cfg_write32(d, off + 4, 0xffffffffu);
        hi_probe = pci_cfg_read32(d, off + 4);
        pci_cfg_write32(d, off + 4, hi_orig);
    }
    if (cmd & 3) pci_cfg_write32(d, 4, cmd);
    PCI_IRQ_BACK(f);
    if (!probe || probe == 0xffffffffu) {
        if (size) *size = 0;
        return 0;
    }
    if (io) {
        base = orig & ~3u;
        mask = probe & ~3u;
        if (size) *size = (~mask + 1) & 0xffff;
    } else {
        base = (orig & ~0xfu) | ((uint64_t)hi_orig << 32);
        mask = (probe & ~0xfu) | ((uint64_t)hi_probe << 32);
        if (!mem64) mask |= 0xffffffff00000000ull;
        if (size) *size = ~mask + 1;
    }
    return base;
}

static void command_set(const pci_dev_t *d, uint32_t bits)
{
    const uint32_t cmd = pci_cfg_read32(d, 4) & 0xffffu;           /* the status half is write-1-to-clear: write 0 */
    pci_cfg_write32(d, 4, cmd | bits);
}

/* The PCI-to-PCI bridge whose secondary bus is `bus`. 0 = found. */
static int upstream_bridge(unsigned bus, pci_dev_t *out)
{
    unsigned cursor = 0;
    while (!pci_next(&cursor, out))
        if (((pci_cfg_read32(out, 0x0c) >> 16) & 0x7f) == 1 && ((pci_cfg_read32(out, 0x18) >> 8) & 0xff) == bus)
            return 0;
    return -1;
}

void pci_enable(const pci_dev_t *d, int io, int mem, int bus_master)
{
    pci_dev_t bridge;
    unsigned bus = d->bus;
    command_set(d, (io ? 1u : 0) | (mem ? 2u : 0) | (bus_master ? 4u : 0));
    /* Behind bridges the function is reachable only if every bridge above forwards its window, and its DMA and MSI
     * writes go out only if they are bus masters. Firmware need not have enabled a port it did not boot from. */
    while (bus && !upstream_bridge(bus, &bridge) && bridge.bus < bus) {
        command_set(&bridge, (io ? 1u : 0) | 2u | 4u);
        bus = bridge.bus;
    }
}

#ifndef PCI_HOST_TEST
void *mmio_map(uint64_t pa, uint64_t size)
{
    const uint64_t first = pa & ~0xfffull, last = (pa + size + 0xfff) & ~0xfffull, off = pa - first;
    uint64_t a;
    for (a = first; a < last; a += PAGE_SIZE)
        if (vm_map(kernel_pml4(), DIRECT_MAP + a, a, PT_W | PT_NX | PT_PCD | PT_PWT))
            return 0;
    return (void *)(DIRECT_MAP + first + off);
}

#endif

static struct { uint8_t bus, dev, fn; const char *driver; } g_claims[32];
static unsigned g_nclaims;

void pci_claim(const pci_dev_t *d, const char *driver)
{
    unsigned i;
    for (i = 0; i < g_nclaims; ++i)
        if (g_claims[i].bus == d->bus && g_claims[i].dev == d->dev && g_claims[i].fn == d->fn) {
            g_claims[i].driver = driver;
            return;
        }
    if (g_nclaims < 32) {
        g_claims[g_nclaims].bus = d->bus;
        g_claims[g_nclaims].dev = d->dev;
        g_claims[g_nclaims].fn = d->fn;
        g_claims[g_nclaims++].driver = driver;
    }
}

const char *pci_claimed_by(const pci_dev_t *d)
{
    unsigned i;
    for (i = 0; i < g_nclaims; ++i)
        if (g_claims[i].bus == d->bus && g_claims[i].dev == d->dev && g_claims[i].fn == d->fn)
            return g_claims[i].driver;
    return 0;
}

#ifndef PCI_HOST_TEST
void pci_log_devices(void)
{
    pci_dev_t d;
    unsigned cursor = 0;
    while (!pci_next(&cursor, &d))
        kprintf("K64 pci: %x:%x.%x %x:%x class %x%x%x irq %u\n", d.bus, d.dev, d.fn, d.vendor, d.device, d.class_code,
                d.subclass, d.prog_if, d.irq_line);
}

/* ---------------------------------------------------------------- capabilities, MSI-X, shared INTx (see pci.h) */
unsigned pci_find_cap(const pci_dev_t *d, unsigned id)
{
    unsigned off, guard;
    if (!(pci_cfg_read32(d, 4) >> 16 & 0x10)) return 0;             /* status.CAP_LIST */
    off = pci_cfg_read32(d, 0x34) & 0xfc;
    for (guard = 0; off >= 0x40 && guard < 48; ++guard) {
        const uint32_t h = pci_cfg_read32(d, off);
        if ((h & 0xff) == id) return off;
        off = (h >> 8) & 0xfc;
    }
    return 0;
}

#define LAPIC_ID 0x20
#define LAPIC_TPR 0x80
#define LAPIC_EOI 0xb0
#define LAPIC_SVR 0xf0
#define MSI_VEC_FIRST 0x40
#define MSI_VEC_LAST 0xef
#define SPURIOUS_VEC 0xff

static volatile uint32_t *lapic;
static uint32_t lapic_id;
static struct { pci_irq_fn fn; void *ctx; } msi_route[256];
static uint64_t irq_counts[256];
static unsigned next_vec = MSI_VEC_FIRST;

uint64_t pci_irq_count(unsigned vector) { return vector < 256 ? irq_counts[vector] : 0; }

static void spurious(struct regs *r) { (void)r; }

static void msi_trampoline(struct regs *r)
{
    const unsigned v = (unsigned)r->vector & 0xff;
    ++irq_counts[v];
    if (msi_route[v].fn) msi_route[v].fn(msi_route[v].ctx);
    lapic[LAPIC_EOI / 4] = 0;
}

static int lapic_init(void)
{
    uint64_t base;
    if (lapic) return 0;
    base = rdmsr(0x1b);                                             /* IA32_APIC_BASE */
    if (!(base & (1ull << 11)) || (base & (1ull << 10))) {          /* globally disabled, or x2APIC mode */
        kprintf("K64 pci: local APIC unusable for MSI (APIC_BASE %llx)\n", base);
        return -1;
    }
    lapic = mmio_map(base & 0xffffff000ull, PAGE_SIZE);
    if (!lapic) return -1;
    irq_register(SPURIOUS_VEC, spurious);
    lapic[LAPIC_TPR / 4] = 0;
    lapic[LAPIC_SVR / 4] = 0x100 | SPURIOUS_VEC;                    /* software enable; LVTs keep their BIOS values */
    lapic_id = lapic[LAPIC_ID / 4] >> 24;
    kprintf("K64 pci: local APIC %llx id %u enabled for MSI-X\n", base & 0xffffff000ull, lapic_id);
    return 0;
}

volatile uint32_t *pci_bsp_lapic_acquire(uint64_t expected_pa,uint32_t expected_id)
{
    const uint64_t base=rdmsr(0x1b);
    uint32_t a=1,b,c,d;
    __asm__ volatile("cpuid":"+a"(a),"=b"(b),"=c"(c),"=d"(d));
    if(!(d&(1u<<9)) || !(base&(1ull<<11)) || (base&(1ull<<10)) ||
       (base&0x000ffffffffff000ull)!=expected_pa || (b>>24)!=expected_id || lapic_init() ||
       lapic_id!=expected_id || (lapic[LAPIC_ID/4]>>24)!=expected_id) return 0;
    return lapic;
}

int pci_msix_init(const pci_dev_t *d, pci_msix_t *m)
{
    uint32_t ctl, tbl, pba;
    uint64_t bar, size, off;
    int is_io;
    unsigned bir;
    memset(m, 0, sizeof *m);
    m->dev = *d;
    m->cap = pci_find_cap(d, 0x11);
    if (!m->cap) return -1;
    ctl = pci_cfg_read32(d, m->cap) >> 16;
    m->entries = (ctl & 0x7ff) + 1;
    tbl = pci_cfg_read32(d, m->cap + 4);
    pba = pci_cfg_read32(d, m->cap + 8);
    bir = tbl & 7;
    bar = pci_bar(d, bir, &size, &is_io);
    off = tbl & ~7u;
    if (!bar || is_io || off + 16ull * m->entries > size) { m->cap = 0; return -1; }
    m->table = mmio_map(bar + off, 16ull * m->entries);
    bar = pci_bar(d, pba & 7, &size, &is_io);
    if (bar && !is_io) m->pba = mmio_map(bar + (pba & ~7u), 8ull * ((m->entries + 63) / 64));
    if (!m->table) { m->cap = 0; return -1; }
    pci_cfg_write32(d, m->cap, (pci_cfg_read32(d, m->cap) & 0xffffu) | ((uint32_t)(ctl | 0x4000u) & ~0x8000u) << 16);
    for (bir = 0; bir < m->entries; ++bir) m->table[bir * 4 + 3] = 1;   /* every entry masked */
    return 0;
}

int pci_msix_bind(pci_msix_t *m, unsigned entry, pci_irq_fn fn, void *ctx)
{
    unsigned v;
    uint64_t f;
    if (!m->cap || entry >= m->entries || !fn || lapic_init()) return -1;
    f = irq_save();
    v = m->vector[entry < 32 ? entry : 0];
    if (!v || entry >= 32) {
        if (next_vec > MSI_VEC_LAST) { irq_restore(f); return -1; }
        v = next_vec++;
    }
    msi_route[v].fn = fn;
    msi_route[v].ctx = ctx;
    irq_register(v, msi_trampoline);
    if (entry < 32) m->vector[entry] = (uint8_t)v;
    m->table[entry * 4 + 3] = 1;
    m->table[entry * 4 + 0] = 0xfee00000u | (lapic_id << 12);      /* physical destination, no redirection hint */
    m->table[entry * 4 + 1] = 0;
    m->table[entry * 4 + 2] = v;                                    /* fixed delivery, edge */
    m->table[entry * 4 + 3] = 0;
    irq_restore(f);
    return (int)v;
}

void pci_msix_mask(pci_msix_t *m, unsigned entry, int masked)
{
    if (m->cap && entry < m->entries) m->table[entry * 4 + 3] = masked ? 1 : 0;
}

void pci_intx_disable(const pci_dev_t *d, int disabled)
{
    uint32_t cmd = pci_cfg_read32(d, 4) & 0xffffu;
    cmd = disabled ? cmd | 0x400u : cmd & ~0x400u;
    pci_cfg_write32(d, 4, cmd);
}

void pci_msix_enable(pci_msix_t *m, int on)
{
    uint32_t ctl;
    if (!m->cap) return;
    ctl = pci_cfg_read32(&m->dev, m->cap) >> 16;
    ctl = on ? (ctl | 0x8000u) & ~0x4000u : ctl & ~0x8000u;          /* bit 15 enable, bit 14 function mask */
    pci_cfg_write32(&m->dev, m->cap, (pci_cfg_read32(&m->dev, m->cap) & 0xffffu) | ctl << 16);
    pci_intx_disable(&m->dev, on);
}

#ifdef SHZ_STANDALONE
#define INTX_PER_LINE 4
static struct { pci_irq_fn fn; void *ctx; } intx_chain[16][INTX_PER_LINE];
static uint8_t intx_registered[16];

static void intx_trampoline(struct regs *r)
{
    const unsigned line = (unsigned)r->vector - standalone_irq_vector(0);
    unsigned i;
    if (line >= 16) return;
    ++irq_counts[r->vector & 0xff];
    for (i = 0; i < INTX_PER_LINE; ++i)
        if (intx_chain[line][i].fn) intx_chain[line][i].fn(intx_chain[line][i].ctx);
}

int pci_intx_ready(void) { return standalone_irq_vector(0) != 0; }

int pci_intx_attach(const pci_dev_t *d, pci_irq_fn fn, void *ctx)
{
    const unsigned line = d->irq_line;
    unsigned i;
    uint64_t f;
    if (!fn || line == 0 || line >= 16 || line == 2 || !pci_intx_ready()) return -1;
    f = irq_save();
    for (i = 0; i < INTX_PER_LINE && intx_chain[line][i].fn; ++i) ;
    if (i == INTX_PER_LINE) { irq_restore(f); return -1; }
    intx_chain[line][i].fn = fn;
    intx_chain[line][i].ctx = ctx;
    if (!intx_registered[line]) {
        irq_register(standalone_irq_vector(line), intx_trampoline);
        intx_registered[line] = 1;
    }
    irq_restore(f);
    pci_intx_disable(d, 0);
    standalone_irq_unmask(line);
    return (int)line;
}

void pci_intx_detach(const pci_dev_t *d, pci_irq_fn fn, void *ctx)
{
    const unsigned line = d->irq_line;
    unsigned i;
    uint64_t f;
    if (line >= 16) return;
    f = irq_save();
    for (i = 0; i < INTX_PER_LINE; ++i)
        if (intx_chain[line][i].fn == fn && intx_chain[line][i].ctx == ctx) { intx_chain[line][i].fn = 0; intx_chain[line][i].ctx = 0; }
    irq_restore(f);
}
#else
int pci_intx_ready(void) { return 0; }
int pci_intx_attach(const pci_dev_t *d, pci_irq_fn fn, void *ctx) { (void)d; (void)fn; (void)ctx; return -1; }
void pci_intx_detach(const pci_dev_t *d, pci_irq_fn fn, void *ctx) { (void)d; (void)fn; (void)ctx; }
#endif
#endif /* PCI_HOST_TEST */
