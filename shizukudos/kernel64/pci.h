/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 PCI configuration access (legacy mechanism #1, ports 0xCF8/0xCFC), BAR decoding and MMIO mapping.
 * Used by device drivers (framebuffer, NIC). Only the SHZ_STANDALONE profile calls into it today: under the
 * Supervisor the I/O bitmap traps these ports and no device is passed through, so nothing here runs there.
 */
#ifndef K64_PCI_H
#define K64_PCI_H
#include "k64.h"

static inline void k_outb(uint16_t p, uint8_t v) { __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(p)); }
static inline void k_outw(uint16_t p, uint16_t v) { __asm__ volatile("outw %0, %1" : : "a"(v), "Nd"(p)); }
static inline void k_outl(uint16_t p, uint32_t v) { __asm__ volatile("outl %0, %1" : : "a"(v), "Nd"(p)); }
static inline uint8_t k_inb(uint16_t p) { uint8_t v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline uint16_t k_inw(uint16_t p) { uint16_t v; __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline uint32_t k_inl(uint16_t p) { uint32_t v; __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(p)); return v; }

typedef struct {
    uint8_t bus, dev, fn;
    uint16_t vendor, device;
    uint8_t class_code, subclass, prog_if, irq_line;
} pci_dev_t;

uint32_t pci_cfg_read32(const pci_dev_t *d, unsigned off);
void pci_cfg_write32(const pci_dev_t *d, unsigned off, uint32_t v);
/* Present functions of PCI segment 0 on every populated bus (devices behind bridges included), in bus/device/function
 * order. pci_next() walks all of them: start with *cursor = 0, returns 0 while it fills *out. pci_enumerate() stops at
 * `max`, which a real machine can exceed: a driver looking for its device iterates with pci_next() instead.
 * The set of populated buses is probed once; pci_rescan() forgets it. */
int pci_next(unsigned *cursor, pci_dev_t *out);
unsigned pci_enumerate(pci_dev_t *out, unsigned max);
int pci_find(uint16_t vendor, uint16_t device, pci_dev_t *out);
void pci_rescan(void);
/* BAR `idx` (0..5): returns the base address (memory BARs may be 64-bit), *size by the write-ones probe, *is_io. 0 when unimplemented. */
uint64_t pci_bar(const pci_dev_t *d, unsigned idx, uint64_t *size, int *is_io);
/* Sets the decode/bus-master bits of the function, and memory + bus-master (io too if asked) on every bridge above it. */
void pci_enable(const pci_dev_t *d, int io, int mem, int bus_master);
/* Maps [pa, pa+size) uncached at DIRECT_MAP + pa (kernel only) and returns the virtual address; NULL on failure. */
void *mmio_map(uint64_t pa, uint64_t size);
/* Reuse the existing BSP MSI/LAPIC owner for native AP bringup. Expected
 * topology/address identity must match actual BSP CPUID and APIC_BASE. */
volatile uint32_t *pci_bsp_lapic_acquire(uint64_t expected_pa,uint32_t expected_id);
void pci_log_devices(void);
/* Driver binding record: a kernel driver calls pci_claim() once it owns the function, so user mode can list which device
 * each driver drives (NtQuerySystemInformation class 0x101). pci_claimed_by() returns the driver name or NULL. */
void pci_claim(const pci_dev_t *d, const char *driver);
const char *pci_claimed_by(const pci_dev_t *d);
/* Standalone-profile PIC control for a device's legacy IRQ line (0..15, PCI config byte 0x3c). standalone_irq_vector(irq) is
 * the IDT vector to pass to irq_register(); the kernel sends the EOI after the handler returns. */
#ifdef SHZ_STANDALONE
void standalone_irq_unmask(unsigned irq);
void standalone_irq_mask(unsigned irq);
unsigned standalone_irq_vector(unsigned irq);
#endif

/* ---- capabilities, MSI-X and shared INTx (storage track; standalone profile) ----------------------------------------
 * MSI-X: the table/PBA BAR is mapped uncached, every entry starts masked. pci_msix_bind() takes a free IDT vector
 * (0x40..0xef), points the entry at the local APIC of the boot CPU (fixed delivery, edge) and routes the vector to
 * fn(ctx). The first bind software-enables the local APIC (SVR, spurious vector 0xff) so it accepts MSI writes; LINT0
 * stays ExtINT, so the 8259 path of the timer and INTx devices is unchanged. fn runs in interrupt context (IF=0, must
 * not block); the trampoline writes the local APIC EOI afterwards. (arch.c also sends its 8259 EOI for any device
 * vector: no 8259 interrupt is in service while a handler runs, so that non-specific EOI is a no-op.)
 * INTx: legacy lines are level-triggered and may be shared between functions, so pci_intx_attach() chains up to four
 * handlers per line behind one trampoline; each handler must check its own device's status and return quietly when it
 * did not interrupt. The 8259 is programmed by the first timer call in kmain(), after disk_init(): pci_intx_ready()
 * says whether lines can be attached yet (drivers attach lazily from the first request made with interrupts on). */
typedef void (*pci_irq_fn)(void *ctx);
typedef struct {
    pci_dev_t dev;
    unsigned cap;                               /* config offset of the MSI-X capability (0: none) */
    unsigned entries;                           /* table size */
    volatile uint32_t *table;                   /* 4 dwords per entry: address lo, address hi, data, vector control */
    volatile uint64_t *pba;
    uint8_t vector[32];                         /* IDT vector bound to each of the first 32 entries (0 = none) */
} pci_msix_t;
unsigned pci_find_cap(const pci_dev_t *d, unsigned id);          /* config offset, 0 when absent */
int pci_msix_init(const pci_dev_t *d, pci_msix_t *m);            /* 0: capability found and table mapped (still disabled) */
int pci_msix_bind(pci_msix_t *m, unsigned entry, pci_irq_fn fn, void *ctx);    /* vector, or -1 */
void pci_msix_enable(pci_msix_t *m, int on);                     /* on: enable + function unmask + INTx disable */
void pci_msix_mask(pci_msix_t *m, unsigned entry, int masked);
void pci_intx_disable(const pci_dev_t *d, int disabled);         /* command register bit 10 */
int pci_intx_ready(void);
int pci_intx_attach(const pci_dev_t *d, pci_irq_fn fn, void *ctx);   /* the legacy line (0..15), or -1 */
void pci_intx_detach(const pci_dev_t *d, pci_irq_fn fn, void *ctx);
uint64_t pci_irq_count(unsigned vector);                         /* interrupts routed through the trampolines */
#endif
