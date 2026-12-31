/* SPDX-License-Identifier: GPL-2.0-only -- independent AHCI core: read, and opt-in write + cache flush. */
#ifndef NTW_AHCI_NATIVE_H
#define NTW_AHCI_NATIVE_H
#include <stddef.h>
#include <stdint.h>

#define AHCI_DMA_BYTES 4096u
#define AHCI_SECTOR_BYTES 512u
#define AHCI_MAX_SECTORS 4u /* per command in the default arena: its remaining 2 KiB */
#define AHCI_LARGE_MAX_SECTORS 128u /* with ahci_config.max_sectors: up to 64 KiB per command */
#define AHCI_AUTO_PORT 32u
#define AHCI_POLL_LIMIT 1000000u /* polls without the clock advancing */
enum ahci_result {
    AHCI_OK = 0, AHCI_INVALID = -1, AHCI_UNSUPPORTED = -2,
    AHCI_IO = -3, AHCI_TIMEOUT = -4, AHCI_NO_MEMORY = -5,
    AHCI_NO_DEVICE = -6, AHCI_DEVICE_ERROR = -7, AHCI_BUSY = -8,
    AHCI_QUARANTINED = -9, AHCI_BAD_IDENTIFY = -10, AHCI_CLOCK = -11
};
enum ahci_state {
    AHCI_EMPTY = 0, AHCI_STARTING, AHCI_READY, AHCI_CLOSED, AHCI_RETAINED
};
struct ahci_dma { void *cpu; uint64_t bus; size_t bytes; };
struct ahci_ops {
    void *context;
    /* MMIO offsets are relative to ABAR. Failures may occur after a write. */
    int (*read32)(void *, uint32_t offset, uint32_t *value);
    int (*write32)(void *, uint32_t offset, uint32_t value);
    /* Allocate stable contiguous DMA memory, honouring max_bus inclusively.
     * Success transfers ownership, even if the returned block is malformed.
     * Failure transfers nothing. Do not use a virtual address as a bus address. */
    int (*allocate)(void *, size_t bytes, size_t alignment, uint64_t max_bus,
                    struct ahci_dma *block);
    void (*release)(void *, struct ahci_dma *block);
    /* DMA-coherent allocation is required. sync provides compiler/CPU ordering
     * and any platform synchronization: to_device=1, to_cpu=0. */
    int (*sync)(void *, const struct ahci_dma *, size_t offset, size_t bytes,
                int to_device);
    uint64_t (*now_us)(void *); /* monotonic elapsed wall time, not loop count */
    void (*relax)(void *);     /* bounded; no driver reentry */
};
struct ahci_config {
    uint32_t pci_class;       /* 0x010601 (storage/SATA/AHCI) or 0x010400 (Intel RAID mode, see ahci_pci_kind) */
    uint32_t pci_command;     /* caller already enabled memory + bus mastering */
    uint32_t abar_bytes;      /* size of exclusively mapped MMIO BAR */
    uint32_t port;            /* 0..31 or AHCI_AUTO_PORT */
    uint32_t command_timeout_us; /* 1..30,000,000; engine stop gets 500 ms */
    uint32_t exclusive;       /* must be 1: whole HBA belongs to this caller */
    uint32_t allow_write;     /* 0: read-only (writes/flushes AHCI_UNSUPPORTED); 1: WRITE DMA EXT + FLUSH CACHE EXT */
    uint32_t max_sectors;     /* 0: AHCI_MAX_SECTORS; else 4..AHCI_LARGE_MAX_SECTORS, with a DMA arena of
                               * ahci_dma_bytes(max_sectors) contiguous bytes (allocate is told the size) */
};
/* Size of the DMA arena: command structures in the first 4 KiB; above AHCI_MAX_SECTORS the data follows them. */
static inline size_t ahci_dma_bytes(uint32_t max_sectors)
{ return max_sectors > AHCI_MAX_SECTORS ? AHCI_DMA_BYTES + (size_t)max_sectors * AHCI_SECTOR_BYTES : AHCI_DMA_BYTES; }
#define AHCI_FEATURE_FLUSH_EXT 1u   /* IDENTIFY word 83 bit 13: FLUSH CACHE EXT supported */
#define AHCI_FEATURE_WRITE_CACHE 2u /* IDENTIFY word 85 bit 5: volatile write cache enabled */
struct ahci_identity {
    uint64_t sectors;
    uint32_t sector_bytes;
    uint32_t features;        /* AHCI_FEATURE_* */
    char model[41];
    char serial[21];         /* actual ATA IDENTIFY words10..19, empty if unavailable */
};
/* What a PCI storage function is, from its class code (class<<16 | subclass<<8 | prog-if), vendor and the raw value of
 * config register 0x20 (BAR4). Intel firmware in "RAID"/"RST" mode reports class 01/04 with the same AHCI registers in
 * BAR5. Intel VMD also reports 01/04, but it is a PCI domain of its own behind 64-bit BARs (0x24 is the upper half of
 * BAR4, not an ABAR). */
enum { AHCI_PCI_OTHER = 0, AHCI_PCI_AHCI, AHCI_PCI_INTEL_RAID, AHCI_PCI_INTEL_VMD };
static inline int ahci_pci_kind(uint32_t class_code, uint32_t vendor, uint32_t bar4_raw)
{
    if (class_code == 0x010601) return AHCI_PCI_AHCI;
    if (vendor != 0x8086 || (class_code >> 8) != 0x0104) return AHCI_PCI_OTHER;
    return (bar4_raw & 7u) == 4u ? AHCI_PCI_INTEL_VMD : AHCI_PCI_INTEL_RAID;
}
/* Intel Matrix (IMSM) RAID keeps its metadata anchor in the second-to-last sector of every member disk. */
static inline int ahci_is_imsm_anchor(const uint8_t sector[512])
{
    static const char sig[] = "Intel Raid ISM Cfg Sig. ";
    unsigned i;
    for (i = 0; i < sizeof sig - 1; ++i)
        if (sector[i] != (uint8_t)sig[i]) return 0;
    return 1;
}
/* Zero initialize. No copying, concurrent calls, IRQ reentry or direct field
 * modification while live. Storage/callbacks must outlive retained DMA. */
struct ahci_device {
    struct ahci_ops ops;
    struct ahci_dma dma;
    struct ahci_identity identity;
    uint32_t state, cap, ports, version, port, port_base, abar_bytes;
    uint32_t timeout_us, dma_owned, dma_published, ownership_acquired, writable;
    uint32_t max_sectors;     /* per command, from ahci_config */
    uint32_t last_is, last_tfd, last_serr;
    int last_error;
    /* First deadline failure retained across safe port shutdown. Diagnostics
     * only: 1 elapsed deadline, 2 frozen-clock poll guard, 3 reversed clock. */
    uint64_t last_wait_elapsed_us;
    uint32_t last_wait_polls, last_wait_reason;
};

/* Takes over the HBA after firmware is finished with it. Stops all implemented
 * ports; leaves nonselected ports stopped. Does not restore firmware state. */
int ahci_open(struct ahci_device *, const struct ahci_ops *, const struct ahci_config *);
/* For an HBA with several disks. ahci_takeover() does ahci_open()'s controller
 * half (handoff, every port stopped, links brought up) and reports the ports
 * with a link; `scratch` stays unopened and no DMA memory is allocated.
 * cfg->port is ignored. ahci_open_port() then opens one port (cfg->port < 32)
 * per struct ahci_device without touching the other ports' engines; it may also
 * reopen a port whose device was closed after an error. The caller serialises
 * takeover/open against each other; open devices are independent. */
int ahci_takeover(struct ahci_device *scratch, const struct ahci_ops *, const struct ahci_config *,
                  uint32_t *linked_ports);
int ahci_open_port(struct ahci_device *, const struct ahci_ops *, const struct ahci_config *);
/* Only one 512-byte sector is supported. Output changes only after completion. */
int ahci_read_sector(struct ahci_device *, uint64_t lba, void *output, size_t bytes);
/* One command, 1..max_sectors consecutive sectors within the identified capacity. Output
 * is changed only after successful completion and exact PRDBC validation. */
int ahci_read_sectors(struct ahci_device *, uint64_t lba, unsigned count,
                      void *output, size_t bytes);
/* Exactly one 512-byte sector (bytes must be 512). Needs allow_write=1 at open, else AHCI_UNSUPPORTED with no
 * device access. Success means the device reported completion; data may sit in a volatile write cache until
 * ahci_flush(). A failed write leaves the sector's content undefined (as on any interrupted ATA write). */
int ahci_write_sector(struct ahci_device *, uint64_t lba, const void *input, size_t bytes);
/* One WRITE DMA EXT, 1..max_sectors consecutive sectors; bytes must equal count * 512.
 * Interrupted writes can leave any sector in this command partially written. */
int ahci_write_sectors(struct ahci_device *, uint64_t lba, unsigned count,
                       const void *input, size_t bytes);
/* FLUSH CACHE EXT: returns after the device reports its write cache written to media. AHCI_UNSUPPORTED without
 * allow_write or when IDENTIFY does not advertise the command (no device access in either case). */
int ahci_flush(struct ahci_device *);
/* On AHCI_QUARANTINED, DMA remains owned: retain context and call close again
 * after external recovery. Never release/reset the allocation behind this API. */
int ahci_close(struct ahci_device *);
/* Pure parser; useful before device policy is expanded. Output unchanged on failure. */
int ahci_parse_identify(const uint8_t data[512], struct ahci_identity *);
#endif
