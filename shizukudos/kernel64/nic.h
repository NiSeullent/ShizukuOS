/* SPDX-License-Identifier: GPL-2.0-only
 * Internal interface between nic_core.c and the Ethernet drivers. The stack sees only the nic_* functions of net.h; the
 * core probes PCI, keeps the first supported wired controller (and the first radio, wlan.h) that initialises and forwards
 * to the ops table of whichever carries the stack.
 *
 * Contract for a driver:
 *  - probe() resets and programs the controller and returns 0 with the station address, or non-zero leaving the device
 *    quiet (no DMA, no interrupt). Interrupts are optional: call nic_irq_attach() and unmask the device only when it
 *    returns 0. rx_drain() is also polled every 10 ms by the net thread, so reception must not depend on them.
 *  - send() gets 60..1514 bytes and is serialised by the net lock, as is rx_drain().
 */
#ifndef K64_NIC_H
#define K64_NIC_H
#include "net.h"
#include "pci.h"
#include "nic_ids.h"

typedef struct {
    const char *name;                           /* pci_claim() owner string, equal to the catalogue service */
    int (*match)(const pci_dev_t *d);
    int (*probe)(const pci_dev_t *d, uint8_t mac[6]);
    int (*send)(const uint8_t *frame, uint32_t len);
    int (*link_up)(void);
    unsigned (*rx_drain)(void (*cb)(const uint8_t *frame, uint32_t len));
} nic_ops_t;

extern const nic_ops_t nic_ops_e1000, nic_ops_rtl8168, nic_ops_virtio, nic_ops_rtl8139, nic_ops_igc, nic_ops_rtl8125;

#ifdef SHZ_STANDALONE
/* For the test radio (nic_wlansim.c), which borrows a wired driver as its transport. */
extern const nic_ops_t *const nic_wired_drivers[];
extern const unsigned nic_wired_driver_count;
int nic_wired_in_use(const nic_ops_t *ops);              /* already the wired interface */
const nic_ops_t *wlansim_transport(void);                /* NULL unless the test radio holds a driver */
#endif

enum { NIC_ST_RX = 0, NIC_ST_TX, NIC_ST_RX_OVERFLOW, NIC_ST_RX_ERROR, NIC_ST_TX_DROP, NIC_ST_IRQ };
extern uint32_t g_nic_stats[6];

#ifdef SHZ_STANDALONE
#define NIC_RX_BUDGET 256u                      /* frames per rx_drain() call, so a flood cannot pin the net lock */

/* Interrupt-handler side: wake the net thread. */
void nic_kick(void);
/* Routes the function's legacy INTx line to fn(0). -1: no usable line, the driver stays polled (INTx is disabled). */
int nic_irq_attach(const pci_dev_t *d, pci_irq_fn fn);
/* Maps a memory BAR (at most `want` bytes); NULL when the BAR is absent, is I/O space or is smaller than `need`. */
volatile uint8_t *nic_map_bar(const pci_dev_t *d, unsigned bar, uint32_t need, uint32_t want);
/* `n` 2 KiB DMA buffers (two per page): virtual and physical address of each. */
int nic_alloc_bufs(uint8_t **va, uint64_t *pa, unsigned n);
#define NIC_BUF_SIZE 2048u
void nic_udelay(uint32_t us);
void nic_msleep(uint32_t ms);
#endif
#endif
