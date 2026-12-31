/* SPDX-License-Identifier: GPL-2.0-only -- independently authored from public datasheets.
 * Polled master driver for the Intel LPSS I2C controllers (Synopsys DesignWare
 * register block plus the Intel LPSS private registers at BAR0+0x200). 7-bit
 * addressing, programmed I/O, no interrupt and no DMA. */
#ifndef SHZ_LPSS_I2C_H
#define SHZ_LPSS_I2C_H
#include <stddef.h>
#include <stdint.h>
#include "../common/device.h"

#define SHZ_LPSS_MMIO_BYTES 0x1000u
/* DesignWare registers */
#define SHZ_DW_CON 0x00u
#define SHZ_DW_TAR 0x04u
#define SHZ_DW_DATA_CMD 0x10u
#define SHZ_DW_FS_SCL_HCNT 0x1cu
#define SHZ_DW_FS_SCL_LCNT 0x20u
#define SHZ_DW_INTR_MASK 0x30u
#define SHZ_DW_RAW_INTR_STAT 0x34u
#define SHZ_DW_RX_TL 0x38u
#define SHZ_DW_TX_TL 0x3cu
#define SHZ_DW_CLR_INTR 0x40u
#define SHZ_DW_CLR_TX_ABRT 0x54u
#define SHZ_DW_ENABLE 0x6cu
#define SHZ_DW_STATUS 0x70u
#define SHZ_DW_SDA_HOLD 0x7cu
#define SHZ_DW_TX_ABRT_SOURCE 0x80u
#define SHZ_DW_ENABLE_STATUS 0x9cu
#define SHZ_DW_COMP_PARAM_1 0xf4u
#define SHZ_DW_COMP_TYPE 0xfcu
#define SHZ_DW_COMP_TYPE_VALUE 0x44570140u
/* master, fast mode, repeated START allowed, slave disabled */
#define SHZ_DW_CON_VALUE 0x65u
#define SHZ_DW_CMD_READ 0x100u
#define SHZ_DW_CMD_STOP 0x200u
#define SHZ_DW_CMD_RESTART 0x400u
#define SHZ_DW_INTR_TX_ABRT 0x40u
#define SHZ_DW_INTR_STOP_DET 0x200u
#define SHZ_DW_STATUS_TFNF 0x02u
#define SHZ_DW_STATUS_RFNE 0x08u
#define SHZ_DW_STATUS_MST_ACTIVITY 0x20u
#define SHZ_DW_ABRT_ADDR_NOACK 0x01u
/* Intel LPSS private registers */
#define SHZ_LPSS_RESETS 0x204u
#define SHZ_LPSS_RESETS_RELEASE 0x07u   /* function and iDMA out of reset */
#define SHZ_LPSS_CAPS 0x2fcu
#define SHZ_LPSS_CAPS_TYPE_MASK 0xf0u   /* 0 I2C, 1 UART, 2 SPI */
/* Fast-mode counts for the fastest LPSS input clock in the supported list
 * (216 MHz). A slower input clock only makes SCL slower (about 220 kHz at
 * 120 MHz), so no per-chip clock table can push the bus out of specification. */
#define SHZ_LPSS_FS_HCNT 185u
#define SHZ_LPSS_FS_LCNT 345u
#define SHZ_LPSS_SDA_HOLD 65u

struct shz_lpss_ops {
    void *context;
    uint32_t (*read32)(void *,uint32_t offset);
    void (*write32)(void *,uint32_t offset,uint32_t value);
    uint64_t (*now_us)(void *);
    void (*relax)(void *);                 /* inside a transfer: brief */
    void (*sleep_us)(void *,uint32_t us);  /* between operations: must advance now_us */
};
struct shz_lpss_i2c {
    struct shz_lpss_ops ops;
    uint32_t tx_depth,rx_depth,abort_source,recoveries;
    uint8_t ready;
};

/* 1 only for the Intel LPSS I2C PCI device IDs listed in lpss_i2c.c. */
int shz_lpss_i2c_supported(uint16_t vendor,uint16_t device);
/* BAR0 must be mapped and the function in D0. Refuses (without writing) unless
 * the LPSS capability register says I2C; then cycles the private reset. */
int shz_lpss_i2c_open(struct shz_lpss_i2c *,const struct shz_lpss_ops *);
/* One transaction: write tx_bytes, repeated START, read rx_bytes, STOP. Either
 * part may be empty. SHZ_IO: not acknowledged or aborted (abort_source says
 * why). SHZ_TIMEOUT: aborted and the controller reset. rx is only meaningful on
 * SHZ_DRIVER_OK. */
int shz_lpss_i2c_transfer(struct shz_lpss_i2c *,uint16_t address,const uint8_t *tx,size_t tx_bytes,
                          uint8_t *rx,size_t rx_bytes,uint32_t timeout_us);
void shz_lpss_i2c_close(struct shz_lpss_i2c *);
#endif
