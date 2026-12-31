/* SPDX-License-Identifier: ISC
 * Internal interface of the Intel Wi-Fi driver: nic_iwx_hw.c (device, rings, firmware boot, command transport) and
 * nic_iwx.c (firmware files, 802.11 station operations, wlan_ops_t). Licence notices: nic_iwx.c.
 */
#ifndef K64_NIC_IWX_H
#define K64_NIC_IWX_H
#include "nic_iwx_parse.h"
#include "wlan.h"

#define IWX_RBUF_PAGE     4096u
#define IWX_CMD_BUF_PAGES 2u
#define IWX_RESP_MAX      4096u
#define IWX_TX_PAYLOAD_OFF 128u                     /* TX slot page: command and header first, then the payload */

/* Ring geometry and fixed ids (if_iwxvar.h). */
#define IWX_TX_RING_COUNT         256u
#define IWX_TX_RING_HIMARK        224u
#define IWX_RX_MQ_RING_COUNT      512u
#define IWX_RX_QUEUE_CB_SIZE_LOG2 9u                /* log2(IWX_RX_MQ_RING_COUNT) */
#define IWX_TX_QUEUE_CB_SIZE_256  5u                /* log2(IWX_TX_RING_COUNT) - 3 */
#define IWX_MGMT_QUEUE            1u
#define IWX_STATION_ID            0u
#define IWX_MAC_CSR_BASE          0x380u
#define IWX_SILICON_B_STEP        1u
#define IWX_SILICON_C_STEP        2u
#define IWX_CFG_MAC_TYPE_QU       0x33u
#define IWX_CFG_MAC_TYPE_QUZ      0x35u
#define IWX_CFG_MAC_TYPE_SO       0x37u
#define IWX_CFG_MAC_TYPE_SOF      0x43u
#define IWX_CFG_MAC_TYPE_MA       0x44u
#define IWX_CFG_RF_TYPE_JF2       0x105u
#define IWX_CFG_RF_TYPE_JF1       0x108u
#define IWX_CFG_RF_TYPE_HR2       0x10au
#define IWX_CFG_RF_TYPE_HR1       0x10cu
#define IWX_CFG_RF_TYPE_GF        0x10du
#define IWX_CFG_RF_TYPE_FM        0x112u
_Static_assert(IWX_RX_MQ_RING_COUNT == 1u << IWX_RX_QUEUE_CB_SIZE_LOG2, "rx ring size");
_Static_assert(IWX_TX_RING_COUNT == 1u << (IWX_TX_QUEUE_CB_SIZE_256 + 3), "tx ring size");

typedef struct { uint64_t pa; uint8_t *va; uint32_t pages; } iwx_dma_t;

typedef struct {
    /* device */
    pci_dev_t pci;
    volatile uint8_t *bar;
    int ax210;                          /* gen3 (AX210 family); else 22000 */
    int integrated, uhb, siso_diversity, imr, ltr_enabled;
    int mld;                            /* MA with MLD API: link/station commands instead of binding/ADD_STA */
    uint32_t hw_rev, hw_rf_id;
    uint32_t umac_prph_offset, max_tfd;
    uint32_t xtal_latency, low_latency_xtal, ltr_delay;
    int nic_locks;
    uint32_t prph_mask;

    /* firmware image (nic_iwx.c owns the file buffer; fw points into it) */
    iwx_fw_t fw;
    uint8_t *pnvm_file;
    uint32_t pnvm_file_len;

    /* DMA memory */
    iwx_dma_t ctxt, prph_scratch, prph_info, iml, rx_free, rx_used, rx_stat;
    iwx_dma_t cmd_desc, cmd_buf, cmd_bc, tx_desc, tx_bc;
    uint64_t rx_buf[IWX_RX_MQ_RING_COUNT];          /* one page each */
    uint64_t tx_buf[IWX_TX_RING_COUNT];             /* one page each */
    iwx_dma_t fw_dma[2 * IWX_MAX_DRAM_ENTRY], paging[IWX_MAX_DRAM_ENTRY], pnvm_dma, pnvm_seg[IWX_MAX_DRAM_ENTRY];
    uint32_t pnvm_size;

    /* rings */
    uint32_t rx_cur;
    uint32_t cmd_cur, cmd_cur_hw;
    uint32_t tx_cur, tx_cur_hw, tx_tail, tx_tail_hw, tx_queued;
    int tx_enabled;

    /* boot and command state, set from the receive ring */
    volatile int fw_dead;               /* firmware or hardware error: stop and restart */
    int running;                        /* firmware booted and configured */
    int rfkill;
    int alive_seen, alive_ok, init_complete, pnvm_complete;
    uint32_t sku_id[3];
    uint32_t cmd_wait_idx;
    int cmd_waiting, cmd_done, cmd_failed;
    uint8_t resp[IWX_RESP_MAX];
    uint32_t resp_len;
    uint32_t err_count;                 /* REPLY_ERROR notifications */
} iwx_softc_t;

extern iwx_softc_t *g_iwx_state;                  /* allocated by probe(): 21 KiB that must not sit in the image's bss */
#define g_iwx (*g_iwx_state)

/* nic_iwx_hw.c */
int iwx_dma_alloc(iwx_dma_t *d, uint32_t bytes);
void iwx_dma_free(iwx_dma_t *d);
int iwx_alloc_rings(void);
void iwx_free_rings(void);
int iwx_start_hw(void);
void iwx_stop_device(void);
int iwx_boot_firmware(void);            /* context info, kick, wait for ALIVE (and PNVM on AX210) */
int iwx_nic_lock(void);
void iwx_nic_unlock(void);
uint32_t iwx_read32(uint32_t reg);
uint32_t iwx_read_prph_unlocked(uint32_t addr);
void iwx_write_umac_prph_unlocked(uint32_t addr, uint32_t val);
void iwx_read_mac_address(uint8_t mac[6]);
void iwx_hw_poll(void);                 /* interrupt causes and the receive ring */
int iwx_wait_flag(const int *flag, uint32_t ms);
int iwx_cmd(uint32_t id, const void *data, uint32_t len);
int iwx_cmd_resp(uint32_t id, const void *data, uint32_t len);          /* response payload in g_iwx.resp */
int iwx_cmd_status(uint32_t id, const void *data, uint32_t len, uint32_t *status);
void iwx_tx_queue_reset(void);
int iwx_tx_frame(const void *txcmd, uint32_t txcmd_len, uint32_t pad,
                 const uint8_t *payload, uint32_t payload_len, uint16_t totlen);
void iwx_tx_done(uint32_t ssn);

/* nic_iwx.c: one packet from the receive ring, and whether its queue of received frames has no room. */
int iwx_rx_queue_full(void);
void iwx_on_packet(uint32_t code, const uint8_t *data, uint32_t len, uint32_t qid);
#endif
