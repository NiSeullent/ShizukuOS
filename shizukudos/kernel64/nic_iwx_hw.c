/* SPDX-License-Identifier: ISC
 * ShizukuOS Kernel64 Intel Wi-Fi (iwx), device side: reset, gen2 (22000) and gen3 (AX210) context-info firmware boot,
 * PNVM hand-over, receive ring, command queue and the one transmit queue. The driver is polled: no interrupt is ever
 * enabled (INTx is disabled in PCI config space and every cause stays masked in the device).
 * Derived from OpenBSD sys/dev/pci/if_iwx.c v1.230; copyright and licence notices in nic_iwx.c.
 */
#ifdef SHZ_STANDALONE
#include "nic_iwx.h"

#define DEV "K64 iwx"
#define IWX_BAR_NEEDED 0x2000u                      /* nic_iwx.c maps at least this much of BAR 0 */
_Static_assert(IWX_RFH_Q0_FRBDCB_WIDX_TRG + 4 <= IWX_BAR_NEEDED, "receive doorbell inside the mapped window");

static inline void iwx_w32(uint32_t reg, uint32_t v) { *(volatile uint32_t *)(g_iwx.bar + reg) = v; }
static inline void iwx_w8(uint32_t reg, uint8_t v) { *(volatile uint8_t *)(g_iwx.bar + reg) = v; }
uint32_t iwx_read32(uint32_t reg) { return *(volatile uint32_t *)(g_iwx.bar + reg); }
static void iwx_setbits(uint32_t reg, uint32_t bits) { iwx_w32(reg, iwx_read32(reg) | bits); }
static void iwx_clrbits(uint32_t reg, uint32_t bits) { iwx_w32(reg, iwx_read32(reg) & ~bits); }
static void wmb(void) { __asm__ volatile("sfence" ::: "memory"); }
static void rmb(void) { __asm__ volatile("lfence" ::: "memory"); }

/* ---- DMA memory --------------------------------------------------------------------------------------------------- */
int iwx_dma_alloc(iwx_dma_t *d, uint32_t bytes)
{
    const uint32_t pages = (bytes + 4095) / 4096;
    if (d->pa && d->pages >= pages) {
        memset(d->va, 0, (size_t)d->pages * 4096);
        return 0;
    }
    iwx_dma_free(d);
    if (!pages || !(d->pa = pmm_alloc_contig(pages)))
        return -1;
    d->va = (uint8_t *)p2v(d->pa);
    d->pages = pages;
    return 0;
}

void iwx_dma_free(iwx_dma_t *d)
{
    if (d->pa)
        pmm_free_contig(d->pa, d->pages);
    d->pa = 0;
    d->va = 0;
    d->pages = 0;
}

int iwx_alloc_rings(void)
{
    iwx_softc_t *sc = &g_iwx;
    if (iwx_dma_alloc(&sc->rx_free, IWX_RX_MQ_RING_COUNT *
                      (sc->ax210 ? (uint32_t)sizeof(struct iwx_rx_transfer_desc) : 8u)) ||
        iwx_dma_alloc(&sc->rx_used, IWX_RX_MQ_RING_COUNT *
                      (sc->ax210 ? (uint32_t)sizeof(struct iwx_rx_completion_desc) : 4u)) ||
        iwx_dma_alloc(&sc->rx_stat, 4096) ||
        iwx_dma_alloc(&sc->cmd_desc, IWX_TX_RING_COUNT * sizeof(struct iwx_tfh_tfd)) ||
        iwx_dma_alloc(&sc->cmd_buf, IWX_CMD_BUF_PAGES * 4096) ||
        iwx_dma_alloc(&sc->cmd_bc, sizeof(struct iwx_agn_scd_bc_tbl)) ||
        iwx_dma_alloc(&sc->tx_desc, IWX_TX_RING_COUNT * sizeof(struct iwx_tfh_tfd)) ||
        iwx_dma_alloc(&sc->tx_bc, sizeof(struct iwx_agn_scd_bc_tbl)) ||
        iwx_dma_alloc(&sc->ctxt, sc->ax210 ? sizeof(struct iwx_context_info_gen3) : sizeof(struct iwx_context_info)))
        return -1;
    if (sc->ax210 && (iwx_dma_alloc(&sc->prph_scratch, sizeof(struct iwx_prph_scratch)) ||
                      iwx_dma_alloc(&sc->prph_info, 4096)))
        return -1;
    for (unsigned i = 0; i < IWX_RX_MQ_RING_COUNT; i++)
        if (!sc->rx_buf[i] && !(sc->rx_buf[i] = pmm_alloc()))
            return -1;
    for (unsigned i = 0; i < IWX_TX_RING_COUNT; i++)
        if (!sc->tx_buf[i] && !(sc->tx_buf[i] = pmm_alloc()))
            return -1;
    return 0;
}

/* Only after the device has been reset: nothing may still own this memory. */
void iwx_free_rings(void)
{
    iwx_softc_t *sc = &g_iwx;
    iwx_dma_t *all[] = { &sc->rx_free, &sc->rx_used, &sc->rx_stat, &sc->cmd_desc, &sc->cmd_buf, &sc->cmd_bc,
                         &sc->tx_desc, &sc->tx_bc, &sc->ctxt, &sc->prph_scratch, &sc->prph_info };
    for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        iwx_dma_free(all[i]);
    for (unsigned i = 0; i < IWX_RX_MQ_RING_COUNT; i++)
        if (sc->rx_buf[i]) {
            pmm_free(sc->rx_buf[i]);
            sc->rx_buf[i] = 0;
        }
    for (unsigned i = 0; i < IWX_TX_RING_COUNT; i++)
        if (sc->tx_buf[i]) {
            pmm_free(sc->tx_buf[i]);
            sc->tx_buf[i] = 0;
        }
}

/* ---- registers ---------------------------------------------------------------------------------------------------- */
static int iwx_poll_bit(uint32_t reg, uint32_t bits, uint32_t mask, uint32_t usec)
{
    for (;;) {
        if ((iwx_read32(reg) & mask) == (bits & mask))
            return 1;
        if (usec < 10)
            return 0;
        usec -= 10;
        nic_udelay(10);
    }
}

uint32_t iwx_read_prph_unlocked(uint32_t addr)
{
    iwx_w32(IWX_HBUS_TARG_PRPH_RADDR, (addr & g_iwx.prph_mask) | (3u << 24));
    wmb();
    return iwx_read32(IWX_HBUS_TARG_PRPH_RDAT);
}

static void iwx_write_prph_unlocked(uint32_t addr, uint32_t val)
{
    iwx_w32(IWX_HBUS_TARG_PRPH_WADDR, (addr & g_iwx.prph_mask) | (3u << 24));
    wmb();
    iwx_w32(IWX_HBUS_TARG_PRPH_WDAT, val);
}

void iwx_write_umac_prph_unlocked(uint32_t addr, uint32_t val)
{
    iwx_write_prph_unlocked(addr + g_iwx.umac_prph_offset, val);
}

int iwx_nic_lock(void)
{
    if (g_iwx.nic_locks > 0) {
        g_iwx.nic_locks++;
        return 1;
    }
    iwx_setbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
    nic_udelay(2);
    if (iwx_poll_bit(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_VAL_MAC_ACCESS_EN,
                     IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY | IWX_CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP, 150000)) {
        g_iwx.nic_locks++;
        return 1;
    }
    kprintf(DEV ": device does not wake up\n");
    return 0;
}

void iwx_nic_unlock(void)
{
    if (g_iwx.nic_locks > 0 && --g_iwx.nic_locks == 0)
        iwx_clrbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
}

static int iwx_prph_bits(uint32_t addr, uint32_t set, uint32_t clear)
{
    if (!iwx_nic_lock())
        return -1;
    iwx_write_prph_unlocked(addr, (iwx_read_prph_unlocked(addr) & ~clear) | set);
    iwx_nic_unlock();
    return 0;
}

static void flip_hw_address(uint32_t a0, uint32_t a1, uint8_t *dest)
{
    dest[0] = (uint8_t)(a0 >> 24);
    dest[1] = (uint8_t)(a0 >> 16);
    dest[2] = (uint8_t)(a0 >> 8);
    dest[3] = (uint8_t)a0;
    dest[4] = (uint8_t)(a1 >> 8);
    dest[5] = (uint8_t)a1;
}

static int mac_valid(const uint8_t *a)
{
    static const uint8_t reserved[6] = { 0x02, 0xcc, 0xaa, 0xff, 0xee, 0x00 };
    static const uint8_t zero[6];
    return !(a[0] & 1) && memcmp(a, reserved, 6) && memcmp(a, zero, 6);
}

/* CSR strap registers (OEM-fused), else OTP. All zeroes when neither holds a usable address. */
void iwx_read_mac_address(uint8_t mac[6])
{
    memset(mac, 0, 6);
    if (!iwx_nic_lock())
        return;
    /* The strap registers hold an address the OEM fused; the OTP one is the fallback. */
    flip_hw_address(iwx_read32(IWX_MAC_CSR_BASE + 8), iwx_read32(IWX_MAC_CSR_BASE + 12), mac);
    if (!mac_valid(mac))
        flip_hw_address(iwx_read32(IWX_MAC_CSR_BASE + 0), iwx_read32(IWX_MAC_CSR_BASE + 4), mac);
    iwx_nic_unlock();
    if (!mac_valid(mac))
        memset(mac, 0, 6);
}

/* ---- reset and power ---------------------------------------------------------------------------------------------- */
static int iwx_set_hw_ready(void)
{
    iwx_setbits(IWX_CSR_HW_IF_CONFIG_REG, IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY);
    if (!iwx_poll_bit(IWX_CSR_HW_IF_CONFIG_REG, IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY,
                      IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY, 50))
        return 0;
    iwx_setbits(IWX_CSR_MBOX_SET_REG, IWX_CSR_MBOX_SET_REG_OS_ALIVE);
    return 1;
}

static int iwx_prepare_card_hw(void)
{
    if (iwx_set_hw_ready())
        return 0;
    iwx_setbits(IWX_CSR_DBG_LINK_PWR_MGMT_REG, IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    nic_udelay(1000);
    for (int tries = 0; tries < 3; tries++) {       /* about 0.5 s: ops must stay within 2 s */
        iwx_setbits(IWX_CSR_HW_IF_CONFIG_REG, IWX_CSR_HW_IF_CONFIG_REG_PREPARE);
        for (int t = 0; t < 150000; t += 200) {
            if (iwx_set_hw_ready())
                return 0;
            nic_udelay(200);
        }
        nic_udelay(25000);
    }
    return -1;
}

static void iwx_sw_reset(void)
{
    iwx_setbits(IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_SW_RESET);
    nic_udelay(5000);
}

static int iwx_apm_init(void)
{
    iwx_setbits(IWX_CSR_GIO_CHICKEN_BITS, IWX_CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX);
    iwx_setbits(IWX_CSR_DBG_HPET_MEM_REG, IWX_CSR_DBG_HPET_MEM_REG_VAL);
    iwx_setbits(IWX_CSR_HW_IF_CONFIG_REG, IWX_CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A);
    iwx_setbits(IWX_CSR_GIO_REG, IWX_CSR_GIO_REG_VAL_L0S_DISABLED);
    iwx_setbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
    if (!iwx_poll_bit(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY,
                      IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY, 25000)) {
        kprintf(DEV ": clock does not stabilise\n");
        return -1;
    }
    return 0;
}

static void iwx_apm_stop(void)
{
    iwx_setbits(IWX_CSR_DBG_LINK_PWR_MGMT_REG, IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    iwx_setbits(IWX_CSR_HW_IF_CONFIG_REG,
                IWX_CSR_HW_IF_CONFIG_REG_PREPARE | IWX_CSR_HW_IF_CONFIG_REG_ENABLE_PME);
    nic_udelay(1000);
    iwx_clrbits(IWX_CSR_DBG_LINK_PWR_MGMT_REG, IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    nic_udelay(5000);
    iwx_setbits(IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_STOP_MASTER);
    if (!iwx_poll_bit(IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED,
                      IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED, 100))
        kprintf(DEV ": bus master does not stop\n");
    iwx_clrbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
}

static void iwx_disable_interrupts(void)
{
    iwx_w32(IWX_CSR_INT_MASK, 0);
    iwx_w32(IWX_CSR_INT, ~0u);
    iwx_w32(IWX_CSR_FH_INT_STATUS, ~0u);
}

static void iwx_check_rfkill(void)
{
    g_iwx.rfkill = !(iwx_read32(IWX_CSR_GP_CNTRL) & IWX_CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW);
}

int iwx_start_hw(void)
{
    iwx_softc_t *sc = &g_iwx;
    iwx_disable_interrupts();
    if (iwx_prepare_card_hw())
        return -1;
    if (!sc->ax210) {
        const uint32_t hpm = iwx_read_prph_unlocked(IWX_HPM_DEBUG);
        if (hpm != 0xa5a5a5a0u && (hpm & IWX_PERSISTENCE_BIT)) {
            if (iwx_read_prph_unlocked(IWX_PREG_PRPH_WPROT_22000) & IWX_PREG_WFPM_ACCESS) {
                kprintf(DEV ": cannot clear the persistence bit\n");
                return -1;
            }
            iwx_write_prph_unlocked(IWX_HPM_DEBUG, hpm & ~IWX_PERSISTENCE_BIT);
        }
    }
    iwx_sw_reset();
    if (!sc->ax210 && sc->integrated) {                 /* force power gating, then reset again */
        iwx_setbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        nic_udelay(20);
        if (!iwx_poll_bit(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY,
                          IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY, 25000))
            return -1;
        if (iwx_prph_bits(IWX_HPM_HIPM_GEN_CFG, IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE, 0))
            return -1;
        nic_udelay(20);
        if (iwx_prph_bits(IWX_HPM_HIPM_GEN_CFG,
                          IWX_HPM_HIPM_GEN_CFG_CR_PG_EN | IWX_HPM_HIPM_GEN_CFG_CR_SLP_EN, 0))
            return -1;
        nic_udelay(20);
        if (iwx_prph_bits(IWX_HPM_HIPM_GEN_CFG, 0, IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE))
            return -1;
        iwx_sw_reset();
    }
    if (iwx_apm_init())
        return -1;
    if (iwx_nic_lock()) {                               /* keep the device in legacy (not MSI-X) cause mode */
        iwx_write_umac_prph_unlocked(IWX_UREG_CHICK, IWX_UREG_CHICK_MSI_ENABLE);
        iwx_nic_unlock();
    }
    iwx_disable_interrupts();
    iwx_check_rfkill();
    return 0;
}

static void free_fw_dma(void)
{
    iwx_softc_t *sc = &g_iwx;
    for (unsigned i = 0; i < 2 * IWX_MAX_DRAM_ENTRY; i++)
        iwx_dma_free(&sc->fw_dma[i]);
    iwx_dma_free(&sc->iml);
}

static void disable_rx_dma(void)
{
    const int ax210 = g_iwx.ax210;
    if (!iwx_nic_lock())
        return;
    if (ax210)
        iwx_write_umac_prph_unlocked(IWX_RFH_RXF_DMA_CFG_GEN3, 0);
    else
        iwx_write_prph_unlocked(IWX_RFH_RXF_DMA_CFG, 0);
    for (int i = 0; i < 1000; i++) {
        const uint32_t v = ax210 ? iwx_read_prph_unlocked(IWX_RFH_GEN_STATUS_GEN3 + g_iwx.umac_prph_offset)
                                 : iwx_read_prph_unlocked(IWX_RFH_GEN_STATUS);
        if (v & IWX_RXF_DMA_IDLE)
            break;
        nic_udelay(10);
    }
    iwx_nic_unlock();
}

void iwx_stop_device(void)
{
    iwx_softc_t *sc = &g_iwx;
    iwx_disable_interrupts();
    if (sc->running || sc->alive_seen)
        disable_rx_dma();
    iwx_clrbits(IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
    sc->nic_locks = 0;
    iwx_apm_stop();
    iwx_sw_reset();
    iwx_disable_interrupts();
    iwx_prepare_card_hw();
    sc->running = 0;
    sc->alive_seen = sc->alive_ok = 0;
    sc->tx_enabled = 0;
    /* The device is reset: its DMA memory can go. */
    free_fw_dma();
    for (unsigned i = 0; i < IWX_MAX_DRAM_ENTRY; i++) {
        iwx_dma_free(&sc->paging[i]);
        iwx_dma_free(&sc->pnvm_seg[i]);
    }
    iwx_dma_free(&sc->pnvm_dma);
    sc->pnvm_size = 0;
}

/* ---- firmware boot ------------------------------------------------------------------------------------------------ */
static int copy_section(iwx_dma_t *d, const iwx_sect_t *s, uint64_t *addr_le)
{
    if (s->len > IWX_FW_FILE_MAX || iwx_dma_alloc(d, s->len))
        return -1;
    memcpy(d->va, s->data, s->len);
    *addr_le = d->pa;
    return 0;
}

static int init_fw_sections(struct iwx_context_info_dram *dram)
{
    iwx_softc_t *sc = &g_iwx;
    const iwx_fw_t *fw = &sc->fw;
    uint32_t n = 0;
    uint64_t a;
    for (uint32_t i = 0; i < fw->lmac_cnt; i++, n++) {
        if (copy_section(&sc->fw_dma[n], &fw->sect[i], &a))
            return -1;
        dram->lmac_img[i] = a;
    }
    for (uint32_t i = 0; i < fw->umac_cnt; i++, n++) {
        if (copy_section(&sc->fw_dma[n], &fw->sect[fw->lmac_cnt + 1 + i], &a))
            return -1;
        dram->umac_img[i] = a;
    }
    for (uint32_t i = 0; i < fw->paging_cnt; i++) {
        if (copy_section(&sc->paging[i], &fw->sect[fw->lmac_cnt + fw->umac_cnt + 2 + i], &a))
            return -1;
        dram->virtual_img[i] = a;
    }
    return 0;
}

/* Boot-time latency tolerance of about 250 us; the firmware lowers it later. */
static void iwx_set_ltr(void)
{
    const uint32_t val = IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_REQ |
        ((IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC << IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE_SHIFT) &
         IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE_MASK) |
        ((250 << IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL_SHIFT) & IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL_MASK) |
        IWX_CSR_LTR_LONG_VAL_AD_SNOOP_REQ |
        ((IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC << IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE_SHIFT) &
         IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE_MASK) |
        (250 & IWX_CSR_LTR_LONG_VAL_AD_SNOOP_VAL);
    if (!g_iwx.integrated) {
        iwx_w32(IWX_CSR_LTR_LONG_VAL_AD, val);
    } else if (!g_iwx.ax210) {
        iwx_write_prph_unlocked(IWX_HPM_MAC_LTR_CSR, IWX_HPM_MAC_LRT_ENABLE_ALL);
        iwx_write_prph_unlocked(IWX_HPM_UMAC_LTR, val);
    }
}

static void write64(uint32_t reg, uint64_t v)
{
    iwx_w32(reg, (uint32_t)v);
    iwx_w32(reg + 4, (uint32_t)(v >> 32));
}

static int ctxt_info_gen2(void)
{
    iwx_softc_t *sc = &g_iwx;
    struct iwx_context_info *ci = (void *)sc->ctxt.va;
    memset(ci, 0, sizeof(*ci));
    ci->version.mac_id = (uint16_t)iwx_read32(IWX_CSR_HW_REV);
    ci->version.size = sizeof(*ci) / 4;
    ci->control.control_flags = IWX_CTXT_INFO_TFD_FORMAT_LONG |
                                (IWX_RX_QUEUE_CB_SIZE_LOG2 << IWX_CTXT_INFO_RB_CB_SIZE_POS) |
                                (IWX_CTXT_INFO_RB_SIZE_4K << IWX_CTXT_INFO_RB_SIZE_POS);
    ci->rbd_cfg.free_rbd_addr = sc->rx_free.pa;
    ci->rbd_cfg.used_rbd_addr = sc->rx_used.pa;
    ci->rbd_cfg.status_wr_ptr = sc->rx_stat.pa;
    ci->hcmd_cfg.cmd_queue_addr = sc->cmd_desc.pa;
    ci->hcmd_cfg.cmd_queue_size = IWX_TX_QUEUE_CB_SIZE_256;
    if (init_fw_sections(&ci->dram))
        return -1;
    wmb();
    write64(IWX_CSR_CTXT_INFO_BA, sc->ctxt.pa);
    if (!iwx_nic_lock())
        return -1;
    iwx_set_ltr();
    iwx_write_prph_unlocked(IWX_UREG_CPU_INIT_RUN, 1);
    iwx_nic_unlock();
    return 0;
}

static int ctxt_info_gen3(void)
{
    iwx_softc_t *sc = &g_iwx;
    struct iwx_prph_scratch *ps = (void *)sc->prph_scratch.va;
    struct iwx_context_info_gen3 *ci = (void *)sc->ctxt.va;
    if (!sc->fw.iml || !sc->fw.iml_len) {
        kprintf(DEV ": firmware file has no image loader\n");
        return -1;
    }
    if (iwx_dma_alloc(&sc->iml, sc->fw.iml_len))
        return -1;
    memset(ps, 0, sizeof(*ps));
    ps->ctrl_cfg.version.mac_id = (uint16_t)iwx_read32(IWX_CSR_HW_REV);
    ps->ctrl_cfg.version.size = sizeof(*ps) / 4;
    ps->ctrl_cfg.control.control_flags = IWX_PRPH_SCRATCH_RB_SIZE_4K | IWX_PRPH_SCRATCH_MTR_MODE |
                                         (IWX_PRPH_MTR_FORMAT_256B & IWX_PRPH_SCRATCH_MTR_FORMAT) |
                                         (sc->imr ? IWX_PRPH_SCRATCH_IMR_DEBUG_EN : 0);
    ps->ctrl_cfg.rbd_cfg.free_rbd_addr = sc->rx_free.pa;
    if (init_fw_sections(&ps->dram))
        return -1;

    memset(ci, 0, sizeof(*ci));
    ci->prph_info_base_addr = sc->prph_info.pa;
    ci->prph_scratch_base_addr = sc->prph_scratch.pa;
    ci->prph_scratch_size = sizeof(*ps);
    ci->cr_head_idx_arr_base_addr = sc->rx_stat.pa;
    ci->tr_tail_idx_arr_base_addr = sc->prph_info.pa + 2048;
    ci->cr_tail_idx_arr_base_addr = sc->prph_info.pa + 3072;
    ci->mtr_base_addr = sc->cmd_desc.pa;
    ci->mcr_base_addr = sc->rx_used.pa;
    ci->mtr_size = IWX_TX_QUEUE_CB_SIZE_256;
    ci->mcr_size = IWX_RX_QUEUE_CB_SIZE_LOG2;
    memcpy(sc->iml.va, sc->fw.iml, sc->fw.iml_len);
    wmb();

    write64(IWX_CSR_CTXT_INFO_ADDR, sc->ctxt.pa);
    write64(IWX_CSR_IML_DATA_ADDR, sc->iml.pa);
    iwx_w32(IWX_CSR_IML_SIZE_ADDR, sc->fw.iml_len);
    iwx_setbits(IWX_CSR_CTXT_INFO_BOOT_CTRL, IWX_CSR_AUTO_FUNC_BOOT_ENA);
    if (!iwx_nic_lock())
        return -1;
    iwx_set_ltr();
    iwx_write_umac_prph_unlocked(IWX_UREG_CPU_INIT_RUN, 1);
    iwx_nic_unlock();
    return 0;
}

/* 22000 only: program MAC step/dash and the radio type the firmware was built for. */
static void iwx_nic_config(void)
{
    const uint32_t phy = g_iwx.fw.phy_config;
    uint32_t v, set = 0;
    set |= IWX_CSR_HW_REV_STEP(g_iwx.hw_rev) << IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_STEP;
    set |= IWX_CSR_HW_REV_DASH(g_iwx.hw_rev) << IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_DASH;
    set |= ((phy & IWX_FW_PHY_CFG_RADIO_TYPE) >> IWX_FW_PHY_CFG_RADIO_TYPE_POS) << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_TYPE;
    set |= ((phy & IWX_FW_PHY_CFG_RADIO_STEP) >> IWX_FW_PHY_CFG_RADIO_STEP_POS) << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_STEP;
    set |= ((phy & IWX_FW_PHY_CFG_RADIO_DASH) >> IWX_FW_PHY_CFG_RADIO_DASH_POS) << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_DASH;
    v = iwx_read32(IWX_CSR_HW_IF_CONFIG_REG);
    v &= ~(IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH | IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP |
           IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP | IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH |
           IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE | IWX_CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI |
           IWX_CSR_HW_IF_CONFIG_REG_BIT_MAC_SI);
    iwx_w32(IWX_CSR_HW_IF_CONFIG_REG, v | set);
}

static void reset_ring_state(void)
{
    iwx_softc_t *sc = &g_iwx;
    sc->rx_cur = 0;
    sc->cmd_cur = sc->cmd_cur_hw = 0;
    sc->cmd_waiting = sc->cmd_done = sc->cmd_failed = 0;
    sc->alive_seen = sc->alive_ok = sc->init_complete = sc->pnvm_complete = 0;
    memset(sc->sku_id, 0, sizeof(sc->sku_id));
    memset(sc->rx_stat.va, 0, 4096);
    memset(sc->cmd_desc.va, 0, IWX_TX_RING_COUNT * sizeof(struct iwx_tfh_tfd));
    memset(sc->cmd_bc.va, 0, sizeof(struct iwx_agn_scd_bc_tbl));
    for (unsigned i = 0; i < IWX_RX_MQ_RING_COUNT; i++)
        memset((void *)p2v(sc->rx_buf[i]), 0, 16);
    iwx_tx_queue_reset();
    sc->fw_dead = 0;
}

/* Firmware has configured the receive hardware: hand it every buffer. */
static void post_rx_buffers(void)
{
    iwx_softc_t *sc = &g_iwx;
    for (unsigned i = 0; i < IWX_RX_MQ_RING_COUNT; i++) {
        if (sc->ax210) {
            struct iwx_rx_transfer_desc *d = (struct iwx_rx_transfer_desc *)sc->rx_free.va + i;
            d->rbid = (uint16_t)i;
            d->addr = sc->rx_buf[i];
        } else {
            ((uint64_t *)sc->rx_free.va)[i] = sc->rx_buf[i] | i;    /* page aligned: the low 12 bits carry the id */
        }
    }
    wmb();
    iwx_w32(IWX_RFH_Q0_FRBDCB_WIDX_TRG, 8);
}

/* PNVM (regulatory data per SKU) from the ucode file or from the .pnvm file; absent data is not an error. */
static void load_pnvm(void)
{
    static iwx_pnvm_t pnvm;
    iwx_softc_t *sc = &g_iwx;
    struct iwx_prph_scratch *ps = (void *)sc->prph_scratch.va;
    const uint16_t mac_type = (uint16_t)IWX_CSR_HW_REV_TYPE(sc->hw_rev);
    const uint16_t rf_type = (uint16_t)IWX_CSR_HW_RFID_TYPE(sc->hw_rf_id);
    int err;
    if (sc->fw.pnvm)
        err = iwx_pnvm_parse(sc->fw.pnvm, sc->fw.pnvm_len, sc->sku_id, mac_type, rf_type, &pnvm);
    else if (sc->pnvm_file)
        err = iwx_pnvm_parse(sc->pnvm_file, sc->pnvm_file_len, sc->sku_id, mac_type, rf_type, &pnvm);
    else
        return;
    if (err) {
        kprintf(DEV ": no PNVM data for this device (%d)\n", err);
        return;
    }
    if (iwx_fw_bit(sc->fw.enabled_capa, IWX_NUM_UCODE_TLV_CAPA, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG)) {
        if (iwx_dma_alloc(&sc->pnvm_dma, sizeof(struct iwx_pnvm_info_dram)))
            return;
        struct iwx_pnvm_info_dram *info = (void *)sc->pnvm_dma.va;
        uint32_t total = 0;
        for (uint32_t i = 0; i < pnvm.n; i++) {
            if (iwx_dma_alloc(&sc->pnvm_seg[i], pnvm.len[i]))
                return;
            memcpy(sc->pnvm_seg[i].va, pnvm.data[i], pnvm.len[i]);
            info->pnvm_img[i] = sc->pnvm_seg[i].pa;
            total += pnvm.len[i];
        }
        sc->pnvm_size = total;
    } else {
        if (iwx_dma_alloc(&sc->pnvm_dma, pnvm.total))
            return;
        uint32_t at = 0;
        for (uint32_t i = 0; i < pnvm.n; i++) {
            memcpy(sc->pnvm_dma.va + at, pnvm.data[i], pnvm.len[i]);
            at += pnvm.len[i];
        }
        sc->pnvm_size = at;
    }
    ps->ctrl_cfg.pnvm_cfg.pnvm_base_addr = sc->pnvm_dma.pa;
    ps->ctrl_cfg.pnvm_cfg.pnvm_size = sc->pnvm_size;
    wmb();
}

int iwx_boot_firmware(void)
{
    iwx_softc_t *sc = &g_iwx;
    reset_ring_state();
    iwx_w32(IWX_CSR_INT, ~0u);
    iwx_disable_interrupts();
    iwx_w32(IWX_CSR_UCODE_DRV_GP1_CLR, IWX_CSR_UCODE_SW_BIT_RFKILL);
    iwx_w32(IWX_CSR_UCODE_DRV_GP1_CLR, IWX_CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED);
    iwx_w32(IWX_CSR_INT, ~0u);
    if (iwx_apm_init())
        return -1;
    if (!sc->ax210)
        iwx_nic_config();
    iwx_w8(IWX_CSR_INT_COALESCING, IWX_HOST_INT_TIMEOUT_DEF);
    iwx_setbits(IWX_CSR_MAC_SHADOW_REG_CTRL, 0x800fffff);
    if (sc->ax210 ? ctxt_info_gen3() : ctxt_info_gen2())
        return -1;
    const int alive = !iwx_wait_flag(&sc->alive_seen, 1000) && sc->alive_ok;
    free_fw_dma();                                      /* boot images are consumed by now; paging stays */
    if (!alive) {
        kprintf(DEV ": firmware did not come alive (seen %d, status ok %d, fw error %d)\n", sc->alive_seen,
                sc->alive_ok, sc->fw_dead);
        return -1;
    }
    if (sc->ax210 && (sc->sku_id[0] || sc->sku_id[1] || sc->sku_id[2])) {
        load_pnvm();
        if (!iwx_nic_lock())
            return -1;
        iwx_write_umac_prph_unlocked(IWX_UREG_DOORBELL_TO_ISR6, IWX_UREG_DOORBELL_TO_ISR6_PNVM);
        const int r = iwx_wait_flag(&sc->pnvm_complete, 1000);
        iwx_nic_unlock();
        if (r) {
            kprintf(DEV ": no PNVM completion from firmware\n");
            return -1;
        }
    }
    return 0;
}

/* ---- receive ------------------------------------------------------------------------------------------------------ */
static void rx_buffer(uint8_t *buf)
{
    iwx_softc_t *sc = &g_iwx;
    uint32_t off = 0;
    while (off + 8 <= IWX_RBUF_PAGE) {
        const struct iwx_rx_packet *pkt = (const void *)(buf + off);
        const uint32_t lnf = pkt->len_n_flags;
        const uint8_t cmd = pkt->hdr.code, group = pkt->hdr.flags, idx = pkt->hdr.idx, qid = pkt->hdr.qid;
        if (lnf == IWX_FH_RSCSR_FRAME_INVALID || (!(qid & 0x7f) && !idx && !cmd && !group))
            break;
        const uint32_t len = 4 + (lnf & IWX_FH_RSCSR_FRAME_SIZE_MSK);
        if (len < 8 || len > IWX_RBUF_PAGE - off)
            break;
        uint32_t code = IWX_WIDE_ID(group, cmd);
        if (group == IWX_LONG_GROUP)
            code = cmd;                                 /* group 0 commands travel as LONG_GROUP */
        iwx_on_packet(code, buf + off + 8, len - 8, qid);
        /* A packet without 0x80 in qid answers the command at this index of the command queue. */
        if (!(qid & 0x80) && qid == IWX_DQA_CMD_QUEUE && sc->cmd_waiting && idx == sc->cmd_wait_idx) {
            sc->cmd_failed = (group & IWX_CMD_FAILED_MSK) != 0;
            sc->resp_len = len - 8 > IWX_RESP_MAX ? IWX_RESP_MAX : len - 8;
            memcpy(sc->resp, buf + off + 8, sc->resp_len);
            sc->cmd_done = 1;
            sc->cmd_waiting = 0;
        }
        off += (len + IWX_FH_RSCSR_FRAME_ALIGN - 1) & ~(uint32_t)(IWX_FH_RSCSR_FRAME_ALIGN - 1);
        if (sc->ax210)
            break;                                      /* one packet per buffer */
    }
    memset(buf, 0, 16);                                 /* a reused buffer must not look like the old packet */
}

void iwx_hw_poll(void)
{
    iwx_softc_t *sc = &g_iwx;
    if (!sc->bar || !sc->rx_stat.va || sc->fw_dead)
        return;
    const uint32_t cause = iwx_read32(IWX_CSR_INT);
    if (cause == 0xffffffffu || (cause & 0xfffffff0u) == 0xa5a5a5a0u) {
        sc->fw_dead = 1;                                /* the function is gone */
        return;
    }
    if (cause) {
        iwx_w32(IWX_CSR_INT, cause);
        iwx_w32(IWX_CSR_FH_INT_STATUS, iwx_read32(IWX_CSR_FH_INT_STATUS));
        if (cause & IWX_CSR_INT_BIT_ALIVE)
            post_rx_buffers();
        if (cause & (IWX_CSR_INT_BIT_SW_ERR | IWX_CSR_INT_BIT_HW_ERR)) {
            kprintf(DEV ": %s error reported by the device (causes %x)\n",
                    cause & IWX_CSR_INT_BIT_SW_ERR ? "firmware" : "hardware", cause);
            sc->fw_dead = 1;
        }
        if (cause & IWX_CSR_INT_BIT_RF_KILL)
            iwx_check_rfkill();
    }
    /* The index is written by the device: masked to the ring size before use. */
    const uint32_t hw = (*(volatile uint16_t *)sc->rx_stat.va & 0xfff) & (IWX_RX_MQ_RING_COUNT - 1);
    if (sc->rx_cur == hw)
        return;
    rmb();
    while (sc->rx_cur != hw) {
        if (!sc->cmd_waiting && iwx_rx_queue_full())
            break;                                      /* left in the ring until the frames are delivered */
        rx_buffer((uint8_t *)p2v(sc->rx_buf[sc->rx_cur]));
        sc->rx_cur = (sc->rx_cur + 1) % IWX_RX_MQ_RING_COUNT;
    }
    wmb();
    const uint32_t widx = (sc->rx_cur + IWX_RX_MQ_RING_COUNT - 1) % IWX_RX_MQ_RING_COUNT;
    iwx_w32(IWX_RFH_Q0_FRBDCB_WIDX_TRG, widx & ~7u);    /* the hardware wants multiples of 8 */
}

/* Polls until *flag is set. -1 on timeout or firmware error. */
int iwx_wait_flag(const int *flag, uint32_t ms)
{
    for (uint32_t i = 0; i < ms * 100; i++) {
        iwx_hw_poll();
        if (*(volatile const int *)flag)
            return 0;
        if (g_iwx.fw_dead)
            return -1;
        nic_udelay(10);
    }
    return -1;
}

/* ---- command queue ------------------------------------------------------------------------------------------------ */
/* Every command is synchronous, so one DMA buffer serves them all. */
static int send_cmd(uint32_t code, const void *data, uint32_t len)
{
    iwx_softc_t *sc = &g_iwx;
    const uint32_t hdrlen = sizeof(struct iwx_cmd_header_wide);
    if (sc->fw_dead || len > IWX_CMD_BUF_PAGES * 4096 - hdrlen)
        return -1;
    const uint8_t group = iwx_cmd_groupid(code) ? iwx_cmd_groupid(code) : IWX_LONG_GROUP;
    const uint32_t idx = sc->cmd_cur, total = hdrlen + len;
    struct iwx_cmd_header_wide *h = (void *)sc->cmd_buf.va;
    memset(h, 0, hdrlen);
    h->opcode = iwx_cmd_opcode(code);
    h->group_id = group;
    h->idx = (uint8_t)idx;
    h->qid = IWX_DQA_CMD_QUEUE;
    h->length = (uint16_t)len;
    h->version = iwx_cmd_version(code);
    memcpy(sc->cmd_buf.va + hdrlen, data, len);

    struct iwx_tfh_tfd *desc = (struct iwx_tfh_tfd *)sc->cmd_desc.va + idx;
    memset(desc, 0, sizeof(*desc));
    const uint32_t first = total < IWX_FIRST_TB_SIZE ? total : IWX_FIRST_TB_SIZE;
    desc->tbs[0].tb_len = (uint16_t)first;
    desc->tbs[0].addr = sc->cmd_buf.pa;
    desc->num_tbs = 1;
    if (total > first) {
        desc->tbs[1].tb_len = (uint16_t)(total - first);
        desc->tbs[1].addr = sc->cmd_buf.pa + first;
        desc->num_tbs = 2;
    }
    sc->cmd_wait_idx = idx;
    sc->cmd_done = sc->cmd_failed = 0;
    sc->cmd_waiting = 1;
    wmb();
    sc->cmd_cur = (sc->cmd_cur + 1) % IWX_TX_RING_COUNT;
    sc->cmd_cur_hw = (sc->cmd_cur_hw + 1) % sc->max_tfd;
    iwx_w32(IWX_HBUS_TARG_WRPTR, (IWX_DQA_CMD_QUEUE << 16) | sc->cmd_cur_hw);
    const int r = iwx_wait_flag(&sc->cmd_done, 1000);
    sc->cmd_waiting = 0;
    if (r) {
        kprintf(DEV ": command %x not answered\n", code);
        sc->fw_dead = 1;                                /* the buffer may still be read: only a reset is safe */
        return -1;
    }
    if (sc->cmd_failed) {
        kprintf(DEV ": command %x rejected\n", code);
        return -1;
    }
    return 0;
}

int iwx_cmd(uint32_t id, const void *data, uint32_t len) { return send_cmd(id, data, len); }
int iwx_cmd_resp(uint32_t id, const void *data, uint32_t len) { return send_cmd(id, data, len); }

int iwx_cmd_status(uint32_t id, const void *data, uint32_t len, uint32_t *status)
{
    if (send_cmd(id, data, len) || g_iwx.resp_len != sizeof(struct iwx_cmd_response))
        return -1;
    *status = ((const struct iwx_cmd_response *)(const void *)g_iwx.resp)->status;
    return 0;
}

/* ---- transmit queue ----------------------------------------------------------------------------------------------- */
void iwx_tx_queue_reset(void)
{
    iwx_softc_t *sc = &g_iwx;
    sc->tx_cur = sc->tx_cur_hw = sc->tx_tail = sc->tx_tail_hw = sc->tx_queued = 0;
    sc->tx_enabled = 0;
    memset(sc->tx_desc.va, 0, IWX_TX_RING_COUNT * sizeof(struct iwx_tfh_tfd));
    memset(sc->tx_bc.va, 0, sizeof(struct iwx_agn_scd_bc_tbl));
}

static void update_bc(uint32_t idx, uint16_t bytes, uint32_t num_tbs)
{
    iwx_softc_t *sc = &g_iwx;
    const uint32_t filled = (uint32_t)offsetof(struct iwx_tfh_tfd, tbs) + num_tbs * sizeof(struct iwx_tfh_tb);
    const uint32_t chunks = (filled + 63) / 64 - 1;
    if (sc->ax210)
        ((struct iwx_gen3_bc_tbl_entry *)sc->tx_bc.va)[idx].tfd_offset = (uint16_t)(bytes | (chunks << 14));
    else
        ((struct iwx_agn_scd_bc_tbl *)sc->tx_bc.va)->tfd_offset[idx] = (uint16_t)(((bytes + 3) / 4) | (chunks << 12));
}

/* txcmd: struct iwx_tx_cmd_gen2/gen3 followed by the 802.11 header (txcmd_len covers both). */
int iwx_tx_frame(const void *txcmd, uint32_t txcmd_len, uint32_t pad,
                 const uint8_t *payload, uint32_t payload_len, uint16_t totlen)
{
    iwx_softc_t *sc = &g_iwx;
    const uint32_t head = sizeof(struct iwx_cmd_header) + txcmd_len + pad;
    if (sc->fw_dead || !sc->tx_enabled || sc->tx_queued >= IWX_TX_RING_HIMARK || head > IWX_TX_PAYLOAD_OFF ||
        head <= IWX_FIRST_TB_SIZE || payload_len > IWX_RBUF_PAGE - IWX_TX_PAYLOAD_OFF)
        return -1;
    const uint32_t idx = sc->tx_cur;
    uint8_t *buf = (uint8_t *)p2v(sc->tx_buf[idx]);
    struct iwx_cmd_header *h = (void *)buf;
    memset(buf, 0, IWX_TX_PAYLOAD_OFF);
    h->code = IWX_TX_CMD;
    h->flags = 0;
    h->idx = (uint8_t)idx;
    h->qid = IWX_MGMT_QUEUE;
    memcpy(buf + sizeof(*h), txcmd, txcmd_len);
    memcpy(buf + IWX_TX_PAYLOAD_OFF, payload, payload_len);

    struct iwx_tfh_tfd *desc = (struct iwx_tfh_tfd *)sc->tx_desc.va + idx;
    memset(desc, 0, sizeof(*desc));
    desc->tbs[0].tb_len = IWX_FIRST_TB_SIZE;
    desc->tbs[0].addr = sc->tx_buf[idx];
    desc->tbs[1].tb_len = (uint16_t)(head - IWX_FIRST_TB_SIZE);
    desc->tbs[1].addr = sc->tx_buf[idx] + IWX_FIRST_TB_SIZE;
    uint32_t ntbs = 2;
    if (payload_len) {
        desc->tbs[2].tb_len = (uint16_t)payload_len;
        desc->tbs[2].addr = sc->tx_buf[idx] + IWX_TX_PAYLOAD_OFF;
        ntbs = 3;
    }
    desc->num_tbs = (uint16_t)ntbs;
    update_bc(idx, totlen, ntbs);
    wmb();
    sc->tx_cur = (sc->tx_cur + 1) % IWX_TX_RING_COUNT;
    sc->tx_cur_hw = (sc->tx_cur_hw + 1) % sc->max_tfd;
    sc->tx_queued++;
    iwx_w32(IWX_HBUS_TARG_WRPTR, (IWX_MGMT_QUEUE << 16) | sc->tx_cur_hw);
    return 0;
}

/* The firmware has finished with every slot before write index `ssn`. */
void iwx_tx_done(uint32_t ssn)
{
    iwx_softc_t *sc = &g_iwx;
    if (ssn >= sc->max_tfd)
        return;
    while (sc->tx_queued && sc->tx_tail_hw != ssn) {
        sc->tx_tail = (sc->tx_tail + 1) % IWX_TX_RING_COUNT;
        sc->tx_tail_hw = (sc->tx_tail_hw + 1) % sc->max_tfd;
        sc->tx_queued--;
    }
}
#endif
