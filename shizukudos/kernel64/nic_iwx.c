/*	$OpenBSD: if_iwx.c,v 1.230 2026/09/19 19:36:42 stsp Exp $	*/

/*
 * ShizukuOS Kernel64 Intel Wi-Fi 6 driver (wlan_ops_iwx): AX200, AX201 (22000 family, gen2 context info), AX210,
 * AX211 and the Meteor Lake CNVi 8086:7e40 (AX210 family, gen3). nic_iwx.c, nic_iwx_hw.c, nic_iwx_parse.c,
 * nic_iwx*.h are derived from OpenBSD's iwx(4): sys/dev/pci/if_iwx.c v1.230, if_iwxreg.h v1.75 and if_iwxvar.h
 * v1.50 (fetched from github.com/openbsd/src, branch master, 2026-12-30). The notices of if_iwx.c follow; those of
 * if_iwxreg.h are kept in nic_iwx_reg.h.
 *
 * Station mode, legacy rates, CCMP in hardware, one transmit queue. Not done: HT/VHT/HE, aggregation, 6 GHz,
 * power saving, rfkill events, Wi-Fi 7 (BZ) devices. This code has NEVER RUN ON HARDWARE: there is no emulation
 * of these devices; only the parsers are tested on the host (shizukudos/tests/test_nic_iwx.c,
 * run by shizukudos/tests/run_nic_iwx_host.py).
 */

/*
 * Copyright (c) 2014, 2016 genua gmbh <info@genua.de>
 *   Author: Stefan Sperling <stsp@openbsd.org>
 * Copyright (c) 2014 Fixup Software Ltd.
 * Copyright (c) 2017, 2019, 2020 Stefan Sperling <stsp@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*-
 * Based on BSD-licensed source modules in the Linux iwlwifi driver,
 * which were used as the reference documentation for this implementation.
 *
 ******************************************************************************
 *
 * This file is provided under a dual BSD/GPLv2 license.  When using or
 * redistributing this file, you may do so under either license.
 *
 * GPL LICENSE SUMMARY
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * BSD LICENSE
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *  * Neither the name Intel Corporation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 *****************************************************************************
 */

/*-
 * Copyright (c) 2007-2010 Damien Bergamini <damien.bergamini@free.fr>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "wlan.h"

#ifndef SHZ_STANDALONE
/* Only the standalone profile has devices; wlan_core.c still links against the symbol. */
static int iwx_none(const pci_dev_t *d) { (void)d; return 0; }
const wlan_ops_t wlan_ops_iwx = { .name = "iwx", .match = iwx_none };
#else
#include "nic_iwx.h"
#include "fs.h"
#include "sfs_mount.h"
#include "nic_ids.h"

#define DEV "K64 iwx"
#define RXQ_SLOTS 64u
#define JOIN_MISSED_BEACONS 30u

iwx_softc_t *g_iwx_state;

enum { FL_PHY = 1, FL_MAC = 2, FL_BINDING = 4, FL_STA = 8, FL_QUEUE = 16 };

typedef struct {
    wlan_rx_info_t info;
    uint32_t len;
    uint8_t frame[SHZ_WLAN_FRAME_MAX];
} rxq_slot_t;

static struct {
    int probed, radio, dirty;           /* dirty: firmware contexts are unknown, restart before the next use */
    uint8_t mac[6];
    char fw_name[48], pnvm_name[48];    /* file names below \SHZ\FIRMWARE\ */
    char fw_older[48];                  /* accepted when fw_name is absent, "" when there is none */
    uint8_t *fw_file;
    uint32_t fw_file_len;
    unsigned failures;                  /* consecutive failed restarts */

    /* NVM */
    int band24, band5, lar;
    uint8_t tx_ant, rx_ant;
    uint32_t channels[51];              /* NVM/regulatory flags, index as in nvm_channel_list */

    /* BSS */
    unsigned flags;                     /* FL_* firmware objects that exist */
    int joined, associated, qos, mfp, te_active, tlc;
    shz_wlan_join bss;
    uint8_t channel;
    uint16_t aid, capability;
    uint64_t beacon_tsf;
    uint32_t beacon_gp2;
    int8_t rssi;
    int key_pairwise, key_group, key_igtk;      /* installed key index, -1 none */

    /* events for poll() */
    int scanning, scan_done_pending, scan_status, link_lost_pending;
    uint64_t scan_started;
    rxq_slot_t *rxq;
    uint32_t rxq_head, rxq_tail;
    int delivering;
} w;

static const uint8_t nvm_channel_list[51] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
    140, 144, 149, 153, 157, 161, 165, 169, 173, 177, 181
};

static uint16_t channel_freq(unsigned ch)
{
    return (uint16_t)(ch == 14 ? 2484 : ch < 14 ? 2407 + 5 * ch : 5000 + 5 * ch);
}

static void str_add(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(dst);
    while (*src && n + 1 < cap)
        dst[n++] = *src++;
    dst[n] = 0;
}

/* ---- which firmware belongs to this adapter (if_iwx.c iwx_attach and iwx_find_device_cfg) ------------------------- */
enum { IWX_ID_AX210 = 1, IWX_ID_INTEGRATED = 2, IWX_ID_UHB = 4, IWX_ID_IMR = 8, IWX_ID_LOWLAT = 16 };
typedef struct {
    uint16_t device;
    uint8_t flags, ltr_delay;           /* IWX_SOC_FLAGS_LTR_APPLY_DELAY_* */
    uint16_t xtal_latency;
} iwx_id_t;

#define SO_DISCRETE IWX_ID_AX210 | IWX_ID_UHB, IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE, 0
#define SO_CNVI IWX_ID_AX210 | IWX_ID_INTEGRATED | IWX_ID_IMR | IWX_ID_LOWLAT, IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500, 12000
#define QU_1820 IWX_ID_INTEGRATED, IWX_SOC_FLAGS_LTR_APPLY_DELAY_1820, 1820
static const iwx_id_t iwx_ids[] = {
    { 0x2723, 0, IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE, 0 },                       /* AX200 */
    { 0x02f0, IWX_ID_INTEGRATED, IWX_SOC_FLAGS_LTR_APPLY_DELAY_200, 500 },      /* AX201 ... */
    { 0x06f0, IWX_ID_INTEGRATED, IWX_SOC_FLAGS_LTR_APPLY_DELAY_200, 500 },
    { 0xa0f0, IWX_ID_INTEGRATED, IWX_SOC_FLAGS_LTR_APPLY_DELAY_200, 500 },
    { 0x34f0, QU_1820 }, { 0x3df0, QU_1820 }, { 0x4df0, QU_1820 },
    { 0x43f0, IWX_ID_INTEGRATED | IWX_ID_LOWLAT, IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500, 12000 },
    { 0x2725, SO_DISCRETE }, { 0x2726, SO_DISCRETE }, { 0x51f0, SO_DISCRETE },  /* AX210, AX211 */
    { 0x54f0, SO_DISCRETE }, { 0x7af0, SO_DISCRETE }, { 0x7f70, SO_DISCRETE },
    { 0x7a70, SO_CNVI }, { 0x51f1, SO_CNVI },
    { 0x7e40, IWX_ID_AX210 | IWX_ID_INTEGRATED | IWX_ID_UHB, IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE, 0 },  /* Meteor Lake */
};

#define IWX_ONE(id) +1
_Static_assert(sizeof(iwx_ids) / sizeof(iwx_ids[0]) == 0 NIC_IWX_ID_LIST(IWX_ONE), "one entry per id of nic_ids.h");

static const iwx_id_t *id_find(const pci_dev_t *d)
{
    if (!nic_is_iwx(d->vendor, d->device))
        return 0;
    for (unsigned i = 0; i < sizeof(iwx_ids) / sizeof(iwx_ids[0]); i++)
        if (iwx_ids[i].device == d->device)
            return &iwx_ids[i];
    return 0;
}

/* Sets w.fw_name and w.pnvm_name from the PCI ids and the MAC/RF types the device reports. 0 when unsupported. */
static int choose_firmware(uint16_t device, uint16_t subdevice)
{
    iwx_softc_t *sc = &g_iwx;
    const uint32_t mac_type = IWX_CSR_HW_REV_TYPE(sc->hw_rev), rf = IWX_CSR_HW_RFID_TYPE(sc->hw_rf_id);
    const uint32_t step = IWX_CSR_HW_REV_STEP(sc->hw_rev << 2);
    const int cdb = IWX_CSR_HW_RFID_IS_CDB(sc->hw_rf_id);
    const int jf = rf == IWX_CFG_RF_TYPE_JF1 || rf == IWX_CFG_RF_TYPE_JF2;
    const int hr = rf == IWX_CFG_RF_TYPE_HR1 || rf == IWX_CFG_RF_TYPE_HR2;
    const char *fw = 0, *pnvm = 0;

    /* Defaults by device id. */
    if (device == 0x2723) {
        fw = "cc-a0-77";
    } else if (device == 0x02f0 || device == 0x06f0) {
        if (sc->hw_rev != IWX_CSR_HW_REV_TYPE_QUZ)
            return 0;
        fw = "QuZ-a0-hr-b0-77";
    } else if (!sc->ax210) {
        fw = sc->hw_rev == IWX_CSR_HW_REV_TYPE_QU_C0 ? "Qu-c0-hr-b0-77" :
             sc->hw_rev == IWX_CSR_HW_REV_TYPE_QUZ ? "QuZ-a0-hr-b0-77" : "Qu-b0-hr-b0-77";
        if (device == 0xa0f0 && sc->hw_rev == IWX_CSR_HW_REV_TYPE_QUZ && jf)
            fw = "QuZ-a0-jf-b0-77";
    } else if (device == 0x7e40) {
        fw = "ma-b0-gf-a0-89";
        pnvm = "ma-b0-gf-a0.pnvm";
    } else {
        fw = "so-a0-gf-a0-77";
        pnvm = "so-a0-gf-a0.pnvm";
    }

    /* AX210 discrete cards and the Killer variants, by subsystem id. */
    if (device == 0x2725 && subdevice != 0x0090) {
        static const uint16_t ty[] = { 0x0020, 0x2020, 0x0024, 0x0310, 0x0510, 0x0a10, 0xe020, 0xe024, 0x4020,
                                       0x6020, 0x6024, 0x1673, 0x1674 };
        for (unsigned i = 0; i < sizeof(ty) / sizeof(ty[0]); i++)
            if (ty[i] == subdevice) {
                fw = "ty-a0-gf-a0-77";
                pnvm = "ty-a0-gf-a0.pnvm";
                sc->uhb = 0;
            }
    }

    /* The MAC and RF type, when known, take precedence. */
    if (!sc->ax210) {
        if (mac_type == IWX_CFG_MAC_TYPE_QU && jf && step == IWX_SILICON_C_STEP)
            fw = "Qu-c0-jf-b0-77";
        else if (mac_type == IWX_CFG_MAC_TYPE_QUZ && jf)
            fw = "QuZ-a0-jf-b0-77";
        else if (mac_type == IWX_CFG_MAC_TYPE_QU && hr && step == IWX_SILICON_B_STEP)
            fw = "Qu-b0-hr-b0-77";
        else if (mac_type == IWX_CFG_MAC_TYPE_QU && hr && step == IWX_SILICON_C_STEP)
            fw = "Qu-c0-hr-b0-77";
        else if (mac_type == IWX_CFG_MAC_TYPE_QUZ && hr)
            fw = "QuZ-a0-hr-b0-77";
        sc->siso_diversity = mac_type == IWX_CFG_MAC_TYPE_QU && rf == IWX_CFG_RF_TYPE_HR1;
    } else if (mac_type == IWX_CFG_MAC_TYPE_SO || mac_type == IWX_CFG_MAC_TYPE_SOF) {
        if (jf) {
            fw = "so-a0-jf-b0-77";
            pnvm = 0;
            sc->uhb = 0;
        } else if (hr) {
            fw = "so-a0-hr-b0-77";
            pnvm = 0;
            sc->uhb = 0;
        } else if (rf == IWX_CFG_RF_TYPE_GF) {
            fw = cdb ? "so-a0-gf4-a0-77" : "so-a0-gf-a0-77";
            pnvm = cdb ? "so-a0-gf4-a0.pnvm" : "so-a0-gf-a0.pnvm";
            sc->uhb = 1;
            if (cdb) {
                sc->xtal_latency = 12000;
                sc->low_latency_xtal = 1;
            }
        }
    } else if (mac_type == IWX_CFG_MAC_TYPE_MA) {
        sc->uhb = 0;
        if (rf == IWX_CFG_RF_TYPE_HR2) {
            fw = "ma-b0-hr-b0-89";
            pnvm = 0;
        } else if (rf == IWX_CFG_RF_TYPE_GF) {
            fw = cdb ? "ma-b0-gf4-a0-89" : "ma-b0-gf-a0-89";
            pnvm = cdb ? "ma-b0-gf4-a0.pnvm" : "ma-b0-gf-a0.pnvm";
        } else if (rf == IWX_CFG_RF_TYPE_FM) {
            return 0;                                   /* Wi-Fi 7 radio */
        }
    }

    w.fw_name[0] = w.pnvm_name[0] = 0;
    str_add(w.fw_name, sizeof(w.fw_name), "iwlwifi-");
    str_add(w.fw_name, sizeof(w.fw_name), fw);
    str_add(w.fw_name, sizeof(w.fw_name), ".ucode");
    if (pnvm) {
        str_add(w.pnvm_name, sizeof(w.pnvm_name), "iwlwifi-");
        str_add(w.pnvm_name, sizeof(w.pnvm_name), pnvm);
    }
    /* OpenBSD ships version 77 of these images, linux-firmware only 72 (and newer ones without the older
     * station commands this driver sends to these MACs): accept 72 too. */
    static const char *const without_77[] = { "so-a0-gf-a0-77", "so-a0-gf4-a0-77", "so-a0-hr-b0-77",
                                              "ty-a0-gf-a0-77" };
    w.fw_older[0] = 0;
    for (unsigned i = 0; i < sizeof(without_77) / sizeof(without_77[0]); i++)
        if (strlen(fw) == strlen(without_77[i]) && !memcmp(fw, without_77[i], strlen(fw))) {
            str_add(w.fw_older, sizeof(w.fw_older), w.fw_name);
            char *v = w.fw_older + strlen(w.fw_older) - strlen("77.ucode");
            v[1] = '2';
        }
    return 1;
}

/* ---- firmware files on the system volume -------------------------------------------------------------------------- */
static int read_file_on(char letter, const char *name, uint32_t max, uint8_t **out, uint32_t *out_len)
{
    char path[96] = "X:\\SHZ\\FIRMWARE\\";
    path[0] = letter;
    str_add(path, sizeof(path), name);
    int r = -1;
    sfsk_mechanism_begin();                             /* a fixed path read by the kernel, not by the caller */
    fsnode_t *n = fs_lookup(path);
    if (n && !n->is_dir && n->size && n->size <= max) {
        const uint32_t size = (uint32_t)n->size;
        uint8_t *buf = kmalloc_large(size);
        uint64_t done = 0;
        if (buf && !fs_read(n, 0, buf, size, &done) && done == size) {
            *out = buf;
            *out_len = size;
            r = 0;
        } else if (buf) {
            kfree_large(buf);
        }
    }
    sfsk_mechanism_end();
    return r;
}

static int read_firmware_file(const char *name, uint32_t max, uint8_t **out, uint32_t *out_len)
{
    int writable = 0;
    const char sys = sfsk_system_volume(&writable);
    if (sys && !read_file_on(sys, name, max, out, out_len))
        return 0;
    for (char c = 'C'; c <= 'Z'; c++)
        if (c != sys && !read_file_on(c, name, max, out, out_len))
            return 0;
    return -1;
}

static int load_files(void)
{
    iwx_softc_t *sc = &g_iwx;
    char msg[64] = "missing \\SHZ\\FIRMWARE\\";
    const char *name = w.fw_name;
    if (!w.fw_file && read_firmware_file(name, IWX_FW_FILE_MAX, &w.fw_file, &w.fw_file_len)) {
        if (w.fw_older[0])
            name = w.fw_older;
        if (!w.fw_older[0] || read_firmware_file(name, IWX_FW_FILE_MAX, &w.fw_file, &w.fw_file_len)) {
            str_add(msg, sizeof(msg), name);            /* the file linux-firmware has */
            wlan_set_status(msg);
            kprintf(DEV ": %s (see docs/WIFI_FIRMWARE.md)\n", msg);
            return -1;
        }
    }
    const int err = iwx_fw_parse(w.fw_file, w.fw_file_len, &sc->fw);
    if (err) {
        wlan_set_status("firmware file is damaged or not an iwlwifi image");
        kprintf(DEV ": %s does not parse (%d)\n", name, err);
        return -1;
    }
    kprintf(DEV ": %s version %u.%x.%u\n", name, sc->fw.ver_major, sc->fw.ver_minor, sc->fw.ver_api);
    if (sc->ax210 && w.pnvm_name[0] && !sc->fw.pnvm && !sc->pnvm_file &&
        read_firmware_file(w.pnvm_name, IWX_PNVM_FILE_MAX, &sc->pnvm_file, &sc->pnvm_file_len))
        kprintf(DEV ": no \\SHZ\\FIRMWARE\\%s: regulatory data for this adapter is not loaded\n", w.pnvm_name);
    return 0;
}

/* ---- received packets --------------------------------------------------------------------------------------------- */
static int capa(unsigned bit) { return iwx_fw_bit(g_iwx.fw.enabled_capa, IWX_NUM_UCODE_TLV_CAPA, bit); }
static int api(unsigned bit) { return iwx_fw_bit(g_iwx.fw.ucode_api, IWX_NUM_UCODE_TLV_API, bit); }
static uint8_t cmd_ver(uint8_t grp, uint8_t cmd) { return iwx_fw_cmd_ver(&g_iwx.fw, grp, cmd); }

int iwx_rx_queue_full(void) { return (w.rxq_tail + 1) % RXQ_SLOTS == w.rxq_head; }

static void rx_mpdu(const uint8_t *data, uint32_t len)
{
    iwx_rx_meta_t m;
    if (!w.rxq || iwx_rx_queue_full())
        return;
    rxq_slot_t *s = &w.rxq[w.rxq_tail];
    if (iwx_rx_mpdu_parse(data, len, g_iwx.ax210, s->frame, sizeof(s->frame), &m))
        return;
    const uint8_t *f = s->frame;
    const int data_frame = (f[0] & 0x0c) == 0x08;
    if (data_frame && !(f[4] & 1) && memcmp(f + 4, w.mac, 6))
        return;                                         /* unicast data for another station */
    if (w.joined && m.len >= 24 && !memcmp(f + 10, w.bss.bssid, 6)) {
        w.rssi = m.rssi;
        if (f[0] == 0x80 && m.len >= 36) {              /* beacon: the fixed timestamp field times power save */
            uint64_t tsf;
            memcpy(&tsf, f + 24, 8);
            w.beacon_tsf = tsf;
            w.beacon_gp2 = m.gp2;
        }
    }
    s->len = m.len;
    memset(&s->info, 0, sizeof(s->info));
    s->info.flags = (m.decrypted ? WLAN_RX_DECRYPTED : 0) | (m.amsdu_follower ? WLAN_RX_AMSDU_SUBFRAME : 0);
    s->info.freq_mhz = channel_freq(m.channel);
    s->info.rssi_dbm = m.rssi;
    s->info.pn = m.pn;
    s->info.key_index = m.key_index;
    w.rxq_tail = (w.rxq_tail + 1) % RXQ_SLOTS;
}

static void rx_alive(const uint8_t *data, uint32_t len)
{
    iwx_softc_t *sc = &g_iwx;
    const uint8_t ver = iwx_fw_notif_ver(&sc->fw, IWX_LEGACY_GROUP, IWX_ALIVE);
    size_t want, sku = 0;
    if (ver == 6 || ver == 7) {
        want = sizeof(struct iwx_alive_resp_v6);
        sku = offsetof(struct iwx_alive_resp_v6, sku_id);
    } else if (ver == 5) {
        want = sizeof(struct iwx_alive_resp_v5);
        sku = offsetof(struct iwx_alive_resp_v5, sku_id);
    } else {
        want = sizeof(struct iwx_alive_resp_v4);
    }
    sc->alive_ok = 0;
    if (len == want) {
        uint16_t status;
        memcpy(&status, data, 2);
        sc->alive_ok = status == IWX_ALIVE_STATUS_OK;
        if (sku)
            memcpy(sc->sku_id, data + sku, sizeof(sc->sku_id));
    }
    sc->alive_seen = 1;
}

static void scan_finished(int status)
{
    if (w.scanning) {
        w.scanning = 0;
        w.scan_done_pending = 1;
        w.scan_status = status;
    }
}

void iwx_on_packet(uint32_t code, const uint8_t *data, uint32_t len, uint32_t qid)
{
    iwx_softc_t *sc = &g_iwx;
    switch (code) {
    case IWX_REPLY_RX_MPDU_CMD:
        rx_mpdu(data, len);
        break;
    case IWX_TX_CMD: {
        const struct iwx_tx_resp *r = (const void *)data;
        uint32_t ssn;
        if (qid != IWX_MGMT_QUEUE || len < sizeof(*r) || r->frame_count != 1 ||
            len < offsetof(struct iwx_tx_resp, status) + 4 + sizeof(ssn))
            break;
        memcpy(&ssn, data + offsetof(struct iwx_tx_resp, status) + 4, sizeof(ssn));
        iwx_tx_done(ssn);
        break;
    }
    case IWX_ALIVE:
        rx_alive(data, len);
        break;
    case IWX_INIT_COMPLETE_NOTIF:
        sc->init_complete = 1;
        break;
    case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_PNVM_INIT_COMPLETE):
        sc->pnvm_complete = 1;
        break;
    case IWX_SCAN_COMPLETE_UMAC:                        /* the iteration-complete notice before it is ignored */
        scan_finished(0);
        break;
    case IWX_MISSED_BEACONS_NOTIFICATION:
    case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MISSED_BEACONS_NOTIF): {
        const struct iwx_missed_beacons_notif *n = (const void *)data;
        if (len >= sizeof(*n) && w.associated && n->consec_missed_beacons_since_last_rx > JOIN_MISSED_BEACONS) {
            w.associated = 0;
            w.link_lost_pending = 1;
        }
        break;
    }
    case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_SESSION_PROTECTION_NOTIF): {
        const struct iwx_session_prot_notif *n = (const void *)data;
        if (len >= sizeof(*n) && n->status == 1 && n->start == 0 && n->conf_id == IWX_SESSION_PROTECT_CONF_ASSOC)
            w.te_active = 0;
        break;
    }
    case IWX_WIDE_ID(IWX_PHY_OPS_GROUP, IWX_CT_KILL_NOTIFICATION):
        kprintf(DEV ": critical temperature, stopping the device\n");
        sc->fw_dead = 1;
        break;
    case IWX_REPLY_ERROR: {
        const struct iwx_error_resp *e = (const void *)data;
        if (len >= sizeof(*e) && sc->err_count++ < 8)
            kprintf(DEV ": firmware error %x for command %x\n", e->error_type, e->cmd_id);
        break;
    }
    default:
        break;                                          /* command answers and statistics the driver does not use */
    }
}

/* ---- firmware bring-up (iwx_run_init_mvm_ucode, iwx_init_hw) ------------------------------------------------------ */
#define ID(grp, op) IWX_WIDE_ID(grp, op)

static void apply_channel_profile(const uint8_t *p, uint32_t n, int wide)
{
    memset(w.channels, 0, sizeof(w.channels));
    for (uint32_t i = 0; i < n && i < 51; i++) {
        uint32_t flags = 0;
        memcpy(&flags, p + i * (wide ? 4 : 2), wide ? 4 : 2);
        if (i >= 14 ? !w.band5 : !w.band24)
            flags &= ~IWX_NVM_CHANNEL_VALID;
        w.channels[i] = flags;
    }
}

static int nvm_read(void)
{
    iwx_softc_t *sc = &g_iwx;
    const struct iwx_nvm_get_info cmd = { 0 };
    const int v4 = api(IWX_UCODE_TLV_API_REGULATORY_NVM_INFO);
    const size_t want = v4 ? sizeof(struct iwx_nvm_get_info_rsp) : sizeof(struct iwx_nvm_get_info_rsp_v3);
    if (iwx_cmd_resp(ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_NVM_GET_INFO), &cmd, sizeof(cmd)) || sc->resp_len != want)
        return -1;
    const struct iwx_nvm_get_info_rsp *r = (const void *)sc->resp;     /* v3 differs only in the channel profile */
    w.band24 = !!(r->mac_sku.mac_sku_flags & IWX_NVM_MAC_SKU_FLAGS_BAND_2_4_ENABLED);
    w.band5 = !!(r->mac_sku.mac_sku_flags & IWX_NVM_MAC_SKU_FLAGS_BAND_5_2_ENABLED);
    w.tx_ant = (uint8_t)r->phy_sku.tx_chains;
    w.rx_ant = (uint8_t)r->phy_sku.rx_chains;
    w.lar = r->regulatory.lar_enabled && capa(IWX_UCODE_TLV_CAPA_LAR_SUPPORT);
    if (v4)
        apply_channel_profile(sc->resp + offsetof(struct iwx_nvm_get_info_rsp, regulatory.channel_profile),
                              IWX_NUM_CHANNELS, 1);
    else
        apply_channel_profile(sc->resp + offsetof(struct iwx_nvm_get_info_rsp_v3, regulatory.channel_profile),
                              IWX_NUM_CHANNELS_V1, 0);
    return 0;
}

static uint8_t tx_antennas(void)
{
    const uint8_t a = (uint8_t)((g_iwx.fw.phy_config & IWX_FW_PHY_CFG_TX_CHAIN) >> IWX_FW_PHY_CFG_TX_CHAIN_POS);
    return w.tx_ant ? a & w.tx_ant : a;
}

static uint8_t rx_antennas(void)
{
    const uint8_t a = (uint8_t)((g_iwx.fw.phy_config & IWX_FW_PHY_CFG_RX_CHAIN) >> IWX_FW_PHY_CFG_RX_CHAIN_POS);
    return w.rx_ant ? a & w.rx_ant : a;
}

/* Regulatory domain "ZZ" (world): the answer is the channel list allowed now. */
static int mcc_update(void)
{
    iwx_softc_t *sc = &g_iwx;
    struct iwx_mcc_update_cmd cmd;
    if (iwx_fw_notif_ver(&sc->fw, IWX_LONG_GROUP, IWX_MCC_UPDATE_CMD) != IWX_FW_CMD_VER_UNKNOWN &&
        iwx_fw_notif_ver(&sc->fw, IWX_LONG_GROUP, IWX_MCC_UPDATE_CMD) >= 8)
        return -1;
    memset(&cmd, 0, sizeof(cmd));
    cmd.mcc = 'Z' << 8 | 'Z';
    cmd.source_id = api(IWX_UCODE_TLV_API_WIFI_MCC_UPDATE) || capa(IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC) ?
                    IWX_MCC_SOURCE_GET_CURRENT : IWX_MCC_SOURCE_OLD_FW;
    if (iwx_cmd_resp(IWX_MCC_UPDATE_CMD, &cmd, sizeof(cmd)))
        return -1;
    /* Both response versions (with and without the 11ax capability) have this 20 byte head. */
    const size_t head = sizeof(struct iwx_mcc_update_resp);
    uint32_t n;
    if (sc->resp_len < head)
        return -1;
    memcpy(&n, sc->resp + offsetof(struct iwx_mcc_update_resp, n_channels), sizeof(n));
    if (n > IWX_NUM_CHANNELS || sc->resp_len != head + 4 * n)
        return -1;
    apply_channel_profile(sc->resp + head, n, 1);
    return 0;
}

static int send_soc_config(void)
{
    iwx_softc_t *sc = &g_iwx;
    struct iwx_soc_configuration_cmd cmd;
    uint32_t flags = 0;
    memset(&cmd, 0, sizeof(cmd));
    if (!sc->integrated) {
        flags = IWX_SOC_CONFIG_CMD_FLAGS_DISCRETE;
    } else {
        if (sc->ltr_delay != IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE)
            flags |= sc->ltr_delay & IWX_SOC_FLAGS_LTR_APPLY_DELAY_MASK;
        const uint8_t v = cmd_ver(IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC);
        if (v != IWX_FW_CMD_VER_UNKNOWN && v >= 2 && sc->low_latency_xtal)
            flags |= IWX_SOC_CONFIG_CMD_FLAGS_LOW_LATENCY;
    }
    cmd.flags = flags;
    cmd.latency = sc->xtal_latency;
    return iwx_cmd(ID(IWX_SYSTEM_GROUP, IWX_SOC_CONFIGURATION_CMD), &cmd, sizeof(cmd));
}

static int configure_firmware(void)
{
    iwx_softc_t *sc = &g_iwx;
    const struct iwx_tx_ant_cfg_cmd ant = { .valid = tx_antennas() };
    if (iwx_cmd(IWX_TX_ANT_CONFIGURATION_CMD, &ant, sizeof(ant)))
        return -1;
    if (sc->siso_diversity) {
        struct iwx_phy_cfg_cmd pc;
        pc.phy_cfg = sc->fw.phy_config;
        pc.calib_control.flow_trigger = sc->fw.calib_flow;
        pc.calib_control.event_trigger = sc->fw.calib_event;
        if (iwx_cmd(IWX_PHY_CONFIGURATION_CMD, &pc, sizeof(pc)))
            return -1;
    }
    const struct iwx_bt_coex_cmd bt = { .mode = IWX_BT_COEX_WIFI };
    if (iwx_cmd(IWX_BT_CONFIG, &bt, sizeof(bt)) || send_soc_config())
        return -1;
    if (capa(IWX_UCODE_TLV_CAPA_DQA_SUPPORT)) {
        const struct iwx_dqa_enable_cmd dqa = { .cmd_queue = IWX_DQA_CMD_QUEUE };
        if (iwx_cmd(ID(IWX_DATA_PATH_GROUP, IWX_DQA_ENABLE_CMD), &dqa, sizeof(dqa)))
            return -1;
    }
    if (sc->ltr_enabled) {
        const struct iwx_ltr_config_cmd ltr = { .flags = IWX_LTR_CFG_FLAG_FEATURE_ENABLE };
        if (iwx_cmd(IWX_LTR_CONFIG, &ltr, sizeof(ltr)))
            kprintf(DEV ": LTR configuration failed\n");
    }
    if (capa(IWX_UCODE_TLV_CAPA_CT_KILL_BY_FW)) {       /* leave thermal protection to the firmware */
        struct iwx_temp_report_ths_cmd t;
        memset(&t, 0, sizeof(t));
        if (iwx_cmd(ID(IWX_PHY_OPS_GROUP, IWX_TEMP_REPORTING_THRESHOLDS_CMD), &t, sizeof(t)))
            return -1;
    }
    struct iwx_device_power_cmd power;
    memset(&power, 0, sizeof(power));                   /* constantly awake */
    if (iwx_cmd(IWX_POWER_TABLE_CMD, &power, sizeof(power)))
        return -1;
    if (w.lar && mcc_update())
        return -1;
    if (!api(IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG)) {
        kprintf(DEV ": firmware lacks the reduced scan configuration\n");
        return -1;
    }
    struct iwx_scan_config scan_cfg;
    memset(&scan_cfg, 0, sizeof(scan_cfg));
    const uint8_t v = cmd_ver(IWX_LONG_GROUP, IWX_SCAN_CFG_CMD);
    if (v == IWX_FW_CMD_VER_UNKNOWN || v < 5)
        scan_cfg.bcast_sta_id = 0xff;
    scan_cfg.tx_chains = tx_antennas();
    scan_cfg.rx_chains = rx_antennas();
    if (iwx_cmd(ID(IWX_LONG_GROUP, IWX_SCAN_CFG_CMD), &scan_cfg, sizeof(scan_cfg)))
        return -1;
    struct iwx_beacon_filter_cmd bf;
    memset(&bf, 0, sizeof(bf));
    return iwx_cmd(IWX_REPLY_BEACON_FILTERING_CMD, &bf, sizeof(bf));
}

static void forget_bss(void)
{
    w.flags = 0;
    w.joined = w.associated = w.te_active = w.tlc = 0;
    w.key_pairwise = w.key_group = w.key_igtk = -1;
}

static void stop(void)
{
    iwx_stop_device();
    forget_bss();
    w.dirty = 0;
    scan_finished(-1);
}

/* Boot the firmware and configure it. The device is stopped again on failure. */
static int start(void)
{
    iwx_softc_t *sc = &g_iwx;
    forget_bss();
    sc->running = 0;
    if (iwx_start_hw() || iwx_boot_firmware())
        goto fail;
    const struct iwx_init_extended_cfg_cmd init = { .init_flags = IWX_INIT_NVM };
    const struct iwx_nvm_access_complete_cmd complete = { 0 };
    if (iwx_cmd(ID(IWX_SYSTEM_GROUP, IWX_INIT_EXTENDED_CFG_CMD), &init, sizeof(init)) ||
        iwx_cmd(ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_NVM_ACCESS_COMPLETE), &complete, sizeof(complete)) ||
        iwx_wait_flag(&sc->init_complete, 1000))
        goto fail;
    if (nvm_read())
        goto fail;
    /* As in OpenBSD, the MLD API only on MA: older devices claim it and do not honour it. */
    sc->mld = capa(IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT) && IWX_CSR_HW_REV_TYPE(sc->hw_rev) == IWX_CFG_MAC_TYPE_MA;
    if (configure_firmware())
        goto fail;
    sc->running = 1;
    w.dirty = 0;
    return 0;
fail:
    stop();
    return -1;
}

/* Bring the firmware back after an error. Gives up after three failures in a row until the radio is toggled. */
static int ensure_running(void)
{
    iwx_softc_t *sc = &g_iwx;
    if (!w.probed || !w.radio)
        return -1;
    if (sc->running && !sc->fw_dead && !w.dirty)
        return 0;
    if (w.failures >= 3)
        return -1;
    stop();
    if (start()) {
        w.failures++;
        wlan_set_status("adapter did not restart");
        return -1;
    }
    w.failures = 0;
    wlan_set_status("ready");
    return 0;
}

/* ---- firmware objects of one BSS (iwx_auth, iwx_run, iwx_deauth) -------------------------------------------------- */
static uint32_t ctx_id(void) { return IWX_FW_CMD_ID_AND_COLOR(0, 0); }

static int phy_ctxt(uint32_t action)
{
    const uint8_t ver = cmd_ver(IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD);
    const int is2 = w.channel <= 14;
    const uint32_t lmac = is2 || !capa(IWX_UCODE_TLV_CAPA_CDB_SUPPORT) ? IWX_LMAC_24G_INDEX : IWX_LMAC_5G_INDEX;
    const int rlc = cmd_ver(IWX_DATA_PATH_GROUP, IWX_RLC_CONFIG_CMD) == 2;
    const uint32_t chain = (uint32_t)rx_antennas() << IWX_PHY_RX_CHAIN_VALID_POS |
                           1u << IWX_PHY_RX_CHAIN_CNT_POS | 1u << IWX_PHY_RX_CHAIN_MIMO_CNT_POS;
    int r;
    if (ver != 3 && ver != 4) {
        kprintf(DEV ": unsupported PHY context command version %u\n", ver);
        return -1;
    }
    if (capa(IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS)) {
        struct iwx_phy_context_cmd_uhb c;
        memset(&c, 0, sizeof(c));
        c.id_and_color = ctx_id();
        c.action = action;
        c.lmac_id = lmac;
        c.ci.band = is2 ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
        c.ci.channel = w.channel;
        c.ci.width = IWX_PHY_VHT_CHANNEL_MODE20;
        c.ci.ctrl_pos = IWX_PHY_VHT_CTRL_POS_1_BELOW;
        if (!rlc)
            c.rxchain_info = chain;
        r = iwx_cmd(IWX_PHY_CONTEXT_CMD, &c, sizeof(c));
    } else {
        struct iwx_phy_context_cmd c;
        memset(&c, 0, sizeof(c));
        c.id_and_color = ctx_id();
        c.action = action;
        c.lmac_id = lmac;
        c.ci.band = is2 ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
        c.ci.channel = w.channel;
        c.ci.width = IWX_PHY_VHT_CHANNEL_MODE20;
        c.ci.ctrl_pos = IWX_PHY_VHT_CTRL_POS_1_BELOW;
        if (!rlc)
            c.rxchain_info = chain;
        r = iwx_cmd(IWX_PHY_CONTEXT_CMD, &c, sizeof(c));
    }
    if (!r && rlc && action != IWX_FW_CTXT_ACTION_REMOVE) {
        struct iwx_rlc_config_cmd c;
        memset(&c, 0, sizeof(c));
        c.phy_id = 0;
        c.rlc.rx_chain_info = chain;
        r = iwx_cmd(iwx_cmd_id(IWX_RLC_CONFIG_CMD, IWX_DATA_PATH_GROUP, 2), &c, sizeof(c));
    }
    return r;
}

static int is_2ghz(void) { return w.channel <= 14; }

static void ack_rates(uint32_t *cck, uint32_t *ofdm)
{
    *cck = is_2ghz() ? (IWX_RATE_BIT_MSK(1) | IWX_RATE_BIT_MSK(2) | IWX_RATE_BIT_MSK(5) | IWX_RATE_BIT_MSK(11)) >>
                       IWX_FIRST_CCK_RATE : 0;
    *ofdm = (IWX_RATE_BIT_MSK(6) | IWX_RATE_BIT_MSK(12) | IWX_RATE_BIT_MSK(24)) >> IWX_FIRST_OFDM_RATE;
}

/* EDCA defaults of a station (AC order BE, BK, VI, VO), placed at the firmware's transmit FIFO numbers. */
static void fill_edca(struct iwx_ac_qos *fifo_ac)
{
    static const struct { uint16_t cwmin, cwmax; uint8_t aifsn; uint16_t txop; } p[4] = {
        { 15, 1023, 3, 0 }, { 15, 1023, 7, 0 }, { 7, 15, 2, 94 }, { 3, 7, 2, 47 }
    };
    static const uint8_t fifo[4] = { IWX_GEN2_EDCA_TX_FIFO_BE, IWX_GEN2_EDCA_TX_FIFO_BK,
                                     IWX_GEN2_EDCA_TX_FIFO_VI, IWX_GEN2_EDCA_TX_FIFO_VO };
    for (int i = 0; i < 4; i++) {
        struct iwx_ac_qos *q = &fifo_ac[fifo[i]];
        q->cw_min = p[i].cwmin;
        q->cw_max = p[i].cwmax;
        q->aifsn = p[i].aifsn;
        q->fifos_mask = (uint8_t)(1u << fifo[i]);
        q->edca_txop = (uint16_t)(p[i].txop * 32);
    }
}

static int short_preamble(void) { return w.associated && (w.capability & 0x0020); }
static int short_slot(void) { return !is_2ghz() || (w.associated && (w.capability & 0x0400)); }
static uint32_t dtim_interval(void)
{
    return (uint32_t)w.bss.beacon_interval * (w.bss.dtim_period ? w.bss.dtim_period : 1);
}

static int mac_ctxt(uint32_t action)
{
    iwx_softc_t *sc = &g_iwx;
    uint32_t cck, ofdm;
    ack_rates(&cck, &ofdm);
    if (sc->mld) {
        struct iwx_mac_config_cmd c;
        memset(&c, 0, sizeof(c));
        c.id_and_color = 0;
        c.action = action;
        if (action != IWX_FW_CTXT_ACTION_REMOVE) {
            c.mac_type = IWX_FW_MAC_TYPE_BSS_STA;
            memcpy(c.local_mld_addr, w.mac, 6);
            c.client.assoc_id = w.associated ? w.aid : 0;
            c.client.is_assoc = w.associated ? 1 : 0;
            c.filter_flags = IWX_MAC_CFG_FILTER_ACCEPT_GRP;
            if (!w.associated || !w.bss.dtim_period)
                c.filter_flags |= IWX_MAC_CFG_FILTER_ACCEPT_BEACON;
        }
        return iwx_cmd(ID(IWX_MAC_CONF_GROUP, IWX_MAC_CONFIG_CMD), &c, sizeof(c));
    }
    struct iwx_mac_ctx_cmd c;
    memset(&c, 0, sizeof(c));
    c.id_and_color = ctx_id();
    c.action = action;
    if (action != IWX_FW_CTXT_ACTION_REMOVE) {
        c.mac_type = IWX_FW_MAC_TYPE_BSS_STA;
        c.tsf_id = IWX_TSF_ID_A;
        memcpy(c.node_addr, w.mac, 6);
        memcpy(c.bssid_addr, w.bss.bssid, 6);
        c.cck_rates = cck;
        c.ofdm_rates = ofdm;
        c.cck_short_preamble = short_preamble() ? IWX_MAC_FLG_SHORT_PREAMBLE : 0;
        c.short_slot = short_slot() ? IWX_MAC_FLG_SHORT_SLOT : 0;
        fill_edca(c.ac);
        if (w.qos)
            c.qos_flags = IWX_MAC_QOS_FLG_UPDATE_EDCA;
        c.filter_flags = IWX_MAC_FILTER_ACCEPT_GRP;
        if (!w.associated || !w.bss.dtim_period)
            c.filter_flags |= IWX_MAC_FILTER_IN_BEACON;
        c.sta.is_assoc = w.associated ? 1 : 0;
        if (w.associated) {
            c.sta.dtim_time = w.beacon_gp2;
            c.sta.dtim_tsf = w.beacon_tsf;
            c.sta.assoc_beacon_arrive_time = w.beacon_gp2;
            c.sta.assoc_id = w.aid;
        }
        c.sta.bi = w.bss.beacon_interval;
        c.sta.dtim_interval = dtim_interval();
        c.sta.listen_interval = 10;
    }
    return iwx_cmd(IWX_MAC_CONTEXT_CMD, &c, sizeof(c));
}

static int binding(uint32_t action)
{
    struct iwx_binding_cmd c;
    uint32_t status = 0;
    if (g_iwx.mld)
        return 0;
    memset(&c, 0, sizeof(c));
    c.id_and_color = ctx_id();
    c.action = action;
    c.phy = ctx_id();
    c.macs[0] = ctx_id();
    for (int i = 1; i < IWX_MAX_MACS_IN_BINDING; i++)
        c.macs[i] = IWX_FW_CTXT_INVALID;
    c.lmac_id = is_2ghz() || !capa(IWX_UCODE_TLV_CAPA_CDB_SUPPORT) ? IWX_LMAC_24G_INDEX : IWX_LMAC_5G_INDEX;
    return iwx_cmd_status(IWX_BINDING_CONTEXT_CMD, &c, sizeof(c), &status) || status ? -1 : 0;
}

static int link_cmd(uint32_t action, uint32_t changes, int active)
{
    struct iwx_link_config_cmd c;
    memset(&c, 0, sizeof(c));
    c.action = action;
    c.link_id = 0;
    if (action != IWX_FW_CTXT_ACTION_REMOVE) {
        c.mac_id = 0;
        c.phy_id = 0;
        memcpy(c.local_link_addr, w.mac, 6);
    }
    if (action == IWX_FW_CTXT_ACTION_MODIFY) {
        uint32_t cck, ofdm;
        ack_rates(&cck, &ofdm);
        c.active = active;
        c.modify_mask = changes;
        c.cck_rates = cck;
        c.ofdm_rates = ofdm;
        c.cck_short_preamble = short_preamble() ? 1 : 0;
        c.short_slot = short_slot() ? 1 : 0;
        fill_edca(c.ac);
        if (w.qos)
            c.qos_flags = IWX_MAC_QOS_FLG_UPDATE_EDCA;
        c.bi = w.bss.beacon_interval;
        c.dtim_interval = dtim_interval();
    }
    return iwx_cmd(ID(IWX_MAC_CONF_GROUP, IWX_LINK_CONFIG_CMD), &c, sizeof(c));
}

/* Add (update == 0) or update the AP's station entry. */
static int sta_cmd(int update)
{
    iwx_softc_t *sc = &g_iwx;
    if (sc->mld) {
        uint32_t changes = IWX_LINK_CONTEXT_MODIFY_ACTIVE | IWX_LINK_CONTEXT_MODIFY_RATES_INFO;
        struct iwx_sta_cfg_cmd_v2 c;
        const uint8_t ver = cmd_ver(IWX_MAC_CONF_GROUP, IWX_STA_CONFIG_CMD);
        if (ver != 1 && ver != 2 && ver != IWX_FW_CMD_VER_UNKNOWN)
            return -1;
        if (!update && link_cmd(IWX_FW_CTXT_ACTION_ADD, 0, 0))
            return -1;
        if (update)
            changes |= IWX_LINK_CONTEXT_MODIFY_PROTECT_FLAGS | IWX_LINK_CONTEXT_MODIFY_QOS_PARAMS |
                       IWX_LINK_CONTEXT_MODIFY_BEACON_TIMING;
        if (link_cmd(IWX_FW_CTXT_ACTION_MODIFY, changes, 1))
            return -1;
        memset(&c, 0, sizeof(c));
        c.sta_id = IWX_STATION_ID;
        c.station_type = IWX_STA_LINK;
        memcpy(c.peer_mld_address, w.bss.bssid, 6);
        memcpy(c.peer_link_address, w.bss.bssid, 6);
        c.assoc_id = w.associated ? w.aid : 0;
        c.mfp = w.mfp ? 1 : 0;
        return iwx_cmd(ID(IWX_MAC_CONF_GROUP, IWX_STA_CONFIG_CMD), &c,
                       ver == 2 ? sizeof(c) : sizeof(struct iwx_mvm_sta_cfg_cmd));
    }
    struct iwx_add_sta_cmd c;
    uint32_t status = 0;
    memset(&c, 0, sizeof(c));
    c.sta_id = IWX_STATION_ID;
    c.station_type = IWX_STA_LINK;
    c.mac_id_n_color = ctx_id();
    if (!update)
        memcpy(c.addr, w.bss.bssid, 6);
    c.add_modify = update ? 1 : 0;
    c.station_flags_msk = IWX_STA_FLG_FAT_EN_MSK | IWX_STA_FLG_MIMO_EN_MSK;
    if (iwx_cmd_status(IWX_ADD_STA, &c, sizeof(c), &status))
        return -1;
    return (status & IWX_ADD_STA_STATUS_MASK) == IWX_ADD_STA_SUCCESS ? 0 : -1;
}

static int sta_drain(int drain)
{
    struct iwx_add_sta_cmd c;
    uint32_t status = 0;
    memset(&c, 0, sizeof(c));
    c.sta_id = IWX_STATION_ID;
    c.mac_id_n_color = ctx_id();
    c.add_modify = IWX_STA_MODE_MODIFY;
    c.station_flags = drain ? IWX_STA_FLG_DRAIN_FLOW : 0;
    c.station_flags_msk = IWX_STA_FLG_DRAIN_FLOW;
    if (iwx_cmd_status(IWX_ADD_STA, &c, sizeof(c), &status))
        return -1;
    return (status & IWX_ADD_STA_STATUS_MASK) == IWX_ADD_STA_SUCCESS ? 0 : -1;
}

static int scd_new(void)
{
    const uint8_t v = cmd_ver(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD);
    return v != 0 && v != IWX_FW_CMD_VER_UNKNOWN;
}

/* The one transmit queue of the station: management TID, carries every frame the core sends. */
static int queue_enable(void)
{
    iwx_softc_t *sc = &g_iwx;
    int r;
    iwx_tx_queue_reset();
    if (!scd_new()) {
        struct iwx_tx_queue_cfg_cmd c;
        memset(&c, 0, sizeof(c));
        c.sta_id = IWX_STATION_ID;
        c.tid = IWX_MGMT_TID;
        c.flags = IWX_TX_QUEUE_CFG_ENABLE_QUEUE;
        c.cb_size = IWX_TX_QUEUE_CB_SIZE_256;
        c.byte_cnt_addr = sc->tx_bc.pa;
        c.tfdq_addr = sc->tx_desc.pa;
        r = iwx_cmd_resp(IWX_SCD_QUEUE_CFG, &c, sizeof(c));
    } else {
        struct iwx_scd_queue_cfg_cmd c;
        if (cmd_ver(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD) != 3)
            return -1;
        memset(&c, 0, sizeof(c));
        c.operation = IWX_SCD_QUEUE_ADD;
        c.u.add.tfdq_dram_addr = sc->tx_desc.pa;
        c.u.add.bc_dram_addr = sc->tx_bc.pa;
        c.u.add.cb_size = IWX_TX_QUEUE_CB_SIZE_256;
        c.u.add.sta_mask = 1u << IWX_STATION_ID;
        c.u.add.tid = IWX_MGMT_TID;
        r = iwx_cmd_resp(ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD), &c, sizeof(c));
    }
    if (r || sc->resp_len != sizeof(struct iwx_tx_queue_cfg_rsp))
        return -1;
    const struct iwx_tx_queue_cfg_rsp *rsp = (const void *)sc->resp;
    /* The firmware assigns the queue number; the driver only knows how to use queue 1. */
    if (rsp->queue_number != IWX_MGMT_QUEUE || rsp->write_pointer != 0)
        return -1;
    sc->tx_enabled = 1;
    return 0;
}

static int queue_disable(void)
{
    struct iwx_scd_queue_cfg_cmd c;
    g_iwx.tx_enabled = 0;
    if (!scd_new())
        return 0;                                       /* removed together with the station */
    memset(&c, 0, sizeof(c));
    c.operation = IWX_SCD_QUEUE_REMOVE;
    c.u.remove.sta_mask = 1u << IWX_STATION_ID;
    c.u.remove.tid = IWX_MGMT_TID;
    return iwx_cmd(ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD), &c, sizeof(c));
}

static int session_protect(uint32_t action)
{
    struct iwx_session_prot_cmd c;
    memset(&c, 0, sizeof(c));
    c.id_and_color = ctx_id();
    c.action = action;
    c.conf_id = IWX_SESSION_PROTECT_CONF_ASSOC;
    if (action == IWX_FW_CTXT_ACTION_ADD)       /* keep the radio on the channel while the user-space side connects */
        c.duration_tu = w.bss.beacon_interval ? (uint32_t)w.bss.beacon_interval * 9 : 900;
    if (iwx_cmd(iwx_cmd_id(IWX_SESSION_PROTECTION_CMD, IWX_MAC_CONF_GROUP, 0), &c, sizeof(c)))
        return -1;
    w.te_active = action == IWX_FW_CTXT_ACTION_ADD;
    return 0;
}

static int smart_fifo(int full_on)
{
    static const uint32_t def[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES] = {
        { IWX_SF_SINGLE_UNICAST_AGING_TIMER_DEF, IWX_SF_SINGLE_UNICAST_IDLE_TIMER_DEF },
        { IWX_SF_AGG_UNICAST_AGING_TIMER_DEF, IWX_SF_AGG_UNICAST_IDLE_TIMER_DEF },
        { IWX_SF_MCAST_AGING_TIMER_DEF, IWX_SF_MCAST_IDLE_TIMER_DEF },
        { IWX_SF_BA_AGING_TIMER_DEF, IWX_SF_BA_IDLE_TIMER_DEF },
        { IWX_SF_TX_RE_AGING_TIMER_DEF, IWX_SF_TX_RE_IDLE_TIMER_DEF } };
    static const uint32_t full[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES] = {
        { IWX_SF_SINGLE_UNICAST_AGING_TIMER, IWX_SF_SINGLE_UNICAST_IDLE_TIMER },
        { IWX_SF_AGG_UNICAST_AGING_TIMER, IWX_SF_AGG_UNICAST_IDLE_TIMER },
        { IWX_SF_MCAST_AGING_TIMER, IWX_SF_MCAST_IDLE_TIMER },
        { IWX_SF_BA_AGING_TIMER, IWX_SF_BA_IDLE_TIMER },
        { IWX_SF_TX_RE_AGING_TIMER, IWX_SF_TX_RE_IDLE_TIMER } };
    struct iwx_sf_cfg_cmd c;
    if (api(IWX_UCODE_TLV_API_SMART_FIFO_OFFLOAD))
        return 0;
    memset(&c, 0, sizeof(c));
    c.state = full_on ? IWX_SF_FULL_ON : IWX_SF_INIT_OFF;
    c.watermark[IWX_SF_LONG_DELAY_ON] = IWX_SF_W_MARK_SCAN;
    c.watermark[IWX_SF_FULL_ON] = full_on ? IWX_SF_W_MARK_LEGACY : IWX_SF_W_MARK_MIMO2;
    for (int i = 0; i < IWX_SF_NUM_SCENARIO; i++)
        for (int j = 0; j < IWX_SF_NUM_TIMEOUT_TYPES; j++)
            c.long_delay_timeouts[i][j] = IWX_SF_LONG_DELAY_AGING_TIMER;
    memcpy(c.full_on_timeouts, full_on ? full : def, sizeof(full));
    return iwx_cmd(IWX_REPLY_SF_CFG_CMD, &c, sizeof(c));
}

/* Rate scaling over the legacy rates, done by the firmware. */
static int rate_scaling(void)
{
    /* Bit order 1, 2, 5.5, 11, 6, 9, 12, 18, 24, 36, 48, 54 Mbit/s. */
    const uint16_t rates = is_2ghz() ? 0x0fff : 0x0ff0;
    const uint32_t id = iwx_cmd_id(IWX_TLC_MNG_CONFIG_CMD, IWX_DATA_PATH_GROUP, 0);
    if (cmd_ver(IWX_DATA_PATH_GROUP, IWX_TLC_MNG_CONFIG_CMD) == 4) {
        struct iwx_tlc_config_cmd_v4 c;
        memset(&c, 0, sizeof(c));
        c.sta_id = IWX_STATION_ID;
        c.max_ch_width = IWX_TLC_MNG_CH_WIDTH_20MHZ;
        c.mode = IWX_TLC_MNG_MODE_NON_HT;
        c.chains = IWX_TLC_MNG_CHAIN_A_MSK;
        c.non_ht_rates = rates;
        c.max_mpdu_len = SHZ_WLAN_FRAME_MAX;
        return iwx_cmd(id, &c, sizeof(c));
    }
    struct iwx_tlc_config_cmd_v3 c;
    memset(&c, 0, sizeof(c));
    c.sta_id = IWX_STATION_ID;
    c.max_ch_width = IWX_TLC_MNG_CH_WIDTH_20MHZ;
    c.mode = IWX_TLC_MNG_MODE_NON_HT;
    c.chains = IWX_TLC_MNG_CHAIN_A_MSK;
    c.non_ht_rates = rates;
    c.max_mpdu_len = SHZ_WLAN_FRAME_MAX;
    return iwx_cmd(id, &c, sizeof(c));
}

/* ---- keys --------------------------------------------------------------------------------------------------------- */
static int sec_key_api(void)
{
    const uint8_t v = cmd_ver(IWX_DATA_PATH_GROUP, IWX_SEC_KEY_CMD);
    return v != 0 && v != IWX_FW_CMD_VER_UNKNOWN;
}

/* key == 0 removes the key `index` of this type. */
static int key_command(unsigned type, unsigned index, const uint8_t *key, uint64_t rsc)
{
    if (sec_key_api()) {
        struct iwx_sec_key_cmd c;
        uint32_t flags = IWX_SEC_KEY_FLAG_CIPHER_CCMP;
        if (type == SHZ_WLAN_KEY_GROUP)
            flags |= IWX_SEC_KEY_FLAG_MCAST_KEY;
        else if (type == SHZ_WLAN_KEY_IGTK)
            flags |= IWX_SEC_KEY_FLAG_MCAST_KEY | IWX_SEC_KEY_FLAG_MFP;
        else if (w.mfp)
            flags |= IWX_SEC_KEY_FLAG_MFP;
        memset(&c, 0, sizeof(c));
        if (key) {
            c.action = IWX_FW_CTXT_ACTION_ADD;
            c.u.add.sta_mask = 1u << IWX_STATION_ID;
            c.u.add.key_id = index;
            c.u.add.key_flags = flags;
            memcpy(c.u.add.key, key, 16);
            c.u.add.rx_seq = rsc;
        } else {
            c.action = IWX_FW_CTXT_ACTION_REMOVE;
            c.u.remove.sta_mask = 1u << IWX_STATION_ID;
            c.u.remove.key_id = index;
            c.u.remove.key_flags = flags;
        }
        return iwx_cmd(ID(IWX_DATA_PATH_GROUP, IWX_SEC_KEY_CMD), &c, sizeof(c));
    }
    if (type == SHZ_WLAN_KEY_IGTK) {
        struct iwx_mgmt_mcast_key_cmd c;
        memset(&c, 0, sizeof(c));
        c.ctrl_flags = key ? IWX_STA_KEY_FLG_CCM : IWX_STA_KEY_NOT_VALID;
        c.key_id = index;
        c.sta_id = IWX_STATION_ID;
        if (key) {
            memcpy(c.igtk, key, 16);
            c.receive_seq_cnt = rsc;
        }
        if (!capa(IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT)) {
            struct iwx_mgmt_mcast_key_cmd_v1 v1;
            memset(&v1, 0, sizeof(v1));
            v1.ctrl_flags = c.ctrl_flags;
            v1.key_id = c.key_id;
            v1.sta_id = c.sta_id;
            v1.receive_seq_cnt = c.receive_seq_cnt;
            memcpy(v1.igtk, c.igtk, 16);
            return iwx_cmd(IWX_MGMT_MCAST_KEY, &v1, sizeof(v1));
        }
        return iwx_cmd(IWX_MGMT_MCAST_KEY, &c, sizeof(c));
    }
    struct iwx_add_sta_key_cmd c;
    uint32_t status = 0;
    memset(&c, 0, sizeof(c));
    uint16_t flags = (uint16_t)(IWX_STA_KEY_FLG_WEP_KEY_MAP |
                                ((index << IWX_STA_KEY_FLG_KEYID_POS) & IWX_STA_KEY_FLG_KEYID_MSK));
    flags |= key ? IWX_STA_KEY_FLG_CCM : IWX_STA_KEY_NOT_VALID | IWX_STA_KEY_FLG_NO_ENC;
    if (type == SHZ_WLAN_KEY_GROUP) {
        c.common.key_offset = 1;
        if (key)
            flags |= IWX_STA_KEY_MULTICAST;
    } else if (key && w.mfp) {
        flags |= IWX_STA_KEY_MFP;
    }
    c.common.key_flags = flags;
    c.common.sta_id = IWX_STATION_ID;
    if (key)
        memcpy(c.common.key, key, 16);
    if (iwx_cmd_status(IWX_ADD_STA_KEY, &c, sizeof(c), &status))
        return -1;
    return (status & IWX_ADD_STA_STATUS_MASK) == IWX_ADD_STA_SUCCESS ? 0 : -1;
}

static int *key_slot(unsigned type)
{
    return type == SHZ_WLAN_KEY_PAIRWISE ? &w.key_pairwise : type == SHZ_WLAN_KEY_GROUP ? &w.key_group : &w.key_igtk;
}

static int iwx_set_key(const shz_wlan_key *k)
{
    if (!w.probed || !(w.flags & FL_STA) || g_iwx.fw_dead || k->key_len != 16)
        return -1;
    if (k->type == SHZ_WLAN_KEY_IGTK) {
        if (k->cipher != SHZ_WLAN_CIPHER_BIP_CMAC || k->index < 4 || k->index > 5)
            return -1;
    } else if ((k->type != SHZ_WLAN_KEY_PAIRWISE && k->type != SHZ_WLAN_KEY_GROUP) ||
               k->cipher != SHZ_WLAN_CIPHER_CCMP || k->index > 3) {
        return -1;
    }
    int *slot = key_slot(k->type);
    uint64_t rsc = 0;
    memcpy(&rsc, k->rsc, 6);
    if (*slot >= 0 && (unsigned)*slot == k->index && sec_key_api() && key_command(k->type, k->index, 0, 0))
        return -1;
    if (key_command(k->type, k->index, k->key, rsc))
        return -1;
    *slot = k->index;
    return 0;
}

/* ---- wlan_ops ----------------------------------------------------------------------------------------------------- */
/* Removes whatever exists, in the order the firmware requires. A failure leaves the firmware to be restarted. */
static int teardown(void)
{
    iwx_softc_t *sc = &g_iwx;
    if (w.te_active && session_protect(IWX_FW_CTXT_ACTION_REMOVE))
        return -1;
    if (w.flags & FL_STA) {
        for (unsigned type = SHZ_WLAN_KEY_PAIRWISE; type <= SHZ_WLAN_KEY_IGTK; type++) {
            int *slot = key_slot(type);
            if (*slot >= 0 && sec_key_api() && key_command(type, (unsigned)*slot, 0, 0))
                return -1;
            *slot = -1;
        }
        if (!sc->mld && sta_drain(1))
            return -1;
        const struct iwx_tx_path_flush_cmd flush = { .sta_id = IWX_STATION_ID, .tid_mask = 0xffff };
        if (iwx_cmd_resp(IWX_TXPATH_FLUSH, &flush, sizeof(flush)))
            return -1;
        if (!sc->mld && sta_drain(0))
            return -1;
        if (w.associated) {
            struct iwx_beacon_filter_cmd bf;
            memset(&bf, 0, sizeof(bf));
            if (smart_fifo(0) || iwx_cmd(IWX_REPLY_BEACON_FILTERING_CMD, &bf, sizeof(bf)))
                return -1;
            w.associated = 0;
            if (mac_ctxt(IWX_FW_CTXT_ACTION_MODIFY))
                return -1;
        }
        if ((w.flags & FL_QUEUE) && queue_disable())
            return -1;
        if (sc->mld) {
            struct iwx_mvm_remove_sta_cmd rm;
            memset(&rm, 0, sizeof(rm));
            rm.sta_id = IWX_STATION_ID;
            if (iwx_cmd(ID(IWX_MAC_CONF_GROUP, IWX_STA_REMOVE_CMD), &rm, sizeof(rm)) ||
                link_cmd(IWX_FW_CTXT_ACTION_MODIFY, IWX_LINK_CONTEXT_MODIFY_ACTIVE, 0) ||
                link_cmd(IWX_FW_CTXT_ACTION_REMOVE, 0, 0))
                return -1;
        } else {
            struct iwx_rm_sta_cmd rm;
            memset(&rm, 0, sizeof(rm));
            rm.sta_id = IWX_STATION_ID;
            if (iwx_cmd(IWX_REMOVE_STA, &rm, sizeof(rm)))
                return -1;
        }
    }
    sc->tx_enabled = 0;
    if ((w.flags & FL_BINDING) && binding(IWX_FW_CTXT_ACTION_REMOVE))
        return -1;
    if ((w.flags & FL_MAC) && mac_ctxt(IWX_FW_CTXT_ACTION_REMOVE))
        return -1;
    if ((w.flags & FL_PHY) && phy_ctxt(IWX_FW_CTXT_ACTION_REMOVE))
        return -1;
    return 0;
}

static int iwx_leave(void)
{
    iwx_softc_t *sc = &g_iwx;
    if (!w.probed)
        return 0;
    if (sc->running && !sc->fw_dead && !w.dirty && teardown())
        w.dirty = 1;
    forget_bss();
    sc->tx_enabled = 0;
    w.link_lost_pending = 0;
    return 0;
}

static int iwx_join(const shz_wlan_join *bss)
{
    iwx_softc_t *sc = &g_iwx;
    iwx_leave();
    if (ensure_running() || bss->ssid_len > 32 || bss->beacon_interval > 4000 || (bss->bssid[0] & 1))
        return -1;
    unsigned ch = 0;
    for (unsigned i = 0; i < 51; i++)
        if (channel_freq(nvm_channel_list[i]) == bss->freq_mhz && (w.channels[i] & IWX_NVM_CHANNEL_VALID))
            ch = nvm_channel_list[i];
    if (!ch)
        return -1;
    if (w.scanning) {
        const struct iwx_umac_scan_abort ab = { 0 };
        iwx_cmd(ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC), &ab, sizeof(ab));
        scan_finished(-1);
    }
    w.bss = *bss;
    if (!w.bss.beacon_interval)
        w.bss.beacon_interval = 100;
    w.channel = (uint8_t)ch;
    w.qos = w.mfp = w.associated = 0;
    w.beacon_tsf = 0;
    w.beacon_gp2 = 0;

    if (phy_ctxt(IWX_FW_CTXT_ACTION_ADD))
        goto fail;
    w.flags |= FL_PHY;
    if (mac_ctxt(IWX_FW_CTXT_ACTION_ADD))
        goto fail;
    w.flags |= FL_MAC;
    if (binding(IWX_FW_CTXT_ACTION_ADD))
        goto fail;
    w.flags |= FL_BINDING;
    if (sta_cmd(0))
        goto fail;
    w.flags |= FL_STA;
    if (queue_enable())
        goto fail;
    w.flags |= FL_QUEUE;
    w.joined = 1;
    if (session_protect(IWX_FW_CTXT_ACTION_ADD))
        goto fail;
    return 0;
fail:
    kprintf(DEV ": could not join on channel %u (step flags %x)\n", ch, w.flags);
    w.dirty = 1;                                        /* partly built state: restart before the next use */
    w.joined = 0;
    sc->tx_enabled = 0;
    return -1;
}

static int iwx_assoc(const shz_wlan_assoc *a)
{
    if (!w.joined || g_iwx.fw_dead || w.dirty || !a->aid || a->aid > 2007)
        return -1;
    w.aid = a->aid;
    w.capability = a->capability;
    w.qos = !!a->qos;
    w.mfp = !!a->mfp;
    w.associated = 1;
    const struct iwx_mac_power_cmd power = { .id_and_color = ctx_id(), .keep_alive_seconds = 25 };
    struct iwx_mcast_filter_cmd mc;
    uint8_t mcast[(sizeof(mc) + 3) & ~3u];
    memset(mcast, 0, sizeof(mcast));
    memset(&mc, 0, sizeof(mc));
    mc.filter_own = 1;
    mc.pass_all = 1;
    memcpy(mc.bssid, w.bss.bssid, 6);
    memcpy(mcast, &mc, sizeof(mc));
    if (sta_cmd(1) || mac_ctxt(IWX_FW_CTXT_ACTION_MODIFY) || smart_fifo(1) ||
        iwx_cmd(IWX_MCAST_FILTER_CMD, mcast, sizeof(mcast)) ||
        iwx_cmd(IWX_MAC_PM_POWER_TABLE, &power, sizeof(power))) {
        w.dirty = 1;
        w.associated = 0;
        return -1;
    }
    w.tlc = !rate_scaling();
    return 0;
}

/* Probe request template: the firmware inserts the SSID and appends the per-band elements. */
static void fill_probe_req(struct iwx_scan_probe_req *p)
{
    static const uint8_t r24[] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 50, 4, 48, 72, 96, 108 };
    static const uint8_t r5[] = { 1, 8, 0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108 };
    uint8_t *b = p->buf;
    uint32_t at = 0;
    memset(p, 0, sizeof(*p));
    b[0] = 0x40;                                        /* management, probe request */
    memset(b + 4, 0xff, 6);
    memcpy(b + 10, w.mac, 6);
    memset(b + 16, 0xff, 6);
    at = 24;
    b[at++] = 0;                                        /* SSID element, empty */
    b[at++] = 0;
    p->mac_header.offset = 0;
    p->mac_header.len = (uint16_t)at;
    p->band_data[0].offset = (uint16_t)at;
    memcpy(b + at, r24, sizeof(r24));
    at += sizeof(r24);
    if (capa(IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT)) {
        b[at++] = 3;
        b[at++] = 1;
        b[at++] = 0;
    }
    p->band_data[0].len = (uint16_t)(at - p->band_data[0].offset);
    if (w.band5) {
        p->band_data[1].offset = (uint16_t)at;
        memcpy(b + at, r5, sizeof(r5));
        at += sizeof(r5);
        p->band_data[1].len = sizeof(r5);
    }
    p->common_data.offset = (uint16_t)at;
    p->common_data.len = 0;
}

#define IWX_SCAN_DWELL_ACTIVE  10
#define IWX_SCAN_DWELL_PASSIVE 110

/* The general parameters of scan versions 14 and 17 differ only in the name of the MAC id field (left 0). */
#define FILL_GENERAL(gp, gen_flags, bg)                                                       \
    do {                                                                                      \
        (gp)->flags = (gen_flags);                                                            \
        (gp)->adwell_default_social_chn = 10;                                                 \
        (gp)->adwell_default_2g = 2;                                                          \
        (gp)->adwell_default_5g = 8;                                                          \
        (gp)->adwell_max_budget = (bg) ? 100 : 300;                                           \
        (gp)->scan_priority = IWX_SCAN_PRIORITY_EXT_6;                                        \
        for (int l_ = 0; l_ < 2; l_++) {                                                      \
            (gp)->max_out_of_time[l_] = (bg) ? 120 : 0;                                       \
            (gp)->suspend_time[l_] = (bg) ? 120 : 0;                                          \
            (gp)->active_dwell[l_] = IWX_SCAN_DWELL_ACTIVE;                                   \
            (gp)->passive_dwell[l_] = IWX_SCAN_DWELL_PASSIVE;                                 \
        }                                                                                     \
    } while (0)

static union {
    struct iwx_scan_req_umac_v14 v14;
    struct iwx_scan_req_umac_v17 v17;
} scan_cmd;

static int iwx_scan(const shz_wlan_scan *req)
{
    iwx_softc_t *sc = &g_iwx;
    if (req->ssid_len > 32 || ensure_running())
        return -1;
    if (w.scanning)
        return 0;                                       /* the running scan answers this request too */
    const int v17 = cmd_ver(IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC) == 17;
    const int bg = w.associated;
    uint16_t gen = IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL | IWX_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE |
                   IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL;
    if (req->flags & SHZ_WLAN_SCAN_PASSIVE)
        gen |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE;
    const uint32_t ssid_bitmap = req->ssid_len ? 1u : 0;
    uint32_t len;
    memset(&scan_cmd, 0, sizeof(scan_cmd));
    if (v17) {
        struct iwx_scan_req_umac_v17 *c = &scan_cmd.v17;
        struct iwx_scan_channel_params_v7 *cp = &c->scan_params.channel_params;
        c->ooc_priority = IWX_SCAN_PRIORITY_EXT_6;
        FILL_GENERAL(&c->scan_params.general_params, gen, bg);
        c->scan_params.periodic_params.schedule[0].iter_count = 1;
        fill_probe_req(&c->scan_params.probe_params.preq);
        if (req->ssid_len) {
            c->scan_params.probe_params.direct_scan[0].id = 0;
            c->scan_params.probe_params.direct_scan[0].len = (uint8_t)req->ssid_len;
            memcpy(c->scan_params.probe_params.direct_scan[0].ssid, req->ssid, req->ssid_len);
        }
        const uint32_t max = sizeof(cp->channel_config) / sizeof(cp->channel_config[0]);
        uint32_t n = 0;
        for (unsigned i = 0; i < 51 && n < max && n < sc->fw.n_scan_channels; i++) {
            if (!(w.channels[i] & IWX_NVM_CHANNEL_VALID))
                continue;
            cp->channel_config[n].channel_num = nvm_channel_list[i];
            cp->channel_config[n].psd_20 = -128;
            cp->channel_config[n].iter_count = 1;
            cp->channel_config[n].flags =
                ssid_bitmap | (uint32_t)(i < 14 ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5) << IWX_CHAN_CFG_FLAGS_BAND_POS;
            n++;
        }
        cp->flags = IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER;
        cp->count = (uint8_t)n;
        cp->n_aps_override[0] = 10;
        cp->n_aps_override[1] = 2;
        len = sizeof(*c);
    } else {
        struct iwx_scan_req_umac_v14 *c = &scan_cmd.v14;
        struct iwx_scan_channel_params_v6 *cp = &c->scan_params.channel_params;
        c->ooc_priority = IWX_SCAN_PRIORITY_EXT_6;
        FILL_GENERAL(&c->scan_params.general_params, gen, bg);
        c->scan_params.periodic_params.schedule[0].iter_count = 1;
        fill_probe_req(&c->scan_params.probe_params.preq);
        if (req->ssid_len) {
            c->scan_params.probe_params.direct_scan[0].id = 0;
            c->scan_params.probe_params.direct_scan[0].len = (uint8_t)req->ssid_len;
            memcpy(c->scan_params.probe_params.direct_scan[0].ssid, req->ssid, req->ssid_len);
        }
        const uint32_t max = sizeof(cp->channel_config) / sizeof(cp->channel_config[0]);
        const int ext = api(IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER);
        uint32_t n = 0;
        for (unsigned i = 0; i < 51 && n < max && n < sc->fw.n_scan_channels; i++) {
            if (!(w.channels[i] & IWX_NVM_CHANNEL_VALID))
                continue;
            if (ext) {
                cp->channel_config[n].v2.channel_num = nvm_channel_list[i];
                cp->channel_config[n].v2.band = i < 14 ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
                cp->channel_config[n].v2.iter_count = 1;
            } else {
                cp->channel_config[n].v1.channel_num = nvm_channel_list[i];
                cp->channel_config[n].v1.iter_count = 1;
            }
            cp->channel_config[n].flags = ssid_bitmap;
            n++;
        }
        cp->flags = IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER;
        cp->count = (uint8_t)n;
        cp->n_aps_override[0] = 10;
        cp->n_aps_override[1] = 2;
        len = sizeof(*c);
    }
    w.scanning = 1;
    w.scan_done_pending = 0;
    w.scan_started = ticks_now();
    if (iwx_cmd(iwx_cmd_id(IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 0), &scan_cmd, len)) {
        w.scanning = 0;
        return -1;
    }
    return 0;
}

static int iwx_tx(const uint8_t *frame, uint32_t len, int protect)
{
    iwx_softc_t *sc = &g_iwx;
    if (!w.joined || w.dirty || sc->fw_dead || len < 24 || len > SHZ_WLAN_FRAME_MAX)
        return -1;
    const unsigned type = frame[0] & 0x0c;
    uint32_t hdrlen = 24;
    if (type == 0x08) {
        if ((frame[1] & 3) == 3)
            hdrlen += 6;
        if (frame[0] & 0x80)
            hdrlen += 2;
    } else if (type != 0x00) {
        return -1;
    }
    if (len < hdrlen)
        return -1;
    const int group = frame[4] & 1;
    if (protect && (group || w.key_pairwise < 0))
        return -1;                                      /* a station only encrypts with its pairwise key */
    const int eapol = type == 0x08 && !protect && len >= hdrlen + 8 && frame[hdrlen] == 0xaa &&
                      frame[hdrlen + 6] == 0x88 && frame[hdrlen + 7] == 0x8e;

    /* The time window the firmware holds the channel for has ended and authentication is still going on. */
    if (!w.associated && !w.te_active && session_protect(IWX_FW_CTXT_ACTION_ADD))
        return -1;

    /* Data to the AP is rate-scaled by the firmware; everything that must arrive goes at the lowest basic rate. */
    uint16_t flags = 0;
    uint32_t rate = 0;
    if (type != 0x08 || group || eapol || !w.tlc) {
        const int v2 = iwx_fw_notif_ver(&sc->fw, IWX_LONG_GROUP, IWX_TX_CMD) != IWX_FW_CMD_VER_UNKNOWN &&
                       iwx_fw_notif_ver(&sc->fw, IWX_LONG_GROUP, IWX_TX_CMD) > 6;
        flags |= IWX_TX_FLAGS_CMD_RATE;
        rate = IWX_RATE_MCS_ANT_A_MSK;
        if (is_2ghz())
            rate |= v2 ? IWX_RATE_MCS_CCK_MSK : IWX_RATE_MCS_CCK_MSK_V1 | IWX_RATE_1M_PLCP;
        else
            rate |= v2 ? IWX_RATE_MCS_LEGACY_OFDM_MSK : IWX_RATE_6M_PLCP;
    }
    if (eapol)
        flags |= IWX_TX_FLAGS_HIGH_PRI;
    if (!protect)
        flags |= IWX_TX_FLAGS_ENCRYPT_DIS;

    uint32_t assist = IWX_TX_CMD_OFFLD_MH_SIZE((hdrlen / 2) & IWX_TX_CMD_OFFLD_MH_MASK), pad = 0;
    if (hdrlen & 3) {
        pad = 4 - (hdrlen & 3);
        assist |= IWX_TX_CMD_OFFLD_PAD;
    }
    uint8_t cmd[sizeof(struct iwx_tx_cmd_gen3) + 32];
    uint32_t cmd_len;
    memset(cmd, 0, sizeof(cmd));
    if (sc->ax210) {
        struct iwx_tx_cmd_gen3 *t = (void *)cmd;
        t->len = (uint16_t)len;
        t->flags = flags;
        t->offload_assist = assist;
        t->rate_n_flags = rate;
        cmd_len = sizeof(*t);
    } else {
        struct iwx_tx_cmd_gen2 *t = (void *)cmd;
        t->len = (uint16_t)len;
        t->offload_assist = (uint16_t)assist;
        t->flags = flags;
        t->rate_n_flags = rate;
        cmd_len = sizeof(*t);
    }
    memcpy(cmd + cmd_len, frame, hdrlen);
    return iwx_tx_frame(cmd, cmd_len + hdrlen, pad, frame + hdrlen, len - hdrlen, (uint16_t)len);
}

static int iwx_radio(int on)
{
    if (!w.probed)
        return -1;
    if (on) {
        w.radio = 1;
        w.failures = 0;
        return ensure_running();
    }
    iwx_leave();
    stop();
    w.radio = 0;
    wlan_set_status("radio off");
    return 0;
}

static unsigned deliver(const wlan_up_t *up)
{
    unsigned n = 0;
    while (w.rxq_head != w.rxq_tail && n < RXQ_SLOTS) {
        const rxq_slot_t *s = &w.rxq[w.rxq_head];
        up->rx(s->frame, s->len, &s->info);
        w.rxq_head = (w.rxq_head + 1) % RXQ_SLOTS;
        n++;
    }
    return n;
}

static unsigned iwx_poll(const wlan_up_t *up)
{
    iwx_softc_t *sc = &g_iwx;
    unsigned n = 0;
    if (!w.probed || w.delivering)
        return 0;
    w.delivering = 1;
    for (int pass = 0; pass < 4; pass++) {
        if (sc->running)
            iwx_hw_poll();
        const unsigned got = deliver(up);
        n += got;
        if (got < RXQ_SLOTS - 1)
            break;
    }
    if (sc->running && w.scanning && ticks_now() - w.scan_started > 14000) {
        kprintf(DEV ": scan did not finish\n");
        sc->fw_dead = 1;
    }
    if (sc->running && sc->fw_dead) {
        const int was_joined = w.joined;
        stop();
        if (was_joined)
            w.link_lost_pending = 1;
        wlan_set_status("firmware error; restarts at the next scan");
    }
    if (w.scan_done_pending) {
        w.scan_done_pending = 0;
        up->scan_done(w.scan_status);
        n++;
    }
    if (w.link_lost_pending) {
        w.link_lost_pending = 0;
        up->link_lost();
        n++;
    }
    w.delivering = 0;
    return n;
}

static int iwx_match(const pci_dev_t *d) { return id_find(d) != 0; }

static int iwx_probe(const pci_dev_t *d, uint8_t mac[6])
{
    iwx_softc_t *sc = g_iwx_state;
    const iwx_id_t *id = id_find(d);
    if (!id || w.probed)
        return -1;
    if (!g_iwx_state) {
        if (!(g_iwx_state = kmalloc_large(sizeof *g_iwx_state)))
            return -1;
        memset(g_iwx_state, 0, sizeof *g_iwx_state);
        sc = g_iwx_state;
    }
    sc->pci = *d;
    sc->ax210 = !!(id->flags & IWX_ID_AX210);
    sc->integrated = !!(id->flags & IWX_ID_INTEGRATED);
    sc->uhb = !!(id->flags & IWX_ID_UHB);
    sc->imr = !!(id->flags & IWX_ID_IMR);
    sc->low_latency_xtal = !!(id->flags & IWX_ID_LOWLAT);
    sc->xtal_latency = id->xtal_latency;
    sc->ltr_delay = id->ltr_delay;
    sc->prph_mask = sc->ax210 ? 0x00ffffffu : 0x000fffffu;
    sc->umac_prph_offset = sc->ax210 ? 0x300000u : 0;
    sc->max_tfd = sc->ax210 ? IWX_TFD_QUEUE_SIZE_MAX_GEN3 : IWX_TFD_QUEUE_SIZE_MAX;
    forget_bss();

    const unsigned pm = pci_find_cap(d, 0x01), pcie = pci_find_cap(d, 0x10);
    if (pm) {
        const uint32_t pmcsr = pci_cfg_read32(d, pm + 4);
        if (pmcsr & 3) {
            pci_cfg_write32(d, pm + 4, pmcsr & ~0x8003u);           /* D0 */
            nic_msleep(20);
        }
    }
    if (!pcie) {
        kprintf(DEV ": no PCI Express capability\n");
        return -1;
    }
    sc->ltr_enabled = !!(pci_cfg_read32(d, pcie + 0x28) & (1u << 10));
    pci_cfg_write32(d, 0x40, pci_cfg_read32(d, 0x40) & ~0xff00u);   /* no PCI Tx retry timeout */
    pci_enable(d, 0, 1, 1);
    pci_intx_disable(d, 1);                             /* polled: the line is never asserted */
    sc->bar = nic_map_bar(d, 0, 0x2000, 0x10000);
    if (!sc->bar)
        return -1;
    sc->hw_rev = iwx_read32(IWX_CSR_HW_REV);
    sc->hw_rf_id = iwx_read32(IWX_CSR_HW_RF_ID);
    if (sc->hw_rev == 0xffffffffu)
        return -1;
    sc->hw_rev = (sc->hw_rev & 0xfff0) | (IWX_CSR_HW_REV_STEP(sc->hw_rev << 2) << 2);

    if (!choose_firmware(d->device, (uint16_t)(pci_cfg_read32(d, 0x2c) >> 16))) {
        wlan_set_status("this Intel Wi-Fi variant is not supported");
        kprintf(DEV ": unsupported adapter %x (hw rev %x, rf %x)\n", d->device, sc->hw_rev, sc->hw_rf_id);
        return -1;
    }
    if (load_files())
        goto fail_files;                                /* nothing started, the status line names the file */
    if (!w.rxq && !(w.rxq = kmalloc_large(sizeof(rxq_slot_t) * RXQ_SLOTS)))
        goto fail_files;
    if (iwx_alloc_rings())
        goto fail;
    if (start()) {
        wlan_set_status("adapter or firmware did not start (see kernel log)");
        goto fail;
    }
    /* The address is in CSR registers, valid once the firmware has run. */
    iwx_read_mac_address(w.mac);
    static const uint8_t zero[6];
    if (!memcmp(w.mac, zero, 6)) {
        kprintf(DEV ": no usable MAC address\n");
        stop();
        goto fail;
    }
    memcpy(mac, w.mac, 6);
    w.probed = w.radio = 1;
    wlan_set_status("ready");
    kprintf(DEV ": %x:%x ready, hw rev %x rf %x, MAC %02x:%02x:%02x:%02x:%02x:%02x\n", d->vendor, d->device,
            sc->hw_rev, sc->hw_rf_id, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return 0;
fail:
    iwx_free_rings();
fail_files:
    if (w.rxq)
        kfree_large(w.rxq);
    if (w.fw_file)
        kfree_large(w.fw_file);
    if (sc->pnvm_file)
        kfree_large(sc->pnvm_file);
    w.rxq = 0;
    w.fw_file = 0;
    sc->pnvm_file = 0;
    return -1;
}

const wlan_ops_t wlan_ops_iwx = {
    .name = "iwx",
    .match = iwx_match,
    .probe = iwx_probe,
    .radio = iwx_radio,
    .scan = iwx_scan,
    .join = iwx_join,
    .assoc = iwx_assoc,
    .set_key = iwx_set_key,
    .leave = iwx_leave,
    .tx = iwx_tx,
    .poll = iwx_poll,
};
#endif
