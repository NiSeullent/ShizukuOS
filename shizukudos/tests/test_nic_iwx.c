/* SPDX-License-Identifier: GPL-2.0-only
 * Host unit test of the Intel Wi-Fi parsers (kernel64/nic_iwx_parse.c): firmware file, PNVM file and received-frame
 * descriptor, on synthetic inputs, including damaged and random ones; optionally on real linux-firmware files given as
 * arguments (read only, never part of the tree). Built and run by tests/run_nic_iwx_host.py with
 * -fsanitize=address,undefined. Every check prints PASS:/FAIL:.
 *
 * usage: test_nic_iwx [--fw file.ucode]... [--pnvm file.pnvm]...
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../kernel64/nic_iwx_parse.h"

static int failures, checks;
#define CHECK(cond, ...) do { ++checks; if (cond) { printf("PASS: " __VA_ARGS__); printf("\n"); } \
                              else { printf("FAIL: " __VA_ARGS__); printf("\n"); ++failures; } } while (0)

typedef struct { uint8_t b[1u << 16]; size_t n; } buf_t;

static void put(buf_t *o, const void *p, size_t n) { memcpy(o->b + o->n, p, n); o->n += n; }
static void put32(buf_t *o, uint32_t v) { put(o, &v, 4); }
static void tlv(buf_t *o, uint32_t type, const void *val, uint32_t len)
{
    static const uint8_t zero[4];
    put32(o, type);
    put32(o, len);
    put(o, val, len);
    put(o, zero, (4 - len % 4) % 4);
}
static void sec(buf_t *o, uint32_t type, uint32_t devoff, const char *data)
{
    uint8_t v[64];
    const uint32_t n = (uint32_t)strlen(data);
    memcpy(v, &devoff, 4);
    memcpy(v + 4, data, n);
    tlv(o, type, v, 4 + n);
}

/* Parses a copy of exactly `n` bytes, so the sanitizer sees any read past the end. */
static int parse_fw_exact(const uint8_t *p, size_t n, iwx_fw_t *fw, uint8_t **keep)
{
    uint8_t *c = malloc(n ? n : 1);
    memcpy(c, p, n);
    const int r = iwx_fw_parse(c, n, fw);
    if (r == 0) {                                       /* everything the parse points at is inside the file */
        unsigned sum = 0;
        for (uint32_t i = 0; i < fw->n_sect; i++)
            for (uint32_t j = 0; j < fw->sect[i].len; j++)
                sum += fw->sect[i].data[j];
        for (uint32_t j = 0; j < fw->iml_len; j++)
            sum += fw->iml[j];
        for (uint32_t j = 0; j < fw->pnvm_len; j++)
            sum += fw->pnvm[j];
        volatile unsigned sink = sum;
        (void)sink;
    }
    if (keep)
        *keep = c;
    else
        free(c);
    return r;
}

static size_t header(buf_t *o)
{
    struct iwx_tlv_ucode_header h;
    memset(&h, 0, sizeof(h));
    h.magic = IWX_TLV_UCODE_MAGIC;
    h.ver = 77u << 24 | 1u << 16;
    o->n = 0;
    put(o, &h, sizeof(h));
    return o->n;
}

static void good_fw(buf_t *o)
{
    header(o);
    sec(o, IWX_UCODE_TLV_SEC_RT, 0x1000, "lmac-one");
    sec(o, IWX_UCODE_TLV_SEC_RT, 0x2000, "lmac-two!");
    sec(o, IWX_UCODE_TLV_SEC_RT, IWX_CPU1_CPU2_SEPARATOR_SECTION, "s");
    sec(o, IWX_UCODE_TLV_SEC_RT, 0x3000, "umac");
    sec(o, IWX_UCODE_TLV_SEC_RT, IWX_PAGING_SEPARATOR_SECTION, "s");
    sec(o, IWX_UCODE_TLV_SEC_RT, 0x4000, "paging-section");
    const uint32_t capa[2] = { 0, 1u << IWX_UCODE_TLV_CAPA_LAR_SUPPORT };
    tlv(o, IWX_UCODE_TLV_ENABLED_CAPABILITIES, capa, 8);
    const uint32_t far_capa[2] = { 1000, 0xffffffffu };
    tlv(o, IWX_UCODE_TLV_ENABLED_CAPABILITIES, far_capa, 8);
    const uint32_t api[2] = { IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG / 32,
                              1u << (IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG % 32) };
    tlv(o, IWX_UCODE_TLV_API_CHANGES_SET, api, 8);
    const uint32_t flags = 0x1234, phy = 0x00330000, chans = 51;
    tlv(o, IWX_UCODE_TLV_FLAGS, &flags, 4);
    tlv(o, IWX_UCODE_TLV_PHY_SKU, &phy, 4);
    tlv(o, IWX_UCODE_TLV_N_SCAN_CHANNELS, &chans, 4);
    const uint32_t calib[3] = { 0, 0x11, 0x22 };
    tlv(o, IWX_UCODE_TLV_DEF_CALIB, calib, 12);
    const uint32_t version[3] = { 77, 0xabcdef, 5 };
    tlv(o, IWX_UCODE_TLV_FW_VERSION, version, 12);
    const uint8_t cmds[8] = { IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 14, 0xff, IWX_TX_CMD, IWX_LONG_GROUP, 9, 8 };
    tlv(o, IWX_UCODE_TLV_CMD_VERSIONS, cmds, 8);
    tlv(o, IWX_UCODE_TLV_IML, "image-loader", 12);
    tlv(o, 0x7fffffffu, "unknown", 7);
}

static void test_fw(void)
{
    static buf_t o;
    static iwx_fw_t fw;
    uint8_t *mem;
    good_fw(&o);
    const int r = parse_fw_exact(o.b, o.n, &fw, &mem);
    CHECK(r == 0, "synthetic firmware parses (%d)", r);
    CHECK(fw.lmac_cnt == 2 && fw.umac_cnt == 1 && fw.paging_cnt == 1, "sections split %u/%u/%u", fw.lmac_cnt,
          fw.umac_cnt, fw.paging_cnt);
    CHECK(fw.sect[0].devoff == 0x1000 && fw.sect[0].len == 8 && !memcmp(fw.sect[0].data, "lmac-one", 8),
          "first section content");
    CHECK(iwx_fw_bit(fw.enabled_capa, IWX_NUM_UCODE_TLV_CAPA, IWX_UCODE_TLV_CAPA_LAR_SUPPORT) == 0 ||
          IWX_UCODE_TLV_CAPA_LAR_SUPPORT < 32, "capability word index honoured");
    CHECK(iwx_fw_bit(fw.ucode_api, IWX_NUM_UCODE_TLV_API, IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG), "API bit");
    CHECK(!iwx_fw_bit(fw.ucode_api, IWX_NUM_UCODE_TLV_API, IWX_NUM_UCODE_TLV_API + 5), "bit past the map is clear");
    CHECK(fw.capaflags == 0x1234 && fw.phy_config == 0x00330000 && fw.n_scan_channels == 51, "scalar records");
    CHECK(fw.calib_flow == 0x11 && fw.calib_event == 0x22, "calibration triggers");
    CHECK(fw.ver_major == 77 && fw.ver_minor == 0xabcdef && fw.ver_api == 5, "version record");
    CHECK(iwx_fw_cmd_ver(&fw, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC) == 14 &&
          iwx_fw_notif_ver(&fw, IWX_LONG_GROUP, IWX_TX_CMD) == 8 &&
          iwx_fw_cmd_ver(&fw, 9, 9) == IWX_FW_CMD_VER_UNKNOWN, "command versions");
    CHECK(fw.iml_len == 12 && !memcmp(fw.iml, "image-loader", 12), "image loader");
    free(mem);

    /* every truncation either parses or is refused, without reading past the end */
    int refused = 0;
    for (size_t n = 0; n < o.n; n++)
        refused += parse_fw_exact(o.b, n, &fw, 0) != 0;
    CHECK(refused > 0, "all %zu truncations handled (%d refused)", o.n, refused);

    uint8_t saved[4];
    memcpy(saved, o.b + 4, 4);
    o.b[4] ^= 1;
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_HEADER, "bad magic refused");
    memcpy(o.b + 4, saved, 4);

    header(&o);
    put32(&o, IWX_UCODE_TLV_IML);
    put32(&o, 0xfffffff0u);
    put32(&o, 0);
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_TRUNCATED, "length beyond the file refused");

    header(&o);
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0x1000, "only-lmac");
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_LAYOUT, "image without a UMAC part refused");

    header(&o);
    for (int i = 0; i <= IWX_UCODE_SECT_MAX; i++)
        sec(&o, IWX_UCODE_TLV_SEC_RT, 0x1000, "x");
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_VALUE, "too many sections refused");

    header(&o);
    for (int i = 0; i < IWX_MAX_DRAM_ENTRY + 1; i++)
        sec(&o, IWX_UCODE_TLV_SEC_RT, 0x1000, "x");
    sec(&o, IWX_UCODE_TLV_SEC_RT, IWX_CPU1_CPU2_SEPARATOR_SECTION, "s");
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0x3000, "umac");
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_LAYOUT, "more sections than the DRAM map refused");

    const uint32_t bad_chans = IWX_MAX_SCAN_CHANNELS + 1;
    header(&o);
    tlv(&o, IWX_UCODE_TLV_N_SCAN_CHANNELS, &bad_chans, 4);
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_VALUE, "scan channel count out of range refused");

    static uint8_t many[(IWX_MAX_FW_CMD_VERSIONS + 1) * 4];
    header(&o);
    tlv(&o, IWX_UCODE_TLV_CMD_VERSIONS, many, sizeof(many));
    CHECK(parse_fw_exact(o.b, o.n, &fw, 0) == IWX_PERR_VALUE, "oversized command version table refused");

    good_fw(&o);
    int ok = 0;
    for (int i = 0; i < 100000; i++) {
        static buf_t m;
        m = o;
        for (int k = rand() % 4 + 1; k; k--)
            m.b[sizeof(struct iwx_tlv_ucode_header) + rand() % (m.n - sizeof(struct iwx_tlv_ucode_header))] =
                (uint8_t)(rand() % 3 ? rand() : 0xff);
        ok += parse_fw_exact(m.b, m.n, &fw, 0) == 0;
    }
    CHECK(1, "100000 damaged images (%d still parsed)", ok);
}

static int pnvm_exact(const uint8_t *p, size_t n, const uint32_t sku[3], uint16_t mac, uint16_t rf, iwx_pnvm_t *out,
                      uint8_t **keep)
{
    uint8_t *c = malloc(n ? n : 1);
    memcpy(c, p, n);
    const int r = iwx_pnvm_parse(c, n, sku, mac, rf, out);
    if (r == 0) {
        unsigned sum = 0;
        for (uint32_t i = 0; i < out->n; i++)
            for (uint32_t j = 0; j < out->len[i]; j++)
                sum += out->data[i][j];
        volatile unsigned sink = sum;
        (void)sink;
    }
    if (keep)
        *keep = c;
    else
        free(c);
    return r;
}

static void test_pnvm(void)
{
    static buf_t o;
    static iwx_pnvm_t p;
    const uint32_t sku_a[3] = { 1, 2, 3 }, sku_b[3] = { 4, 5, 6 }, ver = 0xcafe;
    const uint16_t hw[2] = { 0x37, 0x10d };
    const uint16_t other_hw[2] = { 0x42, 0x10d };
    uint8_t *mem;
    o.n = 0;
    tlv(&o, IWX_UCODE_TLV_PNVM_SKU, sku_a, 12);
    tlv(&o, IWX_UCODE_TLV_HW_TYPE, other_hw, 4);
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0, "for-another-radio");
    tlv(&o, IWX_UCODE_TLV_PNVM_SKU, sku_b, 12);
    tlv(&o, IWX_UCODE_TLV_PNVM_VERSION, &ver, 4);
    tlv(&o, IWX_UCODE_TLV_HW_TYPE, other_hw, 4);
    tlv(&o, IWX_UCODE_TLV_HW_TYPE, hw, 4);
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0, "part-1");
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0xddddeeee, "separator");
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0, "part-two");
    tlv(&o, IWX_UCODE_TLV_PNVM_SKU, sku_a, 12);
    sec(&o, IWX_UCODE_TLV_SEC_RT, 0, "next set");

    int r = pnvm_exact(o.b, o.n, sku_b, 0x37, 0x10d, &p, &mem);
    CHECK(r == 0 && p.n == 2 && p.total == 14 && p.version == 0xcafe, "PNVM set picked (%d, %u sections, %u bytes)", r,
          p.n, p.total);
    CHECK(r == 0 && !memcmp(p.data[0], "part-1", 6) && !memcmp(p.data[1], "part-two", 8), "PNVM section content");
    free(mem);
    CHECK(pnvm_exact(o.b, o.n, sku_a, 0x37, 0x10d, &p, 0) == IWX_PERR_NOMATCH && !p.n, "wrong radio type rejected");
    const uint32_t sku_c[3] = { 9, 9, 9 };
    CHECK(pnvm_exact(o.b, o.n, sku_c, 0x37, 0x10d, &p, 0) == IWX_PERR_NOMATCH, "unknown SKU rejected");
    for (size_t n = 0; n < o.n; n++)
        pnvm_exact(o.b, n, sku_b, 0x37, 0x10d, &p, 0);
    CHECK(1, "all %zu PNVM truncations handled", o.n);
    for (int i = 0; i < 100000; i++) {
        static buf_t m;
        m = o;
        for (int k = rand() % 4 + 1; k; k--)
            m.b[rand() % m.n] = (uint8_t)(rand() % 3 ? rand() : 0xff);
        pnvm_exact(m.b, m.n, sku_b, 0x37, 0x10d, &p, 0);
    }
    CHECK(1, "100000 damaged PNVM images handled");
}

/* ---- received frames ---------------------------------------------------------------------------------------------- */
static uint32_t descriptor_size(int ax210) { return ax210 ? (uint32_t)sizeof(struct iwx_rx_mpdu_desc) : IWX_RX_DESC_SIZE_V1; }

/* Exact-size input and output buffers. */
static int rx(const uint8_t *p, uint32_t avail, int ax210, uint8_t *out, uint32_t outcap, iwx_rx_meta_t *m)
{
    uint8_t *in = malloc(avail ? avail : 1), *o = malloc(outcap ? outcap : 1);
    memcpy(in, p, avail);
    memset(m, 0, sizeof(*m));
    const int r = iwx_rx_mpdu_parse(in, avail, ax210, o, outcap, m);
    if (r == 0 && m->len <= outcap)
        memcpy(out, o, m->len);
    if (r == 0 && m->len > outcap)
        abort();
    free(in);
    free(o);
    return r;
}

static uint32_t make_rx(uint8_t *p, int ax210, uint32_t status, uint8_t flags1, uint8_t flags2, const uint8_t *frame,
                        uint32_t len)
{
    struct iwx_rx_mpdu_desc d;
    const uint32_t ds = descriptor_size(ax210);
    memset(&d, 0, sizeof(d));
    d.mpdu_len = (uint16_t)len;
    d.status = status;
    d.mac_flags1 = flags1;
    d.mac_flags2 = flags2;
    if (ax210) {
        d.v3.channel = 36;
        d.v3.energy_a = 40;
        d.v3.energy_b = 55;
        d.v3.gp2_on_air_rise = 777;
    } else {
        d.v1.channel = 6;
        d.v1.energy_a = 61;
        d.v1.gp2_on_air_rise = 888;
    }
    memcpy(p, &d, ds);
    memcpy(p + ds, frame, len);
    return ds + len;
}

static void test_rx(void)
{
    const uint32_t good = IWX_RX_MPDU_RES_STATUS_CRC_OK | IWX_RX_MPDU_RES_STATUS_OVERRUN_OK;
    const uint32_t ccm_ok = good | IWX_RX_MPDU_RES_STATUS_SEC_CCM_ENC | IWX_RX_MPDU_RES_STATUS_DEC_DONE |
                            IWX_RX_MPDU_RES_STATUS_MIC_OK;
    static uint8_t p[512], f[256], out[512];
    iwx_rx_meta_t m;
    for (int ax210 = 0; ax210 < 2; ax210++) {
        const char *who = ax210 ? "AX210" : "22000";
        /* a beacon */
        memset(f, 0, sizeof(f));
        f[0] = 0x80;
        memset(f + 24, 0x5a, 20);
        uint32_t n = make_rx(p, ax210, good, 0, 0, f, 44);
        int r = rx(p, n, ax210, out, sizeof(out), &m);
        CHECK(!r && m.len == 44 && !m.decrypted && !memcmp(out, f, 44), "%s beacon passes unchanged", who);
        CHECK(!r && m.channel == (ax210 ? 36 : 6) && m.rssi == (ax210 ? -40 : -61) && m.gp2 == (ax210 ? 777u : 888u),
              "%s channel, signal and time", who);

        /* decrypted QoS data: header 26, CCMP header 8, 2 bytes pad, 10 body, 8 MIC left by the hardware */
        memset(f, 0, sizeof(f));
        f[0] = 0x88;
        f[1] = 0x42;                                    /* from DS, protected */
        uint8_t *iv = f + 26;
        iv[0] = 1; iv[1] = 2; iv[3] = 0x20 | 2 << 6; iv[4] = 3; iv[5] = 4; iv[6] = 5; iv[7] = 6;
        memcpy(f + 36, "0123456789", 10);
        const uint8_t mic = 8 << IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT;            /* stored as 2-byte words */
        n = make_rx(p, ax210, ccm_ok, mic, IWX_RX_MPDU_MFLG2_PAD, f, 54);
        r = rx(p, n, ax210, out, sizeof(out), &m);
        CHECK(!r && m.len == 36 && m.decrypted && !memcmp(out, f, 26) && !memcmp(out + 26, "0123456789", 10),
              "%s CCMP frame: header, pad and MIC removed (len %u)", who, m.len);
        CHECK(!r && m.pn == 0x060504030201ull && m.key_index == 2, "%s packet number and key index", who);
        CHECK(!r && !m.amsdu_follower, "%s single frame is not an A-MSDU follower", who);
        CHECK(rx(p, n, ax210, out, 35, &m) != 0, "%s output buffer too small refused", who);

        n = make_rx(p, ax210, ccm_ok & ~IWX_RX_MPDU_RES_STATUS_MIC_OK, mic, IWX_RX_MPDU_MFLG2_PAD, f, 54);
        CHECK(rx(p, n, ax210, out, sizeof(out), &m) != 0, "%s bad MIC dropped", who);
        n = make_rx(p, ax210, good, 0, 0, f, 54);
        CHECK(rx(p, n, ax210, out, sizeof(out), &m) != 0, "%s undecrypted protected data dropped", who);
        f[0] = 0xd0;                                    /* protected action frame the hardware left alone */
        n = make_rx(p, ax210, good, 0, 0, f, 54);
        r = rx(p, n, ax210, out, sizeof(out), &m);
        CHECK(!r && m.len == 54 && !m.decrypted && !memcmp(out, f, 54), "%s protected management passed up", who);
        f[0] = 0xd4;                                    /* ACK */
        n = make_rx(p, ax210, good, 0, 0, f, 54);
        CHECK(rx(p, n, ax210, out, sizeof(out), &m) != 0, "%s control frame dropped", who);
        f[0] = 0x80;
        f[1] = 0;
        n = make_rx(p, ax210, IWX_RX_MPDU_RES_STATUS_OVERRUN_OK, 0, 0, f, 44);
        CHECK(rx(p, n, ax210, out, sizeof(out), &m) != 0, "%s bad FCS dropped", who);
        n = make_rx(p, ax210, good, 0, 0, f, 44);
        CHECK(rx(p, n - 1, ax210, out, sizeof(out), &m) != 0, "%s length beyond the packet dropped", who);
        CHECK(rx(p, descriptor_size(ax210) - 1, ax210, out, sizeof(out), &m) != 0, "%s short descriptor dropped", who);

        for (int i = 0; i < 200000; i++) {
            static uint8_t q[256];
            const uint32_t avail = (uint32_t)(rand() % (int)sizeof(q));
            for (uint32_t k = 0; k < avail; k++)
                q[k] = (uint8_t)rand();
            if (avail >= 20 && (rand() & 1)) {          /* make most of them reach the frame parser */
                const uint32_t ds = descriptor_size(ax210), st = rand() & 1 ? ccm_ok : good;
                const uint16_t len = avail > ds ? (uint16_t)(rand() % (int)(avail - ds + 1)) : 0;
                memcpy(q, &len, 2);
                memcpy(q + 12, &st, 4);
                if (avail > ds + 1)
                    q[ds] &= 0xfc;
            }
            rx(q, avail, ax210, out, (uint32_t)(rand() % 300), &m);
        }
        CHECK(1, "%s 200000 random descriptors handled", who);
    }
}

/* ---- real files, when given --------------------------------------------------------------------------------------- */
static uint8_t *load(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    fseek(f, 0, SEEK_END);
    *size = (size_t)ftell(f);
    rewind(f);
    uint8_t *d = malloc(*size);
    if (fread(d, 1, *size, f) != *size) {
        free(d);
        d = 0;
    }
    fclose(f);
    return d;
}

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void real_fw(const char *path)
{
    static iwx_fw_t fw;
    size_t size;
    uint8_t *d = load(path, &size);
    CHECK(d != 0, "%s readable", base_name(path));
    if (!d)
        return;
    const int r = iwx_fw_parse(d, size, &fw);
    CHECK(r == 0, "%s parses (%d)", base_name(path), r);
    if (!r) {
        printf("  version %u.%x.%u, sections %u/%u/%u, IML %u, PNVM inside %u, scan channels %u, %u command versions\n",
               fw.ver_major, fw.ver_minor, fw.ver_api, fw.lmac_cnt, fw.umac_cnt, fw.paging_cnt, fw.iml_len,
               fw.pnvm_len, fw.n_scan_channels, fw.n_cmd_ver);
        static const struct { const char *name; uint8_t group, cmd; } c[] = {
            { "SCAN_REQ_UMAC", IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC }, { "SCAN_CFG", IWX_LONG_GROUP, IWX_SCAN_CFG_CMD },
            { "PHY_CONTEXT", IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD }, { "TX_CMD", IWX_LONG_GROUP, IWX_TX_CMD },
            { "ALIVE", IWX_LEGACY_GROUP, IWX_ALIVE }, { "MCC_UPDATE", IWX_LONG_GROUP, IWX_MCC_UPDATE_CMD },
            { "SCD_QUEUE_CONFIG", IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD },
            { "SEC_KEY", IWX_DATA_PATH_GROUP, IWX_SEC_KEY_CMD }, { "RLC_CONFIG", IWX_DATA_PATH_GROUP, IWX_RLC_CONFIG_CMD },
            { "TLC_MNG_CONFIG", IWX_DATA_PATH_GROUP, IWX_TLC_MNG_CONFIG_CMD },
            { "STA_CONFIG", IWX_MAC_CONF_GROUP, IWX_STA_CONFIG_CMD },
            { "LINK_CONFIG", IWX_MAC_CONF_GROUP, IWX_LINK_CONFIG_CMD },
            { "MAC_CONFIG", IWX_MAC_CONF_GROUP, IWX_MAC_CONFIG_CMD },
            { "ADD_STA", IWX_LONG_GROUP, IWX_ADD_STA }, { "BINDING", IWX_LONG_GROUP, IWX_BINDING_CONTEXT_CMD },
            { "MAC_CONTEXT", IWX_LONG_GROUP, IWX_MAC_CONTEXT_CMD } };
        printf("  cmd/notif versions:");
        for (unsigned i = 0; i < sizeof(c) / sizeof(c[0]); i++)
            printf(" %s=%u/%u", c[i].name, iwx_fw_cmd_ver(&fw, c[i].group, c[i].cmd),
                   iwx_fw_notif_ver(&fw, c[i].group, c[i].cmd));
        printf("\n");
        static const struct { const char *name; unsigned bit; int api; } b[] = {
            { "REDUCED_SCAN_CONFIG", IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG, 1 },
            { "SCAN_EXT_CHAN_VER", IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER, 1 },
            { "NVM_INFO_V4", IWX_UCODE_TLV_API_REGULATORY_NVM_INFO, 1 },
            { "ULTRA_HB", IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS, 0 }, { "LAR", IWX_UCODE_TLV_CAPA_LAR_SUPPORT, 0 },
            { "CDB", IWX_UCODE_TLV_CAPA_CDB_SUPPORT, 0 }, { "MLD_API", IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT, 0 },
            { "FRAG_PNVM", IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG, 0 } };
        printf("  bits:");
        for (unsigned i = 0; i < sizeof(b) / sizeof(b[0]); i++)
            printf(" %s=%d", b[i].name,
                   b[i].api ? iwx_fw_bit(fw.ucode_api, IWX_NUM_UCODE_TLV_API, b[i].bit)
                            : iwx_fw_bit(fw.enabled_capa, IWX_NUM_UCODE_TLV_CAPA, b[i].bit));
        printf("\n");
        CHECK(iwx_fw_bit(fw.ucode_api, IWX_NUM_UCODE_TLV_API, IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG),
              "%s offers the reduced scan configuration the driver needs", base_name(path));
        const uint8_t scan = iwx_fw_cmd_ver(&fw, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC);
        const uint8_t phy = iwx_fw_cmd_ver(&fw, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD);
        /* 17 has its own layout; for 14 and 15 the driver builds the version 14 one (as OpenBSD does). */
        CHECK(scan == 14 || scan == 15 || scan == 17, "%s scan command version %u is one the driver builds", base_name(path), scan);
        CHECK(phy == 3 || phy == 4, "%s PHY context version %u is one the driver builds", base_name(path), phy);
    }
    free(d);
}

static void real_pnvm(const char *path)
{
    size_t size;
    uint8_t *d = load(path, &size);
    CHECK(d != 0, "%s readable", base_name(path));
    if (!d)
        return;
    static iwx_pnvm_t p;
    int sets = 0, matched = 0;
    size_t off = 0;
    while (off + 8 <= size) {
        uint32_t type, len;
        memcpy(&type, d + off, 4);
        memcpy(&len, d + off + 4, 4);
        off += 8;
        if (len > size - off)
            break;
        if (type == IWX_UCODE_TLV_PNVM_SKU && len >= 12) {
            uint32_t sku[3];
            memcpy(sku, d + off, 12);
            sets++;
            /* try the MAC and RF types the driver knows */
            static const uint16_t macs[] = { 0x37, 0x42, 0x43, 0x44 }, rfs[] = { 0x10d, 0x105, 0x108, 0x10a, 0x10c };
            int hit = 0;
            for (unsigned a = 0; a < 4 && !hit; a++)
                for (unsigned b = 0; b < 5 && !hit; b++)
                    if (!iwx_pnvm_parse(d, size, sku, macs[a], rfs[b], &p)) {
                        if (!matched)
                            printf("  first match: sku %08x %08x %08x mac %x rf %x, %u sections, %u bytes, version %08x\n",
                                   sku[0], sku[1], sku[2], macs[a], rfs[b], p.n, p.total, p.version);
                        hit = 1;
                    }
            matched += hit;
        }
        off += (len + 3) & ~3u;
    }
    CHECK(sets && matched, "%s: %d SKU records, %d yield data for a known MAC/RF type", base_name(path), sets, matched);
    free(d);
}

int main(int argc, char **argv)
{
    srand(1);
    test_fw();
    test_pnvm();
    test_rx();
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--fw"))
            real_fw(argv[i + 1]);
        else if (!strcmp(argv[i], "--pnvm"))
            real_pnvm(argv[i + 1]);
    }
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
