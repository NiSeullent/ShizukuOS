/* SPDX-License-Identifier: GPL-2.0-only
 * TEST ONLY radio: a simulated 802.11 station for emulators, active only with the boot flag `shz.wlansim`.
 *
 * One wired controller (virtio-net, e1000, ...) is taken over as the "air": every 802.11 frame travels inside an Ethernet
 * frame of the local experimental EtherType 0x88B5 to or from the host access point simulator
 * (shizukudos/tests/wlan_ap_sim.py). `shz.wlansim` takes the first wired controller; `shz.wlansim=net_virtio` (a driver
 * name of nic_core.c) picks that one, so that another controller can stay the wired interface.
 *
 * CCMP is done here in software (AES-128-CCM) so that the keys the user-space supplicant derives are really exercised
 * over the air. The AES is a plain table implementation without side-channel hardening, adequate for a test radio only.
 *
 * Transport header after the 14-byte Ethernet header (all little-endian):
 *   u8 version(1), u8 type, u16 freq_mhz, s8 rssi_dbm, u8 flags(0), u16 total_len, u16 offset, u16 msg_id, data...
 * A message larger than one Ethernet payload is split; fragments are sent back to back, in order.
 */
#include "wlan.h"

#ifdef SHZ_STANDALONE
/* CCMP-BEGIN (compiled and checked against the IEEE test vector by tests/test_wlan_ap_sim.py) */
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,
    0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,
    0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,
    0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,
    0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,
    0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

typedef struct { uint8_t rk[176]; } aes128_t;

static uint8_t xtime(uint8_t x) { return (uint8_t)(x << 1 ^ ((x >> 7) * 0x1b)); }

static void aes128_init(aes128_t *a, const uint8_t key[16])
{
    unsigned i;
    uint8_t rcon = 1;
    for (i = 0; i < 16; ++i)
        a->rk[i] = key[i];
    for (i = 16; i < 176; i += 4) {
        uint8_t t0 = a->rk[i - 4], t1 = a->rk[i - 3], t2 = a->rk[i - 2], t3 = a->rk[i - 1];
        if (!(i % 16)) {
            const uint8_t s = t0;
            t0 = (uint8_t)(sbox[t1] ^ rcon);
            t1 = sbox[t2];
            t2 = sbox[t3];
            t3 = sbox[s];
            rcon = xtime(rcon);
        }
        a->rk[i] = a->rk[i - 16] ^ t0;
        a->rk[i + 1] = a->rk[i - 15] ^ t1;
        a->rk[i + 2] = a->rk[i - 14] ^ t2;
        a->rk[i + 3] = a->rk[i - 13] ^ t3;
    }
}

static void aes128_block(const aes128_t *a, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16], t[16];
    unsigned i, round;
    for (i = 0; i < 16; ++i)
        s[i] = in[i] ^ a->rk[i];
    for (round = 1; round <= 10; ++round) {
        for (i = 0; i < 16; ++i)
            t[i] = sbox[s[(i + 4 * (i & 3)) & 15]];     /* SubBytes + ShiftRows on the column-major state */
        if (round < 10) {
            for (i = 0; i < 16; i += 4) {
                const uint8_t x = t[i] ^ t[i + 1] ^ t[i + 2] ^ t[i + 3];
                s[i] = (uint8_t)(t[i] ^ x ^ xtime(t[i] ^ t[i + 1]));
                s[i + 1] = (uint8_t)(t[i + 1] ^ x ^ xtime(t[i + 1] ^ t[i + 2]));
                s[i + 2] = (uint8_t)(t[i + 2] ^ x ^ xtime(t[i + 2] ^ t[i + 3]));
                s[i + 3] = (uint8_t)(t[i + 3] ^ x ^ xtime(t[i + 3] ^ t[i]));
            }
        } else {
            for (i = 0; i < 16; ++i)
                s[i] = t[i];
        }
        for (i = 0; i < 16; ++i)
            s[i] ^= a->rk[16 * round + i];
    }
    for (i = 0; i < 16; ++i)
        out[i] = s[i];
}

static void cbc_mac(const aes128_t *a, uint8_t x[16], unsigned *fill, const uint8_t *p, uint32_t n)
{
    while (n--) {
        x[(*fill)++] ^= *p++;
        if (*fill == 16) {
            aes128_block(a, x, x);
            *fill = 0;
        }
    }
}

static void cbc_pad(const aes128_t *a, uint8_t x[16], unsigned *fill)
{
    if (*fill) {
        aes128_block(a, x, x);
        *fill = 0;
    }
}

/* CCM with an 8-byte tag and a 2-byte length field, in place. aad_len <= 32. Returns -1 when a decrypted tag differs. */
static int ccm8(const aes128_t *a, const uint8_t nonce[13], const uint8_t *aad, uint32_t aad_len, uint8_t *data, uint32_t len,
                uint8_t tag[8], int decrypt)
{
    uint8_t x[16], ctr[16], ks[16], hdr[2];
    unsigned fill = 0, i;
    uint32_t off, n;
    uint8_t diff = 0;

    x[0] = 0x59;                                        /* Adata, tag 8, L = 2 */
    for (i = 0; i < 13; ++i)
        x[1 + i] = nonce[i];
    x[14] = (uint8_t)(len >> 8);
    x[15] = (uint8_t)len;
    aes128_block(a, x, x);
    hdr[0] = 0;
    hdr[1] = (uint8_t)aad_len;
    cbc_mac(a, x, &fill, hdr, 2);
    cbc_mac(a, x, &fill, aad, aad_len);
    cbc_pad(a, x, &fill);

    ctr[0] = 1;
    for (i = 0; i < 13; ++i)
        ctr[1 + i] = nonce[i];
    for (off = 0; off < len; off += n) {
        const uint32_t block = off / 16 + 1;
        n = len - off < 16 ? len - off : 16;
        ctr[14] = (uint8_t)(block >> 8);
        ctr[15] = (uint8_t)block;
        aes128_block(a, ctr, ks);
        if (!decrypt)
            cbc_mac(a, x, &fill, data + off, n);
        for (i = 0; i < n; ++i)
            data[off + i] ^= ks[i];
        if (decrypt)
            cbc_mac(a, x, &fill, data + off, n);
    }
    cbc_pad(a, x, &fill);
    ctr[14] = ctr[15] = 0;
    aes128_block(a, ctr, ks);
    for (i = 0; i < 8; ++i) {
        const uint8_t t = x[i] ^ ks[i];
        if (decrypt)
            diff |= (uint8_t)(t ^ tag[i]);
        else
            tag[i] = t;
    }
    return diff ? -1 : 0;
}

/* Length of the MAC header of a data or management frame of `len` bytes; 0 when it does not fit. */
static uint32_t ccmp_hdrlen(const uint8_t *f, uint32_t len)
{
    uint32_t n = 24;
    if (len < n)
        return 0;
    if ((f[0] & 0x0c) == 0x08) {
        if ((f[1] & 3) == 3)
            n += 6;
        if (f[0] & 0x80)
            n += (f[1] & 0x80) ? 6 : 2;                 /* QoS Control, HT Control */
    } else if (f[1] & 0x80) {
        n += 4;
    }
    return len < n ? 0 : n;
}

/* Additional authenticated data and nonce of IEEE 802.11 12.5.3.3. Returns the AAD length. */
static uint32_t ccmp_aad(const uint8_t *f, uint64_t pn, uint8_t aad[32], uint8_t nonce[13])
{
    const int data = (f[0] & 0x0c) == 0x08, a4 = data && (f[1] & 3) == 3, qos = data && (f[0] & 0x80);
    const uint8_t *qc = f + (a4 ? 30 : 24);
    uint32_t n = 0, i;
    aad[n++] = data ? (uint8_t)(f[0] & 0x8f) : f[0];
    aad[n++] = (uint8_t)((f[1] & (qos ? 0x47 : 0xc7)) | 0x40);
    for (i = 4; i < 22; ++i)
        aad[n++] = f[i];
    aad[n++] = f[22] & 0x0f;
    aad[n++] = 0;
    if (a4)
        for (i = 24; i < 30; ++i)
            aad[n++] = f[i];
    if (qos) {
        aad[n++] = qc[0] & 0x0f;
        aad[n++] = 0;
    }
    nonce[0] = (uint8_t)((qos ? qc[0] & 0x0f : 0) | (data ? 0 : 0x10));
    for (i = 0; i < 6; ++i)
        nonce[1 + i] = f[10 + i];
    for (i = 0; i < 6; ++i)
        nonce[7 + i] = (uint8_t)(pn >> (40 - 8 * i));
    return n;
}

/* out must hold len + 16. Returns the protected length, 0 when the frame is malformed. */
static uint32_t ccmp_encrypt(const aes128_t *a, const uint8_t *f, uint32_t len, uint64_t pn, unsigned keyid, uint8_t *out)
{
    const uint32_t hlen = ccmp_hdrlen(f, len);
    uint8_t aad[32], nonce[13];
    uint32_t i, n, body;
    if (!hlen)
        return 0;
    body = len - hlen;
    for (i = 0; i < hlen; ++i)
        out[i] = f[i];
    out[1] |= 0x40;
    out[hlen] = (uint8_t)pn;
    out[hlen + 1] = (uint8_t)(pn >> 8);
    out[hlen + 2] = 0;
    out[hlen + 3] = (uint8_t)(0x20 | keyid << 6);
    for (i = 0; i < 4; ++i)
        out[hlen + 4 + i] = (uint8_t)(pn >> (16 + 8 * i));
    for (i = 0; i < body; ++i)
        out[hlen + 8 + i] = f[hlen + i];
    n = ccmp_aad(out, pn, aad, nonce);
    ccm8(a, nonce, aad, n, out + hlen + 8, body, out + hlen + 8 + body, 0);
    return len + 16;
}

/* Packet number and key id from the CCMP header of a protected frame; -1 when there is none. */
static int ccmp_header(const uint8_t *f, uint32_t len, uint64_t *pn, unsigned *keyid)
{
    const uint32_t hlen = ccmp_hdrlen(f, len);
    const uint8_t *h = f + hlen;
    if (!hlen || len < hlen + 16 || !(h[3] & 0x20))
        return -1;
    *pn = (uint64_t)h[0] | (uint64_t)h[1] << 8 | (uint64_t)h[4] << 16 | (uint64_t)h[5] << 24 | (uint64_t)h[6] << 32 |
          (uint64_t)h[7] << 40;
    *keyid = h[3] >> 6;
    return 0;
}

/* out must hold len. Returns the plaintext frame length (header kept, CCMP header and MIC removed), 0 on failure. */
static uint32_t ccmp_decrypt(const aes128_t *a, const uint8_t *f, uint32_t len, uint8_t *out)
{
    const uint32_t hlen = ccmp_hdrlen(f, len);
    uint8_t aad[32], nonce[13], tag[8];
    uint64_t pn;
    unsigned keyid;
    uint32_t i, n, body;
    if (ccmp_header(f, len, &pn, &keyid))
        return 0;
    body = len - hlen - 16;
    for (i = 0; i < hlen; ++i)
        out[i] = f[i];
    for (i = 0; i < body; ++i)
        out[hlen + i] = f[hlen + 8 + i];
    for (i = 0; i < 8; ++i)
        tag[i] = f[len - 8 + i];
    n = ccmp_aad(f, pn, aad, nonce);
    return ccm8(a, nonce, aad, n, out + hlen, body, tag, 1) ? 0 : hlen + body;
}
/* CCMP-END */

#define SIM_ETHERTYPE 0x88b5u
#define SIM_HDR 12u
#define SIM_CHUNK (1500u - SIM_HDR)
enum { SIM_FRAME = 1, SIM_TUNE = 2, SIM_HELLO = 3, SIM_DROP_LINK = 4 };
#define SCAN_MS 1000u
#define BEACON_LOSS_MS 8000u

static const uint16_t channels[] = { 2412, 2437, 2462, 5180, 5220 };

static struct {
    const nic_ops_t *wire;
    uint8_t mac[6];
    int radio, scanning, associated;
    uint16_t freq;                          /* tuned channel, 0: none */
    uint8_t bssid[6];
    uint64_t scan_end, heard;
    uint16_t msg_id, seq;
    aes128_t ptk, gtk[4];
    int have_ptk, have_gtk[4];
    uint64_t tx_pn;
    uint32_t rx_total, rx_have;             /* reassembly of one split message */
    uint16_t rx_id;
    const wlan_up_t *up;
} S;

static uint8_t eth_buf[1514];
static uint8_t reass[SHZ_WLAN_FRAME_MAX + 16];
static uint8_t enc_buf[SHZ_WLAN_FRAME_MAX + 16];
static uint8_t dec_buf[SHZ_WLAN_FRAME_MAX + 16];

/* ---------------------------------------------------------------- transport */
static int air_send(uint8_t type, uint16_t freq, const uint8_t *data, uint32_t len)
{
    uint32_t off = 0;
    const uint16_t id = ++S.msg_id;
    do {
        const uint32_t n = len - off < SIM_CHUNK ? len - off : SIM_CHUNK;
        uint32_t total = 14 + SIM_HDR + n;
        memset(eth_buf, 0xff, 6);
        memcpy(eth_buf + 6, S.mac, 6);
        eth_buf[12] = SIM_ETHERTYPE >> 8;
        eth_buf[13] = SIM_ETHERTYPE & 0xff;
        eth_buf[14] = 1;
        eth_buf[15] = type;
        eth_buf[16] = (uint8_t)freq;
        eth_buf[17] = (uint8_t)(freq >> 8);
        eth_buf[18] = 0;
        eth_buf[19] = 0;
        eth_buf[20] = (uint8_t)len;
        eth_buf[21] = (uint8_t)(len >> 8);
        eth_buf[22] = (uint8_t)off;
        eth_buf[23] = (uint8_t)(off >> 8);
        eth_buf[24] = (uint8_t)id;
        eth_buf[25] = (uint8_t)(id >> 8);
        if (n)
            memcpy(eth_buf + 14 + SIM_HDR, data + off, n);
        if (total < 60) {
            memset(eth_buf + total, 0, 60 - total);
            total = 60;
        }
        if (S.wire->send(eth_buf, total))
            return -1;
        off += n;
    } while (off < len);
    return 0;
}

static void deliver(const uint8_t *f, uint32_t len, uint16_t freq, int8_t rssi)
{
    wlan_rx_info_t info;
    const unsigned type = len >= 24 ? (f[0] >> 2 & 3) : 3;
    memset(&info, 0, sizeof info);
    info.freq_mhz = freq;
    info.rssi_dbm = rssi;
    if (len < 24 || (!S.scanning && freq != S.freq))
        return;                             /* a radio hears only the channel it is on */
    if (S.freq && !memcmp(f + 10, S.bssid, 6))
        S.heard = ticks_now();
    if ((f[1] & 0x40) && (type == 0 || type == 2)) {
        const int group = f[4] & 1;
        const aes128_t *key = 0;
        uint64_t pn;
        unsigned keyid;
        uint32_t n = 0;
        if (!ccmp_header(f, len, &pn, &keyid)) {
            if (group && S.have_gtk[keyid])
                key = &S.gtk[keyid];
            else if (!group && S.have_ptk)
                key = &S.ptk;
            if (key)
                n = ccmp_decrypt(key, f, len, dec_buf);
        }
        if (n) {
            info.flags = WLAN_RX_DECRYPTED;
            info.pn = pn;
            info.key_index = (uint8_t)keyid;
            S.up->rx(dec_buf, n, &info);
        } else if (type == 0) {
            S.up->rx(f, len, &info);        /* contract: undecrypted protected management goes up unchanged */
        }
        return;
    }
    S.up->rx(f, len, &info);
}

static void wire_rx(const uint8_t *e, uint32_t len)
{
    const uint8_t *h = e + 14;
    uint32_t total, off, n;
    uint16_t freq, id;
    if (len < 14 + SIM_HDR || e[12] != (SIM_ETHERTYPE >> 8) || e[13] != (SIM_ETHERTYPE & 0xff) || h[0] != 1 ||
        (memcmp(e, S.mac, 6) && !(e[0] & 1)) || !S.radio)
        return;
    if (h[1] == SIM_DROP_LINK) {
        if (S.freq)
            S.up->link_lost();
        return;
    }
    if (h[1] != SIM_FRAME)
        return;
    freq = (uint16_t)(h[2] | h[3] << 8);
    total = (uint32_t)(h[6] | h[7] << 8);
    off = (uint32_t)(h[8] | h[9] << 8);
    id = (uint16_t)(h[10] | h[11] << 8);
    if (!total || total > sizeof reass || off >= total)
        return;
    n = total - off < SIM_CHUNK ? total - off : SIM_CHUNK;
    if (len < 14 + SIM_HDR + n)
        return;
    if (off == 0 && n == total) {
        deliver(h + SIM_HDR, total, freq, (int8_t)h[4]);
        return;
    }
    if (off == 0) {
        S.rx_total = total;
        S.rx_id = id;
        S.rx_have = 0;
    } else if (S.rx_total != total || S.rx_id != id || S.rx_have != off) {
        S.rx_total = 0;
        return;
    }
    memcpy(reass + off, h + SIM_HDR, n);
    S.rx_have = off + n;
    if (S.rx_have == total) {
        S.rx_total = 0;
        deliver(reass, total, freq, (int8_t)h[4]);
    }
}

/* ---------------------------------------------------------------- radio ops */
static int wanted(const nic_ops_t *w)
{
    char word[48];
    unsigned i, any = 0, mine = 0;
    for (i = 0; i < nic_wired_driver_count; ++i) {
        const char *name = nic_wired_drivers[i]->name;
        unsigned k = 0, j;
        for (j = 0; "shz.wlansim="[j]; ++j)
            word[k++] = "shz.wlansim="[j];
        for (j = 0; name[j] && k + 1 < sizeof word; ++j)
            word[k++] = name[j];
        word[k] = 0;
        if (k64_cmdline_has(word)) {
            any = 1;
            if (nic_wired_drivers[i] == w)
                mine = 1;
        }
    }
    return any ? (int)mine : 1;
}

static const nic_ops_t *wire_for(const pci_dev_t *d)
{
    unsigned i;
    for (i = 0; i < nic_wired_driver_count; ++i) {
        const nic_ops_t *w = nic_wired_drivers[i];
        if (w->match(d) && !nic_wired_in_use(w) && wanted(w))
            return w;
    }
    return 0;
}

const nic_ops_t *wlansim_transport(void) { return S.wire; }

static int sim_match(const pci_dev_t *d) { return !S.wire && k64_cmdline_has("shz.wlansim") && wire_for(d); }

static int sim_probe(const pci_dev_t *d, uint8_t mac[6])
{
    const nic_ops_t *w = wire_for(d);
    if (!w || w->probe(d, S.mac)) {
        wlan_set_status("wlansim: the transport controller did not initialise");
        return -1;
    }
    S.wire = w;
    S.radio = 1;
    memcpy(mac, S.mac, 6);
    air_send(SIM_HELLO, 0, 0, 0);
    wlan_set_status("test radio over an emulated Ethernet controller");
    return 0;
}

static void sim_drop_keys(void)
{
    S.have_ptk = 0;
    memset(S.have_gtk, 0, sizeof S.have_gtk);
    memset(&S.ptk, 0, sizeof S.ptk);
    memset(S.gtk, 0, sizeof S.gtk);
    S.tx_pn = 0;
}

static int sim_leave(void)
{
    sim_drop_keys();
    memset(S.bssid, 0, sizeof S.bssid);
    S.freq = 0;
    S.associated = 0;
    return 0;
}

static int sim_radio(int on)
{
    if (!on) {
        sim_leave();
        S.scanning = 0;
    }
    S.radio = on;
    return 0;
}

static int sim_scan(const shz_wlan_scan *req)
{
    static const uint8_t rates[] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
    uint8_t f[24 + 2 + 32 + sizeof rates];
    uint32_t n = 24, i;
    memset(f, 0, sizeof f);
    f[0] = 0x40;                            /* probe request */
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, S.mac, 6);
    memset(f + 16, 0xff, 6);
    f[n++] = 0;
    f[n++] = (uint8_t)req->ssid_len;
    memcpy(f + n, req->ssid, req->ssid_len);
    n += req->ssid_len;
    memcpy(f + n, rates, sizeof rates);
    n += sizeof rates;
    S.scanning = 1;
    S.scan_end = ticks_now() + SCAN_MS;
    if (air_send(SIM_HELLO, 0, 0, 0))
        return -1;
    if (!(req->flags & SHZ_WLAN_SCAN_PASSIVE))
        for (i = 0; i < sizeof channels / sizeof channels[0]; ++i)
            if (air_send(SIM_FRAME, channels[i], f, n))
                return -1;
    return 0;
}

static int sim_join(const shz_wlan_join *bss)
{
    sim_leave();
    S.scanning = 0;
    memcpy(S.bssid, bss->bssid, 6);
    S.freq = bss->freq_mhz;
    S.heard = ticks_now();
    return air_send(SIM_TUNE, S.freq, 0, 0);
}

static int sim_assoc(const shz_wlan_assoc *a)
{
    (void)a;
    S.associated = 1;
    S.heard = ticks_now();
    return 0;
}

static int sim_set_key(const shz_wlan_key *k)
{
    if (k->type == SHZ_WLAN_KEY_PAIRWISE) {
        aes128_init(&S.ptk, k->key);
        S.have_ptk = 1;
        S.tx_pn = 0;
    } else if (k->type == SHZ_WLAN_KEY_GROUP) {
        aes128_init(&S.gtk[k->index & 3], k->key);
        S.have_gtk[k->index & 3] = 1;
    }
    return 0;                               /* IGTK: broadcast/multicast integrity is checked by the service */
}

static int sim_tx(const uint8_t *frame, uint32_t len, int protect)
{
    if (!S.radio || !S.freq || len > SHZ_WLAN_FRAME_MAX)
        return -1;
    if (protect) {
        uint32_t n;
        if (!S.have_ptk)
            return -1;
        n = ccmp_encrypt(&S.ptk, frame, len, ++S.tx_pn, 0, enc_buf);
        return n ? air_send(SIM_FRAME, S.freq, enc_buf, n) : -1;
    }
    return air_send(SIM_FRAME, S.freq, frame, len);
}

static unsigned sim_poll(const wlan_up_t *up)
{
    unsigned n;
    S.up = up;
    n = S.wire->rx_drain(wire_rx);
    if (S.scanning && ticks_now() >= S.scan_end) {
        S.scanning = 0;
        up->scan_done(0);
    }
    if (S.associated && !S.scanning && ticks_now() - S.heard > BEACON_LOSS_MS) {
        S.associated = 0;
        up->link_lost();
    }
    return n;
}

const wlan_ops_t wlan_ops_wlansim = { "wlansim", sim_match, sim_probe, sim_radio, sim_scan, sim_join, sim_assoc, sim_set_key,
                                      sim_leave, sim_tx, sim_poll };
#endif
