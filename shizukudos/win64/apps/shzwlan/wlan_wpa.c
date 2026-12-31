/* SPDX-License-Identifier: GPL-2.0-only
 * 4-way and group key handshake, supplicant side. See wlan_wpa.h. */
#include "wlan_wpa.h"

/* EAPOL-Key key information */
#define KI_VERSION 0x0007u
#define KI_PAIRWISE 0x0008u
#define KI_INSTALL 0x0040u
#define KI_ACK 0x0080u
#define KI_MIC 0x0100u
#define KI_SECURE 0x0200u
#define KI_ERROR 0x0400u
#define KI_REQUEST 0x0800u
#define KI_ENCRYPTED 0x1000u
#define KI_SMK 0x2000u

/* offsets in the EAPOL PDU: header 4, descriptor 1, info 2, length 2, replay 8, nonce 32, iv 16, rsc 8, id 8, mic 16 */
#define O_INFO 5
#define O_KEYLEN 7
#define O_REPLAY 9
#define O_NONCE 17
#define O_RSC 65
#define O_MIC 81
#define O_DLEN 97
#define O_DATA 99

static unsigned descriptor_version(uint8_t akm)
{
    return akm == WL_AKM_PSK ? 2u : akm == WL_AKM_PSK_SHA256 ? 3u : 0u;
}

int wl_wpa_derive_ptk(uint8_t akm, const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6],
                      const uint8_t anonce[32], const uint8_t snonce[32], wl_ptk *out)
{
    uint8_t data[76], okm[48];
    int r;
    const int a_low = memcmp(aa, spa, 6) < 0, n_low = memcmp(anonce, snonce, 32) < 0;
    memcpy(data, a_low ? aa : spa, 6);
    memcpy(data + 6, a_low ? spa : aa, 6);
    memcpy(data + 12, n_low ? anonce : snonce, 32);
    memcpy(data + 44, n_low ? snonce : anonce, 32);
    r = akm == WL_AKM_PSK ? wl_prf_sha1(pmk, 32, "Pairwise key expansion", data, sizeof data, okm, sizeof okm)
                          : wl_kdf_sha256(pmk, 32, "Pairwise key expansion", data, sizeof data, okm, sizeof okm);
    memcpy(out->kck, okm, 16);
    memcpy(out->kek, okm + 16, 16);
    memcpy(out->tk, okm + 32, 16);
    wl_wipe(okm, sizeof okm);
    return r;
}

/* MIC over the whole PDU with the MIC field zeroed. */
static int eapol_mic(uint8_t akm, const uint8_t kck[16], const uint8_t *pdu, size_t len, uint8_t mic[16])
{
    uint8_t copy[WL_EAPOL_MAX], h[20];
    int r;
    if (len > sizeof copy || len < O_DATA) return -1;
    memcpy(copy, pdu, len);
    memset(copy + O_MIC, 0, 16);
    if (akm == WL_AKM_PSK) {
        const wl_vec v = { copy, len };
        r = wl_hmac_sha1(kck, 16, &v, 1, h);
        memcpy(mic, h, 16);
    } else
        r = wl_aes_cmac(kck, copy, len, mic);
    wl_wipe(h, sizeof h);
    return r;
}

void wl_wpa_start(wl_wpa *w, const wl_wpa_ops *ops, uint8_t akm, int mfp, const uint8_t aa[6], const uint8_t spa[6],
                  const uint8_t pmk[32], const uint8_t *own_ie, size_t own_ie_len,
                  const uint8_t *ap_rsne, size_t ap_rsne_len, const uint8_t *ap_rsnxe, size_t ap_rsnxe_len)
{
    wl_wipe(w, sizeof *w);
    w->ops = *ops;
    w->akm = akm;
    w->mfp = mfp != 0;
    memcpy(w->aa, aa, 6);
    memcpy(w->spa, spa, 6);
    memcpy(w->pmk, pmk, 32);
    if (own_ie_len <= sizeof w->own_ie) { memcpy(w->own_ie, own_ie, own_ie_len); w->own_ie_len = own_ie_len; }
    if (ap_rsne_len <= sizeof w->ap_rsne) { memcpy(w->ap_rsne, ap_rsne, ap_rsne_len); w->ap_rsne_len = ap_rsne_len; }
    if (ap_rsnxe_len && ap_rsnxe_len <= sizeof w->ap_rsnxe) {
        memcpy(w->ap_rsnxe, ap_rsnxe, ap_rsnxe_len);
        w->ap_rsnxe_len = ap_rsnxe_len;
    }
}

void wl_wpa_stop(wl_wpa *w) { wl_wipe(w, sizeof *w); }

/* Builds and sends a reply. kck: the key that signs it. */
static int reply(wl_wpa *w, const uint8_t kck[16], unsigned info, const uint8_t replay[8], const uint8_t *nonce,
                 const uint8_t *data, size_t dlen, uint8_t version)
{
    uint8_t out[O_DATA + sizeof w->own_ie];
    const size_t n = O_DATA + dlen;
    int r;
    if (dlen > sizeof w->own_ie) return -1;
    memset(out, 0, n);
    out[0] = version < 2 ? version : 2;
    out[1] = 3;                                             /* EAPOL-Key */
    wl_put_be16(out + 2, (unsigned)(n - 4));
    out[4] = 2;                                             /* RSN key descriptor */
    wl_put_be16(out + O_INFO, info | descriptor_version(w->akm) | KI_MIC);
    memcpy(out + O_REPLAY, replay, 8);
    if (nonce) memcpy(out + O_NONCE, nonce, 32);
    wl_put_be16(out + O_DLEN, (unsigned)dlen);
    if (dlen) memcpy(out + O_DATA, data, dlen);
    if (eapol_mic(w->akm, kck, out, n, out + O_MIC)) return -1;
    r = w->ops.send(w->ops.ctx, out, n);
    return r ? -1 : 0;
}

typedef struct {
    const uint8_t *gtk, *igtk, *rsne, *rsnxe;
    size_t gtk_len, igtk_len, rsne_len, rsnxe_len;
    uint8_t gtk_index;
    uint16_t igtk_index;
    uint64_t igtk_ipn;
    uint8_t transition_disable, rsne_count;
} kde_set;

/* Key data: elements and KDEs; 0 ok, -1 malformed. */
static int parse_key_data(const uint8_t *p, size_t len, kde_set *k)
{
    memset(k, 0, sizeof *k);
    while (len >= 2) {
        const unsigned id = p[0], n = p[1];
        if (id == 0xdd && n == 0) break;                    /* padding */
        if (id == 0) break;
        if (n > len - 2) return -1;
        if (id == 48) {
            if (!k->rsne_count++) { k->rsne = p; k->rsne_len = 2 + n; }
        } else if (id == 244) {
            if (!k->rsnxe) { k->rsnxe = p; k->rsnxe_len = 2 + n; }
        } else if (id == 0xdd && n >= 4 && p[2] == 0x00 && p[3] == 0x0f && p[4] == 0xac) {
            const uint8_t *d = p + 6;
            const size_t dn = n - 4;
            if (p[5] == 1) {                                /* GTK KDE */
                if (dn < 2 || k->gtk) return -1;
                k->gtk_index = d[0] & 3;
                k->gtk = d + 2;
                k->gtk_len = dn - 2;
            } else if (p[5] == 9) {                         /* IGTK KDE */
                unsigned i;
                if (dn < 8 || k->igtk) return -1;
                k->igtk_index = wl_le16(d);
                for (i = 0; i < 6; ++i) k->igtk_ipn |= (uint64_t)d[2 + i] << (8 * i);
                k->igtk = d + 8;
                k->igtk_len = dn - 8;
            }
        } else if (id == 0xdd && n >= 5 && p[2] == 0x50 && p[3] == 0x6f && p[4] == 0x9a && p[5] == 0x20) {
            k->transition_disable = p[6];
        }
        p += 2 + n;
        len -= 2 + n;
    }
    return 0;
}

/* Installs GTK and IGTK of a verified message, unless that very key is installed already. */
static int install_group_keys(wl_wpa *w, const kde_set *k, const uint8_t rsc[8])
{
    shz_wlan_key key;
    int r = 0;
    if (!k->gtk || k->gtk_len != 16 || !k->gtk_index) return -1;    /* CCMP-128, key id 1..3 */
    if (w->mfp) {
        if (!k->igtk || k->igtk_len != 16 || k->igtk_index < 4 || k->igtk_index > 5) return -1;
    }
    if (!w->gtk_set[k->gtk_index] || !wl_ct_equal(w->gtk_in[k->gtk_index], k->gtk, 16)) {
        memset(&key, 0, sizeof key);
        key.type = SHZ_WLAN_KEY_GROUP;
        key.index = k->gtk_index;
        key.cipher = SHZ_WLAN_CIPHER_CCMP;
        key.key_len = 16;
        memcpy(key.key, k->gtk, 16);
        memcpy(key.rsc, rsc, 6);
        r = w->ops.set_key(w->ops.ctx, &key);
        if (!r) { memcpy(w->gtk_in[k->gtk_index], k->gtk, 16); w->gtk_set[k->gtk_index] = 1; }
    }
    if (!r && w->mfp) {
        const unsigned slot = k->igtk_index - 4u;
        if (!w->igtk_set[slot] || !wl_ct_equal(w->igtk_in[slot], k->igtk, 16)) {
            memset(&key, 0, sizeof key);
            key.type = SHZ_WLAN_KEY_IGTK;
            key.index = (uint8_t)k->igtk_index;
            key.cipher = SHZ_WLAN_CIPHER_BIP_CMAC;
            key.key_len = 16;
            memcpy(key.key, k->igtk, 16);
            memcpy(key.rsc, &k->igtk_ipn, 6);               /* little-endian packet number */
            r = w->ops.set_key(w->ops.ctx, &key);
            if (!r) {
                memcpy(w->igtk_in[slot], k->igtk, 16);
                w->igtk_set[slot] = 1;
                w->igtk_ipn = k->igtk_ipn;
                w->igtk_index = (uint8_t)k->igtk_index;
            }
        }
    }
    wl_wipe(&key, sizeof key);
    return r ? -1 : 0;
}

static int same_element(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    return an == bn && (!an || !memcmp(a, b, an));
}

/* Message 3 of 4 and group message 1: MIC and replay counter already verified, key data decrypted. */
static int handle_msg3(wl_wpa *w, const uint8_t *pdu, unsigned info, const uint8_t *kd, size_t kdlen, const wl_ptk *ptk)
{
    kde_set k;
    shz_wlan_key key;
    const int first = !w->done;
    int new_tk;
    if (!(info & KI_INSTALL) || parse_key_data(kd, kdlen, &k)) return WL_WPA_FAILED;
    /* downgrade protection: the RSNE and RSNXE the AP authenticates now are those it advertised */
    if (!k.rsne || !same_element(k.rsne, k.rsne_len, w->ap_rsne, w->ap_rsne_len) ||
        !same_element(k.rsnxe, k.rsnxe_len, w->ap_rsnxe, w->ap_rsnxe_len))
        return WL_WPA_FAILED;
    if (!k.gtk || k.gtk_len != 16 || !k.gtk_index ||
        (w->mfp && (!k.igtk || k.igtk_len != 16 || k.igtk_index < 4 || k.igtk_index > 5)))
        return WL_WPA_FAILED;
    w->transition_disable |= k.transition_disable;
    /* message 4 leaves before the new pairwise key is installed, so the AP can still read it */
    if (reply(w, ptk->kck, KI_PAIRWISE | KI_SECURE, pdu + O_REPLAY, 0, 0, 0, pdu[0])) return WL_WPA_FAILED;
    new_tk = !w->tk_set || !wl_ct_equal(w->tk_in, ptk->tk, 16);
    if (new_tk) {
        memset(&key, 0, sizeof key);
        key.type = SHZ_WLAN_KEY_PAIRWISE;
        key.cipher = SHZ_WLAN_CIPHER_CCMP;
        key.key_len = 16;
        memcpy(key.key, ptk->tk, 16);
        if (w->ops.set_key(w->ops.ctx, &key)) { wl_wipe(&key, sizeof key); return WL_WPA_FAILED; }
        wl_wipe(&key, sizeof key);
        memcpy(w->tk_in, ptk->tk, 16);
        w->tk_set = 1;
    }
    if (install_group_keys(w, &k, pdu + O_RSC)) return WL_WPA_FAILED;
    if (ptk != &w->ptk) w->ptk = *ptk;
    w->have_ptk = 1;
    w->done = 1;
    w->have_snonce = 0;                                     /* a later handshake gets a fresh SNonce */
    w->msg1_count = 0;
    return first || new_tk ? WL_WPA_COMPLETED : WL_WPA_RESENT4;
}

int wl_wpa_rx(wl_wpa *w, const uint8_t *pdu, size_t len, int was_protected)
{
    uint8_t mic[16], kd[WL_KEYDATA_MAX];
    const wl_ptk *ptk = 0;
    unsigned info, dlen;
    size_t body, kdlen;
    int result = WL_WPA_DROPPED;
    if (len < O_DATA || len > WL_EAPOL_MAX || pdu[1] != 3 || pdu[4] != 2) return WL_WPA_DROPPED;
    body = wl_be16(pdu + 2);
    if (body < O_DATA - 4 || body > len - 4) return WL_WPA_DROPPED;
    len = body + 4;                                          /* trailing padding is not covered by the MIC */
    info = wl_be16(pdu + O_INFO);
    dlen = wl_be16(pdu + O_DLEN);
    if (dlen > len - O_DATA) return WL_WPA_DROPPED;
    if ((info & KI_VERSION) != descriptor_version(w->akm) || !(info & KI_ACK) || (info & (KI_ERROR | KI_REQUEST | KI_SMK)))
        return WL_WPA_DROPPED;
    if (w->replay_valid && memcmp(pdu + O_REPLAY, w->replay, 8) <= 0) return WL_WPA_DROPPED;

    if ((info & KI_PAIRWISE) && !(info & KI_MIC)) {          /* message 1: unauthenticated */
        if (w->done && !was_protected) return WL_WPA_DROPPED;  /* a rekey by the AP arrives encrypted */
        if (wl_be16(pdu + O_KEYLEN) != 16) return WL_WPA_DROPPED;
        if (!w->have_snonce) {
            if (w->ops.rng(w->ops.rng_ctx, w->snonce, 32)) return WL_WPA_FAILED;
            w->have_snonce = 1;
        }
        memcpy(w->anonce, pdu + O_NONCE, 32);
        if (wl_wpa_derive_ptk(w->akm, w->pmk, w->aa, w->spa, w->anonce, w->snonce, &w->tptk)) return WL_WPA_FAILED;
        w->have_tptk = 1;
        if (w->msg1_count < 255) ++w->msg1_count;
        if (reply(w, w->tptk.kck, KI_PAIRWISE, pdu + O_REPLAY, w->snonce, w->own_ie, w->own_ie_len, pdu[0]))
            return WL_WPA_FAILED;
        return WL_WPA_SENT2;
    }
    if (!(info & KI_MIC)) return WL_WPA_DROPPED;

    /* authenticated messages: find the key that signed it */
    if (info & KI_PAIRWISE) {
        /* message 3 belongs to the last message 1 (same ANonce) or, retransmitted, to the installed PTK */
        if (w->have_tptk && !memcmp(pdu + O_NONCE, w->anonce, 32)) ptk = &w->tptk;
        else return WL_WPA_DROPPED;
    } else {
        if (!w->done || !w->have_ptk) return WL_WPA_DROPPED;
        ptk = &w->ptk;
    }
    if (eapol_mic(w->akm, ptk->kck, pdu, len, mic) || !wl_ct_equal(mic, pdu + O_MIC, 16)) return WL_WPA_DROPPED;
    memcpy(w->replay, pdu + O_REPLAY, 8);
    w->replay_valid = 1;

    /* RSN: key data of message 3 and group message 1 is always encrypted (AES key wrap with KEK) */
    if (!(info & KI_ENCRYPTED) || !dlen || dlen > sizeof kd + 8 || wl_aes_unwrap(ptk->kek, pdu + O_DATA, dlen, kd)) {
        result = WL_WPA_FAILED;
        goto out;
    }
    kdlen = dlen - 8;
    if (info & KI_PAIRWISE) {
        result = handle_msg3(w, pdu, info, kd, kdlen, ptk);
    } else {
        kde_set k;
        if (parse_key_data(kd, kdlen, &k) || install_group_keys(w, &k, pdu + O_RSC)) result = WL_WPA_FAILED;
        else if (reply(w, ptk->kck, KI_SECURE, pdu + O_REPLAY, 0, 0, 0, pdu[0])) result = WL_WPA_FAILED;
        else result = WL_WPA_REKEYED;
    }
out:
    wl_wipe(kd, sizeof kd);
    return result;
}

int wl_wpa_bip_check(wl_wpa *w, const uint8_t *f, size_t len)
{
    uint8_t buf[20 + 256], mic[16], fc1;
    const uint8_t *mme;
    uint64_t ipn = 0;
    size_t body;
    unsigned i, key_id;
    if (!w->done || !w->igtk_index || len < WL_MGMT_HDR + 2 + 18 || len - WL_MGMT_HDR > 256) return -1;
    body = len - WL_MGMT_HDR;
    mme = f + len - 18;                                       /* id 76, length 16, key id, IPN, 64-bit MIC */
    if (mme[0] != WL_EID_MME || mme[1] != 16) return -1;
    key_id = wl_le16(mme + 2);
    if (key_id < 4 || key_id > 5 || !w->igtk_set[key_id - 4]) return -1;
    for (i = 0; i < 6; ++i) ipn |= (uint64_t)mme[4 + i] << (8 * i);
    if (key_id == w->igtk_index && ipn <= w->igtk_ipn) return -1;        /* replay */
    /* AAD: frame control with retry, power management and more-data cleared, then the three addresses */
    fc1 = (uint8_t)(f[1] & ~(0x08 | 0x10 | 0x20));
    buf[0] = f[0];
    buf[1] = fc1;
    memcpy(buf + 2, f + 4, 18);
    memcpy(buf + 20, f + WL_MGMT_HDR, body);
    memset(buf + 20 + body - 8, 0, 8);
    if (wl_aes_cmac(w->igtk_in[key_id - 4], buf, 20 + body, mic)) return -1;
    if (!wl_ct_equal(mic, mme + 10, 8)) return -1;
    if (key_id != w->igtk_index) w->igtk_index = (uint8_t)key_id;
    w->igtk_ipn = ipn;
    return 0;
}
