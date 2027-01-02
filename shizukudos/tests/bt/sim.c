/* SPDX-License-Identifier: GPL-2.0-only -- simulated controller and peers, see sim.h. */
#include "sim.h"

const uint8_t SIM_KB[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
const uint8_t SIM_MOUSE[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x40 };          /* rewritten to a resolvable address */
const uint8_t SIM_LOCAL[6] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
const uint8_t SIM_MOUSE_IDENTITY[6] = { 0x99, 0x88, 0x77, 0x66, 0x55, 0x44 };
const uint8_t SIM_MOUSE_IRK[16] = { 0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec };

#define KB_HANDLE 0x0001
#define HS_HANDLE 0x0002
const uint8_t SIM_HEADSET[6] = { 0x21, 0x32, 0x43, 0x54, 0x65, 0x76 };
#define MOUSE_HANDLE 0x0040

/* boot-style keyboard */
static const uint8_t KB_DESC[] = {
    0x05,0x01,0x09,0x06,0xa1,0x01,0x05,0x07,0x19,0xe0,0x29,0xe7,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
    0x95,0x01,0x75,0x08,0x81,0x01,0x95,0x06,0x75,0x08,0x15,0x00,0x25,0x65,0x05,0x07,0x19,0x00,0x29,0x65,0x81,0x00,0xc0 };
/* mouse with report id 2 */
static const uint8_t MOUSE_DESC[] = {
    0x05,0x01,0x09,0x02,0xa1,0x01,0x85,0x02,0x09,0x01,0xa1,0x00,0x05,0x09,0x19,0x01,0x29,0x03,0x15,0x00,0x25,0x01,
    0x95,0x03,0x75,0x01,0x81,0x02,0x95,0x01,0x75,0x05,0x81,0x01,0x05,0x01,0x09,0x30,0x09,0x31,0x15,0x81,0x25,0x7f,
    0x75,0x08,0x95,0x02,0x81,0x06,0xc0,0xc0 };

static uint8_t mouse_rpa[6];

static void push(struct sim *m, uint8_t type, const uint8_t *p, uint32_t n)
{
    struct sim_pkt *k;
    if (m->fuzzing && (m->count >= SIM_QUEUE || n > sizeof m->q[0].data)) return;
    assert(m->count < SIM_QUEUE && n <= sizeof m->q[0].data);
    k = &m->q[(m->head + m->count++) % SIM_QUEUE];
    k->type = type; k->n = (uint16_t)n;
    memcpy(k->data, p, n);
}

void sim_event(struct sim *m, uint8_t code, const void *p, uint8_t n)
{
    uint8_t b[260];
    b[0] = code; b[1] = n;
    memcpy(b + 2, p, n);
    push(m, BT_PKT_EVT, b, 2u + n);
}

static void complete(struct sim *m, uint16_t op, const void *ret, uint8_t n)
{
    uint8_t b[200];
    b[0] = 1; wr16(b + 1, op);
    memcpy(b + 3, ret, n);
    sim_event(m, 0x0e, b, (uint8_t)(3 + n));
}
static void ok(struct sim *m, uint16_t op) { uint8_t z = 0; complete(m, op, &z, 1); }
static void status(struct sim *m, uint16_t op) { uint8_t b[4] = { 0, 1, 0, 0 }; wr16(b + 2, op); sim_event(m, 0x0f, b, 4); }

static void l2cap(struct sim *m, uint16_t handle, uint16_t cid, const void *p, uint16_t n)
{
    uint8_t b[1100];
    wr16(b, (uint16_t)(handle | 0x2000)); wr16(b + 2, (uint16_t)(n + 4));
    wr16(b + 4, n); wr16(b + 6, cid);
    memcpy(b + 8, p, n);
    push(m, BT_PKT_ACL, b, 8u + n);
}

static void sig(struct sim *m, uint16_t handle, uint8_t code, uint8_t ident, const void *p, uint16_t n)
{
    uint8_t b[64];
    b[0] = code; b[1] = ident; wr16(b + 2, n);
    memcpy(b + 4, p, n);
    l2cap(m, handle, 1, b, (uint16_t)(4 + n));
}

static void conn_complete(struct sim *m, const uint8_t *addr, uint16_t handle)
{
    uint8_t b[11] = {0};
    wr16(b + 1, handle); memcpy(b + 3, addr, 6); b[9] = 1;
    sim_event(m, 0x03, b, 11);
}

static void encryption_change(struct sim *m, uint16_t handle, int on)
{
    uint8_t b[4] = { 0 };
    wr16(b + 1, handle); b[3] = (uint8_t)on;
    sim_event(m, 0x08, b, 4);
}

static void passkey_event(struct sim *m, uint8_t code, const uint8_t *addr, uint32_t v)
{
    uint8_t b[10];
    memcpy(b, addr, 6);
    b[6] = (uint8_t)v; b[7] = (uint8_t)(v >> 8); b[8] = (uint8_t)(v >> 16); b[9] = (uint8_t)(v >> 24);
    sim_event(m, code, b, 10);
}

static void simple_pairing_done(struct sim *m)
{
    uint8_t c[7] = { 0 }, k[23];
    unsigned i;
    memcpy(c + 1, SIM_KB, 6);
    for (i = 0; i < 16; ++i) m->kb_key[i] = (uint8_t)(0x30 + i);
    m->kb_has_key = 1;
    sim_event(m, 0x36, c, 7);
    memcpy(k, SIM_KB, 6); memcpy(k + 6, m->kb_key, 16); k[22] = m->debug_key ? 3 : 5;
    sim_event(m, 0x18, k, 23);
    { uint8_t a[3] = { 0 }; wr16(a + 1, KB_HANDLE); sim_event(m, 0x06, a, 3); }
}

static uint16_t slot_for(struct sim *m, uint16_t psm)
{
    return psm == 1 ? 0 : psm == 0x11 ? 1 : 2;
    (void)m;
}

/* The keyboard's SDP server: one PDU per request, HID record split across a continuation. */
static void sdp_reply(struct sim *m, const uint8_t *p, uint16_t n)
{
    if (n < 16) return;
    static uint8_t rec[256];
    uint32_t len = 0;
    uint8_t r[300];
    const uint16_t uuid = rd16be(p + 8);
    const int cont = p[n - 1] == 0 ? 0 : 1;
    uint16_t offset = 0, chunk;
    if (cont) offset = p[n - 1];
    if (offset > 200) return;
    if (uuid == 0x1124) {
        const uint8_t dl = sizeof KB_DESC;
        /* AttributeLists { record { 0x0206 { { uint8 0x22, text desc } } } } */
        uint8_t *o = rec;
        const uint8_t inner = (uint8_t)(2 + 2 + dl), list = (uint8_t)(inner + 2), recl = (uint8_t)(3 + list + 2);
        *o++ = 0x35; *o++ = (uint8_t)(recl + 2);
        *o++ = 0x35; *o++ = recl;
        *o++ = 0x09; *o++ = 0x02; *o++ = 0x06;
        *o++ = 0x35; *o++ = list;
        *o++ = 0x35; *o++ = inner;
        *o++ = 0x08; *o++ = 0x22;
        *o++ = 0x25; *o++ = dl;
        memcpy(o, KB_DESC, dl); o += dl;
        len = (uint32_t)(o - rec);
    } else {
        static const uint8_t pnp[] = { 0x35, 0x0e, 0x35, 0x0c, 0x09, 0x02, 0x01, 0x09, 0x04, 0x6d,
                                       0x09, 0x02, 0x02, 0x09, 0xb3, 0x42 };
        memcpy(rec, pnp, sizeof pnp); len = sizeof pnp;
    }
    if (offset >= len) return;
    chunk = (uint16_t)(len - offset > 40 ? 40 : len - offset);
    r[0] = 0x07; r[1] = p[1]; r[2] = p[2];
    wr16be(r + 5, chunk);
    memcpy(r + 7, rec + offset, chunk);
    if (offset + chunk < len) { r[7 + chunk] = 1; r[8 + chunk] = (uint8_t)(offset + chunk); wr16be(r + 3, (uint16_t)(chunk + 4)); }
    else { r[7 + chunk] = 0; wr16be(r + 3, (uint16_t)(chunk + 3)); }
    l2cap(m, KB_HANDLE, m->peer_cid[0], r, (uint16_t)(5 + rd16be(r + 3)));
}

static void kb_config(struct sim *m, uint16_t slot)
{
    uint8_t q[4];
    wr16(q, m->peer_cid[slot]); wr16(q + 2, 0);
    sig(m, KB_HANDLE, 4, (uint8_t)(20 + slot), q, 4);
}

/* A reconnecting keyboard opens its channels itself; the host secures the link before answering. */
static void kb_opens(struct sim *m, uint16_t slot, uint16_t psm)
{
    uint8_t q[4];
    m->host_cid[slot] = (uint16_t)(0x60 + slot); m->psm[slot] = psm;
    wr16(q, psm); wr16(q + 2, m->host_cid[slot]);
    sig(m, KB_HANDLE, 2, (uint8_t)(30 + slot), q, 4);
}

static void from_host_signal(struct sim *m, const uint8_t *p, uint16_t n)
{
    const uint8_t code = p[0], id = p[1];
    const uint8_t *d = p + 4;
    unsigned i;
    (void)n;
    if (code == 2) {                                        /* host opens a channel */
        const uint16_t psm = rd16(d), scid = rd16(d + 2), slot = slot_for(m, psm);
        uint8_t r[8] = {0};
        m->peer_cid[slot] = scid; m->host_cid[slot] = (uint16_t)(0x50 + slot); m->psm[slot] = psm;
        wr16(r, m->host_cid[slot]); wr16(r + 2, scid);
        sig(m, KB_HANDLE, 3, id, r, 8);
        kb_config(m, slot);
    } else if (code == 3) {                                  /* answer to a channel we opened */
        const uint16_t dcid = rd16(d), scid = rd16(d + 2), result = rd16(d + 4);
        if (result == 1) return;                             /* pending */
        if (result) { ++m->l2cap_refused; return; }
        for (i = 1; i < 3; ++i) if (m->host_cid[i] == scid) {
            m->peer_cid[i] = dcid;
            kb_config(m, (uint16_t)i);
            if (i == 1) kb_opens(m, 2, 0x13);
        }
    } else if (code == 4) {                                  /* config request from host */
        const uint16_t dcid = rd16(d);
        uint8_t r[6] = {0};
        for (i = 0; i < 3; ++i) if (m->host_cid[i] == dcid) { wr16(r, m->peer_cid[i]); sig(m, KB_HANDLE, 5, id, r, 6); }
    } else if (code == 6) {
        sig(m, KB_HANDLE, 7, id, d, 4);
    }
}

void sim_keyboard_types(struct sim *m, uint8_t key)
{
    uint8_t r[9] = { 0xa1, 0, 0, key, 0, 0, 0, 0, 0 };
    l2cap(m, KB_HANDLE, m->peer_cid[2], r, 9);
}
void sim_keyboard_disconnects(struct sim *m)
{
    uint8_t b[4] = { 0, KB_HANDLE, 0, 0x13 };
    sim_event(m, 0x05, b, 4);
    m->kb_connected = m->encrypted_kb = 0;
    memset(m->peer_cid, 0, sizeof m->peer_cid); memset(m->host_cid, 0, sizeof m->host_cid);
}
void sim_keyboard_reconnects(struct sim *m)
{
    uint8_t b[10] = {0};
    memcpy(b, SIM_KB, 6); b[6] = 0x40; b[7] = 0x25; b[9] = 1;
    sim_event(m, 0x04, b, 10);
}
/* ------------------------------------------------------------------ LE mouse */
void sim_mouse_advertises(struct sim *m)
{
    uint8_t b[64] = { 0x02, 1, 0, 1 };
    static const uint8_t ad[] = { 0x02, 0x01, 0x05, 0x03, 0x03, 0x12, 0x18, 0x03, 0x19, 0xc2, 0x03,
                                  0x06, 0x09, 'M', 'o', 'u', 's', 'e' };
    if (!m->scan_on) return;
    memcpy(b + 4, mouse_rpa, 6);
    b[10] = sizeof ad;
    memcpy(b + 11, ad, sizeof ad);
    b[11 + sizeof ad] = (uint8_t)-40;
    sim_event(m, 0x3e, b, (uint8_t)(12 + sizeof ad));
}

static void smp(struct sim *m, uint8_t code, const void *p, uint16_t n)
{
    uint8_t b[66];
    b[0] = code; memcpy(b + 1, p, n);
    l2cap(m, MOUSE_HANDLE, 6, b, (uint16_t)(1 + n));
}

static void rnd(struct sim *m, uint8_t *p, unsigned n)
{
    while (n--) { m->rng = m->rng * 1103515245u + 12345u; *p++ = (uint8_t)(m->rng >> 16); }
}

static void mouse_keys(struct sim *m)
{
    uint8_t b[17];
    if (!m->sc_active) {
        uint8_t id[10];
        smp(m, 6, m->m_ltk, 16);
        wr16(id, m->m_ediv); memcpy(id + 2, m->m_rand_dist, 8);
        smp(m, 7, id, 10);
    }
    smp(m, 8, SIM_MOUSE_IRK, 16);
    b[0] = 0; memcpy(b + 1, SIM_MOUSE_IDENTITY, 6);
    smp(m, 9, b, 7);
}

static void from_host_smp(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint8_t c[16];
    static const uint8_t host_type = 0, mouse_type = 1;
    uint8_t a[7], b[7], r[16] = {0};
    (void)n;
    memcpy(a, SIM_LOCAL, 6); a[6] = host_type;
    memcpy(b, mouse_rpa, 6); b[6] = mouse_type;
    switch (p[0]) {
    case 1: {
        static const uint8_t legacy[7] = { 2, 3, 0, 0x01, 16, 0, 3 };     /* NoInputNoOutput, bonding */
        static const uint8_t secure[7] = { 2, 3, 0, 0x09, 16, 0, 3 };
        memcpy(m->preq, p, 7);
        memcpy(m->pres, m->legacy_le ? legacy : secure, 7);
        if (m->key_size) m->pres[4] = (uint8_t)m->key_size;
        m->sc_active = !m->legacy_le && (p[3] & 8);
        l2cap(m, MOUSE_HANDLE, 6, m->pres, 7);
        break;
    }
    case 0x0c:                                               /* host public key */
        memcpy(m->pk_host, p + 1, 64);
        if (m->reflect_key) memcpy(m->pk_peer, m->pk_host, 64);
        smp(m, 0x0c, m->pk_peer, 64);
        rnd(m, m->nb, 16);
        bt_smp_f4(m->pk_peer, m->pk_host, m->nb, 0, c);
        smp(m, 3, c, 16);
        break;
    case 3:                                                  /* legacy Mconfirm */
        memcpy(m->mconfirm, p + 1, 16);
        rnd(m, m->srand, 16);
        memset(m->tk, 0, 16);
        bt_smp_c1(m->tk, m->srand, m->preq, m->pres, host_type, SIM_LOCAL, mouse_type, mouse_rpa, c);
        smp(m, 3, c, 16);
        break;
    case 4:
        if (m->sc_active) {
            memcpy(m->na, p + 1, 16);
            smp(m, 4, m->nb, 16);
        } else {
            memcpy(m->mrand, p + 1, 16);
            bt_smp_c1(m->tk, m->mrand, m->preq, m->pres, host_type, SIM_LOCAL, mouse_type, mouse_rpa, c);
            if (memcmp(c, m->mconfirm, 16)) { uint8_t why = 4; smp(m, 5, &why, 1); break; }
            smp(m, 4, m->srand, 16);
        }
        break;
    case 0x0d: {
        uint8_t ea[16], eb[16];
        bt_smp_f5(m->dhkey, m->na, m->nb, a, b, m->mackey, m->sc_ltk);
        bt_smp_f6(m->mackey, m->na, m->nb, r, m->preq + 1, a, b, ea);
        if (memcmp(ea, p + 1, 16)) { uint8_t why = 0x0b; smp(m, 5, &why, 1); break; }
        bt_smp_f6(m->mackey, m->nb, m->na, r, m->pres + 1, b, a, eb);
        smp(m, 0x0d, eb, 16);
        break;
    }
    default:
        break;
    }
}

static void att(struct sim *m, const void *p, uint16_t n) { l2cap(m, MOUSE_HANDLE, 4, p, n); }
static void att_err(struct sim *m, uint8_t op, uint16_t handle, uint8_t code)
{
    uint8_t e[5] = { 1, op, 0, 0, code };
    wr16(e + 2, handle);
    att(m, e, 5);
}

/* Attribute table: 1-7 DIS (PnP), 0x10-0x20 HID. */
static void from_host_att(struct sim *m, const uint8_t *p, uint16_t n)
{
    const uint16_t a = n >= 3 ? rd16(p + 1) : 0;
    uint8_t r[64];
    (void)n;
    switch (p[0]) {
    case 0x02: r[0] = 3; wr16(r + 1, 23); att(m, r, 3); break;
    case 0x10:
        if (a <= 1) { static const uint8_t s[] = { 0x11, 6, 0x01,0,0x07,0,0x0a,0x18, 0x10,0,0x20,0,0x12,0x18 }; att(m, s, sizeof s); }
        else att_err(m, 0x10, a, 0x0a);
        break;
    case 0x08:
        if (rd16(p + 5) == 0x2a50) { static const uint8_t v[] = { 0x09, 9, 0x03,0, 2, 0x34,0x12, 0x78,0x56, 0x01,0 }; att(m, v, sizeof v); }
        else if (a <= 0x11) { static const uint8_t c[] = { 0x09, 7, 0x11,0,0x02,0x12,0,0x4b,0x2a,  0x13,0,0x12,0x14,0,0x4d,0x2a }; att(m, c, sizeof c); }
        else att_err(m, 0x08, a, 0x0a);
        break;
    case 0x04:
        if (a <= 0x16) { static const uint8_t d[] = { 0x05, 1, 0x15,0,0x02,0x29, 0x16,0,0x08,0x29 }; att(m, d, sizeof d); }
        else att_err(m, 0x04, a, 0x0a);
        break;
    case 0x0a:
    case 0x0c: {
        const uint16_t off = p[0] == 0x0c ? rd16(p + 3) : 0;
        if (a == 0x16) { uint8_t v[3] = { 0x0b, 2, 1 }; att(m, v, 3); break; }
        if (a != 0x12 || off > sizeof MOUSE_DESC) { att_err(m, p[0], a, 0x07); break; }
        {
            uint16_t len = (uint16_t)(sizeof MOUSE_DESC - off);
            if (len > 22) len = 22;
            r[0] = p[0] == 0x0a ? 0x0b : 0x0d;
            memcpy(r + 1, MOUSE_DESC + off, len);
            att(m, r, (uint16_t)(1 + len));
        }
        break;
    }
    case 0x12: if (a == 0x15) m->ccc_on = 1; r[0] = 0x13; att(m, r, 1); break;
    default: break;
    }
}

void sim_mouse_moves(struct sim *m, int dx, int dy)
{
    uint8_t v[6] = { 0x1b, 0x14, 0x00, 0, (uint8_t)dx, (uint8_t)dy };
    att(m, v, 6);
}
void sim_mouse_disconnects(struct sim *m)
{
    uint8_t b[4] = { 0, MOUSE_HANDLE, 0, 0x08 };
    sim_event(m, 0x05, b, 4);
    m->mouse_connected = m->encrypted_mouse = m->ccc_on = 0;
}

/* ------------------------------------------------------------------ headphones: an AVDTP sink with SBC */
static void avdtp(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint8_t r[16] = {0};
    uint16_t len = 2;
    if (n < 2 || (p[0] & 3)) return;                     /* we only send commands to be answered */
    r[0] = (uint8_t)((p[0] & 0xf0) | 2);
    r[1] = p[1];
    switch (p[1]) {
    case 1: r[2] = 2 << 2; r[3] = 0x08; len = 4; break;  /* one SEP: audio sink */
    case 2: case 12: {
        static const uint8_t caps[10] = { 0x01, 0x00, 0x07, 0x06, 0x00, 0x00, 0x3f, 0xff, 2, 53 };
        memcpy(r + 2, caps, 10); len = 12;
        break;
    }
    case 3: m->hs_configured = n >= 4 && (p[2] >> 2) == 2; if (!m->hs_configured) r[0] |= 1; break;
    case 6: break;
    case 7: m->hs_started = 1; break;
    case 9: m->hs_started = 0; break;
    case 8: case 10: m->hs_started = m->hs_configured = 0; break;
    default: r[0] |= 1; break;
    }
    l2cap(m, HS_HANDLE, m->hs_peer[0], r, len);
}

void sim_headset_suspends(struct sim *m)
{
    const uint8_t p[3] = { 0x50, 9, 1 << 2 };
    m->hs_started = 0;
    l2cap(m, HS_HANDLE, m->hs_peer[0], p, 3);
}

#define HS_AVCTP_CID 0x72
#define HS_SDP_CID 0x73

static void headset_open(struct sim *m, uint16_t psm, uint16_t cid)
{
    uint8_t q[4];
    wr16(q, psm); wr16(q + 2, cid);
    sig(m, HS_HANDLE, 2, (uint8_t)cid, q, 4);
}
void sim_headset_opens_buttons(struct sim *m) { headset_open(m, 0x17, HS_AVCTP_CID); }

/* ServiceSearchAttribute for the remote-control target, all attributes, in pieces of at most 40 bytes. */
static void headset_search(struct sim *m, uint16_t offset)
{
    uint8_t q[32] = { 0x06, 0x00, 0x01, 0x00, 0x00, 0x35, 0x03, 0x19, 0x11, 0x0c, 0x00, 0x28,
                      0x35, 0x05, 0x0a, 0x00, 0x00, 0xff, 0xff };
    uint16_t n = 19;
    if (offset) { q[n++] = 2; wr16be(q + n, offset); n += 2; }
    else q[n++] = 0;
    wr16be(q + 3, (uint16_t)(n - 5));
    wr16be(q + 8, m->hs_search_uuid);
    l2cap(m, HS_HANDLE, m->hs_sdp_peer, q, n);
}
void sim_headset_searches(struct sim *m)
{
    m->hs_sdp_length = m->hs_sdp_parts = 0;
    m->hs_sdp_done = 0;
    m->hs_search_uuid = 0x110c;
    headset_open(m, 0x0001, HS_SDP_CID);
}

static void headset_sdp(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint16_t count;
    uint8_t state;
    if (n < 7 || p[0] != 0x07) return;
    count = rd16be(p + 5);
    if (7u + count >= n || m->hs_sdp_length + count > sizeof m->hs_sdp) return;
    memcpy(m->hs_sdp + m->hs_sdp_length, p + 7, count);
    m->hs_sdp_length += count;
    ++m->hs_sdp_parts;
    state = p[7 + count];
    if (state == 2 && n >= 10u + count && m->hs_sdp_parts < 16) headset_search(m, rd16be(p + 8 + count));
    else if (!state) m->hs_sdp_done = 1;
}

void sim_headset_command(struct sim *m, const uint8_t *frame, uint16_t length)
{
    l2cap(m, HS_HANDLE, m->hs_avctp_peer, frame, length);
}
void sim_headset_button(struct sim *m, uint8_t operation)
{
    uint8_t f[8] = { 0x00, 0x11, 0x0e, 0x00, 0x48, 0x7c, operation, 0x00 };
    sim_headset_command(m, f, sizeof f);
}

#include "sim_phone.h"
#include "sim_handsfree.h"

void sim_phone_searches(struct sim *m)
{
    sim_headset_searches(m);
    m->hs_search_uuid = 0x1105;
}
void sim_phone_sends(struct sim *m, const uint8_t *name_utf16, uint32_t name_length, uint32_t size)
{
    assert(name_length <= sizeof m->ph_name_utf16);
    ph_reset(m);
    memcpy(m->ph_name_utf16, name_utf16, name_length);
    m->ph_name_length = name_length;
    m->ph_size = size;
    m->ph_sent = 0;
    m->ph_result = 0;
    m->ph_initiator = 1;
    headset_open(m, 0x0003, PH_OUT_CID);
}

static void headset_media(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint16_t sequence;
    assert(m->fuzzing || (m->hs_started && n > 13 && p[0] == 0x80 && (p[1] & 0x7f) == 0x60));
    if (n <= 13) return;
    sequence = rd16be(p + 2);
    assert(m->fuzzing || !m->media_packets || sequence == (uint16_t)(m->media_sequence + 1));
    m->media_sequence = sequence;
    ++m->media_packets;
    m->sbc_frames += p[12] & 15;
    if (m->media) m->media(m, p + 13, (uint32_t)(n - 13));
}

static void headset_l2cap(struct sim *m, const uint8_t *p, uint16_t n, uint16_t cid)
{
    unsigned i;
    if (cid != 1) {
        if (cid == 0x70) avdtp(m, p, n);
        else if (cid == 0x71) headset_media(m, p, n);
        else if (cid == HS_SDP_CID) headset_sdp(m, p, n);
        else if (m->phone && cid == PH_SDP_CID) ph_sdp(m, p, n);
        else if (m->phone && (cid == PH_IN_CID || cid == PH_OUT_CID)) ph_rfcomm(m, p, n);
        else if (m->handsfree && cid == HF_SDP_CID) hf_sdp(m, p, n);
        else if (m->handsfree && (cid == HF_RF_CID || cid == HF_OUT_CID)) hf_rfcomm(m, p, n);
        else if (cid == HS_AVCTP_CID && n >= 3 && (p[0] & 2)) {
            ++m->hs_responses;
            m->hs_response_length = n < sizeof m->hs_response ? n : sizeof m->hs_response;
            memcpy(m->hs_response, p, m->hs_response_length);
        }
        return;
    }
    if (n < 8) return;
    {
        const uint8_t code = p[0], id = p[1];
        const uint8_t *d = p + 4;
        if (code == 2) {                                  /* the host opens a channel */
            const uint16_t psm = rd16(d), scid = rd16(d + 2);
            uint8_t r[8] = {0};
            wr16(r + 2, scid);
            if (psm == 0x17) {
                uint8_t q[4];
                m->hs_avctp_peer = scid;
                wr16(r, HS_AVCTP_CID);
                sig(m, HS_HANDLE, 3, id, r, 8);
                wr16(q, scid); wr16(q + 2, 0); sig(m, HS_HANDLE, 4, HS_AVCTP_CID, q, 4);
                return;
            }
            if (m->phone && (psm == 0x01 || psm == 0x03)) {
                const uint16_t mine = psm == 0x01 ? PH_SDP_CID : PH_IN_CID;
                uint8_t q[4];
                if (psm == 0x01) m->ph_sdp_peer = scid;
                else { ph_reset(m); m->ph_initiator = 0; m->ph_rf_peer = scid; }
                wr16(r, mine);
                sig(m, HS_HANDLE, 3, id, r, 8);
                wr16(q, scid); wr16(q + 2, 0); sig(m, HS_HANDLE, 4, (uint8_t)mine, q, 4);
                return;
            }
            if (m->handsfree && (psm == 0x01 || psm == 0x03)) {
                const uint16_t mine = psm == 0x01 ? HF_SDP_CID : HF_RF_CID;
                uint8_t q[4];
                if (psm == 0x01) m->hf_sdp_peer = scid;
                else { hf_reset(m); m->hf_initiator = 0; m->hf_rf_peer = scid; }
                wr16(r, mine);
                sig(m, HS_HANDLE, 3, id, r, 8);
                wr16(q, scid); wr16(q + 2, 0); sig(m, HS_HANDLE, 4, (uint8_t)mine, q, 4);
                return;
            }
            if (psm != 0x19 || m->hs_cids >= 2) { wr16(r + 4, 2); sig(m, HS_HANDLE, 3, id, r, 8); return; }
            m->hs_peer[m->hs_cids] = scid;
            wr16(r, (uint16_t)(0x70 + m->hs_cids));
            ++m->hs_cids;
            sig(m, HS_HANDLE, 3, id, r, 8);
            { uint8_t q[4]; wr16(q, scid); wr16(q + 2, 0); sig(m, HS_HANDLE, 4, (uint8_t)(40 + m->hs_cids), q, 4); }
        } else if (code == 3) {                           /* it answers a channel we open */
            const uint16_t dcid = rd16(d), scid = rd16(d + 2);
            uint8_t q[4];
            if (scid == PH_OUT_CID && rd16(d + 4) > 1) ++m->ph_refused;
            if (scid == HF_OUT_CID && rd16(d + 4) > 1) ++m->hf_refused;
            if (rd16(d + 4) || (scid != HS_AVCTP_CID && scid != HS_SDP_CID && scid != PH_OUT_CID && scid != HF_OUT_CID))
                return;
            if (scid == HF_OUT_CID) m->hf_rf_peer = dcid;
            else if (scid == PH_OUT_CID) m->ph_rf_peer = dcid;
            else if (scid == HS_AVCTP_CID) m->hs_avctp_peer = dcid;
            else m->hs_sdp_peer = dcid;
            wr16(q, dcid); wr16(q + 2, 0); sig(m, HS_HANDLE, 4, (uint8_t)scid, q, 4);
        } else if (code == 5) {                           /* it accepted our configuration */
            const uint16_t scid = rd16(d);
            if (scid == HS_AVCTP_CID) m->hs_avctp_open = 1;
            if (scid == HS_SDP_CID) headset_search(m, 0);
            if (scid == PH_OUT_CID) ph_frame(m, 0, 0x3F, 1, 0, 0, -1);        /* SABM */
            if (scid == HF_OUT_CID) hf_frame(m, 0, 0x3F, 1, 0, 0, -1);
        } else if (code == 4) {                           /* its configuration request */
            const uint16_t dcid = rd16(d);
            if (dcid >= PH_SDP_CID && dcid <= PH_OUT_CID) {
                uint8_t r[6] = {0};
                wr16(r, dcid == PH_SDP_CID ? m->ph_sdp_peer : m->ph_rf_peer);
                sig(m, HS_HANDLE, 5, id, r, 6);
            }
            if (dcid >= HF_RF_CID && dcid <= HF_OUT_CID) {
                uint8_t r[6] = {0};
                wr16(r, dcid == HF_SDP_CID ? m->hf_sdp_peer : m->hf_rf_peer);
                sig(m, HS_HANDLE, 5, id, r, 6);
            }
            if (dcid == HS_AVCTP_CID || dcid == HS_SDP_CID) {
                uint8_t r[6] = {0};
                wr16(r, dcid == HS_AVCTP_CID ? m->hs_avctp_peer : m->hs_sdp_peer);
                sig(m, HS_HANDLE, 5, id, r, 6);
            }
            for (i = 0; i < 2; ++i) if (dcid == 0x70 + i) {
                uint8_t r[6] = {0};
                wr16(r, m->hs_peer[i]);
                sig(m, HS_HANDLE, 5, id, r, 6);
            }
        } else if (code == 6) {
            sig(m, HS_HANDLE, 7, id, d, 4);
            if (rd16(d) >= HF_RF_CID && rd16(d) <= HF_OUT_CID) { if (rd16(d) != HF_SDP_CID) hf_reset(m); }
            else if (m->hs_cids) --m->hs_cids;
        }
    }
}

/* Link commands when the peer is the headset. 0: not one of them. */
static int headset_command(struct sim *m, uint16_t op, const uint8_t *a)
{
    uint8_t r[16] = {0};
    switch (op) {
    case 0x0401:
        status(m, op);
        {
            uint8_t e[255] = { 1 };
            memcpy(e + 1, SIM_HEADSET, 6); e[7] = 1; e[9] = 0x04; e[10] = 0x04; e[11] = 0x24; e[14] = (uint8_t)-45;
            e[15] = 11; e[16] = 0x09; memcpy(e + 17, "Headphones", 10);
            if (m->phone) {
                e[9] = 0x0c; e[10] = 0x02; e[11] = 0x5a;
                memset(e + 15, 0, 20); e[15] = 6; e[16] = 0x09; memcpy(e + 17, "Phone", 5);
            }
            sim_event(m, 0x2f, e, 255);
        }
        return 1;
    case 0x0405:
        status(m, op);
        m->hs_cids = m->hs_configured = m->hs_started = m->hs_avctp_open = 0;
        hf_reset(m);
        conn_complete(m, SIM_HEADSET, HS_HANDLE);
        return 1;
    case 0x0411: status(m, op); sim_event(m, 0x17, SIM_HEADSET, 6); return 1;
    case 0x040c: complete(m, op, r, 7); sim_event(m, 0x31, SIM_HEADSET, 6); return 1;
    case 0x042b: {
        uint8_t e[10] = {0};
        complete(m, op, r, 7);
        memcpy(e, SIM_HEADSET, 6); e[6] = 3;              /* NoInputNoOutput */
        sim_event(m, 0x32, e, 9);
        passkey_event(m, 0x33, SIM_HEADSET, 1234);
        return 1;
    }
    case 0x042c: {
        uint8_t c[7] = { 0 }, k[23], done[3] = { 0 };
        unsigned i;
        complete(m, op, r, 7);
        memcpy(c + 1, SIM_HEADSET, 6);
        sim_event(m, 0x36, c, 7);
        memcpy(k, SIM_HEADSET, 6);
        for (i = 0; i < 16; ++i) k[6 + i] = (uint8_t)(0x60 + i);
        k[22] = 4;                                        /* unauthenticated key: Just Works */
        m->hs_has_key = 1;
        sim_event(m, 0x18, k, 23);
        wr16(done + 1, HS_HANDLE);
        sim_event(m, 0x06, done, 3);
        return 1;
    }
    case 0x040b: {
        uint8_t done[3] = { 0 };
        complete(m, op, r, 7);
        done[0] = m->hs_has_key && a[6] == 0x60 && a[21] == 0x6f ? 0 : 0x06;
        wr16(done + 1, HS_HANDLE);
        sim_event(m, 0x06, done, 3);
        return 1;
    }
    case 0x0413: status(m, op); encryption_change(m, HS_HANDLE, 1); return 1;
    case 0x0406: {
        uint8_t b[4] = { 0, 0, 0, 0x16 };
        status(m, op);
        wr16(b + 1, rd16(a));
        m->hs_cids = m->hs_configured = m->hs_started = m->hs_avctp_open = 0;
        hf_reset(m);
        m->sco_up = 0;
        sim_event(m, 0x05, b, 4);
        return 1;
    }
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------ controller commands */
static void command(struct sim *m, const uint8_t *p, uint32_t n)
{
    const uint16_t op = rd16(p);
    const uint8_t *a = p + 3;
    uint8_t r[80] = {0};
    assert(n >= 3 && (uint32_t)p[2] + 3 == n);        /* the host must always be well formed */
    if (m->handsfree && sco_command(m, op, a)) return;
    if (m->headset && headset_command(m, op, a)) return;
    switch (op) {
    case 0x0c03: m->kb_connected = m->mouse_connected = m->encrypted_kb = m->encrypted_mouse = m->scan_on = 0;
        ok(m, op); break;
    case 0x1001: r[1] = 11; wr16(r + 5, 2); complete(m, op, r, 9); break;
    case 0x1002: r[1 + 34] = 0x06; complete(m, op, r, 65); break;
    case 0x1003: r[1 + 4] = 0x40; complete(m, op, r, 9); break;
    case 0x1009: memcpy(r + 1, SIM_LOCAL, 6); complete(m, op, r, 7); break;
    case 0x1005: wr16(r + 1, 310); r[3] = 64; wr16(r + 4, 8); complete(m, op, r, 8); break;
    case 0x2002: wr16(r + 1, 27); r[3] = 8; complete(m, op, r, 4); break;
    case 0x0401:
        status(m, op);
        {
            uint8_t e[255] = { 1 };
            memcpy(e + 1, SIM_KB, 6); e[7] = 1; e[9] = 0x40; e[10] = 0x25; e[11] = 0x00; e[14] = (uint8_t)-50;
            e[15] = 9; e[16] = 0x09; memcpy(e + 17, "Keyboard", 8);
            sim_event(m, 0x2f, e, 255);
        }
        break;
    case 0x0405:
        status(m, op);
        assert(m->fuzzing || !memcmp(a, SIM_KB, 6));
        m->kb_connected = 1;
        conn_complete(m, SIM_KB, KB_HANDLE);
        break;
    case 0x0409: status(m, op); ++m->accepted; m->kb_connected = 1; conn_complete(m, SIM_KB, KB_HANDLE); kb_opens(m, 1, 0x11); break;
    case 0x040a: status(m, op); ++m->rejected; break;
    case 0x0411: status(m, op); sim_event(m, 0x17, SIM_KB, 6); break;
    case 0x040c:                                            /* no key: pair */
        complete(m, op, r, 7);
        sim_event(m, 0x31, SIM_KB, 6);
        break;
    case 0x0434: complete(m, op, r, 7); ++m->iocap_refused; break;
    case 0x042b: {
        uint8_t e[9]; uint8_t c[7];
        complete(m, op, r, 7);
        memcpy(e, SIM_KB, 6); e[6] = 2; e[7] = 0; e[8] = 3;          /* KeyboardOnly */
        sim_event(m, 0x32, e, 9);
        m->last_passkey = 123456;
        passkey_event(m, 0x3b, SIM_KB, m->last_passkey);
        (void)c;
        simple_pairing_done(m);
        break;
    }
    case 0x040b:
        complete(m, op, r, 7);
        if (!m->keyboard_forgot && m->kb_has_key && !memcmp(a + 6, m->kb_key, 16)) {
            uint8_t e[3] = { 0 }; wr16(e + 1, KB_HANDLE); sim_event(m, 0x06, e, 3);
        } else {
            uint8_t e[3] = { 0x06 }; wr16(e + 1, KB_HANDLE); m->keyboard_forgot = 0; sim_event(m, 0x06, e, 3);
        }
        break;
    case 0x0413: status(m, op); m->encrypted_kb = 1; encryption_change(m, KB_HANDLE, 1); break;
    case 0x1408: wr16(r + 1, rd16(a)); r[3] = (uint8_t)(m->key_size ? m->key_size : 16); complete(m, op, r, 4); break;
    case 0x0406: {
        uint8_t b[4] = { 0, 0, 0, 0x16 };
        status(m, op);
        wr16(b + 1, rd16(a));
        if (rd16(a) == KB_HANDLE) { m->kb_connected = m->encrypted_kb = 0; memset(m->peer_cid, 0, sizeof m->peer_cid); memset(m->host_cid, 0, sizeof m->host_cid); }
        else m->mouse_connected = m->encrypted_mouse = 0;
        sim_event(m, 0x05, b, 4);
        break;
    }
    case 0x200b: ok(m, op); break;
    case 0x200c: m->scan_on = a[0]; ok(m, op); break;
    case 0x200d: {
        uint8_t e[19] = { 0x01 };
        status(m, op);
        assert(m->fuzzing || !memcmp(a + 6, mouse_rpa, 6));
        wr16(e + 2, MOUSE_HANDLE); e[5] = 1; memcpy(e + 6, mouse_rpa, 6);
        m->mouse_connected = 1;
        sim_event(m, 0x3e, e, 19);
        break;
    }
    case 0x2025: {
        uint8_t e[66] = { 0x08 };
        status(m, op);
        rnd(m, e + 2, 64);
        sim_event(m, 0x3e, e, 66);
        break;
    }
    case 0x2026: {
        uint8_t e[34] = { 0x09 };
        status(m, op);
        rnd(m, m->dhkey, 32);                                /* both ends of the model share it */
        memcpy(e + 2, m->dhkey, 32);
        sim_event(m, 0x3e, e, 34);
        break;
    }
    case 0x2019: {
        const uint8_t *key = a + 12;
        uint8_t want[16];
        int good;
        status(m, op);
        if (m->m_bonded && rd16(a + 10) == (m->sc_active ? 0 : m->m_ediv)) {
            good = !memcmp(key, m->sc_active ? m->sc_ltk : m->m_ltk, 16);
            encryption_change(m, MOUSE_HANDLE, good);
            m->encrypted_mouse = good;
            break;
        }
        if (m->sc_active) memcpy(want, m->sc_ltk, 16);
        else bt_smp_s1(m->tk, m->srand, m->mrand, want);
        good = !memcmp(key, want, 16);
        encryption_change(m, MOUSE_HANDLE, good);
        if (good) { m->encrypted_mouse = 1; m->m_bonded = 1; mouse_keys(m); }
        break;
    }
    default:
        if (op == 0x0402 || op == 0x040e || op == 0x040d || op == 0x042c || op == 0x042d || op == 0x200e ||
            (op >> 10) == 3 || op == 0x080f || op == 0x2001 || op == 0x2013 || op == 0x201b || op == 0x2020) { ok(m, op); break; }
        if (op == 0x0419) { status(m, op); break; }
        if (m->fuzzing) { ok(m, op); break; }
        fprintf(stderr, "sim: unexpected command %04x\n", op);
        abort();
    }
}

static void from_host_acl(struct sim *m, const uint8_t *p, uint32_t n)
{
    const uint16_t handle = rd16(p) & 0xfff;
    static uint8_t buf[2][2048];
    static uint16_t have[2], need[2];
    const int i = handle == MOUSE_HANDLE;
    uint16_t len = rd16(p + 2), cid;
    uint8_t done[5] = { 1 };
    assert(n == 4u + len);
    wr16(done + 1, handle); wr16(done + 3, 1);
    sim_event(m, 0x13, done, 5);
    if (((rd16(p) >> 12) & 3) != 1) { need[i] = (uint16_t)(rd16(p + 4) + 4); have[i] = 0; }
    if (have[i] + len > need[i] || need[i] > sizeof buf[0]) { assert(m->fuzzing); have[i] = need[i] = 0; return; }
    memcpy(buf[i] + have[i], p + 4, len);
    have[i] = (uint16_t)(have[i] + len);
    if (have[i] < need[i]) return;
    cid = rd16(buf[i] + 2);
    len = rd16(buf[i]);
    if (handle == MOUSE_HANDLE) {
        if (cid == 6) from_host_smp(m, buf[i] + 4, len);
        else if (cid == 4) from_host_att(m, buf[i] + 4, len);
        return;
    }
    if (handle == HS_HANDLE) { headset_l2cap(m, buf[i] + 4, len, cid); return; }
    if (cid == 1) { from_host_signal(m, buf[i] + 4, len); }
    else if (cid == 0x50) sdp_reply(m, buf[i] + 4, len);
    else if (cid == m->host_cid[2] && cid && len == 3 && buf[i][4] == 0xa2) {     /* HID output report */
        memcpy(m->kb_output, buf[i] + 5, 2);
        ++m->kb_outputs;
    }
}

void sim_send_from_host(struct sim *m, uint8_t type, const uint8_t *p, uint32_t n)
{
    if (type == BT_PKT_SCO) { sco_from_host(m, p, n); return; }
    if (type == BT_PKT_CMD) command(m, p, n);
    else if (type == BT_PKT_ACL) from_host_acl(m, p, n);
}

/* ------------------------------------------------------------------ stack port */
static void port_audio_start(void *c, uint32_t id, const char *name) { struct sim *m = c; m->audio_id = id; ++m->audio_starts; (void)name; }
static void port_audio_stop(void *c, uint32_t id) { ++((struct sim *)c)->audio_stops; (void)id; }
static void port_voice_ready(void *c, uint32_t id, const char *name) { struct sim *m = c; m->voice_id = id; ++m->voice_readies; (void)name; }
static void port_voice_gone(void *c, uint32_t id) { ++((struct sim *)c)->voice_gones; (void)id; }
static void port_voice_input(void *c, uint32_t id, const int16_t *pcm, uint32_t frames)
{
    struct sim *m = c;
    uint32_t i;
    (void)id;
    m->mic_frames += frames;
    for (i = 0; i < 2 * frames; ++i) {
        const int v = pcm[i] < 0 ? -pcm[i] : pcm[i];
        if (v > m->mic_peak) m->mic_peak = v;
    }
}
static int port_voice_pipes(void *c, uint16_t handle, int on)
{
    struct sim *m = c;
    assert(m->fuzzing || handle == SIM_SCO_HANDLE);
    if (on && m->pipes_fail) return -1;
    m->pipes_open = on;
    return 0;
}
static int port_send(void *c, uint8_t type, const uint8_t *p, uint32_t n) { sim_send_from_host(c, type, p, n); return 0; }
static uint64_t port_now(void *c) { return ((struct sim *)c)->ms; }
static void port_random(void *c, uint8_t *p, uint32_t n) { rnd(c, p, n); }
static void port_attach(void *c, uint32_t id, const uint8_t *d, uint32_t n, uint16_t v, uint16_t p)
{
    struct sim *m = c;
    ++m->attached; m->hid_desc_len = n; m->attach_id = id;
    (void)id; (void)d; (void)v; (void)p;
}
static void port_input(void *c, uint32_t id, const uint8_t *r, uint32_t n)
{
    struct sim *m = c;
    (void)id;
    ++m->inputs;
    m->last_report_len = n < sizeof m->last_report ? n : sizeof m->last_report;
    memcpy(m->last_report, r, m->last_report_len);
}
static void port_detach(void *c, uint32_t id) { ++((struct sim *)c)->detached; (void)id; }
static void port_keys(void *c)
{
    struct sim *m = c;
    ++m->key_saves;
    m->blob_len = bt_keys_export(m->stack, m->blob, sizeof m->blob);
}

void sim_init(struct sim *m, struct bt_stack *s)
{
    struct bt_port port = { .context = m, .send = port_send, .now_ms = port_now, .random = port_random,
        .hid_attach = port_attach, .hid_input = port_input, .hid_detach = port_detach, .keys_changed = port_keys };
    uint8_t hash[3];
    memset(m, 0, sizeof *m);
    m->stack = s;
    port.audio_start = port_audio_start;
    port.audio_stop = port_audio_stop;
    port.voice_ready = port_voice_ready;
    port.voice_gone = port_voice_gone;
    port.voice_input = port_voice_input;
    port.voice_pipes = port_voice_pipes;
    m->ms = 1000;
    m->rng = 7;
    m->m_ediv = 0x1234;
    rnd(m, m->m_ltk, 16); rnd(m, m->m_rand_dist, 8); rnd(m, m->pk_peer, 64);
    mouse_rpa[3] = 0x10; mouse_rpa[4] = 0x20; mouse_rpa[5] = 0x40 | 0x15;
    bt_smp_ah(SIM_MOUSE_IRK, mouse_rpa + 3, hash);
    memcpy(mouse_rpa, hash, 3);
    bt_init(s, &port, "ShizukuOS");
}

void sim_run(struct sim *m, unsigned rounds)
{
    while (rounds--) {
        unsigned budget = 4000;
        while (m->count && budget--) {
            struct sim_pkt k = m->q[m->head];
            m->head = (m->head + 1) % SIM_QUEUE;
            --m->count;
            if (m->mutate) m->mutate(m, &k);
            {
                /* An exact-size copy, so that AddressSanitizer sees any read past the packet. */
                uint8_t *exact = malloc(k.n ? k.n : 1);
                assert(exact);
                memcpy(exact, k.data, k.n);
                bt_receive(m->stack, k.type, exact, k.n);
                free(exact);
            }
        }
        m->ms += 100;
        bt_tick(m->stack);
    }
}
