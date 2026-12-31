/* SPDX-License-Identifier: GPL-2.0-only
 * Low Energy central role: advertising reports and reconnection, the Security Manager (legacy and LE Secure
 * Connections pairing, key distribution) and a small GATT client for HID over GATT. */
#include "bt_int.h"

#define OP_LE_CREATE            0x200D
#define OP_LE_CREATE_CANCEL     0x200E
#define OP_LE_ENCRYPT_START     0x2019
#define OP_LE_LTK_NEGATIVE      0x201B
#define OP_LE_PARAM_REPLY       0x2020
#define OP_LE_READ_P256         0x2025
#define OP_LE_GENERATE_DHKEY    0x2026

#define IO_KEYBOARD_DISPLAY 4
#define AUTH_BONDING 0x01
#define AUTH_MITM 0x04
#define AUTH_SC 0x08
#define DIST_ENC 0x01
#define DIST_ID 0x02

enum { JUST_WORKS, CONFIRM_NUMBER, SHOW_PASSKEY, ENTER_PASSKEY };
enum { SMP_REQ = 1, SMP_RSP, SMP_CONFIRM, SMP_RANDOM, SMP_FAILED, SMP_ENC_INFO, SMP_CENTRAL_ID, SMP_ID_INFO,
       SMP_ID_ADDR, SMP_SIGN_INFO, SMP_SECURITY_REQ, SMP_PUBLIC_KEY, SMP_DHKEY_CHECK, SMP_KEYPRESS };

enum { HID_SERVICE = 0x1812, DIS_SERVICE = 0x180A, CHR_REPORT_MAP = 0x2A4B, CHR_REPORT = 0x2A4D, CHR_PNP = 0x2A50 };
#define ATT_MTU 247
#define GATT_TIMEOUT_MS 10000u

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

/* ---------------------------------------------------------------- connecting */
int bt_le_connect(struct bt_stack *s, struct bt_dev *d)
{
    uint8_t p[25] = {0};
    unsigned i;
    if (d->phase != DEV_IDLE) return BT_OK;
    if (!s->adapter.le_supported) return BT_E_UNSUPPORTED;
    if (s->le_connecting) return BT_E_BUSY;
    for (i = 0; i < BT_MAX_LINKS && s->link[i].used; ++i) {}
    if (i == BT_MAX_LINKS) return BT_E_BUSY;
    /* A bonded device with a private address can only be reached after it has advertised. */
    if (d->bond.has_irk && !d->rpa_valid) return BT_E_BUSY;
    s->le_connecting = 1;
    s->le_target = d;
    s->le_connect_deadline = now(s) + 10000u;
    d->phase = DEV_CONNECTING;
    bt_scan_update(s);
    wr16(p, 0x0060); wr16(p + 2, 0x0060);                        /* scan continuously while connecting */
    p[4] = 0;                                                    /* no filter accept list */
    if (d->rpa_valid) { p[5] = 1; memcpy(p + 6, d->rpa.b, 6); }
    else { p[5] = d->addr.type == BT_ADDR_LE_RANDOM; memcpy(p + 6, d->addr.b, 6); }
    p[12] = 0;                                                   /* own public address */
    wr16(p + 13, 0x0018); wr16(p + 15, 0x0028);                  /* 30 to 50 ms */
    wr16(p + 17, 0); wr16(p + 19, 0x01f4);                       /* 5 s supervision */
    wr16(p + 21, 0); wr16(p + 23, 0);
    bt_cmd(s, OP_LE_CREATE, p, 25);
    return BT_OK;
}

/* ---------------------------------------------------------------- advertising */
static void adv_report(struct bt_stack *s, uint8_t event, uint8_t type, const uint8_t *addr, const uint8_t *data,
                       uint32_t n, int8_t rssi)
{
    struct bt_dev *d;
    const uint8_t *name = 0;
    uint32_t off = 0, name_len = 0, flags = 0;
    uint16_t appearance = 0;
    int hid = 0;
    const int atype = (type & 1) ? BT_ADDR_LE_RANDOM : BT_ADDR_LE_PUBLIC;
    if (event == 2 || event == 3) return;                          /* not connectable */
    while (off + 2 <= n && data[off]) {
        const uint32_t len = data[off];
        const uint8_t ad = data[off + 1];
        const uint8_t *v = data + off + 2;
        if (off + 1 + len > n) break;
        if ((ad == 0x02 || ad == 0x03)) { uint32_t i; for (i = 0; i + 1 < len - 1; i += 2) if (rd16(v + i) == HID_SERVICE) hid = 1; }
        else if (ad == 0x08 || ad == 0x09) { name = v; name_len = len - 1; }
        else if (ad == 0x19 && len >= 3) appearance = rd16(v);
        off += 1 + len;
    }
    if (hid) flags |= BT_DEV_HID;
    flags |= bt_class_flags(0, appearance);
    d = bt_dev_find(s, addr, 1, atype);
    if (!d) {
        if (!s->scanning || (!name && !flags && !appearance)) return;      /* anonymous beacons are not listed */
        d = bt_dev_get(s, addr, 1, atype);
        if (!d) return;
    }
    if (atype == BT_ADDR_LE_RANDOM && (addr[5] & 0xc0) == 0x40) {      /* resolvable private address */
        memcpy(d->rpa.b, addr, 6); d->rpa.type = BT_ADDR_LE_RANDOM; d->rpa_valid = 1;
    } else d->rpa_valid = 0;
    d->seen_ms = now(s);
    d->rssi = rssi;
    d->flags |= flags | (s->scanning ? BT_DEV_SEEN : 0);
    if (appearance) d->appearance = appearance;
    if (name && name_len) {
        uint32_t i;
        for (i = 0; i < name_len && i < BT_NAME_MAX - 1 && name[i]; ++i) d->name[i] = (char)(name[i] < 0x20 ? ' ' : name[i]);
        if (i < name_len && name[i]) while (i && ((uint8_t)name[i] & 0xc0) == 0x80) --i;
        d->name[i] = 0;
    }
    if (d->bond.has_ltk && !d->user_disconnected && !bt_link_of(s, d) && d->phase == DEV_IDLE && !s->le_connecting)
        (void)bt_le_connect(s, d);                                      /* reconnect */
    if (s->scanning) bt_changed(s);
}

/* ---------------------------------------------------------------- SMP */
static void smp_send(struct bt_stack *s, struct bt_link *l, uint8_t code, const void *data, uint16_t n)
{
    uint8_t p[65];
    p[0] = code;
    if (n) memcpy(p + 1, data, n);
    (void)bt_acl_send(s, l, 0x0006, p, (uint16_t)(1 + n));
}

static void smp_fail(struct bt_stack *s, struct bt_link *l, uint8_t reason)
{
    if (reason) smp_send(s, l, SMP_FAILED, &reason, 1);
    l->smp.state = SMP_IDLE;
    bt_fail(s, l->dev, BT_E_AUTH);
    bt_link_drop(s, l, 0x05);
}

static void start_encryption(struct bt_stack *s, struct bt_link *l, const uint8_t rand8[8], uint16_t ediv,
                             const uint8_t key[16])
{
    uint8_t p[28];
    wr16(p, l->handle);
    memcpy(p + 2, rand8, 8);
    wr16(p + 10, ediv);
    memcpy(p + 12, key, 16);
    bt_cmd(s, OP_LE_ENCRYPT_START, p, 28);
}

static void truncate_key(uint8_t key[16], uint8_t size) { if (size < 16) memset(key + size, 0, 16u - size); }

static uint8_t key_size(const struct bt_smp *m) { return m->pres[4] < 16 ? m->pres[4] : 16; }

/* Addresses in the 7-byte form of f5/f6 and the operands of c1. */
static void addresses(struct bt_stack *s, struct bt_link *l, uint8_t a[7], uint8_t b[7])
{
    memcpy(a, s->adapter.address, 6); a[6] = 0;
    memcpy(b, l->peer.b, 6); b[6] = l->peer_addr_type;
}

static void confirm_value(struct bt_stack *s, struct bt_link *l, const uint8_t r[16], uint8_t out[16])
{
    struct bt_smp *m = &l->smp;
    bt_smp_c1(m->tk, r, m->preq, m->pres, 0, s->adapter.address, l->peer_addr_type, l->peer.b, out);
}

static void legacy_send_confirm(struct bt_stack *s, struct bt_link *l)
{
    uint8_t c[16];
    struct bt_smp *m = &l->smp;
    s->port.random(s->port.context, m->local_rand, 16);
    confirm_value(s, l, m->local_rand, c);
    smp_send(s, l, SMP_CONFIRM, c, 16);
    m->confirm_sent = 1;
    m->state = SMP_WAIT_CONFIRM;
}

static uint8_t round_bit(const struct bt_smp *m)
{
    return (uint8_t)(0x80 | ((m->passkey >> m->passkey_round) & 1));
}

static void sc_passkey_round(struct bt_stack *s, struct bt_link *l)
{
    struct bt_smp *m = &l->smp;
    uint8_t c[16];
    s->port.random(s->port.context, m->local_rand, 16);
    bt_smp_f4(m->local_pk, m->peer_pk, m->local_rand, round_bit(m), c);
    smp_send(s, l, SMP_CONFIRM, c, 16);
    m->state = SMP_WAIT_CONFIRM;
}

static void sc_check(struct bt_stack *s, struct bt_link *l)
{
    struct bt_smp *m = &l->smp;
    uint8_t a[7], b[7], r[16] = {0}, io[3], ea[16];
    if (!m->have_dhkey) { m->state = SMP_WAIT_DHKEY; return; }
    if (m->method == CONFIRM_NUMBER && !m->user_ok) { m->state = SMP_WAIT_USER; return; }
    addresses(s, l, a, b);
    bt_smp_f5(m->dhkey, m->local_rand, m->peer_rand, a, b, m->mackey, m->ltk);
    if (m->method == SHOW_PASSKEY || m->method == ENTER_PASSKEY) {
        r[0] = (uint8_t)m->passkey; r[1] = (uint8_t)(m->passkey >> 8); r[2] = (uint8_t)(m->passkey >> 16);
    }
    memcpy(io, m->preq + 1, 3);
    bt_smp_f6(m->mackey, m->local_rand, m->peer_rand, r, io, a, b, ea);
    smp_send(s, l, SMP_DHKEY_CHECK, ea, 16);
    memcpy(io, m->pres + 1, 3);
    bt_smp_f6(m->mackey, m->peer_rand, m->local_rand, r, io, b, a, m->peer_check);   /* the value we expect */
    m->state = SMP_WAIT_CHECK;
}

/* Legacy table and Secure Connections table of the specification, for a KeyboardDisplay initiator. */
static uint8_t method_for(uint8_t remote_io, int sc)
{
    switch (remote_io) {
    case 0: return ENTER_PASSKEY;                        /* DisplayOnly */
    case 1: return sc ? CONFIRM_NUMBER : ENTER_PASSKEY;  /* DisplayYesNo */
    case 2: return SHOW_PASSKEY;                         /* KeyboardOnly */
    case 4: return sc ? CONFIRM_NUMBER : SHOW_PASSKEY;   /* KeyboardDisplay */
    default: return JUST_WORKS;                          /* NoInputNoOutput */
    }
}

static void passkey_setup(struct bt_stack *s, struct bt_link *l)
{
    struct bt_smp *m = &l->smp;
    uint8_t r[4];
    if (m->method == SHOW_PASSKEY) {
        s->port.random(s->port.context, r, 4);
        m->passkey = ((uint32_t)r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16) | ((uint32_t)r[3] << 24)) % 1000000u;
        m->have_passkey = 1;
        bt_prompt_set(s, BT_PROMPT_SHOW_PASSKEY, l->dev, m->passkey);
    } else {
        bt_prompt_set(s, BT_PROMPT_ENTER_PASSKEY, l->dev, 0);
    }
}

static void pairing_response(struct bt_stack *s, struct bt_link *l, const uint8_t *p)
{
    struct bt_smp *m = &l->smp;
    memcpy(m->pres, p, 7);
    if (p[1] > 4 || p[4] < BT_MIN_KEY_SIZE || p[4] > 16) { smp_fail(s, l, 0x06); return; }
    m->sc = (p[3] & AUTH_SC) && (m->preq[3] & AUTH_SC);
    m->method = method_for(p[1], m->sc);
    m->peer_keys = (uint8_t)(p[6] & m->preq[6]);
    if (m->sc) m->peer_keys &= (uint8_t)~DIST_ENC;              /* SC derives the LTK, nothing to receive */
    if (m->sc) {
        m->state = SMP_WAIT_PUBKEY_LOCAL;
        bt_cmd(s, OP_LE_READ_P256, 0, 0);
        return;
    }
    memset(m->tk, 0, sizeof m->tk);
    if (m->method == ENTER_PASSKEY) { m->state = SMP_WAIT_USER; passkey_setup(s, l); return; }
    if (m->method == SHOW_PASSKEY) {
        passkey_setup(s, l);
        m->tk[0] = (uint8_t)m->passkey; m->tk[1] = (uint8_t)(m->passkey >> 8); m->tk[2] = (uint8_t)(m->passkey >> 16);
    }
    legacy_send_confirm(s, l);
}

static void public_key(struct bt_stack *s, struct bt_link *l, const uint8_t *pk)
{
    struct bt_smp *m = &l->smp;
    memcpy(m->peer_pk, pk, 64);
    if (!memcmp(m->peer_pk, m->local_pk, 32)) { smp_fail(s, l, 0x0b); return; }   /* reflected key */
    m->have_dhkey = 0;
    bt_cmd(s, OP_LE_GENERATE_DHKEY, m->peer_pk, 64);
    if (m->method == ENTER_PASSKEY) { m->state = SMP_WAIT_USER; passkey_setup(s, l); return; }
    if (m->method == SHOW_PASSKEY) { passkey_setup(s, l); m->passkey_round = 0; sc_passkey_round(s, l); return; }
    m->state = SMP_WAIT_CONFIRM;                                  /* the responder commits first */
}

static void finish_pairing(struct bt_stack *s, struct bt_link *l);

static void smp_random(struct bt_stack *s, struct bt_link *l, const uint8_t *r)
{
    struct bt_smp *m = &l->smp;
    uint8_t c[16];
    memcpy(m->peer_rand, r, 16);
    if (!m->sc) {
        uint8_t stk[16];
        confirm_value(s, l, m->peer_rand, c);
        if (memcmp(c, m->peer_confirm, 16)) { smp_fail(s, l, 0x04); return; }
        bt_smp_s1(m->tk, m->peer_rand, m->local_rand, stk);
        truncate_key(stk, key_size(m));
        {
            static const uint8_t zero[8];
            start_encryption(s, l, zero, 0, stk);
        }
        m->state = SMP_WAIT_ENCRYPT;
        return;
    }
    if (m->method == SHOW_PASSKEY || m->method == ENTER_PASSKEY) {
        bt_smp_f4(m->peer_pk, m->local_pk, m->peer_rand, round_bit(m), c);
        if (memcmp(c, m->peer_confirm, 16)) { smp_fail(s, l, 0x04); return; }
        if (++m->passkey_round < 20) { sc_passkey_round(s, l); return; }
        sc_check(s, l);
        return;
    }
    bt_smp_f4(m->peer_pk, m->local_pk, m->peer_rand, 0, c);
    if (memcmp(c, m->peer_confirm, 16)) { smp_fail(s, l, 0x04); return; }
    if (m->method == CONFIRM_NUMBER)
        bt_prompt_set(s, BT_PROMPT_CONFIRM_NUMBER, l->dev, bt_smp_g2(m->local_pk, m->peer_pk, m->local_rand, m->peer_rand));
    sc_check(s, l);
}

static void keys_received(struct bt_stack *s, struct bt_link *l)
{
    if (l->smp.state == SMP_WAIT_KEYS && (l->smp.got_keys & l->smp.peer_keys) == l->smp.peer_keys) finish_pairing(s, l);
}

void bt_le_smp(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_smp *m = &l->smp;
    struct bt_dev *d = l->dev;
    uint8_t code;
    if (!n || !d) return;
    code = p[0];
    if (code == SMP_SECURITY_REQ) {
        /* A bonded device is encrypted right after connecting; anything else must be asked for by the person. */
        if (m->state == SMP_IDLE && !d->pairing && !d->bond.has_ltk) { uint8_t r = 0x05; smp_send(s, l, SMP_FAILED, &r, 1); }
        return;
    }
    if (code == SMP_FAILED) {
        if (m->state != SMP_IDLE && m->state != SMP_DONE) smp_fail(s, l, 0);
        return;
    }
    if (m->state == SMP_IDLE || m->state == SMP_DONE) {
        if (code == SMP_REQ) { uint8_t r = 0x05; smp_send(s, l, SMP_FAILED, &r, 1); }     /* we never accept pairing */
        return;
    }
    m->deadline = now(s) + BT_PROMPT_TIMEOUT_MS;
    switch (code) {
    case SMP_RSP:
        if (n == 7 && m->state == SMP_WAIT_RSP) pairing_response(s, l, p); else smp_fail(s, l, 0x0a);
        break;
    case SMP_PUBLIC_KEY:
        if (n == 65 && m->sc && m->state == SMP_WAIT_PUBKEY_PEER) public_key(s, l, p + 1);
        else smp_fail(s, l, 0x0a);
        break;
    case SMP_CONFIRM:
        if (n != 17 || (m->state != SMP_WAIT_CONFIRM && !(m->state == SMP_WAIT_USER && !m->sc))) { smp_fail(s, l, 0x0a); break; }
        memcpy(m->peer_confirm, p + 1, 16);
        if (m->state == SMP_WAIT_USER) break;                    /* the responder may commit before we typed */
        m->state = SMP_WAIT_RANDOM;
        if (m->sc && m->method != SHOW_PASSKEY && m->method != ENTER_PASSKEY)
            s->port.random(s->port.context, m->local_rand, 16);
        smp_send(s, l, SMP_RANDOM, m->local_rand, 16);
        break;
    case SMP_RANDOM:
        if (n == 17 && m->state == SMP_WAIT_RANDOM) smp_random(s, l, p + 1); else smp_fail(s, l, 0x0a);
        break;
    case SMP_DHKEY_CHECK:
        if (n != 17 || m->state != SMP_WAIT_CHECK) { smp_fail(s, l, 0x0a); break; }
        if (memcmp(p + 1, m->peer_check, 16)) { smp_fail(s, l, 0x0b); break; }
        {
            static const uint8_t zero[8];
            truncate_key(m->ltk, key_size(m));
            start_encryption(s, l, zero, 0, m->ltk);
        }
        m->state = SMP_WAIT_ENCRYPT;
        break;
    case SMP_ENC_INFO:
        if (n != 17 || m->state != SMP_WAIT_KEYS || !l->encrypted) { smp_fail(s, l, 0x0a); break; }
        if (!m->sc) memcpy(m->ltk, p + 1, 16);
        break;
    case SMP_CENTRAL_ID:
        if (n != 11 || m->state != SMP_WAIT_KEYS || !l->encrypted) { smp_fail(s, l, 0x0a); break; }
        if (!m->sc) {
            d->bond.ediv = rd16(p + 1);
            memcpy(d->bond.rand, p + 3, 8);
            m->got_keys |= DIST_ENC;
        }
        keys_received(s, l);
        break;
    case SMP_ID_INFO:
        if (n != 17 || m->state != SMP_WAIT_KEYS || !l->encrypted) { smp_fail(s, l, 0x0a); break; }
        memcpy(d->bond.irk, p + 1, 16);
        break;
    case SMP_ID_ADDR:
        if (n != 8 || m->state != SMP_WAIT_KEYS || !l->encrypted || p[1] > 1) { smp_fail(s, l, 0x0a); break; }
        {
            static const uint8_t none[16];
            const int type = p[1] ? BT_ADDR_LE_RANDOM : BT_ADDR_LE_PUBLIC;
            struct bt_dev *other = bt_dev_find(s, p + 2, 1, type);
            /* Never let a new pairing take over another bonded device's identity. */
            if (other && other != d && other->bond.has_ltk) { smp_fail(s, l, 0x08); break; }
            if (memcmp(d->bond.irk, none, 16)) d->bond.has_irk = 1;
            if (memcmp(p + 2, "\0\0\0\0\0\0", 6)) {
                if (other && other != d) other->used = 0;
                memcpy(d->addr.b, p + 2, 6);
                d->addr.type = (uint8_t)type;
            }
        }
        m->got_keys |= DIST_ID;
        keys_received(s, l);
        break;
    case SMP_SIGN_INFO: case SMP_KEYPRESS:
        break;
    default:
        smp_fail(s, l, 0x07);
        break;
    }
}

void bt_le_answer(struct bt_stack *s, struct bt_link *l, int accept, uint32_t passkey)
{
    struct bt_smp *m = &l->smp;
    if (m->state == SMP_IDLE || m->state == SMP_DONE) return;
    if (!accept) { smp_fail(s, l, m->method == CONFIRM_NUMBER ? 0x0c : 0x01); return; }
    if (m->method == CONFIRM_NUMBER) {
        m->user_ok = 1;
        if (m->state == SMP_WAIT_USER) sc_check(s, l);
    } else if (m->method == ENTER_PASSKEY && m->state == SMP_WAIT_USER) {
        m->passkey = passkey;
        m->have_passkey = 1;
        if (m->sc) { m->passkey_round = 0; sc_passkey_round(s, l); }
        else {
            m->tk[0] = (uint8_t)passkey; m->tk[1] = (uint8_t)(passkey >> 8); m->tk[2] = (uint8_t)(passkey >> 16);
            legacy_send_confirm(s, l);
        }
    }
}

static void smp_start(struct bt_stack *s, struct bt_link *l)
{
    struct bt_smp *m = &l->smp;
    const int sc = (s->commands[34] & 0x06) == 0x06;               /* controller can do P-256 */
    memset(m, 0, sizeof *m);
    m->preq[0] = SMP_REQ;
    m->preq[1] = IO_KEYBOARD_DISPLAY;
    m->preq[2] = 0;
    m->preq[3] = (uint8_t)(AUTH_BONDING | AUTH_MITM | (sc ? AUTH_SC : 0));
    m->preq[4] = 16;
    m->preq[5] = 0;                                                /* we distribute nothing */
    m->preq[6] = DIST_ENC | DIST_ID;
    m->state = SMP_WAIT_RSP;
    m->deadline = now(s) + BT_PROMPT_TIMEOUT_MS;
    (void)bt_acl_send(s, l, 0x0006, m->preq, 7);
}

/* ---------------------------------------------------------------- GATT */
static void att_send(struct bt_stack *s, struct bt_link *l, const void *p, uint16_t n)
{
    (void)bt_acl_send(s, l, 0x0004, p, n);
}

static void gatt_range(struct bt_stack *s, struct bt_link *l, uint8_t op, uint16_t start, uint16_t end, uint16_t uuid)
{
    uint8_t p[7];
    p[0] = op; wr16(p + 1, start); wr16(p + 3, end); wr16(p + 5, uuid);
    att_send(s, l, p, uuid ? 7 : 5);
}

static void gatt_read(struct bt_stack *s, struct bt_link *l, uint16_t handle, uint16_t offset)
{
    uint8_t p[5];
    p[0] = offset ? 0x0c : 0x0a;
    wr16(p + 1, handle); wr16(p + 3, offset);
    att_send(s, l, p, offset ? 5 : 3);
}

static void gatt_write_ccc(struct bt_stack *s, struct bt_link *l, uint16_t handle)
{
    uint8_t p[5] = { 0x12, 0, 0, 0x01, 0x00 };
    wr16(p + 1, handle);
    att_send(s, l, p, 5);
}

static void gatt_next(struct bt_stack *s, struct bt_link *l);

static void gatt_enter(struct bt_stack *s, struct bt_link *l, uint8_t state)
{
    l->gatt.state = state;
    l->gatt.cursor = 0;
    l->gatt.next = 0;
    gatt_next(s, l);
}

/* Issues the next request of the current discovery stage, or moves to the following stage. */
static void gatt_next(struct bt_stack *s, struct bt_link *l)
{
    struct bt_gatt *g = &l->gatt;
    struct bt_report_char *r;
    g->deadline = now(s) + GATT_TIMEOUT_MS;
    switch (g->state) {
    case GATT_SERVICES: gatt_range(s, l, 0x10, g->next ? g->next : 1, 0xffff, 0x2800); return;
    case GATT_CHARS: gatt_range(s, l, 0x08, g->next ? g->next : g->hid_start, g->hid_end, 0x2803); return;
    case GATT_DESCS:
        for (; g->cursor < g->report_count; ++g->cursor, g->next = 0) {
            r = &g->report[g->cursor];
            if (!g->next) g->next = (uint16_t)(r->value + 1);
            if (r->value < r->end && g->next <= r->end) { gatt_range(s, l, 0x04, g->next, r->end, 0); return; }
        }
        gatt_enter(s, l, GATT_REFS);
        return;
    case GATT_REFS:
        for (; g->cursor < g->report_count; ++g->cursor)
            if (g->report[g->cursor].ref) { gatt_read(s, l, g->report[g->cursor].ref, 0); return; }
        l->hid_length = 0;
        gatt_enter(s, l, GATT_MAP);
        return;
    case GATT_MAP:
        if (!g->map_handle) { bt_link_drop(s, l, 0x13); return; }
        gatt_read(s, l, g->map_handle, l->hid_length);
        return;
    case GATT_PNP:
        if (g->dis_found) { gatt_range(s, l, 0x08, g->dis_start, g->dis_end, CHR_PNP); return; }
        gatt_enter(s, l, GATT_NOTIFY);
        return;
    case GATT_NOTIFY:
        for (; g->cursor < g->report_count; ++g->cursor) {
            r = &g->report[g->cursor];
            if (r->type == 1 && r->ccc) { gatt_write_ccc(s, l, r->ccc); return; }
        }
        g->state = GATT_READY;
        g->deadline = 0;
        l->deadline = 0;
        l->dev->flags |= BT_DEV_HID;
        l->dev->profiles |= 1;
        l->hid_attached = 1;
        if (s->port.hid_attach)
            s->port.hid_attach(s->port.context, l->id, l->hid_desc, l->hid_length, l->dev->bond.vendor,
                               l->dev->bond.product);
        if (s->port.keys_changed) s->port.keys_changed(s->port.context);
        bt_changed(s);
        return;
    default:
        g->deadline = 0;
        return;
    }
}

static void gatt_start(struct bt_stack *s, struct bt_link *l)
{
    uint8_t p[3] = { 0x02, ATT_MTU, 0 };
    memset(&l->gatt, 0, sizeof l->gatt);
    l->gatt.mtu = 23;
    l->gatt.state = GATT_MTU;
    l->gatt.deadline = now(s) + GATT_TIMEOUT_MS;
    att_send(s, l, p, 3);
}

static void services(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_gatt *g = &l->gatt;
    uint16_t item, off, end = 0;
    if (n < 2) return;
    item = p[1];
    if (item < 6 || (uint32_t)(n - 2) < item) { gatt_enter(s, l, GATT_CHARS); return; }
    for (off = 2; (uint32_t)off + item <= n; off = (uint16_t)(off + item)) {
        const uint16_t start = rd16(p + off);
        end = rd16(p + off + 2);
        if (end < start) return;
        if (item == 6 && rd16(p + off + 4) == HID_SERVICE && !g->hid_start) { g->hid_start = start; g->hid_end = end; }
        if (item == 6 && rd16(p + off + 4) == DIS_SERVICE) { g->dis_found = 1; g->dis_start = start; g->dis_end = end; }
    }
    if (end == 0xffff || end < g->next) {
        if (!g->hid_start) { bt_link_drop(s, l, 0x13); return; }        /* nothing we can use */
        gatt_enter(s, l, GATT_CHARS);
        return;
    }
    g->next = (uint16_t)(end + 1);
    gatt_next(s, l);
}

static void characteristics(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_gatt *g = &l->gatt;
    uint16_t item, off, decl = 0;
    if (n < 2) return;
    item = p[1];
    if (item < 7 || (uint32_t)(n - 2) < item) { gatt_enter(s, l, GATT_DESCS); return; }
    for (off = 2; (uint32_t)off + item <= n; off = (uint16_t)(off + item)) {
        const uint8_t props = p[off + 2];
        const uint16_t value = rd16(p + off + 3);
        const uint16_t uuid = item == 7 ? rd16(p + off + 5) : 0;
        unsigned i;
        decl = rd16(p + off);
        if (decl < g->hid_start || value > g->hid_end || value <= decl) return;
        for (i = 0; i < g->report_count; ++i)                       /* close the previous report's handle range */
            if (g->report[i].value < decl && g->report[i].end >= decl) g->report[i].end = (uint16_t)(decl - 1);
        if (uuid == CHR_REPORT_MAP) g->map_handle = value;
        if (uuid == CHR_REPORT && g->report_count < BT_GATT_REPORTS) {
            struct bt_report_char *r = &g->report[g->report_count++];
            r->value = value;
            r->end = g->hid_end;
            r->props = props;
            r->type = 1;
        }
    }
    if (decl >= g->hid_end || decl < g->next) { gatt_enter(s, l, GATT_DESCS); return; }
    g->next = (uint16_t)(decl + 1);
    gatt_next(s, l);
}

static void descriptors(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_gatt *g = &l->gatt;
    struct bt_report_char *r;
    uint16_t off, last = 0;
    if (g->cursor >= g->report_count) return;
    r = &g->report[g->cursor];
    if (n >= 6 && p[1] == 1)
        for (off = 2; (uint32_t)off + 4 <= n; off = (uint16_t)(off + 4)) {
            const uint16_t h = rd16(p + off), uuid = rd16(p + off + 2);
            last = h;
            if (h > r->end) break;
            if (uuid == 0x2902) r->ccc = h;
            if (uuid == 0x2908) r->ref = h;
        }
    if (!last || last >= r->end || last < g->next) { ++g->cursor; g->next = 0; }
    else g->next = (uint16_t)(last + 1);
    gatt_next(s, l);
}

static void read_value(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_gatt *g = &l->gatt;
    if (g->state == GATT_REFS && g->cursor < g->report_count) {
        if (n >= 3) { g->report[g->cursor].id = p[1]; g->report[g->cursor].type = p[2]; }
        ++g->cursor;
        gatt_next(s, l);
    } else if (g->state == GATT_MAP) {
        const uint16_t got = (uint16_t)(n - 1);
        if ((uint32_t)l->hid_length + got > BT_HID_DESC_MAX) { bt_link_drop(s, l, 0x13); return; }
        memcpy(l->hid_desc + l->hid_length, p + 1, got);
        l->hid_length = (uint16_t)(l->hid_length + got);
        if (got && got >= g->mtu - 1) gatt_next(s, l);             /* more may follow */
        else gatt_enter(s, l, GATT_PNP);
    }
}

void bt_le_att(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    struct bt_gatt *g = &l->gatt;
    uint8_t op;
    if (!n || !l->dev) return;
    op = p[0];
    if (op == 0x1b || op == 0x1d) {                                 /* notification / indication */
        uint8_t rep[1 + 512];
        uint16_t handle, len;
        unsigned i;
        if (op == 0x1d) { uint8_t c = 0x1e; att_send(s, l, &c, 1); }
        if (n < 3 || !l->encrypted || !l->hid_attached) return;
        handle = rd16(p + 1);
        len = (uint16_t)(n - 3);
        if (len > sizeof rep - 1) return;
        for (i = 0; i < g->report_count; ++i) {
            const struct bt_report_char *r = &g->report[i];
            if (r->value != handle || r->type != 1) continue;
            rep[0] = r->id;
            memcpy(rep + 1, p + 3, len);
            if (s->port.hid_input)
                s->port.hid_input(s->port.context, l->id, r->id ? rep : rep + 1, (uint32_t)(r->id ? len + 1 : len));
            return;
        }
        return;
    }
    if (op == 0x02 && n >= 3) {                                      /* the peer is also a client */
        uint8_t r[3] = { 0x03, ATT_MTU, 0 };
        att_send(s, l, r, 3);
        return;
    }
    if (op == 0x04 || op == 0x06 || op == 0x08 || op == 0x0a || op == 0x0c || op == 0x0e || op == 0x10 || op == 0x12 ||
        op == 0x16 || op == 0x18) {                                  /* we serve no attributes */
        uint8_t e[5] = { 0x01, op, 0x00, 0x00, (uint8_t)((op == 0x12 || op == 0x0a) ? 0x01 : 0x0a) };
        if (n >= 3) { e[2] = p[1]; e[3] = p[2]; }
        att_send(s, l, e, 5);
        return;
    }
    if (g->state == GATT_IDLE || g->state == GATT_READY) return;
    if (op == 0x01) {                                                /* error response: the stage is complete */
        if (n < 5) return;
        switch (g->state) {
        case GATT_MTU: gatt_enter(s, l, GATT_SERVICES); break;
        case GATT_SERVICES:
            if (!g->hid_start) bt_link_drop(s, l, 0x13); else gatt_enter(s, l, GATT_CHARS);
            break;
        case GATT_CHARS: gatt_enter(s, l, GATT_DESCS); break;
        case GATT_DESCS: ++g->cursor; g->next = 0; gatt_next(s, l); break;
        case GATT_REFS: ++g->cursor; gatt_next(s, l); break;
        case GATT_MAP:
            if (l->hid_length) gatt_enter(s, l, GATT_PNP); else bt_link_drop(s, l, 0x13);
            break;
        case GATT_PNP: gatt_enter(s, l, GATT_NOTIFY); break;
        case GATT_NOTIFY: ++g->cursor; gatt_next(s, l); break;
        default: break;
        }
        return;
    }
    if (g->state == GATT_MTU && op == 0x03 && n >= 3) {
        g->mtu = rd16(p + 1) < ATT_MTU ? rd16(p + 1) : ATT_MTU;
        if (g->mtu < 23) g->mtu = 23;
        gatt_enter(s, l, GATT_SERVICES);
    } else if (g->state == GATT_SERVICES && op == 0x11) services(s, l, p, n);
    else if (g->state == GATT_CHARS && op == 0x09) characteristics(s, l, p, n);
    else if (g->state == GATT_DESCS && op == 0x05) descriptors(s, l, p, n);
    else if ((g->state == GATT_REFS || g->state == GATT_MAP) && (op == 0x0b || op == 0x0d)) read_value(s, l, p, n);
    else if (g->state == GATT_PNP && op == 0x09) {
        if (n >= 11 && p[1] >= 9) { l->dev->bond.vendor = rd16(p + 5); l->dev->bond.product = rd16(p + 7); }
        gatt_enter(s, l, GATT_NOTIFY);
    } else if (g->state == GATT_NOTIFY && op == 0x13) { ++g->cursor; gatt_next(s, l); }
}

/* ---------------------------------------------------------------- link state */
static void finish_pairing(struct bt_stack *s, struct bt_link *l)
{
    struct bt_smp *m = &l->smp;
    struct bt_dev *d = l->dev;
    memcpy(d->bond.ltk, m->ltk, 16);
    truncate_key(d->bond.ltk, key_size(m));
    d->bond.has_ltk = 1;
    d->bond.sc = m->sc;
    d->bond.key_size = key_size(m);
    if (m->sc) { d->bond.ediv = 0; memset(d->bond.rand, 0, 8); }
    m->state = SMP_DONE;
    m->deadline = 0;
    bt_paired(s, d);
    gatt_start(s, l);
}

void bt_le_encryption(struct bt_stack *s, struct bt_link *l, int ok)
{
    struct bt_smp *m = &l->smp;
    if (!ok) { bt_fail(s, l->dev, BT_E_AUTH); bt_link_drop(s, l, 0x05); return; }
    l->encrypted = 1;
    l->key_size_ok = 1;
    if (m->state == SMP_WAIT_ENCRYPT) {
        m->state = SMP_WAIT_KEYS;
        keys_received(s, l);                       /* finishes now when the peer sends nothing */
    } else if (m->state == SMP_IDLE && l->gatt.state == GATT_IDLE) {
        gatt_start(s, l);                          /* reconnection with a stored key */
    }
    bt_changed(s);
}

static void connected(struct bt_stack *s, const uint8_t *p)
{
    struct bt_dev *d = s->le_target;
    struct bt_link *l = 0;
    const uint8_t status = p[0];
    unsigned i;
    s->le_connecting = 0;
    s->le_target = 0;
    if (status) {
        if (d) {
            d->phase = DEV_IDLE;
            d->rpa_valid = 0;
            if (d->pairing) bt_fail(s, d, BT_E_FAILED);
            d->want_connect = 0;
        }
        bt_scan_update(s);
        bt_changed(s);
        return;
    }
    for (i = 0; i < BT_MAX_LINKS; ++i)
        if (!s->link[i].used) { l = &s->link[i]; break; }
    if (!l || !d || d->user_disconnected || p[3] != 0 /* we are the central */) {
        uint8_t q[3]; wr16(q, (uint16_t)(rd16(p + 1) & 0x0fff)); q[2] = 0x13; bt_cmd(s, 0x0406, q, 3);
        if (d) d->phase = DEV_IDLE;
        return;
    }
    memset(l, 0, sizeof *l);
    l->used = l->le = l->initiator = 1;
    l->handle = rd16(p + 1) & 0x0fff;
    l->dev = d;
    l->peer_addr_type = p[4] & 1;
    memcpy(l->peer.b, p + 5, 6);
    l->peer.type = l->peer_addr_type ? BT_ADDR_LE_RANDOM : BT_ADDR_LE_PUBLIC;
    l->id = ++s->next_id;
    l->opened_ms = now(s);
    l->deadline = l->opened_ms + BT_PAIR_TIMEOUT_MS;
    d->phase = DEV_CONNECTED;
    d->want_connect = 0;
    if (d->bond.has_ltk) start_encryption(s, l, d->bond.rand, d->bond.ediv, d->bond.ltk);
    else if (d->pairing) smp_start(s, l);
    else bt_link_drop(s, l, 0x13);
    bt_scan_update(s);
    bt_changed(s);
}

void bt_le_event(struct bt_stack *s, const uint8_t *p, uint8_t n)
{
    unsigned i;
    if (!p) {                                            /* a key command was refused */
        for (i = 0; i < BT_MAX_LINKS; ++i)
            if (s->link[i].used && s->link[i].le &&
                (s->link[i].smp.state == SMP_WAIT_PUBKEY_LOCAL || s->link[i].smp.state == SMP_WAIT_DHKEY))
                smp_fail(s, &s->link[i], 0x08);
        return;
    }
    if (!n) return;
    switch (p[0]) {
    case 0x01:
        if (n >= 19 && s->le_connecting) connected(s, p + 1);
        break;
    case 0x02: {
        uint32_t off = 2;
        if (n < 2) break;
        for (i = 0; i < p[1]; ++i) {
            uint32_t len;
            if (off + 10 > n) break;
            len = p[off + 8];
            if (off + 10 + len > n) break;
            adv_report(s, p[off], p[off + 1], p + off + 2, p + off + 9, len, (int8_t)p[off + 9 + len]);
            off += 10 + len;
        }
        break;
    }
    case 0x05: {                                          /* LTK request: only peripherals receive this */
        if (n >= 3) bt_cmd(s, OP_LE_LTK_NEGATIVE, p + 1, 2);
        break;
    }
    case 0x06:
        if (n >= 11) {
            uint8_t r[14] = {0};
            memcpy(r, p + 1, 10);
            bt_cmd(s, OP_LE_PARAM_REPLY, r, 14);
        }
        break;
    case 0x08:                                            /* local P-256 public key */
        if (n < 66) break;
        for (i = 0; i < BT_MAX_LINKS; ++i) {
            struct bt_link *l = &s->link[i];
            if (!l->used || !l->le || l->smp.state != SMP_WAIT_PUBKEY_LOCAL) continue;
            if (p[1]) { smp_fail(s, l, 0x08); break; }
            memcpy(l->smp.local_pk, p + 2, 64);
            l->smp.state = SMP_WAIT_PUBKEY_PEER;
            smp_send(s, l, SMP_PUBLIC_KEY, l->smp.local_pk, 64);
            break;
        }
        break;
    case 0x09:                                            /* DHKey */
        if (n < 34) break;
        for (i = 0; i < BT_MAX_LINKS; ++i) {
            struct bt_link *l = &s->link[i];
            if (!l->used || !l->le || !l->smp.sc || l->smp.have_dhkey || l->smp.state <= SMP_WAIT_PUBKEY_PEER ||
                l->smp.state >= SMP_WAIT_ENCRYPT)
                continue;
            if (p[1]) { smp_fail(s, l, 0x0b); break; }     /* the controller rejected the peer's point */
            memcpy(l->smp.dhkey, p + 2, 32);
            l->smp.have_dhkey = 1;
            if (l->smp.state == SMP_WAIT_DHKEY) sc_check(s, l);
            break;
        }
        break;
    default:
        break;
    }
}

void bt_le_tick(struct bt_stack *s)
{
    const uint64_t t = now(s);
    unsigned i;
    if (s->le_connecting && t >= s->le_connect_deadline) {
        s->le_connect_deadline = t + 3000u;
        bt_cmd(s, OP_LE_CREATE_CANCEL, 0, 0);            /* the connection-complete event reports the cancel */
    }
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (!l->used || !l->le) continue;
        if (l->smp.state != SMP_IDLE && l->smp.state != SMP_DONE && l->smp.deadline && t >= l->smp.deadline) {
            l->smp.deadline = 0;
            smp_fail(s, l, 0x08);
        }
        if (l->gatt.state != GATT_IDLE && l->gatt.state != GATT_READY && l->gatt.deadline && t >= l->gatt.deadline) {
            l->gatt.deadline = 0;
            bt_link_drop(s, l, 0x13);
        }
    }
}

void bt_le_link_down(struct bt_stack *s, struct bt_link *l)
{
    if (!l->le) return;
    if (l->hid_attached) {
        l->hid_attached = 0;
        if (s->port.hid_detach) s->port.hid_detach(s->port.context, l->id);
    }
    l->smp.state = SMP_IDLE;
    l->gatt.state = GATT_IDLE;
    if (l->dev) l->dev->rpa_valid = 0;
}

/* HID output reports: HIDP DATA on the classic interrupt channel, or a write without response to the matching HOGP
 * output report. Only over the encrypted link the device was attached on. */
int bt_hid_output(struct bt_stack *s, uint32_t id, const uint8_t *report, uint32_t length)
{
    uint8_t p[1 + 64];
    unsigned i, r;
    if (!length || length > sizeof p - 3) return BT_E_INVALID;
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (!l->used || l->id != id || !l->hid_attached || !l->encrypted) continue;
        if (!l->le) {
            struct bt_chan *c = bt_chan_find(s, l, OWN_HID_INTERRUPT);
            if (!c) return BT_E_NOT_READY;
            p[0] = 0xa2;
            memcpy(p + 1, report, length);
            return bt_l2cap_send(s, c, p, (uint16_t)(length + 1)) ? BT_E_FAILED : BT_OK;
        }
        for (r = 0; r < l->gatt.report_count; ++r) {
            const struct bt_report_char *rc = &l->gatt.report[r];
            const unsigned skip = rc->id ? 1u : 0u;
            if (rc->type != 2 || (rc->id && rc->id != report[0]) || length <= skip) continue;
            p[0] = 0x52; wr16(p + 1, rc->value);
            memcpy(p + 3, report + skip, length - skip);
            att_send(s, l, p, (uint16_t)(3 + length - skip));
            return BT_OK;
        }
        return BT_E_UNSUPPORTED;
    }
    return BT_E_NOT_FOUND;
}
