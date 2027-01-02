/* SPDX-License-Identifier: GPL-2.0-only
 * BR/EDR: discovery results, connections, Secure Simple Pairing (the controller does the elliptic curve), stored link
 * keys and the HID profile. */
#include "bt_int.h"

#define OP_CREATE_CONNECTION    0x0405
#define OP_ACCEPT               0x0409
#define OP_REJECT               0x040A
#define OP_LINK_KEY_REPLY       0x040B
#define OP_LINK_KEY_NEGATIVE    0x040C
#define OP_PIN_REPLY            0x040D
#define OP_PIN_NEGATIVE         0x040E
#define OP_AUTH_REQUESTED       0x0411
#define OP_SET_ENCRYPTION       0x0413
#define OP_REMOTE_NAME          0x0419
#define OP_IOCAP_REPLY          0x042B
#define OP_IOCAP_NEGATIVE       0x0434
#define OP_INQUIRY_CANCEL       0x0402
#define OP_READ_KEY_SIZE        0x1408

#define IO_DISPLAY_YESNO 1
#define IO_NO_IO 3

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

uint32_t bt_class_flags(uint32_t cod, uint16_t appearance)
{
    uint32_t f = 0;
    const uint32_t major = (cod >> 8) & 0x1f;
    if (major == 5) {
        f |= BT_DEV_HID;
        if (cod & 0x40) f |= BT_DEV_KEYBOARD;
        if (cod & 0x80) f |= BT_DEV_POINTER;
        if (((cod >> 2) & 0x0f) == 1 || ((cod >> 2) & 0x0f) == 2) f |= BT_DEV_GAMEPAD;
    } else if (major == 4) {
        f |= BT_DEV_AUDIO;
    }
    if ((appearance >> 6) == 0x0f) {                          /* HID appearance category */
        f |= BT_DEV_HID;
        if (appearance == 0x03c1) f |= BT_DEV_KEYBOARD;
        if (appearance == 0x03c2) f |= BT_DEV_POINTER;
        if (appearance == 0x03c3 || appearance == 0x03c4) f |= BT_DEV_GAMEPAD;
    }
    return f;
}

static void set_name(struct bt_dev *d, const uint8_t *p, uint32_t n)
{
    uint32_t i = 0;
    if (!n || !p[0]) return;
    while (i < n && i < BT_NAME_MAX - 1 && p[i]) { d->name[i] = (char)(p[i] < 0x20 ? ' ' : p[i]); ++i; }
    if (i < n && p[i]) while (i && ((uint8_t)p[i] & 0xc0) == 0x80) --i;       /* do not split a UTF-8 character */
    d->name[i] = 0;
}

static void found(struct bt_stack *s, const uint8_t *addr, uint8_t psm, uint32_t cod, uint16_t clock, int8_t rssi,
                  const uint8_t *eir, uint32_t eir_length)
{
    struct bt_dev *d;
    uint32_t off = 0;
    if (!s->scanning) return;
    d = bt_dev_get(s, addr, 0, 0);
    if (!d) return;
    d->page_scan_mode = psm;
    d->clock_offset = (uint16_t)(clock | 0x8000);
    d->cod = cod;
    d->rssi = rssi;
    d->seen_ms = now(s);
    d->flags |= BT_DEV_SEEN | bt_class_flags(cod, 0);
    while (off + 2 <= eir_length && eir[off]) {
        const uint32_t len = eir[off];
        if (off + 1 + len > eir_length) break;
        if (eir[off + 1] == 0x09 || (eir[off + 1] == 0x08 && !d->name[0])) set_name(d, eir + off + 2, len - 1);
        off += 1 + len;
    }
    bt_changed(s);
}

static void ask_name(struct bt_stack *s)
{
    unsigned i;
    if (s->name_target || s->inquiry_active) return;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        struct bt_dev *d = &s->dev[i];
        if (d->used && d->addr.type == BT_ADDR_BREDR && (d->flags & BT_DEV_SEEN) && !d->name[0] && !d->name_requested) {
            uint8_t p[10];
            memcpy(p, d->addr.b, 6);
            p[6] = d->page_scan_mode; p[7] = 0; wr16(p + 8, d->clock_offset);
            d->name_requested = 1;
            s->name_target = d;
            bt_cmd(s, OP_REMOTE_NAME, p, 10);
            return;
        }
    }
}

int bt_classic_connect(struct bt_stack *s, struct bt_dev *d)
{
    uint8_t p[13];
    unsigned i;
    if (d->phase != DEV_IDLE) return BT_OK;
    for (i = 0; i < BT_MAX_DEVICES; ++i)                         /* the controller pages one device at a time */
        if (s->dev[i].used && s->dev[i].addr.type == BT_ADDR_BREDR && s->dev[i].phase == DEV_CONNECTING)
            return BT_E_BUSY;
    for (i = 0; i < BT_MAX_LINKS && s->link[i].used; ++i) {}
    if (i == BT_MAX_LINKS) return BT_E_BUSY;
    if (s->inquiry_active) { s->inquiry_active = 0; bt_cmd(s, OP_INQUIRY_CANCEL, 0, 0); }
    memcpy(p, d->addr.b, 6);
    wr16(p + 6, 0xcc18);                                          /* DM1..DH5 */
    p[8] = d->page_scan_mode; p[9] = 0; wr16(p + 10, d->clock_offset);
    p[12] = 1;
    d->phase = DEV_CONNECTING;
    bt_cmd(s, OP_CREATE_CONNECTION, p, 13);
    return BT_OK;
}

void bt_classic_secure(struct bt_stack *s, struct bt_link *l)
{
    uint8_t p[3];
    if (l->encrypted) return;
    wr16(p, l->handle);
    if (l->authenticated) { p[2] = 1; bt_cmd(s, OP_SET_ENCRYPTION, p, 3); }
    else if (!l->auth_requested) { l->auth_requested = 1; bt_cmd(s, OP_AUTH_REQUESTED, p, 2); }
}

static struct bt_link *new_link(struct bt_stack *s, struct bt_dev *d, uint16_t handle)
{
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i)
        if (!s->link[i].used) {
            struct bt_link *l = &s->link[i];
            memset(l, 0, sizeof *l);
            l->used = 1;
            l->handle = handle;
            l->dev = d;
            l->peer = d->addr;
            l->id = ++s->next_id;
            l->remote_io = 0xff;
            l->opened_ms = now(s);
            l->deadline = l->opened_ms + BT_PAIR_TIMEOUT_MS;
            return l;
        }
    return 0;
}

static void connection_complete(struct bt_stack *s, const uint8_t *p)
{
    const uint8_t status = p[0];
    const uint16_t handle = rd16(p + 1) & 0x0fff;
    struct bt_dev *d = bt_dev_find(s, p + 3, 0, 0);
    struct bt_link *l;
    int initiated;
    if (p[9] != 1) return;                                        /* ACL only */
    if (!d && !status) d = bt_dev_get(s, p + 3, 0, 0);
    if (!d) {
        if (!status) { uint8_t q[3]; wr16(q, handle); q[2] = 0x13; bt_cmd(s, 0x0406, q, 3); }
        return;
    }
    initiated = d->phase == DEV_CONNECTING;
    if (status) {
        d->phase = DEV_IDLE;
        if (d->want_connect || d->pairing) bt_fail(s, d, status == 0x04 ? BT_E_TIMEOUT : BT_E_FAILED);
        ask_name(s);
        return;
    }
    if (bt_link_of(s, d) || !(l = new_link(s, d, handle))) {
        uint8_t q[3]; wr16(q, handle); q[2] = 0x13; bt_cmd(s, 0x0406, q, 3);
        return;
    }
    d->phase = DEV_CONNECTED;
    l->initiator = (uint8_t)initiated;
    d->want_connect = 0;
    if (initiated) bt_classic_secure(s, l);
    bt_changed(s);
}

static void connection_request(struct bt_stack *s, const uint8_t *p)
{
    struct bt_dev *d = bt_dev_find(s, p, 0, 0);
    const uint32_t cod = (uint32_t)p[6] | ((uint32_t)p[7] << 8) | ((uint32_t)p[8] << 16);
    uint8_t q[7];
    const int bonded = d && d->bond.has_link_key && !d->user_disconnected;
    memcpy(q, p, 6);
    if (p[9] != 1) {                                                 /* a voice link, not a connection */
        bt_hfp_event(s, 0x04, p, 10);
        return;
    }
    if ((bonded || s->discoverable || (d && d->pairing))) {
        d = bt_dev_get(s, p, 0, 0);
        if (d) {
            d->cod = cod;
            d->flags |= bt_class_flags(cod, 0);
            d->seen_ms = now(s);
            d->want_connect = 0;                                     /* it came to us */
            q[6] = 0x00;                                             /* become the master */
            bt_cmd(s, OP_ACCEPT, q, 7);
            return;
        }
    }
    q[6] = 0x0f;                                                     /* unacceptable address */
    bt_cmd(s, OP_REJECT, q, 7);
}

/* Secure link up: learn what the device offers. */
static void secured(struct bt_stack *s, struct bt_link *l)
{
    struct bt_dev *d = l->dev;
    l->deadline = 0;
    if (d->pairing) bt_paired(s, d);
    else if (s->port.keys_changed) s->port.keys_changed(s->port.context);
    bt_l2cap_security_changed(s, l);
    bt_sdp_start(s, l);
    if (d->flags & BT_DEV_AUDIO) { bt_a2dp_link_ready(s, l); bt_hfp_link_ready(s, l); }
    if (!d->name[0]) { d->flags |= BT_DEV_SEEN; ask_name(s); }
    bt_changed(s);
}

static void try_attach(struct bt_stack *s, struct bt_link *l)
{
    const struct bt_chan *c = bt_chan_find(s, l, OWN_HID_CONTROL), *i = bt_chan_find(s, l, OWN_HID_INTERRUPT);
    if (l->hid_attached || !l->hid_length || !c || c->state != CH_OPEN || !i || i->state != CH_OPEN) return;
    l->hid_attached = 1;
    if (s->port.hid_attach)
        s->port.hid_attach(s->port.context, l->id, l->hid_desc, l->hid_length, l->dev->bond.vendor,
                           l->dev->bond.product);
    bt_changed(s);
}

void bt_classic_sdp_done(struct bt_stack *s, struct bt_link *l, int ok)
{
    struct bt_dev *d = l->dev;
    if (ok && s->sdp.hid_length) {
        memcpy(l->hid_desc, s->sdp.hid_desc, s->sdp.hid_length);
        l->hid_length = (uint16_t)s->sdp.hid_length;
        d->flags |= BT_DEV_HID;
        d->profiles |= 1;
        if (s->port.keys_changed) s->port.keys_changed(s->port.context);
        if (l->initiator && !bt_chan_find(s, l, OWN_HID_CONTROL))
            (void)bt_l2cap_connect(s, l, 0x0011, OWN_HID_CONTROL);
        try_attach(s, l);
    }
    bt_changed(s);
}

void bt_hid_opened(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_link *l = c->link;
    if (c->owner == OWN_HID_CONTROL && c->initiator && !bt_chan_find(s, l, OWN_HID_INTERRUPT))
        (void)bt_l2cap_connect(s, l, 0x0013, OWN_HID_INTERRUPT);
    try_attach(s, l);
}

void bt_hid_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    struct bt_link *l = c->link;
    if (!n) return;
    if (c->owner == OWN_HID_INTERRUPT) {
        if (p[0] == 0xa1 && n > 1 && l->hid_attached && l->encrypted && s->port.hid_input)
            s->port.hid_input(s->port.context, l->id, p + 1, (uint32_t)(n - 1));
    } else if (p[0] == 0x15 && l->encrypted && l->dev) {                    /* virtual cable unplug */
        const struct bt_addr a = l->dev->addr;
        (void)bt_forget(s, &a);
    }
}

void bt_hid_closed(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_link *l = c->link;
    if (l->hid_attached) {
        l->hid_attached = 0;
        if (s->port.hid_detach) s->port.hid_detach(s->port.context, l->id);
    }
    if (l->used && !l->closing) bt_link_drop(s, l, 0x13);
}

static void encryption_change(struct bt_stack *s, const uint8_t *p, uint8_t n)
{
    struct bt_link *l = bt_link_by_handle(s, rd16(p + 1) & 0x0fff);
    uint8_t q[2];
    if (!l || l->le) return;
    if (p[0] || (n >= 4 && !p[3])) {
        if (l->encrypted || p[0]) { bt_fail(s, l->dev, BT_E_AUTH); bt_link_drop(s, l, 0x05); }
        return;
    }
    l->encrypted = 1;
    wr16(q, l->handle);
    bt_cmd(s, OP_READ_KEY_SIZE, q, 2);                    /* reject a downgraded key before trusting the link */
}

void bt_classic_command(struct bt_stack *s, uint16_t opcode, const uint8_t *r, uint8_t n)
{
    struct bt_link *l;
    if (opcode != OP_READ_KEY_SIZE || n < 3) return;
    l = bt_link_by_handle(s, rd16(r + 1) & 0x0fff);
    if (!l || l->le || !l->encrypted || l->key_size_ok) return;
    if (r[0] || n < 4 || r[3] < BT_MIN_KEY_SIZE || !l->dev->bond.has_link_key) {
        bt_fail(s, l->dev, BT_E_AUTH);
        bt_link_drop(s, l, 0x05);
        return;
    }
    l->key_size_ok = 1;
    l->dev->bond.key_size = r[3];
    secured(s, l);
}

/* Pairing requests are honoured only when the person asked for them: they started pairing with this device, or made
 * the computer discoverable. */
static int pairing_allowed(const struct bt_stack *s, const struct bt_dev *d)
{
    return d && (d->pairing || s->discoverable);
}

void bt_classic_event(struct bt_stack *s, uint8_t code, const uint8_t *p, uint8_t n)
{
    struct bt_dev *d;
    struct bt_link *l;
    unsigned i;
    switch (code) {
    case 0x01:                                            /* Inquiry Complete */
        s->inquiry_active = 0;
        ask_name(s);
        bt_changed(s);
        break;
    case 0x02:                                            /* Inquiry Result */
        for (i = 0; n && i < p[0] && 1 + 14 * (i + 1) <= n; ++i) {
            const uint8_t *r = p + 1 + 14 * i;
            found(s, r, r[6], (uint32_t)r[9] | ((uint32_t)r[10] << 8) | ((uint32_t)r[11] << 16), rd16(r + 12), 127, 0, 0);
        }
        break;
    case 0x22:                                            /* Inquiry Result with RSSI */
        for (i = 0; n && i < p[0] && 1 + 14 * (i + 1) <= n; ++i) {
            const uint8_t *r = p + 1 + 14 * i;
            found(s, r, r[6], (uint32_t)r[8] | ((uint32_t)r[9] << 8) | ((uint32_t)r[10] << 16), rd16(r + 11),
                  (int8_t)r[13], 0, 0);
        }
        break;
    case 0x2f:                                            /* Extended Inquiry Result */
        if (n >= 15)
            found(s, p + 1, p[7], (uint32_t)p[9] | ((uint32_t)p[10] << 8) | ((uint32_t)p[11] << 16), rd16(p + 12),
                  (int8_t)p[14], p + 15, (uint32_t)(n - 15));
        break;
    case 0x07:                                            /* Remote Name Request Complete */
        if (n < 7) break;
        d = bt_dev_find(s, p + 1, 0, 0);
        if (d && !p[0]) set_name(d, p + 7, (uint32_t)(n - 7));
        if (d == s->name_target) s->name_target = 0;
        ask_name(s);
        bt_changed(s);
        break;
    case 0x03:
        if (n >= 11) connection_complete(s, p);
        break;
    case 0x04:
        if (n >= 10) connection_request(s, p);
        break;
    case 0x2c:                                            /* Synchronous Connection Complete */
        bt_hfp_event(s, code, p, n);
        break;
    case 0x06:                                            /* Authentication Complete */
        if (n < 3 || !(l = bt_link_by_handle(s, rd16(p + 1) & 0x0fff)) || l->le) break;
        l->auth_requested = 0;
        if (p[0]) {
            if (p[0] == 0x06 && l->dev->pairing && l->dev->bond.has_link_key) {
                l->dev->bond.has_link_key = 0;            /* the device forgot us; the person asked to pair again */
                bt_classic_secure(s, l);
                break;
            }
            bt_fail(s, l->dev, BT_E_AUTH);
            bt_link_drop(s, l, 0x05);
            break;
        }
        l->authenticated = 1;
        bt_classic_secure(s, l);
        break;
    case 0x08: case 0x30:
        if (n >= 3) encryption_change(s, p, code == 0x30 ? 3 : n);
        break;
    case 0x16:                                            /* PIN Code Request (pre-2.1 devices) */
        if (n < 6) break;
        d = bt_dev_find(s, p, 0, 0);
        if (!pairing_allowed(s, d)) { bt_cmd_bdaddr(s, OP_PIN_NEGATIVE, p); break; }
        {
            uint8_t q[23] = {0};
            uint32_t pin = 0;
            memcpy(q, p, 6);
            if (d->flags & BT_DEV_KEYBOARD) {             /* show a random PIN to type */
                uint8_t r[4];
                s->port.random(s->port.context, r, 4);
                pin = ((uint32_t)r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16) | ((uint32_t)r[3] << 24)) % 1000000u;
                q[6] = 6;
                for (i = 0; i < 6; ++i) { uint32_t v = pin, k; for (k = i; k < 5; ++k) v /= 10; q[7 + i] = (uint8_t)('0' + v % 10); }
                d->legacy_pin = 1;
                bt_prompt_set(s, BT_PROMPT_SHOW_PASSKEY, d, pin);
            } else {
                q[6] = 4; memcpy(q + 7, "0000", 4);
            }
            bt_cmd(s, OP_PIN_REPLY, q, 23);
        }
        break;
    case 0x17:                                            /* Link Key Request */
        if (n < 6) break;
        d = bt_dev_find(s, p, 0, 0);
        if (d && d->bond.has_link_key) {
            uint8_t q[22];
            memcpy(q, p, 6); memcpy(q + 6, d->bond.link_key, 16);
            bt_cmd(s, OP_LINK_KEY_REPLY, q, 22);
        } else {
            bt_cmd_bdaddr(s, OP_LINK_KEY_NEGATIVE, p);
        }
        break;
    case 0x18:                                            /* Link Key Notification */
        if (n < 23) break;
        d = bt_dev_find(s, p, 0, 0);
        if (!pairing_allowed(s, d) || p[22] == 0x03 /* debug key */) {
            if (d && (l = bt_link_of(s, d))) bt_link_drop(s, l, 0x05);
            break;
        }
        memcpy(d->bond.link_key, p + 6, 16);
        d->bond.link_key_type = p[22];
        d->bond.has_link_key = 1;
        d->user_disconnected = 0;
        if (s->port.keys_changed) s->port.keys_changed(s->port.context);
        break;
    case 0x31:                                            /* IO Capability Request */
        if (n < 6) break;
        d = bt_dev_find(s, p, 0, 0);
        if (!pairing_allowed(s, d)) {
            uint8_t q[7];
            memcpy(q, p, 6); q[6] = 0x18;                 /* pairing not allowed */
            bt_cmd(s, OP_IOCAP_NEGATIVE, q, 7);
        } else {
            uint8_t q[9];
            l = bt_link_of(s, d);
            memcpy(q, p, 6);
            q[6] = IO_DISPLAY_YESNO;
            q[7] = 0;                                     /* no out-of-band data */
            /* Ask for protection against a man in the middle whenever the other side can type or show a number. */
            q[8] = (uint8_t)(0x02 | (((d->flags & BT_DEV_KEYBOARD) ||
                                       (l && l->remote_io != 0xff && l->remote_io != IO_NO_IO)) ? 1 : 0));
            bt_cmd(s, OP_IOCAP_REPLY, q, 9);
        }
        break;
    case 0x32:                                            /* IO Capability Response */
        if (n >= 9 && (d = bt_dev_find(s, p, 0, 0)) && (l = bt_link_of(s, d))) l->remote_io = p[6];
        break;
    case 0x33:                                            /* User Confirmation Request */
        if (n < 10) break;
        d = bt_dev_find(s, p, 0, 0);
        if (!pairing_allowed(s, d) || !(l = bt_link_of(s, d))) { bt_cmd_bdaddr(s, 0x042D, p); break; }
        if (l->remote_io == IO_NO_IO && d->pairing) { bt_cmd_bdaddr(s, 0x042C, p); break; }  /* Just Works we began */
        bt_prompt_set(s, l->remote_io == IO_NO_IO ? BT_PROMPT_CONFIRM_PAIR : BT_PROMPT_CONFIRM_NUMBER, d,
                      ((uint32_t)p[6] | ((uint32_t)p[7] << 8) | ((uint32_t)p[8] << 16) | ((uint32_t)p[9] << 24)) % 1000000u);
        break;
    case 0x34:                                            /* User Passkey Request */
        if (n < 6) break;
        d = bt_dev_find(s, p, 0, 0);
        if (!pairing_allowed(s, d)) { bt_cmd_bdaddr(s, 0x042F, p); break; }
        bt_prompt_set(s, BT_PROMPT_ENTER_PASSKEY, d, 0);
        break;
    case 0x3b:                                            /* User Passkey Notification */
        if (n < 10) break;
        d = bt_dev_find(s, p, 0, 0);
        if (pairing_allowed(s, d))
            bt_prompt_set(s, BT_PROMPT_SHOW_PASSKEY, d,
                          (uint32_t)p[6] | ((uint32_t)p[7] << 8) | ((uint32_t)p[8] << 16) | ((uint32_t)p[9] << 24));
        break;
    case 0x36:                                            /* Simple Pairing Complete */
        if (n < 7) break;
        d = bt_dev_find(s, p + 1, 0, 0);
        if (!d) break;
        bt_prompt_clear(s, d);
        if (p[0]) {
            bt_fail(s, d, BT_E_AUTH);
            if ((l = bt_link_of(s, d))) bt_link_drop(s, l, 0x05);
        }
        break;
    default:
        break;
    }
}
