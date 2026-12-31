/* SPDX-License-Identifier: GPL-2.0-only
 * 802.11 core of Kernel64 (contracts: abi/shz_wlan.h for user space, wlan.h for radio drivers).
 *
 * The kernel part is deliberately small: the NtShzWlan control call, a bounded event queue, the 802.11 data <-> Ethernet
 * conversion, key bookkeeping and receive replay protection. It is in the kernel because data framing and key use sit in
 * the NIC path. Beacons, probe responses, authentication, association, EAPOL and SAE are NOT parsed here: management
 * frames are filtered on the fixed MAC header only and handed to the user-space service.
 *
 * Everything that arrives from the radio is hostile input. Receive rules, in the order they are applied:
 *  - only protocol version 0; management and Data / QoS Data frames; fragments are dropped (no reassembly, so none of the
 *    fragment cache or mixed-key attacks apply);
 *  - data: from the AP (From DS) and from the joined BSSID, to us or group addressed;
 *  - a protected frame counts only when the driver decrypted it with a key the core installed, and its packet number must
 *    be larger than the last one for that key and TID; once any key is installed unprotected data is refused;
 *  - A-MSDUs are unpacked only as unicast to us, never when the first subframe header looks like an LLC/SNAP header
 *    (CVE-2020-24588), and never carry EAPOL;
 *  - EAPOL goes to the service, only as unicast from the BSSID itself; everything else needs an authorized port;
 *  - group addressed frames that carry our own source address (the AP reflecting our broadcasts) are ignored.
 *
 * Concurrency: all state is under the net lock. The only syscall work outside it is copying user memory and the
 * authorization check (which takes the account authority lock).
 */
#include "wlan.h"
#include "auth_policy.h"
#include "sfs_mount.h"
#include "../../shizukufs/v1/libsfs/sfs.h"

#define ST_NO_SUCH_DEVICE      ((int32_t)0xC000000E)
#define ST_DEVICE_NOT_READY    ((int32_t)0xC00000A3)
#define ST_DEVICE_BUSY         ((int32_t)0x80000011)
#define ST_IO_DEVICE_ERROR     ((int32_t)0xC0000185)
#define ST_INVALID_DEVICE_STATE ((int32_t)0xC0000184)
#define ST_NOT_SUPPORTED       ((int32_t)0xC00000BB)
#define ST_NAME_NOT_FOUND      ((int32_t)0xC0000034)

#define SERVICE_IMAGE "C:\\SHZ\\SYS64\\SHZWLAN.EXE"
#define STORE_PATH "X:\\SHZ\\WLAN"                     /* X: is replaced by the installed system volume */
#define STORE_NAME "PROFILES"

#define HDR3 24u                                    /* frame control, duration, three addresses, sequence control */
#define EV_MAX 256u                                 /* queued events */
#define EV_MGMT_MAX 240u                            /* the rest is kept for EAPOL, SCAN_DONE and LINK_LOST */
#define EV_BYTES_MAX (256u * 1024u)
#define SCAN_LIMIT_MS 15000u                        /* a driver that never reports scan_done must not wedge the state */
#define BEACON_GAP_MS 500u                          /* beacons of the joined BSS passed to the service */
#define NSLOT 17u                                   /* replay counters: TID 0..15 and non-QoS */

typedef struct ev {
    struct ev *next;
    uint32_t type, len;
    int32_t status;
    uint32_t flags;
    uint16_t freq_mhz;
    int8_t rssi_dbm;
    uint8_t data[];
} ev_t;

typedef struct {
    int installed;
    uint8_t key[16];
    uint64_t pn[NSLOT];
    uint64_t mgmt_pn;
} wkey_t;

static struct {
    const wlan_ops_t *ops;
    const char *failed_driver;                      /* a radio was found but did not start: INFO still reports why */
    uint8_t mac[6];
    char status[64];
    int radio_on;
    int state;                                      /* SHZ_WLAN_IDLE, _JOINED, _ASSOCIATED or _CONNECTED */
    int scanning, link_lost_pending;
    uint64_t scan_deadline, beacon_at;
    shz_wlan_join bss;                              /* valid while state >= JOINED */
    shz_wlan_assoc assoc;
    int8_t rssi;
    wkey_t ptk, gtk[4];
    uint16_t seq;
    uint32_t tx_frames, rx_frames, tx_errors, rx_drops;
    kobject_t *owner;                               /* referenced process object of the controlling process */
    ev_t *ev_head, *ev_tail;
    uint32_t ev_count, ev_bytes;
    int overrun;
} W;

static uint8_t tx_frame[SHZ_WLAN_FRAME_MAX];
static uint8_t rx_eth[1514];
static const uint8_t rfc1042[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static int mac_eq(const uint8_t *a, const uint8_t *b) { return !memcmp(a, b, 6); }
static int joined(void) { return W.state >= SHZ_WLAN_JOINED; }
static int any_key(void) { return W.ptk.installed || W.gtk[0].installed || W.gtk[1].installed || W.gtk[2].installed || W.gtk[3].installed; }

void wlan_set_status(const char *text)
{
    unsigned i;
    for (i = 0; i + 1 < sizeof W.status && text && text[i]; ++i)
        W.status[i] = text[i];
    memset(W.status + i, 0, sizeof W.status - i);
}

int wlan_present(void) { return W.ops != 0; }
int wlan_link_up(void) { return W.ops && W.radio_on && W.state == SHZ_WLAN_CONNECTED; }
void wlan_get_mac(uint8_t mac[6]) { memcpy(mac, W.mac, 6); }

void wlan_attach(const wlan_ops_t *ops, const uint8_t mac[6])
{
    if (W.ops)
        return;
    W.ops = ops;
    memcpy(W.mac, mac, 6);
    W.radio_on = 1;
    W.state = SHZ_WLAN_IDLE;
    if (!W.status[0])
        wlan_set_status("ready");
    kprintf("K64 wlan: %s radio, address %x:%x:%x:%x:%x:%x\n", ops->name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void wlan_probe_failed(const char *driver)
{
    if (!W.ops && W.status[0]) {
        W.failed_driver = driver;
        kprintf("K64 wlan: %s: %s\n", driver, W.status);
    }
}

/* ---------------------------------------------------------------- event queue */
static void ev_flush(void)
{
    while (W.ev_head) {
        ev_t *e = W.ev_head;
        W.ev_head = e->next;
        kfree(e);
    }
    W.ev_tail = 0;
    W.ev_count = W.ev_bytes = 0;
    W.overrun = 0;
}

/* Never blocks: a full queue drops the new event and remembers that it did. */
static void ev_push(uint32_t type, int32_t status, uint32_t flags, uint16_t freq, int8_t rssi, const uint8_t *data, uint32_t len)
{
    ev_t *e;
    if (!W.owner || len > SHZ_WLAN_FRAME_MAX)
        return;
    if (W.ev_count >= (type == SHZ_WLAN_EV_MGMT ? EV_MGMT_MAX : EV_MAX) || W.ev_bytes + len > EV_BYTES_MAX ||
        !(e = kmalloc(sizeof *e + len))) {
        W.overrun = 1;
        return;
    }
    e->next = 0;
    e->type = type;
    e->len = len;
    e->status = status;
    e->flags = flags;
    e->freq_mhz = freq;
    e->rssi_dbm = rssi;
    if (len)
        memcpy(e->data, data, len);
    if (W.ev_tail) W.ev_tail->next = e;
    else W.ev_head = e;
    W.ev_tail = e;
    ++W.ev_count;
    W.ev_bytes += len;
    net_wake_all();
}

/* ---------------------------------------------------------------- association state */
static void drop_keys(void)
{
    memset(&W.ptk, 0, sizeof W.ptk);
    memset(W.gtk, 0, sizeof W.gtk);
}

static void port_close(void)
{
    if (W.state == SHZ_WLAN_CONNECTED) {
        W.state = SHZ_WLAN_ASSOCIATED;
        nic_wlan_port_closed();                     /* the stack must see the link go down, even for a moment */
    }
}

/* Station, keys and port are forgotten on both sides. Safe in any state; never called from inside a driver callback. */
static void do_leave(void)
{
    port_close();
    drop_keys();
    memset(&W.assoc, 0, sizeof W.assoc);
    memset(&W.bss, 0, sizeof W.bss);
    W.rssi = 0;
    W.link_lost_pending = 0;
    W.state = SHZ_WLAN_IDLE;
    if (W.ops && W.ops->leave())
        ++W.tx_errors;
}

/* ---------------------------------------------------------------- receive */
/* 0 = accept and remember. `repeat`: a further subframe of a hardware de-aggregated A-MSDU shares the packet number. */
static int replay_check(uint64_t *last, uint64_t pn, int repeat)
{
    if (pn >> 48 || pn < *last || (pn == *last && !repeat))
        return -1;
    *last = pn;
    return 0;
}

static void rx_mgmt(const uint8_t *f, uint32_t len, const wlan_rx_info_t *info)
{
    const unsigned sub = f[0] >> 4;
    const uint8_t *a1 = f + 4, *a2 = f + 10;
    const int to_us = mac_eq(a1, W.mac), group = a1[0] & 1;
    uint32_t flags = info->flags & WLAN_RX_DECRYPTED;

    if (!W.owner)
        return;
    if ((a2[0] & 1) || mac_eq(a2, W.mac) || (!to_us && !group))
        goto drop;
    if (joined() && mac_eq(a2, W.bss.bssid))
        W.rssi = info->rssi_dbm;
    if (sub == 8 || sub == 5) {                     /* beacon, probe response */
        if (flags)
            goto drop;
        if (!W.scanning) {
            if (!joined() || !mac_eq(a2, W.bss.bssid))
                return;                             /* nobody asked for other networks: not an error */
            if (sub == 8) {
                if (net_now() - W.beacon_at < BEACON_GAP_MS)
                    return;
                W.beacon_at = net_now();
            }
        }
    } else {
        if (!joined() || !mac_eq(a2, W.bss.bssid))
            goto drop;
        if (flags && (!to_us || !W.ptk.installed || replay_check(&W.ptk.mgmt_pn, info->pn, 0)))
            goto drop;
    }
    ++W.rx_frames;
    ev_push(SHZ_WLAN_EV_MGMT, 0, flags, info->freq_mhz, info->rssi_dbm, f, len);
    return;
drop:
    ++W.rx_drops;
}

static void rx_to_stack(const uint8_t *da, const uint8_t *sa, const uint8_t *llc, uint32_t len)
{
    const uint32_t n = len - 8;                     /* LLC/SNAP header and EtherType */
    if (W.state != SHZ_WLAN_CONNECTED || (sa[0] & 1) || mac_eq(sa, W.mac) || be16(llc + 6) < 0x600 || n > 1500) {
        ++W.rx_drops;
        return;
    }
    memcpy(rx_eth, da, 6);
    memcpy(rx_eth + 6, sa, 6);
    memcpy(rx_eth + 12, llc + 6, 2);
    memcpy(rx_eth + 14, llc + 8, n);
    ++W.rx_frames;
    nic_wlan_deliver(rx_eth, 14 + n);
}

static void rx_amsdu(const uint8_t *body, uint32_t len)
{
    uint32_t off = 0;
    if (len >= 6 && !memcmp(body, rfc1042, 6)) {    /* an ordinary MSDU whose A-MSDU bit was flipped on the air */
        ++W.rx_drops;
        return;
    }
    while (len - off >= 14) {
        const uint8_t *s = body + off;
        const uint32_t sublen = be16(s + 12);
        if (sublen < 8 || sublen > len - off - 14 || !mac_eq(s, W.mac) || memcmp(s + 14, rfc1042, 6) ||
            be16(s + 20) == 0x888e) {
            ++W.rx_drops;
            return;                                 /* one bad subframe condemns the rest */
        }
        rx_to_stack(s, s + 6, s + 14, sublen);
        off += (14 + sublen + 3) & ~3u;             /* sublen <= len: cannot wrap */
        if (off >= len)
            break;
    }
}

static void rx_data(const uint8_t *f, uint32_t len, const wlan_rx_info_t *info)
{
    const unsigned sub = f[0] >> 4;
    const uint8_t *a1 = f + 4, *a2 = f + 10, *a3 = f + 16;
    const int to_us = mac_eq(a1, W.mac), group = a1[0] & 1, qos = sub == 8;
    const int dec = (info->flags & WLAN_RX_DECRYPTED) != 0;
    uint32_t hlen = HDR3;
    unsigned tid = NSLOT - 1;
    int amsdu = 0;

    if (sub != 0 && sub != 8)
        return;                                     /* Null frames and the like carry nothing */
    if ((f[1] & 3) != 2 || !joined() || !mac_eq(a2, W.bss.bssid) || (!to_us && !group))
        goto drop;
    if (qos) {
        hlen += 2;
        if (len < hlen)
            goto drop;
        tid = f[HDR3] & 15;
        amsdu = (f[HDR3] & 0x80) != 0;
        if (f[1] & 0x80)
            hlen += 4;                              /* HT Control */
    }
    if (len < hlen + 8)
        goto drop;
    if (dec) {
        wkey_t *k;
        if (group) {
            if (info->key_index > 3)
                goto drop;
            k = &W.gtk[info->key_index];
        } else {
            k = &W.ptk;
        }
        if (!k->installed || replay_check(&k->pn[tid], info->pn, (info->flags & WLAN_RX_AMSDU_SUBFRAME) != 0))
            goto drop;
    } else if ((f[1] & 0x40) || any_key()) {
        goto drop;                                  /* undecryptable, or plaintext where only ciphertext belongs */
    }
    W.rssi = info->rssi_dbm;
    if (amsdu) {
        if (group)
            goto drop;
        rx_amsdu(f + hlen, len - hlen);
        return;
    }
    if (memcmp(f + hlen, rfc1042, 6))
        goto drop;
    if (be16(f + hlen + 6) == 0x888e) {
        const uint32_t n = len - hlen - 8;
        if (!to_us || !mac_eq(a3, W.bss.bssid) || n < 4)
            goto drop;
        ++W.rx_frames;
        ev_push(SHZ_WLAN_EV_EAPOL, 0, dec ? SHZ_WLAN_RX_DECRYPTED : 0, info->freq_mhz, info->rssi_dbm, f + hlen + 8, n);
        return;
    }
    rx_to_stack(a1, a3, f + hlen, len - hlen);
    return;
drop:
    ++W.rx_drops;
}

static void up_rx(const uint8_t *f, uint32_t len, const wlan_rx_info_t *info)
{
    if (!W.ops || !W.radio_on)
        return;
    if (len < HDR3 || len > SHZ_WLAN_FRAME_MAX || (f[0] & 3) || (f[1] & 4) || (f[22] & 15)) {
        ++W.rx_drops;                               /* runt, oversized, unknown version or a fragment */
        return;
    }
    switch (f[0] >> 2 & 3) {
    case 0: rx_mgmt(f, len, info); break;
    case 2: rx_data(f, len, info); break;
    default: break;                                 /* control frames are the hardware's business */
    }
}

static void up_scan_done(int status)
{
    if (!W.scanning)
        return;
    W.scanning = 0;
    ev_push(SHZ_WLAN_EV_SCAN_DONE, status ? ST_IO_DEVICE_ERROR : STATUS_SUCCESS, 0, 0, 0, 0, 0);
}

static void up_link_lost(void) { W.link_lost_pending = 1; }     /* handled after poll(): no re-entry into the driver */

static const wlan_up_t up = { up_rx, up_scan_done, up_link_lost };

/* ---------------------------------------------------------------- transmit */
static int tx_mpdu(uint32_t len, int protect)
{
    if (protect)
        tx_frame[1] |= 0x40;
    if (W.ops->tx(tx_frame, len, protect)) {
        ++W.tx_errors;
        return -1;
    }
    ++W.tx_frames;
    return 0;
}

/* Data frame to the AP; `payload` follows the EtherType `type`. */
static int tx_data(const uint8_t *da, uint16_t type, const uint8_t *payload, uint32_t n)
{
    uint32_t hlen = HDR3;
    const uint16_t seq = W.seq++;
    if (n > 1500)
        return -1;
    memset(tx_frame, 0, HDR3 + 2);
    tx_frame[0] = W.assoc.qos ? 0x88 : 0x08;
    tx_frame[1] = 0x01;                             /* To DS */
    memcpy(tx_frame + 4, W.bss.bssid, 6);
    memcpy(tx_frame + 10, W.mac, 6);
    memcpy(tx_frame + 16, da, 6);
    tx_frame[22] = (uint8_t)(seq << 4);
    tx_frame[23] = (uint8_t)(seq >> 4);
    if (W.assoc.qos) {
        if (type == 0x888e)
            tx_frame[HDR3] = 7;                     /* EAPOL travels as network control */
        hlen += 2;
    }
    memcpy(tx_frame + hlen, rfc1042, 6);
    tx_frame[hlen + 6] = (uint8_t)(type >> 8);
    tx_frame[hlen + 7] = (uint8_t)type;
    memcpy(tx_frame + hlen + 8, payload, n);
    return tx_mpdu(hlen + 8 + n, W.ptk.installed);
}

int wlan_send_eth(const uint8_t *frame, uint32_t len)
{
    if (!wlan_link_up() || len < 14 || len > 1514 || be16(frame + 12) < 0x600 || be16(frame + 12) == 0x888e)
        return -1;
    return tx_data(frame, be16(frame + 12), frame + 14, len - 14);
}

/* Robust management frames (IEEE 802.11 9.3.3.1 / Table 9-51) need protection once PMF was negotiated. */
static int robust_mgmt(const uint8_t *f, uint32_t len)
{
    const unsigned sub = f[0] >> 4;
    if (sub == 10 || sub == 12)                     /* disassociation, deauthentication */
        return 1;
    if (sub != 13 || len < HDR3 + 1)
        return 0;
    switch (f[HDR3]) {                              /* action category */
    case 4: case 7: case 11: case 15: case 127: return 0;
    default: return 1;
    }
}

/* ---------------------------------------------------------------- called by nic_core.c, net lock held */
static void release_owner(void)
{
    kobject_t *o = W.owner;
    W.owner = 0;
    W.scanning = 0;
    ev_flush();
    if (W.radio_on)
        do_leave();
    ob_deref(o);
}

static void reap_owner(void)
{
    process_t *p;
    if (!W.owner)
        return;
    p = W.owner->u.proc.p;
    if (!p || !p->used || p->object != W.owner || p->teardown || p->terminated)
        release_owner();
}

unsigned wlan_poll(void)
{
    unsigned n;
    if (!W.ops)
        return 0;
    reap_owner();
    n = W.ops->poll(&up);
    if (W.link_lost_pending) {
        W.link_lost_pending = 0;
        if (joined()) {
            do_leave();
            ev_push(SHZ_WLAN_EV_LINK_LOST, 0, 0, 0, 0, 0, 0);
        }
    }
    if (W.scanning && net_now() > W.scan_deadline) {
        W.scanning = 0;
        ev_push(SHZ_WLAN_EV_SCAN_DONE, STATUS_TIMEOUT, 0, 0, 0, 0, 0);
    }
    return n;
}

/* ---------------------------------------------------------------- NtShzWlan */
static uint64_t launchd_pid, launchd_generation;

void wlan_note_launchd(const process_t *p)
{
    launchd_pid = (uint64_t)p->pid;
    launchd_generation = p->saw_generation;
}

/* The WLAN service: the SHZWLAN.EXE of the read-only system image, started by shzlaunchd. On an installed system it has
 * an ordinary token like every other service; this is what lets it, and no other program, drive the radio there. */
static int is_service(process_t *p)
{
    extern int ldr_module_at(process_t *, unsigned, uint64_t *, uint64_t *, const char **, const char **);
    uint64_t base, size;
    const char *name, *path;
    fsnode_t *image;
    unsigned i;
    if (!launchd_pid || p->parent_pid != launchd_pid || p->parent_generation != launchd_generation)
        return 0;
    image = fs_lookup(SERVICE_IMAGE);
    if (!image || image->is_dir || !image->readonly || image->backing != FSB_RAM)
        return 0;
    for (i = 0; !ldr_module_at(p, i, &base, &size, &name, &path); ++i)
        if (base == p->image_base)                          /* the executable, not one of its DLLs */
            return fs_lookup(path) == image;
    return 0;
}

/* The WLAN service, an elevated administrator or a system token. A development boot without any account has no elevated
 * token at all; there the ordinary (not lowered, not sandboxed) token is admitted, as the rest of the kernel does in that
 * mode. */
static int may_control(process_t *p)
{
    extern int shz_auth_sound_control_allowed(process_t *), shz_auth_bridge_development_allowed(void);
    extern uint32_t shz_token_integrity(process_t *, uint32_t);
    if (is_service(p))
        return 1;
    if (p->token && shz_token_integrity(p, 0x4000u) >= 0x4000u)
        return 1;
    if (shz_auth_saw_force_allowed(p))
        return 1;
    return shz_auth_bridge_development_allowed() && shz_auth_sound_control_allowed(p);
}

static void fill_info(shz_wlan_info *i)
{
    const char *name = W.ops ? W.ops->name : W.failed_driver;
    unsigned k;
    memset(i, 0, sizeof *i);
    i->version = SHZ_WLAN_ABI_VERSION;
    i->size = sizeof *i;
    i->state = !W.ops || !W.radio_on ? SHZ_WLAN_DOWN : joined() ? (uint32_t)W.state :
               W.scanning ? SHZ_WLAN_SCANNING : SHZ_WLAN_IDLE;
    i->radio_on = W.ops && W.radio_on;
    memcpy(i->mac, W.mac, 6);
    if (joined()) {
        memcpy(i->bssid, W.bss.bssid, 6);
        i->freq_mhz = W.bss.freq_mhz;
        i->rssi_dbm = W.rssi;
    }
    i->owned = W.owner != 0;
    i->tx_frames = W.tx_frames;
    i->rx_frames = W.rx_frames;
    i->tx_errors = W.tx_errors;
    i->rx_drops = W.rx_drops;
    for (k = 0; k + 1 < sizeof i->driver && name && name[k]; ++k)
        i->driver[k] = name[k];
    memcpy(i->status, W.status, sizeof i->status);
}

static int32_t set_key(const shz_wlan_key *k)
{
    wkey_t *slot = 0;
    uint64_t rsc = 0;
    unsigned i;
    if (W.state < SHZ_WLAN_ASSOCIATED)
        return ST_INVALID_DEVICE_STATE;
    if (k->key_len != 16 || k->rsc[6] || k->rsc[7])
        return STATUS_INVALID_PARAMETER;
    if (k->type == SHZ_WLAN_KEY_PAIRWISE && k->cipher == SHZ_WLAN_CIPHER_CCMP && k->index <= 3)
        slot = &W.ptk;
    else if (k->type == SHZ_WLAN_KEY_GROUP && k->cipher == SHZ_WLAN_CIPHER_CCMP && k->index <= 3)
        slot = &W.gtk[k->index];
    else if (!(k->type == SHZ_WLAN_KEY_IGTK && k->cipher == SHZ_WLAN_CIPHER_BIP_CMAC && (k->index == 4 || k->index == 5)))
        return STATUS_INVALID_PARAMETER;
    /* Installing the key that is already installed must not restart its packet numbers in either direction (KRACK). */
    if (slot && slot->installed && !memcmp(slot->key, k->key, 16))
        return STATUS_SUCCESS;
    if (W.ops->set_key(k))
        return ST_IO_DEVICE_ERROR;
    if (slot) {
        for (i = 0; i < 6; ++i)
            rsc |= (uint64_t)k->rsc[i] << (8 * i);
        slot->installed = 1;
        memcpy(slot->key, k->key, 16);
        for (i = 0; i < NSLOT; ++i)
            slot->pn[i] = rsc;
        slot->mgmt_pn = rsc;
    }
    return STATUS_SUCCESS;
}

/* Every op but INFO, OPEN and EVENT; net lock held, `in` is a kernel copy of `len` bytes, caller owns the interface. */
static int32_t control(uint32_t op, const void *in, uint32_t len)
{
    uint32_t value;
    switch (op) {
    case SHZ_WLAN_OP_RADIO:
        memcpy(&value, in, 4);
        if (value > 1)
            return STATUS_INVALID_PARAMETER;
        if (!value) {
            W.scanning = 0;
            do_leave();
        }
        if (W.ops->radio((int)value))
            return ST_IO_DEVICE_ERROR;
        W.radio_on = (int)value;
        return STATUS_SUCCESS;
    case SHZ_WLAN_OP_LEAVE:
        do_leave();
        return STATUS_SUCCESS;
    default:
        break;
    }
    if (!W.radio_on)
        return ST_DEVICE_NOT_READY;
    switch (op) {
    case SHZ_WLAN_OP_SCAN: {
        const shz_wlan_scan *s = in;
        if (s->ssid_len > 32 || (s->flags & ~SHZ_WLAN_SCAN_PASSIVE))
            return STATUS_INVALID_PARAMETER;
        if (W.scanning)
            return ST_DEVICE_BUSY;
        W.scanning = 1;                             /* before the call: a driver may deliver results at once */
        W.scan_deadline = net_now() + SCAN_LIMIT_MS;
        if (W.ops->scan(s)) {
            W.scanning = 0;
            return ST_IO_DEVICE_ERROR;
        }
        return STATUS_SUCCESS;
    }
    case SHZ_WLAN_OP_JOIN: {
        const shz_wlan_join *j = in;
        static const uint8_t zero[6];
        if (j->ssid_len > 32 || (j->bssid[0] & 1) || mac_eq(j->bssid, zero) || mac_eq(j->bssid, W.mac) ||
            j->freq_mhz < 2400 || j->freq_mhz > 7125)
            return STATUS_INVALID_PARAMETER;
        if (joined())
            do_leave();
        W.bss = *j;                                 /* before the call: frames of this BSS may arrive during it */
        W.state = SHZ_WLAN_JOINED;
        W.beacon_at = 0;
        if (W.ops->join(j)) {
            do_leave();
            return ST_IO_DEVICE_ERROR;
        }
        W.scanning = 0;
        return STATUS_SUCCESS;
    }
    case SHZ_WLAN_OP_TX_MGMT: {
        const uint8_t *f = in;
        int protect = 0;
        if (!joined())
            return ST_INVALID_DEVICE_STATE;
        if (len < HDR3 || len > SHZ_WLAN_FRAME_MAX || (f[0] & 3) || (f[0] >> 2 & 3) || (f[1] & 7) || (f[22] & 15) ||
            !mac_eq(f + 10, W.mac))                 /* management, unfragmented, our own transmitter address */
            return STATUS_INVALID_PARAMETER;
        if (f[1] & 0x40) {
            if (!W.ptk.installed || (f[4] & 1))
                return STATUS_INVALID_PARAMETER;
            protect = 1;
        } else if (W.assoc.mfp && W.ptk.installed && mac_eq(f + 4, W.bss.bssid) && robust_mgmt(f, len)) {
            protect = 1;
        }
        memcpy(tx_frame, f, len);
        return tx_mpdu(len, protect) ? ST_IO_DEVICE_ERROR : STATUS_SUCCESS;
    }
    case SHZ_WLAN_OP_TX_EAPOL:
        if (W.state < SHZ_WLAN_ASSOCIATED)
            return ST_INVALID_DEVICE_STATE;
        if (len < 4 || len > 1500 - 8)
            return STATUS_INVALID_PARAMETER;
        return tx_data(W.bss.bssid, 0x888e, in, len) ? ST_IO_DEVICE_ERROR : STATUS_SUCCESS;
    case SHZ_WLAN_OP_ASSOC: {
        const shz_wlan_assoc *a = in;
        if (W.state != SHZ_WLAN_JOINED)
            return ST_INVALID_DEVICE_STATE;
        if (a->aid < 1 || a->aid > 2007 || a->qos > 1 || a->mfp > 1)
            return STATUS_INVALID_PARAMETER;
        if (W.ops->assoc(a))
            return ST_IO_DEVICE_ERROR;
        W.assoc = *a;
        W.state = SHZ_WLAN_ASSOCIATED;
        return STATUS_SUCCESS;
    }
    case SHZ_WLAN_OP_SET_KEY:
        return set_key(in);
    case SHZ_WLAN_OP_SET_PORT:
        memcpy(&value, in, 4);
        if (value > 1)
            return STATUS_INVALID_PARAMETER;
        if (W.state < SHZ_WLAN_ASSOCIATED)
            return value ? ST_INVALID_DEVICE_STATE : STATUS_SUCCESS;
        if (value)
            W.state = SHZ_WLAN_CONNECTED;
        else
            port_close();
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

/* Smallest input of each op (0 = none). */
static uint32_t in_size(uint32_t op)
{
    switch (op) {
    case SHZ_WLAN_OP_SCAN: return sizeof(shz_wlan_scan);
    case SHZ_WLAN_OP_JOIN: return sizeof(shz_wlan_join);
    case SHZ_WLAN_OP_TX_MGMT: return HDR3;
    case SHZ_WLAN_OP_TX_EAPOL: return 4;
    case SHZ_WLAN_OP_ASSOC: return sizeof(shz_wlan_assoc);
    case SHZ_WLAN_OP_SET_KEY: return sizeof(shz_wlan_key);
    case SHZ_WLAN_OP_SET_PORT: case SHZ_WLAN_OP_RADIO: return 4;
    default: return 0;
    }
}

static int32_t put_returned(process_t *p, uint64_t ret, uint32_t n)
{
    return ret && copy_to_user(p, ret, &n, 4) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int32_t op_event(process_t *p, uint64_t buf, uint64_t len, uint64_t ret)
{
    const uint32_t hlen = (uint32_t)__builtin_offsetof(shz_wlan_event, data);
    uint8_t h[32];
    uint32_t timeout, n;
    uint64_t deadline;
    ev_t *e = 0;
    ev_t overrun;
    int32_t st = STATUS_SUCCESS;

    if (len < sizeof(shz_wlan_event))
        return STATUS_BUFFER_TOO_SMALL;
    if (copy_from_user(p, &timeout, buf, 4))
        return STATUS_ACCESS_VIOLATION;
    deadline = net_now() + timeout;
    net_lock();
    for (;;) {
        uint64_t now;
        if (W.owner != p->object) {
            st = STATUS_ACCESS_DENIED;
            break;
        }
        if (W.overrun) {
            W.overrun = 0;
            memset(&overrun, 0, sizeof overrun);
            overrun.type = SHZ_WLAN_EV_OVERRUN;
            e = &overrun;
            break;
        }
        if (W.ev_head) {
            e = W.ev_head;
            W.ev_head = e->next;
            if (!W.ev_head)
                W.ev_tail = 0;
            --W.ev_count;
            W.ev_bytes -= e->len;
            break;
        }
        now = net_now();
        if ((timeout != 0xffffffffu && now >= deadline) || net_current_terminating()) {
            st = STATUS_TIMEOUT;
            break;
        }
        net_sleep(timeout != 0xffffffffu && deadline - now < 50 ? (uint32_t)(deadline - now) : 50);
    }
    net_unlock();
    if (!e)
        return st;
    memset(h, 0, sizeof h);
    memcpy(h, &e->type, 4);
    memcpy(h + 4, &e->len, 4);
    memcpy(h + 8, &e->status, 4);
    memcpy(h + 12, &e->flags, 4);
    memcpy(h + 16, &e->freq_mhz, 2);
    h[18] = (uint8_t)e->rssi_dbm;
    n = hlen + e->len;
    if (copy_to_user(p, buf, h, hlen) || (e->len && copy_to_user(p, buf + hlen, e->data, e->len)))
        st = STATUS_ACCESS_VIOLATION;
    else
        st = put_returned(p, ret, n);
    if (e != &overrun)
        kfree(e);
    return st;
}

/* The service's profile record. Caller owns the interface; no lock is held (the file system sleeps). The record store
 * walls the directory off from every program and replaces the record atomically. */
static int32_t op_store(process_t *p, uint32_t op, uint64_t buf, uint64_t len, uint64_t ret)
{
    char dir[] = STORE_PATH;
    int writable = 0, rc;
    const char volume = sfsk_system_volume(&writable);
    uint32_t got = 0;
    uint64_t seq = 0;
    uint8_t *data;
    int32_t st = STATUS_SUCCESS;

    if (!volume)
        return ST_NOT_SUPPORTED;
    dir[0] = volume;
    if (op == SHZ_WLAN_OP_STORE_SAVE) {
        if (!len || len > SHZ_WLAN_STORE_MAX)
            return STATUS_INVALID_PARAMETER;
        if (!writable)
            return ST_IO_DEVICE_ERROR;
    }
    if (!(data = kmalloc(SHZ_WLAN_STORE_MAX)))
        return STATUS_NO_MEMORY;
    if (op == SHZ_WLAN_OP_STORE_SAVE) {
        if (copy_from_user(p, data, buf, len))
            st = STATUS_ACCESS_VIOLATION;
        else if (sfsk_record_put(dir, STORE_NAME, data, (uint32_t)len, &seq))
            st = ST_IO_DEVICE_ERROR;
        else
            st = put_returned(p, ret, 0);
    } else {
        rc = sfsk_record_get(dir, STORE_NAME, data, SHZ_WLAN_STORE_MAX, &got, &seq);
        if (rc == SFS_ENOENT)
            st = ST_NAME_NOT_FOUND;
        else if (rc)
            st = ST_IO_DEVICE_ERROR;
        else if (len < got)
            st = STATUS_BUFFER_TOO_SMALL;
        else if (copy_to_user(p, buf, data, got))
            st = STATUS_ACCESS_VIOLATION;
        else
            st = put_returned(p, ret, got);
    }
    memset(data, 0, SHZ_WLAN_STORE_MAX);                /* it holds keys */
    kfree(data);
    return st;
}

int32_t sys_ext_wlan(process_t *p, struct regs *r, uint32_t num, uint64_t op, uint64_t buf, uint64_t len, uint64_t ret)
{
    uint8_t small[64], *in = small;
    uint32_t need;
    int32_t st;
    (void)r;
    if (num != SHZ_WLAN_SYSCALL)
        return STATUS_INVALID_SYSTEM_SERVICE;
    if (op < SHZ_WLAN_OP_INFO || op > SHZ_WLAN_OP_STORE_SAVE)
        return STATUS_INVALID_PARAMETER;
    if (net_ensure_init())                          /* probes the radio on first use */
        return STATUS_UNSUCCESSFUL;

    if (op == SHZ_WLAN_OP_INFO) {
        shz_wlan_info info;
        if (len < sizeof info)
            return STATUS_BUFFER_TOO_SMALL;
        net_lock();
        if (!W.ops && !W.failed_driver) {
            net_unlock();
            return ST_NO_SUCH_DEVICE;
        }
        reap_owner();
        fill_info(&info);
        net_unlock();
        if (copy_to_user(p, buf, &info, sizeof info))
            return STATUS_ACCESS_VIOLATION;
        return put_returned(p, ret, sizeof info);
    }
    if (!may_control(p))
        return STATUS_ACCESS_DENIED;
    net_lock();
    if (!W.ops) {
        st = W.failed_driver ? ST_DEVICE_NOT_READY : ST_NO_SUCH_DEVICE;
        net_unlock();
        return st;
    }
    reap_owner();
    if (op == SHZ_WLAN_OP_OPEN) {
        if (W.owner && W.owner != p->object) {
            st = ST_DEVICE_BUSY;
        } else {
            if (!W.owner) {
                ob_ref(p->object);
                W.owner = p->object;
            }
            st = STATUS_SUCCESS;
        }
        net_unlock();
        return st ? st : put_returned(p, ret, 0);
    }
    st = W.owner == p->object ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    net_unlock();
    if (st)
        return st;
    if (op == SHZ_WLAN_OP_EVENT)
        return op_event(p, buf, len, ret);
    if (op == SHZ_WLAN_OP_STORE_LOAD || op == SHZ_WLAN_OP_STORE_SAVE)
        return op_store(p, (uint32_t)op, buf, len, ret);

    need = in_size((uint32_t)op);
    if (len < need || (need == 0 && op != SHZ_WLAN_OP_LEAVE))
        return STATUS_INVALID_PARAMETER;
    if (op == SHZ_WLAN_OP_TX_MGMT || op == SHZ_WLAN_OP_TX_EAPOL) {
        if (len > SHZ_WLAN_FRAME_MAX)
            return STATUS_INVALID_PARAMETER;
        need = (uint32_t)len;                       /* the whole frame */
    }
    if (need > sizeof small && !(in = kmalloc(need)))
        return STATUS_NO_MEMORY;
    if (need && copy_from_user(p, in, buf, need)) {
        st = STATUS_ACCESS_VIOLATION;
    } else {
        net_lock();
        st = W.owner == p->object ? control((uint32_t)op, in, need) : STATUS_ACCESS_DENIED;
        net_unlock();
    }
    if (in != small)
        kfree(in);
    return st ? st : put_returned(p, ret, 0);
}
