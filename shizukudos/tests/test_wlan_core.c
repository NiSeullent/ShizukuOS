/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of kernel64/wlan_core.c; build and run with test_wlan_core.py. The kernel file is included below, so this
 * is compiled in a scratch directory where "wlan.h" finds test_wlan_core_stubs.h in place of nic.h. */
#include "wlan_core.c"

uint64_t t_now = 1000;
int t_locked, t_bounces;
static int fails, leaves, keysets, eth_count;
static uint8_t last_eth[1600], last_tx[SHZ_WLAN_FRAME_MAX];
static uint32_t last_eth_len, last_tx_len;
static int last_protect;
static const wlan_up_t *upcalls;

#define CHECK(c, what) do { if (c) printf("PASS: %s\n", what); else { printf("FAIL: %s (line %d)\n", what, __LINE__); ++fails; } } while (0)

int shz_auth_saw_force_allowed(process_t *p) { return p->admin; }
int shz_auth_sound_control_allowed(process_t *p) { return 0; }
int shz_auth_bridge_development_allowed(void) { return 0; }
uint32_t shz_token_integrity(process_t *p, uint32_t fallback) { return 0x2000; }

/* the file system and the loader, for the service grant and the profile record */
static fsnode_t service_image = { 0, 1, FSB_RAM }, other_image = { 0, 1, FSB_RAM };
fsnode_t *fs_lookup(const char *path)
{
    return !strcmp(path, "C:\\SHZ\\SYS64\\SHZWLAN.EXE") ? &service_image : !strcmp(path, "C:\\SHZ\\SYS64\\OTHER.EXE") ? &other_image : 0;
}
int ldr_module_at(process_t *p, unsigned index, uint64_t *base, uint64_t *size, const char **name, const char **path)
{
    if (index > 1 || !p->image) return -1;
    *size = 0;
    *name = "x";
    *base = index ? p->image_base : p->image_base + 0x10000;   /* as in the kernel, a DLL can come first */
    *path = index ? p->image : "C:\\SHZ\\SYS64\\ntdll.dll";
    return 0;
}
static char volume, stored_dir[64];
static uint8_t record[SHZ_WLAN_STORE_MAX];
static uint32_t record_len;
char sfsk_system_volume(int *writable) { if (writable) *writable = 1; return volume; }
int sfsk_record_put(const char *dir, const char *name, const void *data, uint32_t len, uint64_t *seq)
{
    snprintf(stored_dir, sizeof stored_dir, "%s|%s", dir, name);
    memcpy(record, data, len);
    record_len = len;
    return 0;
}
int sfsk_record_get(const char *dir, const char *name, void *buf, uint32_t cap, uint32_t *len, uint64_t *seq)
{
    if (!record_len) return SFS_ENOENT;
    memcpy(buf, record, record_len < cap ? record_len : cap);
    *len = record_len;
    return 0;
}

void nic_wlan_deliver(const uint8_t *f, uint32_t len)
{
    ++eth_count;
    if (len > sizeof last_eth) abort();
    memcpy(last_eth, f, len);
    last_eth_len = len;
}
void nic_wlan_port_closed(void) { ++t_bounces; }

static int d_radio(int on) { return 0; }
static int d_scan(const shz_wlan_scan *s) { return 0; }
static int d_join(const shz_wlan_join *j) { return 0; }
static int d_assoc(const shz_wlan_assoc *a) { return 0; }
static int d_key(const shz_wlan_key *k) { ++keysets; return 0; }
static int d_leave(void) { ++leaves; return 0; }
static int d_tx(const uint8_t *f, uint32_t len, int protect) { memcpy(last_tx, f, len); last_tx_len = len; last_protect = protect; return 0; }
static unsigned d_poll(const wlan_up_t *u) { upcalls = u; return 0; }
static const wlan_ops_t drv = { "fake", 0, 0, d_radio, d_scan, d_join, d_assoc, d_key, d_leave, d_tx, d_poll };

static const uint8_t me[6] = { 2, 1, 1, 1, 1, 1 }, ap[6] = { 2, 9, 9, 9, 9, 9 }, peer[6] = { 2, 7, 7, 7, 7, 7 };
static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static kobject_t obj_a, obj_b;
static process_t proc_a = { 1, 0, 0, &obj_a, 0, 1 }, proc_b = { 1, 0, 0, &obj_b, 0, 1 };

static int32_t call(process_t *p, uint32_t op, const void *buf, uint32_t len)
{
    uint32_t ret = 0;
    return sys_ext_wlan(p, 0, SHZ_WLAN_SYSCALL, op, (uintptr_t)buf, len, (uintptr_t)&ret);
}
static int32_t call32(process_t *p, uint32_t op, uint32_t v) { return call(p, op, &v, 4); }

static shz_wlan_event ev;
static int32_t next_event(void)
{
    memset(&ev, 0, sizeof ev);
    return call(&proc_a, SHZ_WLAN_OP_EVENT, &ev, sizeof ev);       /* timeout_ms = 0 at offset 0 */
}
static void drain_events(void) { while (next_event() == 0) { } }

/* Frames are handed in from exact-size heap copies so that AddressSanitizer sees any read past the end. */
static void rx(const uint8_t *f, uint32_t len, const wlan_rx_info_t *i)
{
    uint8_t *copy = malloc(len ? len : 1);
    memcpy(copy, f, len);
    net_lock();
    upcalls->rx(copy, len, i);
    net_unlock();
    free(copy);
}

/* A From-DS data frame carrying LLC/SNAP + `type` + 8 payload bytes. */
static uint32_t dataf(uint8_t *f, int qos, const uint8_t *da, const uint8_t *sa, uint16_t type)
{
    uint32_t n = 24;
    memset(f, 0, 64);
    f[0] = qos ? 0x88 : 0x08;
    f[1] = 0x02;
    memcpy(f + 4, da, 6);
    memcpy(f + 10, ap, 6);
    memcpy(f + 16, sa, 6);
    if (qos) n += 2;
    memcpy(f + n, rfc1042, 6);
    f[n + 6] = (uint8_t)(type >> 8);
    f[n + 7] = (uint8_t)type;
    memset(f + n + 8, 0x5a, 8);
    return n + 16;
}

static int delivers(const uint8_t *f, uint32_t len, uint32_t flags, uint64_t pn, unsigned kid)
{
    wlan_rx_info_t i = { flags, 2412, -40, pn, (uint8_t)kid };
    const int before = eth_count;
    rx(f, len, &i);
    return eth_count - before;
}

static void join_and_assoc(void)
{
    shz_wlan_join j = { { 0 }, 2412, 100, 1, 3, "abc" };
    shz_wlan_assoc a = { 1, 0x431, 1, 1, { 0 } };
    memcpy(j.bssid, ap, 6);
    call(&proc_a, SHZ_WLAN_OP_JOIN, &j, sizeof j);
    call(&proc_a, SHZ_WLAN_OP_ASSOC, &a, sizeof a);
}

static uint32_t fuzz_rand(uint32_t *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }

int main(void)
{
    uint8_t f[2400];
    uint32_t n, i;
    static shz_wlan_info info;
    shz_wlan_key key;
    wlan_rx_info_t plain = { 0, 2412, -40, 0, 0 };
    const uint8_t eapol_pdu[16] = { 2, 3, 0, 12 };

    obj_a.u.proc.p = &proc_a;
    obj_b.u.proc.p = &proc_b;
    CHECK(call(&proc_a, SHZ_WLAN_OP_INFO, &info, sizeof info) == ST_NO_SUCH_DEVICE, "INFO without a radio");
    CHECK(call(&proc_a, SHZ_WLAN_OP_OPEN, 0, 0) == ST_NO_SUCH_DEVICE, "OPEN without a radio");
    wlan_attach(&drv, me);
    net_lock(); wlan_poll(); net_unlock();
    CHECK(call(&proc_a, SHZ_WLAN_OP_INFO, &info, sizeof info) == 0 && info.state == SHZ_WLAN_IDLE && info.radio_on &&
          !memcmp(info.mac, me, 6) && !strcmp(info.driver, "fake") && !info.owned, "INFO");
    CHECK(call(&proc_a, SHZ_WLAN_OP_INFO, &info, sizeof info - 1) == STATUS_BUFFER_TOO_SMALL, "INFO short buffer");
    proc_b.admin = 0;
    CHECK(call(&proc_b, SHZ_WLAN_OP_OPEN, 0, 0) == STATUS_ACCESS_DENIED, "OPEN refused to an unprivileged process");
    proc_b.admin = 1;
    CHECK(call32(&proc_a, SHZ_WLAN_OP_RADIO, 1) == STATUS_ACCESS_DENIED, "ops refused before OPEN");
    CHECK(call(&proc_a, SHZ_WLAN_OP_OPEN, 0, 0) == 0, "OPEN");
    CHECK(call(&proc_b, SHZ_WLAN_OP_OPEN, 0, 0) == ST_DEVICE_BUSY, "second owner refused");
    CHECK(call(&proc_b, SHZ_WLAN_OP_LEAVE, 0, 0) == STATUS_ACCESS_DENIED, "non-owner cannot LEAVE");
    CHECK(next_event() == STATUS_TIMEOUT, "EVENT times out when nothing is queued");
    CHECK(call32(&proc_a, SHZ_WLAN_OP_SET_PORT, 1) == ST_INVALID_DEVICE_STATE, "no port before association");
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_EAPOL, eapol_pdu, sizeof eapol_pdu) == ST_INVALID_DEVICE_STATE, "no EAPOL before association");
    memset(&key, 0, sizeof key);
    key.type = SHZ_WLAN_KEY_PAIRWISE; key.cipher = SHZ_WLAN_CIPHER_CCMP; key.key_len = 16; key.key[0] = 1;
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == ST_INVALID_DEVICE_STATE, "no key before association");

    join_and_assoc();
    CHECK(call(&proc_a, SHZ_WLAN_OP_INFO, &info, sizeof info) == 0 && info.state == SHZ_WLAN_ASSOCIATED &&
          !memcmp(info.bssid, ap, 6) && info.owned, "JOIN + ASSOC");

    /* before the port is authorized only EAPOL passes, and only unicast from the BSSID */
    n = dataf(f, 0, me, peer, 0x0800);
    CHECK(delivers(f, n, 0, 0, 0) == 0, "no IP before SET_PORT");
    n = dataf(f, 0, me, ap, 0x888e);
    CHECK(delivers(f, n, 0, 0, 0) == 0 && next_event() == 0 && ev.type == SHZ_WLAN_EV_EAPOL && ev.len == 8, "EAPOL to the service");
    n = dataf(f, 0, me, peer, 0x888e);
    rx(f, n, &plain);
    n = dataf(f, 0, bcast, ap, 0x888e);
    rx(f, n, &plain);
    CHECK(next_event() == STATUS_TIMEOUT, "EAPOL from another source or group addressed is dropped");

    CHECK(call32(&proc_a, SHZ_WLAN_OP_SET_PORT, 1) == 0 && wlan_link_up(), "SET_PORT opens the link");
    n = dataf(f, 0, me, peer, 0x0800);
    CHECK(delivers(f, n, 0, 0, 0) == 1 && last_eth_len == 22 && !memcmp(last_eth, me, 6) && !memcmp(last_eth + 6, peer, 6) &&
          last_eth[12] == 8 && last_eth[14] == 0x5a, "plaintext data delivered on an open network");
    n = dataf(f, 1, me, peer, 0x0800);
    CHECK(delivers(f, n, 0, 0, 0) == 1, "QoS data delivered");
    f[1] |= 0x80; memmove(f + 30, f + 26, n - 26);
    CHECK(delivers(f, n + 4, 0, 0, 0) == 1, "HT Control field skipped");
    n = dataf(f, 0, bcast, me, 0x0806);
    CHECK(delivers(f, n, 0, 0, 0) == 0, "our own group addressed frame ignored");
    n = dataf(f, 0, bcast, peer, 0x0806);
    CHECK(delivers(f, n, 0, 0, 0) == 1, "group addressed frame from a peer delivered");
    n = dataf(f, 0, me, peer, 0x0800); f[1] |= 0x04;
    CHECK(delivers(f, n, 0, 0, 0) == 0, "More Fragments dropped");
    n = dataf(f, 0, me, peer, 0x0800); f[22] = 1;
    CHECK(delivers(f, n, 0, 0, 0) == 0, "later fragment dropped");
    n = dataf(f, 0, me, peer, 0x0800); f[10] ^= 1;
    CHECK(delivers(f, n, 0, 0, 0) == 0, "other BSSID dropped");
    n = dataf(f, 0, me, peer, 0x0800); f[1] = 0x01;
    CHECK(delivers(f, n, 0, 0, 0) == 0, "To-DS frame dropped");
    n = dataf(f, 0, peer, peer, 0x0800);
    CHECK(delivers(f, n, 0, 0, 0) == 0, "frame for another station dropped");
    n = dataf(f, 0, me, peer, 0x0026);
    CHECK(delivers(f, n, 0, 0, 0) == 0, "802.3 length in the EtherType field dropped");
    n = dataf(f, 0, me, peer, 0x0800); f[1] |= 0x40;
    CHECK(delivers(f, n, 0, 0, 0) == 0, "undecrypted protected frame dropped");

    /* transmit */
    {
        uint8_t eth[60] = { 0 };
        memcpy(eth, peer, 6); memcpy(eth + 6, me, 6); eth[12] = 8; eth[14] = 0x45;
        net_lock();
        i = (uint32_t)wlan_send_eth(eth, sizeof eth);
        net_unlock();
        CHECK(!i && last_tx[0] == 0x88 && last_tx[1] == 0x01 && !memcmp(last_tx + 4, ap, 6) && !memcmp(last_tx + 10, me, 6) &&
              !memcmp(last_tx + 16, peer, 6) && !memcmp(last_tx + 26, rfc1042, 6) && last_tx[32] == 8 && last_tx[34] == 0x45 &&
              last_tx_len == 26 + 8 + 46 && !last_protect, "Ethernet to QoS data conversion");
    }

    /* keys and replay */
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == 0 && keysets == 1, "pairwise key");
    n = dataf(f, 1, me, peer, 0x0800);
    CHECK(delivers(f, n, 0, 0, 0) == 0, "plaintext refused once a key is installed");
    n = dataf(f, 0, me, ap, 0x888e);
    rx(f, n, &plain);
    CHECK(next_event() == STATUS_TIMEOUT, "plaintext EAPOL refused too");
    n = dataf(f, 1, me, peer, 0x0800); f[1] |= 0x40;
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 5, 0) == 1, "decrypted frame delivered");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 5, 0) == 0, "replay refused");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 4, 0) == 0, "older packet number refused");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED | WLAN_RX_AMSDU_SUBFRAME, 5, 0) == 1, "further A-MSDU subframe may repeat the number");
    f[24] = 1;
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 3, 0) == 1, "another TID has its own counter");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 1ull << 48, 0) == 0, "packet number beyond 48 bits refused");
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == 0 && keysets == 1 && delivers(f, n, WLAN_RX_DECRYPTED, 3, 0) == 0,
          "reinstalling the same key keeps the counters (KRACK)");
    n = dataf(f, 0, bcast, peer, 0x0806); f[1] |= 0x40;
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 9, 1) == 0, "group frame before the group key refused");
    key.type = SHZ_WLAN_KEY_GROUP; key.index = 1; key.key[0] = 2; key.rsc[0] = 8;
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == 0, "group key");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 8, 1) == 0 && delivers(f, n, WLAN_RX_DECRYPTED, 9, 1) == 1, "group counter starts at the RSC");
    CHECK(delivers(f, n, WLAN_RX_DECRYPTED, 20, 2) == 0 && delivers(f, n, WLAN_RX_DECRYPTED, 20, 200) == 0, "unknown group key id refused");
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_EAPOL, eapol_pdu, sizeof eapol_pdu) == 0 && last_protect && (last_tx[1] & 0x40), "EAPOL encrypted once keyed");
    key.type = SHZ_WLAN_KEY_IGTK; key.index = 4; key.cipher = SHZ_WLAN_CIPHER_BIP_CMAC; key.rsc[0] = 0;
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == 0, "IGTK passed to the driver");
    key.index = 9;
    CHECK(call(&proc_a, SHZ_WLAN_OP_SET_KEY, &key, sizeof key) == STATUS_INVALID_PARAMETER, "bad key index");

    /* A-MSDU */
    {
        uint8_t a[256] = { 0 };
        uint32_t o = 26, k;
        a[0] = 0x88; a[1] = 0x42; memcpy(a + 4, me, 6); memcpy(a + 10, ap, 6); memcpy(a + 16, ap, 6); a[24] = 0x80;
        for (k = 0; k < 2; ++k) {
            memcpy(a + o, me, 6); memcpy(a + o + 6, peer, 6); a[o + 13] = 16;
            memcpy(a + o + 14, rfc1042, 6); a[o + 20] = 8; a[o + 21] = 0;
            o += 32;                                        /* 14 + 16, padded to 4 */
        }
        CHECK(delivers(a, o - 2, WLAN_RX_DECRYPTED, 30, 0) == 2, "A-MSDU unpacked");
        a[26 + 32] ^= 4;
        CHECK(delivers(a, o - 2, WLAN_RX_DECRYPTED, 31, 0) == 1, "subframe for another address ends the A-MSDU");
        memcpy(a + 26, rfc1042, 6);
        CHECK(delivers(a, o - 2, WLAN_RX_DECRYPTED, 32, 0) == 0, "A-MSDU starting with an LLC header refused (CVE-2020-24588)");
    }

    /* management */
    drain_events();
    memset(f, 0, 64);
    f[0] = 0xc0; memcpy(f + 4, me, 6); memcpy(f + 10, ap, 6); memcpy(f + 16, ap, 6); f[24] = 3;
    rx(f, 26, &plain);
    CHECK(next_event() == 0 && ev.type == SHZ_WLAN_EV_MGMT && ev.len == 26 && ev.freq_mhz == 2412 && ev.rssi_dbm == -40, "deauth handed to the service");
    f[10] ^= 1;
    rx(f, 26, &plain);
    CHECK(next_event() == STATUS_TIMEOUT, "management frame from another station dropped");
    f[10] ^= 1; f[0] = 0x80; memcpy(f + 4, bcast, 6);
    t_now += 1000;
    rx(f, 60, &plain); rx(f, 60, &plain);
    CHECK(next_event() == 0 && next_event() == STATUS_TIMEOUT, "beacons of the joined BSS are rate limited");
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_MGMT, f, 30) == STATUS_INVALID_PARAMETER, "TX_MGMT with a foreign transmitter address refused");
    f[0] = 0xc0; memcpy(f + 4, ap, 6); memcpy(f + 10, me, 6); memset(f + 22, 0, 2);
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_MGMT, f, 26) == 0 && last_protect && (last_tx[1] & 0x40), "deauth to the AP protected under PMF");
    f[0] = 0xb0;
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_MGMT, f, 30) == 0 && !last_protect, "authentication frame not protected");
    f[0] = 0x08;
    CHECK(call(&proc_a, SHZ_WLAN_OP_TX_MGMT, f, 30) == STATUS_INVALID_PARAMETER, "TX_MGMT refuses data frames");

    /* port close, link lost */
    t_bounces = 0;
    CHECK(call32(&proc_a, SHZ_WLAN_OP_SET_PORT, 0) == 0 && !wlan_link_up() && t_bounces == 1, "SET_PORT 0 takes the link down");
    CHECK(call32(&proc_a, SHZ_WLAN_OP_SET_PORT, 1) == 0 && wlan_link_up(), "and up again");
    drain_events();
    leaves = 0;
    net_lock();
    upcalls->link_lost();
    i = (uint32_t)leaves;
    wlan_poll();
    net_unlock();
    CHECK(!i && leaves == 1 && next_event() == 0 && ev.type == SHZ_WLAN_EV_LINK_LOST && !wlan_link_up(), "link lost is handled after the driver returns");

    /* scan, overrun */
    {
        shz_wlan_scan s = { 0, 0, { 0 } };
        CHECK(call(&proc_a, SHZ_WLAN_OP_SCAN, &s, sizeof s) == 0 && call(&proc_a, SHZ_WLAN_OP_SCAN, &s, sizeof s) == ST_DEVICE_BUSY, "one scan at a time");
        memset(f, 0, 100); f[0] = 0x80; memcpy(f + 4, bcast, 6); memcpy(f + 10, peer, 6);
        for (i = 0; i < 1000; ++i)
            rx(f, 100, &plain);
        net_lock(); upcalls->scan_done(0); net_unlock();
        CHECK(next_event() == 0 && ev.type == SHZ_WLAN_EV_OVERRUN, "overrun reported");
        for (i = 0; next_event() == 0 && ev.type == SHZ_WLAN_EV_MGMT; ++i) { }
        CHECK(i == EV_MGMT_MAX && ev.type == SHZ_WLAN_EV_SCAN_DONE, "queue bounded, SCAN_DONE still arrives");
        call(&proc_a, SHZ_WLAN_OP_SCAN, &s, sizeof s);
        t_now += SCAN_LIMIT_MS + 1;
        net_lock(); wlan_poll(); net_unlock();
        CHECK(next_event() == 0 && ev.type == SHZ_WLAN_EV_SCAN_DONE && ev.status != 0, "a silent driver ends the scan by timeout");
    }

    /* radio off, owner exit */
    CHECK(call32(&proc_a, SHZ_WLAN_OP_RADIO, 0) == 0 && call(&proc_a, SHZ_WLAN_OP_INFO, &info, sizeof info) == 0 &&
          info.state == SHZ_WLAN_DOWN && !info.radio_on, "RADIO off");
    { shz_wlan_scan s = { 0, 0, { 0 } }; CHECK(call(&proc_a, SHZ_WLAN_OP_SCAN, &s, sizeof s) == ST_DEVICE_NOT_READY, "no scan with the radio off"); }
    CHECK(call32(&proc_a, SHZ_WLAN_OP_RADIO, 1) == 0, "RADIO on");
    join_and_assoc();
    call32(&proc_a, SHZ_WLAN_OP_SET_PORT, 1);
    proc_a.terminated = 1;
    net_lock(); wlan_poll(); net_unlock();
    CHECK(!wlan_link_up() && !obj_a.refs && call(&proc_b, SHZ_WLAN_OP_OPEN, 0, 0) == 0, "owner exit releases the interface");

    /* fuzz: random frames, biased towards the accepting paths, with exact-size buffers */
    {
        shz_wlan_join j = { { 0 }, 2412, 100, 1, 0, { 0 } };
        shz_wlan_assoc a = { 1, 0, 1, 0, { 0 } };
        uint32_t seed = 1;
#define R() fuzz_rand(&seed)
        memcpy(j.bssid, ap, 6);
        call(&proc_b, SHZ_WLAN_OP_JOIN, &j, sizeof j);
        call(&proc_b, SHZ_WLAN_OP_ASSOC, &a, sizeof a);
        call32(&proc_b, SHZ_WLAN_OP_SET_PORT, 1);
        for (i = 0; i < 400000; ++i) {
            wlan_rx_info_t ri = { 0, 2412, -50, R(), (uint8_t)(R() % 6) };
            uint32_t k;
            if (i == 200000) {
                memset(&key, 0, sizeof key);
                key.type = SHZ_WLAN_KEY_PAIRWISE; key.cipher = SHZ_WLAN_CIPHER_CCMP; key.key_len = 16;
                call(&proc_b, SHZ_WLAN_OP_SET_KEY, &key, sizeof key);
                key.type = SHZ_WLAN_KEY_GROUP; key.index = 1; key.key[0] = 1;
                call(&proc_b, SHZ_WLAN_OP_SET_KEY, &key, sizeof key);
            }
            n = R() % 3 ? R() % 96 : R() % sizeof f;
            for (k = 0; k < n; ++k)
                f[k] = (uint8_t)R();
            if (n >= 24 && R() % 8) {
                static const uint8_t types[] = { 0x08, 0x88, 0x80, 0x50, 0xb0, 0xc0, 0x48 };
                f[0] = types[R() % sizeof types];
                f[1] = (uint8_t)(0x02 | (R() % 4 ? 0 : 0x40) | (R() % 4 ? 0 : 0x80));
                memcpy(f + 4, R() % 3 ? me : bcast, 6);
                memcpy(f + 10, ap, 6);
                if (R() % 2) memcpy(f + 16, ap, 6);
                f[22] &= 0xf0;
                if (f[0] == 0x88 && n > 40) {
                    f[24] = (uint8_t)(R() % 2 ? 0x80 | (R() & 15) : R() & 15);
                    if (R() % 2) {                          /* aim at the MSDU / A-MSDU parsers */
                        uint32_t at = (f[1] & 0x80) ? 30 : 26;
                        if (f[24] & 0x80) {
                            while (at + 22 <= n) {
                                const uint32_t sl = R() % 4 ? 8 + R() % 40 : R() % 70000;
                                memcpy(f + at, me, 6);
                                f[at + 12] = (uint8_t)(sl >> 8); f[at + 13] = (uint8_t)sl;
                                memcpy(f + at + 14, rfc1042, 6);
                                at += (14 + (sl & 0xffff) + 3) & ~3u;
                            }
                        } else if (at + 8 <= n) {
                            memcpy(f + at, rfc1042, 6);
                        }
                    }
                } else if (n > 32 && R() % 2) {
                    memcpy(f + 24, rfc1042, 6);
                }
            }
            if (R() % 2) { ri.flags = WLAN_RX_DECRYPTED; ri.pn = i; }
            if (!(R() % 16)) ri.flags |= WLAN_RX_AMSDU_SUBFRAME;
            rx(f, n, &ri);
            if (!(i % 64)) {
                memset(&ev, 0, sizeof ev);
                while (call(&proc_b, SHZ_WLAN_OP_EVENT, &ev, sizeof ev) == 0)
                    if (ev.len > SHZ_WLAN_FRAME_MAX) abort();
            }
        }
        CHECK(1, "400000 random frames");
        printf("      (%d delivered to the stack, %u accepted, %u dropped)\n", eth_count, W.rx_frames, W.rx_drops);
    }
    proc_b.teardown = 1;
    net_lock(); wlan_poll(); net_unlock();
    CHECK(!obj_b.refs && !W.ev_count, "nothing left behind");

    /* who else may drive the radio: the service and only the service; its profile record */
    {
        static kobject_t obj_l, obj_s;
        static process_t launchd = { 1, 0, 0, &obj_l, 0, 0, 7, 70 };
        static process_t service = { 1, 0, 0, &obj_s, 0, 0, 8, 80, 7, 70, "C:\\SHZ\\SYS64\\SHZWLAN.EXE" };
        static uint8_t blob[100] = "profiles", back[SHZ_WLAN_STORE_MAX];
        uint32_t ret = 0;
        obj_s.u.proc.p = &service;
        CHECK(call(&service, SHZ_WLAN_OP_OPEN, 0, 0) == STATUS_ACCESS_DENIED, "no grant before shzlaunchd is known");
        wlan_note_launchd(&launchd);
        service.image = "C:\\SHZ\\SYS64\\OTHER.EXE";
        CHECK(call(&service, SHZ_WLAN_OP_OPEN, 0, 0) == STATUS_ACCESS_DENIED, "another service of shzlaunchd is refused");
        service.image = "C:\\SHZ\\SYS64\\SHZWLAN.EXE";
        service.parent_generation = 69;
        CHECK(call(&service, SHZ_WLAN_OP_OPEN, 0, 0) == STATUS_ACCESS_DENIED, "a reused launchd pid is refused");
        service.parent_generation = 70;
        service_image.readonly = 0;
        CHECK(call(&service, SHZ_WLAN_OP_OPEN, 0, 0) == STATUS_ACCESS_DENIED, "a writable image file is refused");
        service_image.readonly = 1;
        CHECK(call(&service, SHZ_WLAN_OP_STORE_LOAD, back, sizeof back) == STATUS_ACCESS_DENIED, "no store without OPEN");
        CHECK(call(&service, SHZ_WLAN_OP_OPEN, 0, 0) == 0, "the WLAN service gets the radio with an ordinary token");
        CHECK(call(&service, SHZ_WLAN_OP_STORE_SAVE, blob, sizeof blob) == ST_NOT_SUPPORTED, "no installed volume: not persisted");
        volume = 'E';
        CHECK(call(&service, SHZ_WLAN_OP_STORE_LOAD, back, sizeof back) == ST_NAME_NOT_FOUND, "nothing saved yet");
        CHECK(call(&service, SHZ_WLAN_OP_STORE_SAVE, blob, sizeof blob) == 0 && !strcmp(stored_dir, "E:\\SHZ\\WLAN|PROFILES"),
              "the record goes to the walled directory of the system volume");
        CHECK(call(&service, SHZ_WLAN_OP_STORE_SAVE, blob, 0) == STATUS_INVALID_PARAMETER &&
              call(&service, SHZ_WLAN_OP_STORE_SAVE, blob, SHZ_WLAN_STORE_MAX + 1) == STATUS_INVALID_PARAMETER, "record size bounds");
        CHECK(sys_ext_wlan(&service, 0, SHZ_WLAN_SYSCALL, SHZ_WLAN_OP_STORE_LOAD, (uintptr_t)back, sizeof back, (uintptr_t)&ret) == 0 &&
              ret == sizeof blob && !memcmp(back, blob, sizeof blob), "and comes back");
        CHECK(call(&service, SHZ_WLAN_OP_STORE_LOAD, back, 10) == STATUS_BUFFER_TOO_SMALL, "short buffer");
    }
    printf("%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return !!fails;
}
