/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of NtShzWlan against the TEST radio (boot flag shz.wlansim) and the host simulator
 * shizukudos/tests/wlan_ap_sim.py (runner: shizukudos/tests/run_k64_wlan.py). It does the little 802.11 management work
 * an open network needs itself; secured networks need the WLAN service. The "shz-static" network of the simulator has
 * fixed CCMP keys and no handshake, so that the kernel's key, encryption and replay paths run here too.
 *
 * Without a radio, or with any other radio, the program prints SKIP and succeeds: it must never join a real network. */
#include "nettest.h"
#include "../../abi/shz_wlan.h"

NTSTATUS __stdcall NtShzWlan(ULONG op, PVOID buffer, ULONG length, PULONG returned);

#define ST_TIMEOUT 0x00000102L

static unsigned char mac[6];
static shz_wlan_event ev;

static NTSTATUS wl(ULONG op, void *buf, ULONG len)
{
    ULONG ret = 0;
    return NtShzWlan(op, buf, len, &ret);
}
static NTSTATUS wl32(ULONG op, unsigned value) { return wl(op, &value, sizeof value); }

static int wl_state(void)
{
    static shz_wlan_info info;
    return wl(SHZ_WLAN_OP_INFO, &info, sizeof info) ? -1 : (int)info.state;
}

/* 0 = an event is in `ev`, else the status of the call (STATUS_TIMEOUT). */
static NTSTATUS next_event(unsigned timeout_ms)
{
    memcpy(&ev, &timeout_ms, sizeof timeout_ms);
    return wl(SHZ_WLAN_OP_EVENT, &ev, sizeof ev);
}

/* Waits for a management frame of `subtype` from `bssid`; other events are dropped. */
static int wait_mgmt(const unsigned char *bssid, unsigned subtype, unsigned ms)
{
    const ULONGLONG end = GetTickCount64() + ms;
    while (GetTickCount64() < end) {
        if (next_event(200))
            continue;
        if (ev.type == SHZ_WLAN_EV_MGMT && ev.len >= 24 && ev.data[0] == subtype << 4 && !memcmp(ev.data + 10, bssid, 6) &&
            !memcmp(ev.data + 4, mac, 6))
            return 1;
    }
    return 0;
}

struct bss { const char *ssid; unsigned char bssid[6]; unsigned short freq; int seen; };
static struct bss nets[] = {
    { "shz-open", { 0 }, 0, 0 }, { "shz-wpa2", { 0 }, 0, 0 }, { "shz-wpa3", { 0 }, 0, 0 }, { "shz-mixed", { 0 }, 0, 0 },
    { "shz-static", { 0 }, 0, 0 }
};

static void note_bss(void)
{
    unsigned off = 36, i;                               /* header, timestamp, beacon interval, capability */
    while (off + 2 <= ev.len && off + 2 + ev.data[off + 1] <= ev.len) {
        if (ev.data[off] == 0) {
            for (i = 0; i < sizeof nets / sizeof nets[0]; ++i)
                if (strlen(nets[i].ssid) == ev.data[off + 1] && !memcmp(nets[i].ssid, ev.data + off + 2, ev.data[off + 1])) {
                    memcpy(nets[i].bssid, ev.data + 16, 6);
                    nets[i].freq = ev.freq_mhz;
                    nets[i].seen = 1;
                }
            return;
        }
        off += 2 + ev.data[off + 1];
    }
}

static void do_scan(void)
{
    static shz_wlan_scan s;
    const ULONGLONG end = GetTickCount64() + 20000;
    unsigned i, found = 0;
    int done = 0;
    CHECK(wl(SHZ_WLAN_OP_SCAN, &s, sizeof s) == 0, "SCAN started");
    CHECK(wl_state() == SHZ_WLAN_SCANNING, "state is SCANNING");
    while (!done && GetTickCount64() < end) {
        if (next_event(200))
            continue;
        if (ev.type == SHZ_WLAN_EV_MGMT && ev.len >= 36 && (ev.data[0] == 0x80 || ev.data[0] == 0x50))
            note_bss();
        else if (ev.type == SHZ_WLAN_EV_SCAN_DONE)
            done = 1;
    }
    for (i = 0; i < sizeof nets / sizeof nets[0]; ++i)
        found += (unsigned)nets[i].seen;
    CHECK(done, "SCAN_DONE event");
    CHECK(found == 5, "scan found the five simulated networks (%u)", found);
}

static void mgmt_frame(unsigned char *f, unsigned subtype, const unsigned char *bssid)
{
    memset(f, 0, 24);
    f[0] = (unsigned char)(subtype << 4);
    memcpy(f + 4, bssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, bssid, 6);
}

/* JOIN, open-system authentication, association. */
static int join_open(const struct bss *n)
{
    static shz_wlan_join j;
    static shz_wlan_assoc a;
    static const unsigned char rates[] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
    static const unsigned char wmm[] = { 221, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };
    unsigned char f[128];
    unsigned len, sl = (unsigned)strlen(n->ssid);

    memset(&j, 0, sizeof j);
    memcpy(j.bssid, n->bssid, 6);
    j.freq_mhz = n->freq;
    j.beacon_interval = 100;
    j.dtim_period = 1;
    j.ssid_len = (uint8_t)sl;
    memcpy(j.ssid, n->ssid, sl);
    if (wl(SHZ_WLAN_OP_JOIN, &j, sizeof j)) return 0;
    mgmt_frame(f, 11, n->bssid);
    memset(f + 24, 0, 6);
    f[26] = 1;                                          /* open system, sequence 1 */
    if (wl(SHZ_WLAN_OP_TX_MGMT, f, 30)) return 0;
    if (!wait_mgmt(n->bssid, 11, 5000) || ev.len < 30 || ev.data[28]) return 0;
    mgmt_frame(f, 0, n->bssid);
    len = 24;
    f[len++] = 0x31; f[len++] = 0x04;                   /* capability */
    f[len++] = 10; f[len++] = 0;                        /* listen interval */
    f[len++] = 0; f[len++] = (unsigned char)sl;
    memcpy(f + len, n->ssid, sl); len += sl;
    memcpy(f + len, rates, sizeof rates); len += sizeof rates;
    memcpy(f + len, wmm, sizeof wmm); len += sizeof wmm;
    if (wl(SHZ_WLAN_OP_TX_MGMT, f, len)) return 0;
    if (!wait_mgmt(n->bssid, 1, 5000) || ev.len < 30 || ev.data[26] || ev.data[27]) return 0;
    a.aid = (uint16_t)((ev.data[28] | ev.data[29] << 8) & 0x3fff);
    a.capability = (uint16_t)(ev.data[24] | ev.data[25] << 8);
    a.qos = 1;
    a.mfp = 0;
    return wl(SHZ_WLAN_OP_ASSOC, &a, sizeof a) == 0;
}

static int set_key(unsigned type, unsigned index, unsigned first)
{
    static shz_wlan_key k;
    unsigned i;
    memset(&k, 0, sizeof k);
    k.type = (uint8_t)type;
    k.index = (uint8_t)index;
    k.cipher = SHZ_WLAN_CIPHER_CCMP;
    k.key_len = 16;
    for (i = 0; i < 16; ++i)
        k.key[i] = (uint8_t)(first + i);
    return wl(SHZ_WLAN_OP_SET_KEY, &k, sizeof k) == 0;
}

static int wait_dhcp(unsigned ms, struct shz_net_info *in)
{
    const ULONGLONG end = GetTickCount64() + ms;
    while (GetTickCount64() < end) {
        while (next_event(100) == 0) { }                /* keep the queue short while waiting */
        if (net_query_info(in) && (in->flags & 8) && !memcmp(in->mac, mac, 6))
            return 1;
    }
    return 0;
}

static int ping_gw(const struct shz_net_info *in, unsigned seq, unsigned size)
{
    ULONG rtt = 0;
    unsigned i;
    for (i = 0; i < 3; ++i)
        if (NtShzNetPing(in->gw_be, (0x574cull << 16) | (seq + i), size, 3000, &rtt) == 0)
            return 1;
    return 0;
}

/* Sends a command to the simulator's gateway (UDP 7777); with `want_reply`, waits for its answer. */
static int sim_command(const struct shz_net_info *in, const char *cmd, int want_reply)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in to;
    DWORD tmo = 8000;
    char buf[16];
    int ok;
    if (s == INVALID_SOCKET) return 0;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(7777);
    to.sin_addr.s_addr = in->gw_be;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    ok = sendto(s, cmd, (int)strlen(cmd), 0, (struct sockaddr *)&to, sizeof to) == (int)strlen(cmd);
    if (ok && want_reply)
        ok = recv(s, buf, sizeof buf, 0) == 4 && !memcmp(buf, "done", 4);
    closesocket(s);
    return ok;
}

static void exercise(const char *what, struct shz_net_info *in)
{
    CHECK(wait_dhcp(30000, in), "%s: DHCP lease over the radio", what);
    if (!(in->flags & 8)) return;
    CHECK(ping_gw(in, 1, 32), "%s: ping the gateway", what);
    CHECK(ping_gw(in, 10, 1400), "%s: ping with 1400 bytes", what);
    /* the simulator now sends frames that must be ignored; it checks which of its own pings were answered */
    CHECK(sim_command(in, "hostile", 1), "%s: hostile frame sequence ran", what);
    CHECK(ping_gw(in, 20, 32), "%s: still connected afterwards", what);
}

static int wait_iface(const unsigned char *want_mac, int want_radio, unsigned ms, struct shz_net_info *in)
{
    const ULONGLONG end = GetTickCount64() + ms;
    while (GetTickCount64() < end) {
        while (next_event(100) == 0) { }
        if (net_query_info(in) && (in->flags & 8) && (memcmp(in->mac, want_mac, 6) == 0) == want_radio)
            return 1;
    }
    return 0;
}

/* A wired interface is present and has its link: it must stay in use while the radio is connected; the radio takes over
 * when the wired link goes down, and hands back when it returns. The runner pulls the cable when it reads the MARK lines. */
static void switching(void)
{
    struct shz_net_info in;
    CHECK(join_open(&nets[0]) && wl32(SHZ_WLAN_OP_SET_PORT, 1) == 0, "wired present: joined the open network");
    Sleep(500);
    CHECK(wait_iface(mac, 0, 15000, &in) && (in.flags & 2), "wired link up: the stack stays on the wired interface");
    printf("MARK wired-down\n");
    CHECK(wait_iface(mac, 1, 60000, &in), "wired link down: DHCP again over the radio");
    CHECK(ping_gw(&in, 40, 32), "ping over the radio");
    printf("MARK wired-up\n");
    CHECK(wait_iface(mac, 0, 60000, &in), "wired link back: DHCP again on the wired interface");
    CHECK(ping_gw(&in, 50, 32), "ping over the wire");
    wl(SHZ_WLAN_OP_LEAVE, 0, 0);
    CHECK(net_query_info(&in) && (in.flags & 2), "leaving the radio does not touch the wired link");
}

int main(void)
{
    static shz_wlan_info info;
    struct shz_net_info in;
    WSADATA wsa;
    NTSTATUS st = wl(SHZ_WLAN_OP_INFO, &info, sizeof info);
    unsigned i;
    int got_lost = 0;

    if (st == (NTSTATUS)0xC000000E) { printf("SKIP: no radio\n"); return 0; }
    CHECK(st == 0 && info.version == SHZ_WLAN_ABI_VERSION && info.size == sizeof info, "INFO");
    if (st) return 1;
    printf("radio driver %s: %s\n", info.driver, info.status);
    if (strcmp(info.driver, "wlansim")) { printf("SKIP: not the test radio\n"); return 0; }
    memcpy(mac, info.mac, 6);
    WSAStartup(MAKEWORD(2, 2), &wsa);

    CHECK(wl32(SHZ_WLAN_OP_RADIO, 1) != 0, "ops are refused before OPEN");
    CHECK(wl(SHZ_WLAN_OP_OPEN, 0, 0) == 0, "OPEN");
    CHECK(wl(SHZ_WLAN_OP_OPEN, 0, 0) == 0, "OPEN again by the owner");
    CHECK(wl32(SHZ_WLAN_OP_RADIO, 1) == 0, "radio on");
    CHECK(NtShzWlan(SHZ_WLAN_OP_SCAN, (void *)1, sizeof(shz_wlan_scan), 0) != 0, "a bad user pointer is refused");
    while (next_event(0) == 0) { }
    CHECK(next_event(50) == ST_TIMEOUT, "EVENT returns STATUS_TIMEOUT when nothing happens");
    do_scan();

    if (net_query_info(&in) && (in.flags & 2) && memcmp(in.mac, mac, 6)) {
        switching();
        goto done;
    }
    for (i = 0; i < 2; ++i) {                           /* twice: leaving and joining again must work */
        struct bss *n = &nets[0];
        CHECK(n->seen && join_open(n), "open network: authenticated and associated");
        CHECK(wl32(SHZ_WLAN_OP_SET_PORT, 1) == 0 && wl_state() == SHZ_WLAN_CONNECTED, "open network: port authorized");
        if (i == 0)
            exercise("open", &in);
        else
            CHECK(wait_dhcp(30000, &in) && ping_gw(&in, 30, 32), "open network again: DHCP and ping");
        CHECK(wl(SHZ_WLAN_OP_LEAVE, 0, 0) == 0 && wl_state() == SHZ_WLAN_IDLE, "LEAVE");
        {   /* the stack's thread notices the change within its 10 ms tick, not inside the call */
            unsigned t;
            for (t = 0; t < 100 && net_query_info(&in) && (in.flags & 2); ++t) Sleep(10);
            CHECK(net_query_info(&in) && !(in.flags & 2), "link is down after LEAVE");
        }
        Sleep(200);
    }

    CHECK(nets[4].seen && join_open(&nets[4]), "static-key network: associated");
    CHECK(set_key(SHZ_WLAN_KEY_PAIRWISE, 0, 0x10) && set_key(SHZ_WLAN_KEY_GROUP, 1, 0x20), "static keys installed");
    CHECK(wl32(SHZ_WLAN_OP_SET_PORT, 1) == 0, "port authorized");
    exercise("CCMP", &in);

    if (in.flags & 8) {
        const ULONGLONG end = GetTickCount64() + 10000;
        CHECK(sim_command(&in, "droplink", 0), "asked the radio to lose the network");
        while (!got_lost && GetTickCount64() < end)
            if (next_event(200) == 0 && ev.type == SHZ_WLAN_EV_LINK_LOST)
                got_lost = 1;
        CHECK(got_lost && wl_state() == SHZ_WLAN_IDLE, "LINK_LOST event, state IDLE");
    }
    CHECK(wl32(SHZ_WLAN_OP_RADIO, 0) == 0 && wl_state() == SHZ_WLAN_DOWN, "radio off");
    CHECK(wl32(SHZ_WLAN_OP_RADIO, 1) == 0 && wl_state() == SHZ_WLAN_IDLE, "radio on again");
done:
    printf("T_WLAN %s (%d failure(s))\n", g_bad ? "FAIL" : "PASS", g_bad);
    return g_bad ? 1 : 0;                              /* the process exit releases the interface */
}
