/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of the host firewall (kernel64/net_fw.c, docs/FIREWALL.md).
 *  - always: the NtShzFirewall ABI and its validation, netsh advfirewall, and loopback staying open under a block rule;
 *  - with the host peer of tests/run_k64_fw.py on the wire (port 17100, IPv4 behind QEMU hostfwd or the scripted IPv6
 *    host): unsolicited inbound TCP / UDP / ping is dropped, rules open and close it, replies to our own traffic pass.
 * Without that peer the second half prints SKIP. The firewall's state and rules are restored. */
#include "nettest.h"
#include "../../abi/shz_fw.h"

long __stdcall NtShzFirewall(ULONG op, void *buffer, ULONG length, ULONG *returned);

#define ST_DENIED 0xC0000022u
#define ST_INVALID 0xC000000Du
#define ST_NOT_FOUND 0xC0000034u
#define ST_NO_RESOURCES 0xC000009Au
#define ST_FAULT 0xC0000005u

#define CTL_PORT 17100
#define TCP_PORT 18080
#define UDP_PORT 18081

static char own_path[SHZ_FW_PROGRAM_MAX];

static int fw_state(shz_fw_state *s) { return NtShzFirewall(SHZ_FW_OP_STATE, s, sizeof *s, 0) == 0; }
static unsigned fw_set(uint32_t on) { return (unsigned)NtShzFirewall(SHZ_FW_OP_SET_STATE, &on, sizeof on, 0); }

static void make_rule(shz_fw_rule *r, const char *name, int action, int proto, unsigned port, const char *program)
{
    memset(r, 0, sizeof *r);
    r->size = sizeof *r;
    r->action = (uint8_t)action;
    r->protocol = (uint8_t)proto;
    r->enabled = 1;
    if (port) { r->nports = 1; r->ports[0].first = r->ports[0].last = (uint16_t)port; }
    memcpy(r->name, name, strlen(name));
    if (program) memcpy(r->program, program, strlen(program));
}
static unsigned fw_add(const shz_fw_rule *r) { return (unsigned)NtShzFirewall(SHZ_FW_OP_ADD_RULE, (void *)r, sizeof *r, 0); }
static unsigned add(const char *name, int action, int proto, unsigned port, const char *program)
{
    shz_fw_rule r;
    make_rule(&r, name, action, proto, port, program);
    return fw_add(&r);
}
static unsigned fw_delete(const char *name, ULONG *removed)
{
    char n[SHZ_FW_NAME_MAX] = {0};
    memcpy(n, name, strlen(name));
    return (unsigned)NtShzFirewall(SHZ_FW_OP_DELETE_RULE, n, sizeof n, removed);
}

static int netsh(const char *args)
{
    WCHAR line[512];
    char cmd[512];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    snprintf(cmd, sizeof cmd, "netsh %s", args);
    MultiByteToWideChar(CP_UTF8, 0, cmd, -1, line, 512);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(L"C:\\SHZ\\SYS64\\NETSH.EXE", line, 0, 0, FALSE, 0, 0, 0, &si, &pi))
        return -1;
    if (WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0)
        GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

/* ------------------------------------------------------------------ loopback: never filtered */
static void loopback_tests(void)
{
    struct sockaddr_in a;
    SOCKET l, c, s, u;
    char buf[8];
    int len = sizeof a;
    ULONG rtt = 0;
    CHECK(add("fwtest-lo", SHZ_FW_BLOCK, SHZ_FW_PROTO_ANY, 0, 0) == 0, "a block-everything rule for the loopback checks");
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(l != INVALID_SOCKET && !bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 2) &&
          !getsockname(l, (struct sockaddr *)&a, &len), "listen on loopback");
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0, "TCP connect over loopback passes a block rule");
    s = accept(l, 0, 0);
    CHECK(s != INVALID_SOCKET && send(c, "lo", 2, 0) == 2 && recv_all(s, buf, 2) == 2, "... and carries data");
    closesocket(s); closesocket(c); closesocket(l);
    a.sin_port = 0;
    u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    len = sizeof a;
    CHECK(u != INVALID_SOCKET && !bind(u, (struct sockaddr *)&a, sizeof a) && !getsockname(u, (struct sockaddr *)&a, &len),
          "bind a loopback datagram socket");
    c = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    {
        DWORD ms = 3000;
        setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof ms);
    }
    CHECK(sendto(c, "dg", 2, 0, (struct sockaddr *)&a, sizeof a) == 2 && recv(u, buf, sizeof buf, 0) == 2,
          "an unsolicited datagram over loopback passes a block rule");
    closesocket(u); closesocket(c);
    CHECK(NtShzNetPing(htonl(0x7f000001u), 0x46570001u, 32, 2000, &rtt) == 0, "loopback ping passes a block rule");
    CHECK(fw_delete("fwtest-lo", 0) == 0, "remove the loopback rule");
}

/* ------------------------------------------------------------------ ABI and netsh */
static void local_tests(void)
{
    static shz_fw_rule list[SHZ_FW_MAX_RULES];
    shz_fw_state st, st2;
    shz_fw_rule r;
    ULONG got = 0, removed = 0;
    unsigned i, before, rc;

    CHECK(fw_state(&st) && st.version == SHZ_FW_ABI_VERSION && st.size == sizeof st, "NtShzFirewall reports its state");
    printf("FWSTATE enabled=%u boot_disabled=%u persistent=%u rules=%u\n", st.enabled, st.boot_disabled, st.persistent,
           st.rule_count);
    if (!st.boot_disabled && !st.persistent)
        CHECK(st.enabled == 1, "the firewall is on by default");
    before = st.rule_count;
    rc = add("fwtest-a", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 4000, "c:/shz\\x.exe");
    if (rc == ST_DENIED) { printf("SKIP: not allowed to change the firewall\n"); return; }
    CHECK(rc == 0, "add a rule (%x)", rc);
    CHECK(add("FWTEST-A", SHZ_FW_BLOCK, SHZ_FW_PROTO_UDP, 4001, 0) == 0, "a second rule of the same name is allowed");
    CHECK(NtShzFirewall(SHZ_FW_OP_LIST, list, sizeof list, &got) == 0 && got == (before + 2) * sizeof list[0] &&
          !strcmp(list[before].name, "fwtest-a") && !strcmp(list[before].program, "c:\\shz\\x.exe") &&
          list[before].ports[0].first == 4000 && list[before + 1].action == SHZ_FW_BLOCK,
          "the list has both, the program path canonical");
    got = 0;
    CHECK((unsigned)NtShzFirewall(SHZ_FW_OP_LIST, list, 4, &got) == 0xC0000023u && got == (before + 2) * sizeof list[0],
          "a short list buffer says how much is needed");
    CHECK(fw_delete("fwtest-A", &removed) == 0 && removed == 2, "delete by name removes every match, case ignored");
    CHECK(fw_delete("fwtest-a", 0) == ST_NOT_FOUND, "deleting a rule that is not there is reported");

    make_rule(&r, "fwtest-bad", 3, SHZ_FW_PROTO_TCP, 1, 0);
    CHECK(fw_add(&r) == ST_INVALID, "unknown action refused");
    make_rule(&r, "fwtest-bad", SHZ_FW_ALLOW, SHZ_FW_PROTO_ANY, 80, 0);
    CHECK(fw_add(&r) == ST_INVALID, "a port without TCP or UDP refused");
    make_rule(&r, "all", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 80, 0);
    CHECK(fw_add(&r) == ST_INVALID, "the name \"all\" refused");
    make_rule(&r, "fwtest-bad", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 80, "relative.exe");
    CHECK(fw_add(&r) == ST_INVALID, "a relative program path refused");
    make_rule(&r, "fwtest-bad", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 80, 0);
    memset(r.name, 'n', sizeof r.name);
    CHECK(fw_add(&r) == ST_INVALID, "an unterminated name refused");
    make_rule(&r, "fwtest-bad", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 80, 0);
    r.ports[0].last = 79;
    CHECK(fw_add(&r) == ST_INVALID, "a backwards port range refused");
    CHECK((unsigned)NtShzFirewall(SHZ_FW_OP_ADD_RULE, &r, sizeof r - 1, 0) == ST_INVALID, "a short rule refused");
    CHECK((unsigned)NtShzFirewall(SHZ_FW_OP_ADD_RULE, (void *)1, sizeof r, 0) == ST_FAULT, "a bad user pointer refused");
    CHECK(fw_set(2) == ST_INVALID, "a state that is not on or off refused");
    CHECK((unsigned)NtShzFirewall(99, &r, sizeof r, 0) == ST_INVALID, "an unknown operation refused");

    for (i = before; i < SHZ_FW_MAX_RULES; ++i)
        if (add("fwtest-fill", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 5000 + i, 0)) break;
    CHECK(i == SHZ_FW_MAX_RULES && add("fwtest-fill", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, 1, 0) == ST_NO_RESOURCES,
          "the rule table holds %u rules and no more", SHZ_FW_MAX_RULES);
    CHECK(fw_delete("fwtest-fill", &removed) == 0 && removed == SHZ_FW_MAX_RULES - before, "the filler rules are removed");

    CHECK(netsh("advfirewall show allprofiles state") == 0, "netsh shows the state");
    CHECK(netsh("advfirewall firewall add rule name=\"fwtest netsh\" dir=in action=allow protocol=TCP "
                "localport=80,8000-8010 program=C:\\SHZ\\x.exe") == 0, "netsh adds a rule");
    CHECK(NtShzFirewall(SHZ_FW_OP_LIST, list, sizeof list, &got) == 0 && got == (before + 1) * sizeof list[0] &&
          !strcmp(list[before].name, "fwtest netsh") && list[before].nports == 2 && list[before].ports[1].last == 8010 &&
          !strcmp(list[before].program, "C:\\SHZ\\x.exe"), "... which the kernel holds as asked");
    CHECK(netsh("advfirewall firewall show rule name=all") == 0, "netsh shows the rules");
    CHECK(netsh("advfirewall firewall add rule name=x dir=out action=block") == 1, "netsh refuses an outbound rule");
    CHECK(netsh("advfirewall firewall add rule name=x dir=in action=allow protocol=TCP localport=1 remoteip=10.0.0.1") == 1,
          "netsh refuses an argument it would otherwise ignore");
    CHECK(netsh("advfirewall firewall delete rule name=\"fwtest netsh\"") == 0, "netsh deletes the rule");
    CHECK(netsh("advfirewall firewall delete rule name=\"fwtest netsh\"") == 1, "... once");
    CHECK(fw_state(&st2) && st2.rule_count == before && st2.generation > st.generation, "the rules are as before");

    if (!st.boot_disabled) {
        CHECK(netsh("advfirewall set allprofiles state off") == 0 && fw_state(&st2) && !st2.enabled, "netsh turns it off");
        CHECK(netsh("advfirewall set allprofiles state on") == 0 && fw_state(&st2) && st2.enabled, "netsh turns it on");
        loopback_tests();
        CHECK(fw_set(st.enabled) == 0, "the state is restored");
    }
}

/* ------------------------------------------------------------------ the wire */
static int family;
static SOCKET ctl = INVALID_SOCKET, lst = INVALID_SOCKET, udp = INVALID_SOCKET;
static struct sockaddr_storage peer;
static int peer_len;

static int address(struct sockaddr_storage *a, int af, const char *ip, int port)
{
    memset(a, 0, sizeof *a);
    a->ss_family = (short)af;
    if (af == AF_INET) {
        struct sockaddr_in *s = (struct sockaddr_in *)a;
        s->sin_port = htons((u_short)port);
        if (ip) inet_pton(AF_INET, ip, &s->sin_addr);
        return sizeof *s;
    } else {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)a;
        s->sin6_port = htons((u_short)port);
        if (ip) inet_pton(AF_INET6, ip, &s->sin6_addr);
        return sizeof *s;
    }
}

static int readable(SOCKET s, int ms)
{
    fd_set r;
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    FD_ZERO(&r);
    FD_SET(s, &r);
    return select(0, &r, 0, 0, &tv) > 0;
}

/* The control channel is our own outbound datagram flow: every answer on it is a reply the firewall must let in. */
static int hello(int af, const char *ip, const char *want)
{
    char buf[64];
    int i, n;
    family = af;
    ctl = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    if (ctl == INVALID_SOCKET) return 0;
    peer_len = address(&peer, af, ip, CTL_PORT);
    for (i = 0; i < 3; ++i) {
        if (sendto(ctl, "HELLO", 5, 0, (struct sockaddr *)&peer, peer_len) != 5) break;
        if (readable(ctl, 1500)) {
            n = recv(ctl, buf, sizeof buf - 1, 0);
            if (n >= 0) {
                buf[n] = 0;
                if (!strcmp(buf, want)) return 1;
            }
        }
    }
    closesocket(ctl);
    ctl = INVALID_SOCKET;
    return 0;
}

/* Fresh server sockets: a new datagram socket has sent to nobody, so nothing from the host is a reply to it. */
static void reopen(void)
{
    struct sockaddr_storage a;
    int len;
    if (lst != INVALID_SOCKET) closesocket(lst);
    if (udp != INVALID_SOCKET) closesocket(udp);
    lst = socket(family, SOCK_STREAM, IPPROTO_TCP);
    len = address(&a, family, 0, TCP_PORT);
    CHECK(!bind(lst, (struct sockaddr *)&a, len) && !listen(lst, 8), "listen on port %u", TCP_PORT);
    udp = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    len = address(&a, family, 0, UDP_PORT);
    CHECK(!bind(udp, (struct sockaddr *)&a, len), "bind datagram port %u", UDP_PORT);
}

static int has_tag(const char *data, const char *tag)
{
    char want[48];
    snprintf(want, sizeof want, "probe %s\n", tag);
    return !strcmp(data, want);
}

/* One phase: the host probes while we serve; `open` says whether the firewall should let it through. */
static void phase(const char *name, int open, int ping_open)
{
    char msg[160], buf[160];
    int tcp_seen = 0, udp_seen = 0, n, h_tcp = -9, h_udp = -9, h_ping = -9;
    ULONGLONG until;
    shz_fw_state before, after;
    reopen();
    fw_state(&before);
    snprintf(msg, sizeof msg, "PHASE %s", name);
    sendto(ctl, msg, (int)strlen(msg), 0, (struct sockaddr *)&peer, peer_len);
    until = GetTickCount64() + 90000;
    while (GetTickCount64() < until) {
        if (readable(lst, 20)) {
            SOCKET s = accept(lst, 0, 0);
            if (s != INVALID_SOCKET) {
                if (readable(s, 3000) && (n = recv(s, buf, sizeof buf - 1, 0)) > 0) {
                    buf[n] = 0;
                    if (has_tag(buf, name)) ++tcp_seen;
                    send(s, buf, n, 0);
                }
                closesocket(s);
            }
        }
        if (readable(udp, 0)) {
            struct sockaddr_storage from;
            int flen = sizeof from;
            n = recvfrom(udp, buf, sizeof buf - 1, 0, (struct sockaddr *)&from, &flen);
            if (n > 0) {
                buf[n] = 0;
                if (has_tag(buf, name)) ++udp_seen;
                sendto(udp, buf, n, 0, (struct sockaddr *)&from, flen);
            }
        }
        if (readable(ctl, 0)) {
            char done[48];
            n = recv(ctl, buf, sizeof buf - 1, 0);
            if (n <= 0) continue;
            buf[n] = 0;
            snprintf(done, sizeof done, "DONE %s ", name);
            if (!strncmp(buf, done, strlen(done))) {
                const char *p = strstr(buf, "tcp="), *q = strstr(buf, "udp="), *r = strstr(buf, "ping=");
                if (p && q && r) {
                    h_tcp = p[4] == '-' ? -1 : p[4] - '0';
                    h_udp = q[4] == '-' ? -1 : q[4] - '0';
                    h_ping = r[5] == '-' ? -1 : r[5] - '0';
                }
                break;
            }
        }
    }
    fw_state(&after);
    CHECK(h_tcp == open && (tcp_seen > 0) == open, "[%s] inbound TCP %s (host saw %d, guest accepted %d)", name,
          open ? "gets through" : "is blocked", h_tcp, tcp_seen);
    CHECK(h_udp == open && (udp_seen > 0) == open, "[%s] inbound UDP %s (host saw %d, guest received %d)", name,
          open ? "gets through" : "is blocked", h_udp, udp_seen);
    if (h_ping >= 0)
        CHECK(h_ping == ping_open, "[%s] inbound ping is %s", name, ping_open ? "answered" : "ignored");
    if (!open)
        CHECK(after.dropped_tcp > before.dropped_tcp && after.dropped_udp > before.dropped_udp,
              "[%s] the drops are counted (tcp +%u, udp +%u)", name, after.dropped_tcp - before.dropped_tcp,
              after.dropped_udp - before.dropped_udp);
    printf("FWPHASE %s tcp_drop=%u udp_drop=%u icmp_drop=%u\n", name, after.dropped_tcp - before.dropped_tcp,
           after.dropped_udp - before.dropped_udp, after.dropped_icmp - before.dropped_icmp);
}

/* Replies to what we start, with no rule at all. */
static void reply_tests(void)
{
    struct sockaddr_storage a;
    char buf[64];
    const char *host = family == AF_INET ? "10.0.2.2" : "2001:db8:1::99";
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    int len = address(&a, family, host, 17001), n;
    CHECK(connect(s, (struct sockaddr *)&a, len) == 0 && send(s, "reply", 5, 0) == 5 && readable(s, 5000) &&
          recv_all(s, buf, 5) == 5, "our TCP connection gets its replies (%d)", WSAGetLastError());
    closesocket(s);
    s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    len = address(&a, family, host, 17005);
    CHECK(sendto(s, "echo?", 5, 0, (struct sockaddr *)&a, len) == 5 && readable(s, 5000) &&
          recv(s, buf, sizeof buf, 0) == 5, "a UDP peer we sent to can answer");
    closesocket(s);
    if (family == AF_INET) {
        ULONG ips[4] = {0}, count = 0;
        const long st = NtShzNetResolve("a.shizuku.test", 14, ips, 4, &count, htonl(0x0a000202u), 17053);
        CHECK(st == 0 && count == 1, "the DNS answer to our query gets in (status %x)", (unsigned)st);
    } else {
        struct addrinfo hints, *res = 0;
        int rc;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET6;
        rc = getaddrinfo("v6only.v6.test", "80", &hints, &res);
        CHECK(rc == 0 && res, "the DNS answer to our query gets in over IPv6 (%d)", rc);
        if (res) freeaddrinfo(res);
        /* The control socket has sent to port 17100 only: the same host from another port is a stranger. */
        sendto(ctl, "STRANGER", 8, 0, (struct sockaddr *)&peer, peer_len);
        n = readable(ctl, 3000) ? recv(ctl, buf, sizeof buf - 1, 0) : 0;
        buf[n > 0 ? n : 0] = 0;
        CHECK(n > 0 && !strcmp(buf, "SENT"), "another port of a known peer is not let in");
        CHECK(!readable(ctl, 1000), "... and nothing else arrived");
        /* Unicast answers to a multicast send: accepted from anyone, for a few seconds only. */
        s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        len = address(&a, AF_INET6, "ff02::1", CTL_PORT);
        CHECK(sendto(s, "BCAST", 5, 0, (struct sockaddr *)&a, len) == 5 && readable(s, 2500) &&
              recv(s, buf, sizeof buf, 0) == 5, "a unicast answer to a multicast send is accepted");
        Sleep(4000);
        sendto(ctl, "LATE", 4, 0, (struct sockaddr *)&peer, peer_len);
        CHECK(readable(ctl, 3000) && recv(ctl, buf, sizeof buf, 0) == 4, "the host sent a late answer");
        CHECK(!readable(s, 1000), "... which is dropped after the window closed");
        closesocket(s);
    }
}

static void rules_for(const char *program)
{
    CHECK(add("fwtest", SHZ_FW_ALLOW, SHZ_FW_PROTO_TCP, TCP_PORT, program) == 0, "allow rule, TCP");
    CHECK(add("fwtest", SHZ_FW_ALLOW, SHZ_FW_PROTO_UDP, UDP_PORT, program) == 0, "allow rule, UDP");
}

static void wire_tests(void)
{
    struct shz_net_info in;
    shz_fw_state st;
    WCHAR me[SHZ_FW_PROGRAM_MAX];
    char cmd[512];
    if (!net_require_nic(&in)) return;
    if (!hello(AF_INET, "10.0.2.2", "GO4") && !hello(AF_INET6, "2001:db8:1::99", "GO6")) {
        printf("SKIP: no firewall test peer on port %u\n", CTL_PORT);
        return;
    }
    if (!fw_state(&st) || !st.enabled || st.rule_count) {
        printf("FAIL: the wire checks need the default firewall (enabled=%u rules=%u)\n", st.enabled, st.rule_count);
        ++g_bad;
        return;
    }
    GetModuleFileNameW(0, me, SHZ_FW_PROGRAM_MAX);
    WideCharToMultiByte(CP_UTF8, 0, me, -1, own_path, sizeof own_path, 0, 0);
    printf("FWSELF %s\n", own_path);
    printf("FWMODE %s\n", family == AF_INET ? "ipv4" : "ipv6");

    reply_tests();
    phase("default", 0, 0);
    rules_for("C:\\SHZ\\TESTS\\NOT_THIS.EXE");
    phase("otherprogram", 0, 0);
    CHECK(fw_delete("fwtest", 0) == 0, "delete");
    rules_for(own_path);
    phase("allowed", 1, 0);
    CHECK(add("fwtest-block", SHZ_FW_BLOCK, SHZ_FW_PROTO_ANY, 0, 0) == 0, "block rule");
    phase("blockwins", 0, 0);
    CHECK(fw_delete("fwtest-block", 0) == 0 && fw_delete("fwtest", 0) == 0, "delete");
    phase("deleted", 0, 0);
    CHECK(fw_set(0) == 0, "off");
    reopen();
    {
        /* off: everything is delivered, without any rule */
        const char *n = "off";
        shz_fw_state s;
        CHECK(fw_state(&s) && !s.enabled, "the state reads off");
        phase(n, 1, 1);
    }
    CHECK(fw_set(1) == 0, "on");

    snprintf(cmd, sizeof cmd, "advfirewall firewall add rule name=fwnetsh dir=in action=allow protocol=TCP localport=%u",
             TCP_PORT);
    CHECK(netsh(cmd) == 0, "netsh allows the TCP port");
    snprintf(cmd, sizeof cmd, "advfirewall firewall add rule name=fwnetsh dir=in action=allow protocol=UDP localport=%u",
             UDP_PORT);
    CHECK(netsh(cmd) == 0, "netsh allows the UDP port");
    CHECK(netsh(family == AF_INET ? "advfirewall firewall add rule name=fwnetsh dir=in action=allow protocol=icmpv4:8,any"
                                  : "advfirewall firewall add rule name=fwnetsh dir=in action=allow protocol=icmpv6:128,any")
          == 0, "netsh allows ping");
    phase("netsh", 1, 1);

    if (family == AF_INET6) {
        /* a flood of unsolicited packets from many addresses; the replies to our traffic keep coming through */
        CHECK(netsh("advfirewall firewall delete rule name=fwnetsh") == 0, "netsh removes the rules");
        phase("flood", 0, 0);
        reply_tests();
        rules_for(own_path);
        phase("afterflood", 1, 0);
        CHECK(fw_delete("fwtest", 0) == 0, "delete");
    } else {
        CHECK(netsh("advfirewall firewall delete rule name=fwnetsh") == 0, "netsh removes the rules");
        phase("after", 0, 0);
    }
    CHECK(fw_state(&st) && st.enabled && !st.rule_count, "left as found");
    sendto(ctl, "BYE", 3, 0, (struct sockaddr *)&peer, peer_len);
    closesocket(lst);
    closesocket(udp);
    closesocket(ctl);
}

int main(void)
{
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) { printf("FAIL: WSAStartup\n"); return 1; }
    local_tests();
    wire_tests();
    WSACleanup();
    printf("T_NET_FW: %d failure(s)\n", g_bad);
    return g_bad != 0;
}
