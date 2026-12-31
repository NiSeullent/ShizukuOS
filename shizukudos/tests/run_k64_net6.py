#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""IPv6 verification of Kernel64 on the wire (QEMU, TCG): the guest NIC is connected to THIS SCRIPT, which is a router and
a host written independently of the guest code (no SLIRP, no IPv4). It sends router advertisements (2001:db8:1::/64, MTU,
RDNSS), answers neighbor solicitations, echo, UDP, DNS and a small TCP server, sends one Packet Too Big, a "no route"
error, hostile neighbor discovery (hop limit not 255, global source, bad checksum, zero-length option, floods) and MLD
queries. The guest program win64/tests/t_net_ipv6.c does the checking from inside; this script checks what was on the wire.

SLIRP is not used for this because it forwards IPv6 only to the host's ::1, which not every host has. run_k64_net.py also
runs t_net_ipv6 behind SLIRP (router advertisement, ping of the SLIRP router and host).
"""
import argparse
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
sys.path.insert(0, str(HERE))
import qemu  # noqa: E402
import run_k64_net as v4  # noqa: E402
from shzlib import BUILD  # noqa: E402

PORT_QEMU, PORT_SCRIPT = 20011, 20012
VMAC = bytes.fromhex("525600000099")
GUEST_MAC = v4.GUEST_MAC


def a6(text):
    """IPv6 text -> 16 bytes (the host may have no IPv6 support: no socket.inet_pton(AF_INET6))."""
    import ipaddress
    return ipaddress.IPv6Address(text).packed


def t6(b):
    import ipaddress
    return str(ipaddress.IPv6Address(b))


ROUTER_LL, HOST, DNS, DEAD = a6("fe80::99"), a6("2001:db8:1::99"), a6("2001:db8:1::53"), a6("2001:db8:1::dead")
PREFIX = a6("2001:db8:1::")
OURS = {ROUTER_LL, HOST, DNS, DEAD}
ALL_NODES = a6("ff02::1")
ANY = bytes(16)


def csum(src, dst, nxt, data):
    return v4.inet_csum(src + dst + struct.pack(">IxxxB", len(data), nxt) + data)


def ipv6(src, dst, nxt, payload, hlim=64):
    return struct.pack(">IHBB", 6 << 28, len(payload), nxt, hlim) + src + dst + payload


def icmp6(src, dst, typ, code, body, hlim=64, bad=False):
    m = struct.pack(">BBH", typ, code, 0) + body
    c = csum(src, dst, 58, m) ^ (0x5555 if bad else 0)
    return ipv6(src, dst, 58, m[:2] + struct.pack(">H", c) + m[4:], hlim)


def udp(src, dst, sport, dport, data):
    u = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    c = csum(src, dst, 17, u) or 0xffff
    return u[:6] + struct.pack(">H", c) + u[8:]


def opt(typ, data):
    assert (len(data) + 2) % 8 == 0
    return bytes([typ, (len(data) + 2) // 8]) + data


def prefix_opt(prefix, flags=0xc0, valid=86400, preferred=14400):
    return opt(3, struct.pack(">BBIII", 64, flags, valid, preferred, 0) + prefix)


def ra(src, prefixes, lifetime=1800, slla=True, hlim=255, extra=b"", bad=False, dst=ALL_NODES, rdnss=True):
    body = struct.pack(">BBHII", 64, 0, lifetime, 0, 0)
    if slla:
        body += opt(1, VMAC)
    body += opt(5, struct.pack(">HI", 0, 1500)) + b"".join(prefix_opt(p) for p in prefixes)
    if rdnss:
        body += opt(25, struct.pack(">HI", 0, 600) + DNS)
    return icmp6(src, dst, 134, 0, body + extra, hlim, bad)


class Conn:
    def __init__(self):
        self.state = "syn"
        self.iss = 1000
        self.rcv_nxt = 0
        self.una = 0                    # offsets into `out` (stream), SYN excluded
        self.sent = 0
        self.out = bytearray()
        self.peer_fin = False
        self.fin_sent = False
        self.fin_acked = False
        self.wnd = 0
        self.mss = 1220
        self.last_tx = 0.0
        self.data = bytearray()
        self.ptb_sent = False
        self.oversize_after_ptb = 0
        self.seg_after_ptb = 0


class Net(threading.Thread):
    def __init__(self, sock):
        super().__init__(daemon=True)
        self.s = sock
        self.stop = False
        self.lock = threading.Lock()
        self.conns = {}
        self.frags = {}
        self.log = {"rs": 0, "dad": [], "ns_for_us": 0, "na_to_hostile_ns": 0, "mld_reports": 0, "mld_reports_after_query": 0,
                    "echo": [], "udp": [], "dns": [], "tcp_ports": [], "dead_drops": 0, "ra_sent": 0, "bad_hlim_nd": 0,
                    "ptb": None, "noroute": 0, "unreach_from_guest": 0, "echo_reply_to_bad": 0,
                    "frag_rx": 0, "flooded": False, "queried": 0.0}

    # -- output --------------------------------------------------------------------------------------------------
    def send(self, packet, dmac=GUEST_MAC):
        self.s.sendto(dmac + VMAC + b"\x86\xdd" + packet, ("127.0.0.1", PORT_QEMU))

    def send_big(self, src, dst, nxt, payload):
        """Fragments what does not fit 1500 bytes."""
        if len(payload) <= 1460:
            return self.send(ipv6(src, dst, nxt, payload))
        for off in range(0, len(payload), 1448):
            part = payload[off:off + 1448]
            more = off + len(part) < len(payload)
            self.send(ipv6(src, dst, 44, struct.pack(">BBHI", nxt, 0, off | more, 0x1234) + part))

    def advertise(self):
        good = [PREFIX]
        # hostile first: all of these must be ignored by the guest
        self.send(ra(a6("fe80::bad1"), [a6("2001:db8:bad1::")], hlim=64), bytes.fromhex("333300000001"))
        self.send(ra(a6("2001:db8:1::bad"), [a6("2001:db8:bad2::")]), bytes.fromhex("333300000001"))
        self.send(ra(a6("fe80::bad3"), [a6("2001:db8:bad3::")], bad=True), bytes.fromhex("333300000001"))
        self.send(ra(a6("fe80::bad4"), [a6("2001:db8:bad4::")], extra=b"\x0e\x00" + bytes(6)), bytes.fromhex("333300000001"))
        self.send(ra(ROUTER_LL, good), bytes.fromhex("333300000001"))
        self.log["ra_sent"] += 1

    def flood(self, guest_addr):
        for i in range(60):
            self.send(ra(a6(f"fe80::f{i:x}"), [a6(f"2001:db8:f{i:02x}::")], slla=False, rdnss=False), bytes.fromhex("333300000001"))
        sol = a6("ff02::1:ff00:0")[:13] + guest_addr[13:]
        for i in range(60):                                       # neighbor cache churn
            src = a6(f"fe80::e{i:x}")
            self.send(icmp6(src, sol, 135, 0, bytes(4) + guest_addr + opt(1, VMAC), 255))
        # these must get no answer
        self.send(icmp6(ROUTER_LL, guest_addr, 135, 0, bytes(4) + guest_addr + opt(1, VMAC), 64))
        self.send(icmp6(a6("2001:db8:1::66"), guest_addr, 128, 0, struct.pack(">HH", 0xbad, 1) + b"x" * 8, bad=True))

    # -- input ---------------------------------------------------------------------------------------------------
    def run(self):
        next_ra = time.time() + 1.0
        self.s.settimeout(0.05)
        while not self.stop:
            now = time.time()
            if now >= next_ra and self.log["ra_sent"] < 40 and not self.log["flooded"]:
                self.advertise()
                next_ra = now + 2.0
            try:
                f, _ = self.s.recvfrom(70000)
            except (socket.timeout, ConnectionError):
                self.retransmit()
                continue
            except OSError:
                return
            try:
                self.frame(f)
            except Exception as e:                                # a bug here must show up as a failed check
                self.log.setdefault("script_errors", []).append(repr(e))
            self.retransmit()

    def frame(self, f):
        if len(f) < 54 or f[12:14] != b"\x86\xdd" or f[6:12] != GUEST_MAC:
            return
        plen, nxt, hlim = struct.unpack(">HBB", f[18:22])
        src, dst, p = f[22:38], f[38:54], f[54:54 + plen]
        whole = f[14:54 + plen]
        if nxt == 0 and len(p) >= 8:
            nxt, p = p[0], p[(p[1] + 1) * 8:]
        if nxt == 44:
            nxt2, _, fo, ident = struct.unpack(">BBHI", p[:8])
            self.log["frag_rx"] += 1
            parts = self.frags.setdefault((src, dst, ident), {})
            parts[fo & 0xfff8] = (p[8:], fo & 1, nxt2)
            off, buf = 0, b""
            while off in parts:
                data, more, n = parts[off]
                buf += data
                off += len(data)
                if not more:
                    del self.frags[(src, dst, ident)]
                    return self.upper(src, dst, parts[0][2], buf, hlim, None)
            return
        self.upper(src, dst, nxt, p, hlim, whole)

    def upper(self, src, dst, nxt, p, hlim, whole):
        if nxt == 58 and len(p) >= 8:
            return self.icmp(src, dst, p, hlim)
        if not (dst in OURS or dst[:6] == a6("2001:db8:2::")[:6]):
            return
        if dst == DEAD:
            self.log["dead_drops"] += 1
            return
        if dst not in OURS:                                       # off-link: "no route to destination"
            self.log["noroute"] += 1
            return self.send(icmp6(HOST, src, 1, 0, bytes(4) + whole[:1232]))
        if nxt == 17 and len(p) >= 8:
            sport, dport, ulen = struct.unpack(">HHH", p[:6])
            data = p[8:ulen]
            if dport == 53 and dst == DNS:
                return self.dns(src, sport, data)
            if dport == v4.P_UDP:
                self.log["udp"].append(len(data))
                return self.send_big(dst, src, 17, udp(dst, src, dport, sport, data))
            return self.send(icmp6(dst, src, 1, 4, bytes(4) + whole[:1232]))
        if nxt == 6 and len(p) >= 20:
            return self.tcp(src, dst, p, whole)

    def icmp(self, src, dst, p, hlim):
        typ = p[0]
        if typ in (133, 135, 136, 143) and hlim != 255 and typ != 143:
            self.log["bad_hlim_nd"] += 1
        if typ == 133:
            self.log["rs"] += 1
            self.advertise()
        elif typ == 135:
            target = p[8:24]
            if src == ANY:
                self.log["dad"].append(target)
                return
            if target in OURS:
                self.log["ns_for_us"] += 1
                body = struct.pack(">I", 0xe0000000) + target + opt(2, VMAC)
                self.send(icmp6(target, src, 136, 0, body, 255))
        elif typ == 136:
            if dst == ROUTER_LL:
                self.log["na_to_hostile_ns"] += 1                 # only the hop-limit-64 solicitation came from the router
        elif typ == 131:
            self.log["mld_reports"] += 1
            if self.log["queried"]:
                self.log["mld_reports_after_query"] += 1
        elif typ == 128 and dst in OURS and dst != DEAD:
            self.log["echo"].append(len(p) - 8)
            if not self.log["flooded"] and dst == HOST:
                self.log["flooded"] = True
                self.flood(src)
            rep = struct.pack(">BBH", 129, 0, 0) + p[4:]
            rep = rep[:2] + struct.pack(">H", csum(dst, src, 58, rep)) + rep[4:]
            self.send_big(dst, src, 58, rep)
        elif typ == 129 and len(p) >= 8 and struct.unpack(">H", p[4:6])[0] == 0xbad:
            self.log["echo_reply_to_bad"] += 1
        elif typ == 1 and p[1] == 4:
            self.log["unreach_from_guest"] += 1

    def dns(self, src, sport, q):
        ident = q[:2]
        off, labels = 12, []
        while q[off]:
            labels.append(q[off + 1:off + 1 + q[off]].decode())
            off += 1 + q[off]
        qtype = struct.unpack(">H", q[off + 1:off + 3])[0]
        name = ".".join(labels).lower()
        question = q[12:off + 5]
        self.log["dns"].append((name, qtype))
        if not self.log["queried"]:                                # MLD queries, once the addresses are stable
            for _ in range(3):                                     # answered, but not three times over
                self.send(icmp6(ROUTER_LL, ALL_NODES, 130, 0, struct.pack(">HH", 100, 0) + ANY, 1), bytes.fromhex("333300000001"))
            self.log["queried"] = time.time()
        addrs = {("dual.v6.test", 28): DEAD, ("dual.v6.test", 1): bytes([127, 0, 0, 1]), ("v6only.v6.test", 28): HOST}.get((name, qtype))
        known = name in ("dual.v6.test", "v6only.v6.test")
        rcode = 0 if known else 3
        ans = struct.pack(">HHHIH", 0xc00c, qtype, 1, 60, len(addrs)) + addrs if addrs else b""
        r = ident + struct.pack(">HHHHH", 0x8180 | rcode, 1, 1 if addrs else 0, 0, 0) + question + ans
        self.send(ipv6(DNS, src, 17, udp(DNS, src, 53, sport, r)))

    # -- a small TCP server: echo (17001, 17010 behind a 1280-byte link) and HTTP (17080) ---------------------------
    def segment(self, key, c, flags, seq, data=b"", mss=False):
        src, sport, dst, dport = key
        opts = struct.pack(">BBH", 2, 4, 1440) if mss else b""
        t = struct.pack(">HHIIBBHHH", dport, sport, seq & 0xffffffff, c.rcv_nxt & 0xffffffff, (5 + len(opts) // 4) << 4, flags,
                        65535, 0, 0) + opts + data
        t = t[:16] + struct.pack(">H", csum(dst, src, 6, t)) + t[18:]
        self.send(ipv6(dst, src, 6, t))

    def pump(self, key, c):
        while c.state == "est":
            n = min(c.mss, len(c.out) - c.sent, c.wnd - (c.sent - c.una))
            if n <= 0:
                break
            self.segment(key, c, 0x18, c.iss + 1 + c.sent, bytes(c.out[c.sent:c.sent + n]))
            c.sent += n
            c.last_tx = time.time()
        if c.state == "est" and c.peer_fin and not c.fin_sent and c.sent == len(c.out):
            self.segment(key, c, 0x11, c.iss + 1 + c.sent)
            c.fin_sent = True
            c.last_tx = time.time()

    def retransmit(self):
        for key, c in list(self.conns.items()):
            if c.state == "est" and (c.una < c.sent or (c.fin_sent and not c.fin_acked)) and time.time() - c.last_tx > 0.5:
                c.sent, c.fin_sent = c.una, False
                self.pump(key, c)
                c.last_tx = time.time()

    def tcp(self, src, dst, p, whole):
        sport, dport, seq, ack, off, flags, wnd = struct.unpack(">HHIIBBH", p[:16])
        hl = (off >> 4) * 4
        data = p[hl:]
        key = (src, sport, dst, dport)
        c = self.conns.get(key)
        if flags & 0x02:
            if dport not in (17001, 17010, 17080):
                c = Conn()
                c.rcv_nxt = seq + 1
                return self.segment(key, c, 0x14, 0)
            if c is None or c.irs != seq:
                c = self.conns[key] = Conn()
                c.irs = seq
                c.rcv_nxt = seq + 1
                opts = p[20:hl]
                if len(opts) >= 4 and opts[0] == 2:
                    c.mss = min(1440, struct.unpack(">H", opts[2:4])[0])
                self.log["tcp_ports"].append(dport)
            c.wnd = wnd
            return self.segment(key, c, 0x12, c.iss, mss=True)
        if c is None:
            return
        if flags & 0x04:
            del self.conns[key]
            return
        if dport == 17010:
            if not c.ptb_sent and len(data) > 1220:
                c.ptb_sent = True
                self.log["ptb"] = c
                return self.send(icmp6(ROUTER_LL if src[0] == 0xfe else HOST, src, 2, 0, struct.pack(">I", 1280) + whole[:1232]))
            if c.ptb_sent and data:
                c.seg_after_ptb += 1
                if len(whole) > 1280:
                    c.oversize_after_ptb += 1                     # the narrow link eats it
                    return
        c.state = "est"
        c.wnd = wnd
        acked = (ack - c.iss - 1) & 0xffffffff
        if flags & 0x10 and acked <= len(c.out) + 1:
            if c.fin_sent and acked == len(c.out) + 1:
                c.fin_acked = True
                acked = len(c.out)
            if c.una < acked <= len(c.out):
                c.una = acked
                c.sent = max(c.sent, acked)
                c.last_tx = time.time()
        if seq == c.rcv_nxt & 0xffffffff:
            if data:
                c.rcv_nxt += len(data)
                if dport == 17080:
                    c.data += data
                    if b"\r\n\r\n" in c.data and not c.out:
                        c.out += b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        c.peer_fin = True                         # the server closes after the answer
                else:
                    c.out += data
            if flags & 0x01:
                c.rcv_nxt += 1
                c.peer_fin = True
        if data or flags & 0x01:
            self.segment(key, c, 0x10, c.iss + 1 + c.sent + (1 if c.fin_sent else 0))
        self.pump(key, c)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--nic", choices=tuple(v4.NICS), default="virtio-net-pci")
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--memory", default="256")
    ap.add_argument("--out")
    args = ap.parse_args()
    out = Path(args.out) if args.out else BUILD / "kernel64s" / f"net6-run-{args.nic}"
    out.mkdir(parents=True, exist_ok=True)
    image = v4.focused_image(v4.WIN64 / "WIN64.IMG", out / "WIN64.NET6.IMG", keep=("T_HELLO.EXE", "T_NET_IPV6.EXE"), prefixes=("T_NET_IPV6",))
    serial, pcap = out / "serial.log", out / "guest.pcap"
    for f in (serial, pcap):
        f.unlink(missing_ok=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", PORT_SCRIPT))
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(v4.K64S / "boot.elf"), "-initrd", f"{v4.K64S / 'KERNEL64S.BIN'},{image}",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-netdev", f"dgram,id=A,local.type=inet,local.host=127.0.0.1,local.port={PORT_QEMU},"
                      f"remote.type=inet,remote.host=127.0.0.1,remote.port={PORT_SCRIPT}",
           "-device", f"{args.nic},netdev=A,mac={GUEST_MAC.hex(':')}", "-object", f"filter-dump,id=f0,netdev=A,file={pcap}"]
    net = Net(s)
    net.start()
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    timed_out = False
    try:
        proc.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        timed_out = True
    secs = time.time() - t0
    net.stop = True
    net.join(2)
    s.close()
    text = serial.read_text(errors="replace") if serial.exists() else ""
    lg = net.log
    ck = v4.Checks()
    ck.add("guest run finished before the timeout", not timed_out, f"{secs:.1f} s")
    ck.add("Kernel64 finished its self-tests with exit 0", "SHZ-EXIT:0" in text and "0 self-test failure(s)" in text)
    lines = v4.guest_lines(text, "T_NET_IPV6.EXE")
    fails = [l for l in lines if l.startswith("FAIL")]
    m = re.search(r"K64 win64 app: T_NET_IPV6.EXE exit=(-?\d+) faulted=(\d)", text)
    ck.add("guest T_NET_IPV6.EXE exits 0 without a fault, no FAIL line", bool(m) and m.group(1) == "0" and m.group(2) == "0" and not fails,
           f"{sum(l.startswith('PASS') for l in lines)} PASS, {len(fails)} FAIL" + ("; " + "; ".join(fails[:4]) if fails else ""))
    ck.add("the guest ran the scripted-network checks", any("dual.v6.test" in l for l in lines))
    checked, bad = v4.checksums6(v4.read_pcap(pcap))
    ck.add(f"every TCP/UDP/ICMPv6 checksum in {checked} packets from the guest verifies", checked > 50 and not bad, str(bad[:3]))
    ck.add("duplicate address detection probes (from ::) for the link-local and the global address",
           any(t6(a).startswith("fe80::") for a in lg["dad"]) and any(a[:8] == PREFIX[:8] for a in lg["dad"]),
           ", ".join(sorted({t6(a) for a in lg["dad"]})))
    ck.add("router solicitation and MLD reports were sent, all neighbor discovery with hop limit 255",
           lg["rs"] >= 1 and lg["mld_reports"] >= 2 and not lg["bad_hlim_nd"], f"rs {lg['rs']}, mld {lg['mld_reports']}")
    ck.add("three MLD queries in a burst are answered once (one report per address, at most 8)", 1 <= lg["mld_reports_after_query"] <= 8,
           f"{lg['mld_reports_after_query']} report(s) after the queries")
    ck.add("no answer to a solicitation with hop limit 64 or to an echo with a bad checksum",
           not lg["na_to_hostile_ns"] and not lg["echo_reply_to_bad"], f"{lg['na_to_hostile_ns']}, {lg['echo_reply_to_bad']}")
    bad_prefix = [a for a in lg["dad"] if t6(a).startswith("2001:db8:bad")]
    ck.add("no address was configured from a hostile advertisement", not bad_prefix, ", ".join(t6(a) for a in bad_prefix))
    flooded = {a[:8] for a in lg["dad"] if t6(a).startswith("2001:db8:f")}
    ck.add("a flood of 60 advertised prefixes configures at most 6 more addresses", lg["flooded"] and len(flooded) <= 6, f"{len(flooded)}")
    ck.add("fragmented echo requests arrived and were answered", lg["frag_rx"] >= 3 and 3000 in lg["echo"], f"{lg['frag_rx']} fragments")
    c = lg["ptb"]
    ck.add("after Packet Too Big the guest's segments fit 1280 bytes", bool(c) and c.seg_after_ptb > 10 and c.oversize_after_ptb <= 2,
           f"{c.seg_after_ptb} data segments, {c.oversize_after_ptb} oversize" if c else "no PTB sent")
    ck.add("DNS over IPv6 asked for A and AAAA of dual.v6.test", {("dual.v6.test", 1), ("dual.v6.test", 28)} <= set(lg["dns"]), str(sorted(set(lg["dns"]))))
    ck.add("the fallback test really lost packets to the dead IPv6 address", lg["dead_drops"] >= 1, str(lg["dead_drops"]))
    ck.add("the script itself had no error", not lg.get("script_errors"), str(lg.get("script_errors", [])[:3]))
    status = "PASS" if all(r["status"] == "PASS" for r in ck.rows) else "FAIL"
    v4.shzlib.write_json(out / "result.json", {"profile": f"kernel64-standalone + {args.nic} (QEMU) + scripted IPv6 router/host",
                                                "checks": ck.rows, "status": status, "command": cmd, "seconds": round(secs, 1),
                                                "git": v4.shzlib.git_state(), "utc": v4.shzlib.utc_now()})
    print(status)
    if status != "PASS":
        print("\n".join(l for l in text.splitlines() if "T_NET" in l or "K64 net" in l)[-6000:])
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
