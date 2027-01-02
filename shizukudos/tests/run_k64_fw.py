#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest verification of the Kernel64 host firewall (docs/FIREWALL.md) under QEMU (TCG, standalone profile).

The guest program win64/tests/t_net_fw.c listens on TCP 18080 and UDP 18081 and walks the firewall through its phases
(default, a rule for another program, allow rules, a block rule, rules deleted, off, rules added by netsh); in every phase
this script probes it from outside and both sides must agree. Two boots:

  ipv4  SLIRP user networking with hostfwd: ordinary host sockets connect into the guest. The packet capture must show
        that the guest never answered unsolicited traffic (no reset, no ICMP unreachable) and left SYNs unanswered.
  ipv6  the guest NIC is wired to this script (router, host and attacker at once, see run_k64_net6.py): raw SYNs,
        datagrams and echo requests, stray segments and closed ports (all must be silent), a flood of 3000 SYNs and
        3000 datagrams, an answer from another port of a known peer, and unicast answers to a multicast send.

The guest program is started with shz.autorun (its own time limit; the self-test runner allows 60 s per program).
Replies to the guest's own TCP, UDP and DNS traffic are checked in both boots. A third boot with shz.nofirewall is what
run_k64_net.py uses for its raw stack conformance run.

A third set of boots (installed) uses a ShizukuFS system volume: netsh changes survive a reboot; with an account on the
volume an ordinary program may read but not change them; a record with an invalid rule is rejected (on, no rules).

  python3 shizukudos/tests/run_k64_fw.py [--only ipv4|ipv6|installed]
"""
import argparse
import queue
import random
import re
import shutil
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
import run_k64_net6 as v6  # noqa: E402
import run_k64_wlan as wlan  # noqa: E402  (SHZARC01 read/write)

CTL_PORT, TCP_PORT, UDP_PORT = 17100, 18080, 18081
CLOSED_TCP, CLOSED_UDP = 18098, 18099
BLOCKED = ("default", "otherprogram", "blockwins", "deleted", "flood", "after")
OPEN = ("allowed", "off", "netsh", "afterflood")
PHASES4 = ["default", "otherprogram", "allowed", "blockwins", "deleted", "off", "netsh", "after"]
PHASES6 = ["default", "otherprogram", "allowed", "blockwins", "deleted", "off", "netsh", "flood", "afterflood"]


# ---------------------------------------------------------------------------------------------------- IPv4 (hostfwd)
def probe_tcp4(tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(("127.0.0.1", TCP_PORT))              # SLIRP accepts, then connects to the guest
        msg = f"probe {tag}\n".encode()
        s.sendall(msg)
        got = b""
        while len(got) < len(msg):
            d = s.recv(100)
            if not d:
                break
            got += d
        return int(got == msg)
    except OSError:
        return 0
    finally:
        s.close()


def probe_udp4(tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    msg = f"probe {tag}\n".encode()
    try:
        for _ in range(2):
            s.sendto(msg, ("127.0.0.1", UDP_PORT))
            try:
                return int(s.recvfrom(100)[0] == msg)
            except socket.timeout:
                continue
        return 0
    except OSError:
        return 0
    finally:
        s.close()


class Control4(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", CTL_PORT))
        self.s.settimeout(0.3)
        self.stop = False
        self.results = {}

    def run(self):
        while not self.stop:
            try:
                d, a = self.s.recvfrom(200)
            except socket.timeout:
                continue
            except OSError:
                return
            if d == b"HELLO":
                self.s.sendto(b"GO4", a)
            elif d.startswith(b"PHASE "):
                name = d[6:].decode()
                t, u = probe_tcp4(name), probe_udp4(name)
                self.results[name] = (t, u)
                print(f"    probe {name}: tcp={t} udp={u}", flush=True)
                self.s.sendto(f"DONE {name} tcp={t} udp={u} ping=-".encode(), a)


# ---------------------------------------------------------------------------------------------------- IPv6 (scripted)
class Net6(v6.Net):
    """run_k64_net6's router/host, plus probes into the guest and the control port."""

    def __init__(self, sock):
        super().__init__(sock)
        self.answers = {}                                   # probe source port (or "ping") -> queue
        self.results = {}
        self.leaks = []                                     # anything the guest said to unsolicited junk
        self.junk_ports = set()
        self.bcast = None
        self.floods = 0
        self.next_port = 30000

    def upper(self, src, dst, nxt, p, hlim, whole):
        if nxt == 58 and len(p) >= 8:
            if p[0] == 129 and struct.unpack(">H", p[4:6])[0] == 0xF3F3:
                self.answers.setdefault("ping", queue.Queue()).put(p)
                return
            if p[0] == 1 and len(p) >= 8 + 44:              # unreachable quoting one of our packets
                q = p[8:]
                if q[6] in (6, 17) and struct.unpack(">H", q[40:42])[0] in self.junk_ports:
                    self.leaks.append(f"ICMPv6 unreachable code {p[1]}")
                    return
        if nxt == 6 and len(p) >= 20:
            sport, dport, seq, ack, _, flags = struct.unpack(">HHIIBB", p[:14])
            if sport in (TCP_PORT, CLOSED_TCP):
                if dport in self.junk_ports:
                    self.leaks.append(f"TCP flags {flags:#x} from port {sport}")
                elif dport in self.answers:
                    self.answers[dport].put((seq, ack, flags, p[(p[12] >> 4) * 4:]))
                return
        if nxt == 17 and len(p) >= 8:
            sport, dport, ulen = struct.unpack(">HHH", p[:6])
            data = p[8:ulen]
            if sport == UDP_PORT:
                if dport in self.junk_ports:
                    self.leaks.append("UDP reply to a junk datagram")
                elif dport in self.answers:
                    self.answers[dport].put(data)
                return
            if dport == CTL_PORT and dst in (v6.HOST, v6.ALL_NODES):
                return self.control(src, sport, dst, data)
        return super().upper(src, dst, nxt, p, hlim, whole)

    # -- control channel ---------------------------------------------------------------------------------------------
    def udp(self, dst, src, sport, dport, data, dmac=v6.GUEST_MAC):
        self.send(v6.ipv6(src, dst, 17, v6.udp(src, dst, sport, dport, data)), dmac)

    def control(self, guest, port, dst, data):
        if data == b"HELLO":
            self.udp(guest, v6.HOST, CTL_PORT, port, b"GO6")
        elif data == b"BCAST":
            self.bcast = (guest, port)
            self.udp(guest, v6.ROUTER_LL, 4999, port, b"reply")
        elif data == b"LATE" and self.bcast:
            self.udp(self.bcast[0], v6.ROUTER_LL, 4999, self.bcast[1], b"reply")
            self.udp(guest, v6.HOST, CTL_PORT, port, b"SENT")
        elif data == b"STRANGER":
            self.udp(guest, v6.HOST, 4444, port, b"intruder")
            threading.Timer(0.3, self.udp, (guest, v6.HOST, CTL_PORT, port, b"SENT")).start()
        elif data.startswith(b"PHASE "):
            threading.Thread(target=self.phase, args=(data[6:].decode(), guest, port), daemon=True).start()

    # -- probes ------------------------------------------------------------------------------------------------------
    def port(self, junk=False):
        self.next_port += 1
        if junk:
            self.junk_ports.add(self.next_port)
        else:
            self.answers[self.next_port] = queue.Queue()
        return self.next_port

    def segment_to(self, guest, sport, dport, seq, ack, flags, data=b"", mss=False, src=v6.HOST):
        opts = struct.pack(">BBH", 2, 4, 1440) if mss else b""
        t = struct.pack(">HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, (5 + len(opts) // 4) << 4, flags,
                        65535, 0, 0) + opts + data
        t = t[:16] + struct.pack(">H", v6.csum(src, guest, 6, t)) + t[18:]
        self.send(v6.ipv6(src, guest, 6, t))

    def probe_tcp(self, guest, tag):
        sport, isn = self.port(), random.getrandbits(32)
        q, msg = self.answers[sport], f"probe {tag}\n".encode()
        synack = None
        for _ in range(2):
            self.segment_to(guest, sport, TCP_PORT, isn, 0, 0x02, mss=True)
            try:
                synack = q.get(timeout=1.5)
                break
            except queue.Empty:
                pass
        if not synack or synack[2] & 0x12 != 0x12:
            return 0
        gisn = synack[0]
        self.segment_to(guest, sport, TCP_PORT, isn + 1, gisn + 1, 0x18, msg)
        got, end = b"", time.time() + 4
        while got != msg and time.time() < end:
            try:
                got += q.get(timeout=0.5)[3]
            except queue.Empty:
                self.segment_to(guest, sport, TCP_PORT, isn + 1, gisn + 1, 0x18, msg)
        self.segment_to(guest, sport, TCP_PORT, isn + 1 + len(msg), 0, 0x04)
        return int(got.startswith(msg))

    def probe_udp(self, guest, tag):
        sport, msg = self.port(), f"probe {tag}\n".encode()
        for _ in range(2):
            self.udp(guest, v6.HOST, sport, UDP_PORT, msg)
            try:
                return int(self.answers[sport].get(timeout=1.5) == msg)
            except queue.Empty:
                pass
        return 0

    def probe_ping(self, guest):
        q = self.answers.setdefault("ping", queue.Queue())
        while not q.empty():
            q.get()
        self.send(v6.icmp6(v6.HOST, guest, 128, 0, struct.pack(">HH", 0xF3F3, 1) + b"firewall-ping"))
        try:
            q.get(timeout=2)
            return 1
        except queue.Empty:
            return 0

    def junk(self, guest):
        """Traffic nothing asked for, to open and closed ports: a blocked phase must not draw a single packet."""
        self.segment_to(guest, self.port(True), CLOSED_TCP, 1, 0, 0x02)
        self.segment_to(guest, self.port(True), TCP_PORT, 1, 99, 0x10)          # stray ACK
        self.segment_to(guest, self.port(True), CLOSED_TCP, 1, 99, 0x10)
        self.segment_to(guest, self.port(True), TCP_PORT, 1, 99, 0x11)          # stray FIN
        self.udp(guest, v6.HOST, self.port(True), CLOSED_UDP, b"closed")

    def flood(self, guest):
        for i in range(3000):
            src = v6.PREFIX[:8] + struct.pack(">II", 0x66, i + 1)
            sport = 1024 + i
            self.segment_to(guest, sport, TCP_PORT if i & 1 else CLOSED_TCP, i, 0, 0x02, src=src)
            self.udp(guest, src, sport, UDP_PORT if i & 1 else CLOSED_UDP, b"flood")
            if i % 40 == 39:
                time.sleep(0.02)
        self.floods += 1
        time.sleep(1.0)

    def phase(self, name, guest, port):
        try:
            if name == "flood":
                self.flood(guest)
            t, u, p = self.probe_tcp(guest, name), self.probe_udp(guest, name), self.probe_ping(guest)
            if name in BLOCKED:
                self.junk(guest)
                time.sleep(1.0)
            self.results[name] = (t, u, p)
            print(f"    probe {name}: tcp={t} udp={u} ping={p}", flush=True)
            self.udp(guest, v6.HOST, CTL_PORT, port, f"DONE {name} tcp={t} udp={u} ping={p}".encode())
        except Exception as e:                                  # a bug here must show up as a failed check
            self.log.setdefault("script_errors", []).append(repr(e))


# ---------------------------------------------------------------------------------------------- installed volume
def volume(out, name, accounts, record=None):
    """A ShizukuFS system volume (SHZ\\SETUP), with one administrator account or none, and optionally a saved record."""
    where = out / name
    shutil.rmtree(where, ignore_errors=True)
    where.mkdir(parents=True)
    disk = wlan.make_volume(where)                       # has the account realm
    tree = where / "volume"
    if not accounts:
        shutil.rmtree(tree / "SHZ" / "ACCOUNTS")
    if record is not None:
        (tree / "SHZ" / "FIREWALL").mkdir(mode=0o700)
        (tree / "SHZ" / "FIREWALL" / "rules").write_bytes(record)
        (tree / "SHZ" / "FIREWALL" / "rules").chmod(0o600)
    disk.unlink()
    v4.shzlib.run(["mkfs.ext4", "-q", "-F", "-L", "SHZSYS", "-d", str(tree), str(disk), "64M"], capture=True)
    return disk


def netsh_boot(args, out, name, disk, commands):
    """One boot of the installed system running `netsh -f` with these commands. -> (serial text, netsh's lines)."""
    where = out / name
    where.mkdir(parents=True, exist_ok=True)
    keep = {"\\SHZ\\TESTS\\T_HELLO.EXE"}
    files = [(n, d) for n, d in wlan.read_archive(v4.WIN64 / "WIN64.IMG")
             if not n.upper().startswith("\\SHZ\\TESTS\\") or n.upper() in keep]
    files.append(("\\SHZ\\TESTS\\FW.TXT", ("\r\n".join(commands) + "\r\n").encode()))
    files.append(("\\SHZ\\TESTS\\FW.RUN", b"image=C:\\SHZ\\SYS64\\NETSH.EXE\ncmdline=netsh -f C:\\SHZ\\TESTS\\FW.TXT\ntimeout=120\n"))
    image, serial = where / "WIN64.FW.IMG", where / "serial.log"
    wlan.write_archive(image, files)
    serial.unlink(missing_ok=True)
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(v4.K64S / "boot.elf"), "-initrd", f"{v4.K64S / 'KERNEL64S.BIN'},{image}",
           "-append", "shz.noapps shz.autorun=C:\\SHZ\\TESTS\\FW.RUN", "-serial", f"file:{serial}",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot", "-device", "ahci,id=ahci0",
           "-drive", f"if=none,id=d0,file={disk},format=raw", "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    text, _, _ = run(args, cmd, serial)
    lines = re.findall(r"\[win64 netsh(?:\.exe)? pid \d+\] (.*)", text, re.IGNORECASE)
    for line in lines:
        print("    netsh:", line)
    return text, lines


def debugfs(disk, command):
    return subprocess.run(["debugfs", "-R", command, str(disk)], capture_output=True).stdout


def exited(text, code):
    return f"K64 autorun: result exited exit={code} " in text


def run_installed(args, ck, out):
    show = ["advfirewall show allprofiles state", "advfirewall firewall show rule name=all"]
    added = ("advfirewall firewall add rule name=persist dir=in action=allow protocol=TCP localport=8080,9000-9001 "
             "program=C:\\SHZ\\x.exe")
    disk = volume(out, "noaccounts", accounts=False)
    text, lines = netsh_boot(args, out, "save", disk, ["advfirewall show allprofiles state", added,
                                                       "advfirewall set allprofiles state off"])
    ck.add("[installed] first boot: netsh adds a rule and turns the firewall off", exited(text, 0) and "State                                 ON" in "\n".join(lines))
    blob = debugfs(disk, "cat /SHZ/FIREWALL/rules")
    ck.add("[installed] the record is on the volume, directory 0700 and file 0600",
           blob.startswith(b"SZREC001") and b"SZFW" in blob and b"persist" in blob
           and b"Mode:  0700" in debugfs(disk, "stat /SHZ/FIREWALL")
           and b"Mode:  0600" in debugfs(disk, "stat /SHZ/FIREWALL/rules"), f"{len(blob)} bytes")
    text, lines = netsh_boot(args, out, "reload", disk, show + ["advfirewall set allprofiles state on"])
    joined = "\n".join(lines)
    ck.add("[installed] after a reboot the state (off) and the rule are back",
           exited(text, 0) and "K64 fw: loaded from" in text and "State                                 OFF" in joined
           and "persist" in joined and "8080,9000-9001" in joined and "C:\\SHZ\\x.exe" in joined)
    record = debugfs(disk, "cat /SHZ/FIREWALL/rules")[32:]       # the payload behind the sfs_record header

    def wrap(payload):
        head = struct.pack("<8sIIQI", b"SZREC001", 1, len(payload), 9, wlan.crc32c(payload))
        return head + struct.pack("<I", wlan.crc32c(head)) + payload

    disk = volume(out, "accounts", accounts=True, record=wrap(record))
    text, lines = netsh_boot(args, out, "ordinary", disk, show + ["advfirewall set allprofiles state off"])
    joined = "\n".join(lines)
    ck.add("[installed] with accounts, an ordinary program reads the rules (saved state on)",
           "accounts=1" in text and "State                                 ON" in joined and "persist" in joined)
    ck.add("[installed] ... and is refused when it tries to change them",
           exited(text, 1) and "requires elevation" in joined)
    ck.add("[installed] the refused change left the record alone",
           debugfs(disk, "cat /SHZ/FIREWALL/rules") == wrap(record))
    bad = bytearray(record)
    bad[24 + 4] = 7                                             # first rule: an action that does not exist
    disk = volume(out, "corrupt", accounts=False, record=wrap(bytes(bad)))
    text, lines = netsh_boot(args, out, "corrupt", disk, show)
    joined = "\n".join(lines)
    ck.add("[installed] a record with an invalid rule (valid checksums) is not trusted: firewall on, no rules",
           "saved settings unreadable or invalid" in text and "State                                 ON" in joined
           and "No rules match" in joined and "persist" not in joined)


# ---------------------------------------------------------------------------------------------------------- QEMU
def boot(args, out, netdev):
    out.mkdir(parents=True, exist_ok=True)
    keep = {"\\SHZ\\TESTS\\T_HELLO.EXE", "\\SHZ\\TESTS\\T_NET_FW.EXE"}
    files = [(n, d) for n, d in wlan.read_archive(v4.WIN64 / "WIN64.IMG")
             if not n.upper().startswith("\\SHZ\\TESTS\\") or n.upper() in keep]
    if not any(n.upper() == "\\SHZ\\TESTS\\T_NET_FW.EXE" for n, _ in files):
        raise SystemExit("T_NET_FW.EXE is not in WIN64.IMG: rebuild with shizukudos/win64/build.py")
    control = f"image=C:\\SHZ\\TESTS\\T_NET_FW.EXE\ntimeout={args.timeout - 90}\n"
    files.append(("\\SHZ\\TESTS\\FW.RUN", control.encode()))
    image = out / "WIN64.FW.IMG"
    wlan.write_archive(image, files)
    serial, pcap = out / "serial.log", out / "guest.pcap"
    for f in (serial, pcap):
        f.unlink(missing_ok=True)
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(v4.K64S / "boot.elf"), "-initrd", f"{v4.K64S / 'KERNEL64S.BIN'},{image}",
           "-append", "shz.noapps shz.autorun=C:\\SHZ\\TESTS\\FW.RUN", "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-netdev", netdev, "-device", f"{args.nic},netdev=u0,mac={v4.GUEST_MAC.hex(':')}",
           "-object", f"filter-dump,id=f0,netdev=u0,file={pcap}"]
    return cmd, serial, pcap


def run(args, cmd, serial):
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    timed_out = False
    try:
        proc.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        timed_out = True
    return serial.read_text(errors="replace") if serial.exists() else "", timed_out, time.time() - t0


def guest_checks(ck, mode, text, timed_out, secs, phases, results):
    ck.add(f"[{mode}] guest run finished before the timeout", not timed_out, f"{secs:.1f} s")
    ck.add(f"[{mode}] Kernel64 finished its self-tests with exit 0", "SHZ-EXIT:0" in text and "0 self-test failure(s)" in text)
    lines = v4.guest_lines(text, "T_NET_FW.EXE")
    fails = [l for l in lines if l.startswith("FAIL")]
    ck.add(f"[{mode}] guest T_NET_FW.EXE exits 0 without a fault, no FAIL line",
           "K64 autorun: result exited exit=0 " in text and not fails,
           f"{sum(l.startswith('PASS') for l in lines)} PASS, {len(fails)} FAIL" + ("; " + "; ".join(fails[:6]) if fails else ""))
    ck.add(f"[{mode}] the guest took the wire part", f"FWMODE {mode}" in lines)
    want = {n: (int(n in OPEN),) * 2 for n in phases}
    got = {n: r[:2] for n, r in results.items()}
    ck.add(f"[{mode}] the host's probes: {len(results)} phases, open exactly in {[n for n in phases if n in OPEN]}",
           got == want, str(got))


def run_ipv4(args, ck, out):
    netdev = (f"user,id=u0,net=10.0.2.0/24,host=10.0.2.2,dhcpstart=10.0.2.15,dns=10.0.2.3,"
              f"hostfwd=tcp:127.0.0.1:{TCP_PORT}-10.0.2.15:{TCP_PORT},hostfwd=udp:127.0.0.1:{UDP_PORT}-10.0.2.15:{UDP_PORT}")
    cmd, serial, pcap = boot(args, out, netdev)
    servers, ctl = v4.Servers("direct"), Control4()
    servers.start()
    ctl.start()
    try:
        text, timed_out, secs = run(args, cmd, serial)
    finally:
        ctl.stop = True
        ctl.join(1)
        ctl.s.close()
        servers.close()
    guest_checks(ck, "ipv4", text, timed_out, secs, PHASES4, ctl.results)
    tcp = v4.Cap(pcap).tcp()
    syns = {(t["sport"], t["seq"]) for t in tcp if not t["out"] and t["dport"] == TCP_PORT and t["flags"] & 0x12 == 2}
    answered = {(t["dport"], t["ack"] - 1) for t in tcp if t["out"] and t["sport"] == TCP_PORT and t["flags"] & 0x12 == 0x12}
    ck.add(f"[ipv4] on the wire: {len(syns)} connection attempts reached the guest, {len(syns & answered)} were answered",
           len(syns & answered) >= 3 and len(syns - answered) >= 4)
    rst = [t for t in tcp if t["out"] and t["sport"] == TCP_PORT and t["flags"] & 4]
    unreach = [p for p in v4.Cap(pcap).guest_ip() if p["proto"] == 1 and p["l4"][0] == 3]
    ck.add("[ipv4] the guest sent no reset from the filtered port and no ICMP unreachable",
           not rst and not unreach, f"{len(rst)} RST, {len(unreach)} unreachable")
    return cmd


def run_ipv6(args, ck, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", v6.PORT_SCRIPT))
    netdev = (f"dgram,id=u0,local.type=inet,local.host=127.0.0.1,local.port={v6.PORT_QEMU},"
              f"remote.type=inet,remote.host=127.0.0.1,remote.port={v6.PORT_SCRIPT}")
    cmd, serial, _ = boot(args, out, netdev)
    net = Net6(s)
    net.start()
    try:
        text, timed_out, secs = run(args, cmd, serial)
    finally:
        net.stop = True
        net.join(2)
        s.close()
    guest_checks(ck, "ipv6", text, timed_out, secs, PHASES6, net.results)
    pings = {n: r[2] for n, r in net.results.items()}
    ck.add("[ipv6] ping is answered only with the firewall off or an ICMPv6 rule",
           pings == {n: int(n in ("off", "netsh")) for n in PHASES6}, str(pings))
    ck.add(f"[ipv6] junk to open and closed ports ({len(net.junk_ports)} packets in blocked phases) drew no reset, "
           "no unreachable and no data", len(net.junk_ports) >= 25 and not net.leaks, str(net.leaks[:5]))
    drops = re.findall(r"FWPHASE flood tcp_drop=(\d+) udp_drop=(\d+)", text)
    ck.add("[ipv6] a flood of 3000 SYNs and 3000 datagrams was dropped and the guest still got its own replies afterwards",
           net.floods == 1 and bool(drops) and int(drops[0][0]) > 1000 and int(drops[0][1]) > 1000, f"counted {drops}")
    ck.add("[ipv6] the script itself had no error", not net.log.get("script_errors"), str(net.log.get("script_errors", [])[:3]))
    return cmd


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--nic", choices=tuple(v4.NICS), default="virtio-net-pci")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--memory", default="256")
    ap.add_argument("--only", choices=("ipv4", "ipv6", "installed"))
    ap.add_argument("--out")
    args = ap.parse_args()
    out = Path(args.out) if args.out else v4.BUILD / "kernel64s" / "fw-run"
    ck = v4.Checks()
    cmds = {}
    for mode, fn in (("ipv4", run_ipv4), ("ipv6", run_ipv6)):
        if args.only and args.only != mode:
            continue
        print(f"== {mode}", flush=True)
        cmds[mode] = fn(args, ck, out / mode)
    if args.only in (None, "installed"):
        print("== installed", flush=True)
        run_installed(args, ck, out / "installed")
    status = "PASS" if all(r["status"] == "PASS" for r in ck.rows) else "FAIL"
    v4.shzlib.write_json(out / "result.json", {"profile": f"kernel64-standalone + {args.nic} (QEMU)", "checks": ck.rows,
                                               "status": status, "commands": cmds, "git": v4.shzlib.git_state(),
                                               "utc": v4.shzlib.utc_now()})
    print(status)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
