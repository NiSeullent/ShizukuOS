#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wi-Fi path of Kernel64 under QEMU: the test radio (boot flag shz.wlansim) against the host access point simulator.

  python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py --no-wineport
  python3 shizukudos/tests/run_k64_wlan.py                 # T_WLAN.EXE: scan, open join, DHCP, ping, static-key CCMP
  python3 shizukudos/tests/run_k64_wlan.py --wired         # the same with a wired NIC present: interface switching

For the WLAN service (WPA2/WPA3 end to end), run another program from the image instead of the test suite:
  python3 shizukudos/tests/run_k64_wlan.py --image 'C:\\SHZ\\SYS64\\SOMETHING.EXE' --cmdline 'SOMETHING.EXE args' \
      [--add \\SHZ\\TESTS\\WLAN.PROFILE=host/file] [--expect-handshake shz-wpa2] [--expect-handshake shz-wpa3]
The simulator's networks and passwords are listed in wlan_ap_sim.py.
"""
import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
sys.path.insert(0, str(HERE))
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402
import qemu  # noqa: E402
import wlan_ap_sim  # noqa: E402

K64S = BUILD / "kernel64s"
WIN64 = BUILD / "win64"
RADIO_MAC = "52:54:00:77:00:02"


def read_archive(path):
    raw = path.read_bytes()
    if raw[:8] != b"SHZARC01":
        raise SystemExit(f"{path} is not a SHZARC01 archive")
    files = []
    for i in range(struct.unpack_from("<I", raw, 8)[0]):
        name, off, size = struct.unpack_from("<120sQQ", raw, 16 + 136 * i)
        files.append((name.rstrip(b"\0").decode("ascii"), raw[off:off + size]))
    return files


def write_archive(path, files):
    header = 16 + 136 * len(files)
    entries, blob = bytearray(), bytearray()
    for name, data in files:
        while (header + len(blob)) % 16:
            blob.append(0)
        entries += name.encode("ascii").ljust(120, b"\0") + struct.pack("<QQ", header + len(blob), len(data))
        blob += data
    path.write_bytes(b"SHZARC01" + struct.pack("<II", len(files), 0) + entries + blob)


def make_image(args, out):
    """The test suite directory holds only T_HELLO.EXE and T_WLAN.EXE, so the boot takes seconds, not minutes."""
    keep = {"\\SHZ\\TESTS\\T_HELLO.EXE"} | (set() if args.image else {"\\SHZ\\TESTS\\T_WLAN.EXE"})
    files = [(n, d) for n, d in read_archive(WIN64 / "WIN64.IMG")
             if not n.upper().startswith("\\SHZ\\TESTS\\") or n.upper() in keep]
    if args.image:
        control = f"image={args.image}\ncmdline={args.cmdline or args.image}\ntimeout={args.timeout - 60}\n"
        files.append(("\\SHZ\\TESTS\\WLAN.RUN", control.encode()))
        for spec in args.add:
            dest, src = spec.split("=", 1)
            files.append((dest, Path(src).read_bytes()))
    elif not any(n.upper() == "\\SHZ\\TESTS\\T_WLAN.EXE" for n, _ in files):
        raise SystemExit("T_WLAN.EXE is not in WIN64.IMG: rebuild with shizukudos/win64/build.py")
    image = out / "WIN64.WLAN.IMG"
    write_archive(image, files)
    return image


def free_udp_ports(n):
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--memory", default="256")
    ap.add_argument("--nic", default="virtio-net-pci", help="QEMU device that carries the test radio")
    ap.add_argument("--wired", action="store_true", help="add an e1000 on QEMU user networking as the wired interface")
    ap.add_argument("--anti-clogging", action="store_true")
    ap.add_argument("--image", help="guest program to autorun instead of T_WLAN.EXE")
    ap.add_argument("--cmdline")
    ap.add_argument("--add", action="append", default=[], metavar="GUESTPATH=HOSTFILE")
    ap.add_argument("--expect-handshake", action="append", default=[], metavar="SSID")
    ap.add_argument("--append", default="", help="extra kernel command line words")
    ap.add_argument("--out")
    args = ap.parse_args()
    for f in (K64S / "boot.elf", K64S / "KERNEL64S.BIN", WIN64 / "WIN64.IMG"):
        if not f.exists():
            raise SystemExit(f"missing {f}: run shizukudos/kbuild.py and shizukudos/win64/build.py first")
    out = Path(args.out) if args.out else BUILD / "kernel64s" / ("wlan-run-wired" if args.wired else "wlan-run")
    out.mkdir(parents=True, exist_ok=True)
    image = make_image(args, out)
    serial, pcap = out / "serial.log", out / "radio.pcap"
    serial.unlink(missing_ok=True)
    sim_port, qemu_port = free_udp_ports(2)
    qmp_path = Path(tempfile.gettempdir()) / f"shz-wlan-qmp-{os.getpid()}.sock"
    driver = "net_virtio" if args.nic.startswith("virtio") else "net_e1000" if args.nic.startswith("e1000") else "net_rtl8139"
    append = "shz.wlansim" + (f"={driver}" if args.wired else "")
    if args.image:
        append += " shz.autorun=C:\\SHZ\\TESTS\\WLAN.RUN"
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(K64S / "boot.elf"), "-initrd", f"{K64S / 'KERNEL64S.BIN'},{image}", "-append", f"{append} {args.append}".strip(),
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot"]
    if args.wired:
        if driver == "net_e1000":
            raise SystemExit("--wired uses an e1000 as the wired interface: carry the radio on another device")
        cmd += ["-netdev", "user,id=lan,net=10.0.2.0/24", "-device", "e1000,id=wired,netdev=lan,mac=52:54:00:12:34:56",
                "-qmp", f"unix:{qmp_path},server=on,wait=off"]
    cmd += ["-netdev", f"dgram,id=air,local.type=inet,local.host=127.0.0.1,local.port={qemu_port},"
                       f"remote.type=inet,remote.host=127.0.0.1,remote.port={sim_port}",
            "-device", f"{args.nic},netdev=air,mac={RADIO_MAC}", "-object", f"filter-dump,id=fa,netdev=air,file={pcap}"]

    sim_log = (out / "sim.log").open("w")
    sim = wlan_ap_sim.Sim(sim_port, qemu_port, log=sim_log)
    for a in sim.aps:
        a.anti_clogging = args.anti_clogging
    sim.start()
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    timed_out = False
    marks = [("MARK wired-down", False), ("MARK wired-up", True)] if args.wired else []
    mon = None
    try:
        while proc.poll() is None:
            if time.time() - t0 > args.timeout:
                timed_out = True
                proc.kill()
                break
            if marks and serial.exists() and marks[0][0] in serial.read_text(errors="replace"):
                _, up = marks.pop(0)
                mon = mon or qemu.QMP(qmp_path)
                mon.command("set_link", name="wired", up=up)        # the cable of the wired controller
                sim.note("wired_link", "up" if up else "down")
            time.sleep(0.2)
        output, _ = proc.communicate()
    finally:
        if proc.poll() is None:
            proc.kill()
    seconds = time.time() - t0
    sim.close()
    sim_log.close()
    text = serial.read_text(errors="replace") if serial.exists() else ""

    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail}".rstrip())

    check("QEMU finished by itself", not timed_out, f"{seconds:.0f} s, rc {proc.returncode}" + (output or b"").decode(errors="replace")[-300:])
    check("the test radio probed", "K64 wlan: wlansim radio" in text)
    check("no kernel panic or CPU exception", "PANIC" not in text and "KASSERT" not in text)
    if args.image:
        check("autorun program exited 0", "K64 autorun: result exited exit=0 " in text)
        for ssid in args.expect_handshake:
            check(f"4-way handshake completed on {ssid}", sim.has("handshake", ssid))
    else:
        lines = [l.split("] ", 1)[1] for l in text.splitlines() if l.startswith("[win64 T_WLAN") and "] " in l]
        for line in lines:
            print("    guest:", line)
        check("T_WLAN.EXE ran to PASS", "T_WLAN PASS (0 failure(s))" in lines and not any(l.startswith("FAIL") for l in lines))
        if args.wired:
            check("both cable events were played", not marks)
            check("the stack moved to the radio and back",
                  text.find("now on the wireless interface") < text.find("now on the wired interface") > 0)
            check("DHCP over the radio", sim.has("dhcp_ack", "shz-open"))
        else:
            check("open association seen by the simulator", sim.has("associated", "shz-open"))
            check("CCMP association seen by the simulator", sim.has("associated", "shz-static"))
            check("DHCP acknowledged on both networks", sim.has("dhcp_ack", "shz-open") and sim.has("dhcp_ack", "shz-static"))
            check("the simulator decrypted the station's CCMP frames",
                  sim.counters.get("ccmp_rx", 0) >= 5 and not sim.has("decrypt_failed"), f"{sim.counters.get('ccmp_rx', 0)} frames")
            check("no plaintext or replayed frame from the station",
                  not sim.has("plaintext_from_station") and not sim.has("station_replay"))
            replies = sorted(sim.echo_replies)
            check("hostile frames ignored, control pings answered once on both networks", replies == [100, 100, 200, 200],
                  f"echo replies {replies}")
    status = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    shzlib.write_json(out / "result.json", {"profile": f"kernel64-standalone, test radio on {args.nic} (QEMU TCG)", "status": status,
                                            "checks": checks, "command": cmd, "seconds": round(seconds, 1),
                                            "sim_events": sim.events[-200:], "sim_counters": sim.counters,
                                            "utc": shzlib.utc_now(), "git": shzlib.git_state()})
    if status != "PASS":
        print("---- serial tail ----")
        print(text[-3000:])
    print(status)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
