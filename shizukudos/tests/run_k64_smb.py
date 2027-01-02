#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SMB client interoperability inside standalone Kernel64: T_SMB.EXE (shzsmb.dll, net.exe, mpr.dll) against a Samba server
that this script starts as its own process on 127.0.0.1. The guest network is QEMU user networking with restrict=on; the
only way out is a forward from 10.0.2.100:4450 to that server. Needs smbd and smbpasswd (Samba) and root or a user that
may run smbd on a high port.

    python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py
    python3 shizukudos/tests/run_k64_smb.py --out build/verify/smb --accel tcg
"""
import argparse
import getpass
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import qemu    # noqa: E402
import shzlib  # noqa: E402

PORT, USER, PASSWORD = 4450, "smbtest", "Passw0rd-Test"    # a throwaway account of the private test server


def samba(root):
    """-> the running smbd (its own process group) serving share, public (guest), secret (encryption required), hidden$."""
    for d in ("private", "lock", "state", "cache", "pid", "ncalrpc", "log", "share", "public", "secret", "hidden"):
        (root / d).mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o755)
    me = getpass.getuser()
    conf = root / "smb.conf"
    share = lambda name, path, extra: f"[{name}]\n  path = {root / path}\n  read only = no\n  force user = {me}\n{extra}"
    conf.write_text(
        "[global]\n  workgroup = WORKGROUP\n  netbios name = SHZTEST\n  server role = standalone server\n"
        f"  smb ports = {PORT}\n  interfaces = lo\n  bind interfaces only = yes\n"
        + "".join(f"  {k} = {root / d}\n" for k, d in (("private dir", "private"), ("lock directory", "lock"), ("state directory", "state"),
                                                    ("cache directory", "cache"), ("pid directory", "pid"), ("ncalrpc dir", "ncalrpc")))
        + f"  log file = {root}/log/smbd.log\n  log level = 1\n  passdb backend = tdbsam\n  username map = {root}/users.map\n"
        "  map to guest = Bad User\n  server min protocol = SMB2_10\n  load printers = no\n  disable spoolss = yes\n"
        + share("share", "share", f"  valid users = {me}\n") + share("public", "public", "  guest ok = yes\n")
        + share("secret", "secret", f"  valid users = {me}\n  server smb encrypt = required\n")
        + share("hidden$", "hidden", ""))
    (root / "users.map").write_text(f"!{me} = {USER}\n")
    subprocess.run(["smbpasswd", "-c", str(conf), "-s", "-a", me], input=f"{PASSWORD}\n{PASSWORD}\n", text=True, check=True,
                   stdout=subprocess.DEVNULL)
    (root / "share" / "hello.txt").write_text("hello from samba\n")
    (root / "public" / "readme.txt").write_text("public file\n")
    (root / "secret" / "s.txt").write_text("sealed\n")
    proc = subprocess.Popen(["smbd", "-F", "--no-process-group", "-s", str(conf)], cwd=root, start_new_session=True,
                            stdout=open(root / "log" / "smbd.out", "wb"), stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            return proc
        except OSError:
            if proc.poll() is not None:
                break
            time.sleep(0.1)
    stop(proc)
    raise SystemExit(f"smbd did not listen on {PORT}; see {root}/log")


def stop(proc, conf=None):
    """Ends the server this script started: its whole process group, and helpers (samba-dcerpcd) that left the group but were
    started with this run's private configuration file."""
    if conf:
        for entry in Path("/proc").iterdir():
            try:
                if entry.name.isdigit() and str(conf).encode() in (entry / "cmdline").read_bytes():
                    os.kill(int(entry.name), signal.SIGTERM)
            except OSError:
                pass
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=shzlib.BUILD / "win64")
    ap.add_argument("--kernel", type=Path, default=shzlib.BUILD / "kernel64s")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--nic", default="e1000")
    ap.add_argument("--accel", choices=("kvm", "tcg"), default="tcg")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--guest-timeout", type=int, default=700)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if not shutil.which("smbd") or not shutil.which("nc"):
        raise SystemExit("smbd and nc are needed")

    raw = (args.runtime / "WIN64.IMG").read_bytes()
    if raw[:8] != b"SHZARC01":
        raise SystemExit("invalid runtime")
    entries = {}
    for i in range(struct.unpack_from("<I", raw, 8)[0]):
        name, off, size = struct.unpack_from("<120sQQ", raw, 16 + i * 136)
        entries[name.split(b"\0", 1)[0].decode("ascii")] = raw[off:off + size]
    for needed in ("\\SHZ\\TESTS\\T_SMB.EXE", "\\SHZ\\SYS64\\NET.EXE", "\\SHZ\\SYS64\\SHZSMB.DLL"):
        if needed.upper() not in (k.upper() for k in entries):
            raise SystemExit(f"{needed} is not in the runtime image")
    entries["\\SHZ\\CONTRACT.TXT"] = (f"image=C:\\SHZ\\TESTS\\T_SMB.EXE\r\ncmdline=T_SMB.EXE 10.0.2.100@{PORT} {USER} {PASSWORD}\r\n"
                                     f"cwd=C:\\SHZ\\TESTS\r\ntimeout={args.guest_timeout}\r\n").encode()
    spec = importlib.util.spec_from_file_location("smb_builder", HERE.parent / "win64" / "build.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    archive = args.out / "SMB.IMG"
    archive.write_bytes(builder.pack_archive(sorted(entries.items())))

    root = Path(tempfile.mkdtemp(prefix="shzsmb-samba-"))
    server = samba(root)
    serial = args.out / "serial.log"
    serial.unlink(missing_ok=True)
    pcap = args.out / "net.pcap"
    cmd = [qemu.DEFAULT_QEMU, "-machine", "pc", "-accel", args.accel, "-cpu", "max", "-m", "3072", "-nodefaults",
           "-display", "none", "-vga", "std", "-kernel", str(args.kernel / "boot.elf"),
           "-initrd", f"{args.kernel / 'KERNEL64S.BIN'},{archive}",
           "-append", "shz.noapps shz.autorun=C:\\SHZ\\CONTRACT.TXT",
           "-netdev", f"user,id=n0,restrict=on,guestfwd=tcp:10.0.2.100:{PORT}-cmd:nc 127.0.0.1 {PORT}",
           "-device", f"{args.nic},netdev=n0", "-object", f"filter-dump,id=d0,netdev=n0,file={pcap}",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot"]
    start = time.monotonic()
    timed_out = False
    try:
        try:
            subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        upload = root / "share" / "guest_upload.bin"
        expected = hashlib.sha256(bytes((i * 7 + (i >> 9)) & 255 for i in range(3 * 1024 * 1024 + 77))).hexdigest()
        host_side = {
            "guest upload byte-identical on the server": upload.is_file() and hashlib.sha256(upload.read_bytes()).hexdigest() == expected,
            "net copy result on the server": (root / "share" / "from-net.txt").is_file()
                                             and (root / "share" / "from-net.txt").read_text() == "hello from samba\n",
            "directories removed again": not (root / "share" / "guestdir").exists() and not (root / "share" / "netdir").exists(),
        }
    finally:
        stop(server, root / "smb.conf")
    text = serial.read_text(errors="replace") if serial.exists() else ""
    wire = pcap.read_bytes() if pcap.exists() else b""
    host_side["password never on the wire"] = bool(wire) and PASSWORD.encode() not in wire and PASSWORD.encode("utf-16le") not in wire
    match = re.search(r"K64 autorun: result (\S+) exit=([0-9a-f]+) faulted=(\d)", text)
    checks = re.findall(r"^(?:.*\] )?PASS: .*$", text, re.M)
    failures = re.findall(r"^(?:.*\] )?FAIL: .*$", text, re.M)
    failures += [k for k, v in host_side.items() if not v]
    summary = re.search(r"SHZ-SMB-CHECKS (\d+) checked (\d+) failed", text)
    ok = bool(not timed_out and match and match[1] == "exited" and int(match[2], 16) == 0 and match[3] == "0"
              and summary and int(summary[1]) > 0 and summary[2] == "0" and not failures)
    proof = {"status": "PASS" if ok else "FAIL", "evidence_level": "GUEST_RUN standalone Kernel64 against Samba on the host",
             "guest_checks": int(summary[1]) if summary else len(checks), "failures": failures, "host_checks": host_side,
             "server": subprocess.run(["smbd", "-V"], capture_output=True, text=True).stdout.strip(), "nic": args.nic,
             "accel": args.accel, "seconds": round(time.monotonic() - start, 1), "timed_out": timed_out, "command": cmd}
    shzlib.write_json(args.out / "result.json", proof)
    shutil.rmtree(root, ignore_errors=True)
    print(json.dumps({k: proof[k] for k in ("status", "guest_checks", "failures", "seconds", "timed_out")}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
