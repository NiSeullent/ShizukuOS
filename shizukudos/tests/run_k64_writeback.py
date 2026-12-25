#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Do files on ShizukuFS survive power loss and power off? Standalone Kernel64 under QEMU, disk checked on the host.

A guest program writes a new directory and a 1 MiB file to E: and never flushes it.
  cut      the host kills QEMU 12 s later (power cut): periodic writeback must have put it on the disk
  off      the guest calls ExitWindowsEx(EWX_POWEROFF): QEMU must exit by ACPI S5 with the volume left clean
  restart  the same with EWX_REBOOT: the machine must reset (QEMU runs with -no-reboot)
Needs the built kernels and WIN64 runtime (kbuild.py, win64/build.py). Evidence: GUEST_RUN (QEMU TCG).
"""
import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import qemu  # noqa: E402
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402
import run_k64_sfs as sfs  # noqa: E402

K64S, WIN64, OUT = BUILD / "kernel64s", BUILD / "win64", BUILD / "tests-writeback"
MIB = 1 << 20
EXT_MIB = 64
CONTENT = b"".join(bytes((i * 7 + n) & 0xff for i in range(65536)) for n in range(16))


def build_probe():
    spec = importlib.util.spec_from_file_location("win64build", HERE.parent / "win64" / "build.py")
    w = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    exe = OUT / "wbprobe.exe"
    crt = HERE.parent / "win64" / "crt"
    shzlib.run([w.CC, *w.COMMON, "-nostdlib", "-Wl,--entry,ShzStart", "-Wl,--subsystem,console", "-Wl,--kill-at",
                "-Wl,--image-base,0x140000000", "-I", HERE.parent / "win64" / "include", "-I", crt,
                "-isystem", w.OUT / "sdk" / "include", HERE / "k64_writeback_probe.c", crt / "shzcrt.c",
                "-L", w.OUT, "-lkernel32", "-lntdll", "-luser32", "-lgcc", "-o", exe])
    return exe


def build_disk(exe, mode):
    src = OUT / "src"
    shutil.rmtree(src, ignore_errors=True)
    src.mkdir(parents=True)
    shutil.copy(exe, src / "wbprobe.exe")
    arg = "" if mode == "cut" else " " + mode
    (src / "autorun.ini").write_bytes(("image=E:\\wbprobe.exe\r\ncmdline=E:\\wbprobe.exe%s\r\n" % arg).encode())
    ext, fat, img = OUT / "ext4.part", OUT / "fat.part", OUT / f"disk-{mode}.img"
    for p in (ext, fat, img):
        p.unlink(missing_ok=True)
    shzlib.run(["mkfs.ext4", "-q", "-F", "-L", "SHZTEST", "-d", str(src), str(ext), f"{EXT_MIB}M"], capture=True)
    with open(fat, "wb") as f:
        f.truncate(sfs.FAT_MIB * MIB)
    shzlib.run(["mkfs.vfat", "-F", "32", "-n", "SHZFAT", "--invariant", str(fat)], capture=True)
    total = sfs.EXT_START + EXT_MIB * MIB + MIB
    with open(img, "wb") as f:
        f.truncate(total)
    for part, start in ((fat, sfs.FAT_START), (ext, sfs.EXT_START)):
        shzlib.run(["dd", f"if={part}", f"of={img}", "bs=1M", f"seek={start // MIB}", "conv=notrunc,sparse", "status=none"])
    sfs.write_mbr(img, [(sfs.FAT_START, sfs.FAT_MIB * MIB, 0x0c), (sfs.EXT_START, EXT_MIB * MIB, 0x83)], total // 512)
    return img


def serial_text(path):
    return path.read_text(errors="replace") if path.exists() else ""


def run(args, mode, exe):
    img = build_disk(exe, mode)
    serial = OUT / f"serial-{mode}.log"
    serial.unlink(missing_ok=True)
    cmd = [args.qemu, "-machine", args.machine, "-accel", args.accel, "-cpu", "max", "-m", "512", "-nodefaults",
           "-display", "none", "-vga", "std", "-kernel", str(args.kernel_dir / "boot.elf"),
           "-initrd", f"{args.kernel_dir / 'KERNEL64S.BIN'},{WIN64 / 'WIN64.IMG'}", "-append", "shz.noapps shz.autorun=E:\\autorun.ini",
           "-serial", f"file:{serial}", "-no-reboot", "-device", "ahci,id=ahci0",
           "-drive", f"if=none,id=d0,file={img},format=raw", "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    proc = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    failures = []
    deadline = time.time() + args.timeout
    try:
        while time.time() < deadline and "WB-WRITTEN" not in serial_text(serial) and "WB-FAIL" not in serial_text(serial) \
                and proc.poll() is None:
            time.sleep(0.5)
        if "WB-WRITTEN" not in serial_text(serial):
            failures.append("the guest did not write the file")
        elif mode == "cut":
            time.sleep(12)
        else:
            try:
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                failures.append(f"QEMU did not exit after ExitWindowsEx({mode})")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    part = OUT / f"after-{mode}.part"
    shzlib.run(["dd", f"if={img}", f"of={part}", "bs=1M", f"skip={sfs.EXT_START // MIB}", f"count={EXT_MIB}",
                "status=none"])
    # A power off must leave a clean volume; after a power cut the journal may need replaying first.
    fsck = subprocess.run(["e2fsck", "-fn" if mode != "cut" else "-fy", str(part)], capture_output=True, text=True)
    if fsck.returncode not in ((0, 1) if mode == "cut" else (0,)):
        failures.append(f"e2fsck rc {fsck.returncode}: {fsck.stdout[-400:]}")
    got = OUT / f"data-{mode}.bin"
    got.unlink(missing_ok=True)
    subprocess.run(["debugfs", "-R", f"dump /WB/data.bin {got}", str(part)], capture_output=True)
    data = got.read_bytes() if got.exists() else None
    if data != CONTENT:
        failures.append("file " + ("missing" if data is None else f"differs ({len(data)} bytes)") + " on the disk")
    log = serial_text(serial)
    if mode != "cut" and "power-off sync E:" not in log:
        failures.append("no power-off sync in the serial log")
    print(f"{mode}: {'PASS' if not failures else 'FAIL ' + '; '.join(failures)}", flush=True)
    return not failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("modes", nargs="*", default=["cut", "off", "restart"])
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--accel", default="kvm" if os.access("/dev/kvm", os.W_OK) else "tcg,thread=multi")
    ap.add_argument("--machine", default="q35")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--kernel-dir", type=Path, default=K64S, help="boot.elf and KERNEL64S.BIN to test")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    exe = build_probe()
    results = [run(args, m, exe) for m in (args.modes or ["cut", "off", "restart"])]
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
