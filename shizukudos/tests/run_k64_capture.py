#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest check of screen capture: builds tests/capture_guest.c against the built DLLs, puts it on a FAT32 disk, and has
Kernel64 run it (shz.autorun) on a Bochs VGA screen. Passes when every CAPTURE line says ok. Needs kbuild.py and
win64/build.py output; QEMU TCG.

  run_k64_capture.py --out DIR
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
BUILD = SHZ.parent / "build" / "shizukudos"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    w64, lib = SHZ / "win64", BUILD / "win64"
    exe, image, serial = out / "CAPTURE.EXE", out / "disk.img", out / "serial.log"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
                    "-fno-stack-protector", "-mno-red-zone", "-nostdlib", "-Wl,--entry,ShzStart", "-Wl,--subsystem,console",
                    "-Wl,--kill-at", "-Wl,--image-base,0x140000000", "-I", w64 / "include", "-I", w64 / "crt",
                    "-isystem", lib / "sdk" / "include", "-D_UCRT", HERE / "capture_guest.c", w64 / "crt" / "shzcrt.c",
                    "-L", lib, "-lgdi32", "-luser32", "-lkernel32", "-lntdll", "-lgcc", "-o", exe], check=True)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    image.unlink(missing_ok=True)
    subprocess.run(["mkfs.vfat", "-F", "32", "-C", image, str(64 << 10)], check=True, capture_output=True)
    control = out / "K64RUN.TXT"
    control.write_bytes(b"image=D:\\CAPTURE.EXE\r\ncmdline=CAPTURE.EXE\r\ntimeout=300\r\n")
    subprocess.run(["mcopy", "-o", "-i", image, exe, control, "::"], check=True, env=env)
    serial.unlink(missing_ok=True)
    cmd = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", "1024", "-nodefaults",
           "-display", "none", "-vga", "std", "-kernel", BUILD / "kernel64s" / "boot.elf",
           "-initrd", f"{BUILD}/kernel64s/KERNEL64S.BIN,{lib}/WIN64.IMG", "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-device", "ahci,id=ahci0", "-drive", f"if=none,id=d0,file={image},format=raw,snapshot=on",
           "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    try:
        subprocess.run(cmd, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print("QEMU timed out")
    text = serial.read_text(errors="replace") if serial.exists() else ""
    lines = [l for l in text.splitlines() if "CAPTURE " in l]
    for l in lines:
        print(l[l.index("CAPTURE "):])
    ok = any("CAPTURE done failures=0" in l for l in lines) and not any("CAPTURE FAIL" in l for l in lines)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
