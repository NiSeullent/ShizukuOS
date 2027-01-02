#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest check of ShizukuVM: Kernel64 (under QEMU TCG with AMD SVM, -cpu max) runs shzvmm.exe headless on a machine
folder with a Linux ISO, and passes when the guest's screen shows the wanted text. Needs kbuild.py and win64/build.py
output, and a bootable ISO (for example Tiny Core Linux's Core-current.iso from tinycorelinux.net).

  run_k64_shzvm.py --iso Core-current.iso --out DIR [--until "tc@box"] [--after TEXT --type TEXT] [--seconds N]
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
BUILD = SHZ.parent / "build" / "shizukudos"


def bios_dir(qemu: str) -> list[str]:
    """A QEMU run from its build tree finds its firmware in the source tree beside it."""
    bios = Path(qemu).resolve().parent.parent / "pc-bios"
    return ["-L", str(bios)] if Path(qemu).parent.name == "build" and bios.is_dir() else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--until", default="tc@box")
    ap.add_argument("--after", default="boot")
    ap.add_argument("--type", default="\\n", help="typed once --after shows (\\n is Enter)")
    ap.add_argument("--seconds", type=int, default=600)
    ap.add_argument("--memory", type=int, default=256)
    ap.add_argument("--disksize", type=int, default=0, help="MB; 0 for no disk")
    ap.add_argument("--extra", default="", help="more shzvmm options")
    ap.add_argument("--qemu", default="qemu-system-x86_64",
                    help="QEMU 9.2 or later: older TCG skips nested paging for a guest with paging off")
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    lib = BUILD / "win64"
    image, serial, control, config = out / "disk.img", out / "serial.log", out / "K64RUN.TXT", out / "vm.cfg"
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1", LC_ALL="C.UTF-8")
    image.unlink(missing_ok=True)
    size_mb = (args.iso.stat().st_size >> 20) + 192 + args.disksize
    subprocess.run(["mkfs.vfat", "-F", "32", "-C", image, str(max(size_mb, 256) << 10)], check=True, capture_output=True)
    disk = f"disk=disk.vhd\ndisksize={args.disksize}\n" if args.disksize else ""
    config.write_text(f"name=guest check\nmemory={args.memory}\ncdrom=guest.iso\n{disk}network=1\nsound=1\n")
    command = f'SHZVMM.EXE D:\\VM --headless --seconds {args.seconds} --shot D:\\VM\\shot.ppm --until "{args.until}"'
    if args.type:
        command += f' --after "{args.after}" --type "{args.type}"'
    control.write_text(f"image=C:\\SHZ\\SYS64\\SHZVMM.EXE\r\ncmdline={command} {args.extra}\r\ntimeout={args.seconds + 60}\r\n",
                       newline="")
    subprocess.run(["mmd", "-i", image, "::VM"], check=True, env=env)
    subprocess.run(["mcopy", "-i", image, config, "::VM/vm.cfg"], check=True, env=env)
    subprocess.run(["mcopy", "-i", image, args.iso, "::VM/guest.iso"], check=True, env=env)
    subprocess.run(["mcopy", "-i", image, control, "::K64RUN.TXT"], check=True, env=env)
    serial.unlink(missing_ok=True)
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", "1536", "-nodefaults",
           "-display", "none", "-vga", "std", *bios_dir(args.qemu), "-kernel", BUILD / "kernel64s" / "boot.elf",
           "-initrd", f"{BUILD}/kernel64s/KERNEL64S.BIN,{lib}/WIN64.IMG", "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-device", "ahci,id=ahci0", "-drive", f"if=none,id=d0,file={image},format=raw",
           "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    try:
        subprocess.run(cmd, timeout=args.seconds + 180)
    except subprocess.TimeoutExpired:
        print("QEMU timed out")
    text = serial.read_text(errors="replace") if serial.exists() else ""
    (out / "shot.ppm").unlink(missing_ok=True)
    subprocess.run(["mcopy", "-i", image, "::VM/shot.ppm", out / "shot.ppm"], env=env, capture_output=True)
    ok = f"vmm: reached '{args.until}'" in text
    for line in [l for l in text.splitlines() if "SHZVMM" in l][-40:]:
        print(line)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
