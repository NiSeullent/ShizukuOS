#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest check of the Sandbox walls: a hostile program run inside a real box must reach nothing outside.

Builds tests/sandbox_guest.c, boots Kernel64 with it on a FAT32 disk (Bochs VGA 1024x768), and drives the real
SANDBOX.EXE with the mouse over QMP: open a throwaway box, import ESCAPE.EXE from D:, run it, capture the screen from
outside, close the box. Passes when every "SBX" line is OK and both the inside and the outside part finished.
Needs kbuild.py and win64/build.py output; QEMU TCG.

  run_k64_sandbox.py --out DIR
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
BUILD = SHZ.parent / "build" / "shizukudos"
sys.path.insert(0, str(SHZ / "tools"))
import qemu  # noqa: E402

# Client positions of the Sandbox window and the file picker on a 1024x768 screen.
THROWAWAY = (512, 572)
TAB_FILES = (186, 219)
IMPORT = (357, 176)
PICKER_D = (193, 186)
PICKER_SECOND_ROW = (370, 205)          # D:\ lists SBXTEST.EXE, ESCAPE.EXE, K64RUN.TXT
FIRST_FILE = (500, 221)
OPEN = (535, 175)
CLOSE_BOX = (216, 610)
OUTSIDE_WINDOW = (90, 60)


class Guest:
    def __init__(self, sock, serial):
        self.q = qemu.QMP(sock, timeout=30)
        self.serial = serial

    def text(self):
        return self.serial.read_text(errors="replace") if self.serial.exists() else ""

    def wait(self, what, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if what in self.text():
                return True
            time.sleep(1)
        print(f"timed out waiting for: {what}")
        return False

    def rel(self, dx, dy):
        while dx or dy:
            sx, sy = max(-100, min(100, dx)), max(-100, min(100, dy))
            self.q.call("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": sx}},
                                                        {"type": "rel", "data": {"axis": "y", "value": sy}}]})
            time.sleep(0.05)
            dx, dy = dx - sx, dy - sy

    def click(self, at, double=False, settle=6):
        for _ in range(14):
            self.rel(-100, -100)
        time.sleep(0.3)
        self.rel(*at)
        time.sleep(0.5)
        for _ in range(2 if double else 1):
            for down in (True, False):
                self.q.call("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": "left"}}]})
                time.sleep(0.15)
        time.sleep(settle)

    def key(self, name):
        self.q.call("send-key", {"keys": [{"type": "qcode", "data": name}]})
        time.sleep(2)

    def shot(self, path):
        self.q.call("screendump", {"filename": str(path), "format": "png"})


def drive(g, out):
    if not g.wait("SBX host ready", 600):
        return
    time.sleep(20)                                      # Sandbox paints its first screen
    g.key("z")                                          # typed into the password field: must stay private
    g.click(THROWAWAY, settle=10)
    g.click(TAB_FILES)
    g.click(IMPORT, settle=8)
    g.click(PICKER_D)
    g.click(PICKER_SECOND_ROW, double=True, settle=12)
    g.click(FIRST_FILE, settle=2)
    g.click(OPEN, settle=2)
    g.wait("SBX inside done", 120)
    time.sleep(5)
    g.shot(out / "after-escape.png")
    g.click(OUTSIDE_WINDOW)
    g.key("c")
    g.wait("a capture shows nothing", 60)
    g.click(CLOSE_BOX, settle=12)                       # the throwaway box is wiped
    g.click((146, 90), settle=8)                        # and the window closed
    g.click(OUTSIDE_WINDOW)
    g.key("q")
    g.wait("SBX host done", 120)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    w64, lib = SHZ / "win64", BUILD / "win64"
    exe, image, serial, sock = out / "SBXTEST.EXE", out / "disk.img", out / "serial.log", out / "qmp.sock"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
                    "-fno-stack-protector", "-mno-red-zone", "-nostdlib", "-Wl,--entry,ShzStart", "-Wl,--subsystem,console",
                    "-Wl,--kill-at", "-Wl,--image-base,0x140000000", "-I", w64 / "include", "-I", w64 / "crt",
                    "-isystem", lib / "sdk" / "include", "-D_UCRT", HERE / "sandbox_guest.c", w64 / "crt" / "shzcrt.c",
                    "-L", lib, "-lws2_32", "-ladvapi32", "-lgdi32", "-luser32", "-lkernel32", "-lntdll", "-lgcc",
                    "-o", exe], check=True)
    escape, control = out / "ESCAPE.EXE", out / "K64RUN.TXT"
    escape.write_bytes(exe.read_bytes())
    control.write_bytes(b"image=D:\\SBXTEST.EXE\r\ncmdline=SBXTEST.EXE host\r\ntimeout=1200\r\n")
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1", LC_ALL="C.UTF-8")
    image.unlink(missing_ok=True)
    subprocess.run(["mkfs.vfat", "-F", "32", "-C", image, str(64 << 10)], check=True, capture_output=True)
    subprocess.run(["mcopy", "-o", "-i", image, exe, escape, control, "::"], check=True, env=env)
    serial.unlink(missing_ok=True)
    sock.unlink(missing_ok=True)
    cmd = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", "1024", "-nodefaults",
           "-display", "none", "-vga", "std", "-kernel", BUILD / "kernel64s" / "boot.elf",
           "-initrd", f"{BUILD}/kernel64s/KERNEL64S.BIN,{lib}/WIN64.IMG", "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-qmp", f"unix:{sock},server=on,wait=off",
           "-device", "ahci,id=ahci0", "-drive", f"if=none,id=d0,file={image},format=raw,snapshot=on",
           "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    vm = subprocess.Popen(cmd)
    try:
        g = Guest(sock, serial)
        drive(g, out)
        text = g.text()
    finally:
        vm.kill()
        vm.wait(timeout=30)
    # The serial log carries each line twice ([user ...] and [win64 ...]) and may interleave them.
    results = sorted({l[l.index("SBX "):].split(" (error")[0] for l in text.splitlines()
                      if "[win64 " in l and ("SBX OK " in l or "SBX FAIL " in l)})
    for l in results:
        print(l)
    done = "SBX inside done failures=0" in text and "SBX host done failures=0" in text
    ok = done and len(results) >= 33 and not any(l.startswith("SBX FAIL") for l in results) and "SBX FAIL" not in text
    print(f"{len(results)} checks; {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
