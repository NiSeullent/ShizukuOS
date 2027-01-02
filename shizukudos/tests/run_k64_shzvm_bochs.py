#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest check of ShizukuVM on Intel VT-x: Kernel64 boots under Bochs (a CPU model with VMX, EPT and unrestricted
guest) from an ISOLINUX CD, runs shzvmm.exe headless on a Linux ISO carried inside the RAM system volume, and passes when
the guest's screen shows the wanted text. QEMU's TCG has no VMX, so this is the emulator check for the Intel backend.

Needs kbuild.py and win64/build.py output, bochs and bochs-x (with their BIOS images), isolinux,
syslinux-common, xorriso, and xvfb-run on a host without a display.

  run_k64_shzvm_bochs.py --iso Core-current.iso --out DIR [--until "tc@box"] [--seconds N]

Without --iso only the kernel's own nested-paging check runs (it enters a three-byte guest); it passes when the
serial log shows "backend 2 reason 0".
"""
import argparse
import os
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
BUILD = SHZ.parent / "build" / "shizukudos"
BOCHS_SHARE = Path("/usr/share/bochs")
SEABIOS = Path("/usr/share/seabios/bios-256k.bin")     # Debian's BIOS-bochs-latest triple-faults with 1 GiB
ISOLINUX = Path("/usr/lib/ISOLINUX/isolinux.bin")
SYSLINUX = Path("/usr/lib/syslinux/modules/bios")


def repack(archive: bytes, extra):
    """The SHZARC01 archive with more files (win64/build.py pack_archive's format)."""
    magic, count = archive[:8], struct.unpack_from("<I", archive, 8)[0]
    assert magic == b"SHZARC01"
    files = []
    for i in range(count):
        at = 16 + 136 * i
        path = archive[at:at + 120].rstrip(b"\0").decode("ascii")
        off, size = struct.unpack_from("<QQ", archive, at + 120)
        files.append((path, archive[off:off + size]))
    files += extra
    header = 16 + 136 * len(files)
    blob, entries = bytearray(), []
    for path, data in files:
        while (header + len(blob)) % 16:
            blob.append(0)
        entries.append((path, header + len(blob), len(data)))
        blob += data
    out = bytearray(magic + struct.pack("<II", len(files), 0))
    for path, off, size in entries:
        out += path.upper().encode("ascii").ljust(120, b"\0") + struct.pack("<QQ", off, size)
    return bytes(out + blob)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--until", default="tc@box")
    ap.add_argument("--after", default="boot")
    ap.add_argument("--type", default="\\n")
    ap.add_argument("--seconds", type=int, default=1800, help="wall-clock limit; Bochs is slow")
    ap.add_argument("--memory", type=int, default=192)
    ap.add_argument("--cpu", default="corei7_haswell_4770")
    args = ap.parse_args()
    out = args.out.resolve()
    shutil.rmtree(out / "cd", ignore_errors=True)
    (out / "cd").mkdir(parents=True, exist_ok=True)

    guest_seconds = args.seconds
    command = f'SHZVMM.EXE C:\\VM --headless --seconds {guest_seconds} --until "{args.until}"'
    if args.type:
        command += f' --after "{args.after}" --type "{args.type}"'
    extra = [("\\K64RUN.TXT", (f"image=C:\\SHZ\\SYS64\\SHZVMM.EXE\r\ncmdline={command}\r\n"
                               f"timeout={guest_seconds + 60}\r\n").encode())]
    cdrom = ""
    if args.iso:
        extra.append(("\\VM\\GUEST.ISO", args.iso.read_bytes()))
        cdrom = "cdrom=guest.iso\n"
    extra.append(("\\VM\\VM.CFG", f"name=guest check\nmemory={args.memory}\n{cdrom}network=0\nsound=0\n".encode()))
    (out / "cd" / "WIN64.IMG").write_bytes(repack((BUILD / "win64" / "WIN64.IMG").read_bytes(), extra))
    shutil.copy(BUILD / "kernel64s" / "boot.elf", out / "cd" / "boot.elf")
    shutil.copy(BUILD / "kernel64s" / "KERNEL64S.BIN", out / "cd" / "KERNEL64S.BIN")
    # ISOLINUX and mboot.c32 load the modules above the stub, where Kernel64's Multiboot stub needs them (GRUB puts them
    # at 1 MiB, inside the kernel window, and the stub refuses).
    boot = out / "cd" / "isolinux"
    boot.mkdir()
    for f in (ISOLINUX, *(SYSLINUX / n for n in ("ldlinux.c32", "libcom32.c32", "mboot.c32"))):
        shutil.copy(f, boot / f.name)
    (boot / "isolinux.cfg").write_text(
        "serial 0 115200\ndefault k64\nlabel k64\n  kernel mboot.c32\n"
        "  append /boot.elf shz.noapps shz.autorun=C:\\K64RUN.TXT --- /KERNEL64S.BIN --- /WIN64.IMG\n")
    iso = out / "boot.iso"
    subprocess.run(["xorriso", "-as", "mkisofs", "-o", iso, "-b", "isolinux/isolinux.bin", "-c", "isolinux/boot.cat",
                    "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table", out / "cd"],
                   check=True, capture_output=True)

    serial = out / "serial.log"
    serial.unlink(missing_ok=True)
    rc = out / "bochsrc"
    # ips sets how many instructions one second of the machine is. Each port access of the guest leaves the guest and
    # goes through shzvmm; at a low ips its 300 Hz timer leaves Linux no time for anything but interrupts.
    rc.write_text(f"""display_library: x
megs: 1024
cpu: model={args.cpu}, count=1, ips=1000000000, reset_on_triple_fault=0
romimage: file={SEABIOS if SEABIOS.exists() else BOCHS_SHARE / "BIOS-bochs-legacy"}
vgaromimage: file={BOCHS_SHARE}/VGABIOS-lgpl-latest
ata0-master: type=cdrom, path={iso}, status=inserted
boot: cdrom
com1: enabled=1, mode=file, dev={serial}
log: {out}/bochs.log
panic: action=fatal
error: action=report
""")
    passed, failed = f"vmm: reached '{args.until}'" if args.iso else "K64 shvm: backend 2 reason 0", None
    # Debian's Bochs is built with its debugger: "c" starts it. It needs a display; a headless host gets Xvfb.
    xvfb = ["xvfb-run", "-a"] if not os.environ.get("DISPLAY") and shutil.which("xvfb-run") else []
    proc = subprocess.Popen([*xvfb, "bochs", "-q", "-f", rc.name], cwd=out, stdin=subprocess.PIPE, stdout=(out / "console.log").open("w"),
                            env=dict(os.environ, LC_ALL="C"),           # Bochs's X display overflows a buffer under UTF-8
                            stderr=subprocess.STDOUT, start_new_session=True)
    proc.stdin.write(b"c\n")                   # stdin stays open: at end of input the debugger quits
    proc.stdin.flush()
    deadline, text = time.time() + args.seconds, ""
    try:
        while time.time() < deadline and proc.poll() is None:
            time.sleep(5)
            text = serial.read_text(errors="replace") if serial.exists() else ""
            if passed in text:
                break
            for word in ("PANIC", "K64 autorun: result", "nested paging check failed", "CPU "):
                if word != "CPU " and word in text:
                    failed = word
            if failed:
                break
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)       # xvfb-run, its server and Bochs
        proc.wait()
    ok = passed in text
    for line in [l for l in text.splitlines() if "SHZVMM" in l or "shvm" in l or "PANIC" in l or "autorun" in l][-40:]:
        print(line)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
