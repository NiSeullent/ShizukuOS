#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Runs the 32-bit self-check programs (win64/tests32, packed as \\SHZ\\TESTS32) in a standalone Kernel64 guest.

Each program is started by the kernel's autorun with a scratch FAT32 disk D: as its current directory, and passes when
it exits 0, prints its summary line with no failure, and no 32-bit program died of an exception. GUEST_RUN (QEMU).

  python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py && python3 shizukudos/tests/run_k64_wow.py
"""
import argparse
import re
import sys

import run_app_compat as harness

OUT = harness.BUILD / "wow"
PROGRAMS = ("T_WOW.EXE",)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--memory", type=int, default=1024)
    ap.add_argument("--qemu", default=harness.qemu.DEFAULT_QEMU)
    ap.add_argument("--append", default="", help="extra kernel command line words (shz.systrace ...)")
    args = ap.parse_args(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    failed = 0
    for program in PROGRAMS:
        control = OUT / "K64RUN.TXT"
        control.write_bytes(f"image=C:\\SHZ\\TESTS32\\{program}\r\ncwd=D:\\\r\ntimeout=120\r\n".encode())
        image = OUT / "disk.img"
        image.unlink(missing_ok=True)
        with open(image, "wb") as fh:
            fh.truncate(64 << 20)
        harness.run(["mkfs.vfat", "-F", "32", "-n", "WOW", str(image)], capture=True)
        harness.run(["mcopy", "-m", "-i", str(image), str(control), "::/"], env=harness.mtools_env(), capture=True)
        serial, _, timed_out = harness.boot(image, OUT, 150, args)
        image.unlink(missing_ok=True)
        summary = re.search(r"t_\w+: (\d+) checks, (\d+) failures", serial)
        ok = bool(summary) and summary.group(2) == "0" and not timed_out and "K64: unhandled exception" not in serial
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {program}: {summary.group(0) if summary else 'no summary line'}"
              f"{' (host timeout)' if timed_out else ''}; serial log {OUT / 'serial.log'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
