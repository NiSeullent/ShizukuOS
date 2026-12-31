#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Kernel address randomisation: boots Kernel64 several times and compares where the image and the direct map land.

A boot passes when the kernel reaches its normal exit with no panic. The randomised boots must not all share one image
base or one direct map base, and none may use the link address. The boot with shz.nokaslr must use the link addresses.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
import qemu
import shzlib

LINK_BASE = 0xffffffff80000000
NOMINAL_DIRECT = 0xffff800000000000


def boot(args, name, extra):
    serial = args.out / f'{name}.log'
    serial.unlink(missing_ok=True)
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-smp', str(args.cpus), '-m', '512',
           '-nodefaults', '-display', 'none', '-vga', 'std', '-kernel', str(kernel / 'boot.elf'),
           '-initrd', f"{kernel / 'KERNEL64S.BIN'},{shzlib.BUILD / 'win64/WIN64.IMG'}", '-append', f'shz.noapps {extra}',
           '-serial', f'file:{serial}', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    try:
        subprocess.run(cmd, capture_output=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        pass
    text = serial.read_text(errors='replace') if serial.exists() else ''
    at = re.search(r'image at ([0-9a-f]{16}), direct map at ([0-9a-f]{16})', text)
    bad = [l for l in text.splitlines() if 'PANIC' in l or 'K64 EXCEPTION' in l or re.search(r'\] FAIL:|^FAIL:', l)]
    ok = bool(at and not bad and 'SHZ-EXIT:0' in text)
    return ok, (int(at[1], 16), int(at[2], 16)) if at else (0, 0), bad


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--cpus', type=int, default=1)
    ap.add_argument('--runs', type=int, default=4)
    ap.add_argument('--timeout', type=int, default=200)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'kaslr')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    failed = 0
    images, directs = [], []
    for i in range(args.runs):
        ok, (image, direct), bad = boot(args, f'random-{i}', '')
        ok = ok and image > LINK_BASE and image % 4096 == 0 and direct >= NOMINAL_DIRECT and direct % (1 << 39) == 0
        images.append(image)
        directs.append(direct)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} boot {i}: image {image:016x} direct map {direct:016x} {bad[:2]}", flush=True)
    # Four boots drawing from 64 direct map slots and about 250,000 image bases: all equal means no randomness.
    varies = len(set(images)) > 1 and len(set(directs)) > 1
    failed += not varies
    print(f"{'PASS' if varies else 'FAIL'} addresses differ between boots: {len(set(images))} image bases, "
          f"{len(set(directs))} direct map bases")
    ok, (image, direct), bad = boot(args, 'off', 'shz.nokaslr')
    ok = ok and image == LINK_BASE and direct == NOMINAL_DIRECT
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'} shz.nokaslr: image {image:016x} direct map {direct:016x} {bad[:2]}")
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
