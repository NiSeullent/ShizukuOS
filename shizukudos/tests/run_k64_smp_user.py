#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Program threads on several CPUs: boots Kernel64 with shz.smp=user and runs T_SMP_USER.EXE, repeatedly.

A boot passes when the program passes its own checks, reports more than one CPU, and the kernel counted threads moving.
--compare also boots once without the option and prints both four-thread times.
"""
import argparse
import importlib.util
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
import qemu
import shzlib


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    count = struct.unpack_from('<I', raw, 8)[0]
    entries = {}
    for i in range(count):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\SMPUSER.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_SMP_USER.EXE\r\ncwd=C:\\SHZ\\TESTS\r\ntimeout=120\r\n')
    spec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    path = out / 'SMPUSER.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def boot(args, image, name, cpus, extra):
    serial = args.out / f'{name}.log'
    serial.unlink(missing_ok=True)
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-smp', str(cpus), '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', f'shz.noapps shz.autorun=C:\\SHZ\\SMPUSER.TXT {extra}', '-serial', f'file:{serial}',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    try:
        subprocess.run(cmd, capture_output=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        pass
    text = serial.read_text(errors='replace') if serial.exists() else ''
    done = re.search(r'SMPUSER done, (\d+) failed', text)
    seen = re.search(r'SMPUSER cpus_seen=0x([0-9a-f]+) one_thread_ms=(\d+) four_threads_ms=(\d+)', text)
    result = re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', text)
    bad = [l for l in text.splitlines() if 'PANIC' in l or 'K64 EXCEPTION' in l or re.search(r'\] FAIL:|^FAIL:', l)]
    ok = bool(done and done[1] == '0' and seen and result and not bad and 'SHZ-EXIT:0' in text)
    pure = re.search(r'pure_one_thread_ms=(\d+) pure_four_threads_ms=(\d+)', text)
    moved = re.findall(r'K64 SMP-USER: cpus=\d+ offloads=(\d+) returns=(\d+) ap_ticks=(\d+)', text)
    return ok, seen, moved, bad, f'pure {pure[1]}/{pure[2]}ms' if pure else 'pure -'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--cpus', type=int, default=4)
    ap.add_argument('--runs', type=int, default=1)
    ap.add_argument('--timeout', type=int, default=200)
    ap.add_argument('--compare', action='store_true')
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'smp-user')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)
    failed = 0
    for i in range(args.runs):
        ok, seen, moved, bad, pure = boot(args, image, f'user{args.cpus}-{i}', args.cpus, 'shz.smp=user')
        spread = bool(seen) and bin(int(seen[1], 16)).count('1') > 1 and bool(moved) and int(moved[-1][2]) > 0
        ok = ok and spread
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} run {i}: cpus_seen={seen[1] if seen else '-'} one={seen[2] if seen else '-'}ms "
              f"four={seen[3] if seen else '-'}ms moved={moved[-1] if moved else '-'} {pure} {bad[:2]}", flush=True)
    if args.compare:
        ok, seen, _, bad, pure = boot(args, image, 'up', args.cpus, '')
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} without shz.smp=user: cpus_seen={seen[1] if seen else '-'} "
              f"one={seen[2] if seen else '-'}ms four={seen[3] if seen else '-'}ms {pure} {bad[:2]}")
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
