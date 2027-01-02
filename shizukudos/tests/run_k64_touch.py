#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Plug an emulated USB touch screen into a Kernel64 guest and check what programs see.

QEMU has no multitouch screen, so a two-finger one (with the compatibility mouse collection many screens carry) is
emulated here over usb-redir. T_TOUCH.EXE "watch" prints every change of the cursor and the left button. The same
fingers are then played again with the desktop turned a quarter turn. GUEST_RUN evidence, not HARDWARE.
"""
import argparse
import os
import re
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import importlib.util

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('gamepad', HERE / 'run_k64_gamepad.py')
pads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pads)
qemu, shzlib = pads.qemu, pads.shzlib

FINGER = [0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02,
          0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03,
          0x09, 0x51, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
          0x05, 0x01, 0x26, 0xff, 0x0f, 0x75, 0x10, 0x09, 0x30, 0x81, 0x02, 0x26, 0xb7, 0x0b, 0x09, 0x31, 0x81, 0x02,
          0xc0]
SCREEN = bytes([0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01] + FINGER + FINGER +
               [0x05, 0x0d, 0x09, 0x54, 0x15, 0x00, 0x25, 0x0a, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0xc0,
                0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x05, 0x09, 0x19, 0x01, 0x29, 0x01, 0x15, 0x00,
                0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30,
                0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0])


def frame(a=(0, 0, 0, 0), b=(0, 0, 0, 0), count=1):
    return bytes([1]) + struct.pack('<BBHH', *a) + struct.pack('<BBHH', *b) + bytes([count])


def archive(out, mode):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\TOUCH.TXT'] = (f'image=C:\\SHZ\\TESTS\\T_TOUCH.EXE\r\ncmdline=T_TOUCH.EXE {mode}\r\n'
                                   'cwd=C:\\SHZ\\TESTS\r\ntimeout=60\r\n').encode()
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'TOUCH.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'touch')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    checks = play(args, 'watch') + play(args, 'turned')
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'touch: {len(checks) - failed}/{len(checks)} checks, serial logs in {args.out}')
    return 1 if failed else 0


def play(args, mode):
    """One guest run with the touch screen plugged in; returns (name, passed) checks."""
    turned = mode == 'turned'
    image = archive(args.out, mode)
    serial = args.out / f'serial-{mode}.log'
    serial.unlink(missing_ok=True)
    screen = pads.Pad('touch', 0x1234, 0x7001, (3, 0, 0), [(0x81, 64, 4)], SCREEN)
    sockets = Path(tempfile.mkdtemp(prefix='shztouch-'))
    path = sockets / 'touch.sock'
    screen.serve(path)
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
           '-chardev', f'socket,id=c0,path={path}', '-device', 'usb-redir,id=r0,chardev=c0,bus=xhci.0',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\TOUCH.TXT', '-serial', f'file:{serial}',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def text():
        return serial.read_text(errors='replace') if serial.exists() else ''

    def wait(pattern, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and proc.poll() is None:
            if re.search(pattern, text()):
                return True
            time.sleep(0.2)
        return bool(re.search(pattern, text()))

    try:
        if wait(r'TOUCH: ready', args.timeout - 60) and wait(r'touch screen 1234:7001', 20):
            screen.listening.wait(5)
            steps = [frame((1, 3, 1024, 750)),                              # down, and held
                     frame((1, 3, 3072, 2250)),                             # then dragged
                     frame((1, 3, 3072, 2250), (1, 4, 100, 100), 2),        # a second finger joins
                     frame((0, 3, 3072, 2250), (1, 4, 100, 100), 2),        # the first lifts
                     frame((1, 4, 200, 200)),                               # the second moves on alone
                     frame((0, 4, 200, 200)),                               # and lifts
                     frame((1, 5, 2048, 1500)),                             # a tap
                     frame((0, 5, 2048, 1500))]
            for data in steps:
                # held long enough to drag; the tap's lift comes at once, or it would be a press and hold
                time.sleep(0.1 if data == steps[-1] else 0.7)
                screen.report(data)
            wait(r'K64 autorun: result \S+ exit=', 45)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()
        os.unlink(path)
        sockets.rmdir()

    log = text()
    size = re.search(r'TOUCH: screen (\d+) (\d+)', log)
    width, height = (int(size[1]), int(size[2])) if size else (0, 0)
    seen = [(int(x), int(y), int(d)) for x, y, d in re.findall(r'TOUCH: at (\d+) (\d+) down=(\d)', log)]
    buttons = [(int(x), int(y), int(d)) for x, y, d in re.findall(r'TOUCH: button (\d+) (\d+) down=(\d)', log)]

    def near(point, x, y, down=None):
        if turned:          # the panel is height x width; DMDO_90 puts the desktop's origin at its top right
            px, py = y * (width - 1) // 2999, (height - 1) - x * (height - 1) // 4095
        else:
            px, py = x * (width - 1) // 4095, y * (height - 1) // 2999
        return abs(point[0] - px) <= 2 and abs(point[1] - py) <= 2 and (down is None or point[2] == down)

    def clicked(i, x, y, down):
        return len(buttons) > i and near(buttons[i], x, y, down)

    checks = [
        ('the screen was recognised as a touch screen', 'K64 hid: touch screen 1234:7001' in log),
        ('a finger down moves the cursor there', any(near(p, 1024, 750) for p in seen)),
        ('press, hold and slide drags from where the finger landed', clicked(0, 1024, 750, 1)),
        ('lifting releases the button where the finger was', clicked(1, 3072, 2250, 0)),
        ('a second finger never moves the cursor or clicks, even after the first lifted',
         len(seen) > 1 and not any(near(p, x, y) for p in seen + buttons for x, y in ((100, 100), (200, 200)))),
        ('a tap after all fingers left clicks once', len(buttons) == 4 and clicked(2, 2048, 1500, 1)
         and clicked(3, 2048, 1500, 0)),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    return [(f'{mode}: {name}', good) for name, good in checks]


if __name__ == '__main__':
    raise SystemExit(main())
