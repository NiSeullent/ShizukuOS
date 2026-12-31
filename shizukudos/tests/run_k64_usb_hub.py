#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hubs on the xHCI host of a Kernel64 guest.

A SuperSpeed hub emulated behind usb-redir records the requests the driver sends and reports a device on its first
port. QEMU cannot route to a device behind an emulated hub, so the check ends where the driver tries to address it. A
second hub, QEMU's own USB 2 usb-hub with a keyboard behind it, must still enumerate. GUEST_RUN evidence, not HARDWARE.
"""
import argparse
import importlib.util
import re
import struct
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('gamepad', HERE / 'run_k64_gamepad.py')
pads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pads)
qemu, shzlib = pads.qemu, pads.shzlib


class SuperHub(pads.Pad):
    """A four-port USB 3.0 hub; port 1 has a device."""

    def __init__(self):
        super().__init__('hub', 0x1209, 0x0002, (9, 0, 0), [(0x81, 2, 8)], device_class=9)
        self.status = {1: 0x0001, 2: 0, 3: 0, 4: 0}
        self.change = {1: 0x0001, 2: 0, 3: 0, 4: 0}

    def device_descriptor(self):
        return struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x300, 9, 0, 3, 9, self.vendor, self.product, 0x100, 0, 0, 0, 1)

    def configuration(self):
        body = struct.pack('<BBBBBBBBB', 9, 4, 0, 0, 1, 9, 0, 0, 0) + struct.pack('<BBBBHB', 7, 5, 0x81, 3, 2, 8) + \
            struct.pack('<BBBBH', 6, 0x30, 0, 0, 2)
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 1, 1, 0, 0xe0, 0) + body

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 512
        types[17], intervals[17], sizes[17] = 3, 8, 2
        self.send(pads.EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        self.send(pads.IFACE_INFO, struct.pack('<I', 1) + bytes(32) + bytes([9]).ljust(32, b'\0') + bytes(32) +
                  bytes(32))
        self.send(pads.CONNECT, struct.pack('<BBBBHHH', 3, 9, 0, 3, self.vendor, self.product, 0x100))

    def control(self, payload, ident):
        endpoint, request, kind, _, value, index, length = struct.unpack_from('<BBBBHHH', payload)
        self.requests.append((kind, request, value, index, b''))
        data, status = b'', pads.OK
        if kind == 0x80 and request == 6 and value >> 8 == 1:
            data = self.device_descriptor()
        elif kind == 0x80 and request == 6 and value >> 8 == 2:
            data = self.configuration()
        elif kind == 0xa0 and request == 6 and value >> 8 == 0x2a:
            data = struct.pack('<BBBHBBBHH', 12, 0x2a, 4, 0x0009, 10, 0, 0, 0, 0)
        elif kind == 0xa3 and request == 0 and index in self.status:
            data = struct.pack('<HH', self.status[index], self.change[index])
        elif kind == 0x23 and request == 3 and index in self.status:        # SET_FEATURE
            if value == 8:
                self.status[index] |= 0x0200
            elif value == 4 and self.status[index] & 1:
                self.status[index] |= 0x0002
                self.change[index] |= 0x0010
        elif kind == 0x23 and request == 1 and index in self.status:        # CLEAR_FEATURE
            self.change[index] &= ~{16: 0x0001, 20: 0x0010}.get(value, 0)
        elif not (kind == 0x20 and request == 12):                          # SET_HUB_DEPTH
            status = pads.STALL
        data = data[:length]
        out_length = len(data) if kind & 0x80 else 0
        self.send(pads.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, status, value, index, out_length) + data,
                  ident)


def boot(args, devices, pattern, settle):
    serial = args.out / 'serial.log'
    serial.unlink(missing_ok=True)
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci', *devices,
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{args.image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\HUB.TXT', '-serial', f'file:{serial}',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def text():
        return serial.read_text(errors='replace') if serial.exists() else ''

    try:
        end = time.monotonic() + args.timeout
        while time.monotonic() < end and proc.poll() is None and not re.search(pattern, text()):
            time.sleep(0.2)
        time.sleep(settle)
    finally:
        proc.kill()
        proc.wait()
    return text()


def archive(out):
    """The test image with an autorun that starts input (any GUI call does) and waits."""
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\HUB.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_TOUCH.EXE\r\ncmdline=T_TOUCH.EXE run\r\n'
                                 b'cwd=C:\\SHZ\\TESTS\r\ntimeout=90\r\n')
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'HUB.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=150)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-hub')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    args.image = archive(args.out)

    hub = SuperHub()
    sockets = Path(tempfile.mkdtemp(prefix='shzhub-'))
    hub.serve(sockets / 'hub.sock')
    log = boot(args, ['-chardev', f"socket,id=c0,path={sockets / 'hub.sock'}",
                      '-device', 'usb-redir,chardev=c0,bus=xhci.0'], r'PANIC|TOUCH: ready', 8.0)
    requests = [(k, r, v, i) for k, r, v, i, _ in hub.requests]
    log2 = boot(args, ['-device', 'usb-hub,id=hub,bus=xhci.0,port=1', '-device', 'usb-kbd,bus=xhci.0,port=1.2'],
                r'PANIC|K64 usb-input: keyboard', 2.0)
    checks = [
        ('the SuperSpeed hub descriptor was read', (0xa0, 6, 0x2a00, 0) in requests),
        ('the hub was told it is at depth 0', (0x20, 12, 0, 0) in requests),
        ('all four ports were powered', all((0x23, 3, 8, port) in requests for port in (1, 2, 3, 4))),
        ('only the port with a device was reset',
         (0x23, 3, 4, 1) in requests and not any((0x23, 3, 4, p) in requests for p in (2, 3, 4))),
        ('the connection and reset changes were acknowledged',
         (0x23, 1, 16, 1) in requests and (0x23, 1, 20, 1) in requests),
        ('a keyboard behind a USB 2 hub still appears', 'K64 usb-input: keyboard' in log2),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log + log2)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'usb hub: {len(checks) - failed}/{len(checks)} checks, serial log in {args.out}')
    if failed:
        print('requests:', requests[:40])
        print('\n'.join(l for l in log.splitlines() if 'usb' in l.lower()))
    (sockets / 'hub.sock').unlink(missing_ok=True)
    sockets.rmdir()
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
