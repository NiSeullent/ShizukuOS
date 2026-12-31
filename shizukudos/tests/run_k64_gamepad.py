#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Plug emulated game controllers into a Kernel64 guest and check what programs see.

QEMU has no gamepad device, so four controllers are emulated here over its usb-redir protocol: Xbox 360 and Xbox One
pads (vendor protocols), a DualShock 4 and a plain HID pad. T_XINPUT.EXE "pad" prints every change it sees through
XInput, DirectInput and winmm; this script plays the input and reads the guest's serial log. Real controllers are
not involved: this is GUEST_RUN evidence, not HARDWARE.
"""
import argparse
import importlib.util
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
import qemu          # noqa: E402
import shzlib        # noqa: E402

HELLO, CONNECT, DISCONNECT, RESET, IFACE_INFO, EP_INFO = 0, 1, 2, 3, 4, 5
SET_CONFIG, GET_CONFIG, CONFIG_STATUS, SET_ALT, GET_ALT, ALT_STATUS = 6, 7, 8, 9, 10, 11
START_INT, STOP_INT, INT_STATUS = 15, 16, 17
CONTROL, BULK, INTERRUPT = 100, 101, 103
OK, STALL = 0, 4
# capabilities: device version in connect, max packet sizes, 64-bit ids, 32-bit bulk lengths
CAPS = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6)

GENERIC_REPORT_DESCRIPTOR = bytes([
    0x05, 0x01, 0x09, 0x05, 0xa1, 0x01,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x0c, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x0c, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42,
    0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
    0xc0])
# Shaped like a DualShock 4: report 1 in, report 5 out. The driver reads the report by vendor/product, not from this.
DS4_REPORT_DESCRIPTOR = bytes([
    0x05, 0x01, 0x09, 0x05, 0xa1, 0x01, 0x85, 0x01,
    0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
    0x06, 0x00, 0xff, 0x09, 0x21, 0x75, 0x08, 0x95, 0x3b, 0x81, 0x02,
    0x85, 0x05, 0x09, 0x22, 0x95, 0x1f, 0x91, 0x02,
    0xc0])


class Pad:
    """One emulated full-speed device behind a usb-redir chardev."""

    def __init__(self, name, vendor, product, interface, endpoints, report_descriptor=b'', device_class=0):
        self.name, self.vendor, self.product = name, vendor, product
        self.interface, self.endpoints, self.report_descriptor = interface, endpoints, report_descriptor
        self.device_class = device_class
        self.outputs, self.requests = [], []
        self.listening = threading.Event()
        self.lock = threading.Lock()
        self.ids, self.wide = 0, False
        self.conn = None
        self.listener = None

    def device_descriptor(self):
        return struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x200, self.device_class, 0, 0, 64, self.vendor, self.product,
                           0x100, 0, 0, 0, 1)

    def configuration(self):
        klass, sub, proto = self.interface
        body = struct.pack('<BBBBBBBBB', 9, 4, 0, 0, len(self.endpoints), klass, sub, proto, 0)
        if klass == 3:
            body += struct.pack('<BBHBBBH', 9, 0x21, 0x111, 0, 1, 0x22, len(self.report_descriptor))
        for address, size, interval in self.endpoints:
            body += struct.pack('<BBBBHB', 7, 5, address, 3, size, interval)
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 1, 1, 0, 0x80, 50) + body

    def serve(self, path):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(1)
        threading.Thread(target=self.run, daemon=True).start()

    def send(self, kind, payload, ident=0):
        head = struct.pack('<IIQ' if self.wide else '<III', kind, len(payload), ident)
        with self.lock:
            try:
                self.conn.sendall(head + payload)
            except OSError:
                pass

    def receive(self, size):
        data = b''
        while len(data) < size:
            chunk = self.conn.recv(size - len(data))
            if not chunk:
                raise ConnectionError('closed')
            data += chunk
        return data

    def run(self):
        try:
            self.conn, _ = self.listener.accept()
            self.send(HELLO, b'shz-gamepad-emulator'.ljust(64, b'\0') + struct.pack('<I', CAPS))
            kind, length, _ = struct.unpack('<III', self.receive(12))
            hello = self.receive(length)
            peer = struct.unpack_from('<I', hello, 64)[0] if len(hello) >= 68 else 0
            self.wide = bool(peer & (1 << 5))
            self.announce()
            while True:
                if self.wide:
                    kind, length, ident = struct.unpack('<IIQ', self.receive(16))
                else:
                    kind, length, ident = struct.unpack('<III', self.receive(12))
                self.handle(kind, self.receive(length), ident)
        except (OSError, ConnectionError):
            pass

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 64
        for address, size, interval in self.endpoints:
            i = (address & 15) | (16 if address & 0x80 else 0)
            types[i], intervals[i], sizes[i] = 3, interval, size
        self.send(EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        klass, sub, proto = self.interface
        self.send(IFACE_INFO, struct.pack('<I', 1) + bytes(32) + bytes([klass]).ljust(32, b'\0') +
                  bytes([sub]).ljust(32, b'\0') + bytes([proto]).ljust(32, b'\0'))
        self.send(CONNECT, struct.pack('<BBBBHHH', 1, self.device_class, 0, 0, self.vendor, self.product, 0x100))

    def handle(self, kind, payload, ident):
        if kind == SET_CONFIG:
            self.send(CONFIG_STATUS, bytes([OK, payload[0]]), ident)
        elif kind == GET_CONFIG:
            self.send(CONFIG_STATUS, bytes([OK, 1]), ident)
        elif kind == SET_ALT:
            self.send(ALT_STATUS, bytes([OK, payload[0], payload[1]]), ident)
        elif kind == GET_ALT:
            self.send(ALT_STATUS, bytes([OK, payload[0], 0]), ident)
        elif kind in (START_INT, STOP_INT):
            self.send(INT_STATUS, bytes([OK, payload[0]]), ident)
            if kind == START_INT:
                self.listening.set()
        elif kind == CONTROL:
            self.control(payload, ident)
        elif kind == INTERRUPT:
            endpoint, _, length = struct.unpack_from('<BBH', payload)
            self.outputs.append(payload[4:])
            self.send(INTERRUPT, struct.pack('<BBH', endpoint, OK, length), ident)

    def control(self, payload, ident):
        endpoint, request, kind, _, value, index, length = struct.unpack_from('<BBBBHHH', payload)
        data, status = b'', OK
        self.requests.append((kind, request, value, index, payload[10:]))
        if kind & 0x80:
            descriptor = value >> 8
            if request == 6 and descriptor == 1:
                data = self.device_descriptor()
            elif request == 6 and descriptor == 2:
                data = self.configuration()
            elif request == 6 and descriptor == 0x22 and self.report_descriptor:
                data = self.report_descriptor
            else:
                status = STALL
            data = data[:length]
        elif kind == 0x21 and request == 9:                  # SET_REPORT
            self.outputs.append(payload[10:])
        out_length = len(data) if kind & 0x80 else len(payload) - 10
        self.send(CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, status, value, index, out_length) + data, ident)

    def report(self, data):
        address = next(a for a, _, _ in self.endpoints if a & 0x80)
        self.ids += 1
        self.send(INTERRUPT, struct.pack('<BBH', address, OK, len(data)) + data, self.ids)

    def unplug(self):
        self.send(DISCONNECT, b'')


def x360(buttons=0, lt=0, rt=0, lx=0, ly=0, rx=0, ry=0):
    return struct.pack('<BBHBBhhhh', 0, 20, buttons, lt, rt, lx, ly, rx, ry) + bytes(6)


def ds4(face=0, shoulder=0, ps=0, lx=128, ly=128, rx=128, ry=128, l2=0, r2=0, hat=8):
    return bytes([1, lx, ly, rx, ry, face | hat, shoulder, ps, l2, r2]) + bytes(54)


def generic(buttons=0, hat=8, x=128, y=128, z=128, rz=128):
    return struct.pack('<HBBBB', buttons | (hat << 12), x, y, z, rz)


def xone(buttons4=0, buttons5=0, lt=0, rt=0, lx=0, ly=0, rx=0, ry=0):
    return struct.pack('<BBBBBBHHhhhh', 0x20, 0, 1, 14, buttons4, buttons5, lt, rt, lx, ly, rx, ry)


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    count = struct.unpack_from('<I', raw, 8)[0]
    entries = {}
    for i in range(count):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\PAD.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_XINPUT.EXE\r\ncmdline=T_XINPUT.EXE pad\r\n'
                                 b'cwd=C:\\SHZ\\TESTS\r\ntimeout=90\r\n')
    spec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    path = out / 'PAD.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--first', choices=('x360', 'ds4'), default='x360',
                    help='the pad plugged into the first port: the one the guest sends rumble to (slot 0)')
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'gamepad')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)
    serial = args.out / 'serial.log'
    serial.unlink(missing_ok=True)

    pads = [Pad('x360', 0x045e, 0x028e, (0xff, 0x5d, 0x01), [(0x81, 32, 4), (0x01, 32, 8)], device_class=0xff),
            Pad('ds4', 0x054c, 0x09cc, (3, 0, 0), [(0x84, 64, 5), (0x03, 64, 5)], DS4_REPORT_DESCRIPTOR),
            Pad('hid', 0x1234, 0x5678, (3, 0, 0), [(0x81, 8, 10)], GENERIC_REPORT_DESCRIPTOR),
            Pad('xone', 0x045e, 0x02ea, (0xff, 0x47, 0xd0), [(0x82, 64, 4), (0x02, 64, 4)], device_class=0xff)]
    sockets = Path(tempfile.mkdtemp(prefix='shzpad-'))
    devices = ['-device', 'qemu-xhci,id=xhci']
    for i, pad in enumerate(sorted(pads, key=lambda p: p.name != args.first)):
        path = sockets / f'{pad.name}.sock'
        pad.serve(path)
        devices += ['-chardev', f'socket,id=c{i},path={path}',
                    '-device', f'usb-redir,id=r{i},chardev=c{i},bus=xhci.0']
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', *devices,
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\PAD.TXT', '-serial', f'file:{serial}',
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

    x, d, h, o = pads
    try:
        ready = wait(r'PAD: ready', args.timeout - 60)
        # all four in their slots before the first press
        attached = ready and wait(r'controller 045e:028e in slot \d', 15) and \
            wait(r'controller 054c:09cc in slot \d', 5) and wait(r'controller 1234:5678 in slot \d', 5) and \
            wait(r'controller 045e:02ea in slot \d', 5)
        if attached:
            for pad, packet in ((x, x360()), (d, ds4()), (h, generic()), (o, xone())):
                pad.listening.wait(5)
                pad.report(packet)
            time.sleep(1.0)
            x.report(x360(buttons=0x1001, lt=255, lx=-32768, ry=12345))     # A + d-pad up
            time.sleep(1.5)
            x.report(x360())
            d.report(ds4(face=0x20, shoulder=0x02, lx=255, r2=200, hat=4))  # cross, R1, d-pad down
            time.sleep(1.5)
            d.report(ds4())
            h.report(generic(buttons=0x0201, hat=6, x=0, y=255))            # button 1, button 10, hat left
            time.sleep(1.5)
            h.report(generic())
            o.report(xone(buttons4=0x20, buttons5=0x04, rt=1023, rx=20000))  # B, d-pad left, right trigger
            time.sleep(1.5)
            o.report(xone())
            time.sleep(1.0)
            x.unplug()
            time.sleep(2.0)
        wait(r'K64 autorun: result \S+ exit=', 45)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()

    log = text()

    def slot(ident):
        m = re.search(rf'controller {ident} in slot (\d)', log)
        return m[1] if m else '?'

    sx, sd, sh, so = slot('045e:028e'), slot('054c:09cc'), slot('1234:5678'), slot('045e:02ea')

    def state(slot_number, **want):
        for line in re.findall(rf'PAD: state slot={slot_number} (.*)', log):
            fields = dict(re.findall(r'(\w+)=(\S+)', line))
            if all(fields.get(k) == v for k, v in want.items()):
                return True
        return False

    rumble_x360 = bytes([0, 8, 0, 30000 >> 8, 50000 >> 8, 0, 0, 0])
    rumble_ds4 = (30000 >> 8, 50000 >> 8)
    rumbled = rumble_x360 in x.outputs if sx == '0' else \
        any(len(o) == 32 and o[0] == 5 and o[5] == rumble_ds4[0] and o[4] == rumble_ds4[1] for o in d.outputs)
    checks = [
        ('the test program started and is the input recipient', 'PAD: ready foreground=1' in log),
        ('four controllers got four different slots', len({sx, sd, sh, so} - {'?'}) == 4),
        ('Xbox 360: A + up, left trigger, sticks through XInput',
         state(sx, buttons='0x1001', lt='255', lx='-32768', ry='12345')),
        ('DualShock 4: cross, R1, d-pad down, R2, left stick', state(sd, buttons='0x1202', rt='200', lx='32767')),
        ('generic HID pad: buttons 1 and 10, hat left, stick down-left',
         state(sh, buttons='0x1014', lx='-32768', ly='-32768')),
        ('Xbox One: power-on sent, then B, d-pad left, right trigger, right stick',
         bytes([5, 0x20, 0, 1, 0]) in o.outputs and state(so, buttons='0x2004', rt='255', rx='20000')),
        ('DirectInput and winmm saw the controller too', 'PAD: dinput x=' in log and 'PAD: winmm x=' in log),
        ('rumble reached the controller in slot 0', (sx == '0' or sd == '0') and rumbled),
        ('unplugging is reported', f'PAD: disconnected slot={sx}' in log),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'gamepad: {len(checks) - failed}/{len(checks)} checks, serial log {serial}')
    for pad in pads:
        os.unlink(sockets / f'{pad.name}.sock')
    sockets.rmdir()
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
