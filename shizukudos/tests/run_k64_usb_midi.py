#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the USB MIDI driver of a Kernel64 guest with an emulated device.

QEMU has no MIDI device of its own, so one is emulated behind usb-redir: bulk endpoints, one input cable and two output
cables. The guest program writes and reads through NtShzSound; this side checks the packets that arrived and supplies
input. GUEST_RUN evidence, not HARDWARE.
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
CANCEL, BULK_TYPE = 21, 2


class Midi(pads.Pad):
    """A full-speed USB-MIDI 1.0 device: AudioControl plus MIDIStreaming with bulk endpoints."""

    def __init__(self):
        super().__init__('midi', 0x1209, 0x0001, (1, 3, 0), [(0x81, 64, 0), (0x01, 64, 0)])
        self.pending = []           # bulk IN requests of the guest, oldest first

    def device_descriptor(self):
        return struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x200, 0, 0, 0, 64, self.vendor, self.product, 0x100, 0, 1, 0, 1)

    def configuration(self):
        control = struct.pack('<BBBBBBBBB', 9, 4, 0, 0, 0, 1, 1, 0, 0) + struct.pack('<BBBHHBB', 9, 0x24, 1, 0x100, 9, 1, 1)
        streaming = struct.pack('<BBBBBBBBB', 9, 4, 1, 0, 2, 1, 3, 0, 0)
        streaming += struct.pack('<BBBHH', 7, 0x24, 1, 0x100, 7)
        streaming += struct.pack('<BBBBBBB', 7, 5, 0x01, 2, 64, 0, 0) + struct.pack('<BBBBBB', 6, 0x25, 1, 2, 1, 2)
        streaming += struct.pack('<BBBBBBB', 7, 5, 0x81, 2, 64, 0, 0) + struct.pack('<BBBBB', 5, 0x25, 1, 1, 3)
        body = control + streaming
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 2, 1, 0, 0x80, 50) + body

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 64
        for address, size, _ in self.endpoints:
            i = (address & 15) | (16 if address & 0x80 else 0)
            types[i], interfaces[i], sizes[i] = BULK_TYPE, 1, size
        self.send(pads.EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        self.send(pads.IFACE_INFO, struct.pack('<I', 2) + bytes([0, 1]).ljust(32, b'\0') +
                  bytes([1, 1]).ljust(32, b'\0') + bytes([1, 3]).ljust(32, b'\0') + bytes(32))
        self.send(pads.CONNECT, struct.pack('<BBBBHHH', 1, 0, 0, 0, self.vendor, self.product, 0x100))

    def handle(self, kind, payload, ident):
        if kind == pads.BULK:
            endpoint, _, low, stream, high = struct.unpack_from('<BBHIH', payload)
            if endpoint & 0x80:
                self.pending.append((ident, low | high << 16))
                self.listening.set()
            else:
                data = payload[10:]
                self.outputs.append(data)
                self.send(pads.BULK, struct.pack('<BBHIH', endpoint, pads.OK, len(data) & 0xffff, stream, len(data) >> 16),
                          ident)
        elif kind == CANCEL:
            self.pending = [p for p in self.pending if p[0] != ident]
        else:
            super().handle(kind, payload, ident)

    def control(self, payload, ident):
        endpoint, request, kind, _, value, index, length = struct.unpack_from('<BBBBHHH', payload)
        if kind == 0x80 and request == 6 and value >> 8 == 3:
            text = 'SHZ Test MIDI'.encode('utf-16-le')
            data = bytes([4, 3, 9, 4]) if not value & 0xff else bytes([2 + len(text), 3]) + text
            data = data[:length]
            self.send(pads.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, pads.OK, value, index, len(data)) + data,
                      ident)
            return
        super().control(payload, ident)

    def input(self, packets):
        """One bulk IN transfer answering the oldest waiting request."""
        end = time.monotonic() + 5
        while not self.pending and time.monotonic() < end:
            time.sleep(0.01)
        if not self.pending:
            return False
        ident, _ = self.pending.pop(0)
        data = b''.join(bytes(p) for p in packets)
        self.send(pads.BULK, struct.pack('<BBHIH', 0x81, pads.OK, len(data), 0, 0) + data, ident)
        return True


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\UMIDI.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_USBMIDI.EXE\r\ncmdline=T_USBMIDI.EXE run\r\n'
                                   b'cwd=C:\\SHZ\\TESTS\r\ntimeout=120\r\n')
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'UMIDI.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=300)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-midi')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)
    serial = args.out / 'serial.log'
    serial.unlink(missing_ok=True)
    device = Midi()
    sockets = Path(tempfile.mkdtemp(prefix='shzmidi-'))
    device.serve(sockets / 'midi.sock')
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
           '-chardev', f"socket,id=c0,path={sockets / 'midi.sock'}", '-device', 'usb-redir,chardev=c0,bus=xhci.0',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\UMIDI.TXT', '-serial', f'file:{serial}',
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

    supplied = False
    try:
        if wait(r'USBMIDI: listening', args.timeout - 60):
            # note on (channel 2), a SysEx of 8 bytes in three packets, a program change; then a cable that is not there
            supplied = device.input([(0x09, 0x91, 0x40, 0x50), (0x04, 0xf0, 0x01, 0x02)])
            supplied &= device.input([(0x04, 0x03, 0x04, 0x05), (0x05, 0xf7, 0, 0), (0x19, 0x90, 1, 1), (0, 0, 0, 0),
                                      (0x0c, 0xc2, 0x05, 0)])
        if wait(r'USBMIDI: unplug now', 60):
            time.sleep(1.0)
            device.unplug()
        wait(r'K64 autorun: result \S+ exit=', 90)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()

    log = text()
    for line in re.findall(r'^.*(?:PASS:|FAIL:|usb-midi|USBMIDI).*$', log, re.M):
        print('  ' + line.strip())
    packets = [bytes(t[i:i + 4]) for t in device.outputs for i in range(0, len(t), 4)]
    head = [bytes(p) for p in ((0x09, 0x90, 0x3c, 0x64), (0x09, 0x90, 0x3e, 0x65), (0x04, 0xf0, 0x7e, 0x7f),
                               (0x0f, 0xf8, 0, 0), (0x07, 0x09, 0x01, 0xf7), (0x08, 0x80, 0x3c, 0x00),
                               (0x1b, 0xb0, 0x07, 0x64))]
    notes = [p for p in packets if p[:2] == b'\x09\x92']
    checks = [
        ('the device was recognised', 'K64 usb-midi: 1209:0001, 1 input and 2 output port(s)' in log),
        ('notes, SysEx and both cables arrived as USB-MIDI packets', packets[:7] == head),
        ('all 3000 queued notes arrived in order',
         [p[2] for p in notes] == [i % 128 for i in range(3000)] and all(p[3] == 1 for p in notes)),
        ('input was supplied', supplied),
        ('every guest check passed', 'PASS: unplugging ends a waiting read' in log and not re.search(r'FAIL:', log)),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'usb midi: {len(checks) - failed}/{len(checks)} checks, serial log {serial}')
    (sockets / 'midi.sock').unlink(missing_ok=True)
    sockets.rmdir()
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
