#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise recording from a USB microphone in a Kernel64 guest without a sound card.

QEMU has no USB microphone of its own, so a full-speed USB Audio Class 1 microphone (16 kHz mono, as many webcams
have) is emulated behind usb-redir. It hears a 1 kHz tone of half full scale. The guest runs the winmm and WASAPI
recording test (T_U_WAVEIN.EXE), which measures the tone it gets. A second boot unplugs the microphone while it
records. GUEST_RUN evidence, not HARDWARE.
"""
import argparse
import importlib.util
import math
import re
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('gamepad', HERE / 'run_k64_gamepad.py')
pads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pads)
qemu, shzlib = pads.qemu, pads.shzlib
START_ISO, STOP_ISO, ISO_STATUS, ISO_PACKET = 12, 13, 14, 102
CANCEL, ISO_TYPE = 21, 1
RATE, PACKET, ENDPOINT = 16000, 34, 0x82
# one period of the tone
TONE = [round(16384 * math.sin(2 * math.pi * i / (RATE // 1000))) for i in range(RATE // 1000)]


class Microphone(pads.Pad):
    def __init__(self):
        super().__init__('microphone', 0x1209, 0x0003, (1, 1, 0), [(ENDPOINT, PACKET, 1)])
        self.streaming = threading.Event()
        self.started = self.stopped = 0
        threading.Thread(target=self.pump, daemon=True).start()

    def configuration(self):
        def interface(number, alternate, endpoints, subclass):
            return struct.pack('<BBBBBBBBB', 9, 4, number, alternate, endpoints, 1, subclass, 0, 0)
        control = struct.pack('<BBBBHBBHBB', 12, 0x24, 2, 1, 0x0201, 0, 1, 0, 0, 0)    # input terminal: microphone
        control += struct.pack('<BBBBBBBBB', 9, 0x24, 6, 2, 1, 1, 0x01, 0x00, 0)    # feature unit: mute
        control += struct.pack('<BBBBHBBB', 9, 0x24, 3, 3, 0x0101, 0, 2, 0)           # USB streaming terminal
        body = interface(0, 0, 0, 1) + struct.pack('<BBBHHBB', 9, 0x24, 1, 0x100, 9 + len(control), 1, 1) + control
        body += interface(1, 0, 0, 2) + interface(1, 1, 1, 2)
        body += struct.pack('<BBBBBH', 7, 0x24, 1, 3, 1, 1)
        body += struct.pack('<BBBBBBBB', 11, 0x24, 2, 1, 1, 2, 16, 1) + RATE.to_bytes(3, 'little')
        body += struct.pack('<BBBBHBBB', 9, 5, ENDPOINT, 0x05, PACKET, 1, 0, 0)
        body += struct.pack('<BBBBBH', 7, 0x25, 1, 1, 0, 0)
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 2, 1, 0, 0x80, 50) + body

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 64
        types[18], intervals[18], interfaces[18], sizes[18] = ISO_TYPE, 1, 1, PACKET
        self.send(pads.EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        self.send(pads.IFACE_INFO, struct.pack('<I', 2) + bytes([0, 1]).ljust(32, b'\0') +
                  bytes([1, 1]).ljust(32, b'\0') + bytes([1, 2]).ljust(32, b'\0') + bytes(32))
        self.send(pads.CONNECT, struct.pack('<BBBBHHH', 1, 0, 0, 0, self.vendor, self.product, 0x100))

    def handle(self, kind, payload, ident):
        if kind == START_ISO:
            self.send(ISO_STATUS, bytes([pads.OK, payload[0]]), ident)
            self.started += 1
            self.streaming.set()
        elif kind == STOP_ISO:
            self.streaming.clear()
            self.stopped += 1
            self.send(ISO_STATUS, bytes([pads.OK, payload[0]]), ident)
        elif kind == pads.SET_ALT and payload[1] == 0:
            self.streaming.clear()
            super().handle(kind, payload, ident)
        elif kind != CANCEL:
            super().handle(kind, payload, ident)

    def control(self, payload, ident):
        endpoint, request, kind, _, value, index, length = struct.unpack_from('<BBBBHHH', payload)
        if kind in (0x21, 0x22) and request == 1:                           # SET_CUR mute or sampling frequency
            self.requests.append((kind, request, value, index, payload[10:]))
            self.send(pads.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, pads.OK, value, index,
                                                len(payload) - 10), ident)
        else:
            super().control(payload, ident)

    def pump(self):
        """One packet of 16 samples a millisecond, as the bus would."""
        sent, start, sample = 0, 0.0, 0
        while True:
            if not self.streaming.is_set():
                self.streaming.wait()
                sent, start = 0, time.monotonic()
            due = int((time.monotonic() - start) * 1000)
            if due - sent > 100:
                sent = due - 100
            while sent < due and self.streaming.is_set():
                data = struct.pack('<16h', *(TONE[(sample + i) % len(TONE)] for i in range(16)))
                sample += 16
                self.ids += 1
                self.send(ISO_PACKET, struct.pack('<BBH', ENDPOINT, pads.OK, len(data)) + data, self.ids)
                sent += 1
            time.sleep(0.002)


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\UMIC.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_U_WAVEIN.EXE\r\ncmdline=T_U_WAVEIN.EXE usb\r\n'
                                  b'cwd=C:\\SHZ\\TESTS\r\ntimeout=150\r\n')
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'UMIC.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def boot(args, image, name, unplug):
    serial = args.out / f'serial-{name}.log'
    serial.unlink(missing_ok=True)
    device = Microphone()
    sockets = Path(tempfile.mkdtemp(prefix='shzmic-'))
    device.serve(sockets / 'mic.sock')
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
           '-chardev', f"socket,id=c0,path={sockets / 'mic.sock'}", '-device', 'usb-redir,chardev=c0,bus=xhci.0',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\UMIC.TXT', '-serial', f'file:{serial}',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def text():
        return serial.read_text(errors='replace') if serial.exists() else ''

    unplugged = False
    try:
        end = time.monotonic() + args.timeout
        while time.monotonic() < end and proc.poll() is None:
            if unplug and not unplugged and device.started >= 2:       # the second recording is running
                time.sleep(0.5)
                device.unplug()
                unplugged = True
            if re.search(r'K64 autorun: result \S+ exit=', text()):
                time.sleep(1.0)
                break
            time.sleep(0.1)
    finally:
        proc.kill()
        proc.wait()
        (sockets / 'mic.sock').unlink(missing_ok=True)
        sockets.rmdir()
    log = text()
    for line in re.findall(r'^.*(?:PASS:|FAIL:|K64 usb-audio|K64 audio|t_u_wavein|autorun: result).*$', log, re.M):
        print('  ' + line.strip())
    return log, device


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-mic')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)

    log, device = boot(args, image, 'record', False)
    log2, _ = boot(args, image, 'unplug', True)
    mute = [r for r in device.requests if r[0] == 0x21 and r[2] == 0x0100]
    rate = [r for r in device.requests if r[0] == 0x22 and r[3] == ENDPOINT]
    checks = [
        ('the microphone was recognised', 'K64 usb-audio: 1209:0003 microphone, 16000 Hz, 1 channel(s)' in log),
        ('it was unmuted and set to its rate', bool(mute) and mute[0][4] == b'\0' and
         bool(rate) and rate[0][4] == RATE.to_bytes(3, 'little')),
        ('it streams only while recording', device.started >= 5 and device.stopped >= 4),
        ('winmm measured the tone', 'PASS: the tone at its level' in log and 'PASS: 16 kHz stereo keeps the tone' in log),
        ('every guest check passed', 'PASS:' in log and 'FAIL:' not in log and
         re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('unplugging while recording was noticed', 'K64 usb-audio: microphone removed' in log2),
        ('the running recording still filled every buffer',
         re.search(r'microphone removed[\s\S]*PASS: every buffer full[\s\S]*PASS: close', log2) is not None),
        ('the program ended without a fault', re.search(r'K64 autorun: result \S+ exit=\S+ faulted=0', log2) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log + log2)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'usb mic: {len(checks) - failed}/{len(checks)} checks, serial logs in {args.out}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
