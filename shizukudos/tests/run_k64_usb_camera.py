#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the USB webcam driver and the camera app of a Kernel64 guest with an emulated camera.

QEMU has no webcam of its own, so a full-speed USB Video Class device with an isochronous endpoint is emulated behind
usb-redir: 160x120 YUY2 and 320x240 Motion-JPEG without Huffman tables. The guest program reads frames through
NtShzCamera and runs CAMERA.EXE; this side looks at the screen. GUEST_RUN evidence, not HARDWARE.
"""
import argparse
import importlib.util
import io
import json
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('gamepad', HERE / 'run_k64_gamepad.py')
pads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pads)
qemu, shzlib = pads.qemu, pads.shzlib
START_ISO, STOP_ISO, ISO_STATUS, ISO_PACKET = 12, 13, 14, 102
CANCEL, ISO_TYPE = 21, 1
PACKET = 1023
YUY2_GUID = b'YUY2' + bytes.fromhex('00001000800000aa00389b71')
# left half red, right half blue: what the app must show
RED, BLUE = (220, 30, 30), (30, 30, 220)


def jpeg_without_tables():
    picture = Image.new('RGB', (320, 240), RED)
    ImageDraw.Draw(picture).rectangle([160, 0, 319, 239], fill=BLUE)
    out = io.BytesIO()
    picture.save(out, 'JPEG', quality=90, optimize=False)
    data, at, kept = out.getvalue(), 2, bytearray(b'\xff\xd8')
    while data[at] == 0xff and data[at + 1] != 0xda:
        size = 2 + struct.unpack_from('>H', data, at + 2)[0]
        if data[at + 1] != 0xc4:
            kept += data[at:at + size]
        at += size
    return bytes(kept) + data[at:]


class Camera(pads.Pad):
    def __init__(self):
        super().__init__('camera', 0x1209, 0x0002, (14, 1, 0), [(0x81, PACKET, 1)])
        self.probe = bytearray(26)
        self.streaming = threading.Event()
        self.format = 1
        self.frames = {1: bytes([200, 128]) * (160 * 60) + bytes([50, 128]) * (160 * 60), 2: jpeg_without_tables()}
        self.started = self.stopped = 0
        threading.Thread(target=self.pump, daemon=True).start()

    def device_descriptor(self):
        return struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x200, 0, 0, 0, 64, self.vendor, self.product, 0x100, 0, 1, 0, 1)

    def configuration(self):
        def interface(number, alternate, endpoints, subclass):
            return struct.pack('<BBBBBBBBB', 9, 4, number, alternate, endpoints, 14, subclass, 0, 0)

        def frame(subtype, width, height, size):
            return (struct.pack('<BBBBBHHIIII', 30, 0x24, subtype, 1, 0, width, height, size * 8, size * 80, size, 666666) +
                    struct.pack('<BI', 1, 666666))
        body = interface(0, 0, 0, 1) + struct.pack('<BBBHHIBB', 13, 0x24, 1, 0x100, 13, 6000000, 1, 1)
        body += interface(1, 0, 0, 2)
        body += struct.pack('<BBBBHBBBBBBBBB', 15, 0x24, 1, 2, 0, 0x81, 0, 0, 0, 0, 0, 1, 0, 0)
        body += struct.pack('<BBBBB', 27, 0x24, 4, 1, 1) + YUY2_GUID + struct.pack('<BBBBBB', 16, 1, 0, 0, 0, 0)
        body += frame(5, 160, 120, 38400)
        body += struct.pack('<BBBBBBBBBBB', 11, 0x24, 6, 2, 1, 0, 1, 0, 0, 0, 0)
        body += frame(7, 320, 240, 153600)
        body += interface(1, 1, 1, 2) + struct.pack('<BBBBHB', 7, 5, 0x81, 5, PACKET, 1)
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 2, 1, 0, 0x80, 50) + body

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 64
        types[17], intervals[17], interfaces[17], sizes[17] = ISO_TYPE, 1, 1, PACKET
        self.send(pads.EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        self.send(pads.IFACE_INFO, struct.pack('<I', 2) + bytes([0, 1]).ljust(32, b'\0') +
                  bytes([14, 14]).ljust(32, b'\0') + bytes([1, 2]).ljust(32, b'\0') + bytes(32))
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

        def answer(data):
            self.send(pads.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, pads.OK, value, index, len(data)) + data,
                      ident)
        if kind == 0x80 and request == 6 and value >> 8 == 3:
            text = 'SHZ Test Camera'.encode('utf-16-le')
            data = bytes([4, 3, 9, 4]) if not value & 0xff else bytes([2 + len(text), 3]) + text
            answer(data[:length])
        elif kind == 0x21 and request == 1 and value >> 8 in (1, 2):      # SET_CUR probe or commit
            self.requests.append((kind, request, value, index, payload[10:]))
            data = payload[10:]
            self.probe[:len(data)] = data[:26]
            self.format = self.probe[2]
            struct.pack_into('<II', self.probe, 18, len(self.frames.get(self.format, b'')), PACKET)
            self.send(pads.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, pads.OK, value, index, len(data)), ident)
        elif kind == 0xa1 and request == 0x81:
            answer(bytes(self.probe[:length]))
        else:
            super().control(payload, ident)

    def pump(self):
        """Isochronous packets at about half the bus rate: the host side buffers them, so a slow sender only pauses."""
        frame_id, offset, image, sent, start = 0, 0, b'', 0, 0.0
        while True:
            if not self.streaming.is_set():
                self.streaming.wait()
                offset, image, sent, start = 0, b'', 0, time.monotonic()
            due = int((time.monotonic() - start) * 500)
            if due - sent > 40:
                sent = due - 40
            while sent < due and self.streaming.is_set():
                if offset >= len(image):
                    frame_id ^= 1
                    image, offset = self.frames.get(self.format, b''), 0
                part = image[offset:offset + PACKET - 2]
                offset += len(part)
                data = bytes([2, 0x80 | frame_id | (2 if offset >= len(image) else 0)]) + part
                self.ids += 1
                self.send(ISO_PACKET, struct.pack('<BBH', 0x81, pads.OK, len(data)) + data, self.ids)
                sent += 1
            time.sleep(0.004)


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\UCAM.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_USBCAM.EXE\r\ncmdline=T_USBCAM.EXE run\r\n'
                                  b'cwd=C:\\SHZ\\TESTS\r\ntimeout=180\r\n')
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'UCAM.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def screendump(path, target):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(str(path))
    stream = client.makefile('rwb')

    def call(command, **arguments):
        stream.write(json.dumps({'execute': command, 'arguments': arguments}).encode() + b'\n')
        stream.flush()
        while True:
            answer = json.loads(stream.readline())
            if 'return' in answer or 'error' in answer:
                return answer
    stream.readline()
    call('qmp_capabilities')
    call('screendump', filename=str(target))
    client.close()


def shows_picture(path):
    """Large areas of the two colours of the Motion-JPEG picture, red left of blue."""
    picture = Image.open(path).convert('RGB')
    found = {}
    for name, colour in (('red', RED), ('blue', BLUE)):
        xs = []
        for y in range(0, picture.height, 4):
            for x in range(0, picture.width, 4):
                if all(abs(a - b) < 24 for a, b in zip(picture.getpixel((x, y)), colour)):
                    xs.append(x)
        found[name] = (len(xs), sum(xs) / len(xs) if xs else 0)
    print(f'  screen: red {found["red"][0]} samples, blue {found["blue"][0]} samples')
    return found['red'][0] > 500 and found['blue'][0] > 500 and found['red'][1] < found['blue'][1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=300)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-camera')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)
    serial, shot = args.out / 'serial.log', args.out / 'screen.png'
    serial.unlink(missing_ok=True)
    shot.unlink(missing_ok=True)
    device = Camera()
    sockets = Path(tempfile.mkdtemp(prefix='shzcam-'))
    device.serve(sockets / 'cam.sock')
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
           '-chardev', f"socket,id=c0,path={sockets / 'cam.sock'}", '-device', 'usb-redir,chardev=c0,bus=xhci.0',
           '-qmp', f"unix:{sockets / 'qmp.sock'},server=on,wait=off",
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\UCAM.TXT', '-serial', f'file:{serial}',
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

    shown = False
    try:
        if wait(r'USBCAM: app showing', args.timeout - 60):
            screendump(sockets / 'qmp.sock', shot.with_suffix('.ppm'))
            Image.open(shot.with_suffix('.ppm')).save(shot)
            shown = shows_picture(shot)
        if wait(r'USBCAM: unplug now', 90):
            time.sleep(1.0)
            device.unplug()
        wait(r'K64 autorun: result \S+ exit=', 90)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()

    log = text()
    for line in re.findall(r'^.*(?:PASS:|FAIL:|K64 camera|USBCAM).*$', log, re.M):
        print('  ' + line.strip())
    checks = [
        ('the camera was recognised', 'K64 camera: 1209:0002, 2 mode(s)' in log),
        ('the stream was started and stopped', device.started >= 3 and device.stopped >= 2),
        ('the app showed the Motion-JPEG picture', shown),
        ('every guest check passed', 'PASS: no camera is listed' in log and not re.search(r'FAIL:', log)),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'usb camera: {len(checks) - failed}/{len(checks)} checks, serial log {serial}')
    for leftover in ('cam.sock', 'qmp.sock'):
        (sockets / leftover).unlink(missing_ok=True)
    sockets.rmdir()
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
