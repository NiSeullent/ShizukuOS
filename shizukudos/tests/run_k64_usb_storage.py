#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""USB storage in the standalone Kernel64: QEMU's usb-storage stick on qemu-xhci, plugged and unplugged while
T_USBDISK.EXE runs.

By default the stick attaches at SuperSpeed; --high-speed gives the controller no USB 3 ports.
The stick is a raw image made here: an MBR with one FAT32 partition (mkfs.vfat, mtools). The guest reads the host's
file, writes its own, and survives the stick being pulled (QMP device_del) and put back (device_add). Afterwards the
image is checked from the host: fsck.vfat must find the file system clean and mtools must read the guest's files back.

Needs a built kernel and build/shizukudos/win64/WIN64.IMG, plus mkfs.vfat, fsck.vfat and mtools.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
import qemu  # noqa: E402
import shzlib  # noqa: E402

START, SECTORS = 2048, 128 * 2048                   # the partition: 64 MiB of FAT32
HELLO = b'hello from the host!\r\n'
ENV = dict(os.environ, MTOOLS_SKIP_CHECK='1')


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, env=ENV, **kw)


def make_stick(out):
    part = out / 'part.img'
    part.unlink(missing_ok=True)
    with part.open('wb') as f:
        f.truncate(SECTORS * 512)
    run(['mkfs.vfat', '-F', '32', '-s', '1', '-n', 'SHZUSB', '--invariant', str(part)])
    hello = out / 'HELLO.TXT'
    hello.write_bytes(HELLO)
    run(['mcopy', '-i', str(part), str(hello), '::HELLO.TXT'])
    mbr = bytearray(512)
    mbr[446:462] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x0c, b'\xfe\xff\xff', START, SECTORS)
    mbr[510:512] = b'\x55\xaa'
    stick = out / 'stick.img'
    with stick.open('wb') as f:
        f.write(mbr)
        f.seek(START * 512)
        f.write(part.read_bytes())
    return stick


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\USB.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_USBDISK.EXE\r\ncmdline=T_USBDISK.EXE hotplug\r\n'
                                 b'cwd=C:\\SHZ\\TESTS\r\ntimeout=200\r\n')
    spec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    path = out / 'USB.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


class Qmp:
    def __init__(self, path):
        end = time.monotonic() + 20
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.connect(str(path))
                break
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.1)
        self.file = self.sock.makefile('rw')
        self.file.readline()
        self.command('qmp_capabilities')

    def command(self, name, **arguments):
        self.file.write(json.dumps({'execute': name, 'arguments': arguments}) + '\n')
        self.file.flush()
        while True:
            reply = json.loads(self.file.readline())
            if 'error' in reply:
                raise RuntimeError(f'QMP {name}: {reply["error"]}')
            if 'return' in reply:
                return reply['return']


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=300)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-storage')
    ap.add_argument('--high-speed', action='store_true', help='no USB 3 ports: the stick connects at USB 2 speed')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    stick = make_stick(args.out)
    image = archive(args.out)
    serial = args.out / 'serial.log'
    serial.unlink(missing_ok=True)
    sockets = Path(tempfile.mkdtemp(prefix='shzusb-'))
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci' + (',p3=0' if args.high_speed else ''),
           '-drive', f'if=none,id=stick,format=raw,file={stick}',
           '-device', 'usb-storage,id=s0,bus=xhci.0,drive=stick,removable=on',
           '-qmp', f'unix:{sockets}/qmp.sock,server=on,wait=off',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\USB.TXT', '-serial', f'file:{serial}',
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
        qmp = Qmp(sockets / 'qmp.sock')
        if wait(r'USBDISK: pull', args.timeout - 60):
            qmp.command('device_del', id='s0')
            if wait(r'USBDISK: plug', 60):
                # the drive backend goes away with the device; make a new one on the same image
                time.sleep(1.0)
                qmp.command('blockdev-add', **{'driver': 'raw', 'node-name': 'again',
                                               'file': {'driver': 'file', 'filename': str(stick)}})
                qmp.command('device_add', driver='usb-storage', id='s1', bus='xhci.0', drive='again', removable=True)
                wait(r'K64 autorun: result \S+ exit=', 90)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()
        for f in sockets.iterdir():
            f.unlink()
        sockets.rmdir()

    log = text()
    part = args.out / 'after.img'
    part.write_bytes(stick.read_bytes()[START * 512:(START + SECTORS) * 512])
    fsck = subprocess.run(['fsck.vfat', '-n', str(part)], capture_output=True, text=True)

    def host_file(name):
        got = subprocess.run(['mtype', '-i', str(part), f'::{name}'], capture_output=True, env=ENV)
        return got.stdout if got.returncode == 0 else None

    big = bytes((i * 31 + (i >> 11)) & 255 for i in range(300 * 1024 + 123))
    guest = [line for line in log.splitlines() if line.startswith(('PASS:', 'FAIL:'))]
    checks = [
        ('the stick was recognised as a disk', re.search(r'K64 usb-storage: usb0: "QEMU', log) is not None),
        ('the guest program finished with every check passed',
         re.search(r'USBDISK: \d+ checks, 0 failed', log) is not None),
        ('the program exited cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('fsck.vfat finds the stick clean', fsck.returncode == 0),
        ("the host reads the guest's 300 KB file", host_file('GUEST.BIN') == big),
        ('the host reads the file in the new directory', host_file('A folder from the guest/note.txt') == b'note'),
        ('the write after replugging reached the stick', host_file('AGAIN.TXT') == b'second time'),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    for line in guest:
        print('  guest ' + line)
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    if fsck.returncode:
        print(fsck.stdout)
    print(f'usb storage: {len(checks) - failed}/{len(checks)} checks, serial log {serial}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
