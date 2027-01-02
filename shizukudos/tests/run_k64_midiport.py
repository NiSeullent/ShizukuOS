#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""USB MIDI ports through winmm in a Kernel64 guest, with the emulated device of run_k64_usb_midi.py.

The guest program (T_U_MIDIPORT.EXE) writes to both output ports and reads the input port; this side checks the USB-MIDI
packets that arrived and supplies input. GUEST_RUN evidence, not HARDWARE.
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
spec = importlib.util.spec_from_file_location('usbmidi', HERE / 'run_k64_usb_midi.py')
usb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(usb)
qemu, shzlib = usb.qemu, usb.shzlib


def archive(out):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\PORTS.TXT'] = (b'image=C:\\SHZ\\TESTS\\T_U_MIDIPORT.EXE\r\ncmdline=T_U_MIDIPORT.EXE run\r\n'
                                   b'cwd=C:\\SHZ\\TESTS\r\ntimeout=150\r\n')
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / 'PORTS.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=300)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'midiport')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    image = archive(args.out)
    serial = args.out / 'serial.log'
    serial.unlink(missing_ok=True)
    device = usb.Midi()
    sockets = Path(tempfile.mkdtemp(prefix='shzmidi-'))
    device.serve(sockets / 'midi.sock')
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
           '-chardev', f"socket,id=c0,path={sockets / 'midi.sock'}", '-device', 'usb-redir,chardev=c0,bus=xhci.0',
           '-audiodev', 'none,id=snd0', '-device', 'AC97,audiodev=snd0',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\PORTS.TXT', '-serial', f'file:{serial}',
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
        if wait(r'T_MIDIPORT: listening', args.timeout - 60):
            # note on (channel 2), a 7-byte SysEx with a clock byte in the middle, a program change
            supplied = device.input([(0x09, 0x91, 0x40, 0x50), (0x04, 0xf0, 0x01, 0x02)])
            supplied &= device.input([(0x0f, 0xf8, 0, 0), (0x04, 0x03, 0x04, 0x05), (0x05, 0xf7, 0, 0),
                                      (0x0c, 0xc2, 0x05, 0)])
        if wait(r'T_MIDIPORT: unplug now', 60):
            time.sleep(1.0)
            device.unplug()
        wait(r'K64 autorun: result \S+ exit=', 90)
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait()

    log = text()
    for line in re.findall(r'^.*(?:FAIL|t_u_midiport|T_MIDIPORT|usb-midi).*$', log, re.M):
        print('  ' + line.strip())
    packets = [bytes(t[i:i + 4]) for t in device.outputs for i in range(0, len(t), 4)]
    first = [bytes(p) for p in ((0x09, 0x90, 0x3c, 0x64), (0x09, 0x90, 0x3e, 0x65), (0x09, 0x90, 0x3c, 0x00),
                                (0x0c, 0xc0, 0x05, 0x00), (0x04, 0xf0, 0x7e, 0x7f), (0x07, 0x09, 0x01, 0xf7),
                                (0x19, 0x90, 0x40, 0x41))]
    offs = [p for p in packets if p[0] == 0x0b]
    checks = [
        ('both ports received the messages as USB-MIDI packets', packets[:7] == first),
        ('reset sent sustain off and all notes off on 16 channels',
         offs == [bytes((0x0b, 0xb0 | c, n, 0)) for c in range(16) for n in (64, 123)]),
        ('input was supplied', supplied),
        ('every guest check passed', re.search(r't_u_midiport: \d+ checks, 0 failed', log) is not None),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'midi ports: {len(checks) - failed}/{len(checks)} checks, serial log {serial}')
    (sockets / 'midi.sock').unlink(missing_ok=True)
    sockets.rmdir()
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
