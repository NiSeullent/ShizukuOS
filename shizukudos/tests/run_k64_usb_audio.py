#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Play a tone in a Kernel64 guest with a USB speaker and listen to what reached it.

QEMU's usb-audio is a USB Audio Class 1 speaker whose output is written to a WAV file; an AC97 card is present too and
must stay silent while the speaker is plugged in. A second run unplugs the speaker during playback. GUEST_RUN
evidence, not HARDWARE.
"""
import argparse
import array
import importlib.util
import json
import re
import socket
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


def archive(out, mode):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\UAUDIO.TXT'] = (f'image=C:\\SHZ\\TESTS\\T_USBAUDIO.EXE\r\ncmdline=T_USBAUDIO.EXE {mode}\r\n'
                                    'cwd=C:\\SHZ\\TESTS\r\ntimeout=90\r\n').encode()
    bspec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(bspec)
    bspec.loader.exec_module(builder)
    path = out / f'UAUDIO-{mode}.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def samples(path):
    """Stereo 16-bit frames of a QEMU wav capture; the header may still hold length 0 if QEMU was stopped."""
    if not path.exists():
        return array.array('h'), array.array('h')
    data = array.array('h')
    raw = path.read_bytes()[44:]
    data.frombytes(raw[:len(raw) // 4 * 4])
    return data[0::2], data[1::2]


def loud(channel):
    """The part from the first to the last audible sample."""
    first = next((i for i, v in enumerate(channel) if abs(v) > 500), None)
    if first is None:
        return channel[0:0]
    last = next(i for i in range(len(channel) - 1, -1, -1) if abs(channel[i]) > 500)
    return channel[first:last + 1]


def pitch(channel, rate=48000):
    if len(channel) < rate // 10:
        return 0.0
    ups = sum(1 for a, b in zip(channel, channel[1:]) if a < 0 <= b)
    return ups * rate / len(channel)


def boot(args, mode, unplug):
    image = archive(args.out, mode)
    serial = args.out / f'serial-{mode}.log'
    usb_wav, pci_wav = args.out / f'usb-{mode}.wav', args.out / f'ac97-{mode}.wav'
    for p in (serial, usb_wav, pci_wav):
        p.unlink(missing_ok=True)
    qmp = Path(tempfile.mkdtemp(prefix='shzaudio-')) / 'qmp.sock'
    kernel = shzlib.BUILD / 'kernel64s'
    cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
           '-display', 'none', '-vga', 'std',
           '-audiodev', f'wav,id=usb,path={usb_wav},out.frequency=48000',
           '-audiodev', f'wav,id=pci,path={pci_wav},out.frequency=48000',
           '-device', 'AC97,audiodev=pci', '-device', 'qemu-xhci,id=xhci',
           '-device', 'usb-audio,id=speaker,audiodev=usb,bus=xhci.0',
           '-qmp', f'unix:{qmp},server,nowait',
           '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
           '-append', 'shz.noapps shz.autorun=C:\\SHZ\\UAUDIO.TXT', '-serial', f'file:{serial}',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def text():
        return serial.read_text(errors='replace') if serial.exists() else ''

    def wait(pattern, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and proc.poll() is None:
            if re.search(pattern, text()):
                return True
            time.sleep(0.1)
        return bool(re.search(pattern, text()))

    try:
        if unplug and wait(r'USBAUDIO: playing', args.timeout - 60):
            time.sleep(2.0)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(str(qmp))
            stream = client.makefile('rw')
            stream.readline()
            for command in ({'execute': 'qmp_capabilities'},
                            {'execute': 'device_del', 'arguments': {'id': 'speaker'}}):
                stream.write(json.dumps(command) + '\n')
                stream.flush()
                stream.readline()
            client.close()
        wait(r'K64 autorun: result \S+ exit=', args.timeout)
        time.sleep(1.0)
    finally:
        if proc.poll() is None:
            proc.terminate()                    # lets QEMU finish the wav files
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    return text(), samples(usb_wav), samples(pci_wav)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'usb-audio')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    log, (left, right), (pci_left, _) = boot(args, 'play', False)
    a, b = loud(left), loud(right)
    la, lb = len(a) / 48000.0, len(b) / 48000.0
    print(f'speaker: left {pitch(a):.0f} Hz for {la:.2f} s, right {pitch(b):.0f} Hz for {lb:.2f} s; '
          f'AC97 audible samples: {len(loud(pci_left))}')
    log2 = boot(args, 'unplug', True)[0]
    checks = [
        ('the speaker was recognised', 'K64 usb-audio: 46f4:0002 playback, 48000 Hz, 2 channel(s)' in log),
        ('the left channel carried 1000 Hz', abs(pitch(a) - 1000) < 30),
        ('the right channel carried 500 Hz', abs(pitch(b) - 500) < 15),
        ('about two seconds of sound arrived', 1.8 < la < 2.4),
        ('the AC97 card stayed silent', not len(loud(pci_left))),
        ('the program finished cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('unplugging during playback was noticed', 'K64 usb-audio: output device removed' in log2),
        ('playback still finished after unplugging',
         re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log2) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log + log2)),
    ]
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    print(f'usb audio: {len(checks) - failed}/{len(checks)} checks, serial logs in {args.out}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
