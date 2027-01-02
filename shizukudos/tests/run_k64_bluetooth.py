#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bluetooth in the standalone Kernel64 under QEMU: an emulated USB adapter (usb-redir) whose controller and remote
device are the simulator of tests/bt. One boot each:

  keyboard    btctl pairs it and waits for a key from it: xHCI class driver, syscall, shzlaunchd, BTHSVC,
              bluetoothapis, HID input.
  headphones  btctl pairs them and plays a tone with waveOut: the audio mixer, BTHSVC's SBC encoder and AVDTP. What
              the headphones received is decoded with the host's ffmpeg (if there is one) and must be that tone.
              Then their play button is pressed and must arrive as the media key: AVRCP, HID hand-over, hot key.
  voice       btctl pairs a headset with a microphone and records from it while playing a tone: HFP, the mixer's
              microphone, the voice link and the adapter's isochronous pipes, both ways. The tone must arrive at the
              headset over the voice link, its microphone's 1 kHz at the program, and a tone played afterwards must
              take the music path again.
  phone       btctl pairs it, waits for a file from it and sends the saved file back: RFCOMM, OBEX, both ways, and the
              files on disk. What the phone got back must be what it sent.
  settings    the Bluetooth page of the Settings app, driven with the PS/2 keyboard: search, pair the keyboard,
              disconnect. Checked by the commands that reach the controller; screenshots are kept for a person.
              Needs SHZSHELL.EXE in the image.

The controller and the devices are a model written from the specifications. No radio and no real adapter is used.

Needs a built kernel and build/shizukudos/win64/WIN64.IMG.
"""
import argparse
import array
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'tools'))
import qemu                    # noqa: E402
import shzlib                  # noqa: E402
import run_k64_gamepad as redir  # noqa: E402  (the usb-redir device side)

BULK_STATUS_CANCELLED = 1
CANCEL = 21
EVENT_MPS, BULK_MPS = 16, 64
START_ISO, STOP_ISO, ISO_STATUS, ISO_PACKET, ISO_TYPE = 12, 13, 14, 102, 1
ISO_MPS = 17                        # alternate setting 2 of interface 1, as on real adapters
KEYBOARD = '66:55:44:33:22:11'     # SIM_KB of tests/bt/sim.c
HEADPHONES = '76:65:54:43:32:21'   # SIM_HEADSET


class Dongle(redir.Pad):
    def __init__(self, sim):
        super().__init__('bt', 0x0a12, 0x0001, (0xe0, 0x01, 0x01), [], device_class=0xe0)
        self.endpoints = [(0x81, EVENT_MPS, 1), (0x82, BULK_MPS, 0), (0x02, BULK_MPS, 0)]
        self.sim = sim
        self.sim_lock = threading.Lock()
        self.flow = threading.Lock()
        self.bulk_wanted, self.bulk_ready = deque(), deque()
        self.events_early = deque()
        self.commands = self.acl_out = 0
        self.voice_out, self.voice_starts, self.voice_stops = 0, 0, 0
        self.voice = threading.Event()
        self.voice_data = b''                               # voice packets from the host, being reassembled
        self.opcodes = []
        threading.Thread(target=self.from_sim, daemon=True).start()
        threading.Thread(target=self.microphone, daemon=True).start()

    def device_descriptor(self):
        return struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x200, 0xe0, 0x01, 0x01, 64, self.vendor, self.product, 0x100,
                           0, 0, 0, 1)

    def configuration(self):
        body = struct.pack('<BBBBBBBBB', 9, 4, 0, 0, 3, 0xe0, 0x01, 0x01, 0)
        for address, size, interval in self.endpoints:
            body += struct.pack('<BBBBHB', 7, 5, address, 3 if interval else 2, size, interval)
        for alternate, size in enumerate((0, 9, ISO_MPS)):  # the voice interface
            body += struct.pack('<BBBBBBBBB', 9, 4, 1, alternate, 2, 0xe0, 0x01, 0x01, 0)
            for address in (0x83, 0x03):
                body += struct.pack('<BBBBHB', 7, 5, address, 1, size, 1)
        return struct.pack('<BBHBBBBB', 9, 2, 9 + len(body), 2, 1, 0, 0x80, 50) + body

    def announce(self):
        types, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        types[0] = types[16] = 0
        sizes[0] = sizes[16] = 64
        for address, size, interval in self.endpoints:
            i = (address & 15) | (16 if address & 0x80 else 0)
            types[i], intervals[i], sizes[i] = 3 if interval else 2, interval, size
        for i in (3, 19):
            types[i], intervals[i], interfaces[i], sizes[i] = ISO_TYPE, 1, 1, ISO_MPS
        self.send(redir.EP_INFO, bytes(types) + bytes(intervals) + bytes(interfaces) + struct.pack('<32H', *sizes))
        self.send(redir.IFACE_INFO, struct.pack('<I', 2) + bytes([0, 1]).ljust(32, b'\0') +
                  bytes([0xe0] * 2).ljust(32, b'\0') + bytes([0x01] * 2).ljust(32, b'\0') +
                  bytes([0x01] * 2).ljust(32, b'\0'))
        self.send(redir.CONNECT, struct.pack('<BBBBHHH', 1, 0xe0, 0x01, 0x01, self.vendor, self.product, 0x100))

    def to_sim(self, kind, data):
        with self.sim_lock:
            self.sim.stdin.write(struct.pack('<BH', kind, len(data)) + data)
            self.sim.stdin.flush()

    def microphone(self):
        """While the host listens, the headset talks at its own pace: 24 samples at 8 kHz every 3 ms."""
        while True:
            self.voice.wait()
            start, sent = time.monotonic(), 0
            while self.voice.is_set():
                due = int((time.monotonic() - start) * 1000 / 3)
                sent = max(sent, due - 40)                  # do not make up for a long stall
                if due > sent:
                    self.to_sim(0xf3, bytes([due - sent]))
                    sent = due
                time.sleep(0.01)

    def voice_in(self, data):
        for at in range(0, len(data), ISO_MPS):
            chunk = data[at:at + ISO_MPS]
            self.ids += 1
            self.send(ISO_PACKET, struct.pack('<BBH', 0x83, redir.OK, len(chunk)) + chunk, self.ids)

    def event(self, data):
        for at in range(0, len(data), EVENT_MPS):          # one interrupt transfer per USB packet
            chunk = data[at:at + EVENT_MPS]
            self.ids += 1
            self.send(redir.INTERRUPT, struct.pack('<BBH', 0x81, redir.OK, len(chunk)) + chunk, self.ids)

    def bulk_reply(self, ident, endpoint, status, data, length=None):
        length = len(data) if length is None else length   # an OUT reply reports the length and carries no bytes
        self.send(redir.BULK, struct.pack('<BBHIH', endpoint, status, length, 0, 0) + data, ident)

    def pump_bulk(self):
        with self.flow:
            while self.bulk_wanted and self.bulk_ready:
                self.bulk_reply(self.bulk_wanted.popleft(), 0x82, redir.OK, self.bulk_ready.popleft())

    def from_sim(self):
        out = self.sim.stdout
        while True:
            head = out.read(3)
            if len(head) < 3:
                return
            kind, length = struct.unpack('<BH', head)
            data = out.read(length)
            if kind == 3:
                if self.voice.is_set():
                    self.voice_in(data)
            elif kind == 4:
                if self.listening.is_set():
                    self.event(data)
                else:
                    self.events_early.append(data)
            else:
                with self.flow:
                    self.bulk_ready.extend(data[at:at + BULK_MPS] for at in range(0, len(data), BULK_MPS))
                self.pump_bulk()

    def handle(self, kind, payload, ident):
        if kind == START_ISO:
            self.send(ISO_STATUS, bytes([redir.OK, payload[0]]), ident)
            if payload[0] == 0x83:
                self.voice_starts += 1
                self.voice.set()
        elif kind == STOP_ISO:
            if payload[0] == 0x83:
                self.voice_stops += 1
                self.voice.clear()
            self.send(ISO_STATUS, bytes([redir.OK, payload[0]]), ident)
        elif kind == ISO_PACKET:                            # voice from the host, cut to the endpoint's size
            self.voice_data += payload[4:]
            while len(self.voice_data) >= 3:
                handle, length = struct.unpack_from('<HB', self.voice_data)
                if handle & 0xfff != 3:                     # lost a piece: look for the next header
                    self.voice_data = self.voice_data[1:]
                    continue
                if len(self.voice_data) < 3 + length:
                    break
                self.voice_out += 1
                self.to_sim(3, self.voice_data[:3 + length])
                self.voice_data = self.voice_data[3 + length:]
        elif kind == redir.SET_ALT and payload[0] == 1 and payload[1] == 0:
            self.voice.clear()
            self.voice_data = b''
            super().handle(kind, payload, ident)
        elif kind == redir.BULK:
            endpoint, _, length = struct.unpack_from('<BBH', payload)
            if endpoint & 0x80:
                with self.flow:
                    self.bulk_wanted.append(ident)
                self.pump_bulk()
            else:
                data = payload[10:]
                self.acl_out += 1
                self.bulk_reply(ident, endpoint, redir.OK, b'', len(data))
                self.to_sim(2, data)
        elif kind == CANCEL:
            with self.flow:
                if ident in self.bulk_wanted:
                    self.bulk_wanted.remove(ident)
                    self.bulk_reply(ident, 0x82, BULK_STATUS_CANCELLED, b'')
        else:
            super().handle(kind, payload, ident)
            if kind == redir.START_INT:
                while self.events_early:
                    self.event(self.events_early.popleft())

    def control(self, payload, ident):
        endpoint, request, kind, _, value, index, length = struct.unpack_from('<BBBBHHH', payload)
        if kind == 0x20 and request == 0:                  # an HCI command
            self.commands += 1
            self.opcodes.append(struct.unpack_from('<H', payload, 10)[0])
            self.send(redir.CONTROL, struct.pack('<BBBBHHH', endpoint, request, kind, redir.OK, value, index,
                                                 len(payload) - 10), ident)
            self.to_sim(1, payload[10:])
        else:
            super().control(payload, ident)


def build_sim(out):
    exe = out / 'simd'
    bt = HERE / 'bt'
    stack = sorted((HERE.parent / 'win64/apps/bthsvc').glob('bt_*.c'))
    subprocess.run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror', bt / 'simd.c', bt / 'sim.c', *stack,
                    '-o', exe], check=True)
    return exe


def archive(out, autorun):
    raw = (shzlib.BUILD / 'win64/WIN64.IMG').read_bytes()
    entries = {}
    for i in range(struct.unpack_from('<I', raw, 8)[0]):
        name, off, size = struct.unpack_from('<120sQQ', raw, 16 + i * 136)
        entries[name.split(b'\0', 1)[0].decode('ascii')] = raw[off:off + size]
    entries['\\SHZ\\BT.TXT'] = f'{autorun}cwd=C:\\SHZ\r\ntimeout=150\r\n'.encode('ascii')
    import importlib.util
    spec = importlib.util.spec_from_file_location('builder', HERE.parent / 'win64/build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    path = out / 'BT.IMG'
    path.write_bytes(builder.pack_archive(sorted(entries.items())))
    return path


def tone_in_voice(path):
    """The same for what the headset received over the voice link: 16-bit samples at 8 kHz."""
    raw = path.read_bytes() if path.exists() else b''
    samples = array.array('h', raw[:len(raw) // 2 * 2])
    seconds = crossings = 0
    for at in range(0, len(samples) - 800, 800):
        block = samples[at:at + 800]
        if all(max(block[i:i + 80]) > 3000 for i in range(0, 800, 80)):
            seconds += 0.1
            crossings += sum((a < 0) != (b < 0) for a, b in zip(block, block[1:]))
    return seconds, crossings / 2 / seconds if seconds else 0.0


def tone_in(sbc):
    """Seconds of the loud part of the received stream and its frequency, or None without an ffmpeg to decode it."""
    ffmpeg = shutil.which('ffmpeg', path='/usr/bin')
    if not ffmpeg or not sbc.exists():
        return None
    pcm = subprocess.run([ffmpeg, '-v', 'error', '-f', 'sbc', '-i', sbc, '-f', 's16le', '-'], capture_output=True)
    left = array.array('h', pcm.stdout[:len(pcm.stdout) // 4 * 4])[0::2]
    seconds = crossings = 0
    for at in range(0, len(left) - 4800, 4800):              # tenths of a second that are loud throughout
        block = left[at:at + 4800]
        if all(max(block[i:i + 480]) > 5000 for i in range(0, 4800, 480)):
            seconds += 0.1
            crossings += sum((a < 0) != (b < 0) for a, b in zip(block, block[1:]))
    return seconds, crossings / 2 / seconds if seconds else 0.0


class Machine:
    """One boot with the dongle plugged in: the simulator, the usb-redir device and QEMU."""

    def __init__(self, args, simulator, out, autorun, keyboard, phone=False, handsfree=False):
        out.mkdir(parents=True, exist_ok=True)
        self.media = out / 'received.sbc'
        self.media.unlink(missing_ok=True)
        self.voice = out / 'received.sbc.sco'
        self.voice.unlink(missing_ok=True)
        peer = [] if keyboard else [self.media]
        peer += ['phone'] if phone else ['handsfree'] if handsfree else []
        self.sim = subprocess.Popen([simulator, *peer], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        image = archive(out, autorun)
        self.serial = out / 'serial.log'
        self.serial.unlink(missing_ok=True)
        self.sockets = Path(tempfile.mkdtemp(prefix='shzbt-'))
        self.dongle = Dongle(self.sim)
        self.dongle.serve(self.sockets / 'bt.sock')
        kernel = shzlib.BUILD / 'kernel64s'
        cmd = [args.qemu, '-machine', 'pc', '-accel', args.accel, '-cpu', 'max', '-m', '512', '-nodefaults',
               '-display', 'none', '-vga', 'std', '-device', 'qemu-xhci,id=xhci',
               '-chardev', f'socket,id=bt,path={self.sockets}/bt.sock', '-device', 'usb-redir,chardev=bt,bus=xhci.0',
               '-kernel', str(kernel / 'boot.elf'), '-initrd', f"{kernel / 'KERNEL64S.BIN'},{image}",
               '-append', 'shz.noapps shz.autorun=C:\\SHZ\\BT.TXT', '-serial', f'file:{self.serial}',
               '-qmp', f'unix:{self.sockets}/qmp.sock,server=on,wait=off',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-no-reboot']
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.output = b''

    def text(self):
        return self.serial.read_text(errors='replace') if self.serial.exists() else ''

    def wait(self, good, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and self.proc.poll() is None:
            if good():
                return True
            time.sleep(0.3)
        return bool(good())

    def stop(self):
        self.proc.kill()
        self.output = self.proc.communicate()[0]
        self.sim.kill()
        self.sim.wait()
        for f in self.sockets.iterdir():
            f.unlink()
        self.sockets.rmdir()


def report(what, checks, m):
    failed = 0
    for name, good in checks:
        failed += not good
        print(f"{'PASS' if good else 'FAIL'}: {name}")
    if failed and m.output:
        print(m.output.decode(errors='replace')[-600:])
    print(f'bluetooth {what}: {len(checks) - failed}/{len(checks)} checks, {m.dongle.commands} commands, '
          f'{m.dongle.acl_out} ACL packets out, serial log {m.serial}')
    return failed


def settings(args, simulator):
    out = args.out / 'settings'
    m = Machine(args, simulator, out, 'image=C:\\SHZ\\SYS64\\SHZSHELL.EXE\r\n'
                                      'cmdline=SHZSHELL.EXE --settings bluetooth\r\n', keyboard=True)
    sent = m.dongle.opcodes
    seen = {}
    try:
        qmp = qemu.QMP(m.sockets / 'qmp.sock')

        def press(*keys):
            for key in keys:
                qmp.call('send-key', {'keys': [{'type': 'qcode', 'data': key}], 'hold-time': 40})
                time.sleep(0.5)

        def shot(name):
            qmp.call('screendump', {'filename': str(out / f'{name}.png'), 'format': 'png'})

        seen['service'] = m.wait(lambda: 'shzlaunchd: started shz.bluetooth' in m.text(), args.timeout)
        time.sleep(10)
        shot('1-opened')
        # sidebar -> search field -> "Bluetooth" switch -> "visible" switch -> "search for devices"
        press('tab', 'tab', 'tab', 'tab', 'ret')
        seen['search'] = m.wait(lambda: 0x0401 in sent, 20)
        time.sleep(4)
        shot('2-found')
        press('tab', 'ret')                               # "pair" of the one device found
        seen['pair'] = m.wait(lambda: 0x0405 in sent and 0x0413 in sent, 40)
        time.sleep(8)
        shot('3-paired')
        before = sent.count(0x0406)
        # the pair button is gone, so focus is on the sidebar again: the third row is now "disconnect"
        press('tab', 'tab', 'tab', 'tab', 'ret')
        seen['disconnect'] = m.wait(lambda: sent.count(0x0406) > before, 20)
        time.sleep(3)
        shot('4-disconnected')
        qmp.close()
    finally:
        m.stop()
    return report('settings', [
        ('opening the page started the service', seen.get('service', False)),
        ('"search" on the page started an inquiry', seen.get('search', False)),
        ('"pair" on the page paired the keyboard and encrypted the link', seen.get('pair', False)),
        ('"disconnect" on the page closed the link', seen.get('disconnect', False)),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', m.text())),
    ], m)


def settings_files(args, simulator):
    """The page with a phone: pair it, receive a file into Downloads, then pick that file and send it back."""
    out = args.out / 'settings-files'
    m = Machine(args, simulator, out, 'image=C:\\SHZ\\SYS64\\SHZSHELL.EXE\r\n'
                                      'cmdline=SHZSHELL.EXE --settings bluetooth\r\n', keyboard=False, phone=True)
    sent = m.dongle.opcodes
    expect = bytes((i * 7 + (i >> 8)) & 0xff for i in range(30000))
    seen = {}
    try:
        qmp = qemu.QMP(m.sockets / 'qmp.sock')

        def press(*keys):
            for key in keys:
                qmp.call('send-key', {'keys': [{'type': 'qcode', 'data': key}], 'hold-time': 40})
                time.sleep(0.5)

        def shot(name):
            qmp.call('screendump', {'filename': str(out / f'{name}.png'), 'format': 'png'})

        m.wait(lambda: 'shzlaunchd: started shz.bluetooth' in m.text(), args.timeout)
        time.sleep(10)
        press('tab', 'tab', 'tab', 'tab', 'ret')          # search
        m.wait(lambda: 0x0401 in sent, 20)
        time.sleep(4)
        press('tab', 'ret')                               # pair the phone
        m.wait(lambda: 0x0405 in sent and 0x0413 in sent, 40)
        time.sleep(8)
        shot('1-paired')
        # sidebar, search field, switch, visible, disconnect, send, forget, "receive"
        press(*['tab'] * 7, 'ret')
        time.sleep(3)
        shot('2-waiting')
        m.dongle.to_sim(0xf2, b'\x00')
        time.sleep(8)
        shot('3-received')
        press(*['tab'] * 5, 'ret')                        # "pick a file" to send
        time.sleep(3)
        shot('4-picking')
        for _ in range(3):                                # back to "send" of the newest file: the one just received
            qmp.call('send-key', {'keys': [{'type': 'qcode', 'data': k} for k in ('shift', 'tab')], 'hold-time': 40})
            time.sleep(0.5)
        press('ret')
        seen['back'] = m.wait(lambda: m.media.exists() and m.media.stat().st_size >= len(expect), 30)
        time.sleep(3)
        shot('5-sent')
        qmp.close()
    finally:
        m.stop()
    return report('settings-files', [
        ('a file received and sent again on the page reached the phone unchanged',
         seen.get('back', False) and m.media.read_bytes() == expect),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', m.text())),
    ], m)


def boot(args, simulator, what):
    keyboard = what == 'keys'
    address = KEYBOARD if keyboard else HEADPHONES
    m = Machine(args, simulator, args.out / what,
                f'image=C:\\SHZ\\SYS64\\BTCTL.EXE\r\ncmdline=btctl pair {address} {what}\r\n', keyboard, what == 'files',
                what == 'voice')
    dongle, media, text = m.dongle, m.media, m.text
    try:
        end = time.monotonic() + args.timeout
        pressed = False
        while time.monotonic() < end and m.proc.poll() is None:
            log = text()
            if not pressed and 'Press play on the headphones.' in log:
                dongle.to_sim(0xf1, b'\x44')             # the play button
                pressed = True
            if not pressed and 'Waiting for a file.' in log:
                dongle.to_sim(0xf2, b'\x00')             # the phone sends one
                pressed = True
            if re.search(r'K64 autorun: result \S+ exit=', log):
                break
            if keyboard and 'Press A on the keyboard.' in log:
                dongle.to_sim(0xf0, b'\x04')             # press A ...
                time.sleep(0.2)
                dongle.to_sim(0xf0, b'\x00')             # ... and release it
            time.sleep(0.3)
        time.sleep(1.0)
    finally:
        m.stop()

    log = text()
    checks = [
        ('the adapter was recognised', 'K64 bluetooth: adapter 0a12:0001' in log),
        ('shzlaunchd started the service', re.search(r'shzlaunchd: started shz\.bluetooth', log) is not None),
        ('HCI commands reached the adapter', dongle.commands > 5),
        ('ACL data went out over the bulk pipe', dongle.acl_out > 3),
        ('the device was paired', 'Paired.' in log),
    ]
    if keyboard:
        checks.append(('a key from the Bluetooth keyboard arrived', 'Key A seen.' in log))
    elif what == 'files':
        sent = bytes((i * 7 + (i >> 8)) & 0xff for i in range(30000))
        checks.append(('the file from the phone was saved', 'Received hello.bin (30000 bytes).' in log))
        checks.append(('the saved file was sent back', 'Sent 30000 bytes.' in log))
        checks.append(('the phone got back what it had sent', media.read_bytes() == sent))
    elif what == 'voice':
        heard = re.search(r'Microphone: peak (\d+), (\d+) Hz\.', log)
        if heard:
            print(f'the program recorded peak {heard[1]} at {heard[2]} Hz')
        checks.append(("the headset's microphone was recorded", heard is not None and int(heard[1]) > 5000 and
                       900 <= int(heard[2]) <= 1100))
        seconds, hertz = tone_in_voice(m.voice)
        print(f'the headset received {seconds:.1f} s of tone at {hertz:.0f} Hz over the voice link '
              f'({dongle.voice_out} voice packets out)')
        checks.append(('what played while recording reached the headset as voice', 1.2 <= seconds <= 2.3 and
                       420 <= hertz <= 460))
        checks.append(('the voice pipes closed after recording', dongle.voice_starts >= 1 and
                       dongle.voice_stops >= 1 and 0x0406 in dongle.opcodes))
        tone = tone_in(media)
        if tone is None:
            print('SKIP: no host ffmpeg to decode what the headphones received')
        else:
            print(f'received {tone[0]:.1f} s of tone at {tone[1]:.0f} Hz as music')
            checks.append(('a tone played afterwards arrived as music', 1.5 <= tone[0] <= 2.6 and
                           420 <= tone[1] <= 460))
    else:
        checks.append(('the tone played to its end', 'Tone played.' in log))
        checks.append(("the headphones' play button arrived as a media key", 'Play/pause seen.' in log))
        tone = tone_in(media)
        if tone is None:
            print('SKIP: no host ffmpeg to decode what the headphones received')
        else:
            seconds, hertz = tone
            print(f'received {media.stat().st_size} bytes of SBC: {seconds:.1f} s of tone at {hertz:.0f} Hz')
            checks.append(('the headphones received the 440 Hz tone', 1.5 <= seconds <= 2.2 and 430 <= hertz <= 450))
    checks += [
        ('btctl exited cleanly', re.search(r'K64 autorun: result \S+ exit=0+ faulted=0', log) is not None),
        ('no kernel panic or exception', not re.search(r'PANIC|K64 EXCEPTION', log)),
    ]
    return report(what, checks, m)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--qemu', default=qemu.DEFAULT_QEMU)
    ap.add_argument('--accel', choices=('kvm', 'tcg'), default='tcg')
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--device', choices=('keyboard', 'headphones', 'voice', 'phone', 'settings', 'both', 'all'),
                    default='all')
    ap.add_argument('--out', type=Path, default=shzlib.BUILD / 'kernel64s' / 'bluetooth')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    simulator = build_sim(args.out)
    failed = 0
    if args.device in ('keyboard', 'both', 'all'):
        failed += boot(args, simulator, 'keys')
    if args.device in ('headphones', 'both', 'all'):
        failed += boot(args, simulator, 'tone')
    if args.device in ('voice', 'all'):
        failed += boot(args, simulator, 'voice')
    if args.device in ('phone', 'all'):
        failed += boot(args, simulator, 'files')
    if args.device in ('settings', 'all'):
        failed += settings(args, simulator)
        failed += settings_files(args, simulator)
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
