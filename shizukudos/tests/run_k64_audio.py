#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run a sound test in the standalone Kernel64 guest and measure what the emulated sound card actually played.

For recording (--test wavein) the card's microphone is fed a tone through SDL's "disk" audio driver instead.
QEMU's wav audio backend writes the device output to a file; the guest test reports through the serial console and this
runner then checks levels, frequencies, lengths and dropouts in that file. Needs numpy, mtools, and a finished
kbuild.py + win64/build.py. Evidence grade: GUEST_RUN (QEMU), never hardware.

  python3 shizukudos/tests/run_k64_audio.py [--card ac97|hda] [--test mix|midi|api|winmm|wasapi|dsound|xaudio2|beep|wavein]
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time
import wave
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402

CARDS = {"ac97": ["-device", "AC97,audiodev=snd0"],
         "hda": ["-device", "intel-hda", "-device", "hda-output,audiodev=snd0"]}


def make_disk(path, files):
    path.unlink(missing_ok=True)
    with path.open("wb") as f:
        f.truncate(64 << 20)
    subprocess.run(["mformat", "-i", str(path), "-F", "::"], check=True)
    for name, data in files.items():
        tmp = path.parent / name
        tmp.write_bytes(data)
        subprocess.run(["mcopy", "-i", str(path), str(tmp), "::" + name], check=True)


def microphone(out):
    """What the emulated microphone hears: a 1 kHz tone of half full scale, two minutes of 48 kHz stereo s16."""
    raw = out / "mic.raw"
    wave48 = np.round(16384 * np.sin(2 * np.pi * np.arange(48000) / 48.0)).astype("<i2")
    raw.write_bytes(np.repeat(wave48, 2).tobytes() * 120)
    return raw


def run_guest(out, image, card, timeout, extra=(), mic=None):
    k64 = BUILD / "kernel64s"
    control = f"image={image}\r\ntimeout={timeout}\r\n".encode()
    disk, wav, serial, qmp = out / "d.img", out / "played.wav", out / "serial.log", out / "qmp.sock"
    make_disk(disk, {"K64RUN.TXT": control})
    for p in (wav, serial, qmp):
        p.unlink(missing_ok=True)
    if mic is None:
        audiodev, devices, env = f"wav,id=snd0,path={wav},out.frequency=48000,out.channels=2,out.format=s16", CARDS[card], None
    else:
        audiodev = ("sdl,id=snd0,out.frequency=48000,out.channels=2,out.format=s16,"
                    "in.frequency=48000,in.channels=2,in.format=s16")
        devices = [d.replace("hda-output", "hda-duplex") for d in CARDS[card]]
        env = dict(os.environ, SDL_AUDIODRIVER="disk", SDL_DISKAUDIOFILEIN=str(mic),
                   SDL_DISKAUDIOFILE=str(out / "played.raw"))
    cmd = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", "512", "-nodefaults",
           "-display", "none", "-no-reboot", "-kernel", str(k64 / "boot.elf"),
           "-initrd", f"{k64 / 'KERNEL64S.BIN'},{BUILD / 'win64' / 'WIN64.IMG'}", "-serial", f"file:{serial}",
           "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT", "-qmp", f"unix:{qmp},server=on,wait=off",
           "-audiodev", audiodev, *devices,
           "-device", "ich9-ahci,id=ahci", "-drive", f"file={disk},if=none,id=d,format=raw",
           "-device", "ide-hd,drive=d,bus=ahci.0", *extra]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    deadline = time.time() + timeout + 120
    text = ""
    while time.time() < deadline and proc.poll() is None:
        text = serial.read_text(errors="replace") if serial.exists() else ""
        if "K64 autorun: result" in text:
            time.sleep(1.0)
            break
        time.sleep(0.5)
    if proc.poll() is None:                                     # a clean quit lets the wav header be written
        try:
            s = socket.socket(socket.AF_UNIX)
            s.connect(str(qmp))
            s.recv(4096)
            s.sendall(b'{"execute":"qmp_capabilities"}\n')
            s.recv(4096)
            s.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait()
    text = serial.read_text(errors="replace") if serial.exists() else ""
    return text, wav


def read_wav(path):
    with wave.open(str(path)) as w:
        assert w.getframerate() == 48000 and w.getnchannels() == 2 and w.getsampwidth() == 2
        data = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2")
    return data.reshape(-1, 2).astype(np.float64) / 32768.0


def parts(x, gap=0.2):
    """Stretches of sound separated by at least `gap` seconds of silence: (start, end) in frames."""
    loud = np.flatnonzero(np.abs(x).max(axis=1) > 0.003)
    if not loud.size:
        return []
    cut = np.flatnonzero(np.diff(loud) > gap * 48000)
    starts = np.concatenate(([loud[0]], loud[cut + 1]))
    ends = np.concatenate((loud[cut], [loud[-1]]))
    return [(int(a), int(b) + 1) for a, b in zip(starts, ends)]


def amplitude(x, hz):
    """Amplitude of the `hz` component (Hann window, so neighbouring tones do not leak in)."""
    w = np.hanning(len(x))
    t = np.arange(len(x)) / 48000.0
    return float(2 * abs(np.sum(x * w * np.exp(-2j * np.pi * hz * t))) / w.sum())


def longest_silence(x):
    quiet = np.abs(x).max(axis=1) < 0.001
    best = run = 0
    for q in quiet:
        run = run + 1 if q else 0
        best = max(best, run)
    return best / 48.0                                          # ms


def check(results, name, ok, detail):
    results.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}: {name}  [{detail}]")


def analyse_mix(x, results, card="ac97"):
    # QEMU's HDA model records nothing while the stream is stopped, so the pauses between the parts shrink there
    seg = parts(x, 0.2 if card == "ac97" else 0.04)
    check(results, "the parts were played separately", len(seg) >= 4, f"{[(round(a / 48000, 2), round(b / 48000, 2)) for a, b in seg]}")
    if len(seg) < 4:
        return
    (a0, a1), (b0, b1), (c0, c1) = seg[:3]
    # D: the mixer is killed half way; the parts after C up to the last two are this tone, with the restart's gap in it
    if len(seg) < 6:
        check(results, "parts D, E and F were played", False, f"{len(seg)} parts")
        return
    (e0, e1), (f0, f1) = seg[-2:]
    seg = seg[:-2]
    d = np.concatenate([x[a:b] for a, b in seg[3:]])
    heard = sum(amplitude(d[i:i + 4800, 0], 700) > 0.1 for i in range(0, len(d) - 4799, 4800)) / 10.0
    check(results, "D: 700 Hz before and after the mixer was killed", 1.6 <= heard <= 2.3, f"{heard:.1f} s of 2.0 s")
    gap = (len(x[seg[3][0]:seg[-1][1]]) - len(d)) / 48000.0
    check(results, "D: the restart interrupts for less than 2 s", gap < 2.0, f"{gap:.2f} s silent")
    mid = x[a0 + 9600:a1 - 9600]
    l440, r440 = amplitude(mid[:, 0], 440), amplitude(mid[:, 1], 440)
    l1k, r1k = amplitude(mid[:, 0], 1000), amplitude(mid[:, 1], 1000)
    gain = l440 / 0.3                                            # the card's own output level
    check(results, "A: both processes are in the mix", l440 > 0.1 and l1k > 0.05, f"440 L {l440:.3f}, 1000 L {l1k:.3f}")
    check(results, "A: 440 Hz stays on the left", r440 < l440 / 100, f"R {r440:.5f}")
    check(results, "A: the mono stream is on both sides at the right level",
          abs(r1k - l1k) < 0.005 and abs(l1k / gain - 0.2) < 0.01, f"{l1k / gain:.3f} {r1k / gain:.3f} (card gain {gain:.3f})")
    check(results, "A: length about 2 s", 1.95 < (a1 - a0) / 48000 < 2.6, f"{(a1 - a0) / 48000:.3f} s")
    check(results, "A: no dropouts", longest_silence(mid) < 2.0, f"longest silent run {longest_silence(mid):.2f} ms")
    spec = np.abs(np.fft.rfft(mid[:, 0] * np.hanning(len(mid))))
    f = np.fft.rfftfreq(len(mid), 1 / 48000)
    other = spec.copy()
    for hz in (440, 1000):
        other[(f > hz - 25) & (f < hz + 25)] = 0
    check(results, "A: nothing else above -55 dB", other.max() < spec.max() * 10 ** (-55 / 20),
          f"{20 * np.log10(other.max() / spec.max() + 1e-12):.1f} dB at {f[other.argmax()]:.0f} Hz")
    mid = x[b0 + 4800:b1 - 4800]
    a3k = amplitude(mid[:, 0], 3000)
    check(results, "B: float 96 kHz at half volume", abs(a3k / gain - 0.2) < 0.01, f"{a3k / gain:.3f} of 0.200 expected")
    check(results, "B: length about 1 s", 0.95 < (b1 - b0) / 48000 < 1.3, f"{(b1 - b0) / 48000:.3f} s")
    check(results, "B: no dropouts", longest_silence(mid) < 1.0, f"{longest_silence(mid):.2f} ms")
    mid = x[c0 + 4800:c1 - 4800]
    cl, cr = amplitude(mid[:, 0], 600), amplitude(mid[:, 1], 600)
    check(results, "C: the 5.1 centre reaches both speakers", abs(cl / gain - 0.212) < 0.01 and abs(cr - cl) < 0.005,
          f"{cl / gain:.3f} {cr / gain:.3f} of 0.212 expected")
    mid = x[e0 + 4800:e1 - 4800]
    el, er = amplitude(mid[:, 0], 800), amplitude(mid[:, 1], 800)
    check(results, "E: the balance setting silences the left side", el < 0.002 and abs(er / gain - 0.3) < 0.01,
          f"{el / gain:.4f} {er / gain:.3f} of 0.300")
    mid = x[f0 + 4800:f1 - 4800]
    half = amplitude(mid[:, 0], 900)
    check(results, "F: the program volume halves its sound", abs(half / gain - 0.2) < 0.01, f"{half / gain:.3f} of 0.200 expected")


def pitch(x):
    """The strongest frequency between 200 and 1000 Hz."""
    n = 1 << 18
    spec = np.abs(np.fft.rfft(x * np.hanning(len(x)), n))
    lo, hi = int(200 * n / 48000), int(1000 * n / 48000)
    return (lo + int(spec[lo:hi].argmax())) * 48000.0 / n


def analyse_midi(x, results, card="ac97"):
    seg = parts(x, 0.3 if card == "ac97" else 0.04)
    check(results, "four stretches of notes", len(seg) == 4, f"{[(round(a / 48000, 2), round(b / 48000, 2)) for a, b in seg]}")
    if len(seg) != 4:
        return
    # name, seconds it lasts, then (from, to, note frequency) windows inside it
    want = [("midiOut A4", 1.0, [(0.15, 0.85, 440.0)]),
            ("midiStream C5 E5", 1.0, [(0.1, 0.4, 523.25), (0.6, 0.9, 659.26)]),
            ("sequencer G4 B4", 1.5, [(0.15, 0.85, 392.0), (1.1, 1.4, 493.88)]),
            ("sequencer from 1000 ms", 0.5, [(0.1, 0.4, 493.88)])]
    for (a, b), (name, seconds, windows) in zip(seg, want):
        length = (b - a) / 48000
        check(results, f"{name}: length", seconds - 0.1 < length < seconds + 0.7, f"{length:.2f} s for {seconds} s of notes")
        for start, end, hz in windows:
            w = x[a + int(start * 48000):a + int(end * 48000), 0]
            got = pitch(w) if len(w) > 4800 else 0.0
            check(results, f"{name}: {hz:.0f} Hz", abs(got / hz - 1) < 0.015 and np.abs(w).max() > 0.02,
                  f"{got:.1f} Hz, peak {np.abs(w).max() if len(w) else 0:.3f}")


def analyse_wasapi(x, results, card="ac97"):
    p = parts(x, 0.3 if card == "ac97" else 0.04)          # QEMU's HDA model omits the time a stream is stopped
    check(results, "two tones, one after the other", len(p) == 2, f"{len(p)} parts")
    if len(p) != 2:
        return
    gain = None                                                  # the card's own output level, from A
    for (a, b), name, hz, seconds, amp in ((p[0], "A", 880, 1.5, 0.3), (p[1], "B", 660, 1.0, 0.15)):
        w = x[a:b]
        mid = w[len(w) // 10: -len(w) // 10]
        got = pitch(mid[:, 0])
        check(results, f"{name}: {hz} Hz", abs(got / hz - 1) < 0.01, f"{got:.1f} Hz")
        check(results, f"{name}: length about {seconds} s", abs((b - a) / 48000 - seconds) < 0.1, f"{(b - a) / 48000:.3f} s")
        level = amplitude(mid[:, 0], got)
        if gain is None:
            gain = level / amp
            check(results, f"{name}: level", 0.6 < gain < 1.05, f"{level:.3f} for {amp} written (card gain {gain:.3f})")
        else:
            check(results, f"{name}: the program volume halves it", abs(level / gain - amp) < 0.01,
                  f"{level / gain:.3f} of {amp} expected")
        check(results, f"{name}: no dropouts", longest_silence(mid) < 2.0, f"{longest_silence(mid):.2f} ms")


def analyse_dsound(x, results, card="ac97"):
    p = parts(x, 0.3 if card == "ac97" else 0.04)
    check(results, "five sounds, one after the other", len(p) == 5, f"{len(p)} parts")
    if len(p) != 5:
        return
    mids = [x[a:b][(b - a) // 10: -((b - a) // 10)] for a, b in p]
    lengths = [(b - a) / 48000 for a, b in p]
    for i, (name, hz, seconds, slack) in enumerate((("A", 880, 1.5, 0.12), ("B", 660, 1.0, 0.1), ("C", 660, 0.5, 0.1),
                                                    ("D", 770, 1.0, 0.12), ("E", 550, 0.5, 0.1))):
        side = 1 if name == "E" else 0
        got = pitch(mids[i][:, side])
        check(results, f"{name}: {hz} Hz", abs(got / hz - 1) < 0.01, f"{got:.1f} Hz")
        check(results, f"{name}: length about {seconds} s", abs(lengths[i] - seconds) < slack, f"{lengths[i]:.3f} s")
        check(results, f"{name}: no dropouts", longest_silence(mids[i]) < 2.0, f"{longest_silence(mids[i]):.2f} ms")
    gain = amplitude(mids[0][:, 0], 880) / 0.3                  # the card's own output level
    check(results, "A: level", 0.6 < gain < 1.05, f"card gain {gain:.3f}")
    b = amplitude(mids[1][:, 0], 660) / gain
    check(results, "B: -6 dB halves it", abs(b - 0.15) < 0.01, f"{b:.3f}")
    left, right = amplitude(mids[2][:, 0], 660) / gain, amplitude(mids[2][:, 1], 660) / gain
    check(results, "C: panned hard left", abs(left - 0.3) < 0.02 and right < 0.003, f"left {left:.3f} right {right:.3f}")
    d = amplitude(mids[3][:, 0], pitch(mids[3][:, 0])) / gain
    check(results, "D: one continuous tone", d > 0.27, f"{d:.3f} of 0.3 (a jump in phase would lower it)")
    left, right = amplitude(mids[4][:, 0], 550) / gain, amplitude(mids[4][:, 1], 550) / gain
    check(results, "E: at two metres, half as loud on the near side", abs(right - 0.15) < 0.015, f"right {right:.3f}")
    check(results, "E: much quieter on the far side", abs(left - 0.0225) < 0.006, f"left {left:.3f}")


def analyse_xaudio2(x, results, card="ac97"):
    p = parts(x, 0.3 if card == "ac97" else 0.04)
    check(results, "five sounds, one after the other", len(p) == 5, f"{len(p)} parts")
    if len(p) != 5:
        return
    mids = [x[a:b][(b - a) // 10: -((b - a) // 10)] for a, b in p]
    lengths = [(b - a) / 48000 for a, b in p]
    for i, (name, hz, seconds, slack) in enumerate((("A", 880, 1.5, 0.1), ("B", 660, 1.0, 0.1), ("C", 660, 0.5, 0.1),
                                                    ("D", 770, 1.0, 0.1), ("E", 550, 0.5, 0.1))):
        side = 1 if name == "E" else 0
        got = pitch(mids[i][:, side])
        check(results, f"{name}: {hz} Hz", abs(got / hz - 1) < 0.01, f"{got:.1f} Hz")
        check(results, f"{name}: length about {seconds} s", abs(lengths[i] - seconds) < slack, f"{lengths[i]:.3f} s")
        check(results, f"{name}: no dropouts", longest_silence(mids[i]) < 2.0, f"{longest_silence(mids[i]):.2f} ms")
    gain = amplitude(mids[0][:, 0], 880) / 0.3                  # the card's own output level
    check(results, "A: level", 0.6 < gain < 1.05, f"card gain {gain:.3f}")
    b = amplitude(mids[1][:, 0], 660) / gain
    check(results, "B: the submix volume halves it", abs(b - 0.15) < 0.01, f"{b:.3f}")
    left, right = amplitude(mids[2][:, 0], 660) / gain, amplitude(mids[2][:, 1], 660) / gain
    check(results, "C: left only", abs(left - 0.3) < 0.02 and right < 0.003, f"left {left:.3f} right {right:.3f}")
    d = amplitude(mids[3][:, 0], pitch(mids[3][:, 0])) / gain
    check(results, "D: one continuous tone", d > 0.27, f"{d:.3f} of 0.3 (a jump in phase would lower it)")
    left, right = amplitude(mids[4][:, 0], 550) / gain, amplitude(mids[4][:, 1], 550) / gain
    check(results, "E: on the right at half level", abs(right - 0.15) < 0.015 and left < 0.003, f"left {left:.3f} right {right:.3f}")


def analyse_beep(x, results, card="ac97"):
    p = parts(x, 0.3 if card == "ac97" else 0.2)
    check(results, "three sounds, one after the other", len(p) == 3, f"{len(p)} parts")
    if len(p) != 3:
        return
    assets = Path(__file__).resolve().parents[2] / "integration" / "shizuku-sound" / "assets"
    for (a, b), name in zip(p, ("ShizukuError", "ShizukuNotification", "ShizukuStartup")):
        with wave.open(str(assets / (name + ".wav"))) as w:
            rate, raw = w.getframerate(), np.frombuffer(w.readframes(w.getnframes()), "<i2") / 32768.0
        want = np.interp(np.arange(int(len(raw) * 48000 / rate)) / 48000.0, np.arange(len(raw)) / rate, raw)
        loud = np.flatnonzero(np.abs(want) > 0.003)
        want = want[loud[0]:loud[-1] + 1]
        got = x[max(0, a - 480):b + 480, 0]
        size = 1 << int(np.ceil(np.log2(len(want) + len(got))))
        corr = np.fft.irfft(np.fft.rfft(got, size) * np.conj(np.fft.rfft(want, size)), size)
        lag = int(corr[:len(got)].argmax())
        piece = got[lag:lag + len(want)]
        want = want[:len(piece)]
        same = float(np.dot(piece, want) / (np.linalg.norm(piece) * np.linalg.norm(want) + 1e-12))
        check(results, f"{name}: it is this sound", same > 0.95, f"correlation {same:.3f}")
        check(results, f"{name}: its length", abs((b - a) - len(want)) / 48000 < 0.12, f"{(b - a) / 48000:.3f} s")


TESTS = {"wavein": ("C:\\SHZ\\TESTS\\T_U_WAVEIN.EXE", "t_u_wavein", None),
         "beep": ("C:\\SHZ\\TESTS\\T_U_BEEP.EXE", "t_u_beep", analyse_beep),
         "xaudio2": ("C:\\SHZ\\TESTS\\T_U_XAUDIO2.EXE", "t_u_xaudio2", analyse_xaudio2),
         "dsound": ("C:\\SHZ\\TESTS\\T_U_DSOUND.EXE", "t_u_dsound", analyse_dsound),
         "wasapi": ("C:\\SHZ\\TESTS\\T_U_WASAPI.EXE", "t_u_wasapi", analyse_wasapi),
         "midi": ("C:\\SHZ\\TESTS\\T_U_MIDI.EXE", "t_u_midi", analyse_midi),
         "mix": ("C:\\SHZ\\TESTS\\T_U_MIX.EXE", "t_u_mix", analyse_mix),
         "api": ("C:\\SHZ\\TESTS\\T_U_AUDIO.EXE", "t_u_audio", None),
         "winmm": ("C:\\SHZ\\TESTS\\T_U_WINMM2.EXE", "t_u_winmm2", None)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--card", choices=tuple(CARDS), default="ac97")
    ap.add_argument("--test", choices=tuple(TESTS), default="mix")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--out", default=str(BUILD / "kernel64s" / "audio"))
    args = ap.parse_args()
    out = Path(args.out) / f"{args.test}-{args.card}"
    out.mkdir(parents=True, exist_ok=True)
    image, name, analyse = TESTS[args.test]
    mic = microphone(out) if args.test == "wavein" else None
    text, wav = run_guest(out, image, args.card, args.timeout, mic=mic)
    results = []
    for line in text.splitlines():
        if line.startswith(("PASS:", "FAIL:")) or name in line or "K64 autorun: result" in line:
            print("  guest|", line)
    check(results, "guest test passed", "result exited exit=0 " in text and "\nFAIL:" not in text and "PASS:" in text,
          "serial log")
    check(results, "no kernel panic", "PANIC" not in text, "serial log")
    if args.test == "wavein":                       # the guest skips levels when it hears nothing: not here
        for line in ("the tone at its level", "16 kHz stereo keeps the tone", "half level halves the tone"):
            check(results, "measured: " + line, f"PASS: {line}" in text, "serial log")
    if analyse is None:
        pass
    elif wav.exists() and wav.stat().st_size > 44:
        analyse(read_wav(wav), results, args.card)
    else:
        check(results, "the card played something", False, "no captured audio")
    failed = sum(not r["ok"] for r in results)
    shzlib.write_json(out / "result.json", {"card": args.card, "test": args.test, "checks": results, "failed": failed,
                                           "utc": shzlib.utc_now(), "evidence": "GUEST_RUN"})
    print(f"{len(results)} checks, {failed} failed ({out})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
