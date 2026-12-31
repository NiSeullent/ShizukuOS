#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest check of OpenGL, Vulkan and Direct3D: boots Kernel64 once per sample program (win64/gpu3d/tests) on a Bochs VGA
screen, has it run the program from a FAT32 disk (shz.autorun) and checks two things:

  1. the program's own checks of the pixels it read back through the API: "GPU3D: <api>: PASS";
  2. the pixels QEMU actually shows in the program's window (QMP screendump after GPU3D-READY) against the colours
     written down in this file for each scene, so a frame that renders but never reaches the screen still fails.

Needs kbuild.py, gpu3d/build.py (with dist and tests) and then win64/build.py, which packs the gpu3d DLLs into WIN64.IMG.
QEMU TCG and software rendering only: it says nothing about speed on real hardware.

  run_k64_gpu3d.py --out DIR [--only gl_test,vk_test]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
sys.path.insert(0, str(SHZ / "tools"))
import qemu  # noqa: E402
from shzlib import BUILD  # noqa: E402

TESTS = BUILD / "win64" / "gpu3d" / "tests"

# Window client coordinates -> colour on screen (the scenes are described in the test sources).
SCENES = {
    "gl_test": [(64, 150, 0x00ff00), (64, 90, 0x000000), (180, 90, 0x00ff00), (270, 70, 0xff8000), (8, 8, 0x404040)],
    "vk_test": [(10, 10, 0x000080), (160, 40, 0xf00808), (276, 210, 0x10e018), (43, 210, 0x1018e0)],
    "d3d9_test": [(64, 90, 0x00ff00), (64, 150, 0x000000), (180, 150, 0x00ff00), (260, 40, 0xff8000), (8, 8, 0x404040)],
    "d3d11_test": [(70, 55, 0x00ff00), (130, 55, 0x000000), (290, 220, 0x404040)],
    "d3d12_test": [(70, 180, 0x00ff00), (240, 60, 0x404040), (8, 8, 0x404040)],
    "ddraw_test": [(70, 70, 0x00ff00), (8, 8, 0x404040), (250, 190, 0xff8000)],
}
TOLERANCE = {"vk_test": 40}


def read_ppm(path):
    raw = path.read_bytes()
    fields, pos = [], 0
    while len(fields) < 4:
        while raw[pos:pos + 1].isspace():
            pos += 1
        start = pos
        while not raw[pos:pos + 1].isspace():
            pos += 1
        fields.append(raw[start:pos])
    width, height = int(fields[1]), int(fields[2])
    data = raw[pos + 1:]
    return width, height, lambda x, y: int.from_bytes(data[(y * width + x) * 3:(y * width + x) * 3 + 3], "big")


def near(got, want, tol):
    return all(abs((got >> s & 255) - (want >> s & 255)) <= tol for s in (0, 8, 16))


def run_one(name, args):
    out = args.out
    image, serial = out / f"{name}.img", out / f"{name}.serial.log"
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    image.unlink(missing_ok=True)
    serial.unlink(missing_ok=True)
    subprocess.run(["mkfs.vfat", "-F", "32", "-C", image, str(64 << 10)], check=True, capture_output=True)
    control = out / "K64RUN.TXT"
    exe = f"{name}.exe"
    control.write_bytes(f"image=D:\\{exe}\r\ncmdline={exe} hold\r\ntimeout={args.timeout}\r\n".encode())
    subprocess.run(["mcopy", "-o", "-i", image, TESTS / exe, control, "::"], check=True, env=env)
    result = {"program": name, "failures": []}
    with tempfile.TemporaryDirectory() as sock_dir:
        sock = Path(sock_dir) / "qmp.sock"
        cmd = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", str(args.memory),
               "-nodefaults", "-display", "none", "-vga", "std", "-kernel", BUILD / "kernel64s" / "boot.elf",
               "-initrd", f"{BUILD}/kernel64s/KERNEL64S.BIN,{BUILD}/win64/WIN64.IMG",
               "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT", "-serial", f"file:{serial}",
               "-qmp", f"unix:{sock},server=on,wait=off", "-no-reboot", "-device", "ahci,id=ahci0",
               "-drive", f"if=none,id=d0,file={image},format=raw,snapshot=on", "-device", "ide-hd,drive=d0,bus=ahci0.0"]
        proc = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        ready = None
        start = time.monotonic()
        try:
            while time.monotonic() - start < args.timeout and proc.poll() is None:
                text = serial.read_text(errors="replace") if serial.exists() else ""
                ready = next((l for l in text.splitlines() if "GPU3D-READY:" in l and l.endswith(tuple("0123456789"))), None)
                if ready or "K64 autorun: exit" in text:
                    break
                time.sleep(0.5)
            result["seconds"] = round(time.monotonic() - start, 1)
            if ready:
                time.sleep(2)      # let the window system put the last present on screen
                shot = out / f"{name}.ppm"
                q = qemu.QMP(sock, timeout=30)
                q.call("screendump", {"filename": str(shot)})
                q.close()
                x0, y0 = (int(v) for v in ready.split()[-2:])
                _, _, px = read_ppm(shot)
                for x, y, want in SCENES[name]:
                    got = px(x0 + x, y0 + y)
                    if not near(got, want, TOLERANCE.get(name, 3)):
                        result["failures"].append(f"screen ({x},{y}) is {got:06x}, expected {want:06x}")
            else:
                result["failures"].append("the program never reported GPU3D-READY")
        finally:
            proc.kill()
            proc.wait()
    text = serial.read_text(errors="replace") if serial.exists() else ""
    lines = [l[l.index("GPU3D"):] for l in text.splitlines() if "GPU3D" in l]
    result["output"] = lines
    result["failures"] += [l for l in lines if ": FAIL " in l]
    if not any(": PASS (" in l for l in lines):
        result["failures"].append("no PASS line from the program")
    result["pass"] = not result["failures"]
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only", help="comma separated test names")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per program")
    ap.add_argument("--memory", type=int, default=2048, help="guest MiB")
    args = ap.parse_args()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    names = args.only.split(",") if args.only else [n for n in SCENES if (TESTS / f"{n}.exe").is_file()]
    if not names:
        print("no sample program is built (gpu3d/build.py tests)")
        return 1
    results = [run_one(n, args) for n in names]
    (args.out / "result.json").write_text(json.dumps(results, indent=1) + "\n")
    for r in results:
        print(f"{r['program']}: {'PASS' if r['pass'] else 'FAIL'} ({r.get('seconds')} s)")
        for line in r["failures"][:8] + ([] if r["pass"] else r["output"][-12:]):
            print("   ", line)
    return 0 if all(r["pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
