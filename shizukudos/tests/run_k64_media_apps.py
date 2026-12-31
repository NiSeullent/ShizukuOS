#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Drive the multimedia programs in a real Kernel64 guest: each scenario boots QEMU, starts one program on generated
test files (a FAT32 volume, D:), sends keys over QMP and waits for the lines the program prints after each action.
A screendump is kept for every "shot" step. Evidence level: GUEST_RUN (QEMU), not hardware.

    python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py
    python3 shizukudos/tests/run_k64_media_apps.py [scenario ...] [--accel tcg]

Needs qemu-system-x86_64, mtools, mkfs.fat and Pillow."""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import qemu  # noqa: E402
from shzlib import BUILD  # noqa: E402

K64S, WIN64 = BUILD / "kernel64s", BUILD / "win64"


def make_photos(root):
    """Small pictures whose colours and sizes the checks below know."""
    from PIL import Image, ImageDraw
    pic = root / "PIC"
    pic.mkdir()
    img = Image.new("RGB", (640, 400), (30, 90, 200))
    d = ImageDraw.Draw(img)
    d.rectangle((80, 60, 560, 340), fill=(240, 200, 40))
    d.ellipse((220, 100, 420, 300), fill=(210, 40, 60))
    img.save(pic / "a1.png")
    # a portrait photograph stored sideways: EXIF orientation 6 must turn it upright
    img = Image.new("RGB", (600, 360), (20, 120, 60))
    ImageDraw.Draw(img).rectangle((0, 0, 120, 360), fill=(250, 250, 250))
    exif = Image.Exif()
    exif[0x010F], exif[0x0110], exif[0x0112] = "ShizukuCam", "Model One", 6
    sub = exif.get_ifd(0x8769)
    sub[0x9003], sub[0x8827] = "2026:12:30 10:20:30", 200
    img.save(pic / "a2.jpg", quality=92, exif=exif.tobytes())
    frames = [Image.new("RGB", (240, 160), c) for c in ((200, 0, 0), (0, 160, 0), (0, 0, 200))]
    frames[0].save(pic / "a3.gif", save_all=True, append_images=frames[1:], duration=400, loop=0)
    Image.new("RGB", (300, 200), (120, 60, 160)).save(pic / "a10.bmp")
    return pic


# Each step: ("wait", regex) | ("key", "ctrl+r") | ("shot", name) | ("sleep", seconds)
SCENARIOS = {
    "sapphire": {
        "image": "C:\\SHZ\\SYS64\\SAPPHIRE.EXE",
        "args": "D:\\PIC\\a1.png",
        "files": make_photos,
        "steps": [
            ("wait", r"SAPPHIRE OPENED path=D:\\PIC\\a1\.png format=png width=640 height=400 index=0 count=4"),
            ("wait", r"SAPPHIRE READY"), ("sleep", 2), ("shot", "open"),
            ("key", "right"), ("wait", r"OPENED path=D:\\PIC\\a2\.jpg format=jpeg width=360 height=600 .*orientation=6"),
            ("key", "ctrl+i"), ("wait", r"SAPPHIRE INFO exif=1 make=ShizukuCam model=Model One iso=200"),
            ("sleep", 2), ("shot", "exif"), ("key", "ctrl+i"),
            ("key", "right"), ("wait", r"SAPPHIRE ANIMATION frames=3"), ("wait", r"OPENED path=D:\\PIC\\a3\.gif"),
            ("key", "right"), ("wait", r"OPENED path=D:\\PIC\\a10\.bmp format=bmp width=300 height=200 index=3"),
            ("key", "home"), ("wait", r"OPENED path=D:\\PIC\\a1\.png"),
            ("key", "equal"), ("wait", r"SAPPHIRE ZOOM permille=\d{4}"), ("key", "ctrl+0"), ("wait", r"ZOOM permille=0"),
            ("key", "ctrl+r"), ("wait", r"SAPPHIRE EDIT op=rotate w=400 h=640"),
            ("key", "ctrl+z"), ("wait", r"SAPPHIRE UNDO w=640 h=400"),
            ("key", "ctrl+y"), ("wait", r"SAPPHIRE REDO w=400 h=640"),
            ("key", "s"), ("wait", r"SAPPHIRE EDIT op=sepia"), ("key", "b"), ("wait", r"op=blur"),
            ("key", "n"), ("wait", r"op=sharpen"), ("key", "h"), ("wait", r"op=fliph"),
            ("key", "ctrl+e"), ("sleep", 2), ("shot", "edit"), ("key", "ctrl+e"),
            ("key", "ctrl+s"), ("wait", r"SAPPHIRE SAVED path=D:\\PIC\\a1 \([^)]*\)\.png verified=1"),
            ("key", "t"), ("wait", r"SAPPHIRE GRID count=5"), ("sleep", 6), ("shot", "grid"),
            ("key", "esc"),
            ("key", "f11"), ("wait", r"FULLSCREEN on=1"), ("sleep", 3), ("shot", "full"),
            ("key", "esc"), ("wait", r"FULLSCREEN on=0"),
            ("key", "f5"), ("wait", r"SLIDESHOW on=1"), ("wait", r"SAPPHIRE OPENED"), ("sleep", 2), ("shot", "slide"),
            ("key", "esc"), ("wait", r"SLIDESHOW on=0"),
            ("key", "ctrl+g"), ("sleep", 2), ("key", "ret"), ("wait", r"SAPPHIRE GIF frames=5 "),
            ("key", "ctrl+b"), ("sleep", 2), ("key", "ret"), ("wait", r"SAPPHIRE CONVERTED saved=\d+ failed=0"),
            ("sleep", 2), ("shot", "end"),
        ],
    },
}


def qcodes(combo):
    names = {"ctrl": "ctrl", "shift": "shift", "alt": "alt"}
    return [{"type": "qcode", "data": names.get(k, k)} for k in combo.split("+")]


def mouse_move(q, dx, dy):
    """Relative PS/2 movement in small packets; the guest maps one count to one pixel."""
    while dx or dy:
        sx, sy = max(-100, min(100, dx)), max(-100, min(100, dy))
        q.call("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": sx}},
                                               {"type": "rel", "data": {"axis": "y", "value": sy}}]})
        dx, dy = dx - sx, dy - sy
        time.sleep(0.03)


def mouse_button(q, down):
    q.call("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": "left"}}]})
    time.sleep(0.3)


def mouse_drag(q, x1, y1, x2, y2):
    """Screen coordinates: park in the top left corner first, so the position is known."""
    mouse_move(q, -2000, -2000)
    time.sleep(0.2)
    mouse_move(q, x1, y1)
    time.sleep(0.3)
    mouse_button(q, True)
    if (x2, y2) != (x1, y1):
        mouse_move(q, x2 - x1, y2 - y1)
        time.sleep(0.3)
    mouse_button(q, False)


def run(name, spec, args):
    out = Path(args.out) / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = Path(tempfile.mkdtemp(prefix="shzapp"))
    try:
        root = work / "d"
        root.mkdir()
        spec["files"](root)
        (root / "K64RUN.TXT").write_text(
            f"image={spec['image']}\ncmdline={spec['image'].rsplit(chr(92), 1)[1]} {spec['args']}\ntimeout={args.timeout}\n",
            newline="\r\n")
        disk = work / "d.img"
        subprocess.run(["mkfs.fat", "-F", "32", "-C", str(disk), str(128 * 1024)], check=True, stdout=subprocess.DEVNULL)
        env = {"LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}
        subprocess.run(["mcopy", "-s", "-i", str(disk), *[str(p) for p in sorted(root.iterdir())], "::/"], check=True, env=env)
        serial = out / "serial.log"
        sock = work / "qmp.sock"
        cmd = [args.qemu, "-machine", "pc", "-accel", args.accel, "-cpu", "max", "-m", args.memory, "-nodefaults",
               "-vga", "std", "-display", "none", "-kernel", str(K64S / "boot.elf"), "-initrd", f"{K64S / 'KERNEL64S.BIN'},{WIN64 / 'WIN64.IMG'}",
               "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT",
               "-drive", f"file={disk},if=none,id=d0,format=raw", "-device", "ich9-ahci,id=ahci",
               "-device", "ide-hd,drive=d0,bus=ahci.0", "-serial", f"file:{serial}",
               "-qmp", f"unix:{sock},server=on,wait=off", "-no-reboot", *spec.get("qemu", [])]
        qlog = out / "qemu.log"
        proc = subprocess.Popen(cmd, stdout=qlog.open("wb"), stderr=subprocess.STDOUT)
        result = {"scenario": name, "steps_done": 0, "steps": len(spec["steps"]), "passed": False, "shots": []}
        try:
            q = qemu.QMP(sock, timeout=20)
            seen = 0
            for step in spec["steps"]:
                kind, value = step
                if kind == "wait":
                    deadline = time.time() + args.step_timeout
                    pattern = re.compile(value)
                    while True:
                        text = serial.read_text(errors="replace") if serial.exists() else ""
                        hit = pattern.search(text, seen)
                        if hit:
                            seen = hit.end()
                            break
                        if proc.poll() is not None or time.time() > deadline:
                            raise RuntimeError(f"no line matches {value!r}")
                        time.sleep(0.2)
                elif kind == "key":
                    q.call("send-key", {"keys": qcodes(value), "hold-time": 80})
                    time.sleep(args.key_gap)
                elif kind in ("click", "drag"):
                    mouse_drag(q, value[0], value[1], *(value[2:] or value[:2]))
                    time.sleep(args.key_gap)
                elif kind == "sleep":
                    time.sleep(value)
                elif kind == "shot":
                    ppm = work / f"{value}.ppm"
                    q.call("screendump", {"filename": str(ppm)})
                    from PIL import Image
                    Image.open(ppm).save(out / f"{value}.png")
                    result["shots"].append(f"{value}.png")
                result["steps_done"] += 1
            result["passed"] = True
        except (RuntimeError, OSError) as error:
            result["error"] = f"step {result['steps_done'] + 1}: {error}"
            try:
                q.call("screendump", {"filename": str(work / "fail.ppm")})
                from PIL import Image
                Image.open(work / "fail.ppm").save(out / "fail.png")
            except Exception:  # the failure above is the report; a missing screenshot does not replace it
                pass
        finally:
            proc.kill()
            proc.wait()
        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(f"{name}: {'PASS' if result['passed'] else 'FAIL'} {result['steps_done']}/{result['steps']}"
              + ("" if result["passed"] else f"  {result['error']}"))
        return result["passed"]
    finally:
        shutil.rmtree(work, ignore_errors=True)


SCENARIOS["sapphire_mouse"] = dict(SCENARIOS["sapphire"], steps=[
    ("wait", r"SAPPHIRE READY"), ("sleep", 3), ("key", "ctrl+e"), ("sleep", 3), ("shot", "panel"),
    ("drag", (200, 250, 420, 500)), ("wait", r"SAPPHIRE EDIT op=draw"), ("sleep", 2), ("shot", "draw"),
    ("click", (680, 524)), ("wait", r"SAPPHIRE EDIT op=resize w=160 h=100"),
    ("key", "ctrl+z"), ("wait", r"SAPPHIRE UNDO w=640 h=400"), ("sleep", 2),
    ("click", (848, 142)), ("sleep", 1), ("drag", (180, 260, 480, 520)),
    ("sleep", 2), ("key", "ret"),
    ("wait", r"SAPPHIRE EDIT op=crop"), ("sleep", 3), ("shot", "crop"), ("key", "ctrl+z"), ("wait", r"UNDO w=640 h=400"),
    ("key", "g"), ("wait", r"SAPPHIRE EDIT op=gray"), ("key", "i"), ("wait", r"SAPPHIRE EDIT op=invert"),
    ("key", "v"), ("wait", r"SAPPHIRE EDIT op=flipv"), ("sleep", 2),
    ("click", (708, 142)), ("sleep", 1), ("drag", (150, 250, 300, 330)), ("wait", r"EDIT op=draw tool=1"),
    ("click", (742, 142)), ("sleep", 1), ("drag", (120, 360, 260, 450)), ("wait", r"EDIT op=draw tool=2"),
    ("click", (778, 142)), ("sleep", 1), ("drag", (380, 260, 520, 360)), ("wait", r"EDIT op=draw tool=3"),
    ("click", (813, 142)), ("sleep", 1), ("click", (80, 230)), ("wait", r"EDIT op=fill pixels=\d{4,}"), ("sleep", 2),
    ("drag", (766, 396, 800, 396)), ("sleep", 4), ("key", "ctrl+s"), ("wait", r"SAPPHIRE SAVED .*verified=1"),
    ("sleep", 2), ("shot", "tools"),
])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scenario", nargs="*", help=f"default: all ({', '.join(SCENARIOS)})")
    ap.add_argument("--accel", default="kvm" if Path("/dev/kvm").exists() else "tcg")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--memory", default="1024")
    ap.add_argument("--timeout", type=int, default=900, help="seconds the guest program may run")
    ap.add_argument("--step-timeout", type=int, default=180)
    ap.add_argument("--key-gap", type=float, default=0.8)
    ap.add_argument("--out", default=str(BUILD / "media-apps"))
    args = ap.parse_args()
    names = args.scenario or list(SCENARIOS)
    ok = [run(n, SCENARIOS[n], args) for n in names]
    sys.exit(0 if all(ok) else 1)


if __name__ == "__main__":
    main()
