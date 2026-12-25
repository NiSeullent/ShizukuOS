#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HOST PREVIEW of the native shell under Wine + Xvfb: build, run, drive with input, take screenshots.

  python3 tools/host_preview.py --out /tmp/shell-preview [--theme Slade] [--size 1280x800] [--script steps.txt]

Uses the real shell sources with the GDI text backend (src/text_gdi.c) over the host's Noto Sans CJK KR, plus
preview/preview_stubs.c for the two calls Wine lacks, so the build needs no pinned FreeType inputs. It shows layout, colour and input behaviour on a Windows API implementation that is
NOT ShizukuOS: evidence grade HOST_TESTED at most, never GUEST_RUN and never a substitute for build.py.

Script lines: `shot NAME` | `click X Y` | `dclick X Y` | `rclick X Y` | `move X Y` | `key KEYSYM...` |
`type TEXT` | `xinfo NAME` | `sleep SECONDS`. Without --script a single `shot desktop` is taken.
Needs: x86_64-w64-mingw32-gcc, wine, Xvfb, xdotool, ImageMagick `import`, a host Noto Sans CJK KR.
"""
import argparse, os, shlex, shutil, signal, subprocess, sys, time
from pathlib import Path
sys.dont_write_bytecode = True

SHELL = Path(__file__).resolve().parents[1]
REPO = SHELL.parents[1]
W64 = REPO / "shizukudos" / "win64"
CC = "x86_64-w64-mingw32-gcc"


def sources():
    """The exact translation units build.py compiles, so a new shell module cannot be silently left out."""
    text = (SHELL / "build.py").read_text()
    block = text[text.index("\nSOURCES = [") + 1:]
    return eval(block[block.index("["):block.index("]") + 1])


def build(out):
    obj = out / "obj"
    obj.mkdir(parents=True, exist_ok=True)
    common = ["-O1", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
              "-mno-red-zone", "-fno-ident", "-fno-tree-loop-distribute-patterns", "-Wno-unused-function",
              "-Wno-unused-parameter", "-Wno-cast-function-type", "-DSHZ_THEME_NATIVE", "-DSHZ_NO_EVIDENCE"]
    inc = ["-I", SHELL / "src", "-I", REPO / "integration" / "shizuku-font", "-I", SHELL / "font23-native",
           "-I", W64 / "crt", "-I", W64 / "include", "-I", W64 / "apps/elevate", "-I", REPO / "shizukudos/abi"]
    units = [(SHELL / "src" / s, []) for s in sources()]
    units += [(SHELL / "src/text_gdi.c", ['-DSHZ_TEXT_FACE=L"Noto Sans CJK KR"']),
              (SHELL / "tools/preview/preview_stubs.c", []), (W64 / "apps/elevate/secret.c", []),
              (W64 / "crt/shzcrt.c", [])]
    objs = []
    for src, extra in units:
        o = obj / (src.stem + ".o")
        rename = ["-DSetShellWindow=PreviewSetShellWindow"] if src.name == "desktop.c" else []
        if src.name == "desktop.c":
            rename += ["-Wno-attributes"]
        run([CC, *common, *rename, *extra, *inc, "-c", src, "-o", o])
        objs.append(o)
    rc, res = obj / "shell_ko.rc", obj / "shell_ko.res.o"
    run([sys.executable, SHELL / "tools/gen_rc.py", rc])
    run(["x86_64-w64-mingw32-windres", "-c", "65001", "-O", "coff", rc, res])
    exe = out / "shizuku-shell-preview.exe"
    run([CC, "-nostdlib", "-Wl,--entry,ShzStart", "-Wl,--subsystem,windows", *objs, res,
         "-lkernel32", "-luser32", "-lgdi32", "-lwinmm", "-ladvapi32", "-lgcc", "-o", exe])
    return exe


def run(cmd, **kw):
    cmd = [str(c) for c in cmd]
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode:
        sys.exit("failed: " + " ".join(cmd) + "\n" + (p.stdout + p.stderr)[-6000:])
    return p.stdout


def prepare_prefix(out, env, theme):
    prefix = Path(env["WINEPREFIX"])
    if not (prefix / "drive_c").is_dir():
        run(["wineboot", "-i"], env=env, timeout=300)
        run(["wineserver", "-w"], env=env, timeout=300)
    c = prefix / "drive_c"
    for name in ("Slade", "Flute", "Jade"):
        dst = c / "SHZ/SYSTEM/THEMES" / name
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy(SHELL / "themes" / name / "theme.ini", dst / "theme.ini")
    # Empty stand-ins so the menu and desktop list the bundled programs as they would with them installed. They
    # are not those programs: launching one in the preview fails, and the preview proves nothing about them.
    sys64 = c / "SHZ/SYS64"
    sys64.mkdir(parents=True, exist_ok=True)
    for name in ("SAPPHIRE.EXE", "MUZIK.EXE", "GAMES.EXE", "CALC.EXE", "PAINT.EXE", "ARCHIVE.EXE", "CLOCK.EXE",
                 "CHARMAP.EXE", "TASKMGR.EXE", "SYSINFO.EXE", "SNAKE.EXE", "REVERSI.EXE", "SUDOKU.EXE"):
        (sys64 / name).write_bytes(b"")
    e = out / "drive_e"
    (e / "SHZ/THEME").mkdir(parents=True, exist_ok=True)
    docs = e / "SHZ/DOCUMENTS"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "Projects").mkdir(exist_ok=True)
    (docs / "Pictures").mkdir(exist_ok=True)
    (docs / "welcome.txt").write_text("ShizukuOS\n", encoding="utf-8")
    (docs / "회의록.md").write_text("# 회의록\n", encoding="utf-8")
    link = prefix / "dosdevices" / "e:"
    if link.is_symlink():
        link.unlink()
    link.symlink_to(e)
    record = e / "SHZ/THEME/SELECT.CFG"
    if record.exists():
        record.unlink()
    return {"Slade": 0, "Flute": 1, "Jade": 2}[theme]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--theme", default="Slade", choices=("Slade", "Flute", "Jade"))
    ap.add_argument("--size", default="1280x800")
    ap.add_argument("--script")
    ap.add_argument("--display", default=":87")
    a = ap.parse_args()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    exe = build(out)
    # A minimal environment: Wine 9 aborts in its own startup with some large inherited environments.
    env = {"HOME": os.environ.get("HOME", "/root"), "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
           "WINEPREFIX": str(out / "prefix"), "WINEDEBUG": "-all", "DISPLAY": a.display,
           "WINEDLLOVERRIDES": "mscoree,mshtml="}
    xvfb = subprocess.Popen(["Xvfb", a.display, "-screen", "0", a.size + "x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shell = None
    try:
        time.sleep(1.0)
        slot = prepare_prefix(out, env, a.theme)
        if slot:
            # The shell's own persisted-selection record format is private to theme.c; select through the UI
            # would need coordinates, so the preview swaps the Slade slot file instead (colours/metrics only).
            src = (SHELL / "themes" / a.theme / "theme.ini").read_text()
            (out / "prefix/drive_c/SHZ/SYSTEM/THEMES/Slade/theme.ini").write_text(
                src.replace("name=" + a.theme, "name=Slade", 1))
        log = open(out / "shell.log", "wb")
        shell = subprocess.Popen(["wine", "explorer", "/desktop=shz," + a.size, str(exe)], env=env,
                                 stdout=log, stderr=subprocess.STDOUT)
        time.sleep(6.0)
        steps = Path(a.script).read_text().splitlines() if a.script else ["shot desktop"]

        def xdo(*args):
            run(["xdotool", *args], env=env, timeout=30)
        for line in steps:
            words = shlex.split(line, comments=True)
            if not words:
                continue
            op, rest = words[0], words[1:]
            if op == "shot":
                run(["import", "-window", "root", out / (rest[0] + ".png")], env=env, timeout=60)
            elif op in ("click", "dclick", "rclick"):
                xdo("mousemove", rest[0], rest[1])
                time.sleep(0.15)
                if op == "dclick":
                    xdo("click", "--repeat", "2", "--delay", "80", "1")
                else:
                    xdo("click", "3" if op == "rclick" else "1")
                time.sleep(0.8)
            elif op == "move":
                xdo("mousemove", rest[0], rest[1])
                time.sleep(0.5)
            elif op == "key":
                for k in rest:
                    xdo("key", k)
                    time.sleep(0.25)
            elif op == "type":
                xdo("type", "--delay", "40", " ".join(rest))
                time.sleep(0.6)
            elif op == "xinfo":                      # X window tree (geometry and stacking), for debugging
                (out / (rest[0] + ".txt")).write_text(run(["xwininfo", "-root", "-tree"], env=env, timeout=30))
            elif op == "sleep":
                time.sleep(float(rest[0]))
            else:
                sys.exit("unknown step: " + line)
        print("screenshots in", out)
    finally:
        subprocess.run(["wineserver", "-k"], env=env, capture_output=True)
        if shell:
            shell.wait(timeout=30)
        xvfb.send_signal(signal.SIGTERM)
        xvfb.wait(timeout=30)


if __name__ == "__main__":
    main()
