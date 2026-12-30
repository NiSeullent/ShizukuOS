#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run kernel64/gfx_glass.c on the host with ASan and UBSan (GCC and Clang)."""
import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[3]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    out = ap.parse_args().out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = ROOT / "shizukudos/kernel64/tests/test_gfx_glass_host.c"
    ran = 0
    for cc in ("gcc", "clang"):
        if not shutil.which(cc):
            continue
        exe = out / f"glass_{cc}"
        subprocess.run([cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", str(source), "-o", str(exe)],
                       cwd=ROOT, check=True, timeout=300)
        result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=600)
        print(f"{cc}: {result.stdout}{result.stderr}", end="")
        if result.returncode or not result.stdout.startswith("PASS:"):
            raise SystemExit(f"{cc}: failed")
        ran += 1
    if not ran:
        raise SystemExit("no C compiler")
    print("HOST_TESTED: compositor pixel routines; guest not run here")


if __name__ == "__main__":
    main()
