#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test of kernel64/pci.c: enumeration (and later configuration) against a modelled configuration space.

Builds tests/test_pci_walk.c with kernel64/pci.c (-DPCI_HOST_TEST, the real kernel headers) under ASan/UBSan.
No hardware and no port I/O.
"""
import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
from shzlib import BUILD, SHZ  # noqa: E402

CFLAGS = ["-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-DPCI_HOST_TEST",
          "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(BUILD / "pci_host"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "test_pci_walk"
    subprocess.run(["gcc", *CFLAGS, "-I", str(SHZ / "kernel64"), "-I", str(SHZ / "abi"),
                    str(HERE / "test_pci_walk.c"), str(SHZ / "kernel64" / "pci.c"), "-o", str(exe)], check=True)
    result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=120)
    sys.stdout.write(result.stdout + result.stderr)
    print("PASS" if result.returncode == 0 else "FAIL")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
