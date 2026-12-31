#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bluetooth host stack on the host: the scripted controller, keyboard and mouse of tests/bt, and a short fuzz run,
both under ASan/UBSan. No radio, no guest."""
import pathlib
import subprocess
import sys
import tempfile

SHZ = pathlib.Path(__file__).resolve().parent.parent
BT = SHZ / "tests" / "bt"
STACK = sorted((SHZ / "win64" / "apps" / "bthsvc").glob("bt_*.c"))
FLAGS = ["-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all"]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        for name, sources, extra, args in (
                ("stack", [BT / "test_stack.c", BT / "sim.c"], [], []),
                ("fuzz", [BT / "fuzz.c", BT / "sim.c"], ["-DFUZZ_STANDALONE"], ["3000"])):
            exe = pathlib.Path(tmp) / name
            subprocess.run(["gcc", *FLAGS, *extra, *sources, *STACK, "-o", exe], check=True)
            subprocess.run([exe, *args], check=True, timeout=300)
    print("\nPASS Bluetooth host tests")


if __name__ == "__main__":
    sys.exit(main())
