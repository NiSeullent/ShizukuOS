#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test of the touch recogniser (kernel64/touch_gesture.c) under ASan and UBSan. No guest."""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "touch_gesture"
        subprocess.run(["gcc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-fno-sanitize-recover=all", "-o", str(exe), str(HERE / "tests/test_touch_gesture.c"),
                        str(HERE / "kernel64/touch_gesture.c")], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
