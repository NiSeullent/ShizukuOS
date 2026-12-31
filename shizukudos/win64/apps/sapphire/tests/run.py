#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and run Sapphire's host test under ASan and UBSan; check its GIF with an independent decoder when PIL exists."""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

with tempfile.TemporaryDirectory() as tmp:
    exe, gif = Path(tmp) / "test_sapphire", Path(tmp) / "out.gif"
    subprocess.run(["gcc", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-o", str(exe), str(HERE / "test_sapphire.c")], check=True)
    subprocess.run([str(exe), str(gif)], check=True)
    try:
        from PIL import Image
    except ImportError:
        sys.exit(0)
    image = Image.open(gif)
    assert image.size == (200, 120) and image.n_frames == 2
    first = image.convert("RGB")
    assert first.getpixel((10, 10)) == (255, 0, 0) and first.getpixel((150, 10)) == (0, 0, 255)
    image.seek(1)
    image.load()
    print("sapphire GIF decodes with PIL: PASS")
