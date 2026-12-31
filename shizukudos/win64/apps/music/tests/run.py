#!/usr/bin/env python3
"""Host test of the playlist and lyrics parsers, under ASan and UBSan."""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "t"
    subprocess.run(["gcc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-g", "-O1", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", str(HERE / "test_music_list.c"), "-o", str(exe)], check=True)
    sys.exit(subprocess.run([str(exe)]).returncode)
