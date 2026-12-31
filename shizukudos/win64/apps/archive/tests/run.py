#!/usr/bin/env python3
"""Host test of the disc image reader: list a generated image, then fuzz it under ASan and UBSan."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    tool = shutil.which("xorriso")
    if not tool:
        print("iso9660 host tests: SKIP (xorriso not installed)")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "root/docs").mkdir(parents=True)
        (tmp / "root/사진 모음").mkdir()
        (tmp / "root/readme.txt").write_text("hello\n")
        (tmp / "root/docs/long_file_name_example.bin").write_bytes(bytes(range(256)) * 300)
        (tmp / "root/사진 모음/a.jpg").write_text("x\n")
        subprocess.run([tool, "-as", "mkisofs", "-J", "-input-charset", "utf-8", "-o", str(tmp / "t.iso"),
                        str(tmp / "root")], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["gcc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-g", "-O1", "-fsanitize=address,undefined",
                        "-fno-sanitize-recover=all", str(HERE / "test_iso9660.c"), "-o", str(tmp / "t")], check=True)
        out = subprocess.run([str(tmp / "t"), str(tmp / "t.iso")], check=True, capture_output=True, text=True).stdout
        assert "docs/long_file_name_example.bin 76800" in out and "entries=5 skipped=0" in out, out
        print(out.strip().splitlines()[-1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
