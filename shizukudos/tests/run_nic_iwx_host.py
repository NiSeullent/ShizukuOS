#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host unit tests of the Intel Wi-Fi parsers (kernel64/nic_iwx_parse.c).

Compiles tests/test_nic_iwx.c + kernel64/nic_iwx_parse.c with the host gcc under ASan/UBSan and runs it. With
--firmware-dir the real linux-firmware files found there (iwlwifi-*.ucode, *.pnvm) are parsed too; they are only read,
and never belong in the repository.
"""
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
K64 = HERE.parent / "kernel64"

CFLAGS = ["-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-DIWX_HOST_TEST", "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--firmware-dir", type=Path, help="directory holding real firmware files to parse")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "test_nic_iwx"
        subprocess.run(["gcc", *CFLAGS, "-o", str(exe), str(HERE / "test_nic_iwx.c"), str(K64 / "nic_iwx_parse.c")],
                       check=True)
        cmd = [str(exe)]
        if args.firmware_dir:
            for f in sorted(args.firmware_dir.resolve().glob("iwlwifi-*.ucode")):
                cmd += ["--fw", str(f)]
            for f in sorted(args.firmware_dir.resolve().glob("iwlwifi-*.pnvm")):
                cmd += ["--pnvm", str(f)]
        return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main())
