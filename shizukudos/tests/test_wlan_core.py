#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host build of kernel64/wlan_core.c (stub kernel around it, AddressSanitizer + UBSan) running test_wlan_core.c:
ownership, state rules, the receive filters and replay protection, and a random-frame fuzz of the receive path."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent


def main():
    with tempfile.TemporaryDirectory() as d:
        k, abi = Path(d) / "k", Path(d) / "abi"
        k.mkdir()
        abi.mkdir()
        for name in ("wlan_core.c", "wlan.h"):
            shutil.copy(SHZ / "kernel64" / name, k / name)
        shutil.copy(SHZ / "abi" / "shz_wlan.h", abi / "shz_wlan.h")
        shutil.copy(HERE / "test_wlan_core_stubs.h", k / "nic.h")
        (k / "auth_policy.h").write_text("int shz_auth_saw_force_allowed(process_t *);\n")
        shutil.copy(HERE / "test_wlan_core.c", k / "test_wlan_core.c")
        exe = Path(d) / "t"
        subprocess.run(["gcc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-I", str(k),
                        str(k / "test_wlan_core.c"), "-o", str(exe)], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
