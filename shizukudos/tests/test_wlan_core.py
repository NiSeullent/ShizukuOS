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
        k, abi = Path(d) / "sub" / "k", Path(d) / "sub" / "abi"
        sfs = Path(d) / "shizukufs" / "v1" / "libsfs"          # ../../shizukufs/... as seen from the kernel file
        for p in (k, abi, sfs):
            p.mkdir(parents=True)
        shutil.copy(SHZ.parent / "shizukufs" / "v1" / "libsfs" / "sfs.h", sfs / "sfs.h")
        (k / "sfs_mount.h").write_text("char sfsk_system_volume(int *writable);\n"
                                       "int sfsk_record_put(const char *, const char *, const void *, uint32_t, uint64_t *);\n"
                                       "int sfsk_record_get(const char *, const char *, void *, uint32_t, uint32_t *, uint64_t *);\n")
        for name in ("wlan_core.c", "wlan.h"):
            shutil.copy(SHZ / "kernel64" / name, k / name)
        shutil.copy(SHZ / "abi" / "shz_wlan.h", abi / "shz_wlan.h")
        shutil.copy(HERE / "test_wlan_core_stubs.h", k / "nic.h")
        (k / "auth_policy.h").write_text("int shz_auth_saw_force_allowed(process_t *);\n")
        shutil.copy(HERE / "test_wlan_core.c", k / "test_wlan_core.c")
        exe = Path(d) / "t"
        subprocess.run(["gcc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-missing-field-initializers",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-I", str(k),
                        str(k / "test_wlan_core.c"), "-o", str(exe)], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
