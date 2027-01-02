#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Builds the portable core of shzsmb.dll natively with ASan/UBSan and runs the unit tests; with --server also the interop
tests and the mutation fuzzer.

  run.py                                                       unit tests
  run.py --server 127.0.0.1:4450 --user U --password P         + interop (shares share, public, secret, hidden$) + fuzz

The server is not started here (docs/SMB.md has a Samba configuration)."""
import argparse
import os
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SMB = HERE.parent
W64 = SMB.parents[1]
MBED = ("aes", "aesni", "cipher", "cipher_wrap", "cmac", "ccm", "gcm", "md", "md5", "sha256", "sha512", "platform",
        "platform_util", "constant_time")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server")
    ap.add_argument("--user", default="smbtest")
    ap.add_argument("--password")
    ap.add_argument("--iterations", type=int, default=200000)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    out = a.out or Path(tempfile.mkdtemp(prefix="shzsmb-host-"))
    out.mkdir(parents=True, exist_ok=True)
    mbed = runpy.run_path(str(W64 / "tools" / "mbedtls.py"))
    tree = mbed["unpack"](mbed["fetch"]())
    san = ["-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    inc = ['-DMBEDTLS_CONFIG_FILE="smb_mbedtls_config.h"', "-I", str(SMB), "-isystem", str(tree / "include")]
    objs = []
    for name in MBED:
        objs.append(out / f"mbed_{name}.o")
        subprocess.run(["gcc", *san, "-w", *inc, "-I", str(tree / "library"), "-c", str(tree / "library" / f"{name}.c"),
                        "-o", str(objs[-1])], check=True)
    for name in ("smb_crypto", "ntlm", "smb2", "srvsvc"):
        objs.append(out / f"{name}.o")
        subprocess.run(["gcc", *san, "-Wall", "-Wextra", "-Werror", *inc, "-c", str(SMB / f"{name}.c"), "-o", str(objs[-1])],
                       check=True)

    def program(name):
        exe = out / name
        subprocess.run(["gcc", *san, "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-Wno-unused-variable", *inc,
                        str(HERE / f"{name}.c"), *map(str, objs), "-o", str(exe)], check=True)
        return str(exe)

    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1", UBSAN_OPTIONS="print_stacktrace=1")
    failed = subprocess.run([program("unit")], env=dict(env, ASAN_OPTIONS="detect_leaks=0")).returncode != 0
    interop, fuzz = program("interop"), program("fuzz")
    if a.server:
        host, port = a.server.rsplit(":", 1)
        # the test strings in interop.c are not freed: leak checking is for unit and fuzz
        ienv = dict(env, ASAN_OPTIONS="detect_leaks=0")
        common = [interop, host, port, a.user, a.password]
        failed |= subprocess.run(common, env=ienv).returncode != 0
        transcript = out / "guest-session.bin"
        failed |= subprocess.run([*common, str(transcript)], env=ienv).returncode != 0
        failed |= subprocess.run([fuzz, str(transcript), str(a.iterations)],
                                 env=dict(env, ASAN_OPTIONS="detect_leaks=1:allocator_may_return_null=1")).returncode != 0
    print("FAILED" if failed else "PASSED", f"(build in {out})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
