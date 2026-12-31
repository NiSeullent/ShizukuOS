#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test of the Sandbox vault: builds win64/apps/sandbox/vault.c against the pinned Mbed TLS release with ASan and
UBSan and runs sandbox_vault_test.c (wrong password, tamper, and a power cut at every disk operation)."""
import os
import runpy
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
W64 = HERE.parent / "win64"


def main():
    mbed = runpy.run_path(str(W64 / "tools" / "mbedtls.py"))
    tree = mbed["unpack"](mbed["fetch"]())
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        flags = ["-O2", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                 "-I", str(tree / "include"), "-I", str(tree / "library"), "-I", str(W64 / "apps" / "sandbox")]

        def compile_one(source, extra=("-w",)):
            obj = tmp / (source.stem + ".o")
            subprocess.run(["gcc", *flags, *extra, "-c", str(source), "-o", str(obj)], check=True)
            return obj

        with ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as pool:
            objects = list(pool.map(compile_one, sorted((tree / "library").glob("*.c"))))
        for source in (W64 / "apps" / "sandbox" / "vault.c", HERE / "sandbox_vault_test.c"):
            objects.append(compile_one(source, ("-std=c11", "-Wall", "-Wextra", "-Werror", "-D_DEFAULT_SOURCE")))
        exe = tmp / "vault_test"
        subprocess.run(["gcc", *flags, *map(str, objects), "-o", str(exe)], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
