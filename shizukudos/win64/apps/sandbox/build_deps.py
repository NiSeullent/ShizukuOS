# SPDX-License-Identifier: GPL-2.0-only
"""Third-party objects of sandbox.exe, called by win64/build.py (build_sys_apps): the pinned Mbed TLS build that
secur32 also uses. Mbed TLS is Apache-2.0 OR GPL-2.0-or-later; this combination takes GPL-2.0-or-later."""
import runpy
from pathlib import Path

W64 = Path(__file__).resolve().parents[2]


def build(out_dir, cc="x86_64-w64-mingw32-gcc"):
    third = runpy.run_path(str(W64 / "tools" / "mbedtls.py"))["build"](out_dir, cc)
    return {"cflags": [*third["cflags"], "-I", W64 / "dlls" / "secur32"], "libs": third["libs"]}
