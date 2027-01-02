#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Primitives of shzsmb.dll: the pinned Mbed TLS of tools/mbedtls.py compiled with dlls/shzsmb/smb_mbedtls_config.h
(AES, CMAC, CCM, GCM, MD5, SHA-2) into build/.../smbcrypto/libshzsmbcrypto.a, which only shzsmb.dll links."""
import runpy
import subprocess
from pathlib import Path

W64 = Path(__file__).resolve().parents[1]
CONFIG = W64 / "dlls" / "shzsmb"


def build(out_dir, cc="x86_64-w64-mingw32-gcc"):
    mbed = runpy.run_path(str(W64 / "tools" / "mbedtls.py"))
    out = Path(out_dir) / "smbcrypto"
    out.mkdir(parents=True, exist_ok=True)
    tree = mbed["unpack"](mbed["fetch"]())
    flags = ['-DMBEDTLS_CONFIG_FILE="smb_mbedtls_config.h"', "-I", str(CONFIG), "-isystem", str(tree / "include")]
    library = out / "libshzsmbcrypto.a"
    library.unlink(missing_ok=True)
    objects = []
    for name in ("aes", "aesni", "cipher", "cipher_wrap", "cmac", "ccm", "gcm", "md", "md5", "sha256", "sha512",
                 "platform", "platform_util", "constant_time"):
        obj = out / (name + ".o")
        subprocess.run([cc, *mbed["CFLAGS"], *flags, "-I", str(tree / "library"), "-c",
                        str(tree / "library" / (name + ".c")), "-o", str(obj)], check=True, cwd=out)
        objects.append(obj)
    subprocess.run([mbed["AR"], "rcs", str(library), *map(str, objects)], check=True)
    return {"cflags": flags, "libs": [library], "info": {"mbedtls": mbed["VERSION"], "license": "GPL-2.0-or-later"}}
