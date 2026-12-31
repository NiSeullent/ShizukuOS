# SPDX-License-Identifier: GPL-2.0-only
"""Third-party objects of shzwlan.exe, called by win64/build.py (build_sys_apps): the primitives of the pinned Mbed TLS
release that win64/tools/mbedtls.py fetches and verifies, compiled with wlan_mbed_config.h. Mbed TLS is Apache-2.0 OR
GPL-2.0-or-later; this combination takes GPL-2.0-or-later."""
import hashlib
import json
import runpy
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1] / "tools"

# the library files the configuration needs (everything else would compile to nothing)
UNITS = ["aes", "aesni", "bignum", "bignum_core", "bignum_mod", "bignum_mod_raw", "cipher", "cipher_wrap", "cmac",
         "constant_time", "ecp", "ecp_curves", "ecp_curves_new", "md", "nist_kw", "pkcs5", "platform", "platform_util",
         "sha1", "sha256"]


def sources(tree):
    return [tree / "library" / f"{u}.c" for u in UNITS if (tree / "library" / f"{u}.c").is_file()]


def build(out_dir, cc="x86_64-w64-mingw32-gcc"):
    mbed = runpy.run_path(str(TOOLS / "mbedtls.py"))
    tree = mbed["unpack"](mbed["fetch"]())
    out = Path(out_dir) / "mbedtls-wlan"
    out.mkdir(parents=True, exist_ok=True)
    config = ["-DMBEDTLS_CONFIG_FILE=\"wlan_mbed_config.h\""]
    includes = ["-I", str(HERE), "-isystem", str(tree / "include")]
    flags = mbed["CFLAGS"]
    library = out / "libshzwlanmbed.a"
    key = hashlib.sha256()
    version = subprocess.run([cc, "-dumpfullversion"], capture_output=True, text=True, check=True).stdout
    key.update(json.dumps([mbed["SHA256"], flags, config, version, UNITS, str(tree)]).encode())
    key.update((HERE / "wlan_mbed_config.h").read_bytes())
    stamp = out / "stamp"
    if not (library.is_file() and stamp.is_file() and stamp.read_text() == key.hexdigest()):
        library.unlink(missing_ok=True)
        objects = []
        for source in sources(tree):
            obj = out / (source.stem + ".o")
            subprocess.run([cc, *flags, *config, *includes, "-I", str(tree / "library"), "-c", str(source), "-o", str(obj)],
                           check=True, cwd=out)
            objects.append(obj)
        subprocess.run([mbed["AR"], "rcs", str(library), *map(str, objects)], check=True)
        stamp.write_text(key.hexdigest())
    return {"cflags": [*config, *includes], "libs": [library]}
