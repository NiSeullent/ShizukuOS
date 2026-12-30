#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host tests of the Wi-Fi user space (win64/apps/shzwlan), built with AddressSanitizer and UBSan:
  vectors     the primitives and SAE against published IEEE 802.11 / RFC vectors (test_wlan_vectors.c)
  supplicant  the whole service logic against an independent reference access point (test_wlan_supplicant.py)
  fuzz        libFuzzer over every parser of outside input (test_wlan_fuzz.c), needs clang

    python3 shizukudos/tests/run_wlan_host.py [vectors] [supplicant] [fuzz [--seconds N]]
"""
import argparse
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SHZ = TESTS.parent
APP = SHZ / "win64" / "apps" / "shzwlan"
BUILD = Path(os.environ.get("WLAN_HOST_BUILD", SHZ.parent / "build" / "shizukudos" / "wlan-host"))
CORE = ["wlan_crypto.c", "wlan_ie.c", "wlan_profile.c", "wlan_sae.c", "wlan_sta.c", "wlan_svc.c", "wlan_wpa.c"]
SANITIZE = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]


def mbed_objects(cc, tag, extra):
    deps = runpy.run_path(str(APP / "build_deps.py"))
    mbed = runpy.run_path(str(SHZ / "win64" / "tools" / "mbedtls.py"))
    tree = mbed["unpack"](mbed["fetch"]())
    out = BUILD / tag
    out.mkdir(parents=True, exist_ok=True)
    flags = ["-O2", "-g", "-DMBEDTLS_CONFIG_FILE=\"wlan_mbed_config.h\"", "-I", str(APP), "-isystem", str(tree / "include")]
    objects = []
    config_time = (APP / "wlan_mbed_config.h").stat().st_mtime
    for source in deps["sources"](tree):
        obj = out / (source.stem + ".o")
        if not obj.is_file() or obj.stat().st_mtime < config_time:
            subprocess.run([cc, *extra, *flags, "-I", str(tree / "library"), "-c", str(source), "-o", str(obj)], check=True)
        objects.append(str(obj))
    return objects, flags


def build(cc, tag, extra, main_sources, name, objects_flags):
    objects, flags = objects_flags
    exe = BUILD / tag / name
    subprocess.run([cc, "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function", *extra, *flags,
                    *[str(p) for p in main_sources], *[str(APP / n) for n in CORE], *objects, "-o", str(exe)], check=True)
    return exe


def seeds(corpus):
    """One whole connection per kind of network, in the record format of test_wlan_fuzz.c."""
    kinds = {n: i for i, n in enumerate("EVENT BEACON AUTH ASSOC MSG1 MSG3 TICK REQUEST PROFILE BSS MGMT CONNECT "
                                        "SAE_COMMIT SAE_CONFIRM GROUP1".split())}

    def rec(kind, payload=b""):
        return bytes([kinds[kind]]) + len(payload).to_bytes(2, "little") + payload

    gtk = bytes([0xdd, 22, 0, 0x0f, 0xac, 1, 1, 0]) + bytes(range(16))
    igtk = bytes([0xdd, 28, 0, 0x0f, 0xac, 9, 4, 0]) + bytes(6) + bytes(range(16, 32))
    rsn2 = bytes([48, 26, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x80, 0, 0, 0,
                  0, 0x0f, 0xac, 6])
    rsn3 = bytes([48, 26, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 0, 0,
                  0, 0x0f, 0xac, 6, 244, 1, 0x20])
    tick = rec("TICK", bytes([100, 0]))
    flows = {
        "open": rec("BEACON", b"\0") + rec("CONNECT", b"\0") + tick + rec("AUTH") + rec("ASSOC") + tick,
        "wpa2": (rec("BEACON", b"\1") + rec("CONNECT", b"\1") + tick + rec("AUTH") + rec("ASSOC") + rec("MSG1") +
                 rec("MSG3", rsn2 + gtk + igtk) + rec("GROUP1", gtk + igtk) + rec("MGMT", bytes([0xd0, 3, 8, 0, 1, 2])) +
                 rec("MGMT", bytes([0xc0, 2, 7, 0])) + tick),
        "wpa3": (rec("BEACON", b"\2") + rec("CONNECT", b"\2") + tick + rec("SAE_COMMIT") + rec("SAE_CONFIRM") +
                 rec("ASSOC") + rec("MSG1") + rec("MSG3", rsn3 + gtk + igtk) + rec("GROUP1", gtk + igtk) + tick),
    }
    for name, data in flows.items():
        (corpus / ("seed-" + name)).write_bytes(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", nargs="*", choices=["vectors", "supplicant", "fuzz", []])
    ap.add_argument("--seconds", type=int, default=60, help="fuzzing time")
    args = ap.parse_args()
    what = args.what or ["vectors", "supplicant", "fuzz"]
    failed = []
    env = dict(os.environ, UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    if "vectors" in what or "supplicant" in what:
        deps = mbed_objects("gcc", "gcc", SANITIZE)
    if "vectors" in what:
        exe = build("gcc", "gcc", SANITIZE, [TESTS / "test_wlan_vectors.c"], "vectors", deps)
        if subprocess.run([str(exe)], env=env).returncode:
            failed.append("vectors")
    if "supplicant" in what:
        exe = build("gcc", "gcc", SANITIZE, [TESTS / "test_wlan_harness.c"], "harness", deps)
        if subprocess.run([sys.executable, str(TESTS / "test_wlan_supplicant.py"), str(exe)], env=env).returncode:
            failed.append("supplicant")
    if "fuzz" in what:
        if not shutil.which("clang"):
            failed.append("fuzz (clang is missing)")
        else:
            flags = ["-fsanitize=fuzzer-no-link,address,undefined", "-fno-sanitize-recover=undefined"]
            deps = mbed_objects("clang", "clang", flags)
            exe = build("clang", "clang", ["-fsanitize=fuzzer,address,undefined", "-fno-sanitize-recover=undefined"],
                        [TESTS / "test_wlan_fuzz.c"], "fuzz", deps)
            corpus = BUILD / "corpus"
            corpus.mkdir(exist_ok=True)
            seeds(corpus)
            for seed in sorted(corpus.glob("seed-*")):           # show that the seeds get through the handshakes
                print(seed.name, flush=True)
                subprocess.run([str(exe), str(seed)], env=dict(env, WL_FUZZ_STATE="1"), check=True,
                               stdout=subprocess.DEVNULL, stderr=None)
            if subprocess.run([str(exe), "-max_total_time=%d" % args.seconds, "-max_len=4096", "-timeout=20",
                               "-artifact_prefix=%s/" % BUILD, str(corpus)], env=env).returncode:
                failed.append("fuzz")
    print("wlan host tests:", "FAILED " + ", ".join(failed) if failed else "ok (%s)" % ", ".join(what))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
