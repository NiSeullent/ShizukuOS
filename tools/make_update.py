#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Builds and signs a ShizukuOS system update package (format: shizukudos/abi/shz_slot.h).

  make_update.py keygen --key KEYFILE
      a new Ed25519 signing key (keep it outside the repository); prints the public key to build kernels with
      (SHIZUKU_UPDATE_PUBKEY=... python3 shizukudos/kbuild.py)
  make_update.py build --key KEYFILE --release N --esp ESP_IMAGE --out FILE.shzup
      packs the kernel, runtime image and boot manifest of an installer payload's esp.img; N must be greater than the
      release of the systems it updates (SHIZUKU_RELEASE at their build)

Nothing is published: the output is a local file that SHZUPDATE.EXE installs. Needs mtools and the `cryptography`
package."""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parents[1]
HEADER = struct.Struct("<8sIIQQQQ32s32s32s32s80x")
assert HEADER.size == 256
PAYLOAD_OFFSET = 512
MEMBERS = ("KERNEL64S.BIN", "WIN64.IMG", "SHZBOOT.MAN")
CAPS = (3 << 20, 128 << 20, 4096)


def public_hex(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def load_key(path):
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{path}: not an Ed25519 private key")
    return key


def keygen(path):
    path = Path(path).resolve()
    if path.is_relative_to(REPO):
        raise SystemExit("keep the signing key outside the repository")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)     # never overwrites an existing key
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    print(public_hex(key))


def package(key, release, kernel, runtime, manifest, name=""):
    parts = (kernel, runtime, manifest)
    for member, data, cap in zip(MEMBERS, parts, CAPS):
        if not data or len(data) > cap:
            raise SystemExit(f"{member}: {len(data)} bytes does not fit an update slot ({cap})")
    if not 0 < release < 2**63:
        raise SystemExit("the release number must be positive")
    text = name.encode("utf-8")[:31]
    head = HEADER.pack(b"SHZUPD01", 1, HEADER.size, release, len(kernel), len(runtime), len(manifest),
                       *(hashlib.sha256(d).digest() for d in parts), text)
    out = bytearray(head + key.sign(head))
    out += bytes(PAYLOAD_OFFSET - len(out))
    for data in parts:
        out += data + bytes(-len(data) % 512)
    return bytes(out)


def esp_member(esp, member):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / member
        subprocess.run(["mcopy", "-i", str(esp), f"::/SHZDOS/{member}", str(out)], check=True,
                       env={"MTOOLS_SKIP_CHECK": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        return out.read_bytes()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("--key", required=True)
    b = sub.add_parser("build")
    b.add_argument("--key", required=True)
    b.add_argument("--release", type=int, required=True)
    b.add_argument("--esp", required=True)
    b.add_argument("--name", default="")
    b.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.cmd == "keygen":
        keygen(args.key)
        return
    key = load_key(args.key)
    data = package(key, args.release, *(esp_member(args.esp, m) for m in MEMBERS),
                   name=args.name or f"release {args.release}")
    Path(args.out).write_bytes(data)
    print(f"{args.out}: release {args.release}, {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}")
    print(f"signed for systems built with SHIZUKU_UPDATE_PUBKEY={public_hex(key)}")


if __name__ == "__main__":
    sys.exit(main())
