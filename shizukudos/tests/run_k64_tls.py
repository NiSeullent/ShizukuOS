#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest verification of Schannel TLS (win64/dlls/secur32) under QEMU: T_TLS.EXE against real TLS servers on the host.

The servers are Python's ssl module (OpenSSL), so the other end of every handshake is an independent implementation. A
fresh private PKI (root, intermediate, leaves, and a second root nobody trusts) is generated for each run; nothing on
the host is changed. A reduced copy of WIN64.IMG is composed in this runner's own directory: every self-check program
except T_HELLO, T_W64CON and T_TLS is left out, and the test root, the expected server certificate and the TLSHOST.TXT
marker that enables the network checks are added.

Prerequisites: python3 shizukudos/kbuild.py and python3 shizukudos/win64/build.py (with the Wine DLLs: crypt32 is the
ROOT store the test root is installed into). Needs the python "cryptography" package and qemu-system-x86_64.
"""
import argparse
import datetime
import ipaddress
import json
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402

K64S = BUILD / "kernel64s"
WIN64 = BUILD / "win64"
OUT = BUILD / "tls-test"
NAME = "tls.shizuku.test"
GUEST_MAC = "52:54:00:12:34:56"
KEEP = {"\\SHZ\\TESTS\\T_HELLO.EXE", "\\SHZ\\TESTS\\T_W64CON.EXE", "\\SHZ\\TESTS\\T_TLS.EXE"}


# ---------------------------------------------------------------------------------------------------------- PKI
def make_pki(out):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    day = datetime.timedelta(days=1)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(common):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])

    def issue(subject, public, issuer, signer, before, after, ca, san=None):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(public)
             .serial_number(x509.random_serial_number()).not_valid_before(before).not_valid_after(after)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
             .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=not ca,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                          encipher_only=False, decipher_only=False), critical=True))
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
        return b.sign(signer, hashes.SHA256())

    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM)

    def save(stem, chain, private):
        (out / f"{stem}.pem").write_bytes(b"".join(pem(c) for c in chain))
        (out / f"{stem}.key").write_bytes(private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def authority(label):
        root_key, inter_key = key(), key()
        root = issue(f"{label} Root", root_key.public_key(), f"{label} Root", root_key, now - 30 * day, now + 365 * day, True)
        inter = issue(f"{label} Intermediate", inter_key.public_key(), f"{label} Root", root_key, now - 30 * day,
                      now + 365 * day, True)
        return root, inter, inter_key

    root, inter, inter_key = authority("Shizuku TLS Test")
    other_root, other_inter, other_key = authority("Somebody Else")
    both = [x509.DNSName(NAME), x509.IPAddress(ipaddress.ip_address("10.0.2.2"))]
    issuer = "Shizuku TLS Test Intermediate"

    def leaf(stem, private, before, after, san, chain_inter=inter, signer=inter_key, issuer_name=issuer):
        cert = issue(NAME, private.public_key(), issuer_name, signer, before, after, False, san)
        save(stem, [cert, chain_inter], private)
        return cert

    good = leaf("good", key(), now - 2 * day, now + 90 * day, both)
    leaf("expired", key(), now - 20 * day, now - 10 * day, both)
    leaf("future", key(), now + 30 * day, now + 60 * day, both)
    leaf("untrusted", key(), now - 2 * day, now + 90 * day, both, other_inter, other_key, "Somebody Else Intermediate")
    leaf("ecdsa", ec.generate_private_key(ec.SECP256R1()), now - 2 * day, now + 90 * day, [x509.DNSName(NAME)])
    (out / "root.pem").write_bytes(pem(root))
    return root.public_bytes(serialization.Encoding.DER), good.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------------------------------------- servers
SERVERS = {          # port: (name, certificate, min version, max version, cipher list)
    17441: ("tls13", "good", "TLSv1_3", "TLSv1_3", None),
    17442: ("tls12", "good", "TLSv1_2", "TLSv1_2", "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"),
    17443: ("expired", "expired", "TLSv1_2", "TLSv1_3", None),
    17444: ("future", "future", "TLSv1_2", "TLSv1_3", None),
    17445: ("untrusted", "untrusted", "TLSv1_2", "TLSv1_3", None),
    17446: ("ecdsa-chacha", "ecdsa", "TLSv1_2", "TLSv1_2", "ECDHE-ECDSA-CHACHA20-POLY1305"),
    17447: ("cbc", "good", "TLSv1_2", "TLSv1_2", "ECDHE-RSA-AES128-SHA256"),
    17448: ("client-cert-optional", "good", "TLSv1_2", "TLSv1_3", None),
}


class Server:
    def __init__(self, port, spec, pki):
        self.port = port
        self.name, cert, low, high, ciphers = spec
        self.log = []
        self.lock = threading.Lock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pki / f"{cert}.pem", pki / f"{cert}.key")
        ctx.minimum_version = getattr(ssl.TLSVersion, low)
        ctx.maximum_version = getattr(ssl.TLSVersion, high)
        if ciphers:
            ctx.set_ciphers(ciphers)
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if self.name == "client-cert-optional":
            ctx.verify_mode = ssl.CERT_OPTIONAL
            ctx.load_verify_locations(pki / "root.pem")
        ctx.sni_callback = lambda obj, sni, context: setattr(obj, "shz_sni", sni)
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(32)
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, raw):
        entry = {"handshake": False, "version": None, "cipher": None, "alpn": None, "sni": None, "echoed": 0,
                 "clean_close": False, "error": None}
        with self.lock:
            self.log.append(entry)
        raw.settimeout(45)
        try:
            tls = self.ctx.wrap_socket(raw, server_side=True)
        except (OSError, ValueError) as error:
            entry["error"] = str(error)
            raw.close()
            return
        entry.update(handshake=True, version=tls.version(), cipher=tls.cipher()[0], alpn=tls.selected_alpn_protocol(),
                     sni=getattr(tls, "shz_sni", None))
        try:
            while True:
                data = tls.recv(65536)
                if not data:
                    break
                if data == b"BYE\n":
                    tls.sendall(data)
                    tls.unwrap().close()         # sends close_notify and requires the client's
                    entry["clean_close"] = True
                    return
                entry["echoed"] += len(data)
                tls.sendall(data)
        except (OSError, ValueError) as error:
            entry["error"] = str(error)
        tls.close()

    def close(self):
        self.sock.close()


# ---------------------------------------------------------------------------------------------------------- image
def compose(image, extra):
    """The given SHZARC01 image without the other self-check programs, plus `extra` {path: bytes}."""
    data = image.read_bytes()
    assert data[:8] == b"SHZARC01", "not a Shizuku archive"
    count = struct.unpack_from("<I", data, 8)[0]
    files = []
    for i in range(count):
        raw, offset, size = struct.unpack_from("<120sQQ", data, 16 + 136 * i)
        path = raw.split(b"\0", 1)[0].decode()
        if path.startswith("\\SHZ\\TESTS\\") and path.endswith(".EXE") and path not in KEEP:
            continue
        files.append((path, data[offset:offset + size]))
    files += [(p.upper(), d) for p, d in extra.items()]
    missing = [p for p in KEEP if p not in {f[0] for f in files}]
    if missing:
        raise SystemExit(f"{image}: missing {missing}; run shizukudos/win64/build.py first")
    header = 16 + 136 * len(files)
    blob, entries = bytearray(), bytearray()
    for path, content in files:
        while (header + len(blob)) % 16:
            blob.append(0)
        entries += path.encode("ascii").ljust(120, b"\0") + struct.pack("<QQ", header + len(blob), len(content))
        blob += content
    return b"SHZARC01" + struct.pack("<II", len(files), 0) + bytes(entries) + bytes(blob), [p for p, _ in files]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--timeout", type=int, default=420)
    ap.add_argument("--memory", default="512")
    ap.add_argument("--image", default=str(WIN64 / "WIN64.IMG"))
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    ca_der, leaf_der = make_pki(OUT / "pki")
    image, names = compose(Path(args.image), {"\\SHZ\\TESTS\\TLSHOST.TXT": b"run_k64_tls\r\n",
                                              "\\SHZ\\TESTS\\TLSCA.CER": ca_der, "\\SHZ\\TESTS\\TLSLEAF.CER": leaf_der})
    img = OUT / "WIN64_TLS.IMG"
    img.write_bytes(image)
    serial = OUT / "serial.log"
    serial.unlink(missing_ok=True)
    servers = [Server(port, spec, OUT / "pki") for port, spec in SERVERS.items()]
    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(K64S / "boot.elf"), "-initrd", f"{K64S / 'KERNEL64S.BIN'},{img}",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-netdev", "user,id=u0,net=10.0.2.0/24,host=10.0.2.2,dhcpstart=10.0.2.15",
           "-device", f"rtl8139,netdev=u0,mac={GUEST_MAC}"]
    start = time.time()
    timed_out = False
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        proc.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        timed_out = True
    seconds = time.time() - start
    time.sleep(0.5)
    for s in servers:
        s.close()

    text = serial.read_text(errors="replace") if serial.exists() else ""
    lines = re.findall(r"\[win64 T_TLS\.EXE pid \d+\] (.*)", text)
    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail}")

    fails = [l for l in lines if l.startswith("FAIL")]
    exit_line = re.search(r"K64 win64 app: T_TLS\.EXE exit=(-?\d+) faulted=(\d)", text)
    for line in lines:
        print("    " + line.rstrip())
    check("guest run finished before the timeout", not timed_out, f"{seconds:.0f} s")
    check("T_TLS.EXE exits 0 without a fault and prints no FAIL line",
          bool(exit_line) and exit_line.group(1) == "0" and exit_line.group(2) == "0" and not fails,
          f"{sum(l.startswith('PASS') for l in lines)} PASS, {len(fails)} FAIL, exit {exit_line.groups() if exit_line else None}")
    check("the network checks ran", any("T_TLS:" in l for l in lines) and not any(l.startswith("SKIP") for l in lines))

    log = {s.name: s.log for s in servers}
    ok13 = [e for e in log["tls13"] if e["handshake"]]
    check("host saw TLS 1.3 handshakes with SNI tls.shizuku.test",
          bool(ok13) and all(e["version"] == "TLSv1.3" for e in ok13) and any(e["sni"] == NAME for e in ok13))
    check("host saw ALPN h2 negotiated", any(e["alpn"] == "h2" for e in ok13))
    check("host echoed the 60000-byte TLS 1.3 transfer and received the client's close_notify",
          any(e["echoed"] == 60000 and e["clean_close"] for e in ok13))
    ok12 = [e for e in log["tls12"] if e["handshake"]]
    check("host echoed the 50000-byte TLS 1.2 transfer and received the client's close_notify",
          any(e["echoed"] == 50000 and e["clean_close"] and e["version"] == "TLSv1.2" for e in ok12))
    check("no SNI carried an address literal", not any(e["sni"] == "10.0.2.2" for s in log.values() for e in s))
    for name, cipher in (("ecdsa-chacha", "ECDHE-ECDSA-CHACHA20-POLY1305"), ("cbc", "ECDHE-RSA-AES128-SHA256")):
        check(f"host negotiated {cipher} and echoed data", any(e["cipher"] == cipher and e["echoed"] == 20000 for e in log[name]))
    for name in ("expired", "future", "untrusted"):
        check(f"no application data reached the '{name}' server", bool(log[name]) and not any(e["echoed"] for e in log[name]))
    passed = all(c["status"] == "PASS" for c in checks)
    shzlib.write_json(OUT / "result.json", {"finished_utc": shzlib.utc_now(), "passed": passed, "checks": checks,
                                            "guest_lines": lines, "servers": log, "seconds": seconds,
                                            "image_sha256": shzlib.sha256_file(img)})
    print(f"TLS guest verification: {'PASS' if passed else 'FAIL'} ({OUT / 'result.json'}, serial {serial})")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
