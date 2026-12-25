#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest verification of the HTTP client stack (win64/dlls/winhttp, wininet) and the network console tools (curl,
ipconfig, ping, nslookup) under QEMU: T_HTTP.EXE, T_WININET.EXE, T_U_WINHTTP.EXE and T_U_IPHLPAPI.EXE against HTTP,
HTTPS and DNS servers on the host.

The servers are Python's (http.server, ssl/OpenSSL, a hand-written DNS responder), so the other end of every exchange is
an independent implementation. A fresh test CA and two server certificates (one for 10.0.2.2, one for another name) are
generated per run; nothing on the host is changed. A reduced copy of WIN64.IMG is composed in this runner's own output
directory: the other self-check programs are left out, and the test CA and the HTTPHOST.TXT marker that enables the
network checks are added.

Prerequisites: python3 shizukudos/kbuild.py and python3 shizukudos/win64/build.py (with the Wine DLLs: crypt32 is the
ROOT store the test CA is installed into). Needs the python "cryptography" package and qemu-system-x86_64.
"""
import argparse
import base64
import datetime
import gzip
import http.server
import ipaddress
import json
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402

K64S = BUILD / "kernel64s"
WIN64 = BUILD / "win64"
GUEST_MAC = "52:54:00:12:34:56"
HTTP_PORT, HTTPS_PORT, BADNAME_PORT, DNS_PORT = 18080, 18443, 18444, 15353
APPS = ("T_U_WINHTTP.EXE", "T_U_IPHLPAPI.EXE", "T_HTTP.EXE", "T_WININET.EXE")
KEEP = {f"\\SHZ\\TESTS\\{n}" for n in ("T_HELLO.EXE", *APPS)}
TOOLS = {f"\\SHZ\\SYS64\\{n}" for n in ("CURL.EXE", "IPCONFIG.EXE", "PING.EXE", "NSLOOKUP.EXE")}
BIG = bytes(((i * 7) ^ (i >> 9)) & 0xFF for i in range(1024 * 1024))
PACKED = b"shizuku\n" * 5000


# ---------------------------------------------------------------------------------------------------------- PKI
def make_pki(out):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    day = datetime.timedelta(days=1)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(common):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])

    def issue(subject, public, signer, ca, san=None):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name("Shizuku HTTP Test Root"))
             .public_key(public).serial_number(x509.random_serial_number())
             .not_valid_before(now - 2 * day).not_valid_after(now + 90 * day)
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

    ca_key = key()
    ca = issue("Shizuku HTTP Test Root", ca_key.public_key(), ca_key, True)
    for stem, san in (("good", [x509.IPAddress(ipaddress.ip_address("10.0.2.2"))]),
                      ("badname", [x509.DNSName("somewhere-else.shz.test")])):
        k = key()
        cert = issue(stem, k.public_key(), ca_key, False, san)
        (out / f"{stem}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (out / f"{stem}.key").write_bytes(k.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------------------------------------- HTTP
REQUESTS = []
LOCK = threading.Lock()
CONNECTIONS = [0]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def setup(self):
        super().setup()
        with LOCK:
            CONNECTIONS[0] += 1
            self.conn_id = CONNECTIONS[0]

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=(), ctype="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def raw(self, data):
        self.wfile.write(data)
        self.wfile.flush()

    def serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        path = self.path.split("?")[0]
        with LOCK:
            REQUESTS.append({"port": self.server.server_address[1], "conn": self.conn_id, "method": self.command,
                             "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                             "body_len": len(body)})
        if path == "/hello":
            self.reply(200, b"hello world\n", [("X-Shz", "yes")])
        elif path == "/conn":
            self.reply(200, str(self.conn_id).encode())
        elif path == "/chunked":
            self.raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
            for piece, ext in ((b"first chunk|", b""), (b"second chunk|", b";name=value"), (b"third", b"")):
                self.raw(b"%x%s\r\n%s\r\n" % (len(piece), ext, piece))
                time.sleep(0.05)
            self.raw(b"0\r\nX-Trailer: done\r\n\r\n")
        elif path == "/close":
            self.raw(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the connection closes\n")
            self.close_connection = True
        elif path == "/big":
            self.reply(200, BIG, ctype="application/octet-stream")
        elif path == "/echo":
            seen = f"{self.command} {self.path} {len(body)} {self.headers.get('Content-Type', '-')} {self.headers.get('X-Token', '-')}"
            self.reply(200, body, [("X-Seen", seen)])
        elif path == "/redirect":
            self.reply(302, b"moved", [("Location", "/hello")])
        elif path == "/redirect-see-other":
            self.reply(303, b"", [("Location", "/hello")])
        elif path == "/redirect-keep":
            self.reply(307, b"", [("Location", "/echo")])
        elif path == "/loop":
            self.reply(302, b"", [("Location", "/loop")])
        elif path == "/to-http":
            self.reply(302, b"", [("Location", f"http://10.0.2.2:{HTTP_PORT}/hello")])
        elif path == "/gzip":
            self.reply(200, gzip.compress(PACKED), [("Content-Encoding", "gzip")])
        elif path == "/deflate":
            self.reply(200, zlib.compress(PACKED), [("Content-Encoding", "deflate")])
        elif path == "/cookie-set":
            self.reply(200, b"ok", [("Set-Cookie", "shz=cookie1; Path=/")])
        elif path == "/cookie-get":
            self.reply(200, self.headers.get("Cookie", "").encode("latin-1"))
        elif path == "/auth":
            if self.headers.get("Authorization") == "Basic " + base64.b64encode(b"user:pa:ss").decode():
                self.reply(200, b"secret")
            else:
                self.reply(401, b"no", [("WWW-Authenticate", 'Basic realm="shz"')])
        elif path == "/slow":
            time.sleep(6)
            self.reply(200, b"late")
        else:
            self.reply(404, b"not found\n")

    do_GET = do_HEAD = do_POST = do_PUT = serve


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):    # the guest closes connections on purpose (errors, cancels)
        pass


class TlsServer(Server):
    def __init__(self, address, pki, stem):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pki / f"{stem}.pem", pki / f"{stem}.key")
        self.handshake_errors = []
        super().__init__(address, Handler)

    def finish_request(self, request, client_address):     # the handshake runs in the connection's own thread
        request.settimeout(45)
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (OSError, ValueError) as error:
            self.handshake_errors.append(str(error))
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            tls.close()


# ---------------------------------------------------------------------------------------------------------- DNS
DNS_LOG = []


def dns_name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"


def dns_answer(query):
    if len(query) < 12:
        return None
    ident = query[:2]
    pos, labels = 12, []
    while pos < len(query) and query[pos]:
        labels.append(query[pos + 1:pos + 1 + query[pos]].decode("latin-1"))
        pos += query[pos] + 1
    if pos + 5 > len(query):
        return None
    qtype = struct.unpack_from(">H", query, pos + 1)[0]
    question = query[12:pos + 5]
    name = ".".join(labels).lower()
    DNS_LOG.append((name, qtype))
    records = []
    known = name in ("name.shz.test", "77.2.0.10.in-addr.arpa")
    if name == "name.shz.test":
        if qtype == 1:
            records.append((1, socket.inet_aton("10.0.2.77")))
        elif qtype == 15:
            records.append((15, struct.pack(">H", 10) + dns_name("mail.shz.test")))
        elif qtype == 16:
            records.append((16, bytes([14]) + b"shizuku-dns-ok"))
    elif name == "77.2.0.10.in-addr.arpa" and qtype == 12:
        records.append((12, dns_name("name.shz.test")))
    flags = 0x8580 if known else 0x8583
    out = ident + struct.pack(">HHHHH", flags, 1, len(records), 0, 0) + question
    for rtype, data in records:
        out += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 60, len(data)) + data
    return out


def dns_server(sock):
    while True:
        try:
            query, peer = sock.recvfrom(1500)
        except OSError:
            return
        answer = dns_answer(query)
        if answer:
            sock.sendto(answer, peer)


# ---------------------------------------------------------------------------------------------------------- image
def compose(image, extra):
    """The given SHZARC01 image without the other self-check programs, plus `extra` {path: bytes}."""
    data = image.read_bytes()
    assert data[:8] == b"SHZARC01", "not a Shizuku archive"
    files = []
    for i in range(struct.unpack_from("<I", data, 8)[0]):
        raw, offset, size = struct.unpack_from("<120sQQ", data, 16 + 136 * i)
        path = raw.split(b"\0", 1)[0].decode()
        if re.match(r"\\SHZ\\TESTS\\T_[^\\]*\.EXE$", path, re.I) and path.upper() not in KEEP:
            continue
        files.append((path, data[offset:offset + size]))
    have = {p.upper() for p, _ in files}
    missing = sorted((KEEP | TOOLS) - have)
    if missing:
        raise SystemExit(f"{image}: missing {missing}; run shizukudos/win64/build.py first")
    files += [(p.upper(), d) for p, d in extra.items()]
    header = 16 + 136 * len(files)
    blob, entries = bytearray(), bytearray()
    for path, content in files:
        blob += bytes(-(header + len(blob)) % 16)
        entries += struct.pack("<120sQQ", path.encode("ascii"), header + len(blob), len(content))
        blob += content
    return b"SHZARC01" + struct.pack("<II", len(files), 0) + bytes(entries) + bytes(blob)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--memory", default="512")
    ap.add_argument("--nic", default="rtl8139")
    ap.add_argument("--image", default=str(WIN64 / "WIN64.IMG"))
    ap.add_argument("--out", default=str(BUILD / "http-test"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ca_der = make_pki(out / "pki")
    img = out / "WIN64_HTTP.IMG"
    img.write_bytes(compose(Path(args.image), {"\\SHZ\\TESTS\\HTTPHOST.TXT": b"run_k64_http\r\n",
                                              "\\SHZ\\TESTS\\HTTPCA.CER": ca_der}))
    serial = out / "serial.log"
    serial.unlink(missing_ok=True)

    plain = Server(("127.0.0.1", HTTP_PORT), Handler)
    good = TlsServer(("127.0.0.1", HTTPS_PORT), out / "pki", "good")
    badname = TlsServer(("127.0.0.1", BADNAME_PORT), out / "pki", "badname")
    for s in (plain, good, badname):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.bind(("127.0.0.1", DNS_PORT))
    threading.Thread(target=dns_server, args=(dns,), daemon=True).start()

    cmd = [args.qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", args.memory, "-nodefaults", "-display", "none",
           "-kernel", str(K64S / "boot.elf"), "-initrd", f"{K64S / 'KERNEL64S.BIN'},{img}",
           "-serial", f"file:{serial}", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot",
           "-netdev", "user,id=u0,net=10.0.2.0/24,host=10.0.2.2,dhcpstart=10.0.2.15",
           "-device", f"{args.nic},netdev=u0,mac={GUEST_MAC}"]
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
    for s in (plain, good, badname):
        s.shutdown()
        s.server_close()
    dns.close()

    text = serial.read_text(errors="replace") if serial.exists() else ""
    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail}")

    check("guest run finished before the timeout", not timed_out, f"{seconds:.0f} s")
    for app in APPS:
        lines = re.findall(r"\[win64 " + re.escape(app) + r" pid \d+\] (.*)", text)
        fails = [l for l in lines if l.startswith("FAIL")]
        done = re.search(r"K64 win64 app: " + re.escape(app) + r" exit=(-?\d+) faulted=(\d)", text)
        for line in fails:
            print("    " + line.rstrip())
        check(f"{app} exits 0 without a fault and prints no FAIL line",
              bool(done) and done.group(1) == "0" and done.group(2) == "0" and not fails,
              f"{sum(l.startswith('PASS') for l in lines)} PASS, {len(fails)} FAIL, exit {done.groups() if done else None}")
        if app in ("T_HTTP.EXE", "T_WININET.EXE"):
            check(f"{app} ran its network checks", bool(lines) and not any(l.startswith("SKIP") for l in lines))
    for what, needle in (("ipconfig reports the DHCP address", "10.0.2.15"), ("ping got replies", "Reply from 10.0.2.2"),
                         ("nslookup printed the A record", "10.0.2.77"), ("nslookup printed the MX host", "mail.shz.test"),
                         ("nslookup printed the TXT record", "shizuku-dns-ok")):
        check(what, needle in text)
    seen = [r for r in REQUESTS]
    check("the server saw the Host header with the port and a User-Agent",
          any(r["headers"].get("host") == f"10.0.2.2:{HTTP_PORT}" and r["headers"].get("user-agent") == "shz-test/1.0" for r in seen))
    check("the server saw several requests on one connection", any(sum(x["conn"] == r["conn"] for x in seen) >= 3 for r in seen))
    check("https requests reached the trusted-name server over TLS", any(r["port"] == HTTPS_PORT for r in seen))
    check("the DNS server was asked for A, MX, TXT and PTR", {1, 12, 15, 16} <= {t for _, t in DNS_LOG})
    passed = all(c["status"] == "PASS" for c in checks)
    shzlib.write_json(out / "result.json", {"finished_utc": shzlib.utc_now(), "passed": passed, "checks": checks,
                                            "seconds": seconds, "requests": seen, "dns": DNS_LOG,
                                            "tls_handshake_errors": {"good": good.handshake_errors, "badname": badname.handshake_errors},
                                            "image_sha256": shzlib.sha256_file(img), "command": cmd})
    print(f"HTTP guest verification: {'PASS' if passed else 'FAIL'} ({out / 'result.json'}, serial {serial})")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
