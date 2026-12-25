#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guest test of the Terrasphere browser (port/programs/Terrasphere.cpp) under standalone Kernel64.

Guest: WKRUN.EXE runs Terrasphere three times with `--snapshot`, which writes the window's client area as a BMP once
the page has loaded:
  test   about:test, the built-in renderer page (no network);
  home   about:home, the start page;
  net    http://10.0.2.2:<port>/start, served by this script: a redirect that sets a cookie, then a page with a style
         sheet, a script and an image. The script reports what it sees back to the server (/report), so the server's
         request log proves the redirect, the cookie, the subresources and script execution.
The QEMU command is wkguest's with a VGA display and an e1000 card on QEMU's user network.

PASS: every run exited 0 with its snapshot written and titled as expected, the snapshots have the expected colours,
and the server saw every request with the cookie. Outputs in build/shizukudos/win64/webkit/run_terrasphere/.
"""
import argparse
import http.server
import json
import re
import shutil
import struct
import subprocess
import sys
import threading
import urllib.parse
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = HERE.parent
sys.path.insert(0, str(PORT.parent / "deps"))
sys.path.insert(0, str(HERE))
import build_deps as deps  # noqa: E402
import wkguest  # noqa: E402
import shzlib  # noqa: E402
from shzlib import REPO, run  # noqa: E402

OUT = deps.w1.OUT / "run_terrasphere"
EXE = deps.w1.OUT / "shizuku" / "bin" / "Terrasphere.exe"
REQUESTS = []


def png(width, height, rgb):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + bytes(rgb) * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


PAGE = """<!doctype html><html lang=ko><head><meta charset=utf-8><title>loading</title>
<link rel=stylesheet href=/style.css></head><body><h1>네트워크 렌더링 시험</h1>
<div id=box></div><img id=img src=/green.png width=120 height=80 alt=image>
<p id=out>script did not run</p><script src=/app.js></script></body></html>"""
STYLE = "body{font:16px 'Noto Sans';margin:20px}#box{width:240px;height:90px;background:#1976d2;border-radius:8px}"
SCRIPT = """
const img = document.getElementById('img');
function report() {
  const q = new URLSearchParams({
    cookie: document.cookie, css: getComputedStyle(document.getElementById('box')).width,
    image: String(img.complete && img.naturalWidth), ua: navigator.userAgent.includes('Terrasphere') });
  fetch('/report?' + q).then(r => r.text()).then(t => {
    document.getElementById('out').textContent = 'fetch: ' + t;
    document.title = 'net ' + t;
  });
}
if (img.complete) report(); else img.onload = img.onerror = report;
"""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, body, kind="text/html; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        REQUESTS.append({"path": self.path, "cookie": self.headers.get("Cookie", ""),
                         "agent": self.headers.get("User-Agent", "")})
        route = urllib.parse.urlparse(self.path).path
        if route == "/start":
            self.reply(302, b"", headers=[("Location", "/page"), ("Set-Cookie", "shz=cookie-ok; Path=/")])
        elif route == "/page":
            self.reply(200, PAGE.encode())
        elif route == "/style.css":
            self.reply(200, STYLE.encode(), "text/css")
        elif route == "/app.js":
            self.reply(200, SCRIPT.encode(), "text/javascript; charset=utf-8")
        elif route == "/green.png":
            self.reply(200, png(120, 80, (46, 160, 67)), "image/png")
        elif route == "/report":
            self.reply(200, b"ok", "text/plain")
        else:
            self.reply(404, b"not found", "text/plain")

    def log_message(self, *args):
        pass


def has_colour(image, rgb, minimum):
    """At least `minimum` pixels within 10 of rgb."""
    count = 0
    for n, colour in image.getcolors(1 << 24):
        if max(abs(a - b) for a, b in zip(colour, rgb)) <= 10:
            count += n
    return count >= minimum


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--memory", default="1536")
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--only", help="comma-separated run names (test,home,net)")
    ap.add_argument("--trace", action="store_true", help="kernel32 and exception trace on the serial log")
    ap.add_argument("--screenshots", help="copy the snapshots, as PNG, into this directory")
    a = ap.parse_args()
    from PIL import Image
    OUT.mkdir(parents=True, exist_ok=True)
    if not EXE.exists():
        raise SystemExit(f"missing {EXE}: run port/build_port.py --target Terrasphere")
    import importcheck
    wkrun = deps.w1.OUT / "WKRUN.EXE"
    run([*deps.CC, "-O2", "-Wall", "-Wextra", "-Werror", HERE / "wkrun.c", "-o", wkrun], env=deps.env())
    stripped = OUT / "Terrasphere.exe"
    run(["llvm-strip-18", "-o", stripped, EXE])

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    runs = {"test": ("about:test", "렌더링 시험"), "home": ("about:home", "새 탭"),
            "net": (f"http://10.0.2.2:{port}/start", "net ok")}
    if a.only:
        runs = {k: v for k, v in runs.items() if k in a.only.split(",")}
    script = "".join(f"{name}|{(a.timeout - 300) // len(runs)}|Terrasphere.exe --snapshot {name}.bmp --wait 4 {url}\r\n"
                     for name, (url, _) in runs.items())
    files = [wkrun, stripped, *deps.runtime_dlls()]
    report, _ = importcheck.check([str(f) for f in files if f.suffix.lower() in (".exe", ".dll")])
    misses = [f"{img}: {m}" for img, r in report.items() for m in r["missing"]]
    image = OUT / "terrasphere.img"
    wkguest.make_image(image, files, script)
    wkguest.autorun(image, a.timeout - 120)
    serial_path = OUT / "serial.log"
    secs, timed_out, _, cmd, accel = wkguest.run_qemu(
        image, serial_path, memory=a.memory, timeout=a.timeout, display="vga", snapshot=False, trace=a.trace,
        extra=("-netdev", "user,id=u0,net=10.0.2.0/24,host=10.0.2.2,dhcpstart=10.0.2.15",
               "-device", "e1000,netdev=u0"))
    server.shutdown()
    serial = serial_path.read_text(errors="replace") if serial_path.exists() else ""
    res = wkguest.parse_serial(serial)

    checks = {"imports_resolve": not misses}
    snapshots = {}
    for name, (url, title) in runs.items():
        checks[f"{name}_exit_0"] = res["results"].get(name, {}).get("exit") == 0
        bmp = wkguest.get_file(image, f"WK/{name}.bmp", OUT / f"{name}.bmp")
        checks[f"{name}_snapshot"] = bool(bmp)
        if bmp:
            Image.open(bmp).convert("RGB").save(OUT / f"{name}.png")
            snapshots[name] = str(OUT / f"{name}.png")
    titles = re.findall(r'TERRASPHERE snapshot=ok url="([^"]*)" title="([^"]*)" loading=(\d) ms=(\d+)', serial)
    loaded = {title for _, title, loading, _ in titles if loading == "0"}
    for name, (url, title) in runs.items():
        checks[f"{name}_title"] = any(title in t for t in loaded)
    if "net" in runs and "net" in snapshots:
        image_png = Image.open(snapshots["net"])
        checks["net_css_box_painted"] = has_colour(image_png, (25, 118, 210), 8000)
        checks["net_image_painted"] = has_colour(image_png, (46, 160, 67), 4000)
        paths = [urllib.parse.urlparse(r["path"]).path for r in REQUESTS]
        checks["net_requests"] = all(p in paths for p in ("/start", "/page", "/style.css", "/app.js", "/green.png", "/report"))
        checks["net_cookie_sent"] = all("shz=cookie-ok" in r["cookie"] for r in REQUESTS if r["path"] != "/start")
        query = next((urllib.parse.parse_qs(urllib.parse.urlparse(r["path"]).query) for r in REQUESTS
                      if r["path"].startswith("/report")), {})
        checks["net_script_values"] = (query.get("cookie") == ["shz=cookie-ok"] and query.get("css") == ["240px"]
                                       and query.get("image") == ["120"] and query.get("ua") == ["true"])
    ok = all(checks.values()) and not timed_out
    record = {"status": "PASS" if ok else "FAIL", "checks": checks, "accel": accel, "qemu_seconds": secs,
              "qemu_timed_out": timed_out, "memory_mib": a.memory, "exe_bytes": stripped.stat().st_size,
              "titles": titles, "requests": REQUESTS, "import_misses": misses, "command": cmd, "loader": res["loader"],
              "exceptions": res["exceptions"][:40], "unsupported": res["unsupported"][:40],
              "guest_lines": res["lines"][-120:], "utc": shzlib.utc_now(), "git": shzlib.git_state()}
    shzlib.write_json(OUT / "result.json", record)
    if a.screenshots:
        Path(a.screenshots).mkdir(parents=True, exist_ok=True)
        for name, path in snapshots.items():
            shutil.copyfile(path, Path(a.screenshots) / f"terrasphere-{name}.png")
    for k, v in checks.items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    for l in misses[:10] + record["loader"][:5] + record["exceptions"][:8]:
        print(f"  [guest] {l}")
    print(f"{record['status']} ({secs} s, accel={accel}); result: {OUT / 'result.json'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
