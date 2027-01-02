#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the installed-system flow in QEMU (first account, sign-in, standard-user desktop) without the installer.

The kernel treats a ShizukuFS volume holding \\SHZ\\SETUP as an installed system, so a fresh ext4 image with that directory
gives first boot, and the same image boots to the sign-in screen afterwards. Needs kbuild.py and win64/build.py output.

  installed_vm.py mkdisk DISK
  installed_vm.py run DISK OUTDIR SCRIPT

SCRIPT lines: wait SECS | waitlog REGEX [SECS] | type TEXT | key K[+K] | hold K MS | shot NAME | move X Y | rel DX DY | click [right] |
down | up (left button, for drags) | quit
First boot: waitlog SHZ-FIRSTBOOT operation=1, type USER, key tab, type PASSWORD, key tab, type PASSWORD, key ret,
waitlog SHZ-FIRSTBOOT operation=3, wait, key ret, waitlog SHZ-SHELL READY. Later boots: key tab, type PASSWORD, key ret.
QEMU and QEMU_ARGS override the program and add options (ShizukuVM needs QEMU 9.2+ and `-cpu max`).
TCG only here; QEMU screenshots and the serial log are written to OUTDIR.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "build", "shizukudos")
if len(sys.argv) == 3 and sys.argv[1] == "mkdisk":
    with tempfile.TemporaryDirectory() as tree:
        for d in ("SHZ/SETUP", "SHZ/ACCOUNTS", "Users"):
            os.makedirs(os.path.join(tree, d))
        with open(sys.argv[2], "wb") as f:
            f.truncate(512 << 20)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "SHZSYS", "-d", tree, sys.argv[2]], check=True)
    sys.exit(0)
if len(sys.argv) != 5 or sys.argv[1] != "run":
    sys.exit(__doc__)
disk, out, script = sys.argv[2], sys.argv[3], sys.argv[4]
os.makedirs(out, exist_ok=True)
serial, sock = f"{out}/serial.log", f"{out}/qmp.sock"
for p in (serial, sock):
    if os.path.exists(p): os.remove(p)
append = os.environ.get("APPEND", "shz.desktop")
cmd = [os.environ.get("QEMU", "qemu-system-x86_64"), *os.environ.get("QEMU_ARGS", "").split(), "-accel", "tcg", "-m", os.environ.get("MEM", "1024"), "-vga", "std", "-display", "none",
       "-kernel", f"{ROOT}/kernel64s/boot.elf", "-initrd", f"{ROOT}/kernel64s/KERNEL64S.BIN,{ROOT}/win64/WIN64.IMG",
       "-append", append, "-serial", f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off", "-no-reboot",
       "-device", "ich9-ahci,id=ahci", "-drive", f"file={disk},format=raw,if=none,id=d0", "-device", "ide-hd,drive=d0,bus=ahci.0"]
p = subprocess.Popen(cmd)
for _ in range(100):
    if os.path.exists(sock): break
    time.sleep(0.1)
s = socket.socket(socket.AF_UNIX); s.connect(sock); f = s.makefile("rw")
json.loads(f.readline())
def call(c, a=None):
    f.write(json.dumps({"execute": c, **({"arguments": a} if a else {})}) + "\n"); f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            if "error" in r: print("QMP", c, r["error"])
            return r
call("qmp_capabilities")
NAMES = {" ": "spc", "-": "minus", "_": "shift+minus", ".": "dot", "\\": "backslash", "/": "slash", ":": "shift+semicolon",
         ";": "semicolon", "\n": "ret", ",": "comma", "=": "equal", ">": "shift+dot", "<": "shift+comma", "|": "shift+backslash",
         "\"": "shift+apostrophe", "'": "apostrophe", "%": "shift+5", "*": "shift+8", "?": "shift+slash", "@": "shift+2"}
def key(combo):
    call("send-key", {"keys": [{"type": "qcode", "data": k} for k in combo.split("+")], "hold-time": 40})
    time.sleep(float(os.environ.get("KEYGAP", "0.25")))
def typ(text):
    for ch in text:
        key(NAMES.get(ch) or (f"shift+{ch.lower()}" if ch.isupper() else ch))
def rel(dx, dy):
    call("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": dx}},
                                         {"type": "rel", "data": {"axis": "y", "value": dy}}]})
    time.sleep(0.05)
rc = 0
try:
    for line in open(script):
        line = line.rstrip("\n")
        if not line or line.startswith("#"): continue
        op, _, arg = line.partition(" ")
        if p.poll() is not None: print("qemu exited before", line); rc = 1; break
        if op == "quit": break       # lets a script fed through a pipe (tail -f) end the run
        if op == "wait": time.sleep(float(arg))
        elif op == "waitlog":
            pat, _, t = arg.rpartition(" ")
            if not pat or not t.isdigit(): pat, t = arg, "300"
            end = time.time() + int(t)
            while not re.search(pat, open(serial, errors="replace").read()):
                if time.time() > end or p.poll() is not None: print("TIMEOUT waiting for", pat); rc = 1; break
                time.sleep(1)
            if rc: break
        elif op == "type": typ(arg)
        elif op == "key": key(arg)
        elif op == "hold":
            k, ms = arg.split()
            call("send-key", {"keys": [{"type": "qcode", "data": x} for x in k.split("+")], "hold-time": int(ms)})
            time.sleep(int(ms) / 1000 + 0.3)
        elif op == "shot":
            call("screendump", {"filename": f"{out}/{arg}.png", "format": "png"}); time.sleep(0.5)
        elif op == "move":
            x, y = map(int, arg.split())
            for _ in range(40): rel(-100, -100)
            while x > 0 or y > 0:
                dx, dy = min(x, 4), min(y, 4); rel(dx, dy); x -= dx; y -= dy
        elif op == "rel": rel(*map(int, arg.split()))
        elif op in ("down", "up"):
            call("input-send-event", {"events": [{"type": "btn", "data": {"down": op == "down", "button": "left"}}]}); time.sleep(0.3)
        elif op == "click":
            b = arg or "left"
            for down in (True, False):
                call("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": b}}]}); time.sleep(0.2)
finally:
    if p.poll() is None:
        call("quit"); p.wait(timeout=30)
sys.exit(rc)
