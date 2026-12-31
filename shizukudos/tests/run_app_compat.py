#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Application compatibility suite (milestone M5): real, publisher-distributed Windows programs on Kernel64.

The list of programs and what each one has to do is tests/app_compat.json. Every program is downloaded from its
publisher at test time (pinned by SHA-256, cached outside git, never committed), unpacked into a FAT32 disk of its own,
and run in a standalone Kernel64 guest under QEMU. win64/appcompat/runseq.c performs the steps inside the guest
(start, wait, window seen, screenshot, WM_CLOSE, file written); this script decides PASS or FAIL from its report.

  python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py       # once
  python3 shizukudos/tests/run_app_compat.py                              # whole list
  python3 shizukudos/tests/run_app_compat.py --app 7zip-x64 --app putty-x64

Results: build/appcompat/<app>/{serial.log,*.png,result.json} and build/appcompat/summary.{json,md}.
Evidence grade is GUEST_RUN (QEMU); no result here is hardware evidence. Exit status 0 = every selected program passed,
1 = some failed, 2 = the run could not be performed.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
SHZ = HERE.parent
sys.path.insert(0, str(SHZ / "tools"))
import qemu  # noqa: E402
from shzlib import BUILD, run, sha256_file  # noqa: E402

K64S = BUILD / "kernel64s"
WIN64 = BUILD / "win64"
OUT = BUILD / "appcompat"
MANIFEST = HERE / "app_compat.json"
W64 = SHZ / "win64"


def mtools_env():
    env = dict(os.environ)
    env.update({"MTOOLS_SKIP_CHECK": "1", "TZ": "UTC"})
    return env


def fetch(item, cache):
    """The publisher's file, verified against the pinned SHA-256."""
    dest = cache / item["sha256"]
    if not dest.is_file():
        cache.mkdir(parents=True, exist_ok=True)
        part = dest.with_suffix(f".{os.getpid()}.part")
        req = urllib.request.Request(item["url"], headers={"User-Agent": "app-compat-test/1.0"})
        with urllib.request.urlopen(req, timeout=600) as r, open(part, "wb") as fh:
            shutil.copyfileobj(r, fh)
        got = hashlib.sha256(part.read_bytes()).hexdigest()
        if got != item["sha256"]:
            part.unlink()
            raise RuntimeError(f"{item['url']}: SHA-256 {got}, pinned {item['sha256']} (the publisher changed the file)")
        os.replace(part, dest)
    got = hashlib.sha256(dest.read_bytes()).hexdigest()
    if got != item["sha256"]:
        raise RuntimeError(f"{item['url']}: SHA-256 {got}, pinned {item['sha256']} (the publisher changed the file)")
    return dest


def unpack_zip(path, into, strip):
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            parts = PurePosixPath(info.filename.replace("\\", "/")).parts[strip:]
            if not parts or info.is_dir():
                continue
            if any(p in ("..", "/") for p in parts):
                raise RuntimeError(f"{path.name}: unsafe member name {info.filename!r}")
            target = into.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)


def build_runseq():
    """runseq.exe, linked like the other test programs against this build's DLLs."""
    OUT.mkdir(parents=True, exist_ok=True)
    exe = OUT / "runseq.exe"
    run(["x86_64-w64-mingw32-gcc", "-O2", "-Wall", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-mno-red-zone", "-nostdlib", "-Wl,--entry,ShzStart", "-Wl,--subsystem,console", "-I", W64 / "include",
         "-I", W64 / "crt", W64 / "appcompat" / "runseq.c", W64 / "crt" / "shzcrt.c", "-L", WIN64, "-lkernel32",
         "-luser32", "-lntdll", "-lgcc", "-o", exe])
    return exe


def make_disk(app, work, cache, runseq):
    tree = work / "tree"
    shutil.rmtree(tree, ignore_errors=True)
    (tree / "app").mkdir(parents=True)
    (tree / "work").mkdir()
    for item in app["files"]:
        src = fetch(item, cache)
        if item.get("unzip"):
            unpack_zip(src, tree / "app" / item.get("to", ""), item.get("strip", 0))
        else:
            dest = tree / "app" / item["as"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
    for rel, text in app.get("write", {}).items():
        dest = tree / "app" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(text.encode())
    shutil.copyfile(runseq, tree / "runseq.exe")
    (tree / "seq.txt").write_bytes(("\n".join(app["steps"]) + "\n").encode())
    total = 120 + 60 * len(app["steps"]) + sum(
        int(s.split()[1]) for s in app["steps"] if s.split()[0] in ("run", "gui"))
    (tree / "K64RUN.TXT").write_bytes(
        f"image=D:\\runseq.exe\r\ncmdline=runseq.exe D:\\seq.txt\r\ncwd=D:\\app\r\ntimeout={total}\r\n".encode())
    size = sum(p.stat().st_size for p in tree.rglob("*") if p.is_file())
    image = work / "disk.img"
    image.unlink(missing_ok=True)
    with open(image, "wb") as fh:
        fh.truncate(((size * 12 // 10) >> 20) + app.get("free_mib", 320) << 20)
    run(["mkfs.vfat", "-F", "32", "-s", "8", "-n", "APPCOMPAT", str(image)], capture=True)
    for entry in sorted(tree.iterdir()):
        run(["mcopy", "-s", "-m", "-i", str(image), str(entry), "::/"], env=mtools_env(), capture=True)
    return image, total


def screenshot(q, path):
    ppm = path.with_suffix(".ppm")
    q.call("screendump", {"filename": str(ppm)})
    for _ in range(50):
        try:
            from PIL import Image
            with Image.open(ppm) as im:
                im.save(path)
            ppm.unlink()
            return True
        except Exception:
            time.sleep(0.2)
    return False


def boot(image, work, guest_timeout, args):
    serial = work / "serial.log"
    serial.unlink(missing_ok=True)
    sockdir = tempfile.mkdtemp(prefix="appc")
    sock = Path(sockdir) / "qmp"
    accel = "kvm" if Path("/dev/kvm").exists() else "tcg"
    cmd = [args.qemu, "-machine", "pc", "-accel", accel, "-cpu", "max", "-m", str(args.memory), "-nodefaults",
           "-display", "none", "-vga", "std", "-kernel", str(K64S / "boot.elf"),
           "-initrd", f"{K64S / 'KERNEL64S.BIN'},{WIN64 / 'WIN64.IMG'}",
           "-append", "shz.noapps shz.autorun=D:\\K64RUN.TXT shz.k32trace shz.exctrace " + args.append,
           "-serial", f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot", "-device", "ahci,id=ahci0",
           "-drive", f"if=none,id=d0,file={image},format=raw,snapshot=on", "-device", "ide-hd,drive=d0,bus=ahci0.0"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    shots, done = [], set()
    deadline = time.time() + guest_timeout + 240
    timed_out = False
    try:
        q = qemu.QMP(sock)
        while proc.poll() is None:
            if time.time() > deadline:
                timed_out = True
                break
            text = serial.read_text(errors="replace") if serial.exists() else ""
            for m in re.finditer(r"APPCOMPAT: step (\d+) shot", text):
                if m.group(1) not in done:
                    done.add(m.group(1))
                    png = work / f"step{m.group(1)}.png"
                    try:
                        if screenshot(q, png):
                            shots.append(png.name)
                    except (RuntimeError, OSError):
                        pass
            time.sleep(1)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        shutil.rmtree(sockdir, ignore_errors=True)
    return (serial.read_text(errors="replace") if serial.exists() else ""), shots, timed_out


def judge(app, serial):
    """Every step must do what its verb says; every `expect` pattern must appear; no program may die of an exception."""
    reasons = []
    expect_codes = {int(k): v for k, v in app.get("exit_codes", {}).items()}
    for n, step in enumerate(app["steps"], 1):
        verb = step.split()[0]
        lines = re.findall(rf"APPCOMPAT: step {n} (.*)", serial)
        if not lines:
            reasons.append(f"step {n} did not run")
            break
        text = "\n".join(lines)
        want = expect_codes.get(n, 0)
        if verb == "run" and not re.search(rf"^exit code={want}\b", text, re.M):
            reasons.append(f"step {n} ({verb}): " + "; ".join(x for x in lines if not x.startswith("start"))[:200])
        if verb == "gui":
            if not re.search(r"^window ", text, re.M):
                reasons.append(f"step {n}: no window; " + "; ".join(x for x in lines if not x.startswith("start"))[:200])
            elif not re.search(r"^closed code=", text, re.M):
                reasons.append(f"step {n}: did not exit on WM_CLOSE")
        if verb in ("has", "type") and re.search(r"^missing ", text, re.M):
            reasons.append(f"step {n}: " + lines[0][:200])
    for pat in app.get("expect", []):
        if not re.search(pat, serial, re.M):
            reasons.append(f"expected output not seen: {pat}")
    for pat in app.get("reject", []):
        if re.search(pat, serial, re.M):
            reasons.append(f"rejected output seen: {pat}")
    crash = re.search(r"^K64: unhandled exception .*$", serial, re.M)
    if crash:
        reasons.append(crash.group(0)[:240])
    # The first loader refusal that stopped a program is the most useful single line to act on.
    for m in re.finditer(r"^K64 ldr: (?!.*LoadLibrary needs).* not loaded: .*$", serial, re.M):
        reasons.insert(0, m.group(0)[:300])
        break
    return reasons


def one(app, args, runseq):
    work = OUT / app["id"]
    work.mkdir(parents=True, exist_ok=True)
    for old in work.glob("step*.png"):
        old.unlink()
    result = {"id": app["id"], "title": app["title"], "arch": app["arch"]}
    try:
        image, total = make_disk(app, work, Path(args.cache), runseq)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        result.update(status="BLOCKED", reasons=[str(exc)])
    else:
        started = time.time()
        serial, shots, timed_out = boot(image, work, total, args)
        reasons = judge(app, serial)
        if timed_out:
            reasons.append("guest did not finish before the host timeout")
        result.update(status="PASS" if not reasons else "FAIL", reasons=reasons, screenshots=shots,
                      seconds=round(time.time() - started))
        image.unlink(missing_ok=True)
        shutil.rmtree(work / "tree", ignore_errors=True)
    (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"  {result['status']:7} {app['id']}: {'; '.join(result['reasons'])[:300]}", flush=True)
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app", action="append", help="program id from app_compat.json (repeatable; default: all)")
    ap.add_argument("--cache", default=str(OUT / "cache"), help="download cache (never committed)")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--memory", type=int, default=3072)
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--append", default="", help="extra kernel command line words (shz.systrace ...)")
    args = ap.parse_args(argv)
    apps = json.loads(MANIFEST.read_text(encoding="utf-8"))["apps"]
    if args.app:
        unknown = set(args.app) - {a["id"] for a in apps}
        if unknown:
            print(f"unknown program(s): {sorted(unknown)}", file=sys.stderr)
            return 2
        apps = [a for a in apps if a["id"] in args.app]
    for f in (K64S / "boot.elf", K64S / "KERNEL64S.BIN", WIN64 / "WIN64.IMG"):
        if not f.is_file():
            print(f"missing build input {f}", file=sys.stderr)
            return 2
    runseq = build_runseq()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda a: one(a, args, runseq), apps))
    passed = sum(r["status"] == "PASS" for r in results)
    by_arch = {}
    for r in results:
        ok, all_ = by_arch.get(r["arch"], (0, 0))
        by_arch[r["arch"]] = (ok + (r["status"] == "PASS"), all_ + 1)
    summary = {"passed": passed, "total": len(results), "by_arch": by_arch, "evidence": "GUEST_RUN (QEMU)",
               "win64_img_sha256": sha256_file(WIN64 / "WIN64.IMG"), "results": results}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    md = [f"# 프로그램 호환성 결과: {passed}/{len(results)} 통과 (QEMU, GUEST_RUN)", "",
          "| 프로그램 | 구조 | 결과 | 첫 실패 원인 |", "| --- | --- | --- | --- |"]
    md += [f"| {r['title']} | {r['arch']} | {r['status']} | {(r['reasons'] or [''])[0][:160].replace('|', '/')} |"
           for r in results]
    (OUT / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"{passed}/{len(results)} passed; {OUT / 'summary.md'}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
