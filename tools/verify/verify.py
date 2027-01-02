#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One command: check the change, build the tree, boot it under QEMU on 1 to 8 CPUs.

    python3 tools/verify/verify.py                 quick: guard, build, multicore boots, UEFI disk boot
    python3 tools/verify/verify.py --tier full     quick + every guest self-test and T_*.EXE application
    python3 tools/verify/verify.py --repeat 100    quick + 100 repeated 4-CPU boots (stability)
    python3 tools/verify/verify.py --repro         quick + rebuild and compare image hashes

Exit status 0 = every stage passed, 1 = a stage failed, 2 = blocked (a tool is missing).
Everything here is QEMU TCG evidence (GUEST_RUN at most); it says nothing about real hardware.
Results: build/verify/report.json, summary.md and one serial log per boot.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SHZ = REPO / "shizukudos"
BUILD = REPO / "build" / "shizukudos"
OUT = REPO / "build" / "verify"
KNOWN = HERE / "known_failures.txt"

TOOLS = ["git", "gcc", "nasm", "ld", "objcopy", "objdump", "nm", "clang", "lld-link", "flex", "bison", "openssl",
         "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-g++", "qemu-system-x86_64", "mkfs.vfat", "mcopy", "mmd"]
OVMF = [("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
        ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd")]
ARTIFACTS = ["kernel32/KERNEL32.BIN", "kernel64/KERNEL64.BIN", "kernel64s/KERNEL64S.BIN",
             "win64/WIN64.IMG", "win64/WIN64_NTDRV.IMG"]

# Extra lines a boot must print for each way of using the other CPUs ({n} = CPU count).
MODES = {
    "up": ("", []),
    "bringup": ("shz.smp=bringup", [r"SMP-AP summary: discovered={n} arch_online={n} completed={m} bad=0 "]),
    "dispatch": ("shz.smp=dispatch", [r"SMP-DISPATCH summary: cpus={n} .*bad=0 ",
                                      r"SMP-DISPATCH admission: backend={n} owned={n} result=0"]),
    "workers": ("shz.smp=workers", [r"SMP-WORK admission: backend={n} owned={n} result=0",
                                    r"SMP-WORK consumer: submitted=(\d+) completed=\1 released=\1 .*result=0"]),
}
MATRIX = [(1, "up"), (2, "up"), (4, "up"), (8, "up"),
          *[(n, mode) for n in (2, 4, 8) for mode in ("bringup", "dispatch", "workers")]]
FAIL_LINE = re.compile(r"^(?:K64 .*?FAIL: |K64 PANIC: |SMP-.*FAIL: |SMP-AP aborted).*$", re.M)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def run_logged(command, log, timeout, env=None):
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "wb") as fh:
        try:
            return subprocess.run([str(c) for c in command], cwd=REPO, stdout=fh, stderr=subprocess.STDOUT,
                                  timeout=timeout, env=env).returncode
        except subprocess.TimeoutExpired:
            fh.write(f"\nverify: timed out after {timeout}s\n".encode())
            return -1


def tail(path, count=25):
    return "\n".join(path.read_text(errors="replace").splitlines()[-count:]) if path.exists() else ""


def git_out(*args):
    proc = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""


class Report:
    def __init__(self):
        self.stages = []

    def add(self, name, ok, detail="", seconds=0.0):
        status = "PASS" if ok else "FAIL"
        self.stages.append({"stage": name, "status": status, "detail": detail, "seconds": round(seconds, 1)})
        print(f"[{status}] {name} ({seconds:.0f}s) {detail if ok else ''}".rstrip(), flush=True)
        if not ok and detail:
            print("  " + detail.replace("\n", "\n  "), flush=True)
        return ok

    def write(self, extra):
        ok = all(s["status"] == "PASS" for s in self.stages)
        record = {"status": "PASS" if ok else "FAIL", "scope": "QEMU TCG only; no hardware evidence",
                  "commit": git_out("rev-parse", "HEAD"), "dirty": bool(git_out("status", "--porcelain")),
                  "stages": self.stages, **extra}
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "report.json").write_text(json.dumps(record, indent=2) + "\n")
        rows = "\n".join(f"| {s['stage']} | {s['status']} | {s['seconds']} |" for s in self.stages)
        summary = (f"## ShizukuOS verify: {record['status']}\n\nCommit `{record['commit'][:10]}`. {record['scope']}.\n\n"
                   f"| stage | result | seconds |\n|---|---|---|\n{rows}\n")
        for s in self.stages:
            if s["status"] == "FAIL" or "KNOWN" in s["detail"]:
                summary += f"\n### {s['stage']}\n```\n{s['detail'][-3000:]}\n```\n"
        (OUT / "summary.md").write_text(summary)
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
                fh.write(summary)
        print(f"{record['status']}  (report: {OUT / 'report.json'})")
        return 0 if ok else 1


def guard(report, base):
    if not git_out("rev-parse", "--verify", "-q", base + "^{commit}"):
        report.add("guard: overwrite and conflict check", False,
                   f"base '{base}' is not available; fetch it or pass --base / --no-guard")
        return
    started = time.time()
    proc = subprocess.run([sys.executable, HERE / "overwrite_guard.py", "--base", base, "--head", "HEAD"],
                          cwd=REPO, capture_output=True, text=True)
    report.add("guard: overwrite and conflict check", proc.returncode == 0,
               (proc.stdout + proc.stderr).strip(), time.time() - started)


def build(report):
    """Both builds always run so one report shows every breakage."""
    env = dict(os.environ)
    env.setdefault("SOURCE_DATE_EPOCH", git_out("log", "-1", "--format=%ct") or "0")
    ok = True
    for name, script, limit in (("kernels", SHZ / "kbuild.py", 900), ("win64 runtime", SHZ / "win64/build.py", 2400)):
        log = OUT / f"build-{script.parent.name}-{script.stem}.log"
        started = time.time()
        rc = run_logged([sys.executable, script], log, limit, env)
        ok &= report.add(f"build: {name}", rc == 0, "" if rc == 0 else tail(log), time.time() - started)
    return ok


def check_boot(serial, exit_status, cpus, mode):
    problems = [f"QEMU exit status {exit_status} (1 = guest reported success)"] if exit_status != 1 else []
    for needle in ("done, 0 self-test failure(s)", "SHZ-EXIT:0"):
        if needle not in serial:
            problems.append(f"missing: {needle}")
    problems += FAIL_LINE.findall(serial)
    for pattern in MODES[mode][1]:
        if not re.search(pattern.format(n=cpus, m=cpus - 1), serial):
            problems.append(f"missing: {pattern.format(n=cpus, m=cpus - 1)}")
    return problems


def direct_boot(cpus, mode, tag, timeout):
    """Multiboot boot of the standalone Kernel64 with its Win64 image; guest self-tests only, no applications."""
    serial = OUT / "boot" / f"{tag}.serial.log"
    serial.parent.mkdir(parents=True, exist_ok=True)
    serial.unlink(missing_ok=True)
    command = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", cpus, "-m", "256",
               "-nodefaults", "-display", "none", "-device", "VGA", "-no-reboot",
               "-kernel", BUILD / "kernel64s/boot.elf",
               "-initrd", f"{BUILD / 'kernel64s/KERNEL64S.BIN'},{BUILD / 'win64/WIN64.IMG'}",
               "-append", f"shz.noapps {MODES[mode][0]}".strip(), "-serial", f"file:{serial}",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
    rc = run_logged(command, serial.with_suffix(".qemu.log"), timeout)
    return check_boot(serial.read_text(errors="replace") if serial.exists() else "", rc, cpus, mode), serial


def boot_matrix(report, timeout):
    """Every CPU count and mode. Entries in known_failures.txt:
    'boot: <n> CPU <mode>'               always failing: booted once, reported as KNOWN
    'intermittent boot: <n> CPU <mode>'  fails now and then: up to 3 attempts, the stage fails only if all 3 do
    Every other configuration must pass on the first attempt."""
    started, bad, notes, known = time.time(), [], [], known_failures()
    for cpus, mode in MATRIX:
        key = f"boot: {cpus} CPU {mode}"
        attempts = 3 if f"intermittent {key}" in known else 1
        for attempt in range(1, attempts + 1):
            problems, serial = direct_boot(cpus, mode, f"{mode}-{cpus}cpu-{attempt}", timeout)
            state = "ok" if not problems else "KNOWN failure" if key in known else "FAIL"
            print(f"  boot {cpus} CPU {mode}: {state}", flush=True)
            if not problems:
                break
        where = f"{cpus} CPU, {mode} ({serial.relative_to(REPO)})"
        if problems and key in known:
            notes.append(f"KNOWN  {key}: {problems[0]}")
        elif problems:
            bad.append(f"{where}, {attempts} of {attempts} attempts failed:\n  " + "\n  ".join(problems[:8]))
        elif attempt > 1:
            notes.append(f"KNOWN  intermittent {key}: {attempt - 1} failed attempt(s) before success")
        elif key in known:
            notes.append(f"FIXED  {key}  (remove from tools/verify/known_failures.txt)")
    detail = f"{len(MATRIX)} configurations on 1, 2, 4, 8 CPUs (AP bring-up, dispatch, worker modes)"
    report.add(f"boot: {len(MATRIX)} multicore configurations", not bad, "\n".join(bad + notes or [detail]),
               time.time() - started)


def repeat_boots(report, count, timeout):
    started, bad = time.time(), []
    for i in range(count):
        mode = ("up", "dispatch", "workers")[i % 3]
        problems, serial = direct_boot(4, mode, f"repeat-{i:03d}-{mode}", timeout)
        if problems:
            bad.append(f"boot {i} ({mode}): {problems[0]} ({serial.relative_to(REPO)})")
        else:
            serial.unlink()
            serial.with_suffix(".qemu.log").unlink(missing_ok=True)
    report.add(f"boot: {count} repeated 4-CPU boots", not bad,
               "\n".join(bad[:10]) + f"\n{len(bad)} of {count} failed" if bad else f"0 of {count} failed",
               time.time() - started)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(SHZ / "tools"))
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(module)
    return module


def uefi_boot(report, timeout):
    """Disk image with the project's UEFI loader, booted by OVMF: the path a PC firmware takes."""
    started = time.time()
    pair = next(((c, v) for c, v in OVMF if Path(c).exists() and Path(v).exists()), None)
    if pair is None:
        report.add("boot: UEFI disk image (OVMF)", False, "OVMF firmware not installed")
        return
    work = OUT / "uefi"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        supervisor = load(SHZ / "supervisor/build.py", "shz_supervisor_build")
        supervisor.OUT.mkdir(parents=True, exist_ok=True)
        supervisor.build_vbios()
        supervisor.build_ap_trampoline()
        payload, _ = supervisor.build_payload()
        loader, _ = supervisor.build_loader(payload)
        (work / "BOOT.INI").write_bytes(b"mode = kernel64\r\n")
        (work / "KERNEL64.INI").write_bytes(b"cmdline = shz.noapps\r\n")
        esp = work / "esp.img"
        # 128 MiB, or more in 64 MiB steps: WIN64.IMG carries the 3D graphics libraries when they are built.
        need = (BUILD / "win64/WIN64.IMG").stat().st_size + (32 << 20)
        with open(esp, "wb") as fh:
            fh.truncate(max(128 << 20, -(-need // (64 << 20)) * (64 << 20)))
        env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}

        def tool(*args):
            subprocess.run([str(a) for a in args], check=True, capture_output=True, env=env, timeout=120)

        tool("mkfs.vfat", "-F", "32", "-n", "SHZESP", "-i", "53485A45", esp)
        tool("mmd", "-i", esp, "::/EFI", "::/EFI/BOOT", "::/EFI/SHIZUKU", "::/SHZDOS")
        for source, target in ((loader, "EFI/BOOT/BOOTX64.EFI"), (work / "BOOT.INI", "EFI/SHIZUKU/BOOT.INI"),
                               (work / "KERNEL64.INI", "SHZDOS/KERNEL64.INI"),
                               (BUILD / "kernel64s/KERNEL64S.BIN", "SHZDOS/KERNEL64S.BIN"),
                               (BUILD / "win64/WIN64.IMG", "SHZDOS/WIN64.IMG")):
            tool("mcopy", "-i", esp, source, f"::/{target}")
    except Exception as exc:                    # any build or imaging error is a failed stage, with its message
        report.add("boot: UEFI disk image (OVMF)", False, str(exc)[-3000:], time.time() - started)
        return
    variables = work / "OVMF_VARS.fd"
    shutil.copyfile(pair[1], variables)
    serial = work / "serial.log"
    command = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg", "-cpu", "max", "-smp", "4", "-m", "512",
               "-global", "ICH9-LPC.disable_s3=1", "-display", "none", "-monitor", "none", "-vga", "std",
               "-net", "none", "-no-reboot",
               "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={pair[0]}",
               "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
               "-drive", f"file={esp},format=raw,if=none,id=hd0", "-device", "ide-hd,drive=hd0,bus=ide.0,bootindex=1",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-serial", f"file:{serial}"]
    rc = run_logged(command, work / "qemu.log", timeout)
    text = serial.read_text(errors="replace") if serial.exists() else ""
    problems = check_boot(text, rc, 4, "up")
    report.add("boot: UEFI disk image (OVMF)", not problems,
               "\n".join(problems[:8]) + "\n--- serial tail ---\n" + tail(serial) if problems
               else "loader -> Kernel64, 4 CPUs present", time.time() - started)


def known_failures():
    if not KNOWN.exists():
        return set()
    return {line.strip() for line in KNOWN.read_text().splitlines() if line.strip() and not line.startswith("#")}


def full_suite(report, timeout):
    """Every self-test and application. Failures listed in known_failures.txt are reported, not hidden;
    any other failure fails the stage, and so does a run that does not reach its end."""
    started = time.time()
    log = OUT / "full.log"
    run_dir = OUT / "full"
    shutil.rmtree(run_dir, ignore_errors=True)
    rc = run_logged([sys.executable, SHZ / "tests/run_k64_standalone.py", "--accel", "tcg", "--display", "bochs",
                     "--timeout", timeout, "--out", run_dir], log, timeout + 120)
    serial = (run_dir / "serial.log").read_text(errors="replace") if (run_dir / "serial.log").exists() else ""
    if not re.search(r"done, \d+ self-test failure\(s\)", serial):
        report.add("test: guest self-tests and applications", False,
                   f"the guest did not finish (exit {rc})\n" + tail(log), time.time() - started)
        return
    failed = {line.strip() for line in re.findall(r"^K64 .*?(?:FAIL: |PANIC: ).*$", serial, re.M)}
    result = json.loads((run_dir / "result.json").read_text())
    # Checks that only summarise the FAIL lines above would count every failure twice.
    summaries = ("Kernel64 reached the end", "no Kernel64 self-test reported FAIL", "WIN64 subsystem bridge loopback")
    failed |= {f"check: {c['check']}" for c in result["checks"]
               if c["status"] != "PASS" and not c["check"].startswith(summaries)}
    apps = len(re.findall(r"^K64 win64 app: ", serial, re.M))
    known = known_failures()
    guest = {k for k in known if not k.startswith(("boot: ", "intermittent "))}
    new, old, fixed = sorted(failed - known), sorted(failed & known), sorted(guest - failed)
    lines = [f"{apps} applications ran; {len(new)} new failure(s), {len(old)} KNOWN, {len(fixed)} fixed"]
    lines += [f"NEW    {x}" for x in new] + [f"KNOWN  {x}" for x in old]
    lines += [f"FIXED  {x}  (remove from tools/verify/known_failures.txt)" for x in fixed]
    report.add("test: guest self-tests and applications", not new and apps > 0, "\n".join(lines),
               time.time() - started)


def reproducible(report):
    started = time.time()
    first = {a: sha256(BUILD / a) for a in ARTIFACTS if (BUILD / a).exists()}
    if not build(report):
        return
    differ = [a for a, digest in first.items() if sha256(BUILD / a) != digest]
    report.add("build: two builds give identical images", bool(first) and not differ,
               "differs: " + ", ".join(differ) if differ else ", ".join(first), time.time() - started)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tier", choices=("quick", "full"), default="quick")
    ap.add_argument("--base", default="origin/main", help="what this change will merge into (overwrite check)")
    ap.add_argument("--no-guard", action="store_true")
    ap.add_argument("--skip-build", action="store_true", help="boot what is already in build/")
    ap.add_argument("--repeat", type=int, default=0, metavar="N", help="also boot N more times")
    ap.add_argument("--repro", action="store_true", help="also build twice and compare hashes")
    ap.add_argument("--boot-timeout", type=int, default=120)
    ap.add_argument("--full-timeout", type=int, default=900)
    args = ap.parse_args()

    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        print("BLOCKED: missing tools: " + " ".join(missing) + "  (see tools/verify/README.md)")
        return 2
    report = Report()
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.no_guard:
        guard(report, args.base)
    built = True if args.skip_build else build(report)
    if built:
        boot_matrix(report, args.boot_timeout)
        uefi_boot(report, args.boot_timeout)
        if args.tier == "full":
            full_suite(report, args.full_timeout)
        if args.repeat:
            repeat_boots(report, args.repeat, args.boot_timeout)
        if args.repro:
            reproducible(report)
    hashes = {a: sha256(BUILD / a) for a in ARTIFACTS if (BUILD / a).exists()} if built else {}
    return report.write({"artifacts": hashes, "tier": args.tier})


if __name__ == "__main__":
    sys.exit(main())
