#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""ShizukuOS 1.0.0 / ShizukuDOS 10 build, test and source driver.

    shz.py doctor [--guest]
    shz.py build [--profile dos10]    normal BIOS + UEFI-CSM compatibility shell
    shz.py test  --suite {host,boot,interkernel,win64,win98-regression,media}
    shz.py package --channel dev

Results are PASS / FAIL / SKIP / BLOCKED. A prerequisite that is missing, or a
feature that is not implemented yet, is BLOCKED or SKIP -- never PASS -- and a
suite containing either is reported as incomplete rather than "verified".
"""
import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu as qemu_tools  # noqa: E402
import shzlib  # noqa: E402
from shzlib import BUILD, REPO, SHZ, run, sha256_file  # noqa: E402

PROFILES = {
    "dos10": {
        "summary": "ShizukuDOS 10 normal automatic startup and recovery shell, BIOS + UEFI-CSM",
        "steps": ["dos16/build.py"],
        "status": "current pinned FreeDOS/FreeCOM compatibility bootstrap; Windows 98 replacement boot, "
                  "GUI and kernel bridge remain in development",
    },
    "bios-legacy": {
        "summary": "Legacy BIOS/CSM -> real Real Mode -> FreeDOS DOS16",
        "steps": ["dos16/build.py"],
        "status": "implemented (DOS16 only; no Kernel32/Kernel64 entry on the legacy BIOS path)",
    },
    "uefi-multikernel": {
        "summary": "UEFI x64 -> Supervisor (Intel VMX) -> virtual Real Mode DOS16",
        "steps": ["dos16/build.py", "kbuild.py", "win64/build.py", "supervisor/build.py"],
        "status": "built: DOS16, Kernel32, Kernel64 + Win64 initrd; running them needs Intel VMX in L1 "
                  "(see `test --suite boot`); without VMX the loader's boot manager chain-loads CSMWrap "
                  "(legacy BIOS profile) when \\EFI\\SHIZUKU\\CSMWRAP.EFI is on the boot volume, or, with "
                  "BOOT.INI mode=kernel64 / auto_kernel64=yes, boots \\SHZDOS\\KERNEL64S.BIN (standalone "
                  "Kernel64) directly",
    },
    "bios-multikernel": {
        "summary": "BIOS loader -> Supervisor cold launch -> DOS16 / Win98 / Kernel64",
        "steps": [],
        "status": "not implemented",
    },
    "dual-bios-uefi-csm": {
        "summary": "One disk (dual.img): legacy BIOS -> MBR -> FreeDOS DOS16, and UEFI -> CSMWrap (external, "
                   "LGPL-2.1) -> SeaBIOS CSM16 (LGPL-3.0) -> the same MBR -> FreeDOS DOS16",
        "steps": ["csm/build.py", "dos16/build.py"],
        "status": "implemented (DOS16 only); the UEFI path needs >= 2 logical CPUs because CSMWrap keeps one AP "
                  "as its system thread",
    },
}


# ------------------------------------------------------------------ doctor
def host_facts():
    facts = {"utc": shzlib.utc_now(), "kernel": platform.release(), "python": platform.python_version()}
    cpuinfo = Path("/proc/cpuinfo").read_text() if Path("/proc/cpuinfo").exists() else ""
    m = re.search(r"model name\s*:\s*(.+)", cpuinfo)
    facts["cpu_model"] = m.group(1).strip() if m else "unknown"
    flags = set(re.search(r"flags\s*:\s*(.+)", cpuinfo).group(1).split()) if "flags" in cpuinfo else set()
    facts["host_cpu_flags"] = {f: f in flags for f in ("vmx", "svm", "ept", "lm", "hypervisor")}
    facts["dev_kvm"] = Path("/dev/kvm").exists()
    for vendor in ("kvm_intel", "kvm_amd"):
        p = Path(f"/sys/module/{vendor}/parameters/nested")
        if p.exists():
            facts[f"{vendor}_nested"] = p.read_text().strip()
    facts["git"] = shzlib.git_state()
    return facts


def cmd_doctor(args):
    tools = {}
    for name, vargs in (("nasm", ("-v",)), ("gcc", ("--version",)), ("clang", ("--version",)), ("ld", ("--version",)),
                        ("x86_64-w64-mingw32-gcc", ("--version",)), ("i686-w64-mingw32-gcc", ("--version",)),
                        ("mformat", ("--version",)), ("mkfs.vfat", ("--help",)), ("python3", ("--version",)),
                        ("make", ("--version",)), ("git", ("--version",))):
        tools[name] = shzlib.tool_version(name, vargs)
    for name, path in (("qemu-kvm", qemu_path()), ("ovmf_code", qemu_tools.DEFAULT_OVMF_CODE),
                       ("ovmf_vars", qemu_tools.DEFAULT_OVMF_VARS)):
        tools[name] = {"path": path, "present": Path(path).exists()}
    ow = shzlib.TOOLS_DIR / "ow" / "binl64" / "wcc"
    tools["open-watcom"] = {"path": str(ow), "present": ow.exists(),
                            "note": "fetched into build/tools on first dos16 build"}
    report = {"section": "HOST (facts about this build/test machine, not about the product)",
              "host": host_facts(), "tools": tools}
    report["host"]["l1_vmx_expected"] = bool(report["host"]["host_cpu_flags"].get("vmx")
                                              and report["host"].get("kvm_intel_nested") in ("Y", "1"))
    if args.guest:
        report["guest"] = guest_capabilities()
    else:
        report["guest"] = {"section": "GUEST-INTERNAL capabilities (what the Supervisor detects inside L1)",
                           "status": "SKIP", "reason": "run `doctor --guest` to boot the Supervisor and read them"}
    print(json.dumps(report, indent=2))
    missing = [k for k, v in tools.items() if not (v and (v.get("present", True)))
               and k not in ("clang", "open-watcom", "i686-w64-mingw32-gcc")]
    return 1 if missing else 0


def qemu_path():
    return qemu_tools.DEFAULT_QEMU if Path(qemu_tools.DEFAULT_QEMU).exists() else (shutil.which("qemu-system-x86_64") or "")


def guest_capabilities():
    result = {"section": "GUEST-INTERNAL capabilities (what the Supervisor detects inside L1)"}
    rj = BUILD / "supervisor" / "run-uefi-vreal" / "result.json"
    proc = run([sys.executable, SHZ / "supervisor" / "test_qemu.py", "--timeout", "120"], capture=True, check=False,
               timeout=400)
    result["harness_exit"] = proc.returncode
    if rj.exists():
        data = json.loads(rj.read_text())
        info = data.get("info") or {}
        result.update({"status": "PASS" if data.get("status") == "PASS" else "FAIL",
                       "caps_seen_by_supervisor": info.get("caps"), "vendor_regs": info.get("cpu_vendor"),
                       "feature_control": info.get("feature_control"), "boot_path": data.get("boot_path"),
                       "layers": data.get("layers")})
    else:
        result["status"] = "BLOCKED"
        result["reason"] = "no Supervisor result was produced"
    return result


# ------------------------------------------------------------------ build
def cmd_build(args):
    profile = PROFILES[args.profile]
    print(f"profile {args.profile}: {profile['summary']}\nstatus: {profile['status']}")
    if not profile["steps"]:
        print("BLOCKED: this profile has no implementation yet")
        return 2
    for step in profile["steps"]:
        script = SHZ / step
        print(f"== build {step}")
        run([sys.executable, script], timeout=900)
    return 0


# ------------------------------------------------------------------ tests
def record(results, name, status, **details):
    results.append(shzlib.result_record(name, status, **details))
    print(f"[{status:7}] {name}" + (f"  {details['detail']}" if details.get("detail") else ""))


def run_script(results, name, argv, timeout=600, expect_marker=None):
    proc = run([sys.executable, *argv], capture=True, check=False, timeout=timeout)
    tail = (proc.stdout or "")[-600:]
    ok = proc.returncode == 0 and (expect_marker is None or expect_marker in proc.stdout)
    record(results, name, "PASS" if ok else "FAIL", detail=tail.strip().splitlines()[-1] if tail.strip() else "",
           exit_code=proc.returncode, command=" ".join(str(x) for x in [sys.executable, *argv]))
    return ok


def suite_host(results):
    import shzinfo
    try:
        size = shzinfo.selfcheck(REPO)
        record(results, "shz_info_t layout matches C compiler", "PASS", detail=f"sizeof={size}")
    except AssertionError as exc:
        record(results, "shz_info_t layout matches C compiler", "FAIL", detail=str(exc))
    run_script(results, "interkernel ABI host model", [SHZ / "abi" / "test_abi.py"]) if (SHZ / "abi" / "test_abi.py").exists() \
        else record(results, "interkernel ABI host model", "BLOCKED", detail="abi/ not implemented")
    run_script(results, "Kernel64 standalone RAM plan with firmware holes (memholes.h, stub -m32 and loader/kernel "
                        "64-bit, ASan/UBSan)", [SHZ / "kernel64" / "standalone" / "test_memplan.py"],
               expect_marker="\nPASS")
    run_script(results, "Kernel64 random number generator under concurrent callers (host stubs)",
               [SHZ / "tests" / "test_k64_krandom_host.py"], expect_marker="\nPASS")
    run_script(results, "Bluetooth stack against a simulated controller, keyboard and mouse, plus fuzz (ASan/UBSan)",
               [SHZ / "tests" / "test_bt_host.py"], expect_marker="\nPASS")
    # Determinism: rebuilding CSMWrap twice must give identical bytes (fixed BUILD_VERSION, no git describe).
    hashes = []
    for _ in range(2):
        run([sys.executable, SHZ / "csm" / "build.py"], capture=True, timeout=1800)
        hashes.append(tuple(sha256_file(BUILD / "csm" / f) for f in ("CSMWRAP.EFI", "Csm16.bin", "vgabios.bin")))
    record(results, "CSMWrap build is reproducible (CSMWRAP.EFI, Csm16.bin, vgabios.bin)",
           "PASS" if hashes[0] == hashes[1] else "FAIL", detail=hashes[0][0][:16])
    # Determinism: rebuilding DOS16 twice must give identical bytes.
    hashes = []
    try:
        for _ in range(2):
            run([sys.executable, SHZ / "dos16" / "build.py"], capture=True, timeout=600)
            hashes.append((sha256_file(BUILD / "dos16" / "command.com"), sha256_file(BUILD / "dos16" / "kernel.sys"),
                           sha256_file(BUILD / "dos16" / "shizukudos-dos16-hd32.img"),
                           sha256_file(BUILD / "dos16" / "shizukudos-dos16-dual.img"),
                           sha256_file(BUILD / "dos16" / "shizukudos-dos10.img")))
    except (RuntimeError, OSError) as exc:
        # A failure here (for example a missing toolchain archive) must not hide the upstream pin checks below.
        lines = str(exc).strip().splitlines()
        record(results, "DOS16 builds (needed for the three DOS16 reproducibility checks)", "FAIL",
               detail=lines[-1][:300] if lines else type(exc).__name__)
    else:
        record(results, "DOS16 build is reproducible (kernel, shell, image)",
               "PASS" if hashes[0][:3] == hashes[1][:3] else "FAIL", detail=hashes[0][2][:16])
        record(results, "DOS16 dual BIOS/UEFI image is reproducible (hd32 content + T_INTS + CSMWrap ESP files)",
               "PASS" if hashes[0][3] == hashes[1][3] else "FAIL", detail=hashes[0][3][:16])
        record(results, "DOS10 normal automatic-start/recovery image is reproducible",
               "PASS" if hashes[0][4] == hashes[1][4] else "FAIL", detail=hashes[0][4][:16])
    used, pinned = shzlib.open_watcom_snapshot()
    record(results, f"Open Watcom snapshot is the pinned {pinned[:12]}", "PASS" if used == pinned else "SKIP",
           detail=used[:12] if used == pinned else f"used {used[:12] if used else 'unknown'}: the rolling Last-CI-build "
           "archive was replaced upstream; DOS16 reproducibility above is compared within this run")
    manifest = shzlib.load_manifest()
    for name, spec in manifest["upstreams"].items():
        if spec.get("corpus") and not (shzlib.UPSTREAM_DIR / name / ".git").exists():
            # driver-corpus sources (~650 MB) are fetched only by shizukudos/ntdrv/corpus/build.py, never by the boot builds
            record(results, f"upstream {name} pinned at {spec['commit'][:12]} (driver corpus)", "SKIP",
                   detail="not fetched; shizukudos/ntdrv/corpus/build.py fetches it")
            continue
        if spec.get("fetched_by") and not (shzlib.UPSTREAM_DIR / name / ".git").exists():
            # optional components (the WebKit/ICU trees) are fetched only by their own build script
            record(results, f"upstream {name} pinned at {spec['commit'][:12]}", "SKIP",
                   detail=f"not fetched; {spec['fetched_by']} fetches it")
            continue
        if spec.get("kind") == "debian-binary-packages":
            try:
                shzlib.ensure_deb_upstream(name)
                ok, detail = True, f"{len(spec['packages'])} packages + source, {len(spec['files'])} files by sha256"
            except (RuntimeError, OSError) as exc:
                ok, detail = False, str(exc)[:200]
            record(results, f"upstream {name} pinned ({spec['distribution']})", "PASS" if ok else "FAIL",
                   detail=detail)
            continue
        head = subprocess.run(["git", "-C", str(shzlib.UPSTREAM_DIR / name), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        subs = {sub: subprocess.run(["git", "-C", str(shzlib.UPSTREAM_DIR / name / sub), "rev-parse", "HEAD"],
                                    capture_output=True, text=True).stdout.strip() == info["commit"]
                for sub, info in spec.get("submodules", {}).items()}
        ok = head == spec["commit"] and all(subs.values())
        record(results, f"upstream {name} pinned at {spec['commit'][:12]}" + (f" (+{len(subs)} submodules)" if subs else ""),
               "PASS" if ok else "FAIL", detail=head[:12] + ("" if all(subs.values()) else
                                                             f" submodule drift: {[k for k, v in subs.items() if not v]}"))


def l1_vmx_available():
    nested = Path("/sys/module/kvm_intel/parameters/nested")
    return Path("/dev/kvm").exists() and nested.exists() and nested.read_text().strip() in ("Y", "1")


def supervisor_checks(prefix):
    """Checks named `prefix*` from the last Supervisor run, as (name, status, detail); None if it never ran."""
    rj = BUILD / "supervisor" / "run-uefi-vreal" / "result.json"
    if not rj.exists():
        return None
    return [(c["check"], c["status"], c.get("detail", "")) for c in json.loads(rj.read_text()).get("checks", [])
            if c["check"].startswith(prefix)]


def record_domain(results, label, prefix, vmx_reason):
    checks = supervisor_checks(prefix)
    if checks is None:
        record(results, label, "BLOCKED", detail=vmx_reason)
    elif not checks:
        record(results, label, "FAIL", detail=f"the Supervisor run contains no `{prefix}` checks (domain not started)")
    else:
        bad = [c for c in checks if c[1] != "PASS"]
        record(results, label, "FAIL" if bad else "PASS",
               detail=(f"{bad[0][0]}: {bad[0][2]}" if bad else f"{len(checks)} guest-evidence checks"))


BOOTMGR_CASES = {
    "auto": "OVMF, Intel CPU without VMX, no BOOT.INI -> CSMWrap -> SeaBIOS CSM16 -> FreeDOS, disk verified",
    "csm": "OVMF, AMD CPU, BOOT.INI mode=csm -> CSMWrap -> FreeDOS, disk verified",
    "supervisor": "mode=supervisor without VMX refuses and returns to firmware",
    "missing": "mode=csm with a csm_path that does not exist: clear error, returns to firmware",
    "missing-default": "no BOOT.INI and no \\EFI\\SHIZUKU\\CSMWRAP.EFI: clear error, returns to firmware",
    "malformed-key": "BOOT.INI with an unknown key is rejected as a whole, returns to firmware",
    "malformed-mode": "BOOT.INI with an invalid mode is rejected as a whole, returns to firmware",
    "not-an-image": "csm_path names a text file: LoadImage() error, returns to firmware",
    "one-cpu": "-smp 1: CSMWrap's 2-CPU requirement refused before it can hang",
    "kernel64": "mode=kernel64 + KERNEL64.INI: standalone Kernel64 directly on OVMF (no VMX), run_k64_standalone "
                "checks + every T_*.EXE exit 0 + ABI 1.1 cmdline/GOP handoff",
    "auto-kernel64": "mode=auto, auto_kernel64=yes, no VMX: the same direct Kernel64 run",
    "auto-k64-fallback": "auto_kernel64=yes but KERNEL64S.BIN is the Supervisor-profile image: Kernel64 refused, "
                         "auto falls back to CSM -> FreeDOS, disk verified",
    "kernel64-s3": "mode=kernel64 with OVMF S3 on: its ACPI NVS at 8 MiB is a firmware hole fenced off in Kernel64's "
                   "heap (memholes.h); Kernel64 runs, same holes on both sides",
    "menu-timeout": "BOOT.INI menu_timeout=1: menu shown, no key, policy mode=auto followed -> CSM -> FreeDOS verified",
    "kernel64-missing": "mode=kernel64 without KERNEL64S.BIN: Not Found, returns to firmware",
    "kernel64-wrong-image": "Supervisor-profile KERNEL64.BIN as KERNEL64S.BIN: refused, returns to firmware",
    "kernel64-bad-ini": "KERNEL64.INI with an unknown key: rejected, returns to firmware",
    "legacy": "the same MBR disk on SeaBIOS legacy BIOS -> FreeDOS, disk verified",
}


def suite_bootmgr(results):
    """UEFI boot manager (loader BOOT.INI policy, CSMWrap legacy fallback, direct Kernel64 boot) and the vBIOS host
    checks. Both run under TCG and need no VMX; neither is evidence for the VMX Supervisor path."""
    label = ("UEFI boot manager [TCG]: no VMX -> CSMWrap/SeaBIOS CSM16 legacy-boots FreeDOS from one MBR disk; "
             "mode=csm/supervisor, missing/invalid CSM image, malformed BOOT.INI, 1 CPU, same disk on SeaBIOS; "
             "mode=kernel64 and auto_kernel64=yes boot the standalone Kernel64 directly (run_k64_standalone "
             "evidence, every T_*.EXE exit 0), also with OVMF S3 on (NVS hole fenced off); missing/wrong-image/"
             "bad-INI refusals, auto fallback to CSM, boot menu timeout")
    vlabel = ("vBIOS host checks [TCG + host]: ROM reset path and INT 1Ah RTC/INT 1Eh under QEMU -bios; "
              "bios.c INT 13h/15h/16h/1Ah back end under ASan/UBSan (not a VMX run)")
    try:
        # Kernel64 (standalone) must match its sources for the kernel64 cases; WIN64.IMG is only built when absent.
        run([sys.executable, SHZ / "kbuild.py"], capture=True, timeout=900)
        if not (BUILD / "win64" / "WIN64.IMG").exists():
            run([sys.executable, SHZ / "win64" / "build.py"], capture=True, timeout=1800)
        run([sys.executable, SHZ / "supervisor" / "build.py"], capture=True, timeout=900)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        for name in (label, vlabel):
            record(results, name, "FAIL", detail=f"kbuild/win64/supervisor build failed: {str(exc)[-300:]}")
        return
    for name, script, result_json, timeout in (
            (label, "test_bootmgr.py", BUILD / "bootmgr" / "result.json", 3600),
            (vlabel, "test_vbios.py", BUILD / "supervisor" / "vbios-host-test" / "result.json", 600)):
        result_json.unlink(missing_ok=True)
        proc = run([sys.executable, SHZ / "supervisor" / script], capture=True, check=False, timeout=timeout)
        data = json.loads(result_json.read_text()) if result_json.exists() else {}
        ok = proc.returncode == 0 and data.get("status") == "PASS"
        if "summary" in data:
            detail = ", ".join(f"{k} {v}" for k, v in data["summary"].items())
        elif data.get("checks"):
            detail = f"{sum(c['status'] == 'PASS' for c in data['checks'])}/{len(data['checks'])} checks"
        else:
            detail = ((proc.stdout or "").strip().splitlines() or ["no output"])[-1]
        record(results, name, "PASS" if ok else "FAIL", detail=detail, exit_code=proc.returncode,
               command=f"{sys.executable} shizukudos/supervisor/{script}", evidence=str(result_json))
        for case in data.get("cases", []):                  # one record per boot-manager case
            bad = [c for c in case.get("checks", []) if c["status"] != "PASS"]
            record(results, f"  boot manager [{case['case']}]: {BOOTMGR_CASES.get(case['case'], case['case'])}",
                   case.get("status", "FAIL"),
                   detail=f"{case.get('outcome')} in {case.get('seconds')} s, {len(case.get('checks', []))} checks" +
                          (f"; first failure: {bad[0]['check']} {bad[0]['detail']}"[:300] if bad else ""),
                   evidence=case.get("run_dir", ""))
        if "parser-host-test" in data.get("summary", {}):
            record(results, "  boot manager [parser]: BOOT.INI / KERNEL64.INI strict parsers on the host under "
                            "ASan/UBSan", data["summary"]["parser-host-test"],
                   detail=f"{data.get('parser_host_test', {}).get('cases')} cases")


def suite_boot(results):
    ok = run_script(results, "DOS16 on legacy BIOS (SeaBIOS, real Real Mode) [KVM]",
                    [SHZ / "dos16" / "test_csm.py", "--accel", "kvm"], expect_marker="PASS")
    run_script(results, "DOS16 on legacy BIOS (SeaBIOS) [TCG software CPU]",
               [SHZ / "dos16" / "test_csm.py", "--accel", "tcg", "--timeout", "240"], timeout=400,
               expect_marker="PASS")
    # One disk, two firmware paths (TCG, identical q35/AHCI/256 MiB/2 vCPU hardware; only the firmware differs).
    dual_ok = run_script(results, "DOS16 dual image on legacy BIOS (QEMU SeaBIOS, q35/AHCI) + T_INTS [TCG]",
                         [SHZ / "dos16" / "test_csm.py", "--image", "dual", "--machine", "q35", "--memory", "256",
                          "--smp", "2", "--accel", "tcg", "--timeout", "240", "--run-name", "run-csm-dual"],
                         timeout=400, expect_marker="PASS")
    run_script(results, "DOS16 dual image on UEFI (OVMF, no CSM) -> CSMWrap -> SeaBIOS CSM16, T_INTS compared with "
                        "the legacy run [TCG]",
               [SHZ / "csm" / "test_qemu.py", "--accel", "tcg", "--timeout", "300", "--memory", "256", "--smp", "2",
                *(["--legacy-result", BUILD / "dos16" / "run-csm-dual" / "result.json"] if dual_ok else [])],
               timeout=900, expect_marker="PASS")
    suite_bootmgr(results)
    run_script(results, "Kernel32 (Protected Mode) on QEMU, standalone stub (no Supervisor/VMX)",
               [SHZ / "tests" / "run_k32_standalone.py"], timeout=300, expect_marker="PASS")
    run_script(results, "Kernel64 (Long Mode) + Win64 apps on QEMU, standalone stub (no Supervisor/VMX)",
               [SHZ / "tests" / "run_k64_standalone.py"], timeout=400, expect_marker="PASS")
    if not l1_vmx_available():
        reason = "L0 lacks /dev/kvm or nested VMX; a TCG boot would not exercise the VMX backend"
        for label in ("UEFI Supervisor: DOS16 in virtual Real Mode (Intel VMX)", "Supervisor-run Kernel32 domain (Intel VMX)",
                      "Supervisor-run Kernel64 domain (Intel VMX)"):
            record(results, label, "BLOCKED", detail=reason)
        return
    build_ok = (BUILD / "supervisor" / "esp.img").exists()
    if not build_ok:
        run([sys.executable, SHZ / "supervisor" / "build.py"], capture=True, timeout=600)
    run_script(results, "UEFI Supervisor: DOS16 in virtual Real Mode (Intel VMX)",
               [SHZ / "supervisor" / "test_qemu.py"], timeout=400, expect_marker="PASS")
    run_script(results, "negative: VMX hidden from L1 -> loader refuses and returns to firmware",
               [SHZ / "supervisor" / "test_qemu.py", "--no-vmx", "--timeout", "40"], timeout=200, expect_marker="PASS")
    record(results, "AMD SVM backend", "BLOCKED", detail="loader detects SVM; backend not implemented, no AMD host")
    record_domain(results, "Supervisor-run Kernel32 domain (Intel VMX)", "K32 ", "no Supervisor result")
    record_domain(results, "Supervisor-run Kernel64 domain (Intel VMX)", "K64 ", "no Supervisor result")


def suite_interkernel(results):
    abi = SHZ / "abi" / "test_abi.py"
    if abi.exists():
        run_script(results, "interkernel ABI host model + fuzz", [abi])
    else:
        record(results, "interkernel ABI host model", "BLOCKED", detail="not implemented")
    record(results, "Kernel32 <-> Kernel64 guest exchange", "BLOCKED", detail="kernels not implemented")


def suite_win64(results):
    run_script(results, "PE32+ loader host tests (parser, fuzz, ASan/UBSan)", [SHZ / "win64" / "tests" / "test_pe_parse.py"])
    run_script(results, "Win64 runtime build: ntdll.dll + kernel32.dll + test apps (-Werror)", [SHZ / "win64" / "build.py"])
    run_script(results, "Kernel32/Kernel64 build (separate ELF32/ELF64 images)", [SHZ / "kbuild.py"])
    run_script(results, "Kernel64 + Win64 apps on QEMU (standalone stub, no Supervisor/VMX): self-tests, T_HELLO.EXE exit 7",
               [SHZ / "tests" / "run_k64_standalone.py"], timeout=400, expect_marker="PASS")
    run_script(results, "virtqueue model, virtio-gpu layout, virgl encoder (+ execution on the host's virglrenderer)",
               [SHZ / "tests" / "test_virtio_host.py"], timeout=600, expect_marker="PASS")
    for display in ("vga", "virtio"):
        run_script(results, f"Kernel64 GUI + GPU on QEMU, display {display}: every scene pixel-exact, GPU traffic checks",
                   [SHZ / "tests" / "run_k64_gui.py", "--display", display, "--timeout", "600",
                    "--out", BUILD / "kernel64s" / f"gui-{display}"], timeout=900, expect_marker="PASS")
    gl = run([sys.executable, SHZ / "tests" / "run_k64_gui.py", "--display", "virtio-gl", "--timeout", "600",
              "--out", BUILD / "kernel64s" / "gui-virtio-gl"], capture=True, check=False, timeout=900)
    lines = (gl.stdout or "").strip().splitlines()
    record(results, "Kernel64 virgl 3D through virtio-gpu-gl (T_GPU_3D triangle on the host GPU)",
           {0: "PASS", 2: "BLOCKED"}.get(gl.returncode, "FAIL"), detail=lines[-1] if lines else "", exit_code=gl.returncode)
    reason = "needs Intel VMX in L1 (/dev/kvm + kvm_intel nested); run `test --suite boot` on such a host"
    if l1_vmx_available() and not supervisor_checks("Win64: "):
        run([sys.executable, SHZ / "supervisor" / "build.py"], capture=True, timeout=600)
        run([sys.executable, SHZ / "supervisor" / "test_qemu.py"], capture=True, check=False, timeout=400)
    record_domain(results, "Kernel64 user-mode process + Win64 console app (T_HELLO.EXE from WIN64.IMG)", "Win64: ", reason)
    record(results, "external Win64 app", "BLOCKED", detail="no third-party PE32+ application is supplied or run")


REGRESSION_STEPS = [
    ("platform build", ["platform/build.py"]),
    ("platform host tests (contracts, sanitizers, PE structure)", ["platform/test.py"]),
    ("ABI32 build", ["platform/abi32/build.py"]),
    ("ABI32 packer tests", ["platform/abi32/test_packer.py"]),
    ("NTWrapper9x VxD build", ["ntwrapper/vxd/build.py"]),
    ("NTWrapper9x VxD tests", ["ntwrapper/vxd/test.py"]),
    ("freestanding memory tests", ["platform/freestanding/test.py"]),
    ("USB descriptor parser tests", ["drivers/usb_native/test.py"]),
    ("ShizukuDOS 0.1-era UEFI x64 build", ["shizukudos/uefi/build.py"]),
    ("ShizukuDOS 0.1-era UEFI host contract", ["shizukudos/uefi/test.py"]),
    ("UEFI x64 -> own 32-bit protected-mode kernel (build)", ["shizukudos/uefi32/build.py"]),
    ("UEFI x64 -> own 32-bit protected-mode kernel (host contract)", ["shizukudos/uefi32/test.py"]),
    ("AHCI native core", ["drivers/ahci_native/test.py"]),
    ("FAT32 native reader", ["drivers/fat_native/test.py"]),
    ("xHCI native core", ["drivers/xhci_native/test.py"]),
    ("USB EP0 transfers", ["drivers/xhci_usb/test.py"]),
]
REGRESSION_QEMU = [
    ("UEFI x64 boot (existing ShizukuDOS UEFI)", "shizukudos/uefi/test_qemu.py"),
    ("UEFI x64 -> 32-bit PM handoff", "shizukudos/uefi32/test_qemu.py"),
]


def regression_tree():
    """Existing scripts create build/ directories next to their sources. Some of those are
    dangling symlinks into /dev/shm left by an earlier session, so the documented sequence is
    run on a disposable copy of the working tree; the user's tree is never modified."""
    dest = BUILD / "regression-tree"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    run(["rsync", "-a", "--exclude=.git", "--exclude=build", "--exclude=third_party", "--exclude=__pycache__",
         "--exclude=vm/disks", "--exclude=vm/media", "--exclude=benchmarks/media", "--exclude=site",
         f"{REPO}/", f"{dest}/"], timeout=600)
    return dest


def suite_win98_regression(results):
    win98 = REPO / "build" / "win98-lab"
    tree = regression_tree()
    record(results, "isolated copy of the working tree (existing build dirs may be dangling /dev/shm links)",
           "PASS", detail=str(tree))
    for name, argv in REGRESSION_STEPS:
        script = tree / argv[0]
        if not script.exists():
            record(results, f"existing regression: {name}", "SKIP", detail="script absent")
            continue
        proc = run([sys.executable, script, *argv[1:]], cwd=tree, capture=True, check=False, timeout=900)
        last = (proc.stdout or "").strip().splitlines()[-1:] or [""]
        record(results, f"existing regression: {name}", "PASS" if proc.returncode == 0 else "FAIL",
               detail=last[0][:160], exit_code=proc.returncode, command=f"python3 {argv[0]}")
    if Path(qemu_path()).exists() and Path(qemu_tools.DEFAULT_OVMF_CODE).exists():
        accel = "kvm" if Path("/dev/kvm").exists() else "tcg"      # neither test needs VMX; the accelerator is recorded
        for name, script in REGRESSION_QEMU:
            name = f"{name} [{accel.upper()}]"
            argv = [tree / script, "--qemu", qemu_path(), "--firmware-code", qemu_tools.DEFAULT_OVMF_CODE,
                    "--firmware-vars", qemu_tools.DEFAULT_OVMF_VARS, "--accel", accel]
            if not argv[0].exists():
                record(results, f"existing regression: {name}", "SKIP", detail="script absent")
                continue
            proc = run([sys.executable, *argv], cwd=tree, capture=True, check=False, timeout=300)
            last = (proc.stdout or proc.stderr or "").strip().splitlines()[-1:] or [""]
            record(results, f"existing regression: {name}", "PASS" if proc.returncode == 0 else "FAIL",
                   detail=last[0][:160], exit_code=proc.returncode)
    else:
        record(results, "existing QEMU/UEFI regressions", "BLOCKED", detail="qemu-kvm or OVMF missing")
    if win98.exists():
        record(results, "installed Windows 98 checkpoint present (user-provided asset)", "PASS", detail=str(win98))
        record(results, "native Windows 98 guest regression (NTW32/GDI/VxD trials)", "BLOCKED",
               detail="needs the private win98lab supervisor and ~6 GiB RAM/20 GiB disk reserve; not run here")
    else:
        record(results, "installed Windows 98 checkpoint present (user-provided asset)", "BLOCKED",
               detail="no build/win98-lab")
    record(results, "Notepad++ launch/edit/save regression", "SKIP",
           detail="USER_REPORTED only; no guest run performed by this suite")


def medium_stale(medium, builder):
    """Why `medium` must be rebuilt before it is booted, or "" when it is current: no medium or no receipt, the builder
    changed after it was built, or a build output its receipt lists (every {"path": "build/...", "sha256": ...} in the
    receipt) is gone or differs. Booting a medium left over from an earlier tree tests the wrong programs."""
    receipt = medium.with_suffix(".json")
    if not (medium.exists() and receipt.exists()):
        return "absent"
    if builder.stat().st_mtime > medium.stat().st_mtime:
        return f"{builder.name} changed"
    def inputs(node):
        if isinstance(node, dict):
            if isinstance(node.get("path"), str) and node["path"].startswith("build/") and "sha256" in node:
                yield node["path"], node["sha256"]
            for v in node.values():
                yield from inputs(v)
        elif isinstance(node, list):
            for v in node:
                yield from inputs(v)
    try:
        listed = dict(inputs(json.loads(receipt.read_text())))
    except ValueError:
        return "unreadable receipt"
    for rel, digest in sorted(listed.items()):
        f = REPO / rel
        if not f.exists() or sha256_file(f) != digest:
            return f"{rel} changed since it was built"
    return ""


def suite_media(results):
    """VM install ISO + raw disk: (re)build them when absent or stale (medium_stale), then the boot matrix {SeaBIOS, OVMF} x {ISO as CD,
    ISO as hard disk, raw disk} x {Kernel64, DOS16, ShizukuDOS 0.1} + OVMF Kernel64 direct (UEFI boot manager
    key K) (tools/test_shizuku_se_boot_matrix.py)."""
    iso = REPO / "build" / "windows98-shizuku-second-edition.iso"
    disk = REPO / "build" / "windows98-shizuku-second-edition-disk.img"
    for medium, builder, label, timeout in ((iso, "build_shizuku_se_iso.py", "build the VM install ISO", 3600),
                                            (disk, "build_shizuku_se_disk.py", "build the raw disk image", 1800)):
        why = medium_stale(medium, REPO / "tools" / builder)
        if why:
            print(f"{medium.name}: rebuilding ({why})")
            run_script(results, label, [REPO / "tools" / builder], timeout=timeout)
    run_name = "suite-" + shzlib.utc_now().replace(":", "")
    run([sys.executable, REPO / "tools" / "test_shizuku_se_boot_matrix.py", "--run-name", run_name],
        capture=True, check=False, timeout=8 * 3600)
    mj = REPO / "build" / "shizuku-se-matrix" / run_name / "matrix.json"
    if not mj.exists():
        record(results, "media boot matrix", "FAIL", detail="tools/test_shizuku_se_boot_matrix.py produced no matrix.json")
        return
    summary = json.loads(mj.read_text())
    for cell in summary["cells"]:
        for entry, info in cell["entries"].items():
            name = f"media {cell['firmware']} {cell['medium']} {entry}"
            record(results, name, info["status"], detail=f"{info['seconds']} s" + (
                f"; failed: {info['failed'][:3]}" if info["failed"] else ""), evidence=str(mj.parent))


SUITES = {"host": suite_host, "boot": suite_boot, "interkernel": suite_interkernel, "win64": suite_win64,
          "win98-regression": suite_win98_regression, "media": suite_media,
          "iso": suite_media}  # "iso": the earlier name of the ISO boot suite, now the media matrix


def cmd_test(args):
    results = []
    SUITES[args.suite](results)
    counts = {s: sum(1 for r in results if r["status"] == s) for s in shzlib.RESULTS}
    complete = counts["FAIL"] == 0 and counts["SKIP"] == 0 and counts["BLOCKED"] == 0
    summary = {"suite": args.suite, "utc": shzlib.utc_now(), "counts": counts,
               "verdict": "VERIFIED" if complete else ("FAILED" if counts["FAIL"] else "INCOMPLETE"),
               "git": shzlib.git_state(), "results": results}
    out = BUILD / "results"
    shzlib.write_json(out / f"{args.suite}-{summary['utc'].replace(':', '')}.json", summary)
    shzlib.write_json(out / f"{args.suite}-latest.json", summary)
    print(f"\nsuite {args.suite}: {counts} -> {summary['verdict']}")
    return 1 if counts["FAIL"] else 0


# ------------------------------------------------------------------ package
def cmd_package(args):
    rev = shzlib.git_state()
    stamp = rev["revision"][:12] + ("-dirty" if rev["dirty"] else "")
    name = f"shizukudos-10.0-{args.channel}-{stamp}"
    out = BUILD / "packages"
    out.mkdir(parents=True, exist_ok=True)
    zpath = out / f"{name}.zip"
    files = []
    for sub in ("dos16", "csm", "supervisor"):
        base = BUILD / sub
        for item in ("build-result.json", "BOOTX64.EFI", "esp.img", "esp-conformance.img", "kernel.sys", "command.com",
                     "shizukudos-dos10.img",
                     "shizukudos-dos16-hd32.img", "shizukudos-dos16-dual.img", "csmwrap.ini", "CSMWRAP.EFI",
                     "Csm16.bin", "vgabios.bin", "vbios.bin", "payload.bin"):
            if (base / item).exists():
                files.append((base / item, f"artifacts/{sub}/{item}"))
        for result in base.glob("run-*/result.json"):
            files.append((result, f"evidence/{sub}/{result.parent.name}-result.json"))
    for item in ("shizukudos/dos16", "shizukudos/csm", "shizukudos/supervisor", "shizukudos/tools", "shizukudos/upstream",
                 "docs/shizukudos10", "licenses"):
        for path in sorted((REPO / item).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files.append((path, f"source/{path.relative_to(REPO)}"))
    # GPL/LGPL source offer: the exact upstream trees the binaries were built from (submodules included:
    # CSMWrap LGPL-2.1 + SeaBIOS LGPL-3.0 + its BSD/MIT/Apache parts).
    for upstream, spec in shzlib.load_manifest()["upstreams"].items():
        tree = shzlib.UPSTREAM_DIR / upstream
        if tree.exists() and not spec.get("corpus"):          # corpus binaries are not in this bundle
            tar = out / f"{upstream}-{shzlib.load_manifest()['upstreams'][upstream]['commit'][:12]}.tar.gz"
            run(["tar", "--exclude=.git", "-czf", tar, "-C", tree.parent, upstream], timeout=300)
            files.append((tar, f"upstream-source/{tar.name}"))
    excluded = ("win98", "windows98", ".iso", ".qcow2", ".vdi", "OVMF")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        manifest = {"channel": args.channel, "git": rev, "utc": shzlib.utc_now(), "files": {}}
        for src, arc in files:
            if any(x in str(src) for x in excluded):
                continue
            z.write(src, arc)
            manifest["files"][arc] = sha256_file(src)
        z.writestr("PACKAGE-MANIFEST.json", json.dumps(manifest, indent=2))
    (out / f"{name}.zip.sha256").write_text(f"{sha256_file(zpath)}  {zpath.name}\n")
    print(json.dumps({"package": str(zpath), "sha256": sha256_file(zpath), "files": len(manifest["files"]),
                      "note": "no Windows media, keys, VM disks or firmware images included"}, indent=2))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("doctor")
    p.add_argument("--guest", action="store_true", help="boot the Supervisor and report capabilities seen from inside")
    p = sub.add_parser("build")
    p.add_argument("--profile", choices=sorted(PROFILES), default="dos10")
    p = sub.add_parser("test")
    p.add_argument("--suite", choices=sorted(SUITES), required=True)
    p = sub.add_parser("package")
    p.add_argument("--channel", choices=("dev",), required=True)
    args = parser.parse_args()
    return {"doctor": cmd_doctor, "build": cmd_build, "test": cmd_test, "package": cmd_package}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
