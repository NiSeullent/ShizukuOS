#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a Kernel64 development ISO with no locally supplied inputs, so CI can produce it.

The product ISO (tools/build_shizuku_se_iso.py) also carries ShizukuDOS DOS16, which needs a pinned Open Watcom
snapshot that cannot be downloaded any more. This builder leaves DOS16, the Supervisor and CSMWrap out and ships:

  BIOS  isolinux menu -> Multiboot Kernel64: desktop (default), installer, self-tests
  UEFI  the project's loader -> Kernel64 desktop; key I in its menu opens the installer

Output: build/ci-iso/shizukuos-<commit>.iso, its .sha256 and .json receipt.
--boot-test boots that ISO under QEMU (BIOS and UEFI) until the desktop reports ready, and keeps screenshots.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_shizuku_se_iso as product  # noqa: E402  (licence/source and epoch rules of the product ISO)
import shizuku_se_media as media  # noqa: E402

SHZ = ROOT / "shizukudos"
BUILD = ROOT / "build"
OUT = BUILD / "ci-iso"
SETUP = OUT / "setup"
EPOCH = product.FIXED_EPOCH
MIB = 1024 * 1024
ISOLINUX = "isolinux"
K64 = "SHZ/K64"
EFI_IMAGE = "efiboot.img"
NOT_SHIPPED = {"csmwrap", "syslinux", "freedos-kernel", "freedos-freecom"}   # syslinux has its own payload
SOURCE_UPSTREAMS = ("wine", "freetype")                                     # LGPL/GPL code inside WIN64.IMG
OVMF = (("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"))
# The live desktop is SHZSHELL (shell/, built by win64/build.py with cargo). Both boot paths name it, so an image
# without it fails visibly instead of falling back, and the boot test accepts only that shell's ready line.
DESKTOP_CMDLINE = "shz.desktop shz.shell=shzshell"
READY = re.compile(r"SHZSHELL\.EXE pid \d+\] SHZ-SHELL READY registered=1 desktop_painted=1 tray_painted=1")


def build_components() -> None:
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH))
    for command in (["kbuild.py"], ["win64/build.py"], ["supervisor/build.py", "--loader-only"],
                    ["install/mkpayload.py", "--without-dos", "--desktop", "--out", str(SETUP)]):
        print("== " + " ".join(command), flush=True)
        subprocess.run([sys.executable, str(SHZ / command[0]), *command[1:]], cwd=ROOT, env=env, check=True)


def menu(installer: bool) -> bytes:
    k64, setup = f"/{K64}", f"/{media.SETUP_ISO_DIR}/{media.SETUP_MAIN}"
    kernel = f"{k64}/BOOT.ELF"
    entries = (
        ("desktop", "^Start ShizukuOS", f"{kernel} {DESKTOP_CMDLINE} --- {k64}/KERNEL64S.BIN --- {k64}/WIN64.IMG"),
        ("setup", "^Install ShizukuOS - select and confirm the target",
         f"{kernel} shz.setup=interactive shz.noapps --- {k64}/KERNEL64S.BIN --- {setup}"),
        ("kernel64", "^Kernel64 component diagnostics", f"{kernel} --- {k64}/KERNEL64S.BIN --- {k64}/WIN64.IMG"),
    )
    if not installer:
        entries = tuple(entry for entry in entries if entry[0] != "setup")
    lines = ["SERIAL 0 115200", "UI menu.c32", "PROMPT 0", "TIMEOUT 50", "MENU TITLE ShizukuOS development ISO",
             "DEFAULT desktop", ""]
    for label, title, append in entries:
        lines += [f"LABEL {label}", f"  MENU LABEL {title}", "  KERNEL mboot.c32", f"  APPEND {append}", ""]
    return "\n".join(lines).encode("ascii")


def licences() -> dict[str, bytes]:
    """Licence texts of every upstream the build used, and corresponding source of the copyleft ones."""
    payload = {"LICENSES/ShizukuOS-GPL-2.0.txt": (ROOT / "LICENSE").read_bytes()}
    for name, spec in media.shzlib.load_manifest()["upstreams"].items():
        tree = BUILD / "upstream" / name
        if name in NOT_SHIPPED or not tree.is_dir():
            continue
        if name in SOURCE_UPSTREAMS:
            texts, tarball = product.pristine_upstream(name, spec)
            payload[f"SOURCE/{name}-{spec['commit'][:12]}.tar.gz"] = tarball
        else:
            texts = {path: (tree / path).read_bytes() for path in spec.get("license_files", []) if (tree / path).is_file()}
        for path, data in texts.items():
            payload[f"LICENSES/{name}-{path.replace('/', '-')}"] = data
    payload.update(media.syslinux_payload("THIRDPARTY"))
    return payload


def build_iso() -> Path:
    commit = product.git_output("rev-parse", "HEAD")
    syslinux = media.syslinux()
    loader = media.DEFAULT_LOADER.read_bytes()
    kernel = {name: path.read_bytes() for name, path in media.K64_FILES.items()}
    # The installer goes on the medium only if it passes the product ISO's public-payload checks (size bound
    # included). Otherwise the ISO is a live-boot one, and the receipt and the log say why.
    installer = f"{media.SETUP_ISO_DIR}/{media.SETUP_MAIN}"
    setup, skipped = {}, None
    try:
        setup, info = media.setup_payload(SETUP)
        skipped = None if setup else info.get("note")
    except ValueError as exc:
        skipped = str(exc)
    if skipped:
        print(f"::warning::installer left off the ISO: {skipped}", flush=True)

    payload = {f"{ISOLINUX}/isolinux.bin": syslinux["isolinux.bin"].read_bytes(),
               f"{ISOLINUX}/isolinux.cfg": menu(bool(setup))}
    payload.update({f"{ISOLINUX}/{name}": syslinux[name].read_bytes() for name in media.SYSLINUX_MODULES})
    payload.update({f"{K64}/{name}": data for name, data in kernel.items()})
    payload.update(setup)

    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as scratch:
        work = Path(scratch)
        efi = {"EFI/BOOT/BOOTX64.EFI": loader,
               "EFI/SHIZUKU/BOOT.INI": media.boot_ini("kernel64", 5),
               "SHZDOS/KERNEL64.INI": f"cmdline = {DESKTOP_CMDLINE}\r\n".encode("ascii"),
               "SHZDOS/KERNEL64S.BIN": kernel["KERNEL64S.BIN"],
               "SHZDOS/WIN64.IMG": kernel["WIN64.IMG"]}
        if setup:
            efi[installer] = setup[installer]
        payload[EFI_IMAGE] = product.build_efi_image(work, efi)
        payload.update(licences())
        payload["SOURCE/shizukuos-source.tar.gz"] = subprocess.run(
            ["git", "-C", str(ROOT), "archive", "--format=tar.gz", f"--prefix=shizukuos-{commit[:12]}/", "HEAD"],
            capture_output=True, check=True).stdout
        payload["README.TXT"] = (
            "ShizukuOS development ISO (Kernel64). Not the product ISO: no ShizukuDOS DOS16, no Supervisor,\r\n"
            f"no CSM. Secure Boot must be off. Source commit {commit}\r\n"
            "BIOS: menu, desktop after 5 seconds. UEFI: desktop after 5 seconds.\r\n"
            + ("Installer: menu entry (BIOS) or key I (UEFI); it changes a disk only after you confirm it.\r\n"
               if setup else "This ISO has no installer: it runs from memory and changes no disk.\r\n")).encode("ascii")

        stage = work / "stage"
        for name, data in payload.items():
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for path in [stage, *stage.rglob("*")]:
            os.utime(path, (EPOCH, EPOCH))
        iso = OUT / f"shizukuos-{commit[:12]}.iso"
        subprocess.run([
            "xorriso", "-as", "mkisofs", "-iso-level", "3", "-J", "-joliet-long", "-R", "-V", "SHIZUKUOS",
            "-c", f"{ISOLINUX}/boot.cat", "-b", f"{ISOLINUX}/isolinux.bin",
            "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
            "-isohybrid-mbr", str(syslinux["isohdpfx.bin"]),
            "-eltorito-alt-boot", "-e", EFI_IMAGE, "-no-emul-boot", "-isohybrid-gpt-basdat",
            "-o", str(iso), str(stage)], env=dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH)), check=True)

    digest = product.sha256_path(iso)
    iso.with_suffix(".iso.sha256").write_text(f"{digest}  {iso.name}\n")
    iso.with_suffix(".json").write_text(json.dumps({
        "iso": iso.name, "bytes": iso.stat().st_size, "sha256": digest, "commit": commit,
        "dirty": bool(product.git_output("status", "--porcelain", "--untracked-files=no")),
        "profile": "kernel64-development", "omitted": ["ShizukuDOS DOS16", "Supervisor", "CSMWrap"], "installer_omitted_because": skipped,
    }, indent=2) + "\n")
    print(f"{iso}\nbytes {iso.stat().st_size}\nsha256 {digest}")
    return iso


def screendump(path: Path, monitor: Path) -> None:
    with socket.socket(socket.AF_UNIX) as link:
        link.connect(str(monitor))
        link.sendall(f"screendump {path}\n".encode())
        time.sleep(3)


def boot(iso: Path, firmware: str, timeout: int) -> bool:
    work = OUT / f"boot-{firmware}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    serial = work / "serial.log"
    with tempfile.TemporaryDirectory() as short:          # AF_UNIX paths are limited to about 100 bytes
        monitor = Path(short) / "monitor.sock"
        command = ["qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "512",
                   "-display", "none", "-vga", "std", "-net", "none", "-no-reboot", "-cdrom", str(iso), "-boot", "d",
                   "-serial", f"file:{serial}", "-monitor", f"unix:{monitor},server,nowait"]
        if firmware == "uefi":
            pair = next((p for p in OVMF if all(Path(f).exists() for f in p)), None)
            if pair is None:
                raise SystemExit("OVMF firmware not installed")
            variables = work / "OVMF_VARS.fd"
            shutil.copyfile(pair[1], variables)
            command += ["-machine", "q35", "-global", "ICH9-LPC.disable_s3=1",
                        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={pair[0]}",
                        "-drive", f"if=pflash,format=raw,unit=1,file={variables}"]
        else:
            command += ["-machine", "pc"]
        ready = False
        with open(work / "qemu.log", "wb") as log:
            guest = subprocess.Popen(command, stdout=log, stderr=log)
            try:
                deadline = time.time() + timeout
                while time.time() < deadline and guest.poll() is None and not ready:
                    time.sleep(2)
                    ready = serial.exists() and bool(READY.search(serial.read_text(errors="replace")))
                if guest.poll() is None:
                    time.sleep(15)                        # let the desktop finish painting
                    screendump(work / "screen.ppm", monitor)
                    ready = ready and guest.poll() is None
            finally:
                guest.kill()
                guest.wait()
    if (work / "screen.ppm").exists():
        from PIL import Image
        Image.open(work / "screen.ppm").save(work / "screen.png")
        (work / "screen.ppm").unlink()
    print(f"boot {firmware}: {'desktop ready' if ready else 'FAIL'} ({serial})", flush=True)
    if not ready and serial.exists():
        print(serial.read_text(errors="replace")[-3000:])
    return ready


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reuse-builds", action="store_true", help="package the existing build/ outputs")
    parser.add_argument("--boot-test", action="store_true", help="boot the ISO in QEMU (BIOS and UEFI)")
    parser.add_argument("--boot-timeout", type=int, default=600)
    args = parser.parse_args()
    if not args.reuse_builds:
        build_components()
    iso = build_iso()
    if args.boot_test:
        results = [boot(iso, firmware, args.boot_timeout) for firmware in ("bios", "uefi")]
        return 0 if all(results) else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
