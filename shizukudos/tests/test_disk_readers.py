#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test for the disk tool's exFAT and NTFS readers and its FAT32 check (ASan and UBSan).

The exFAT and NTFS images are made by mkfs.exfat and mkfs.ntfs and filled through the FUSE drivers, so the bytes the
readers parse were written by independent implementations; every listed file must match what was written. The FAT32
check must pass a clean mkfs.vfat volume and report each kind of damage put into it. Needs root (loop mounts),
exfatprogs, exfat-fuse, ntfs-3g, dosfstools and mtools."""
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKS = 0


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, **kw)


def check(ok, what):
    global CHECKS
    CHECKS += 1
    if not ok:
        raise SystemExit("FAIL: " + what)


def fnv(data):
    h = 1469598103934665603
    for b in data:
        h = ((h ^ b) * 1099511628211) & 0xffffffffffffffff
    return f"{h:016x}"


def fill(root, rng, many):
    """Writes a tree under `root`; returns {relative path: bytes or None for a directory}."""
    made = {}

    def put(rel, data):
        (root / rel).write_bytes(data)
        made[rel] = data

    def mk(rel):
        (root / rel).mkdir()
        made[rel] = None

    mk("docs"); mk("docs/깊은 폴더"); mk("docs/깊은 폴더/more"); mk("many")
    put("hello.txt", b"hello\n")
    put("empty", b"")
    put("docs/한글 이름의 긴 파일 이름 " + "x" * 120 + ".bin", rng.randbytes(70001))
    put("docs/깊은 폴더/more/emoji \U0001f600.txt", b"smile")
    put("big.bin", rng.randbytes(3 * 1024 * 1024 + 5))
    for i in range(many):
        put(f"many/file number {i:05d} with a longer name.dat", rng.randbytes(i % 7 * 100))
    # fragmentation: two files grown in turns, so their clusters interleave
    with open(root / "frag-a", "wb") as a, open(root / "frag-b", "wb") as b:
        da, db = bytearray(), bytearray()
        for i in range(600):
            for f, d in ((a, da), (b, db)):
                piece = rng.randbytes(4096)
                f.write(piece); f.flush(); os.fsync(f.fileno()); d += piece
    made["frag-a"], made["frag-b"] = bytes(da), bytes(db)
    # holes made by deleting every other file, then filling them with one large file
    for i in range(0, many, 2):
        os.remove(root / f"many/file number {i:05d} with a longer name.dat")
        del made[f"many/file number {i:05d} with a longer name.dat"]
    put("after-holes.bin", rng.randbytes(1024 * 1024))
    return made


def reader(exe, img, mode="list"):
    p = subprocess.run([str(exe), str(img), mode], capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def compare(exe, img, made, kind):
    rc, out, err = reader(exe, img)
    check(rc == 0 and not err, f"{kind}: reader rc={rc} {err[:2000]}")
    seen = {}
    for line in out.splitlines():
        part = line.split("\t")
        seen[part[1]] = None if part[0] == "D" else (int(part[2]), part[3])
    check(set(seen) == set(made), f"{kind}: names differ: only read {sorted(set(seen) - set(made))[:5]} "
                                  f"only written {sorted(set(made) - set(seen))[:5]}")
    for name, data in made.items():
        want = None if data is None else (len(data), fnv(data))
        check(seen[name] == want, f"{kind}: {name} read back differently")


def exfat(exe, work, rng):
    for cluster in ("4K", "32K"):
        img = work / f"exfat-{cluster}.img"
        with open(img, "wb") as f:
            f.truncate(96 << 20)
        run("mkfs.exfat", "-c", cluster, img)
        dev = run("losetup", "-f", "--show", img).stdout.decode().strip()
        mnt = work / "mx"
        mnt.mkdir(exist_ok=True)
        try:
            run("mount.exfat-fuse", dev, mnt)
            made = fill(mnt, rng, 300)
            run("umount", mnt)
        finally:
            run("losetup", "-d", dev)
        run("fsck.exfat", "-n", img)
        compare(exe, img, made, f"exfat {cluster}")


def ntfs(exe, work, rng):
    for cluster in (4096, 65536):
        img = work / f"ntfs-{cluster}.img"
        with open(img, "wb") as f:
            f.truncate(128 << 20)
        run("mkfs.ntfs", "-q", "-F", "-f", "-c", str(cluster), img)
        mnt = work / "mn"
        mnt.mkdir(exist_ok=True)
        run("ntfs-3g", img, mnt)
        try:
            made = fill(mnt, rng, 1500)
            sparse = mnt / "sparse"
            with open(sparse, "wb") as f:
                f.seek(5 << 20); f.write(b"end")
            made["sparse"] = sparse.read_bytes()
        finally:
            run("umount", mnt)
        compare(exe, img, made, f"ntfs {cluster}")


def fat_fields(b):
    bps = struct.unpack_from("<H", b, 11)[0]
    spc = b[13]
    rsvd = struct.unpack_from("<H", b, 14)[0]
    nfats = b[16]
    fatsz = struct.unpack_from("<I", b, 36)[0]
    return bps, spc, rsvd, nfats, fatsz


def fat32(exe, work, rng):
    img = work / "fat.img"
    with open(img, "wb") as f:
        f.truncate(64 << 20)
    run("mkfs.vfat", "-F", "32", "-s", "1", img)
    src = work / "src"
    src.mkdir()
    (src / "A.BIN").write_bytes(rng.randbytes(5000))
    (src / "B.BIN").write_bytes(rng.randbytes(3000))
    (src / "a long file name.txt").write_bytes(b"x" * 100)
    run("mmd", "-i", img, "::DIR")
    for n in ("A.BIN", "B.BIN", "a long file name.txt"):
        run("mcopy", "-i", img, src / n, "::" + n)
        run("mcopy", "-i", img, src / n, "::DIR/" + n)
    clean = img.read_bytes()

    def report(data):
        p = work / "case.img"
        p.write_bytes(data)
        rc, out, err = reader(exe, p, "check")
        check(not err, "fat32: " + err[:2000])
        return rc, dict(kv.split("=") for kv in out.split() if "=" in kv), out

    rc, rep, out = report(clean)
    check(rc == 0 and rep["files"] == "6" and rep["dirs"] == "1" and all(
        rep[k] == "0" for k in ("cross", "links", "size", "entries", "lost", "fat", "dirty", "freecount", "incomplete")),
        "fat32 clean: " + out)

    bps, spc, rsvd, nfats, fatsz = fat_fields(clean)
    fat0 = rsvd * bps
    data = (rsvd + nfats * fatsz) * bps
    root = clean[data:data + bps * spc]
    entries = {root[i:i + 11]: i for i in range(0, len(root), 32) if root[i] not in (0, 0xe5) and root[i + 11] != 0x0f}
    a = entries[b"A       BIN"]
    b = entries[b"B       BIN"]
    a_first = struct.unpack_from("<H", root, a + 26)[0]
    b_first = struct.unpack_from("<H", root, b + 26)[0]

    def with_fat(edits, both=True):
        d = bytearray(clean)
        for cluster, value in edits:
            for k in range(2 if both else 1):
                struct.pack_into("<I", d, fat0 + k * fatsz * bps + cluster * 4, value)
        return d

    rc, rep, out = report(with_fat([(a_first + 1, b_first)]))       # A runs into B
    check(int(rep["cross"]) >= 1, "fat32 cross link not found: " + out)
    rc, rep, out = report(with_fat([(a_first + 2, a_first)]))       # A loops
    check(int(rep["cross"]) >= 1, "fat32 loop not found: " + out)
    rc, rep, out = report(with_fat([(a_first + 1, 0)]))             # A's chain ends in a free cluster
    check(int(rep["links"]) >= 1, "fat32 broken link not found: " + out)
    rc, rep, out = report(with_fat([(60000, 0x0fffffff)]))          # allocated, in no file
    check(rep["lost"] == "1" and rep["freecount"] == "1", "fat32 lost cluster not found: " + out)
    rc, rep, out = report(with_fat([(60000, 0x0fffffff)], both=False))
    check(int(rep["fat"]) >= 1, "fat32 FAT copies differ not found: " + out)
    rc, rep, out = report(with_fat([(1, 0x07ffffff)]))
    check(rep["dirty"] == "1", "fat32 dirty flag not found: " + out)
    d = bytearray(clean)
    struct.pack_into("<I", d, data + a + 28, 90000)                 # A claims more than its chain holds
    rc, rep, out = report(d)
    check(rep["size"] == "1" and "A.BIN" in out, "fat32 size mismatch not found: " + out)
    d = bytearray(clean)
    struct.pack_into("<I", d, 32, 1 << 30)                          # a volume larger than the device
    rc, rep, out = report(d)
    check(rc == 1 and rep["rc"] == "-3", "fat32 oversized volume accepted: " + out)


def main():
    cc = shutil.which("clang") or shutil.which("gcc")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        exe = work / "reader_host"
        run(cc, "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all", HERE / "disks" / "reader_host.c", "-o", exe)
        rng = random.Random(2026)
        fat32(exe, work, rng)
        exfat(exe, work, rng)
        ntfs(exe, work, rng)
    print(f"PASS disk readers: {CHECKS} checks")


if __name__ == "__main__":
    sys.exit(main())
