#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The system call thunks of the 32-bit ntdll: every call has one, each takes as many arguments as the prototype the
callers are compiled against, and they compile for i686. Host only: nothing is executed (the guest tests do that)."""
import importlib.util
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SHZ = Path(__file__).resolve().parents[1]
WOW = SHZ / "win64/wow32"
DECL = re.compile(r"(?:NTSTATUS|int32_t|LONG)\s+(?:NTAPI_?\s+|WINAPI\s+|__stdcall\s+|SHZ_NT\s+)?"
                  r"(Nt\w+)\s*\(((?:[^;{}()]|\([^()]*\))*)\)\s*;", re.S)
DEF = re.compile(r"__stdcall (Nt\w+)\(([^)]*)\)")


def count(parameters):
    text = parameters.strip()
    if text in ("", "void", "VOID"):
        return 0
    depth, n = 0, 1
    for c in text:
        depth += (c == "(") - (c == ")")
        n += c == "," and depth == 0
    return n


def main():
    spec = importlib.util.spec_from_file_location("gen_thunks32", WOW / "gen_thunks32.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    ntsys, tbl = SHZ / "kernel64/ntsys.h", WOW / "syscalls32.tbl"
    source, made, hand = gen.generate(ntsys, tbl)
    hand_text = (WOW / "thunks32_hand.c").read_text()
    written = {m[1]: count(m[2]) for m in DEF.finditer(hand_text)}
    assert sorted(written) == sorted(hand), ("thunks32_hand.c and the 'hand' lines differ",
                                             sorted(set(hand) ^ set(written)))
    declared = {}
    for path in (SHZ / "win64").rglob("*.[ch]"):
        if WOW in path.parents:
            continue
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(errors="replace"), flags=re.S)
        for m in DECL.finditer(text):
            declared.setdefault(m[1], set()).add(count(m[2]))
    rows = gen.table(tbl)
    checked = 0
    for name in [*made, *hand]:
        n = written[name] if name in written else len(rows[name])
        if name in declared:
            assert declared[name] == {n}, (name, "thunk takes", n, "callers declare", declared[name])
            checked += 1
    assert checked > 150, checked

    cc = shutil.which("i686-w64-mingw32-gcc")
    if not cc:
        print(f"PASS: {len(made) + len(hand)} thunks, {checked} prototypes agree; i686 compiler absent, not compiled")
        return
    with tempfile.TemporaryDirectory() as out:
        out = Path(out)
        (out / "thunks32.c").write_text(source)
        (out / "syscalls32_numbers.h").write_text(gen.numbers_header(ntsys))
        for unit in (out / "thunks32.c", WOW / "thunks32_hand.c"):
            subprocess.run([cc, "-c", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
                            "-I", str(WOW), "-I", str(out), str(unit), "-o", str(out / (unit.stem + ".o"))], check=True)
    print(f"PASS: {len(made) + len(hand)} thunks compile for i686, {checked} prototypes agree")


if __name__ == "__main__":
    main()
