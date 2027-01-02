#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The 32-bit (x86) system DLLs that a 32-bit program loads from \\SHZ\\SYSWOW64, built from the same sources as the
x64 ones, and the 32-bit test programs. build.py calls build() and packs the files it returns.

The system call stubs are the only thing generated differently: wow32/gen_thunks32.py writes them from
wow32/syscalls32.tbl (kernel64 takes one layout, the x64 one; abi/wow64.h)."""
import importlib.util
from pathlib import Path

import verres
from shzlib import run

W64 = Path(__file__).resolve().parent
WOW = W64 / "wow32"
CC = "i686-w64-mingw32-gcc"
NTSYS = W64.parent / "kernel64" / "ntsys.h"
NTDLL_BASE = "0x77000000"
K32_BASE = "0x75000000"
# -mstackrealign: a Windows caller guarantees a 4-byte aligned stack only. Frame pointers stay for stack traces.
COMMON = ["-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
          "-fno-tree-loop-distribute-patterns", "-fno-omit-frame-pointer", "-mstackrealign",
          "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-cast-function-type"]
LINK = ["-nostdlib", "-Wl,--kill-at", "-Wl,--enable-stdcall-fixup", "-Wl,--dynamicbase"]


def generator():
    spec = importlib.util.spec_from_file_location("gen_thunks32", WOW / "gen_thunks32.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build(out, scan_exports, write_def):
    """Returns (files to pack as (guest path, bytes), {name: exports} for the build record)."""
    out = out / "x86"
    res = out / "res"
    res.mkdir(parents=True, exist_ok=True)
    gen = generator()
    source, made, hand = gen.generate(NTSYS, WOW / "syscalls32.tbl")
    (out / "thunks32.c").write_text(source)
    (out / "syscalls32_numbers.h").write_text(gen.numbers_header(NTSYS))

    def version(filename, description, kind=verres.VFT_DLL):
        return verres.compile_version(res, filename, description, kind, fmt="coff", windres="i686-w64-mingw32-windres")

    # ntdll: unwind.c is the x64 table-based handling and compiles to nothing here (unwind_x86.c replaces it).
    sources = sorted((W64 / "ntdll").glob("*.c"))
    names = scan_exports([p for p in sources if p.name != "unwind.c"], "NTAPI")
    names = [n for n in names if n != "ShzInitSync"] + ["RtlCaptureContext"]
    calls = [*made, *hand]
    names = sorted(set(names) | set(calls))
    aliases = [f"Zw{n[2:]} = {n}" for n in sorted(calls) if n.startswith("Nt")]
    write_def(out / "ntdll.def", "ntdll.dll", names, aliases)
    ntdll = out / "ntdll.dll"
    run([CC, *COMMON, "-DSHZ_NTDLL_BUILD", "-shared", *LINK, "-Wl,--entry,_ShzNtdllEntry@12",
         f"-Wl,--image-base,{NTDLL_BASE}", "-Wl,--subsystem,console", "-I", W64 / "include", "-I", WOW, "-I", out,
         *sources, out / "thunks32.c", WOW / "thunks32_hand.c", W64 / "ntdll" / "ntdll_asm32.S", out / "ntdll.def",
         version("ntdll.dll", "NT Layer DLL"), f"-Wl,--out-implib,{out / 'libntdll.a'}", "-lgcc", "-o", ntdll])

    sources = sorted((W64 / "kernel32").glob("*.c"))
    k32_names = scan_exports(sources, "K32API")
    forwards = [f"{n} = ntdll.{n}" for n in ("RtlCaptureContext", "RtlUnwind", "RtlPcToFileHeader", "RtlRaiseException",
                                              "RtlCaptureStackBackTrace", "VerSetConditionMask") if n in names]
    forwards += [f"{n} = ntdll.{t}" for n, t in (("ResolveDelayLoadedAPI", "LdrResolveDelayLoadedAPI"),
                                                  ("ResolveDelayLoadsFromDll", "LdrResolveDelayLoadsFromDll"))
                 if t in names]
    write_def(out / "kernel32.def", "kernel32.dll", k32_names, forwards)
    kernel32 = out / "kernel32.dll"
    run([CC, *COMMON, "-shared", *LINK, "-Wl,--entry,_ShzKernel32Entry@12", f"-Wl,--image-base,{K32_BASE}",
         "-Wl,--subsystem,console", "-I", W64 / "include", *sources, out / "kernel32.def",
         version("kernel32.dll", "Windows NT BASE API Client DLL"), f"-Wl,--out-implib,{out / 'libkernel32.a'}",
         "-L", out, "-lntdll", "-lgcc", "-o", kernel32])

    files = [("\\SHZ\\SYSWOW64\\ntdll.dll", ntdll.read_bytes()), ("\\SHZ\\SYSWOW64\\kernel32.dll", kernel32.read_bytes())]
    for src in sorted((W64 / "tests32").glob("t_*.c")):
        exe = out / f"{src.stem}.exe"
        run([CC, *COMMON, *LINK, "-Wl,--entry,_ShzStart", "-Wl,--subsystem,console", "-Wl,--image-base,0x400000",
             "-I", W64 / "include", "-I", W64 / "crt", src, W64 / "crt" / "shzcrt.c", version(f"{src.stem}.exe", f"Shizuku 32-bit self-check {src.stem}", verres.VFT_APP),
             "-L", out, "-lkernel32", "-lntdll", "-lgcc", "-o", exe])
        files.append((f"\\SHZ\\TESTS32\\{exe.name.upper()}", exe.read_bytes()))
    return files, {"ntdll32": len(names) + len(aliases), "kernel32_32": len(k32_names)}
