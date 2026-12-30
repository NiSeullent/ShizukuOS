#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""shzmedia.dll: the ShizukuOS media engine (media/src) over pinned, unmodified FFmpeg and dav1d.

FFmpeg is configured LGPL-2.1-or-later only (no --enable-gpl, --enable-version3 or --enable-nonfree) and dav1d is
BSD-2-Clause (zlib: the zlib licence), so the result can be linked into this GPL-2.0-only tree. They are fetched at the commit pinned in
shizukudos/upstream/manifest.json into build/upstream, compiled with mingw-w64 into static archives and linked into one
DLL against the Shizuku ucrtbase/vcruntime140/kernel32. Programs see only the shzm_* interface (win64/include/shzmedia.h).

SHZ_MEDIA_NO_PATENTED=1 leaves out the codecs that are still covered by patents in many countries (H.264, HEVC, VVC,
AAC, E-AC-3, VC-1/WMV, TrueHD/MLP). That is a separate matter from the software licence: see media/README.md.
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
W64 = HERE.parent
sys.path.insert(0, str(W64 / "gfxlibs"))
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from fetch import fetch  # noqa: E402
from shzlib import load_manifest, run, sha256_file  # noqa: E402

PREFIX = "x86_64-w64-mingw32-"
CC, AR, NASM = PREFIX + "gcc", PREFIX + "ar", "nasm"
# the OS runtime is the UCRT one; the same flags are used for FFmpeg, dav1d and the engine
CRT_FLAGS = ["-D_UCRT", "-D__USE_MINGW_ANSI_STDIO=0", "-D_CRT_SECURE_NO_WARNINGS", "-D_WIN32_WINNT=0x0A00"]
CODE_FLAGS = ["-O2", "-fno-ident", "-funwind-tables", "-fno-stack-protector"]
DLL_BASE = 0x7ffd00000000
JOBS = max(1, os.cpu_count() or 1)

PATENTED_DECODERS = ["h264", "hevc", "vvc", "aac", "aac_fixed", "aac_latm", "eac3", "vc1", "vc1image", "wmv3",
                     "wmv3image", "truehd", "mlp"]

# ---------------------------------------------------------------- dav1d (compiled without meson: CI has no need for it)
DAV1D_C = """cdf cpu ctx data decode dequant_tables getbits intra_edge itx_1d lf_mask lib log mem msac obu pal picture qm
ref refmvs scan tables thread_task warpmv wedge x86/cpu win32/thread""".split()
DAV1D_TMPL = """cdef_apply_tmpl cdef_tmpl fg_apply_tmpl filmgrain_tmpl ipred_prepare_tmpl ipred_tmpl itx_tmpl
lf_apply_tmpl loopfilter_tmpl looprestoration_tmpl lr_apply_tmpl mc_tmpl recon_tmpl""".split()
DAV1D_ASM = """cpuid lf_mask msac pal refmvs itx_avx512 cdef_avx2 cdef_avx512 itx_avx2 cdef_sse itx_sse
filmgrain_avx512 ipred_avx512 loopfilter_avx512 looprestoration_avx512 mc_avx512 filmgrain_avx2 ipred_avx2
loopfilter_avx2 looprestoration_avx2 mc_avx2 filmgrain_sse ipred_sse loopfilter_sse looprestoration_sse mc_sse
cdef16_avx512 filmgrain16_avx512 ipred16_avx512 itx16_avx512 loopfilter16_avx512 looprestoration16_avx512 mc16_avx512
cdef16_avx2 filmgrain16_avx2 ipred16_avx2 itx16_avx2 loopfilter16_avx2 looprestoration16_avx2 mc16_avx2 cdef16_sse
filmgrain16_sse ipred16_sse itx16_sse loopfilter16_sse looprestoration16_sse mc16_sse""".split()

DAV1D_CONFIG = {
    "ARCH_AARCH64": 0, "ARCH_ARM": 0, "ARCH_X86": 1, "ARCH_X86_64": 1, "ARCH_X86_32": 0, "ARCH_PPC64LE": 0,
    "ARCH_RISCV": 0, "ARCH_RV32": 0, "ARCH_RV64": 0, "ARCH_LOONGARCH": 0, "ARCH_LOONGARCH32": 0, "ARCH_LOONGARCH64": 0,
    "CONFIG_8BPC": 1, "CONFIG_16BPC": 1, "CONFIG_ASM_DEBUG": 0, "CONFIG_LOG": 0, "HAVE_ASM": 1,
    "HAVE_C11_GENERIC": 1, "TRIM_DSP_FUNCTIONS": 1, "HAVE_IO_H": 1, "HAVE_SYS_TYPES_H": 1, "HAVE_UNISTD_H": 0,
    "HAVE_CLOCK_GETTIME": 0, "HAVE_SIGACTION": 0, "HAVE_POSIX_MEMALIGN": 0, "HAVE_MEMALIGN": 0,
    "HAVE_ALIGNED_ALLOC": 0, "HAVE_DLSYM": 0, "HAVE_GETAUXVAL": 0, "HAVE_ELF_AUX_INFO": 0, "HAVE_PTHREAD_NP_H": 0,
    "HAVE_PTHREAD_GETAFFINITY_NP": 0, "HAVE_PTHREAD_SETAFFINITY_NP": 0, "HAVE_PTHREAD_SETNAME_NP": 0,
    "HAVE_PTHREAD_SET_NAME_NP": 0,
    "_WIN32_WINNT": "0x0A00", "UNICODE": 1, "_UNICODE": 1, "_CRT_DECLARE_NONSTDC_NAMES": 1,
}


def compile_all(jobs):
    """jobs: (command list). Runs them in parallel; the first failure stops the build."""
    with ThreadPoolExecutor(JOBS) as pool:
        for future in [pool.submit(run, cmd) for cmd in jobs]:
            future.result()


def build_dav1d(tree, out):
    lib = out / "libdav1d.a"
    obj = out / "obj"
    gen = out / "gen"
    obj.mkdir(parents=True, exist_ok=True)
    gen.mkdir(parents=True, exist_ok=True)
    defines = dict(DAV1D_CONFIG)
    (gen / "config.h").write_text("".join(f"#define {k} {v}\n" for k, v in defines.items()))
    (gen / "config.asm").write_text("".join(f"%define {k} {v}\n" for k, v in (
        ("STACK_ALIGNMENT", 16), ("private_prefix", "dav1d"), ("ARCH_X86_64", 1), ("ARCH_X86_32", 0), ("PIC", 1),
        ("FORCE_VEX_ENCODING", 0))))
    (gen / "vcs_version.h").write_text('#define DAV1D_VERSION "shizuku"\n')
    include = ["-I", gen, "-I", tree, "-I", tree / "include", "-I", tree / "include" / "dav1d",
               "-I", tree / "include" / "compat" / "gcc"]
    base = [CC, *CODE_FLAGS, *CRT_FLAGS, "-std=c11", "-w", "-mcmodel=small", *include]
    jobs, objects = [], []
    for name in DAV1D_C:
        o = obj / (name.replace("/", "_") + ".o")
        jobs.append([*base, "-c", tree / "src" / f"{name}.c", "-o", o])
        objects.append(o)
    for depth in (8, 16):
        for name in DAV1D_TMPL:
            o = obj / f"{name}_{depth}.o"
            jobs.append([*base, f"-DBITDEPTH={depth}", "-c", tree / "src" / f"{name}.c", "-o", o])
            objects.append(o)
    for name in DAV1D_ASM:
        o = obj / f"asm_{name}.obj"
        jobs.append([NASM, "-f", "win64", "-I", f"{tree / 'src'}/", "-I", f"{gen}/", tree / "src" / "x86" / f"{name}.asm",
                     "-o", o])
        objects.append(o)
    compile_all(jobs)
    lib.unlink(missing_ok=True)
    run([AR, "rcsD", lib, *objects])
    return lib


def build_zlib(tree, out):
    """zlib (the pinned gfxlibs upstream): FFmpeg's PNG decoder (cover pictures) and compressed headers need it."""
    obj = out / "obj"
    obj.mkdir(parents=True, exist_ok=True)
    jobs, objects = [], []
    for src in sorted(tree.glob("*.c")):
        o = obj / (src.stem + ".o")
        jobs.append([CC, *CODE_FLAGS, *CRT_FLAGS, "-w", "-I", tree, "-c", src, "-o", o])
        objects.append(o)
    compile_all(jobs)
    lib = out / "libz.a"
    lib.unlink(missing_ok=True)
    run([AR, "rcsD", lib, *objects])
    return lib


def configure_args(tree, dav1d_tree, dav1d_lib, zlib_tree, zlib_lib, out):
    # FFmpeg asks pkg-config about libdav1d and zlib; a stand-in answers for the archives built above
    pc = out / "pkg-config"
    pc.write_text("#!/bin/sh\n"
                  "case \"$*\" in *dav1d*) i='%s'; l='%s -ldav1d';; *zlib*) i='%s'; l='%s -lz';; "
                  "*--version*) exit 0;; *) exit 1;; esac\n"
                  "case \"$*\" in *--cflags*) echo \"-I$i\";; *--libs*) echo \"-L$l\";; esac\nexit 0\n"
                  % (dav1d_tree / "include", dav1d_lib.parent, zlib_tree, zlib_lib.parent))
    pc.chmod(pc.stat().st_mode | stat.S_IXUSR)
    args = [tree / "configure", "--arch=x86_64", "--target-os=mingw32", "--enable-cross-compile",
            f"--cross-prefix={PREFIX}", f"--pkg-config={pc}", f"--x86asmexe={NASM}",
            "--enable-static", "--disable-shared", "--disable-autodetect", "--disable-programs", "--disable-doc",
            "--disable-network", "--disable-avdevice", "--disable-avfilter", "--disable-encoders", "--disable-muxers",
            "--disable-protocols", "--disable-devices", "--disable-filters", "--disable-hwaccels", "--disable-debug",
            "--disable-pthreads", "--enable-w32threads", "--enable-libdav1d", "--enable-zlib",
            f"--extra-cflags={' '.join(CRT_FLAGS + CODE_FLAGS[1:])}"]
    if os.environ.get("SHZ_MEDIA_NO_PATENTED") == "1":
        args.append("--disable-decoder=" + ",".join(PATENTED_DECODERS))
    return args


def build_ffmpeg(tree, dav1d_tree, dav1d_lib, zlib_tree, zlib_lib, out):
    out.mkdir(parents=True, exist_ok=True)
    args = configure_args(tree, dav1d_tree, dav1d_lib, zlib_tree, zlib_lib, out)
    run([str(a) for a in args], cwd=out, timeout=1800)
    run(["make", f"-j{JOBS}"], cwd=out, timeout=3600)
    return [out / lib / f"{lib}.a" for lib in ("libavformat", "libavcodec", "libswscale", "libswresample", "libavutil")]


def third_party(out):
    """The upstream libraries as static archives, rebuilt only when their pins or this recipe change."""
    ff, dv, z = fetch("ffmpeg"), fetch("dav1d"), fetch("zlib")
    manifest = load_manifest()["upstreams"]
    key = hashlib.sha256(json.dumps([manifest["ffmpeg"]["commit"], manifest["dav1d"]["commit"],
                                     manifest["zlib"].get("commit", manifest["zlib"].get("sha256", "")), os.environ.get("SHZ_MEDIA_NO_PATENTED", ""), CRT_FLAGS, CODE_FLAGS,
                                     sha256_file(Path(__file__))]).encode()).hexdigest()[:16]
    root = out / "media" / key
    stamp = root / "done.json"
    libs = [root / "ffmpeg" / lib / f"{lib}.a" for lib in
            ("libavformat", "libavcodec", "libswscale", "libswresample", "libavutil")] + [root / "dav1d" / "libdav1d.a",
                                                                                 root / "zlib" / "libz.a"]
    if not (stamp.is_file() and all(p.is_file() for p in libs)):
        shutil.rmtree(root, ignore_errors=True)
        dav1d_lib = build_dav1d(dv, root / "dav1d")
        build_ffmpeg(ff, dv, dav1d_lib, z, build_zlib(z, root / "zlib"), root / "ffmpeg")
        stamp.write_text(json.dumps({"ffmpeg": manifest["ffmpeg"]["commit"], "dav1d": manifest["dav1d"]["commit"]}))
    return root, ff, dv, libs


def build(out):
    """Builds <out>/shzmedia.dll and libshzmedia.a. Returns (image files, build information)."""
    root, ff, dv, libs = third_party(out)
    include = ["-I", W64 / "include", "-I", HERE / "src", "-I", ff, "-I", root / "ffmpeg", "-I", dv / "include"]
    objects, jobs = [], []
    for src in sorted((HERE / "src").glob("*.c")):
        o = root / "engine" / (src.stem + ".o")
        o.parent.mkdir(parents=True, exist_ok=True)
        jobs.append([CC, *CODE_FLAGS, *CRT_FLAGS, "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                     "-Wno-deprecated-declarations", "-DBUILDING_SHZMEDIA", *include, "-c", src, "-o", o])
        objects.append(o)
    crt = root / "engine" / "crtshim.o"
    jobs.append([CC, *CODE_FLAGS, "-w", "-fno-builtin", *CRT_FLAGS, "-c", W64 / "gfxlibs" / "src" / "crtshim.c",
                 "-o", crt])
    compile_all(jobs)
    crtlib = root / "engine" / "libmediacrt.a"
    crtlib.unlink(missing_ok=True)
    run([AR, "rcsD", crtlib, crt])
    dll = out / "shzmedia.dll"
    imports = ["vcruntime140", "ucrtbase", "gdi32", "user32", "winmm", "ole32", "bcrypt", "kernel32", "ntdll"]
    run([CC, "-shared", "-nostdlib", "-Wl,--entry,DllMain", "-Wl,--kill-at", f"-Wl,--image-base,{DLL_BASE:#x}",
         "-Wl,--dynamicbase", "-Wl,--strip-all", f"-Wl,--out-implib,{out / 'libshzmedia.a'}", *objects,
         "-Wl,--start-group", *libs, "-Wl,--end-group", crtlib, "-L", out, *[f"-l{n}" for n in imports],
         "-lgcc", "-o", dll])
    manifest = load_manifest()["upstreams"]
    files = [("\\SHZ\\SYS64\\shzmedia.dll", dll.read_bytes())]
    for name, tree in (("ffmpeg", ff), ("dav1d", dv)):
        for rel in manifest[name]["license_files"]:
            files.append((f"\\SHZ\\LICENSES\\{name}\\{Path(rel).name}", (tree / rel).read_bytes()))
    return files, {"dll": dll.name, "bytes": dll.stat().st_size, "sha256": sha256_file(dll),
                   "upstreams": {n: manifest[n]["commit"] for n in ("ffmpeg", "dav1d")},
                   "patented_codecs": os.environ.get("SHZ_MEDIA_NO_PATENTED") != "1"}


if __name__ == "__main__":
    third_party(Path(sys.argv[1]).resolve())
