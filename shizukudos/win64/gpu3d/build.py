#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""3D graphics APIs of the ShizukuOS Win64 runtime: OpenGL, Vulkan and Direct3D for games.

Everything is built from manifest-pinned upstreams into build/shizukudos/win64/gpu3d/ with the clang/mingw-w64/UCRT
toolchain of webkit/deps/toolchain.py (run that first):

    python3 shizukudos/win64/webkit/deps/toolchain.py
    python3 shizukudos/win64/gpu3d/build.py            # llvm, mesa, loader, dxvk, vkd3d, tests
    python3 shizukudos/win64/build.py                  # packs what is there into WIN64.IMG

LLVM is only needed to build Mesa's llvmpipe and lavapipe (the software renderers that work on any PC); the first build
of it takes about half an hour on four cores and is kept. Outputs:

    gpu3d/bin/*.dll          opengl32.dll, vulkan-1.dll, the software Vulkan driver, DXVK and vkd3d-proton DLLs
    gpu3d/tests/*.exe        sample programs used by tests/run_gpu3d.py
    gpu3d/licenses/          licence files of everything shipped
    gpu3d/gpu3d.json         pins, sizes and hashes
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
import shzlib  # noqa: E402
from shzlib import BUILD, REPO, run  # noqa: E402

TRIPLE = "x86_64-w64-mingw32"
TC = BUILD / "webkit" / "toolchain"
UPSTREAM = REPO / "build" / "upstream"
OUT = BUILD / "win64" / "gpu3d"
WORK = BUILD / "gpu3d-work"
JOBS = str(os.cpu_count() or 2)


def fetch(name):
    """Fetch a manifest-pinned upstream (with its pinned submodules) into build/upstream/<name> and verify the pin."""
    spec = shzlib.load_manifest()["upstreams"][name]
    dest = UPSTREAM / name
    head = lambda: subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True,  # noqa: E731
                                  text=True).stdout.strip()
    if not ((dest / ".git").exists() and head() == spec["commit"]):
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        run(["git", "-C", dest, "init", "-q"])
        run(["git", "-C", dest, "remote", "add", "origin", spec["repository"]])
        if spec.get("sparse_paths"):
            run(["git", "-C", dest, "sparse-checkout", "set", "--no-cone", *spec["sparse_paths"]])
        run(["git", "-C", dest, "fetch", "-q", "--depth", "1", "origin", spec["commit"]], timeout=3600)
        run(["git", "-C", dest, "checkout", "-q", "FETCH_HEAD"], timeout=1800)
        if head() != spec["commit"]:
            raise RuntimeError(f"{name}: pinned {spec['commit']} but found {head()}")
    if spec.get("git_submodules"):
        run(["git", "-C", dest, "submodule", "update", "-q", "--init", "--recursive", "--depth", "1"], timeout=3600)
    return dest


def patched(name):
    """Pristine copy of the pinned tree under WORK with patches/<name>/*.patch applied."""
    src = fetch(name)
    dest = WORK / f"src-{name}"
    stamp = WORK / f"src-{name}.stamp"
    patches = sorted((HERE / "patches" / name).glob("*.patch"))
    key = shzlib.load_manifest()["upstreams"][name]["commit"] + "".join(shzlib.sha256_file(p) for p in patches)
    if dest.exists() and stamp.exists() and stamp.read_text() == key:
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    WORK.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    for patch in patches:
        run(["patch", "-p1", "-N", "--quiet", "-d", dest, "-i", patch])
    stamp.write_text(key)
    return dest


def tc_env():
    if not (TC / "bin" / f"{TRIPLE}-clang++").exists():
        raise SystemExit("toolchain missing: run shizukudos/win64/webkit/deps/toolchain.py first")
    env = dict(os.environ)
    env["PATH"] = f"{TC / 'bin'}:{env['PATH']}"
    return env


def host_llvm_tool(name):
    for candidate in (shutil.which(f"{name}-18"), f"/usr/lib/llvm-18/bin/{name}", shutil.which(name)):
        if candidate and Path(candidate).exists():
            return candidate
    raise SystemExit(f"required tool missing: {name} (LLVM 18)")


LLVM_PREFIX = WORK / "llvm"


def build_llvm():
    """Static X86-only LLVM libraries for the software renderers' JIT."""
    spec = shzlib.load_manifest()["upstreams"]["llvm-project-core"]
    stamp = LLVM_PREFIX / "shz.stamp"
    if stamp.exists() and stamp.read_text() == spec["commit"]:
        return LLVM_PREFIX
    src = fetch("llvm-project-core")
    build = WORK / "llvm-build"
    defs = {
        "CMAKE_TOOLCHAIN_FILE": TC / "toolchain.cmake", "CMAKE_BUILD_TYPE": "Release",
        "CMAKE_INSTALL_PREFIX": LLVM_PREFIX, "LLVM_TARGETS_TO_BUILD": "X86",
        "LLVM_HOST_TRIPLE": "x86_64-w64-windows-gnu", "LLVM_DEFAULT_TARGET_TRIPLE": "x86_64-w64-windows-gnu",
        "LLVM_TABLEGEN": host_llvm_tool("llvm-tblgen"), "LLVM_ENABLE_THREADS": "ON", "LLVM_ENABLE_ZLIB": "OFF",
        "LLVM_ENABLE_ZSTD": "OFF", "LLVM_ENABLE_LIBXML2": "OFF", "LLVM_ENABLE_TERMINFO": "OFF",
        "LLVM_ENABLE_LIBEDIT": "OFF", "LLVM_ENABLE_LIBPFM": "OFF", "LLVM_INCLUDE_TESTS": "OFF",
        "LLVM_INCLUDE_EXAMPLES": "OFF", "LLVM_INCLUDE_BENCHMARKS": "OFF", "LLVM_INCLUDE_DOCS": "OFF",
        "LLVM_INCLUDE_UTILS": "OFF", "LLVM_BUILD_TOOLS": "OFF", "LLVM_BUILD_UTILS": "OFF",
        "LLVM_ENABLE_ASSERTIONS": "OFF",
        "CMAKE_EXE_LINKER_FLAGS": "-lbcrypt",   # libshzwkcompat's CryptGenRandom, linked into llvm-tblgen
        "LLVM_INCLUDE_TOOLS": "OFF", "CMAKE_SHARED_LINKER_FLAGS": "-lbcrypt",   # only the libraries are needed
    }
    run(["cmake", "-G", "Ninja", "-S", src / "llvm", "-B", build, *[f"-D{k}={v}" for k, v in defs.items()]],
        env=tc_env(), timeout=1800)
    run(["ninja", "-C", build, "-j", JOBS, "install"], env=tc_env(), timeout=14400)
    stamp.write_text(spec["commit"])
    shutil.rmtree(build)                   # several GiB of objects; the installed libraries are what Mesa needs
    return LLVM_PREFIX


def cross_file():
    """Meson cross file for the clang/mingw-w64 toolchain. C++ runtime and unwinder are linked statically, so the
    graphics DLLs need nothing but the system DLLs of the image."""
    path = WORK / "shizuku-cross.ini"
    # The toolchain file only searches the sysroot; the LLVM we built lives beside it.
    toolchain = WORK / "shizuku-toolchain.cmake"
    toolchain.write_text(f"include({TC}/toolchain.cmake)\nlist(APPEND CMAKE_FIND_ROOT_PATH {LLVM_PREFIX})\n")
    # Meson's "threads" dependency adds -pthread for any clang; this toolchain has no winpthreads (libc++ and Mesa use
    # Win32 threads), so an empty libpthread.a satisfies the flag.
    shim = WORK / "shim"
    if not (shim / "libpthread.a").exists():
        shim.mkdir(parents=True, exist_ok=True)
        run([shutil.which("llvm-ar") or host_llvm_tool("llvm-ar"), "rcs", shim / "libpthread.a"])
    static = f"['-static', '-static-libstdc++', '-L{shim}', '-lbcrypt', '-Wl,--gc-sections']"  # bcrypt: the toolchain's CryptGenRandom shim; drop unused LLVM code
    path.write_text(f"""[binaries]
c = '{TC}/bin/{TRIPLE}-clang'
cpp = '{TC}/bin/{TRIPLE}-clang++'
ar = '{shutil.which('llvm-ar')}'
strip = '{shutil.which('llvm-strip') or host_llvm_tool('llvm-strip')}'
windres = '{shutil.which('x86_64-w64-mingw32-windres')}'
widl = '{shutil.which('x86_64-w64-mingw32-widl')}'
glslang = '{shutil.which('glslang') or shutil.which('glslangValidator')}'
glslangValidator = '{shutil.which('glslangValidator')}'
cmake = 'cmake'

[properties]
needs_exe_wrapper = true
cmake_toolchain_file = '{toolchain}'

[built-in options]
c_link_args = {static}
cpp_link_args = {static}

[host_machine]
system = 'windows'
cpu_family = 'x86_64'
cpu = 'x86_64'
endian = 'little'
""")
    return path


MESON_VERSION = "1.9.1"         # Mesa 26 needs meson >= 1.5; distributions ship older ones


def meson_exe():
    venv = WORK / "meson-venv"
    exe = venv / "bin" / "meson"
    if not exe.exists():
        run([sys.executable, "-m", "venv", venv], timeout=600)
        run([venv / "bin" / "pip", "install", "--quiet", f"meson=={MESON_VERSION}", "mako", "pyyaml", "packaging"],
            timeout=1200)
    # Meson passes "unknown version" (from the empty llvm-config suffix) to CMake's find_package, which rejects it, so
    # a cross build can never find LLVM through CMake. Keep only real version numbers.
    for dev in (venv / "lib").glob("python*/site-packages/mesonbuild/dependencies/dev.py"):
        text = dev.read_text()
        old = "return sorted(llvm_requested_versions, key="
        new = "return sorted([v for v in llvm_requested_versions if v[:1].isdigit()], key="
        if old in text:
            dev.write_text(text.replace(old, new))
    return exe


def meson(source, build, options):
    env = tc_env()
    # Mesa's meson.build looks up "python3" on PATH for its code generators: it must find the one with mako.
    env["PATH"] = f"{Path(meson_exe()).parent}:{env['PATH']}"
    if build.exists() and not (build / "build.ninja").exists():
        shutil.rmtree(build)
    if not build.exists():
        run([meson_exe(), "setup", "--cross-file", cross_file(), "--buildtype", "release", *options, build, source],
            env=env, timeout=1800)
    run(["ninja", "-C", build, "-j", JOBS], env=env, timeout=14400)


def vulkan_headers():
    prefix = WORK / "vkheaders"
    if not (prefix / "include" / "vulkan" / "vulkan.h").exists():
        run(["cmake", "-G", "Ninja", "-S", fetch("vulkan-headers"), "-B", WORK / "vkheaders-build",
             f"-DCMAKE_INSTALL_PREFIX={prefix}"], env=tc_env(), timeout=600)
        run(["cmake", "--install", WORK / "vkheaders-build"], env=tc_env(), timeout=600)
    return prefix


def build_loader():
    """vulkan-1.dll: the Khronos loader. It finds drivers where Windows does (HKLM\\SOFTWARE\\Khronos\\Vulkan)."""
    headers = vulkan_headers()
    build = WORK / "loader-build"
    run(["cmake", "-G", "Ninja", "-S", patched("vulkan-loader"), "-B", build,
         f"-DCMAKE_TOOLCHAIN_FILE={TC}/toolchain.cmake", "-DCMAKE_BUILD_TYPE=Release",
         f"-DVULKAN_HEADERS_INSTALL_DIR={headers}", "-DBUILD_TESTS=OFF", "-DUSE_GAS=ON",
         "-DCMAKE_SHARED_LINKER_FLAGS=-static"], env=tc_env(), timeout=1800)
    run(["ninja", "-C", build, "-j", JOBS], env=tc_env(), timeout=3600)


def build_mesa():
    """opengl32.dll and libgallium_wgl.dll: llvmpipe (OpenGL) and lavapipe (Vulkan, patches/mesa)."""
    build_llvm()
    source = patched("mesa")
    headers = source / "subprojects" / "DirectX-Headers-1.0"
    if not headers.exists():
        shutil.copytree(fetch("directx-headers"), headers, ignore=shutil.ignore_patterns(".git"))
        overlay = source / "subprojects" / "packagefiles" / "DirectX-Headers-1.0"
        if overlay.exists():
            shutil.copytree(overlay, headers, dirs_exist_ok=True)
    meson(source, WORK / "mesa-build", [
        "-Dplatforms=windows", "-Dgallium-drivers=llvmpipe,softpipe", "-Dvulkan-drivers=swrast",
        "-Dllvm=enabled", "-Dshared-llvm=disabled", f"-Dcmake_prefix_path={LLVM_PREFIX}", "-Dcpp_rtti=false",
        "-Dopengl=true", "-Dgles1=disabled", "-Dgles2=disabled", "-Degl=disabled", "-Dzlib=disabled",
        "-Dzstd=disabled", "-Dexpat=disabled", "-Dxmlconfig=disabled", "-Dshader-cache=disabled",
        "-Dspirv-tools=disabled", "-Dvalgrind=disabled", "-Dlibunwind=disabled", "-Dbuild-tests=false",
        "-Dvideo-codecs=", "-Dmicrosoft-clc=disabled", "-Dgallium-mediafoundation=disabled",
        "-Dgallium-d3d12-video=disabled", "-Dmin-windows-version=10"])


def build_dxvk():
    """Direct3D 8, 9, 10, 11 and DXGI on Vulkan."""
    meson(patched("dxvk"), WORK / "dxvk-build", ["-Dbuild_id=false"])


def build_vkd3d():
    """Direct3D 12 on Vulkan."""
    meson(patched("vkd3d-proton"), WORK / "vkd3d-build", ["-Denable_tests=false", "-Denable_extras=false"])


def build_tests():
    """The sample programs (gpu3d/tests): each renders a known scene and checks the pixels it read back."""
    gen = WORK / "tests-gen"
    gen.mkdir(parents=True, exist_ok=True)
    (OUT / "tests").mkdir(parents=True, exist_ok=True)
    src = HERE / "tests"
    for shader, name in (("vk_tri.vert", "vk_tri_vert"), ("vk_tri.frag", "vk_tri_frag"), ("vk_fill.comp", "vk_fill_comp")):
        run([shutil.which("glslangValidator"), "-V", "--target-env", "vulkan1.3", "--vn", name, "-o", gen / f"{name}.h",
             src / shader])
    cc = TC / "bin" / f"{TRIPLE}-clang"
    common = ["-O2", "-Wall", "-Werror", "-Wno-unused-function", "-static", "-I", src, "-I", gen]
    gl_inc = ["-isystem", fetch("mesa") / "include" / "GL" / ".."]
    vk_inc = ["-isystem", vulkan_headers() / "include"]
    programs = {
        "gl_test": [*gl_inc, "-lopengl32", "-lgdi32", "-luser32"],
        "vk_test": [*vk_inc, WORK / "loader-build" / "loader" / "libvulkan-1.dll.a", "-lgdi32", "-luser32"],
        "d3d9_test": ["-ld3d9", "-lgdi32", "-luser32"],
        "d3d11_test": ["-ld3d11", "-ld3dcompiler_47", "-ldxgi", "-ldxguid", "-lgdi32", "-luser32"],
        "d3d12_test": ["-ld3d12", "-ld3dcompiler_47", "-ldxgi", "-ldxguid", "-lgdi32", "-luser32"],
        "ddraw_test": ["-lddraw", "-lgdi32", "-luser32"],
    }
    for name, extra in programs.items():
        source = src / f"{name}.c"
        if source.exists():
            run([cc, *common, source, *extra, "-o", OUT / "tests" / f"{name}.exe"], env=tc_env())


# (file in the work tree, name in the image)
# Direct3D 8 and 9 come from Wine over OpenGL (wineport: d3d8, d3d9, wined3d, ddraw): DXVK's fixed-function
# ubershaders took over 25 minutes to compile in software and then crashed.
PRODUCTS = [
    ("loader-build/loader/vulkan-1.dll", "vulkan-1.dll"),
    ("mesa-build/src/gallium/targets/libgl-gdi/opengl32.dll", "opengl32.dll"),
    ("mesa-build/src/gallium/targets/wgl/libgallium_wgl.dll", "libgallium_wgl.dll"),
    ("dxvk-build/src/dxgi/dxgi.dll", "dxgi.dll"),
    ("dxvk-build/src/d3d10/d3d10core.dll", "d3d10core.dll"),
    ("dxvk-build/src/d3d11/d3d11.dll", "d3d11.dll"),
    ("vkd3d-build/libs/d3d12/d3d12.dll", "d3d12.dll"),
    ("vkd3d-build/libs/d3d12core/d3d12core.dll", "d3d12core.dll"),
]


def dist():
    """Collect the built DLLs (stripped), the software driver manifest and the licences into OUT."""
    bin_dir = OUT / "bin"
    if bin_dir.exists():
        shutil.rmtree(bin_dir)
    bin_dir.mkdir(parents=True)
    strip = shutil.which("llvm-strip") or host_llvm_tool("llvm-strip")
    files = {}
    for relative, name in PRODUCTS:
        source = WORK / relative
        if source.exists():
            run([strip, "--strip-all", "-o", bin_dir / name, source])
            files[name] = {"bytes": (bin_dir / name).stat().st_size, "sha256": shzlib.sha256_file(bin_dir / name)}
    if "libgallium_wgl.dll" in files:      # lavapipe is inside it (patches/mesa)
        (bin_dir / "shzvk_lvp.json").write_text(json.dumps({"file_format_version": "1.0.1", "ICD": {
            "library_path": ".\\libgallium_wgl.dll", "api_version": "1.4.0"}}, indent=1) + "\n")
    manifest = shzlib.load_manifest()["upstreams"]
    licences = OUT / "licenses"
    if licences.exists():
        shutil.rmtree(licences)
    for name in ("mesa", "llvm-project-core", "vulkan-loader", "vulkan-headers", "directx-headers", "dxvk",
                 "vkd3d-proton"):
        for relative in manifest[name]["license_files"]:
            path = UPSTREAM / name / relative
            if path.is_file():
                (licences / name).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, licences / name / path.name)
    (OUT / "gpu3d.json").write_text(json.dumps({
        "upstreams": {n: manifest[n]["commit"] for n in ("mesa", "llvm-project-core", "vulkan-loader", "dxvk",
                                                         "vkd3d-proton")},
        "files": files}, indent=1) + "\n")
    print(json.dumps(files, indent=1))


STEPS = {"llvm": build_llvm, "loader": build_loader, "mesa": build_mesa, "dxvk": build_dxvk, "vkd3d": build_vkd3d,
         "tests": build_tests, "dist": dist}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("steps", nargs="*", choices=[[], *STEPS], help="default: all")
    args = ap.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    for name in args.steps or list(STEPS):
        STEPS[name]()


if __name__ == "__main__":
    main()
