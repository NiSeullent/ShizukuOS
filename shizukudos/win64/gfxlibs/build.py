#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Graphics and data libraries of the ShizukuOS Win64 runtime, built as ordinary system DLLs.

Each library is a manifest-pinned, unmodified upstream (shizukudos/upstream/manifest.json, fetched into build/upstream,
never committed) compiled with mingw-w64 against the Shizuku ucrtbase/vcruntime140/kernel32. win64/build.py calls
build(), which returns the DLL, import library, header and licence set that goes into WIN64.IMG:

    \\SHZ\\SYS64\\<dll>                 the libraries programs load
    \\SHZ\\LICENSES\\<upstream>\\...      the licence files of everything shipped
    <out>/sdk/include, <out>/lib*.a    what the bundled apps (and developers) compile and link against

FreeType is also handed back as objects: gdi32.dll links it statically for its Noto text renderer.
"""
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from fetch import fetch  # noqa: E402
from shzlib import run, sha256_file  # noqa: E402

CC = "x86_64-w64-mingw32-gcc"
DLLTOOL = "x86_64-w64-mingw32-dlltool"
AR = "x86_64-w64-mingw32-ar"
# third-party sources are compiled as upstream ships them: warnings are upstream's business, so no -Wall/-Werror
CFLAGS = ["-O2", "-w", "-fno-ident", "-fno-asynchronous-unwind-tables", "-funwind-tables", "-fno-stack-protector",
          "-D_UCRT", "-D__USE_MINGW_ANSI_STDIO=0", "-D_CRT_SECURE_NO_WARNINGS"]
DLL_BASE = 0x7ffc00000000
DLL_STRIDE = 0x01000000

FREETYPE_SOURCES = """base/ftsystem base/ftinit base/ftdebug base/ftbase base/ftbbox base/ftbdf base/ftbitmap base/ftcid
base/ftfstype base/ftgasp base/ftglyph base/ftgxval base/ftmm base/ftotval base/ftpatent base/ftpfr base/ftstroke
base/ftsynth base/fttype1 base/ftwinfnt autofit/autofit bdf/bdf cache/ftcache cff/cff cid/type1cid gzip/ftgzip
lzw/ftlzw pcf/pcf pfr/pfr psaux/psaux pshinter/pshinter psnames/psnames raster/raster sdf/sdf sfnt/sfnt smooth/smooth
svg/svg truetype/truetype type1/type1 type42/type42 winfonts/winfnt""".split()


def jpeg_sources(root):
    """The library source list of libjpeg-turbo's own CMakeLists (8/12/16-bit wrappers), without SIMD."""
    text = (root / "CMakeLists.txt").read_text()
    block = text[text.index("set(JPEG_SOURCES src/jcapimin.c"):]
    names = block[len("set(JPEG_SOURCES "):block.index(")")].split()
    return [root / n for n in names] + [root / "src" / n for n in ("jaricom.c", "jcarith.c", "jdarith.c")]


def recipes(up, gen):
    """name -> dict(dll, upstreams, sources, include, defines, libs, headers). `up(name)` returns the pinned tree."""
    z, png, jpg, webp, ft = (up(n) for n in ("zlib", "libpng", "libjpeg-turbo", "libwebp", "freetype"))
    stb, nsvg, qoi, pvg, psvg = (up(n) for n in ("stb", "nanosvg", "qoi", "plutovg", "plutosvg"))
    lcms, opj, tess, pgl, u8, expat, cjson = (up(n) for n in ("lcms2", "openjpeg", "libtess2", "portablegl",
                                                              "utf8proc", "expat", "cjson"))
    jpeg_gen = gen / "libjpeg"
    jpeg_gen.mkdir(parents=True, exist_ok=True)
    (jpeg_gen / "jversion.h").write_text((jpg / "src" / "jversion.h.in").read_text().replace("@COPYRIGHT_YEAR@", "1991-2025"))
    png_gen = gen / "libpng"
    png_gen.mkdir(parents=True, exist_ok=True)
    (png_gen / "pnglibconf.h").write_bytes((png / "scripts" / "pnglibconf.h.prebuilt").read_bytes())
    opj_gen = gen / "openjpeg"
    opj_gen.mkdir(parents=True, exist_ok=True)
    (opj_gen / "opj_config.h").write_text("#define OPJ_HAVE_STDINT_H 1\n#define OPJ_VERSION_MAJOR 2\n"
                                          "#define OPJ_VERSION_MINOR 5\n#define OPJ_VERSION_BUILD 4\n")
    (opj_gen / "opj_config_private.h").write_text('#define OPJ_PACKAGE_VERSION "2.5.4"\n')
    webp_src = [p for d in ("src/dec", "src/enc", "src/dsp", "src/utils", "src/demux", "src/mux", "sharpyuv")
                for p in sorted((webp / d).glob("*.c"))]
    r = {
        "zlib": dict(dll="zlib1", upstreams=["zlib"], sources=sorted(z.glob("*.c")), include=[z],
                     headers=[z / "zlib.h", z / "zconf.h"]),
        "libpng": dict(dll="libpng16", upstreams=["libpng"],
                       sources=[p for p in sorted(png.glob("png*.c")) if p.name != "pngtest.c"],
                       include=[png_gen, png, z], libs=["zlib"],
                       headers=[png / "png.h", png / "pngconf.h", png_gen / "pnglibconf.h"]),
        "libjpeg": dict(dll="libjpeg-62", upstreams=["libjpeg-turbo"], sources=jpeg_sources(jpg),
                        include=[HERE / "config" / "libjpeg", jpeg_gen, jpg / "src"],
                        headers=[jpg / "src" / "jpeglib.h", jpg / "src" / "jmorecfg.h", jpg / "src" / "jerror.h",
                                 HERE / "config" / "libjpeg" / "jconfig.h"]),
        "libwebp": dict(dll="libwebp", upstreams=["libwebp"], sources=webp_src, include=[webp, webp / "src"],
                        headers=[(p, "webp/" + p.name) for p in sorted((webp / "src" / "webp").glob("*.h"))]),
        "freetype": dict(dll="freetype", upstreams=["freetype"], sources=[ft / "src" / (n + ".c") for n in FREETYPE_SOURCES],
                         include=[ft / "include"], defines=["-DFT2_BUILD_LIBRARY"],
                         headers=[(p, p.relative_to(ft / "include").as_posix()) for p in sorted((ft / "include").rglob("*.h"))]),
        "stb": dict(dll="stb", upstreams=["stb"], sources=[HERE / "src" / "stb.c"], include=[stb],
                    headers=[stb / n for n in ("stb_image.h", "stb_image_write.h",
                                               "stb_rect_pack.h", "stb_truetype.h")]),
        "nanosvg": dict(dll="nanosvg", upstreams=["nanosvg"], sources=[HERE / "src" / "nanosvg.c"], include=[nsvg / "src"],
                        headers=[nsvg / "src" / "nanosvg.h", nsvg / "src" / "nanosvgrast.h"]),
        "qoi": dict(dll="qoi", upstreams=["qoi"], sources=[HERE / "src" / "qoi.c"], include=[qoi], headers=[qoi / "qoi.h"]),
        "plutovg": dict(dll="plutovg", upstreams=["plutovg"], sources=sorted((pvg / "source").glob("*.c")),
                        include=[pvg / "include", pvg / "source"],
                        defines=["-DPLUTOVG_BUILD", "-DSTBI_NO_THREAD_LOCALS"],
                        headers=[pvg / "include" / "plutovg.h"]),
        "plutosvg": dict(dll="plutosvg", upstreams=["plutosvg"], sources=sorted((psvg / "source").glob("*.c")),
                         include=[psvg / "source", pvg / "include"], defines=["-DPLUTOSVG_BUILD"], libs=["plutovg"],
                         headers=[psvg / "source" / "plutosvg.h"]),
        "lcms2": dict(dll="lcms2", upstreams=["lcms2"], sources=sorted((lcms / "src").glob("*.c")),
                      include=[lcms / "include", lcms / "src"], headers=[lcms / "include" / "lcms2.h",
                                                                         lcms / "include" / "lcms2_plugin.h"]),
        "openjp2": dict(dll="openjp2", upstreams=["openjpeg"],
                        sources=[p for p in sorted((opj / "src" / "lib" / "openjp2").glob("*.c"))
                                 if p.name not in ("t1_generate_luts.c", "t1_ht_generate_luts.c", "bench_dwt.c",
                                                   "test_sparse_array.c", "cidx_manager.c", "phix_manager.c",
                                                   "ppix_manager.c", "thix_manager.c", "tpix_manager.c")],
                        include=[opj_gen, opj / "src" / "lib" / "openjp2"], defines=["-DMUTEX_win32", "-DOPJ_EXPORTS"], own_dllmain=True,
                        headers=[opj / "src" / "lib" / "openjp2" / "openjpeg.h", opj_gen / "opj_config.h"]),
        "tess2": dict(dll="tess2", upstreams=["libtess2"], sources=sorted((tess / "Source").glob("*.c")),
                      include=[tess / "Include", tess / "Source"], headers=[tess / "Include" / "tesselator.h"]),
        "portablegl": dict(dll="portablegl", upstreams=["portablegl"], sources=[HERE / "src" / "portablegl.c"],
                           include=[pgl], headers=[pgl / "portablegl.h"]),
        "utf8proc": dict(dll="utf8proc", upstreams=["utf8proc"], sources=[u8 / "utf8proc.c"], include=[u8],
                         defines=["-DUTF8PROC_EXPORTS"],
                         headers=[u8 / "utf8proc.h"]),
        "expat": dict(dll="libexpat", upstreams=["expat"],
                      sources=[expat / "expat" / "lib" / n for n in ("xmlparse.c", "xmlrole.c", "xmltok.c",
                                                                     "random_rand_s.c")],
                      include=[HERE / "config" / "expat", expat / "expat" / "lib"],
                      headers=[expat / "expat" / "lib" / n for n in ("expat.h", "expat_external.h")]),
        "cjson": dict(dll="cjson", upstreams=["cjson"], sources=[cjson / "cJSON.c", cjson / "cJSON_Utils.c"],
                      include=[cjson], headers=[cjson / "cJSON.h", cjson / "cJSON_Utils.h"]),
        "minizip": dict(dll="minizip", upstreams=["zlib"],
                        sources=[z / "contrib" / "minizip" / n for n in ("ioapi.c", "unzip.c", "zip.c", "iowin32.c")],
                        include=[z, z / "contrib" / "minizip"], libs=["zlib"],
                        headers=[z / "contrib" / "minizip" / n for n in ("ioapi.h", "unzip.h", "zip.h", "iowin32.h")]),
    }
    return r


def compile_objects(name, recipe, out):
    obj_dir = out / "gfx" / "obj" / name
    obj_dir.mkdir(parents=True, exist_ok=True)
    jobs = []
    for i, src in enumerate(recipe["sources"]):
        obj = obj_dir / f"{i:03d}_{src.stem}.o"
        jobs.append((obj, [CC, *CFLAGS, *recipe.get("defines", []), *[f"-I{p}" for p in recipe["include"]],
                           "-c", src, "-o", obj]))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda j: run(j[1]), jobs))
    return [j[0] for j in jobs]


def license_files(upstream_names, manifest, tree_of):
    files = []
    for n in upstream_names:
        for rel in manifest["upstreams"][n]["license_files"]:
            path = tree_of(n) / rel
            if path.is_file():
                files.append((f"\\SHZ\\LICENSES\\{n}\\{path.name}", path.read_bytes()))
            else:
                raise RuntimeError(f"{n}: pinned licence file {rel} is missing")
    return files


class Builder:
    def __init__(self, out):
        self.out = out
        self.trees = {}
        self.recipes = recipes(self.tree, out / "gfx" / "gen")
        self.objects = {}

    def tree(self, name):
        if name not in self.trees:
            self.trees[name] = fetch(name)
        return self.trees[name]

    def compile(self, name):
        if name not in self.objects:
            self.objects[name] = compile_objects(name, self.recipes[name], self.out)
        return self.objects[name]

    def crtshim(self):
        """Static archive of src/crtshim.c, the C runtime pieces the Shizuku DLLs do not export."""
        if "crtshim" not in self.objects:
            d = self.out / "gfx" / "obj"
            d.mkdir(parents=True, exist_ok=True)
            obj, lib = d / "crtshim.o", d / "libgfxcrt.a"
            run([CC, *CFLAGS, "-fno-builtin", "-c", HERE / "src" / "crtshim.c", "-o", obj])
            lib.unlink(missing_ok=True)
            run([AR, "rcsD", lib, obj])
            self.objects["crtshim"] = lib
        return self.objects["crtshim"]

    def sdk(self):
        include = self.out / "sdk" / "include"
        for recipe in self.recipes.values():
            for h in recipe["headers"]:
                src, rel = h if isinstance(h, tuple) else (h, h.name)
                dest = include / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(Path(src).read_bytes())
        return include

    def link_dlls(self):
        """Every library as a DLL (+ lib<name>.a import library in <out>, so -l<name> works for the apps)."""
        import shzlib
        dllmain = self.out / "gfx" / "obj" / "dllmain.o"
        dllmain.parent.mkdir(parents=True, exist_ok=True)
        run([CC, *CFLAGS, "-c", HERE / "src" / "dllmain.c", "-o", dllmain])
        files, info, built = [], {}, set()
        pending = list(self.recipes)
        order = {n: i for i, n in enumerate(pending)}
        while pending:
            ready = [n for n in pending if all(d in built for d in self.recipes[n].get("libs", []))]
            if not ready:
                raise SystemExit(f"gfxlibs: circular or missing library dependency among {pending}")
            for name in ready:
                recipe = self.recipes[name]
                dll = self.out / f"{recipe['dll']}.dll"
                cmd = [CC, "-shared", "-nostdlib", "-Wl,--entry,DllMain", "-Wl,--export-all-symbols",
                       f"-Wl,--image-base,{DLL_BASE + DLL_STRIDE * order[name]:#x}", "-Wl,--dynamicbase",
                       f"-Wl,--out-implib,{self.out / ('lib' + name + '.a')}",
                       *([] if recipe.get("own_dllmain") else [dllmain]), *self.compile(name), "-L", self.out,
                       *[f"-l{d}" for d in recipe.get("libs", [])],
                       self.crtshim(), "-Wl,--exclude-libs,libgfxcrt.a",
                       "-lvcruntime140", "-lucrtbase", "-lkernel32", "-lntdll", "-lgcc", "-o", dll]
                run(cmd)
                built.add(name)
                pending.remove(name)
                files.append((f"\\SHZ\\SYS64\\{dll.name}", dll.read_bytes()))
                info[name] = {"dll": dll.name, "sha256": sha256_file(dll), "bytes": dll.stat().st_size,
                              "upstreams": {u: shzlib.load_manifest()["upstreams"][u]["commit"] for u in recipe["upstreams"]}}
        used = sorted({u for r in self.recipes.values() for u in r["upstreams"]})
        files += license_files(used, shzlib.load_manifest(), self.tree)
        return files, info


def font_files(tree_of):
    """The reproducible Noto set the gdi32 renderer accepts (integration/shizuku-font/noto_asset_pins.h), with licences."""
    latin = tree_of("noto-fonts") / "ofl" / "notosans"
    kr = tree_of("noto-cjk") / "Sans"
    ui = tree_of("pretendard")                  # the desktop's UI face: Latin and Korean in one family
    static = ui / "packages" / "pretendard" / "dist" / "public" / "static"
    pretendard = [(f"\\SHZ\\FONTS\\Pretendard-{w}.otf", (static / f"Pretendard-{w}.otf").read_bytes())
                  for w in ("Regular", "Medium", "SemiBold", "Bold")]
    pretendard.append(("\\SHZ\\FONTS\\OFL-Pretendard.txt", (ui / "LICENSE").read_bytes()))
    return pretendard + [("\\SHZ\\FONTS\\NotoSans.ttf", (latin / "NotoSans[wdth,wght].ttf").read_bytes()),
            ("\\SHZ\\FONTS\\NotoSansKR.otf", (kr / "SubsetOTF" / "KR" / "NotoSansKR-Regular.otf").read_bytes()),
            ("\\SHZ\\FONTS\\OFL-Latin.txt", (latin / "OFL.txt").read_bytes()),
            ("\\SHZ\\FONTS\\OFL-KR.txt", (tree_of("noto-cjk") / "LICENSE").read_bytes())]
