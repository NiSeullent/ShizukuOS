#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fuzzes the media engine's parsing on the host with clang libFuzzer, ASan and UBSan.

  fuzz.py text  [--seconds N]                      media/src/text.c (tag and subtitle encodings)
  fuzz.py media [--seconds N] --seeds DIR          the pinned FFmpeg as the engine uses it (no dav1d: the AV1
                                                   decoder is left out of this host build)
The work goes under build/shizukudos/fuzz-media; crashes stay in its artifacts/ directory."""
import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MEDIA = HERE.parent
sys.path.insert(0, str(MEDIA))
import build as media  # noqa: E402

OUT = MEDIA.parents[2] / "build" / "shizukudos" / "fuzz-media"
SAN = "-fsanitize=address,undefined -fno-sanitize-recover=undefined -g -O1"


def ffmpeg_libs():
    tree = media.fetch("ffmpeg")
    obj = OUT / "ffmpeg"
    libs = [obj / lib / f"{lib}.a" for lib in ("libavformat", "libavcodec", "libswscale", "libswresample", "libavutil")]
    if not all(p.is_file() for p in libs):
        obj.mkdir(parents=True, exist_ok=True)
        cross = media.configure_args(tree, tree, obj / "none", tree, obj / "none", obj)
        keep = [str(a) for a in cross[1:] if str(a).startswith(("--disable-", "--enable-static", "--x86asmexe"))
                and str(a) not in ("--disable-pthreads", "--disable-debug", "--disable-autodetect")]  # host zlib
        subprocess.run([str(tree / "configure"), *keep, "--disable-autodetect", "--enable-zlib", "--cc=clang", "--cxx=clang++",
                        f"--extra-cflags={SAN} -fsanitize=fuzzer-no-link", f"--extra-ldflags={SAN}"], cwd=obj, check=True)
        subprocess.run(["make", f"-j{os.cpu_count()}"], cwd=obj, check=True)
    return tree, obj, libs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", choices=("text", "media"))
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--seeds", type=Path)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    exe = OUT / f"fuzz_{args.target}"
    cmd = ["clang", *SAN.split(), "-fsanitize=fuzzer", "-I", str(MEDIA / "src"), str(HERE / f"fuzz_{args.target}.c")]
    if args.target == "text":
        cmd.append(str(MEDIA / "src" / "text.c"))
    else:
        tree, obj, libs = ffmpeg_libs()
        cmd += ["-I", str(tree), "-I", str(obj), "-Wl,--start-group", *map(str, libs), "-Wl,--end-group", "-lz", "-lm"]
    subprocess.run([*cmd, "-o", str(exe)], check=True)
    corpus, artifacts = OUT / f"corpus-{args.target}", OUT / "artifacts"
    corpus.mkdir(exist_ok=True)
    artifacts.mkdir(exist_ok=True)
    run = [str(exe), str(corpus), f"-max_total_time={args.seconds}", f"-artifact_prefix={artifacts}/{args.target}-",
           "-rss_limit_mb=4096", "-timeout=60", "-print_final_stats=1",
           "-max_len=4096" if args.target == "text" else "-max_len=400000"]
    if args.seeds:
        run.append(str(args.seeds))
    return subprocess.run(run).returncode


if __name__ == "__main__":
    sys.exit(main())
