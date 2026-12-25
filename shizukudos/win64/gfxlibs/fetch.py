#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fetch manifest-pinned graphics-library and font sources into build/upstream/<name> (never committed).

A tree is accepted only when its HEAD is exactly the pinned commit; a moving ref is never fetched.
"""
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import shzlib  # noqa: E402
from shzlib import UPSTREAM_DIR, run  # noqa: E402


def head(tree):
    return subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def fetch(name):
    spec = shzlib.load_manifest()["upstreams"][name]
    dest = UPSTREAM_DIR / name
    if (dest / ".git").exists() and head(dest) == spec["commit"]:
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    run(["git", "-C", dest, "init", "-q"])
    run(["git", "-C", dest, "remote", "add", "origin", spec.get("fetch_mirror", spec["repository"])])
    sparse = spec.get("sparse_paths")
    if sparse:
        run(["git", "-C", dest, "sparse-checkout", "set", "--no-cone", *sparse])
    run(["git", "-C", dest, "fetch", "-q", "--depth", "1", *(["--filter=blob:none"] if sparse else []),
         "origin", spec["commit"]], timeout=3600)
    run(["git", "-C", dest, "checkout", "-q", "FETCH_HEAD"], timeout=1800)
    if head(dest) != spec["commit"]:
        raise RuntimeError(f"{name}: pinned {spec['commit']} but found {head(dest)}")
    return dest


if __name__ == "__main__":
    for n in sys.argv[1:]:
        print(fetch(n))
