#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The inputs of shzsynth.dll for win64/build.py: the pinned TinySoundFont header and the General MIDI SoundFont.

TimGM6mb.sf2 by Tim Brechbill and David Bolton is distributed under the GPL version 2 (as packaged by MuseScore and
Debian). It is a data file next to the programs: it is packed unmodified with its licence and is not linked."""
import hashlib
import runpy
from pathlib import Path

W64 = Path(__file__).resolve().parents[1]
SHA256 = "c5378b62028c920cb11e4803327983fee2f2cdff5dc89c708e39da417e51c854"

NOTICE = b"""gm.sf2 is TimGM6mb.sf2, unmodified.
Copyright 2004 Tim Brechbill, 2010 David Bolton. GNU General Public License version 2 (see COPYING).
Its author states that he made some of the samples and that the others are public domain or GPL.
Source: https://github.com/musescore/musescore-old (mscore/share/sound/TimGM6mb.sf2)
"""


def build(out_dir, cc=None):
    """-> {cflags, libs, image_files, info} for win64/build.py."""
    fetch = runpy.run_path(str(W64 / "gfxlibs" / "fetch.py"))["fetch"]
    tsf = fetch("tinysoundfont")
    font = fetch("timgm6mb")
    data = (font / "mscore" / "share" / "sound" / "TimGM6mb.sf2").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"TimGM6mb.sf2: SHA-256 {digest}, pinned {SHA256}")
    files = [("\\SHZ\\MEDIA\\gm.sf2", data),
             ("\\SHZ\\LICENSES\\timgm6mb\\COPYING", (font / "mscore" / "COPYING").read_bytes()),
             ("\\SHZ\\LICENSES\\timgm6mb\\NOTICE.TXT", NOTICE),
             ("\\SHZ\\LICENSES\\tinysoundfont\\LICENSE", (tsf / "LICENSE").read_bytes())]
    return {"cflags": ["-I", str(tsf)], "libs": [], "image_files": files,
            "info": {"soundfont": "TimGM6mb.sf2", "soundfont_sha256": SHA256}}
