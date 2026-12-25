/* SPDX-License-Identifier: GPL-2.0-only
 * Compiled SHA-256 pins of the root-exported Noto font package (NAS media targets \SHZ\FONTS\...), copied from the
 * read-only manifest build/font23-integration/root-font-assets.json (manifest sha256
 * 82657c99dc46ca7a506d7ee96b1dbd1de1e1fa54a32f5807974b2c3e57cd8c0e, status PASS_OUTLINE_ASSET_EXPORT_ONLY).
 * Latin: original Noto Sans variable TTF (default instance wght 400), face 0. KR: STATIC weight-400 subset OTF,
 * genuine Noto Sans CJK KR outlines, face 0, all 11172 Hangul syllables + conjoining Jamo exported.
 * Horizontal rendering only; shaping/vertical not verified; guest not verified. OFL texts: OFL-Latin.txt
 * cee9892f9f0cc8fe882c9e9537ee6a89621d86ee7ceaf70b02e2b2b1c25c061a, OFL-KR.txt 6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2.
 * Consumers must read these compiled pins (never a runtime-supplied hash). */
#ifndef NOTO_ASSET_PINS_H
#define NOTO_ASSET_PINS_H
#define NOTO_PIN_LATIN_HEX "8b23d6341a12454e68e35c2c0917f0504104ded6aa3024d18e9d462da06fadd3"
#define NOTO_PIN_KR_HEX    "6c6af05d3e4ac479f830647fef083fa7014731e5a4f1e825df38c511bc33c57b"
/* Reproducible second pin set: unmodified upstream files at pinned commits (shizukudos/upstream/manifest.json:
 * google/fonts NotoSans[wdth,wght].ttf and notofonts/noto-cjk Sans2.004 SubsetOTF/KR/NotoSansKR-Regular.otf), packed by
 * win64/build.py at the same paths. Used when the exported package above is not what is installed. */
#define NOTO_UPSTREAM_LATIN_HEX "bfb7bb691513f12e734dc346c03a03f784912432d7e3fa8e56efcf906fe86b3d"
#define NOTO_UPSTREAM_KR_HEX    "69975a0ac8472717870aefeab0a4d52739308d90856b9955313b2ad5e0148d68"
#define NOTO_PIN_LATIN_BYTES 635800u
#define NOTO_PIN_KR_BYTES    1997428u
#define NOTO_PIN_LATIN_PATH  L"C:\\SHZ\\FONTS\\NotoSans.ttf"
#define NOTO_PIN_KR_PATH     L"C:\\SHZ\\FONTS\\NotoSansKR.otf"
#define NOTO_PIN_LATIN_FACE  0
#define NOTO_PIN_KR_FACE     0
#define NOTO_PIN_MANIFEST_SHA256 "82657c99dc46ca7a506d7ee96b1dbd1de1e1fa54a32f5807974b2c3e57cd8c0e"
#endif
