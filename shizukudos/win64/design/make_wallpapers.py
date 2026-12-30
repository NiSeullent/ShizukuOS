#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The ShizukuOS wallpapers: original procedural "folded silk" compositions, light and dark.

    python3 shizukudos/win64/design/make_wallpapers.py          rewrite wallpapers/<name>-<light|dark>.jpg

Needs numpy and Pillow on the development machine; the image build only packs the committed JPEGs. Each scene is a
sky ramp, a few soft light sources and a stack of ribbons. A ribbon is a smooth centre line with a varying width,
shaded across its width (bright fold near the upper edge, deeper towards the lower one) and casting a soft shadow on
what lies behind it, so blurred glass above it always has something to refract.
"""
from pathlib import Path

import numpy as np
from PIL import Image

HERE = Path(__file__).resolve().parent
W, H = 2560, 1600


def rgb(c):
    return np.array([(c >> 16) & 255, (c >> 8) & 255, c & 255], dtype=np.float32) / 255.0


def smooth(a, b, x):
    t = np.clip((x - a) / (b - a), 0.0, 1.0)
    return t * t * (3 - 2 * t)


def ramp(t, stops):
    """Piecewise-linear colour ramp; t is any array in [0, 1]."""
    pos = np.array([p for p, _ in stops], dtype=np.float32)
    col = np.stack([rgb(c) for _, c in stops])
    return np.stack([np.interp(t, pos, col[:, i]).astype(np.float32) for i in range(3)], axis=-1)


def scene(spec):
    x = (np.arange(W, dtype=np.float32) + 0.5) / W
    y = (np.arange(H, dtype=np.float32) + 0.5) / H
    X, Y = np.meshgrid(x, y)
    img = ramp(np.clip(Y * 0.85 + X * 0.15, 0, 1), spec["sky"])
    for cx, cy, r, color, strength in spec["lights"]:
        d2 = ((X - cx) * (W / H)) ** 2 + (Y - cy) ** 2
        g = (np.exp(-d2 / (r * r)) * strength)[..., None]
        img += (rgb(color) - img) * g
    aspect = W / H
    for rb in spec["ribbons"]:
        angle = np.radians(rb.get("angle", -14))
        px, py = (X - 0.5) * aspect, Y - 0.5
        s = px * np.cos(angle) + py * np.sin(angle)
        t = -px * np.sin(angle) + py * np.cos(angle)
        f1, p1, a1, f2, p2, a2 = rb["wave"]
        centre = rb["y"] + a1 * np.sin(f1 * s * 2 * np.pi + p1) + a2 * np.sin(f2 * s * 2 * np.pi + p2)
        half = rb["w"] * (0.72 + 0.28 * np.sin(rb.get("wf", 0.7) * s * 2 * np.pi + rb.get("wp", 1.0)))
        d = (t - centre) / half                                # -1 upper edge .. 1 lower edge
        aa = 1.6 / (H * half)
        cover = smooth(1.0 + aa, 1.0 - aa, np.abs(d))
        # shadow cast below the lower edge, onto whatever is already painted
        below = (t - centre - half) / rb.get("shadow_reach", 0.09)
        shade = np.where(below > -0.05, np.exp(-np.clip(below, 0, None) ** 2 * 2.2), 0.0) * (1 - cover)
        img *= 1.0 - (shade * spec["shadow"])[..., None]
        u = np.clip(s / aspect + 0.5, 0, 1)
        col = ramp(u, rb["colors"])
        dc = np.clip(d, -1, 1)
        fold = np.exp(-((dc + 0.72) / 0.20) ** 2)               # bright crest
        sheen = np.exp(-((dc - 0.05) / 0.55) ** 2)             # broad soft light
        deep = smooth(0.05, 1.0, dc)                            # turning away from the light
        col = col + (1 - col) * (fold * rb.get("fold", 0.55) + sheen * 0.10)[..., None]
        col *= (1.0 - deep * rb.get("deep", 0.34))[..., None]
        rim = smooth(1 - 14 * aa - 0.02, 1.0, -dc)              # thin glassy rim on the upper edge
        col += (1 - col) * (rim * spec["rim"])[..., None]
        alpha = (cover * (rb.get("alpha", 0.93) - 0.22 * smooth(0.2, 1.0, dc)))[..., None]
        img = img * (1 - alpha) + col * alpha
    vignette = ((X - 0.5) * 1.25) ** 2 + (Y - 0.45) ** 2
    img *= (1.0 - spec["vignette"] * smooth(0.18, 0.75, vignette))[..., None]
    noise = np.random.default_rng(7).random((H, W), dtype=np.float32) - 0.5
    img += (noise * (1.8 / 255.0))[..., None]                   # dither: no banding in the skies
    return Image.fromarray((np.clip(img, 0, 1) * 255 + 0.5).astype(np.uint8), "RGB")


def ribbons(palette, dark):
    """The shared composition; `palette` holds five colour ramps from the back ribbon to the front one."""
    shapes = [
        dict(y=-0.20, w=0.17, wave=(0.42, 0.3, 0.09, 0.95, 2.0, 0.025), angle=-19, alpha=0.70, fold=0.30),
        dict(y=0.04, w=0.16, wave=(0.55, 2.4, 0.11, 1.10, 0.4, 0.030), angle=-16, alpha=0.86, fold=0.42),
        dict(y=0.19, w=0.19, wave=(0.47, 4.3, 0.13, 1.25, 3.1, 0.028), angle=-13, wf=0.55, wp=2.6),
        dict(y=0.37, w=0.17, wave=(0.60, 1.2, 0.10, 1.05, 5.0, 0.032), angle=-11, wf=0.62, wp=4.1),
        dict(y=0.57, w=0.22, wave=(0.40, 5.2, 0.09, 0.90, 1.1, 0.025), angle=-9, deep=0.45),
    ]
    for shape, colors in zip(shapes, palette):
        shape["colors"] = colors
        if dark:
            shape["fold"] = shape.get("fold", 0.55) * 0.62
    return shapes


def ramp3(a, b, c):
    return [(0.0, a), (0.55, b), (1.0, c)]


SCENES = {
    "drop": {
        "light": dict(sky=[(0, 0xbfe0ff), (0.45, 0xd9ecff), (1, 0xa9c6f7)],
                      lights=[(0.18, 0.12, 0.45, 0xffffff, 0.85), (0.86, 0.22, 0.38, 0xd8ccff, 0.75), (0.62, 0.9, 0.5, 0x7fb8ff, 0.5)],
                      palette=[ramp3(0xbfe9ff, 0x8fd0ff, 0xc3c4ff), ramp3(0x7fd6f5, 0x55a8ff, 0x9d8cff), ramp3(0x3fb4f2, 0x2d7bf0, 0x7a63ee),
                               ramp3(0x1f8fe8, 0x1a55d8, 0x5a3fd0), ramp3(0x1464c8, 0x14389f, 0x35268f)],
                      shadow=0.20, rim=0.55, vignette=0.06),
        "dark": dict(sky=[(0, 0x060a1a), (0.5, 0x0a1230), (1, 0x04060f)],
                     lights=[(0.2, 0.1, 0.5, 0x1b3a7a, 0.7), (0.84, 0.2, 0.34, 0x3b1d6e, 0.75), (0.55, 0.95, 0.45, 0x0a4a66, 0.6)],
                     palette=[ramp3(0x12306a, 0x1c4a94, 0x35287a), ramp3(0x0c5a86, 0x1f63d6, 0x5a36c0), ramp3(0x0a86a8, 0x1a58e0, 0x6a2fc4),
                              ramp3(0x0b5c96, 0x14339e, 0x431f8c), ramp3(0x0a2c5c, 0x0b1a52, 0x1c1046)],
                     shadow=0.42, rim=0.40, vignette=0.22),
    },
    "aurora": {
        "light": dict(sky=[(0, 0xd6f6ee), (0.5, 0xeaf6ff), (1, 0xc9dcf8)],
                      lights=[(0.3, 0.1, 0.4, 0xffffff, 0.8), (0.8, 0.3, 0.4, 0xffd9ee, 0.7)],
                      palette=[ramp3(0xc7f3dd, 0xa6e7ee, 0xd6c8ff), ramp3(0x8ee8c2, 0x5fd0e0, 0xb29cf5), ramp3(0x3fd1a6, 0x2aa9d8, 0x8a6fe8),
                               ramp3(0x1fae94, 0x1f7fbe, 0x6b4ccc), ramp3(0x157a78, 0x1a5590, 0x46348f)],
                      shadow=0.18, rim=0.55, vignette=0.06),
        "dark": dict(sky=[(0, 0x04100f), (0.55, 0x07182a), (1, 0x05060e)],
                     lights=[(0.3, 0.15, 0.45, 0x0d5a4a, 0.65), (0.82, 0.25, 0.36, 0x46206a, 0.7)],
                     palette=[ramp3(0x0e4a40, 0x125a6a, 0x3a2a72), ramp3(0x0f7a5c, 0x12708a, 0x55309a), ramp3(0x12a878, 0x0f7ea6, 0x6b34ac),
                              ramp3(0x0b6a5c, 0x0c4a7a, 0x46217e), ramp3(0x073432, 0x08244a, 0x1e1044)],
                     shadow=0.40, rim=0.36, vignette=0.22),
    },
    "ember": {
        "light": dict(sky=[(0, 0xffe9d6), (0.5, 0xfff3ea), (1, 0xf6d3e6)],
                      lights=[(0.22, 0.12, 0.42, 0xffffff, 0.75), (0.82, 0.18, 0.36, 0xffc59a, 0.8)],
                      palette=[ramp3(0xffd9b0, 0xffbfae, 0xe8c4f2), ramp3(0xffb877, 0xff8f8a, 0xd79ae8), ramp3(0xff9446, 0xf5607a, 0xb46ad8),
                               ramp3(0xef6a30, 0xd93d70, 0x8448bf), ramp3(0xb8401f, 0x9c255f, 0x513089)],
                      shadow=0.18, rim=0.55, vignette=0.06),
        "dark": dict(sky=[(0, 0x140812), (0.5, 0x1a0a1e), (1, 0x08050c)],
                     lights=[(0.24, 0.12, 0.44, 0x6a2430, 0.6), (0.82, 0.22, 0.34, 0x7a3a12, 0.6)],
                     palette=[ramp3(0x5a2034, 0x50204a, 0x2c1a52), ramp3(0x8a3022, 0x7c1f50, 0x3a2070), ramp3(0xc0501c, 0x9a2060, 0x44248a),
                              ramp3(0x822a14, 0x671244, 0x2e1864), ramp3(0x34100e, 0x2a0a24, 0x140b30)],
                     shadow=0.40, rim=0.34, vignette=0.22),
    },
}


def main():
    out = HERE / "wallpapers"
    out.mkdir(exist_ok=True)
    for name, variants in SCENES.items():
        for mode, spec in variants.items():
            spec = dict(spec, ribbons=ribbons(spec["palette"], mode == "dark"))
            path = out / f"{name}-{mode}.jpg"
            scene(spec).save(path, "JPEG", quality=92, subsampling=1, optimize=True)
            print(path.name, path.stat().st_size // 1024, "KiB")


if __name__ == "__main__":
    main()
