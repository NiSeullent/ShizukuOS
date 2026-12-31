#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The ShizukuOS icon family: original vector artwork, written as SVG and rendered to PNG.

    python3 shizukudos/win64/design/make_icons.py                      rewrite icons/*.svg and icons/png/*.png
    python3 shizukudos/win64/design/make_icons.py --font Pretendard-SemiBold.otf

Rendering needs Node with Playwright's Chromium on the development machine; the image build only packs the committed PNGs.
--font is the face used for the letters inside a few icons (charmap, sudoku); it defaults to the pinned Pretendard
under build/upstream.

Every icon is drawn on a 256x256 grid. Applications sit on one body shape (a superellipse, 216 px) lit from above,
with a soft contact shadow, a bright upper rim and a shaded lower edge. Folders, documents, drives and the trash are
objects with their own outline and share the same light.
"""
import argparse
import base64
import json
import math
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "icons"
SIZES = (32, 64, 128, 256)


def superellipse(x, y, w, h, n=5.2, steps=240):
    """Continuous-curvature body outline."""
    pts = []
    for i in range(steps):
        t = 2 * math.pi * i / steps
        c, s = math.cos(t), math.sin(t)
        px = x + w / 2 + math.copysign(abs(c) ** (2 / n), c) * w / 2
        py = y + h / 2 + math.copysign(abs(s) ** (2 / n), s) * h / 2
        pts.append(f"{px:.2f} {py:.2f}")
    return "M" + " L".join(pts) + " Z"


BODY = superellipse(20, 16, 216, 216)


class Art:
    def __init__(self):
        self.defs = []
        self.n = 0

    def _id(self, kind):
        self.n += 1
        return f"{kind}{self.n}"

    def linear(self, stops, x1=0, y1=0, x2=0, y2=1, units="objectBoundingBox"):
        i = self._id("g")
        body = "".join(f'<stop offset="{o}" stop-color="{c}" stop-opacity="{a}"/>' for o, c, a in _stops(stops))
        self.defs.append(f'<linearGradient id="{i}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" gradientUnits="{units}">{body}</linearGradient>')
        return f"url(#{i})"

    def radial(self, stops, cx=0.5, cy=0.5, r=0.5, fx=None, fy=None):
        i = self._id("r")
        body = "".join(f'<stop offset="{o}" stop-color="{c}" stop-opacity="{a}"/>' for o, c, a in _stops(stops))
        self.defs.append(f'<radialGradient id="{i}" cx="{cx}" cy="{cy}" r="{r}" fx="{cx if fx is None else fx}" '
                         f'fy="{cy if fy is None else fy}">{body}</radialGradient>')
        return f"url(#{i})"

    def shadow(self, dy=6, blur=6, opacity=0.35, color="#0a1030"):
        i = self._id("s")
        self.defs.append(f'<filter id="{i}" x="-30%" y="-30%" width="160%" height="170%">'
                         f'<feDropShadow dx="0" dy="{dy}" stdDeviation="{blur}" flood-color="{color}" flood-opacity="{opacity}"/></filter>')
        return f"url(#{i})"

    def blur(self, sd):
        i = self._id("b")
        self.defs.append(f'<filter id="{i}" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="{sd}"/></filter>')
        return f"url(#{i})"

    def clip(self, d):
        i = self._id("c")
        self.defs.append(f'<clipPath id="{i}"><path d="{d}"/></clipPath>')
        return f"url(#{i})"

    # ---- shared pieces ----

    def body(self, top, bottom, content="", glow=0.28):
        """An application tile: colour ramp, soft light from the upper left, rim light and contact shadow."""
        clip = self.clip(BODY)
        return (f'<path d="{BODY}" fill="{bottom}" filter="{self.shadow(7, 7, 0.32)}"/>'
                f'<g clip-path="{clip}">'
                f'<rect x="20" y="16" width="216" height="216" fill="{self.linear([top, bottom])}"/>'
                f'<ellipse cx="92" cy="30" rx="150" ry="100" fill="{self.radial([(0, "#ffffff", glow), (1, "#ffffff", 0)])}"/>'
                f'{content}</g>'
                f'<path d="{superellipse(21.2, 17.2, 213.6, 213.6)}" fill="none" stroke-width="2.4" stroke="'
                f'{self.linear([(0, "#ffffff", 0.75), (0.35, "#ffffff", 0.12), (0.7, "#ffffff", 0.02), (1, "#000000", 0.18)])}"/>')

    def svg(self, content):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">'
                f'<defs>{"".join(self.defs)}</defs>{content}</svg>\n')


def _stops(stops):
    n = len(stops)
    for i, s in enumerate(stops):
        if isinstance(s, str):
            yield i / max(1, n - 1), s, 1
        else:
            yield s


def rrect(x, y, w, h, r, fill, extra=""):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" {extra}/>'


def circle(cx, cy, r, fill, extra=""):
    return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}" {extra}/>'


def path(d, fill="none", extra=""):
    return f'<path d="{d}" fill="{fill}" {extra}/>'


def stroke(d, color, width, extra=""):
    return (f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" stroke-linecap="round" '
            f'stroke-linejoin="round" {extra}/>')


def text(x, y, s, size, fill, weight=600, anchor="middle"):
    return (f'<text x="{x}" y="{y}" font-family="IconFace, sans-serif" font-size="{size}" font-weight="{weight}" '
            f'text-anchor="{anchor}" fill="{fill}">{s}</text>')


def white_ink(a):
    return a.linear(["#ffffff", "#e8eefc"])


# ---------------------------------------------------------------- objects with their own outline

def folder_shape(a, emblem="", tone=("#8fd0ff", "#3b93f7", "#1f6fe0")):
    light, mid, deep = tone
    back = ("M28 66 Q28 46 48 46 L96 46 Q106 46 113 53 L124 64 Q129 68 137 68 L208 68 Q228 68 228 88 "
            "L228 196 Q228 216 208 216 L48 216 Q28 216 28 196 Z")
    front = "M28 100 Q28 86 42 86 L214 86 Q228 86 228 100 L228 196 Q228 216 208 216 L48 216 Q28 216 28 196 Z"
    return (path(back, a.linear([deep, deep]), f'filter="{a.shadow(8, 8, 0.30)}"')
            + rrect(46, 74, 164, 60, 8, a.linear(["#ffffff", "#dfe8f6"]), f'filter="{a.shadow(2, 3, 0.25)}"')
            + path(front, a.linear([light, mid]), f'filter="{a.shadow(-3, 4, 0.18)}"')
            + stroke("M31 101 Q31 89 43 89 L213 89 Q225 89 225 101", "#ffffff", 2.5, 'opacity="0.75"')
            + stroke("M30 197 Q32 213 48 213 L208 213 Q224 213 226 197", deep, 2.5, 'opacity="0.55"')
            + emblem)


def emblem_on_folder(a, d_or_svg):
    return f'<g transform="translate(0,4)" opacity="0.92" filter="{a.shadow(2, 1.5, 0.22, "#0b3a80")}">{d_or_svg}</g>'


def page(a, content, band=None):
    body = "M58 24 L160 24 L212 76 L212 214 Q212 232 194 232 L62 232 Q44 232 44 214 L44 42 Q44 24 62 24 Z"
    out = (path(body, a.linear(["#ffffff", "#e9edf5"]), f'filter="{a.shadow(6, 7, 0.30)}"')
           + path("M160 24 L212 76 L178 76 Q160 76 160 58 Z", a.linear(["#d6dce8", "#ffffff"], 0, 0, 1, 1),
                  f'filter="{a.shadow(2, 3, 0.22)}"')
           + content)
    if band:
        out += path("M44 190 L212 190 L212 214 Q212 232 194 232 L62 232 Q44 232 44 214 Z", a.linear(list(band)))
    out += stroke("M45 213 L45 43 Q46 26 62 25 L160 25", "#ffffff", 2, 'opacity="0.9"')
    return out


def lines(xs, y0, widths, gap=20, color="#b9c1d1", w=9):
    return "".join(stroke(f"M{xs} {y0 + i * gap} h{wd}", color, w) for i, wd in enumerate(widths))


def note_glyph(a, fill, dx=0, dy=0, s=1.0):
    return (f'<g transform="translate({dx},{dy}) scale({s})">'
            + path("M100 76 L178 58 Q188 56 188 66 L188 160 Q188 178 166 182 Q146 184 144 170 Q143 155 162 150 "
                   "Q170 148 176 150 L176 94 L112 109 L112 176 Q112 194 90 198 Q70 200 68 186 Q67 171 86 166 "
                   "Q94 164 100 166 Z", fill)
            + "</g>")


def picture(a, x, y, w, h, r=10):
    clip = a.clip(f"M{x + r} {y} h{w - 2 * r} q{r} 0 {r} {r} v{h - 2 * r} q0 {r} -{r} {r} h-{w - 2 * r} q-{r} 0 -{r} -{r} v-{h - 2 * r} q0 -{r} {r} -{r} z")
    return (f'<g clip-path="{clip}">'
            + rrect(x, y, w, h, 0, a.linear(["#6fc6ff", "#cdeeff"]))
            + circle(x + w * 0.70, y + h * 0.30, h * 0.14, "#ffd54a")
            + path(f"M{x} {y + h * .82} L{x + w * .34} {y + h * .42} L{x + w * .72} {y + h} L{x} {y + h} Z",
                   a.linear(["#43c07a", "#1d8a5a"]))
            + path(f"M{x + w * .35} {y + h} L{x + w * .68} {y + h * .55} L{x + w} {y + h * .86} L{x + w} {y + h} Z",
                   a.linear(["#2aa16a", "#146747"]))
            + "</g>")


# ---------------------------------------------------------------- applications

def icon_files(a):
    f = (path("M52 82 Q52 68 66 68 L104 68 Q111 68 116 73 L126 83 Q129 85 135 85 L190 85 Q204 85 204 99 L204 170 "
              "Q204 184 190 184 L66 184 Q52 184 52 170 Z", "#ffffff", 'opacity="0.55"')
         + path("M52 110 Q52 100 62 100 L194 100 Q204 100 204 110 L204 174 Q204 190 188 190 L68 190 Q52 190 52 174 Z",
                a.linear(["#ffffff", "#d9e9ff"]), f'filter="{a.shadow(5, 6, 0.35, "#06336e")}"')
         + stroke("M82 165 H128", "#2b7de9", 10, 'opacity="0.85"'))
    return a.body("#58b4ff", "#1563d8", f)


def icon_settings(a):
    teeth = []
    for k in range(12):
        teeth.append(f'<rect x="119" y="46" width="18" height="30" rx="6" transform="rotate({k * 30} 128 124)"/>')
    metal = a.linear(["#fdfeff", "#aab3c4"], 0, 48, 0, 200, "userSpaceOnUse")
    gear = (f'<g filter="{a.shadow(6, 6, 0.45)}" fill="{metal}">{"".join(teeth)}{circle(128, 124, 62, metal)}</g>'
            + circle(128, 124, 46, a.linear(["#6c7486", "#9aa3b5"]))
            + "".join(stroke(f"M128 124 L{128 + 46 * math.cos(math.radians(d)):.1f} {124 + 46 * math.sin(math.radians(d)):.1f}",
                             "#e6eaf2", 11) for d in (-90, 30, 150))
            + circle(128, 124, 17, metal) + circle(128, 124, 7, "#565d6e"))
    return a.body("#8c93a3", "#3f4554", gear)


def icon_terminal(a):
    f = (rrect(36, 32, 184, 184, 30, a.linear(["#252a3a", "#0c0e16"]))
         + rrect(36, 32, 184, 40, 0, "#ffffff", 'opacity="0.07"')
         + stroke("M70 98 L104 124 L70 150", "#5ff0b0", 17)
         + stroke("M118 160 H180", "#ffffff", 15)
         + circle(62, 52, 6, "#ff5f57") + circle(82, 52, 6, "#febc2e") + circle(102, 52, 6, "#28c840"))
    return a.body("#555c70", "#161a26", f)


def icon_editor(a):
    paper = (rrect(58, 42, 130, 166, 16, a.linear(["#ffffff", "#f2f4f9"]), f'filter="{a.shadow(6, 7, 0.35, "#7a3b00")}"')
             + lines(80, 80, (86, 70, 86, 52, 66), 24, "#c3cad9", 9))
    pencil = (f'<g transform="rotate(40 168 130)" filter="{a.shadow(5, 5, 0.40, "#4a2400")}">'
              + rrect(155, 40, 30, 24, 9, "#ff7a8a")
              + rrect(155, 60, 30, 12, 0, "#cfd6e4")
              + rrect(155, 70, 30, 104, 0, a.linear(["#4c8dff", "#2158c8"], 0, 0, 1, 0))
              + rrect(165, 70, 10, 104, 0, "#ffffff", 'opacity="0.25"')
              + path("M155 174 L170 210 L185 174 Z", "#f6d3a4")
              + path("M164 196 L170 210 L176 196 Z", "#3a3f4d") + "</g>")
    return a.body("#ffc94a", "#f2821c", paper + pencil)


def icon_photos(a):
    cx = 128
    gem = [("M72 82 L100 54 L112 90 Z", "#9ad3ff"), ("M100 54 L156 54 L144 90 L112 90 Z", "#cfeaff"),
           ("M156 54 L184 82 L144 90 Z", "#7cc0ff"), ("M72 82 L112 90 L56 106 Z", "#5aa6f8"),
           ("M184 82 L200 106 L144 90 Z", "#3d8bef"), ("M56 106 L112 90 L128 200 Z", "#2a73e2"),
           ("M112 90 L144 90 L128 200 Z", "#57a8ff"), ("M144 90 L200 106 L128 200 Z", "#1650bd"),
           ("M72 82 L100 54 L56 106 Z", "#77bbff"), ("M184 82 L156 54 L200 106 Z", "#4f9cf5")]
    outline = "M100 54 L156 54 L200 106 L128 200 L56 106 Z"
    f = (circle(cx, 120, 96, a.radial([(0, "#8fc6ff", 0.55), (1, "#8fc6ff", 0)]))
         + path(outline, "#1f63d0", f'filter="{a.shadow(8, 9, 0.45, "#0a2f7a")}"')
         + "".join(path(d, c, f'stroke="{c}" stroke-width="1"') for d, c in gem)
         + stroke(outline, "#ffffff", 3, 'opacity="0.8"')
         + stroke("M56 106 L112 90 L144 90 L200 106", "#ffffff", 2, 'opacity="0.55"')
         + path("M92 66 l6 14 14 6 -14 6 -6 14 -6 -14 -14 -6 14 -6 z", "#ffffff", 'opacity="0.95"'))
    return a.body("#ffffff", "#dbe6fb", f, glow=0)


def icon_music(a):
    rings = "".join(circle(128, 124, r, "none", 'stroke="#ffffff" stroke-opacity="0.13" stroke-width="3"') for r in (58, 78, 98))
    note = f'<g filter="{a.shadow(7, 7, 0.35, "#7a0030")}">{note_glyph(a, white_ink(a), 2, -2)}</g>'
    return a.body("#ff7a9c", "#d8175f", rings + note)


def icon_sound_manager(a):
    """Three faders of different settings over a soft arc of sound."""
    arcs = "".join(stroke(f"M{128 - r} 132 A{r} {r} 0 0 1 {128 + r} 132", "#ffffff", 4, 'stroke-opacity="0.18"') for r in (62, 86))
    faders = "".join(rrect(x - 5, 66, 10, 124, 5, "#000000", 'opacity="0.28"')
                     + rrect(x - 5, y, 10, 190 - y, 5, "#7ff3df")
                     + rrect(x - 20, y - 13, 40, 26, 13, a.linear(["#ffffff", "#d3dbe8"]), f'filter="{a.shadow(4, 4, 0.4, "#03222c")}"')
                     for x, y in ((80, 140), (128, 94), (176, 122)))
    return a.body("#1f9fb0", "#0d3a5c", arcs + faders)


def icon_media_center(a):
    screen = (rrect(46, 62, 164, 108, 18, a.linear(["#ffffff", "#c9c4ff"]), f'filter="{a.shadow(8, 9, 0.5, "#10063a")}"')
              + rrect(56, 72, 144, 88, 10, a.linear(["#2b1a6b", "#7a2fb8", "#ff6a7a"], 0, 0, 1, 1))
              + circle(128, 116, 30, "#ffffff", 'opacity="0.22"')
              + path("M117 98 L149 116 L117 134 Z", "#ffffff", f'filter="{a.shadow(2, 3, 0.35)}"')
              + rrect(92, 186, 72, 11, 5.5, "#ffffff", 'opacity="0.9"'))
    return a.body("#5b4bd6", "#1b1348", screen)


def icon_browser(a):
    clip = a.clip("M128 40 a84 84 0 1 0 0.1 0 z")
    grid = ('<g fill="none" stroke="#ffffff" stroke-opacity="0.45" stroke-width="3">'
            '<ellipse cx="128" cy="124" rx="40" ry="84"/><path d="M128 40 V208 M44 124 H212"/>'
            '<path d="M58 80 Q128 102 198 80 M58 168 Q128 146 198 168"/></g>')
    land = ('<g fill="#7fe3a8"><path d="M74 72 q28 -22 52 -8 q14 10 -4 22 q-22 6 -16 28 q4 18 -18 16 q-26 -6 -30 -30 z"/>'
            '<path d="M134 122 q30 -12 48 6 q10 18 -10 26 q-8 26 -28 36 q-14 2 -10 -22 q-18 -22 0 -46 z"/>'
            '<path d="M150 56 q26 4 40 24 q-14 10 -28 0 q-18 -6 -12 -24 z"/></g>')
    globe = (circle(128, 124, 84, a.radial(["#8fe0ff", "#1d7fe8", "#0b3f9e"], 0.36, 0.30, 0.78), f'filter="{a.shadow(8, 9, 0.4, "#052a66")}"')
             + f'<g clip-path="{clip}">{land}{grid}</g>'
             + f'<ellipse cx="102" cy="78" rx="42" ry="26" transform="rotate(-32 102 78)" fill="{a.linear([(0, "#ffffff", 0.75), (1, "#ffffff", 0)])}"/>'
             + stroke("M36 150 C40 196 176 176 214 112 C232 82 214 74 196 78", "#ffb43a", 9, f'filter="{a.shadow(2, 2, 0.3)}"')
             + circle(196, 78, 11, "#ffd45c"))
    return a.body("#ffffff", "#d8e8fb", globe, glow=0)


def icon_vm(a):
    f = (rrect(36, 50, 184, 128, 20, a.linear(["#ffffff", "#cfd8ea"]), f'filter="{a.shadow(8, 9, 0.45, "#04122e")}"')
         + rrect(48, 62, 160, 104, 10, a.linear(["#172a55", "#0b1430"]))
         + rrect(70, 80, 116, 72, 10, a.linear(["#7fd4ff", "#2f7ff0"]), f'filter="{a.shadow(4, 5, 0.5)}"')
         + rrect(70, 80, 116, 18, 9, "#ffffff", 'opacity="0.55"')
         + "".join(circle(x, 89, 4, c) for x, c in ((82, "#ff5f57"), (94, "#febc2e"), (106, "#28c840")))
         + path("M112 110 L150 124 L112 138 Z", "#ffffff")
         + rrect(108, 178, 40, 24, 4, "#c3cce0")
         + rrect(84, 200, 88, 12, 6, "#ffffff", 'opacity="0.92"'))
    return a.body("#3fa9c9", "#14466e", f)


def icon_calculator(a):
    keys = []
    for row in range(3):
        for col in range(4):
            x, y = 50 + col * 41, 98 + row * 39
            if col == 3:
                if row == 2:
                    continue
                keys.append(rrect(x, y, 33, 31, 10, a.linear(["#ffb446", "#f27d12"])))
            else:
                keys.append(rrect(x, y, 33, 31, 10, a.linear(["#697084", "#484e60"])))
    keys.append(rrect(173, 176, 33, 31, 10, a.linear(["#62b0ff", "#1f6fe8"])))
    keys.append(stroke("M182 187 h15 M182 196 h15", "#ffffff", 4))
    f = (rrect(48, 40, 160, 46, 12, a.linear(["#cfe9dd", "#eefaf4"]))
         + text(196, 75, "1,984", 32, "#1e3a32", 600, "end")
         + f'<g filter="{a.shadow(3, 2, 0.4)}">{"".join(keys)}</g>')
    return a.body("#3f4557", "#1a1d27", f)


def icon_paint(a):
    pal = ("M128 46 C76 46 40 82 40 124 C40 170 78 200 118 200 C138 200 140 186 136 176 C132 162 140 150 158 152 "
           "C192 156 216 140 214 112 C210 72 174 46 128 46 Z")
    f = (path(pal, a.linear(["#ffe0ab", "#e8ab62"]), f'filter="{a.shadow(7, 8, 0.35, "#6a3a10")}"')
         + "".join(circle(x, y, 15, a.radial([c1, c2], 0.35, 0.3, 0.8), f'filter="{a.shadow(2, 2, 0.3)}"') for x, y, c1, c2 in
                   ((78, 108, "#ff8b8b", "#e03131"), (112, 78, "#ffe066", "#f59f00"), (156, 80, "#8ce99a", "#2b8a3e"),
                    (184, 112, "#74c0fc", "#1864ab"), (82, 154, "#d0bfff", "#6741d9")))
         + circle(122, 160, 13, "#ffffff", 'opacity="0.9"')
         + f'<g transform="rotate(42 174 154)" filter="{a.shadow(5, 5, 0.4)}">'
         + rrect(167, 82, 16, 96, 8, a.linear(["#5a6378", "#2b3040"], 0, 0, 1, 0))
         + rrect(166, 170, 18, 20, 2, "#cfd6e4")
         + path("M167 190 Q160 214 175 232 Q190 214 183 190 Z", a.linear(["#3b93ff", "#1556c8"])) + "</g>")
    return a.body("#ffffff", "#e3e8f4", f, glow=0)


def icon_taskmgr(a):
    grid = "".join(stroke(f"M36 {y} H220", "#ffffff", 1.6, 'opacity="0.10"') for y in (68, 100, 132, 164, 196))
    grid += "".join(stroke(f"M{x} 32 V216", "#ffffff", 1.6, 'opacity="0.10"') for x in (64, 96, 128, 160, 192))
    wave = "M20 150 L62 150 L82 112 L104 176 L130 68 L154 160 L172 132 L236 132"
    f = (grid + path(wave + " L236 232 L20 232 Z", a.linear([(0, "#37e6b0", 0.45), (1, "#37e6b0", 0)]))
         + stroke(wave, "#37e6b0", 16, f'opacity="0.6" filter="{a.blur(7)}"')
         + stroke(wave, "#8cffd9", 10))
    return a.body("#23505a", "#0c1e2a", f)


def icon_clock(a):
    ticks = "".join(stroke(f"M128 {52 if k % 3 == 0 else 54} v{14 if k % 3 == 0 else 8}", "#2b3040" if k % 3 == 0 else "#9aa2b5",
                           6 if k % 3 == 0 else 4, f'transform="rotate({k * 30} 128 124)"') for k in range(12))
    f = (circle(128, 124, 88, a.linear(["#ffffff", "#e7ebf4"]), f'filter="{a.shadow(8, 9, 0.5)}"') + ticks
         + f'<g filter="{a.shadow(3, 2, 0.3)}">' + stroke("M128 124 L98 102", "#1b1e28", 11) + stroke("M128 124 L170 82", "#1b1e28", 8)
         + stroke("M118 138 L152 92", "#ff8a1f", 4) + circle(128, 124, 9, "#ff8a1f") + circle(128, 124, 3.5, "#ffffff") + "</g>")
    return a.body("#434a5e", "#171a24", f)


def icon_sandbox(a):
    # a sandbox seen from above and ahead: a wooden rim, raked sand, a padlock standing in it
    pit = (path("M128 92 L222 140 L128 190 L34 140 Z", a.linear(["#f6dca2", "#dfb566"]), f'filter="{a.shadow(8, 8, 0.45, "#04231f")}"')
           + stroke("M84 140 L128 163 L172 140", "#c99b4c", 5) + stroke("M102 156 L128 170 L154 156", "#c99b4c", 5))
    rim = (path("M34 140 L128 190 L128 212 L34 162 Z", a.linear(["#b9793c", "#8a5423"]))
           + path("M222 140 L128 190 L128 212 L222 162 Z", a.linear(["#9a6029", "#6e3f16"]))
           + stroke("M128 92 L222 140 L128 190 L34 140 Z", "#e0a35c", 9))
    lock = (stroke("M104 104 v-20 a24 24 0 0 1 48 0 v20", "#e9eef5", 13)
            + rrect(88, 98, 80, 62, 16, a.linear(["#ffffff", "#c3cede"]), f'filter="{a.shadow(6, 5, 0.45, "#4a3305")}"')
            + circle(128, 123, 10, "#1d5f63") + rrect(123, 126, 10, 20, 5, "#1d5f63"))
    return a.body("#35c2ad", "#0e5f63", pit + rim + lock)


def icon_archive(a):
    box = (rrect(52, 92, 152, 112, 14, a.linear(["#e9b56c", "#b9782f"]), f'filter="{a.shadow(8, 8, 0.4, "#4a2a06")}"')
           + rrect(40, 56, 176, 46, 14, a.linear(["#f8d194", "#d99a4a"]), f'filter="{a.shadow(4, 4, 0.35, "#4a2a06")}"')
           + rrect(116, 56, 24, 148, 0, a.linear(["#5d6679", "#39404f"]))
           + "".join(rrect(117 if k % 2 else 128, 60 + k * 15, 11, 9, 2, "#e8ecf4") for k in range(8))
           + rrect(108, 172, 40, 26, 8, a.linear(["#ffffff", "#bcc5d6"]), f'filter="{a.shadow(3, 3, 0.4)}"')
           + rrect(121, 180, 14, 9, 3, "#8a93a8"))
    return a.body("#fff3dc", "#f0d3a2", box, glow=0.15)


def icon_sysinfo(a):
    pins = "".join(stroke(f"M{x} 46 v24 M{x} 178 v24", "#dfe9ff", 9) for x in (92, 116, 140, 164))
    pins += "".join(stroke(f"M50 {y} h24 M182 {y} h24", "#dfe9ff", 9) for y in (88, 112, 136, 160))
    f = (pins + rrect(68, 64, 120, 120, 22, a.linear(["#2e3550", "#161a2a"]), f'filter="{a.shadow(7, 8, 0.45)}"')
         + rrect(86, 82, 84, 84, 16, a.linear(["#66c2ff", "#2767e6"], 0, 0, 1, 1))
         + circle(128, 102, 8.5, "#ffffff") + rrect(120, 116, 16, 38, 8, "#ffffff"))
    return a.body("#5aa0f5", "#2450b8", f)


def icon_charmap(a):
    tiles = []
    for x, y, ch, c in ((46, 42, "한", "#1f6fe8"), (132, 42, "A", "#1d1e23"), (46, 128, "Ω", "#1d1e23"), (132, 128, "★", "#f08c00")):
        tiles.append(rrect(x, y, 78, 78, 18, a.linear(["#ffffff", "#eef1f8"]), f'filter="{a.shadow(4, 5, 0.32)}"'))
        tiles.append(text(x + 39, y + 56, ch, 46, c))
    return a.body("#9a7cf5", "#5a36c9", "".join(tiles))


def icon_snake(a):
    body = "M62 184 H150 Q188 184 188 156 Q188 128 150 128 H104 Q70 128 70 100 Q70 72 104 72 H156"
    f = (stroke(body, "#0b4f2c", 36, f'opacity="0.35" transform="translate(0,7)" filter="{a.blur(5)}"')
         + stroke(body, a.linear(["#d9ff7a", "#7ee33f"], 0, 60, 0, 200, "userSpaceOnUse"), 34)
         + stroke(body, "#ffffff", 8, 'opacity="0.25" transform="translate(0,-7)"')
         + circle(166, 72, 27, a.radial(["#e6ff9a", "#6fd436"], 0.35, 0.3, 0.8))
         + circle(172, 64, 7, "#ffffff") + circle(174, 64, 3.5, "#10240f")
         + circle(196, 184, 0, "#000") + circle(52, 60, 15, a.radial(["#ff9a8a", "#e03131"], 0.35, 0.3, 0.8), f'filter="{a.shadow(4, 3, 0.35)}"'))
    return a.body("#2f9e63", "#11603c", f)


def icon_reversi(a):
    cells = "".join(rrect(42 + c * 44, 38 + r * 44, 40, 40, 7, "#ffffff", 'opacity="0.08"') for r in range(4) for c in range(4))
    black = a.radial(["#6b7285", "#14161e"], 0.35, 0.28, 0.75)
    white = a.radial(["#ffffff", "#c6cddb"], 0.4, 0.32, 0.8)
    sh = a.shadow(5, 4, 0.45)
    f = cells + "".join(circle(x, y, 36, c, f'filter="{sh}"') for x, y, c in
                        ((88, 84, white), (168, 84, black), (88, 164, black), (168, 164, white)))
    return a.body("#2fae74", "#106343", f)


def icon_sudoku(a):
    g = [rrect(46, 42, 164, 164, 18, "#ffffff", f'filter="{a.shadow(7, 8, 0.35)}"'), rrect(100, 96, 56, 56, 0, "#dbe9fe")]
    for k in (1, 2):
        g.append(stroke(f"M{46 + k * 54.7} 52 V196 M56 {42 + k * 54.7} H200", "#aab3c6", 5))
    for col, row, ch, c in ((0, 0, "5", "#1d1e23"), (2, 0, "3", "#1d1e23"), (1, 1, "7", "#1f6fe8"), (0, 2, "8", "#1d1e23"), (2, 2, "1", "#1d1e23")):
        g.append(text(73.3 + col * 54.7, 83 + row * 54.7, ch, 40, c, 700))
    return a.body("#5aa7ff", "#2a62d6", "".join(g))


def icon_mines(a):
    spikes = "".join(stroke("M128 52 V196", "#171a24", 14, f'transform="rotate({d} 128 124)"') for d in (0, 45, 90, 135))
    f = (f'<g filter="{a.shadow(7, 8, 0.45)}">' + spikes + circle(128, 124, 52, a.radial(["#69718a", "#171a24"], 0.36, 0.3, 0.75)) + "</g>"
         + circle(108, 104, 13, "#ffffff", 'opacity="0.85"')
         + path("M176 46 L214 60 L176 76 Z", "#ff4d4f") + stroke("M176 46 V104", "#ffffff", 6))
    return a.body("#b9c4da", "#7b879f", f)


def icon_popion(a):
    orb = a.radial(["#fff6b0", "#ffc13d", "#ff7a2f"], 0.38, 0.3, 0.8)
    rays = "".join(stroke("M128 36 V52", "#ffffff", 11, f'transform="rotate({d} 128 124)" opacity="0.92"') for d in range(0, 360, 45))
    star = "M128 82 Q136 116 170 124 Q136 132 128 166 Q120 132 86 124 Q120 116 128 82 Z"
    dots = (circle(64, 62, 13, "#63e6d8") + circle(196, 70, 10, "#8fc2ff") + circle(194, 184, 14, "#8dff8a")
            + circle(60, 182, 9, "#ffd1ec"))
    f = (rays + dots + circle(128, 124, 58, orb, f'filter="{a.shadow(8, 9, 0.45, "#3a0a4a")}"')
         + path(star, "#ffffff", f'filter="{a.shadow(2, 3, 0.3, "#8a3000")}"')
         + circle(106, 98, 9, "#ffffff", 'opacity="0.75"'))
    return a.body("#d64fd0", "#4a1a8f", f)


def icon_launcher(a):
    colors = (("#ff7a7a", "#e5383f"), ("#ffc25c", "#f08300"), ("#ffe45c", "#f2b500"),
              ("#7ee08a", "#24a148"), ("#63d8e6", "#0c93a8"), ("#6fb4ff", "#1f6fe8"),
              ("#9ea4ff", "#4c4fd9"), ("#d394ff", "#8b3fd6"), ("#ff8fc2", "#d9367f"))
    f = "".join(rrect(54 + (i % 3) * 52, 50 + (i // 3) * 52, 43, 43, 13, a.linear([c1, c2]), f'filter="{a.shadow(4, 4, 0.3)}"')
                for i, (c1, c2) in enumerate(colors))
    return a.body("#fbfcff", "#d6ddec", f, glow=0)


def icon_search(a):
    f = (f'<g filter="{a.shadow(8, 8, 0.4)}">' + stroke("M150 148 L192 190", "#ffffff", 28)
         + circle(114, 112, 56, "#ffffff") + "</g>"
         + circle(114, 112, 40, a.linear(["#a9dcff", "#4b8df5"], 0, 0, 1, 1))
         + stroke("M90 106 Q94 86 116 84", "#ffffff", 9, 'opacity="0.85"'))
    return a.body("#8c85f2", "#463bb8", f)


def icon_run(a):
    f = (f'<g filter="{a.shadow(7, 8, 0.4)}">' + path("M84 70 Q84 56 98 63 L188 115 Q200 124 188 133 L98 185 Q84 192 84 178 Z", white_ink(a)) + "</g>"
         + stroke("M44 100 H66 M36 124 H66 M44 148 H66", "#ffffff", 9, 'opacity="0.55"'))
    return a.body("#3fb6d9", "#1262a8", f)


def icon_app(a):
    f = (rrect(52, 56, 152, 136, 20, a.linear(["#ffffff", "#e6ebf6"]), f'filter="{a.shadow(7, 8, 0.35)}"')
         + rrect(52, 56, 152, 34, 16, "#cfd7e8") + rrect(52, 78, 152, 12, 0, "#cfd7e8")
         + circle(72, 73, 6, "#ff5f57") + circle(91, 73, 6, "#febc2e") + circle(110, 73, 6, "#28c840")
         + rrect(72, 108, 50, 60, 10, "#8fb8f8") + lines(138, 118, (44, 44, 30), 22))
    return a.body("#a9b4cc", "#66718d", f)


def drop_path(cx, top, r):
    cy = top + r * 1.55
    return (f"M{cx} {top} C{cx + r * .18} {top + r * .45} {cx + r} {cy - r * .62} {cx + r} {cy} "
            f"a{r} {r} 0 1 1 -{2 * r} 0 C{cx - r} {cy - r * .62} {cx - r * .18} {top + r * .45} {cx} {top} Z")


def icon_shizukuos(a):
    d = drop_path(128, 30, 70)
    clip = a.clip(d)
    f = (path(d, a.linear(["#8fe3ff", "#1f7cf0", "#3a2fb8"], 0, 0, 1, 1), f'filter="{a.shadow(10, 10, 0.4, "#0b2a80")}"')
         + f'<g clip-path="{clip}">'
         + path("M40 160 C80 118 130 196 214 132 L214 232 L40 232 Z", "#ffffff", 'opacity="0.20"')
         + path("M40 188 C96 150 140 222 214 168 L214 232 L40 232 Z", "#061a66", 'opacity="0.28"')
         + "</g>" + stroke(d, "#ffffff", 3.5, 'opacity="0.7"')
         + f'<ellipse cx="96" cy="126" rx="13" ry="28" transform="rotate(28 96 126)" fill="#ffffff" opacity="0.75"/>')
    return f


# ---------------------------------------------------------------- places, devices, documents

def icon_folder(a):
    return folder_shape(a)


def icon_folder_documents(a):
    return folder_shape(a, emblem_on_folder(a, rrect(104, 116, 48, 62, 7, "#ffffff")
                                            + stroke("M114 134 h28 M114 148 h28 M114 162 h18", "#3b93f7", 6)))


def icon_folder_downloads(a):
    return folder_shape(a, emblem_on_folder(a, circle(128, 148, 33, "#ffffff")
                                            + stroke("M128 130 V163 M113 150 L128 166 L143 150", "#2476e8", 9)))


def icon_folder_pictures(a):
    return folder_shape(a, emblem_on_folder(a, rrect(98, 118, 60, 56, 9, "#ffffff") + picture(a, 103, 123, 50, 46, 6)))


def icon_folder_music(a):
    return folder_shape(a, emblem_on_folder(a, note_glyph(a, "#ffffff", 57, 77, 0.56)))


def icon_folder_videos(a):
    return folder_shape(a, emblem_on_folder(a, rrect(98, 122, 60, 50, 10, "#ffffff") + path("M118 134 L144 147 L118 160 Z", "#2476e8")))


def icon_computer(a):
    return (path("M104 188 L96 218 H160 L152 188 Z", a.linear(["#aeb7c8", "#d9dee9"]))
            + rrect(78, 212, 100, 14, 7, a.linear(["#e6eaf2", "#9da6b8"]), f'filter="{a.shadow(4, 5, 0.35)}"')
            + rrect(22, 36, 212, 156, 18, a.linear(["#4b5266", "#1d202b"]), f'filter="{a.shadow(8, 8, 0.35)}"')
            + rrect(32, 46, 192, 136, 10, a.linear(["#6fd0ff", "#2b6fe8", "#4a2fa8"], 0, 0, 1, 1))
            + path("M32 140 C80 100 130 176 224 108 V172 Q224 182 214 182 H42 Q32 182 32 172 Z", "#ffffff", 'opacity="0.18"')
            + path("M42 46 H150 L86 182 H42 Q32 182 32 172 V56 Q32 46 42 46 Z", "#ffffff", 'opacity="0.10"'))


def icon_drive(a):
    return (rrect(30, 70, 196, 120, 24, a.linear(["#d9dfea", "#8d97ab"]), f'filter="{a.shadow(9, 9, 0.38)}"')
            + rrect(30, 70, 196, 84, 24, a.linear(["#fbfcff", "#c3cbda"]))
            + stroke("M32 96 Q32 72 56 72 H200 Q224 72 224 96", "#ffffff", 3)
            + rrect(52, 166, 96, 8, 4, "#5d6679", 'opacity="0.55"')
            + circle(196, 170, 8, "#35e08a") + circle(196, 170, 14, "#35e08a", f'opacity="0.5" filter="{a.blur(5)}"')
            + path(drop_path(128, 88, 17), a.linear(["#7fd4ff", "#2767e6"])))


def bin_art(a, full):
    body = "M60 80 H196 L182 212 Q180 232 160 232 H96 Q76 232 74 212 Z"
    out = ""
    if full:
        out += (f'<g filter="{a.shadow(2, 3, 0.25)}">'
                + path("M76 84 L96 40 L134 56 L120 96 Z", "#ffffff") + path("M116 92 L150 32 L188 62 L160 100 Z", "#eef1f8")
                + path("M92 70 q24 -28 50 -6 q14 24 -12 34 q-30 6 -38 -28 z", "#dfe5f0")
                + path("M152 70 q22 -14 34 6 q2 22 -22 22 q-18 -6 -12 -28 z", "#f7f9fd") + "</g>")
    out += path(body, a.linear([(0, "#f4f8ff", 0.82 if full else 0.92), (1, "#aab7d2", 0.90)], 0, 0, 1, 0), f'filter="{a.shadow(8, 8, 0.32)}"')
    out += "".join(stroke(f"M{x0} 104 L{x1} 206", "#7f8cab", 8, 'opacity="0.45"') for x0, x1 in ((94, 102), (128, 128), (162, 154)))
    out += rrect(48, 66, 160, 22, 11, a.linear(["#ffffff", "#b7c2da"]), f'filter="{a.shadow(3, 3, 0.3)}"')
    out += stroke("M66 92 L80 212", "#ffffff", 5, 'opacity="0.8"')
    return out


def icon_trash(a):
    return (stroke("M104 66 V52 Q104 42 114 42 H142 Q152 42 152 52 V66", "#aab4cc", 12) + bin_art(a, False))


def icon_trash_full(a):
    return bin_art(a, True)


def icon_file(a):
    return page(a, lines(70, 108, (116, 92, 116, 70), 24))


def icon_file_text(a):
    return page(a, stroke("M70 70 h60", "#3b82f6", 12) + lines(70, 104, (116, 116, 92, 116, 64), 22))


def icon_file_image(a):
    return page(a, picture(a, 68, 92, 120, 92, 14))


def icon_file_audio(a):
    return page(a, circle(128, 138, 56, a.linear(["#ff7a9c", "#d8175f"]), f'filter="{a.shadow(4, 4, 0.3)}"')
                + note_glyph(a, "#ffffff", 59, 69, 0.54))


def icon_file_video(a):
    return page(a, rrect(68, 98, 120, 84, 16, a.linear(["#8a6cf0", "#4a2fb0"]), f'filter="{a.shadow(4, 4, 0.3)}"')
                + path("M112 118 L152 140 L112 162 Z", "#ffffff"))


def icon_file_archive(a):
    return page(a, rrect(108, 25, 40, 162, 0, "#e7b877") + "".join(rrect(112 if k % 2 else 128, 34 + k * 17, 16, 10, 2, "#7a5524") for k in range(8))
                + rrect(104, 160, 48, 40, 10, a.linear(["#ffffff", "#c6cede"]), f'filter="{a.shadow(3, 3, 0.35)}"') + rrect(120, 176, 16, 11, 3, "#7d879d"))


ICONS = {
    "files": icon_files, "settings": icon_settings, "terminal": icon_terminal, "editor": icon_editor,
    "photos": icon_photos, "music": icon_music, "media-center": icon_media_center, "sound-manager": icon_sound_manager, "browser": icon_browser,
    "calculator": icon_calculator, "paint": icon_paint, "taskmgr": icon_taskmgr, "clock": icon_clock,
    "archive": icon_archive, "sysinfo": icon_sysinfo, "charmap": icon_charmap, "snake": icon_snake,
    "reversi": icon_reversi, "sandbox": icon_sandbox, "sudoku": icon_sudoku, "mines": icon_mines, "popion": icon_popion, "launcher": icon_launcher,
    "vm": icon_vm, "search": icon_search, "run": icon_run, "app": icon_app, "shizukuos": icon_shizukuos,
    "folder": icon_folder, "folder-documents": icon_folder_documents, "folder-downloads": icon_folder_downloads,
    "folder-pictures": icon_folder_pictures, "folder-music": icon_folder_music, "folder-videos": icon_folder_videos,
    "computer": icon_computer, "drive": icon_drive, "trash": icon_trash, "trash-full": icon_trash_full,
    "file": icon_file, "file-text": icon_file_text, "file-image": icon_file_image, "file-audio": icon_file_audio,
    "file-video": icon_file_video, "file-archive": icon_file_archive,
}


def build_svg(name):
    a = Art()
    return a.svg(ICONS[name](a))


def render(svgs, font):
    """One Chromium (through Playwright's Node package) rasterises every SVG at every size, straight alpha."""
    if not font or not Path(font).is_file():
        raise SystemExit(f"font not found: {font} (pass --font)")
    data = base64.b64encode(Path(font).read_bytes()).decode()
    face = f"@font-face{{font-family:IconFace;src:url(data:font/otf;base64,{data});font-weight:100 900}}"
    png = OUT / "png"
    png.mkdir(parents=True, exist_ok=True)
    jobs = []
    for size in SIZES:
        for name, svg in svgs.items():
            sized = svg.replace('width="256" height="256"', f'width="{size}" height="{size}"', 1)
            html = f"<style>{face}html,body{{margin:0;background:transparent}}svg{{display:block}}</style>{sized}"
            jobs.append({"size": size, "html": html, "out": str(png / f"{name}_{size}.png")})
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "jobs.json"
        work.write_text(json.dumps(jobs))
        subprocess.run(["node", "-e", NODE_RENDER, str(work)], check=True)


NODE_RENDER = r"""
const { chromium } = require('playwright');
const jobs = JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8'));
(async () => {
  const browser = await chromium.launch();
  let page = null, size = 0;
  for (const job of jobs) {
    if (job.size !== size) {
      if (page) await page.close();
      size = job.size;
      page = await browser.newPage({ viewport: { width: size, height: size } });
    }
    await page.setContent(job.html);
    await page.evaluate(() => document.fonts.ready.then(() => true));
    await page.screenshot({ path: job.out, omitBackground: true });
  }
  await browser.close();
})();
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    default_font = HERE.parents[2] / "build" / "upstream" / "pretendard" / "packages" / "pretendard" / "dist" / "public" / "static" / "Pretendard-SemiBold.otf"
    ap.add_argument("--font", default=str(default_font))
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    svgs = {}
    for name in args.only or ICONS:
        svgs[name] = build_svg(name)
        (OUT / f"{name}.svg").write_text(svgs[name], encoding="utf-8", newline="\n")
    render(svgs, args.font)
    print(f"{len(svgs)} icons x {len(SIZES)} sizes")


if __name__ == "__main__":
    main()
