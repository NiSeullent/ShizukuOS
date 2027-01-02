#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot Kernel64 WITHOUT the Supervisor under QEMU with a Bochs VBE display (`-vga std`) and verify the Win32 GUI stack
by looking at the pixels QEMU actually shows.

Profile: same standalone image as run_k64_standalone.py (QEMU -kernel stub -> Kernel64 -> WIN64.IMG apps), plus a display
device and a QMP socket. The GUI test programs (win64/tests/t_gui_*.c) draw a known scene, print
`GUI-READY: <scene>` on the serial console and keep the scene on screen for a couple of seconds. On each marker this
runner pauses the VM (QMP `stop`, so the scene cannot change under us), takes a QMP `screendump` (PPM) and compares it with
what the HOST computes for that scene from the test's documented drawing: expected colours and positions are written down
in this file, never read back from the guest or from the implementation under test. Then it resumes the VM.

It also requires every T_GUI_* program to exit 0 without a fault and to print no FAIL: line. It does not test the
Supervisor path (there is no display there) and says nothing about real hardware.

Input (T_GUI_INPUT): when the program prints `INPUT-WAIT: keys|mouse X Y|wheel`, this runner types on QEMU's PS/2 keyboard
(QMP `send-key`) or moves/clicks/scrolls QEMU's PS/2 mouse (QMP `input-send-event`); the program echoes every input
message it receives as an `INPUT:` line and the runner compares those lines with the messages it computes HERE from its own
US scan-code table. The pointer sprite is part of the verified pixels (spec: win64/include/shzpointer.h); once the program
parks the pointer at the bottom-right pixel (`INPUT-PARKED`), later scenes are checked with the sprite there.

--display selects the display device and therefore the kernel's display backend (kernel64/gfx_fb.c):
  vga        Bochs VBE (-vga std): the CPU copies damaged rectangles into the linear framebuffer.
  virtio     paravirtual virtio-gpu in 2D mode (-device virtio-vga): the desktop is a host-side resource updated with
             TRANSFER_TO_HOST_2D + RESOURCE_FLUSH per damaged rectangle. Every scene must look exactly as with vga. QEMU's
             own trace of the virtio-gpu commands it processed (-trace virtio_gpu_*) is recorded; T_GPU_2D's small
             invalidation must show up there as the same few TRANSFER_TO_HOST_2D commands the guest counted.
  virtio-gl  virtio-gpu with virgl 3D (-device virtio-vga-gl -display egl-headless): additionally T_GPU_3D must render and
             read back its triangle through the host GPU driver. QEMU needs a DRM render node (/dev/dri/renderD*) for
             this; without one QEMU refuses to start and the run is reported BLOCKED (exit 2), never PASS.
  virtio-gl-x11  the same device with -display sdl,gl=on, for hosts without a render node: run under an X server
             (`xvfb-run -a -s "-screen 0 1280x1024x24" python3 tests/run_k64_gui.py --display virtio-gl-x11`; Mesa
             llvmpipe then renders on the CPU). QMP has no screendump of a GL scanout there, so NO PIXELS ARE CHECKED;
             only what the guest programs verify themselves and QEMU's command trace.

With either virgl display the kernel gets `shz.gpu.hangtest`, so T_GPU_V2 also hangs the GPU on purpose and checks the
reset and recovery.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import qemu  # noqa: E402
import shzlib  # noqa: E402
from shzlib import BUILD  # noqa: E402

K64S = BUILD / "kernel64s"
WIN64 = BUILD / "win64"
W, H = 1024, 768
DESKTOP = (0x00, 0x80, 0x80)
DISPLAYS = {
    "vga": ["-vga", "std", "-display", "none"],
    "virtio": ["-vga", "none", "-device", "virtio-vga,xres=1024,yres=768", "-display", "none"],
    "virtio-gl": ["-vga", "none", "-device", "virtio-vga-gl,xres=1024,yres=768", "-display", "egl-headless"],
    "virtio-gl-x11": ["-vga", "none", "-device", "virtio-vga-gl,xres=1024,yres=768", "-display", "sdl,gl=on"],
}
VIRGL_DISPLAYS = ("virtio-gl", "virtio-gl-x11")


USB_INPUT = ["-device", "qemu-xhci,id=xhci", "-device", "usb-hub,bus=xhci.0,port=1",
             "-device", "usb-kbd,bus=xhci.0,port=1.1", "-device", "usb-mouse,bus=xhci.0,port=1.2"]


# ---------------------------------------------------------------- PPM access
class Image:
    def __init__(self, path):
        raw = Path(path).read_bytes()
        m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", raw)
        if not m:
            raise ValueError("not a P6 PPM")
        self.w, self.h = int(m.group(1)), int(m.group(2))
        self.data = raw[m.end():]
        if len(self.data) != self.w * self.h * 3:
            raise ValueError(f"PPM payload {len(self.data)} != {self.w}x{self.h}x3")

    def px(self, x, y):
        o = (y * self.w + x) * 3
        return tuple(self.data[o:o + 3])

    def row(self, y, x0, x1):
        return self.data[(y * self.w + x0) * 3:(y * self.w + x1) * 3]

    def rect_is(self, x0, y0, x1, y1, rgb):
        """Every pixel of [x0,x1)x[y0,y1) has colour rgb. Returns None or a description of the first mismatch."""
        want = bytes(rgb) * (x1 - x0)
        for y in range(y0, y1):
            got = self.row(y, x0, x1)
            if got != want:
                for x in range(x0, x1):
                    if self.px(x, y) != tuple(rgb):
                        return f"({x},{y}) is {self.px(x, y)}, expected {tuple(rgb)}"
        return None


class Report:
    def __init__(self):
        self.items = []

    def check(self, name, ok, detail=""):
        self.items.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        return ok

    def rect(self, img, name, x0, y0, x1, y1, rgb):
        bad = img.rect_is(x0, y0, x1, y1, rgb)
        return self.check(name, bad is None, bad or f"[{x0},{x1})x[{y0},{y1}) all {tuple(rgb)}")


# ---------------------------------------------------------------- scene: kernel test pattern (T_GUI_FB)
def expected_pattern():
    """Bars/ramp/markers as documented in kernel64/gfx_fb.c gfx_fb_test_pattern, computed here independently."""
    bars = [(255, 255, 255), (255, 255, 0), (0, 255, 255), (0, 255, 0), (255, 0, 255), (255, 0, 0), (0, 0, 255),
            (128, 128, 128)]
    top = b"".join(bytes(bars[x * 8 // W]) for x in range(W))
    bottom = b"".join(bytes([x * 255 // (W - 1)] * 3) for x in range(W))
    rows = [bytearray(top) for _ in range(H // 2)] + [bytearray(bottom) for _ in range(H - H // 2)]
    for y in range(4):
        for k in range(4):
            rows[y][k * 3:k * 3 + 3] = bytes((255, 0, 0))
            rows[y][(W - 4 + k) * 3:(W - 3 + k) * 3] = bytes((0, 255, 0))
            rows[H - 4 + y][k * 3:k * 3 + 3] = bytes((0, 0, 255))
            rows[H - 4 + y][(W - 4 + k) * 3:(W - 3 + k) * 3] = bytes((255, 255, 0))
    return b"".join(bytes(r) for r in rows)


def verify_fb(img, rep):
    rep.check("fb: screendump is 1024x768", (img.w, img.h) == (W, H), f"{img.w}x{img.h}")
    if (img.w, img.h) != (W, H):
        return
    exp = expected_pattern()
    ok = img.data == exp
    detail = "all 786432 pixels identical to the host-computed pattern"
    if not ok:
        for i in range(0, len(exp), 3):
            if img.data[i:i + 3] != exp[i:i + 3]:
                p = i // 3
                detail = f"first mismatch at ({p % W},{p // W}): got {tuple(img.data[i:i + 3])} want {tuple(exp[i:i + 3])}"
                break
    rep.check("fb: kernel test pattern (8 bars, grey ramp, 4 corner markers) is pixel-exact on screen", ok, detail)
    rep.check("fb: corner colours (orientation and R/G/B byte order)",
              img.px(0, 0) == (255, 0, 0) and img.px(W - 1, 0) == (0, 255, 0) and img.px(0, H - 1) == (0, 0, 255) and
              img.px(W - 1, H - 1) == (255, 255, 0),
              f"{img.px(0, 0)} {img.px(W - 1, 0)} {img.px(0, H - 1)} {img.px(W - 1, H - 1)}")


# ---------------------------------------------------------------- the built-in font (the same public-domain data file the
# guest is built from; used only as the SPECIFICATION of what a glyph looks like, never to read anything back)
def load_font():
    text = (HERE.parent / "supervisor" / "src" / "font8x8_basic.h").read_text()
    rows = re.findall(r"\{\s*((?:0x[0-9A-Fa-f]{2},?\s*){8})\}", text)
    font = [[int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]{2}", r)] for r in rows]
    assert len(font) == 128, len(font)
    return font


FONT = load_font()


def glyph_on(ch, x, y):
    """pixel (x,y) of the 8x16 cell of ASCII `ch`: each 8x8 row doubled, bit 0 = leftmost pixel"""
    return (FONT[ord(ch) & 0x7f][y >> 1] >> x) & 1


def paint_text(canvas, x0, y0, text, color):
    """canvas: dict (x,y) -> rgb overrides in screen coordinates; draws `text` with foreground pixels only"""
    for i, ch in enumerate(text):
        for y in range(16):
            for x in range(8):
                if glyph_on(ch, x, y):
                    canvas[(x0 + 8 * i + x, y0 + y)] = color


# window chrome, written from the description in kernel64/gfx_wm.c and win64/include/shzgfx.h
FRAME, CAPTION = 4, 28                          # WS_OVERLAPPEDWINDOW: sizing frame and caption height
CLIENT_TOP = FRAME + CAPTION                    # client origin below the window's top edge
FACE = (0xEC, 0xEC, 0xEC)                       # dialog face and active chrome
CHROME = {True: (FACE, (0xB4, 0xB4, 0xB8), (0x1D, 0x1D, 0x1F)),          # active: face, border, title
          False: ((0xF6, 0xF6, 0xF6), (0xD2, 0xD2, 0xD6), (0x99, 0x99, 0x9E))}
LINE = (0xD4, 0xD4, 0xD8)
DOT_OFF = (0xD1, 0xD1, 0xD6)
DOTS = ((0xFF, 0x5F, 0x57), (0xFE, 0xBC, 0x2E), (0x28, 0xC8, 0x40))       # close, minimise, zoom
CORNER = 9


def mix(under, over, a16):
    return tuple((u * (16 - a16) + o * a16) >> 4 for u, o in zip(under, over))


def cover(px, py, cx, cy, r):
    """how many of the 4x4 samples of pixel (px,py) lie inside the circle (cx,cy,r); arithmetic in eighths"""
    return sum((px * 8 + 2 * i + 1 - cx * 8) ** 2 + (py * 8 + 2 * j + 1 - cy * 8) ** 2 <= (r * 8) ** 2
               for j in range(4) for i in range(4))


def check_outside_is_desktop(img, rep, name, windows):
    """every pixel outside all the given window rectangles [(l,t,r,b)] is the desktop colour"""
    bad = None
    dt = bytes(DESKTOP)
    for y in range(H):
        spans, x = [], 0
        for (l, t, r, b) in sorted(w for w in windows if w[1] <= y < w[3]):
            if l > x:
                spans.append((x, l))
            x = max(x, r)
        if x < W:
            spans.append((x, W))
        for (a, b2) in spans:
            if img.row(y, a, b2) != dt * (b2 - a):
                bad = f"row {y} x[{a},{b2}) is not desktop coloured"
                break
        if bad:
            break
    rep.check(f"{name}: everything outside the windows is the desktop colour", bad is None, bad or "")


def frame_checks(img, rep, name, l, t, r, b, active, title):
    """the flat overlapped window chrome drawn by the kernel compositor, over the bare desktop"""
    model = Screen()
    model.window(l, t, r, b, active, title, FACE)
    exp = model.data()

    def same(x0, y0, x1, y1):
        for y in range(y0, y1):
            want = exp[(y * W + x0) * 3:(y * W + x1) * 3]
            if img.row(y, x0, x1) != want:
                x = next(x for x in range(x0, x1) if img.px(x, y) != tuple(want[(x - x0) * 3:(x - x0) * 3 + 3]))
                return f"({x},{y}) is {img.px(x, y)}, want {tuple(want[(x - x0) * 3:(x - x0) * 3 + 3])}"
        return None
    wrong = same(l, t, r, t + CLIENT_TOP)
    rep.check(f"{name}: flat caption with three round buttons, rounded corners and the centred title", wrong is None, wrong or "")
    wrong = same(l, t + CLIENT_TOP, l + FRAME, b) or same(r - FRAME, t + CLIENT_TOP, r, b) or same(l, b - FRAME, r, b)
    rep.check(f"{name}: 4-pixel sizing frame with a 1-pixel border and rounded bottom corners", wrong is None, wrong or "")


def verify_window(img, rep):
    L, T, R, B = 100, 80, 500, 380
    cx, cy = L + FRAME, T + CLIENT_TOP
    check_outside_is_desktop(img, rep, "window", [(L, T, R, B)])
    frame_checks(img, rep, "window", L, T, R, B, True, "Shizuku Test")
    expect = {}
    for y in range(264):
        for x in range(392):
            expect[(x, y)] = (255, 255, 255)
    for y in range(20, 80):
        for x in range(20, 120):
            expect[(x, y)] = (255, 0, 0)
        for x in range(150, 250):
            expect[(x, y)] = (0, 0, 255)
    for x in range(20, 120):
        expect[(x, 200)] = (0, 160, 0)
    for y in range(200, 260):
        for x in range(300, 380):
            border = x < 302 or x >= 378 or y < 202 or y >= 258
            expect[(x, y)] = (64, 64, 64) if border else (200, 200, 200)
    text = {}
    paint_text(text, 20, 100, "Hello GUI", (0, 0, 0))
    expect.update(text)
    wrong = None
    for y in range(264):
        for x in range(392):
            if img.px(cx + x, cy + y) != expect[(x, y)]:
                wrong = f"client ({x},{y}) is {img.px(cx + x, cy + y)}, want {expect[(x, y)]}"
                break
        if wrong:
            break
    rep.check("window: the 392x264 client area matches the painted scene pixel for pixel (bg, 2 rects, line, text, pen+brush box)", wrong is None,
              wrong or "all 103,488 client pixels identical")


# ---------------------------------------------------------------- the pointer sprite (spec: win64/include/shzpointer.h)
def load_arrow():
    text = (HERE.parent / "win64" / "include" / "shzpointer.h").read_text()
    rows = re.findall(r'^\s*"([X. ]+)",\s*$', text, re.M)
    assert len(rows) == 19 and all(len(r) == 12 for r in rows), rows
    return rows


ARROW = load_arrow()


# ---------------------------------------------------------------- a small model of the screen for whole-screen comparisons
class Screen:
    def __init__(self):
        self.rows = [bytearray(bytes(DESKTOP) * W) for _ in range(H)]
        self.clip = (0, 0, W, H)

    def fill(self, l, t, r, b, rgb):
        cl, ct, cr, cb = self.clip
        l, t, r, b = max(l, 0, cl), max(t, 0, ct), min(r, W, cr), min(b, H, cb)
        if r <= l or b <= t:
            return
        span = bytes(rgb) * (r - l)
        for y in range(t, b):
            self.rows[y][l * 3:r * 3] = span

    def put(self, x, y, rgb):
        if self.clip[0] <= x < self.clip[2] and self.clip[1] <= y < self.clip[3] and 0 <= x < W and 0 <= y < H:
            self.rows[y][x * 3:x * 3 + 3] = bytes(rgb)

    def ring(self, l, t, r, b, tl, br):
        self.fill(l, t, r, t + 1, tl)
        self.fill(l, t, l + 1, b, tl)
        self.fill(l, b - 1, r, b, br)
        self.fill(r - 1, t, r, b, br)

    def get(self, x, y):
        return tuple(self.rows[y][x * 3:x * 3 + 3])

    def window(self, l, t, r, b, active, title, client_rgb):
        """A WS_OVERLAPPEDWINDOW (4-pixel sizing frame, 28-pixel caption) as documented in kernel64/gfx_wm.c draw_nc."""
        face, border, ink = CHROME[active]
        under = {}
        corners = ((l, t, l + CORNER, t + CORNER), (r - CORNER, t, r - CORNER, t + CORNER),
                   (l, b - CORNER, l + CORNER, b - CORNER), (r - CORNER, b - CORNER, r - CORNER, b - CORNER))
        for x0, y0, _, _ in corners:
            for y in range(y0, y0 + CORNER):
                for x in range(x0, x0 + CORNER):
                    under[(x, y)] = self.get(x, y)
        self.fill(l, t, r, b, face)
        self.ring(l, t, r, b, border, border)
        for x0, y0, ccx, ccy in corners:               # outside the curve the pixels below show through
            for y in range(y0, y0 + CORNER):
                for x in range(x0, x0 + CORNER):
                    out = cover(x, y, ccx, ccy, CORNER)
                    inside = cover(x, y, ccx, ccy, CORNER - 1)
                    self.put(x, y, mix(under[(x, y)], mix(border, face, inside * 16 // out), out) if out else under[(x, y)])
        cl, ct, cr = l + FRAME, t + FRAME, r - FRAME
        self.fill(cl, ct + CAPTION - 1, cr, ct + CAPTION, LINE)
        for n in range(3):
            self.dot(cl + 14 + 20 * n, ct + CAPTION // 2, DOTS[n] if active else DOT_OFF, n)
        tx = max((cl + cr - 8 * len(title)) // 2, cl + 70)     # centred, clear of the buttons
        canvas = {}
        paint_text(canvas, tx, ct + (CAPTION - 16) // 2, title, ink)
        for (x, y), c in canvas.items():
            if x < cr - 8:
                self.put(x, y, c)
        self.fill(cl, t + CLIENT_TOP, cr, b - FRAME, client_rgb)

    def dot(self, cx, cy, rgb, glyph):
        """a 12-pixel round caption button; the glyph (x, -, +) sits in its middle 6x6 pixels, darkened"""
        for y in range(cy - 6, cy + 6):
            for x in range(cx - 6, cx + 6):
                a, dx, dy = cover(x, y, cx, cy, 6), x - cx, y - cy
                c = rgb
                if -3 <= dx <= 2 and -3 <= dy <= 2 and ((glyph == 0 and (dx == dy or dx == -1 - dy)) or
                                                        (glyph == 1 and dy == 0) or (glyph == 2 and (dy == 0 or dx == 0))):
                    c = mix(rgb, (0, 0, 0), 9)
                if a:
                    self.put(x, y, mix(self.get(x, y), c, a))

    def pointer(self, x, y):
        """the arrow with its hot spot (0,0) at (x,y): 'X' black, '.' white, ' ' transparent"""
        for dy, row in enumerate(ARROW):
            for dx, ch in enumerate(row):
                if ch != " " and 0 <= x + dx < W and 0 <= y + dy < H:
                    self.rows[y + dy][(x + dx) * 3:(x + dx) * 3 + 3] = bytes((0, 0, 0) if ch == "X" else (255, 255, 255))

    def data(self):
        return b"".join(bytes(r) for r in self.rows)


def compare_screen(img, rep, name, scr):
    if (img.w, img.h) != (W, H):
        rep.check(f"{name}: screendump is 1024x768", False, f"{img.w}x{img.h}")
        return
    exp = scr.data()
    if img.data == exp:
        rep.check(name, True, "all 786432 pixels identical to the host-computed screen")
        return
    bad, first = 0, None
    for y in range(H):
        a, b = img.row(y, 0, W), exp[y * W * 3:(y + 1) * W * 3]
        if a != b:
            for x in range(W):
                if a[x * 3:x * 3 + 3] != b[x * 3:x * 3 + 3]:
                    bad += 1
                    if first is None:
                        first = f"first mismatch ({x},{y}) got {tuple(a[x * 3:x * 3 + 3])} want {tuple(b[x * 3:x * 3 + 3])}"
    rep.check(name, False, f"{bad} pixels differ; {first}")


RED, BLUE = (255, 0, 0), (0, 0, 255)


def verify_z1(img, rep):
    s = Screen()
    s.window(100, 100, 400, 300, False, "Window A", RED)
    s.window(220, 160, 520, 360, True, "Window B", BLUE)
    compare_screen(img, rep, "z1: B (blue, active) stacked above A (red, inactive): whole screen matches", s)


def verify_z2(img, rep):
    s = Screen()
    s.window(220, 160, 520, 360, False, "Window B", BLUE)
    s.window(100, 100, 400, 300, True, "Window A", RED)
    compare_screen(img, rep, "z2: after BringWindowToTop(A) A (red, active) is above B (blue, inactive): whole screen matches", s)


def verify_z3(img, rep):
    s = Screen()
    s.window(100, 100, 400, 300, True, "Window A", RED)
    compare_screen(img, rep, "z3: B hidden, only A on the desktop: whole screen matches", s)


def verify_z4(img, rep):
    s = Screen()
    s.window(300, 300, 600, 500, True, "Window A", RED)
    compare_screen(img, rep, "z4: A moved to (300,300), the vacated area is desktop again: whole screen matches", s)


def poly_fill_pixels(pts):
    """even-odd fill of an integer polygon: pixel (x,y) belongs to it when the pixel CENTRE (x+.5, y+.5) is inside; exact
    arithmetic; a horizontal edge never counts, an edge counts for the rows y in [min(y1,y2), max(y1,y2))"""
    from fractions import Fraction as Fr
    import math
    out = []
    ys = [p[1] for p in pts]
    for y in range(min(ys), max(ys)):
        xs = []
        for i in range(len(pts)):
            (x1, y1), (x2, y2) = pts[i], pts[(i + 1) % len(pts)]
            if y1 == y2 or not (min(y1, y2) <= y < max(y1, y2)):
                continue
            xs.append(x1 + Fr(2 * y + 1 - 2 * y1, 2) * Fr(x2 - x1, y2 - y1))
        xs.sort()
        for a, b in zip(xs[0::2], xs[1::2]):
            for x in range(math.ceil(a - Fr(1, 2)), math.ceil(b - Fr(1, 2))):
                out.append((x, y))
    return out


def verify_gdi(img, rep):
    OX, OY = 100, 100
    s = Screen()
    s.fill(OX, OY, OX + 500, OY + 360, (255, 255, 255))

    def P(x, y, c):
        s.put(OX + x, OY + y, c)

    def R(l, t, r, b, c):
        s.fill(OX + l, OY + t, OX + r, OY + b, c)
    for y in range(64):                                                      # A
        for x in range(256):
            P(10 + x, 10 + y, (x, 255 - x, 128))
    for y in range(32):                                                      # B
        for x in range(128):
            sx = x * 256 // 128
            P(10 + x, 90 + y, (sx, 255 - sx, 128))
    for y in range(32):                                                      # C
        for x in range(32):
            P(300 + x, 10 + y, (60 * (x * 4 // 32), 60 * (y * 4 // 32), 200))
    for v in range(8):                                                       # D
        for u in range(8):
            P(300 + u, 60 + v, (32 * u, 32 * v, 32 * (u ^ v)))
    R(10, 140, 10 + 6 * 16, 140 + 32, (255, 255, 192))                       # E: "Scale2", scale 2, opaque
    for i, ch in enumerate("Scale2"):
        for y in range(32):
            for x in range(16):
                if glyph_on(ch, x // 2, y // 2):
                    P(10 + 16 * i + x, 140 + y, (0, 0, 0))
    for i, ch in enumerate("Bold"):                                          # E: bold = the glyph OR'ed with itself shifted 1 px right
        for y in range(16):
            for x in range(8):
                if glyph_on(ch, x, y) or (x > 0 and glyph_on(ch, x - 1, y)):
                    P(10 + 8 * i + x, 180 + y, (0, 0, 0))
    R(200, 150, 300, 250, (200, 0, 0))                                       # F: the L-shaped clip
    R(200, 250, 400, 300, (200, 0, 0))

    def stripe(yy):
        return (0, 0, 255) if ((yy - 240) // 10) % 2 == 0 else (255, 255, 0)
    for y in range(230, 300):                                                # G: stripes scrolled up by 10, bottom 10 rows untouched
        R(10, y, 110, y + 1, stripe(y + 10 if y < 290 else y))
    R(10, 320, 110, 321, (0, 255, 255))                                      # H
    P(10, 330, (0, 255, 255))
    P(110, 330, (0, 255, 255))
    for (x, y) in poly_fill_pixels([(420, 20), (485, 20), (452, 73)]):       # I
        P(x, y, (255, 128, 0))
    R(450, 300, 470, 320, (255, 0, 255))                                     # K
    s.fill(5, 5, 25, 25, (128, 255, 0))                                      # L (on the desktop)
    # J: the ellipse is checked by its properties below; make the expected screen equal to the real one inside its box
    el, et, er, eb = OX + 420, OY + 100, OX + 480, OY + 160
    for y in range(et, eb):
        s.rows[y][el * 3:er * 3] = img.row(y, el, er)
    compare_screen(img, rep, "gdi: whole screen (BitBlt/StretchBlt/StretchDIBits/SetDIBitsToDevice/scaled+bold text/clip region/scroll/XOR "
                             "line/polygon/GetDC boxes/desktop DC) matches the host model outside the ellipse box", s)
    fillc, inside = (0, 200, 255), 0
    rows = []
    for y in range(et, eb):
        row = [img.px(x, y) == fillc for x in range(el, er)]
        rows.append(row)
        inside += sum(row)
    sym_x = all(r == r[::-1] for r in rows)
    sym_y = rows == rows[::-1]
    area = 3.14159265 * 30 * 30
    rep.check("gdi: ellipse is mirror symmetric, centre filled, corners untouched, area within 2% of pi*a*b",
              sym_x and sym_y and rows[30][30] and not rows[0][0] and not rows[59][59] and abs(inside - area) < 0.02 * area,
              f"sym_x={sym_x} sym_y={sym_y} pixels={inside} ideal={area:.0f}")


def child_window(s, ox, oy, rect, kind, color, boxes):
    """a child of the parent at screen client origin (ox,oy), clipped to the parent's client area; kind: 'border' (WS_BORDER),
    'edge' (WS_EX_CLIENTEDGE) or 'plain'. Non-client drawing as documented in kernel64/gfx_wm.c draw_nc."""
    l, t, r, b = rect
    L, T, R, B = ox + l, oy + t, ox + r, oy + b
    s.fill(L, T, R, B, FACE)
    if kind == "border":
        s.ring(L, T, R, B, CHROME[True][1], CHROME[True][1])
        inset = 1
    elif kind == "edge":
        s.ring(L + 1, T + 1, R - 1, B - 1, LINE, LINE)
        inset = 2
    else:
        inset = 0
    s.fill(L + inset, T + inset, R - inset, B - inset, color)
    for (x0, y0, x1, y1) in boxes:
        s.fill(L + inset + x0, T + inset + y0, L + inset + x1, T + inset + y1, (255, 255, 255))


def child_scene(order):
    """order: list of (name, rect in parent client coordinates), bottom to top"""
    s = Screen()
    s.window(100, 100, 500, 400, True, "Parent", FACE)
    ox, oy = 104, 132
    s.clip = (ox, oy, ox + 392, oy + 264)
    spec = {"C1": ("border", (255, 0, 0), [(5, 5, 15, 15)]), "C2": ("edge", (0, 0, 255), [(5, 5, 15, 15)]),
            "C3": ("plain", (0, 160, 0), [(5, 5, 15, 15), (80, 80, 95, 95)])}
    for name, rect in order:
        kind, color, boxes = spec[name]
        child_window(s, ox, oy, rect, kind, color, boxes)
    return s


C1R, C2R, C3R = (20, 20, 170, 120), (100, 60, 250, 160), (330, 200, 430, 300)


def verify_c1(img, rep):
    compare_screen(img, rep, "c1: parent with C1 (bordered), C2 (client edge) above it and C3 clipped by the parent: whole screen matches",
                   child_scene([("C1", C1R), ("C2", C2R), ("C3", C3R)]))


def verify_c2(img, rep):
    compare_screen(img, rep, "c2: BringWindowToTop(C1) puts C1 above C2: whole screen matches",
                   child_scene([("C2", C2R), ("C3", C3R), ("C1", C1R)]))


def verify_c3(img, rep):
    compare_screen(img, rep, "c3: C2 hidden, C3 moved so its second box is half clipped: whole screen matches",
                   child_scene([("C3", (300, 150, 400, 250)), ("C1", C1R)]))


def verify_c4(img, rep):
    compare_screen(img, rep, "c4: C1 grown to 200x140, the old content kept and the new strips erased: whole screen matches",
                   child_scene([("C3", (300, 150, 400, 250)), ("C1", (20, 20, 220, 160))]))


def verify_orphan1(img, rep):
    s = Screen()
    s.window(560, 380, 800, 540, True, "Orphan", (0, 128, 0))
    compare_screen(img, rep, "orphan1: the window of another process is composited (whole screen matches)", s)


def verify_mode_800(img, rep):
    """T_DISP_MODES at 800x600: the panel is that size; the red popup at the top left, white maximised window below."""
    rep.check("mode-800: the panel is 800x600", (img.w, img.h) == (800, 600), f"{img.w}x{img.h}")
    if (img.w, img.h) == (800, 600):
        got = [img.px(20, 20), img.px(99, 49), img.px(700, 100)]
        rep.check("mode-800: red popup 100x50 at the top left over the white window",
                  got == [(255, 0, 0), (255, 0, 0), (255, 255, 255)], f"{got}")


def verify_mode_rot90(img, rep):
    """T_DISP_MODES, 768x1024 turned a quarter turn clockwise on the 1024x768 panel: the desktop's top-left popup
    (x 0..99, y 0..49) is at panel x 974..1023, y 0..99."""
    rep.check("mode-rot90: the panel stays 1024x768", (img.w, img.h) == (W, H), f"{img.w}x{img.h}")
    if (img.w, img.h) == (W, H):
        got = [img.px(1000, 20), img.px(975, 99), img.px(1023, 0), img.px(973, 20), img.px(1000, 100), img.px(20, 20)]
        red = (255, 0, 0)
        rep.check("mode-rot90: the popup is at the panel's top right, turned", got[:3] == [red] * 3 and red not in got[3:],
                  f"{got}")


def verify_mode_inv90(img, rep):
    """The same turned desktop with inverted colours: the red popup shows cyan, the white window black."""
    rep.check("mode-inv90: the panel stays 1024x768", (img.w, img.h) == (W, H), f"{img.w}x{img.h}")
    if (img.w, img.h) == (W, H):
        got = [img.px(1000, 20), img.px(975, 99), img.px(500, 400), img.px(20, 700)]
        rep.check("mode-inv90: filtered first, then turned", got == [(0, 255, 255)] * 2 + [(0, 0, 0)] * 2, f"{got}")


def verify_orphan2(img, rep):
    compare_screen(img, rep, "orphan2: after its process died the kernel removed the window: bare desktop (whole screen matches)", Screen())


def verify_status(img, rep):
    """T_GUI_STATUS: the frame of its full-screen window; its content (one row per loaded DLL) is checked through the
    STATUS-DLL serial lines against the DLLs this build produced, the screendump is kept as the visible record."""
    L, T, R, B = 8, 8, 1016, 760
    check_outside_is_desktop(img, rep, "status", [(L, T, R, B)])
    frame_checks(img, rep, "status", L, T, R, B, True, "Shizuku Win64 runtime status")


def gpu2d_screen(patched):
    """T_GPU_2D.EXE: window (300,200)-(700,500), white client, blue [20,120)x[20,80), after the update a yellow
    [40,72)x[40,56) (client coordinates; client origin = window + (4, 32))"""
    s = Screen()
    s.window(300, 200, 700, 500, True, "GPU 2D", (255, 255, 255))
    ox, oy = 304, 232
    s.fill(ox + 20, oy + 20, ox + 120, oy + 80, BLUE)
    if patched:
        s.fill(ox + 40, oy + 40, ox + 72, oy + 56, (255, 255, 0))
    return s


def verify_gpu2d_a(img, rep):
    compare_screen(img, rep, "gpu2d-a: GPU 2D window (white client, blue rectangle): whole screen matches", gpu2d_screen(False))


def verify_gpu2d_b(img, rep):
    compare_screen(img, rep, "gpu2d-b: after the 32x16 invalidation only that rectangle turned yellow: whole screen matches",
                   gpu2d_screen(True))


def input_scene(ptr):
    s = Screen()
    s.window(200, 150, 600, 450, True, "Input Test", (255, 255, 255))
    if ptr:
        s.pointer(*ptr)
    return s


def verify_input_ptr(img, rep):
    compare_screen(img, rep, "input-ptr: the arrow pointer (class cursor) drawn at (404,323) over the window: whole screen matches",
                   input_scene((404, 323)))


def verify_input_noptr(img, rep):
    compare_screen(img, rep, "input-noptr: ShowCursor(FALSE) hides the pointer over the thread's window: whole screen matches",
                   input_scene(None))


def verify_input_hwptr(img, rep):
    compare_screen(img, rep, "input-hwptr: after the PS/2 mouse moved (+40,+30) the pointer is drawn at (444,353): whole screen matches",
                   input_scene((444, 353)))


INPUT_SCENES = {"input-ptr", "input-noptr", "input-hwptr"}


def verify_sys_layer(img, rep):
    """T_GUI_SYS: four popups over the desktop. The blend formulas are the ones kernel64/gfx_wm.c documents (integer
    arithmetic, per channel): UpdateLayeredWindow premultiplied src s with alpha a (constant alpha 255): s + d*(255-a)//255;
    SetLayeredWindowAttributes(LWA_ALPHA a): (p*a + d*(255-a))//255; LWA_COLORKEY: pixels equal to the key show d."""
    s = Screen()

    def ulw(src, a, d):
        return tuple(min(255, sc + dc * (255 - a) // 255) for sc, dc in zip(src, d))

    def const_alpha(p, a, d):
        return tuple((pc * a + dc * (255 - a)) // 255 for pc, dc in zip(p, d))
    s.fill(100, 100, 200, 240, ulw((255, 0, 0), 255, DESKTOP))            # opaque premultiplied red
    s.fill(200, 100, 300, 240, ulw((0, 0, 128), 128, DESKTOP))            # blue at alpha 128, premultiplied
    s.fill(400, 100, 600, 250, const_alpha((255, 255, 255), 128, DESKTOP))  # white window at LWA_ALPHA 128
    s.fill(400, 300, 600, 450, (0, 160, 0))                               # green window, magenta square keyed out
    s.fill(450, 350, 550, 400, DESKTOP)
    s.fill(100, 300, 300, 350, (255, 0, 0))                               # red window shaped by an L-shaped region
    s.fill(100, 350, 150, 450, (255, 0, 0))
    compare_screen(img, rep, "sys-layer: per-pixel alpha, constant alpha, colour key and a window region composed over the desktop: "
                             "whole screen matches", s)

# US layout, scan code set 1 (what the i8042 delivers with translation on): qcode -> (virtual key, scan, extended, char, shifted char)
US_KEYS = {"shift": (0x10, 0x2A, 0, None, None), "h": (0x48, 0x23, 0, "h", "H"), "i": (0x49, 0x17, 0, "i", "I"),
           "right": (0x27, 0x4D, 1, None, None), "ret": (0x0D, 0x1C, 0, "\r", "\r")}
HOST_KEYS = [["shift", "h"], ["i"], ["right"], ["ret"]]


def expected_key_echo():
    """the WM_KEYDOWN / WM_CHAR / WM_KEYUP lines T_GUI_INPUT must print for HOST_KEYS, computed from US_KEYS"""
    out = []
    for combo in HOST_KEYS:
        shift = "shift" in combo
        for k in combo:                                                     # pressed in order ...
            vk, sc, ext, ch, sch = US_KEYS[k]
            lp = 1 | sc << 16 | ext << 24
            out.append(f"KEYDOWN wp={vk:x} lp={lp:08x}")
            c = sch if shift else ch
            if c is not None:
                out.append(f"CHAR wp={ord(c):x} lp={lp:08x}")
        for k in reversed(combo):                                           # ... released in reverse order (QMP send-key)
            vk, sc, ext, _, _ = US_KEYS[k]
            out.append(f"KEYUP wp={vk:x} lp={(1 | sc << 16 | ext << 24 | 3 << 30):08x}")
    return out


def verify_input_echo(serial, rep):
    lines = re.findall(r"\[win64 T_GUI_INPUT\S* pid \d+\] (INPUT(?:-WAIT)?: .*)", serial)
    if not lines:
        return
    phases, cur = {}, None
    for ln in lines:
        if ln.startswith("INPUT-WAIT: "):
            cur = ln.split()[1]
            phases[cur] = []
        elif cur:
            phases[cur].append(ln[len("INPUT: "):].strip())
    got = phases.get("keys", [])
    want = expected_key_echo()
    rep.check("input: PS/2 keyboard messages echoed by the guest equal the host's own US-layout expectation",
              got == want, f"got {got[:16]} want {want}")
    mv = phases.get("mouse", [])
    cl = 444 - 204 | (353 - 182) << 16
    downs = [x for x in mv if x.startswith("LDOWN")]
    ups = [x for x in mv if x.startswith("LUP")]
    moves = [x for x in mv if x.startswith("MOVE")]
    rep.check("input: PS/2 mouse: moves then LDOWN/LUP at client (240,171) = pointer (404,323) + (40,30) - client origin (204,182)",
              bool(moves) and moves[-1] == f"MOVE wp=0 lp={cl:08x}" and downs == [f"LDOWN wp=1 lp={cl:08x}"] and ups == [f"LUP wp=0 lp={cl:08x}"] and
              mv.index(downs[0]) > mv.index(moves[-1]), f"{mv}")
    wh = phases.get("wheel", [])
    scr = 444 | 353 << 16
    rep.check("input: PS/2 wheel: WM_MOUSEWHEEL +120 then -120 with screen coordinates",
              wh == [f"WHEEL wp=780000 lp={scr:08x}", f"WHEEL wp=ff880000 lp={scr:08x}"], f"{wh}")


def drive_input(q, what):
    """act on an INPUT-WAIT marker: type or move/click/scroll through QEMU's PS/2 devices"""
    if what == "keys":
        for combo in HOST_KEYS:
            q.call("send-key", {"keys": [{"type": "qcode", "data": k} for k in combo]})
            time.sleep(0.4)
    elif what == "mouse":
        q.call("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": 40}},
                                               {"type": "rel", "data": {"axis": "y", "value": 30}}]})
        time.sleep(0.3)
        for down in (True, False):
            q.call("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": "left"}}]})
            time.sleep(0.2)
    elif what == "wheel":
        for b in ("wheel-up", "wheel-down"):
            for down in (True, False):
                q.call("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": b}}]})
                time.sleep(0.2)


SCENES = {"gpu2d-a": verify_gpu2d_a, "gpu2d-b": verify_gpu2d_b, "status": verify_status, "sys-layer": verify_sys_layer, "input-ptr": verify_input_ptr, "input-noptr": verify_input_noptr, "input-hwptr": verify_input_hwptr,
          "fb": verify_fb, "window": verify_window, "z1": verify_z1, "z2": verify_z2, "z3": verify_z3, "z4": verify_z4,
          "mode-800": verify_mode_800, "mode-rot90": verify_mode_rot90,
          "mode-inv90": verify_mode_inv90,
          "orphan1": verify_orphan1, "orphan2": verify_orphan2, "gdi": verify_gdi,
          "c1": verify_c1, "c2": verify_c2, "c3": verify_c3, "c4": verify_c4}


# ---------------------------------------------------------------- GPU checks (T_GPU_2D.EXE / T_GPU_3D.EXE output + QEMU trace)
# QEMU trace-event formats (hw/display/trace-events): the device's own record of what it executed.
TRACE_XFER = re.compile(r"virtio_gpu_cmd_res_xfer_toh_2d res 0x([0-9a-f]+)")
TRACE_FLUSH = re.compile(r"virtio_gpu_cmd_res_flush res 0x([0-9a-f]+), w (\d+), h (\d+), x (\d+), y (\d+)")
TRACE_CURSOR = re.compile(r"virtio_gpu_update_cursor scanout (\d+), x (\d+), y (\d+), (\w+), res 0x([0-9a-f]+)")
FB_RES = 1                                                  # kernel64/gfx_virtio.c VG_FB_RES


def trace_summary(trace):
    counts = {}
    for m in re.finditer(r"(virtio_gpu_\w+)", trace):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


def gpu_line(serial, tag):
    m = re.search(rf"\] {tag}: (.*)$", serial, re.M)
    return dict(re.findall(r"(\w+)=(\S+)", m.group(1))) if m else None


def verify_gpu(rep, display, serial, trace, trace_at):
    info, delta, cur = gpu_line(serial, "GPU-INFO"), gpu_line(serial, "GPU-2D-DELTA"), gpu_line(serial, "GPU-CURSOR")
    if not rep.check("T_GPU_2D reported backend, update counters and cursor results", bool(info and delta and cur),
                     f"info={info} delta={delta} cursor={cur}"):
        return
    virtio = display != "vga"
    rep.check(f"display backend is {'virtio-gpu' if virtio else 'Bochs VBE'}", info["backend"] == ("2" if virtio else "1"),
              f"backend={info['backend']} features={info['features']}")
    d = {k: int(v) for k, v in delta.items()}
    rep.check("the 32x16 (512 px) invalidation reached the display as <= 2 rectangles, 512..1024 px (full frame = 786432)",
              1 <= d["presents"] <= 2 and 512 <= d["pixels"] <= 1024, str(d))
    g3 = re.search(r"\] GPU-3D: (unavailable|triangle verified)", serial)
    v2 = re.findall(r"\] GPU-V2: (.*)$", serial, re.M)
    if display in VIRGL_DISPLAYS:
        rep.check("T_GPU_V2: shared resources, asynchronous submission, fences, isolation", "verified" in v2, "; ".join(v2))
        rep.check("T_GPU_V2: a hung GPU is reset and rendering works again", "recovered after a hang" in v2, "; ".join(v2))
        rep.check("T_GPU_3D rendered the triangle on the host GPU and read it back pixel-exact", bool(g3 and g3.group(1) == "triangle verified"),
                  g3.group(0)[2:] if g3 else "no GPU-3D line")
    else:
        rep.check("T_GPU_V2: without VIRGL every v2 call is refused", any(x.startswith("unavailable") for x in v2),
                  "; ".join(v2) or "no GPU-V2 line")
        rep.check("T_GPU_3D: without VIRGL every 3D call is refused (STATUS_NOT_SUPPORTED)", bool(g3 and g3.group(1) == "unavailable"),
                  g3.group(0)[2:] if g3 else "no GPU-3D line")
    if not virtio:
        rep.check("BGA: no virtio-gpu commands were counted", d["transfers"] == 0 and d["flushes"] == 0, str(d))
        rep.check("BGA: cursor calls refused with STATUS_NOT_SUPPORTED", all(cur[k] == "c00000bb" for k in ("shape", "move", "hide")), str(cur))
        return
    feats = int(info["features"], 16)
    rep.check("virtio-gpu: 2D, cursor and EDID; display info and EDID preferred mode = the 1024x768 given to QEMU",
              feats & 7 == 7 and info["host"] == "1024x768" and info["pref"] == "1024x768" and info["vendor"] != "-",
              f"features={info['features']} host={info['host']} edid={info['edid']} vendor={info['vendor']} pref={info['pref']}")
    rep.check("virtio-gpu: guest sent one TRANSFER_TO_HOST_2D (4 bytes/px) + one RESOURCE_FLUSH per rectangle",
              d["transfers"] == d["presents"] == d["flushes"] and d["bytes"] == 4 * d["pixels"], str(d))
    a, b = trace_at.get("gpu2d-a"), trace_at.get("gpu2d-b")
    if not rep.check("QEMU trace captured at the gpu2d-a and gpu2d-b markers", a is not None and b is not None and b >= a,
                     f"offsets {a}..{b} of {len(trace)} bytes"):
        return
    seg = trace[a:b]
    xf = [r for r in TRACE_XFER.findall(seg) if int(r, 16) == FB_RES]
    fl = [(int(w), int(h), int(x), int(y)) for r, w, h, x, y in TRACE_FLUSH.findall(seg) if int(r, 16) == FB_RES]
    rep.check("QEMU executed exactly the TRANSFER_TO_HOST_2D/RESOURCE_FLUSH the guest counted for the small update, and "
              "flushed only small rectangles", len(xf) == d["transfers"] and len(fl) == d["flushes"] and
              all(w * h <= 1024 for w, h, _, _ in fl),
              f"trace: {len(xf)} transfer(s), flushes {fl}; guest: {d['transfers']} transfer(s)")
    total_xf = len([r for r in TRACE_XFER.findall(trace) if int(r, 16) == FB_RES])
    full = len([1 for r, w, h, x, y in TRACE_FLUSH.findall(trace) if int(r, 16) == FB_RES and (int(w), int(h)) == (W, H)])
    rep.check("whole run: the desktop resource was updated by rectangles (full-frame flushes are rare)",
              total_xf > 0 and full <= max(3, total_xf // 10), f"{total_xf} transfers, {full} of them full-frame")
    rep.check("virtio-gpu: cursor define, move and hide returned STATUS_SUCCESS", all(cur[k] == "00000000" for k in ("shape", "move", "hide")),
              str(cur))
    cursor = [(int(s), int(x), int(y), t, int(r, 16)) for s, x, y, t, r in TRACE_CURSOR.findall(trace[b:])]
    want = [(0, 700, 300, "update", 2), (0, 720, 310, "move", 2), (0, 0, 0, "update", 0)]
    got = [(s, x, y, t, r) for s, x, y, t, r in cursor]
    ok = len(got) >= 3 and got[0] == want[0] and got[1][:4] == want[1][:4] and got[2][3:] == want[2][3:]
    rep.check("QEMU received the cursor plane commands: define at (700,300) with resource 2, move to (720,310), hide (resource 0)",
              ok, f"trace: {got[:4]}")


# ---------------------------------------------------------------- harness
def save_png(ppm):
    try:
        from PIL import Image as PILImage
    except ImportError:
        return
    PILImage.open(ppm).save(ppm.with_suffix(".png"))



def parse_serial(serial):
    exit_code = None
    m = re.search(r"^SHZ-EXIT:([0-9a-f]+)$", serial, re.M)
    if m:
        exit_code = int(m.group(1), 16)
    return exit_code


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qemu", default=qemu.DEFAULT_QEMU)
    ap.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--memory", default="256")
    ap.add_argument("--out", default=str(BUILD / "kernel64s" / "gui-run"))
    ap.add_argument("--keep-shots", action="store_true", help="keep the screendump of every scene (PPM)")
    ap.add_argument("--png", action="store_true", help="also write every screendump as PNG next to result.json (needs Pillow)")
    ap.add_argument("--display", choices=tuple(DISPLAYS), default="vga",
                    help="vga: Bochs VBE (-vga std); virtio: paravirtual virtio-gpu 2D (-device virtio-vga); virtio-gl: "
                         "virtio-gpu with virgl 3D (-device virtio-vga-gl -display egl-headless; needs a DRM render node); "
                         "virtio-gl-x11: the same under an X server with -display sdl,gl=on, without pixel checks")
    ap.add_argument("--pnp", action="store_true",
                    help="also attach QEMU's Intel e1000 NIC and carry the ReactOS e1000 driver package, ndis.sys and "
                         "T_DRV_PNP.EXE in the initrd (as tests/run_k64_pnp.py composes it), so the real driver is installed "
                         "and loaded through SHZPNP.EXE before T_GUI_STATUS draws the PCI table (needs the built corpus)")
    ap.add_argument("--usb", action="store_true",
                    help="no i8042: the same key, mouse and wheel input arrives through a USB keyboard and mouse behind a USB hub "
                         "on an xHCI controller (the kernel's USB HID host)")
    args = ap.parse_args()
    stub, kernel, initrd = K64S / "boot.elf", K64S / "KERNEL64S.BIN", WIN64 / "WIN64.IMG"
    for f in (stub, kernel, initrd):
        if not f.exists():
            raise SystemExit(f"missing {f}: run shizukudos/kbuild.py and shizukudos/win64/build.py first")
    accel = ("kvm" if Path("/dev/kvm").exists() else "tcg") if args.accel == "auto" else args.accel
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    pnp_devices = []
    if args.pnp:
        import run_k64_pnp
        blocked = run_k64_pnp.corpus_missing()
        if blocked:
            raise SystemExit("--pnp: the driver corpus is not built here (" + ", ".join(blocked) + "); run " + run_k64_pnp.NEEDED)
        initrd, _ = run_k64_pnp.compose_initrd(out, keep_tests=True)
        pnp_devices = run_k64_pnp.QEMU_E1000
    serial_path = out / "serial.log"
    serial_path.unlink(missing_ok=True)
    sockdir = Path(tempfile.mkdtemp(prefix="shzgui"))     # AF_UNIX paths are limited to ~100 bytes: keep the socket somewhere short
    sock = sockdir / "qmp.sock"
    trace_path = out / "qemu-trace.log"
    trace_path.unlink(missing_ok=True)
    if args.usb:
        pnp_devices = pnp_devices + USB_INPUT
    cmd = [args.qemu, "-machine", "pc,i8042=off" if args.usb else "pc", "-accel", accel, "-cpu", "max", "-m", args.memory, "-nodefaults",
           *DISPLAYS[args.display], *pnp_devices, "-kernel", str(stub), "-initrd", f"{kernel},{initrd}", "-serial", f"file:{serial_path}",
           "-qmp", f"unix:{sock},server=on,wait=off", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-no-reboot"]
    if args.display in VIRGL_DISPLAYS:
        cmd += ["-append", "shz.gpu.hangtest"]
    if args.display != "vga":                             # host-side record of every virtio-gpu command QEMU processed
        cmd += ["-trace", "enable=virtio_gpu_*", "-D", str(trace_path)]
    rep = Report()
    started = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    seen, timed_out, parked, driven, trace_at = set(), False, None, [], {}
    try:
        q = qemu.QMP(sock, timeout=15)
        consumed = 0
        while True:
            if proc.poll() is not None:
                break
            if time.time() - started > args.timeout:
                timed_out = True
                break
            text = serial_path.read_text(errors="replace") if serial_path.exists() else ""
            hit = None
            for m in re.finditer(r"(GUI-READY|INPUT-WAIT|INPUT-PARKED): (\S+)[^\n]*\n", text):     # complete lines only
                if m.end() > consumed:
                    hit = m
                    break
            if not hit:
                time.sleep(0.02)
                continue
            consumed = hit.end()
            if hit.group(1) == "INPUT-WAIT":
                drive_input(q, hit.group(2))
                driven.append(hit.group(2))
                continue
            if hit.group(1) == "INPUT-PARKED":
                parked = tuple(int(v) for v in re.findall(r"\d+", hit.group(0).split(":", 1)[1])[:2])
                continue
            scene = hit.group(2)
            if args.display == "virtio-gl-x11":          # no screendump of a GL scanout
                trace_at[scene] = trace_path.stat().st_size if trace_path.exists() else 0
                seen.add(scene)
                continue
            shot = out / f"shot-{scene}.ppm"
            shot.unlink(missing_ok=True)
            q.call("stop")                              # freeze the guest: the scene cannot change while we look
            try:
                q.call("screendump", {"filename": str(shot)})
                trace_at[scene] = trace_path.stat().st_size if trace_path.exists() else 0
            finally:
                q.call("cont")
            seen.add(scene)
            try:
                img = Image(shot)
            except (ValueError, OSError) as e:
                rep.check(f"{scene}: screendump readable", False, str(e))
                continue
            if parked and scene not in INPUT_SCENES:
                # the pointer stays where T_GUI_INPUT parked it; only its hot-spot pixel (black) is on screen there
                px, py = parked
                rep.check(f"{scene}: the parked pointer's hot-spot pixel ({px},{py}) is black", img.px(px, py) == (0, 0, 0), f"{img.px(px, py)}")
                d = bytearray(img.data)
                o = (py * img.w + px) * 3
                d[o:o + 3] = bytes(DESKTOP)
                img.data = bytes(d)
            fn = SCENES.get(scene)
            if fn is None:
                rep.check(f"{scene}: known scene", False, "no host-side expectation for this scene")
            else:
                fn(img, rep)
            if args.png:
                save_png(shot)
            if not args.keep_shots:
                shot.unlink(missing_ok=True)
    except (RuntimeError, OSError, ValueError) as e:
        rep.check("QMP session", False, str(e))
    finally:
        try:
            proc.wait(timeout=30 if not timed_out else 1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    shutil.rmtree(sockdir, ignore_errors=True)
    qemu_out = (proc.stdout.read() if proc.stdout else b"").decode(errors="replace")
    serial = serial_path.read_text(errors="replace") if serial_path.exists() else ""
    exit_code = parse_serial(serial)
    if args.display in VIRGL_DISPLAYS and proc.returncode not in (0, None) and not seen and not serial.strip():
        # QEMU refused the GL display before the guest ran: an environment limit, not a result of the code under test
        record = {"profile": "kernel64-standalone + virtio-vga-gl (virgl)", "display": args.display, "accel": accel,
                  "status": "BLOCKED", "reason": qemu_out.strip()[-800:], "command": cmd, "utc": shzlib.utc_now(),
                  "git": shzlib.git_state(),
                  "needed": "QEMU with virglrenderer and a GL-capable display backend: -display egl-headless (or gtk/sdl/dbus "
                            "with gl=on) needs a DRM render node /dev/dri/renderD* (a host GPU, or vgem/virtio-gpu in the host)"}
        shzlib.write_json(out / "result.json", record)
        print("BLOCKED: QEMU could not start the virgl (3D) device on this host:")
        print("  " + qemu_out.strip().replace("\n", "\n  "))
        print("  needed: " + record["needed"])
        return 2
    trace = trace_path.read_text(errors="replace") if trace_path.exists() else ""
    if timed_out:
        rep.check("run finished before the timeout", False, f"{args.timeout}s, accel={accel}")
    rep.check("Kernel64 finished all self-tests and exited 0", exit_code == 0 and "K64 test FAIL" not in serial,
              f"exit={exit_code}")
    apps = re.findall(r"K64 win64 app: (T_G(?:UI|PU)_\S+\.EXE) exit=(-?\d+) faulted=(\d)", serial)
    for name, code, faulted in apps:
        rep.check(f"{name} exits 0 without a fault", code == "0" and faulted == "0", f"exit={code} faulted={faulted}")
    rep.check("at least one GUI test program ran", len(apps) > 0, f"{len(apps)} program(s)")
    fails = re.findall(r"\] (FAIL: .*)", serial)
    rep.check("no GUI program printed FAIL:", not fails, "; ".join(fails[:5]))
    # kernel self-tests that report by line only (e.g. "K64 subsys64 FAIL: ...") do not change the exit code
    kfails = re.findall(r"^(K64 (?:\S+ )?FAIL:? .*)$", serial, re.M)
    rep.check("no kernel self-test printed a FAIL line", not kfails, "; ".join(kfails[:5]))
    # only the display programs must not skip (T_NET_* legitimately skip here: this profile has no NIC)
    skips = re.findall(r"\[win64 (T_G(?:UI|PU)_\S+) pid \d+\] (SKIP: .*)", serial)
    rep.check("no GUI/GPU program skipped (the display is present)", not skips, "; ".join(f"{a}: {b}" for a, b in skips[:5]))
    loaded = {m.group(1).lower(): m.group(2) == "1" and m.group(3) == "1"
              for m in re.finditer(r"STATUS-DLL: (\S+) loaded=(\d) exports=\d+ resolved=(\d)", serial)}
    built = json.loads((WIN64 / "build-result.json").read_text())["archive"]["files"]
    for dll in sorted(f.rsplit("\\", 1)[-1].lower() for f in built
                      if f.upper().startswith("\\SHZ\\SYS64\\") and f.upper().endswith(".DLL")):
        rep.check(f"status: {dll} was loaded in the guest and its first export resolved", loaded.get(dll, False),
                  "reported" if dll in loaded else "not reported by T_GUI_STATUS")
    # the display device is listed with the kernel driver bound to it (kernel64 pci_claim)
    want_dev, want_drv = ("1234:1111", "gfx_fb") if args.display == "vga" else ("1af4:1050", "gfx_virtio")
    pci = re.findall(rf"STATUS-PCI: \S+ {want_dev} class 03\S* irq \d+ driver=(.*)", serial)
    rep.check(f"status: the display (PCI {want_dev}) is listed as bound to the {want_drv} kernel driver",
              any(d.startswith(want_drv) for d in pci), "; ".join(pci) or "not listed")
    if args.pnp:
        # the real driver package: T_DRV_PNP.EXE installed and loaded the ReactOS e1000 miniport (through SHZPNP.EXE) before
        # T_GUI_STATUS ran, so the PCI table on screen lists the e1000 function as driven by the hosted .sys
        rep.check("pnp: T_DRV_PNP.EXE installed and loaded the e1000 package (t_drv_pnp: PASS)", "t_drv_pnp: PASS" in serial,
                  "; ".join(re.findall(r"T_DRV_PNP\.EXE pid \d+\] (FAIL: .*)", serial)[:3]))
        e1000 = re.findall(r"STATUS-PCI: \S+ 8086:100e class 02\S* irq \d+ driver=(.*)", serial)
        rep.check("status: the e1000 (PCI 8086:100e) is listed as bound to the hosted driver ntdrv:e1000",
                  any(d.strip() == "ntdrv:e1000" for d in e1000), "; ".join(e1000) or "not listed")
    verify_gpu(rep, args.display, serial, trace, trace_at)
    for scene in sorted(SCENES):
        rep.check(f"scene {scene} was shown (pixels NOT checked)" if args.display == "virtio-gl-x11" else
                  f"scene {scene} was shown and verified", scene in seen)
    rep.check("the input program asked for keyboard, mouse and wheel input and got it", driven == ["keys", "mouse", "wheel"], f"{driven}")
    verify_input_echo(serial, rep)
    status = "PASS" if all(x["status"] == "PASS" for x in rep.items) else "FAIL"
    record = {"profile": f"kernel64-standalone + {DISPLAYS[args.display][-3] if args.display != 'vga' else 'bochs vga'} "
                         "(no Supervisor, no VMX)" + (" + e1000 driver package (--pnp)" if args.pnp else ""),
              "display": args.display, "accel": accel, "status": status, "pnp": args.pnp,
              "checks": rep.items, "seconds": round(time.time() - started, 1), "command": cmd, "qemu_output": qemu_out[-1500:],
              "serial_tail": serial[-4000:], "trace_summary": trace_summary(trace), "utc": shzlib.utc_now(),
              "git": shzlib.git_state()}
    shzlib.write_json(out / "result.json", record)
    for x in rep.items:
        print(f"  [{x['status']}] {x['check']}  {x['detail']}")
    print(status)
    if status != "PASS":
        print("---- serial tail ----\n" + serial[-3000:])
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
