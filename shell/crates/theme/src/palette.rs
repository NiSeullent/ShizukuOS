//! The colours of one appearance, in the order of `shz_palette_t` (shizukudos/win64/include/shztheme.h).

/// Every colour key of a theme file, in the order the window manager keeps them. `true`: a glass tint with its own
/// opacity (`#aarrggbb`); the last entry is the strength of the glass's lit edge (0..255).
pub const KEYS: [(&str, Kind); 34] = [
    ("window", Kind::Rgb),
    ("surface", Kind::Rgb),
    ("sidebar", Kind::Rgb),
    ("card", Kind::Rgb),
    ("control", Kind::Rgb),
    ("control_hover", Kind::Rgb),
    ("control_down", Kind::Rgb),
    ("select", Kind::Rgb),
    ("border", Kind::Rgb),
    ("line", Kind::Rgb),
    ("text", Kind::Rgb),
    ("text_dim", Kind::Rgb),
    ("text_off", Kind::Rgb),
    ("accent", Kind::Rgb),
    ("accent_hover", Kind::Rgb),
    ("accent_down", Kind::Rgb),
    ("on_accent", Kind::Rgb),
    ("danger", Kind::Rgb),
    ("success", Kind::Rgb),
    ("warning", Kind::Rgb),
    ("caption", Kind::Rgb),
    ("caption_off", Kind::Rgb),
    ("caption_text", Kind::Rgb),
    ("caption_text_off", Kind::Rgb),
    ("dot_off", Kind::Rgb),
    ("glass_menubar", Kind::Argb),
    ("glass_dock", Kind::Argb),
    ("glass_panel", Kind::Argb),
    ("glass_menu", Kind::Argb),
    ("glass_sidebar", Kind::Argb),
    ("glass_tile", Kind::Argb),
    ("glass_caption", Kind::Argb),
    ("glass_caption_off", Kind::Argb),
    ("glass_rim", Kind::Byte),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Rgb,
    Argb,
    Byte,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Palette(pub [u32; 34]);

pub fn index(key: &str) -> Option<usize> {
    KEYS.iter().position(|(k, _)| *k == key)
}

impl Palette {
    /// The colour under `key`. The key must be one of [`KEYS`].
    pub fn get(&self, key: &str) -> u32 {
        index(key).map_or(0, |i| self.0[i])
    }

    pub fn set(&mut self, key: &str, value: u32) {
        if let Some(i) = index(key) {
            self.0[i] = value;
        }
    }

    /// The same values as `SHZ_PALETTE_LIGHT_INIT`.
    pub const LIGHT: Palette = Palette([
        0xffffff, 0xf5f6f9, 0xeceef4, 0xffffff, 0xffffff, 0xf0f2f7, 0xe2e5ed, 0xdbe9fe, 0xd5d8e1, 0xe5e7ed, 0x1d1e23,
        0x636772, 0xa5a9b4, 0x0a6cf0, 0x2a80f5, 0x0858c8, 0xffffff, 0xe5484d, 0x2fa96a, 0xf5a524, 0xececec, 0xf6f6f6,
        0x1d1e23, 0x6e727d, 0xd1d3d9, 0x70ffffff, 0x54ffffff, 0xa8f4f6fb, 0xd2f4f6fb, 0xc4eef1f8, 0x78ffffff,
        0xbcf5f6f9, 0xe8eef0f3, 170,
    ]);

    /// The same values as `SHZ_PALETTE_DARK_INIT`.
    pub const DARK: Palette = Palette([
        0x1e1e20, 0x2a2a2d, 0x252529, 0x2c2c31, 0x3a3a3e, 0x424247, 0x48484d, 0x213c63, 0x4a4a50, 0x404045, 0xf2f2f4,
        0xa1a1a8, 0x6e6e75, 0x3b93ff, 0x58a5ff, 0x2479db, 0xffffff, 0xff6369, 0x46c586, 0xffb84d, 0x2d2d30, 0x252528,
        0xf2f2f4, 0x8a8a92, 0x4d4d52, 0x70121216, 0x68222229, 0xb0232329, 0xd0232329, 0xc8212127, 0x1effffff,
        0xb4252529, 0xe6222226, 64,
    ]);
}

fn channel(c: u32, shift: u32) -> u32 {
    (c >> shift) & 255
}

/// `a` moved towards `b` by `t` of 256.
pub fn mix(a: u32, b: u32, t: u32) -> u32 {
    let m = |s| (channel(a, s) * (256 - t) + channel(b, s) * t) >> 8;
    m(16) << 16 | m(8) << 8 | m(0)
}

/// Relative luminance of an opaque colour (WCAG 2).
pub fn luminance(c: u32) -> f32 {
    let lin = |s| {
        let v = channel(c, s) as f32 / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * lin(16) + 0.7152 * lin(8) + 0.0722 * lin(0)
}

/// Contrast ratio of two opaque colours, 1..21.
pub fn contrast(a: u32, b: u32) -> f32 {
    let (x, y) = (luminance(a), luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}
