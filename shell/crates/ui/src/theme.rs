//! Colors of the light and dark appearance.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use tiny_skia::Color;

use crate::gfx::rgba;

/// The ShizukuOS design tokens, shared with the kernel's frames and the apps.
#[allow(dead_code)]
mod tokens {
    include!("../../../../shizukudos/win64/design/shz_tokens.rs");
}

/// `sizeof(shz_theme_t)`: 16 header words, then the light and the dark palette (shztheme.h).
pub const THEME_BYTES: usize = 336;
const PALETTE: usize = 34;

/// Positions in `shz_palette_t`.
const TEXT: usize = 10;
const TEXT_DIM: usize = 11;
const ACCENT: usize = 13;
const GLASS_MENUBAR: usize = 25;
const GLASS_DOCK: usize = 26;
const GLASS_PANEL: usize = 27;

/// The colours of the theme in force, light then dark; `None` is the built-in design.
static IN_FORCE: RwLock<Option<[[u32; PALETTE]; 2]>> = RwLock::new(None);
/// Whether the theme in force puts the caption buttons at the top right.
static BUTTONS_RIGHT: AtomicBool = AtomicBool::new(false);

/// Where windows that draw their own caption buttons put them.
pub fn buttons_right() -> bool {
    BUTTONS_RIGHT.load(Ordering::Relaxed)
}

fn palettes(theme: &[u8; THEME_BYTES]) -> [[u32; PALETTE]; 2] {
    let mut out = [[0; PALETTE]; 2];
    for (i, word) in theme[64..].chunks_exact(4).enumerate() {
        out[i / PALETTE][i % PALETTE] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    }
    out
}

/// Draw with the colours of `theme`, the `shz_theme_t` the window manager keeps; `None` goes back to the built-in design.
pub fn use_theme(theme: Option<&[u8; THEME_BYTES]>) {
    *IN_FORCE.write().unwrap_or_else(PoisonError::into_inner) = theme.map(palettes);
    // `button_side` is the third word of `shz_theme_t`.
    BUTTONS_RIGHT.store(theme.is_some_and(|t| t[8] == 1), Ordering::Relaxed);
}

/// Whether a tint (ARGB) is strong enough to set the tone, and if so whether that tone is dark.
fn tone(argb: u32) -> Option<bool> {
    let [a, r, g, b] = argb.to_be_bytes().map(u32::from);
    (a >= 0x90).then(|| r * 299 + g * 587 + b * 114 < 128_000)
}

fn token(rgb: u32, alpha: u32) -> Color {
    rgba((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8, alpha as f32 / 255.0)
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub dark: bool,
}

impl Theme {
    /// The colour at `index` of the theme in force, or the design token.
    fn pick(&self, index: usize, light: u32, dark: u32) -> u32 {
        let themed = IN_FORCE.read().unwrap_or_else(PoisonError::into_inner);
        themed.map_or(if self.dark { dark } else { light }, |p| p[usize::from(self.dark)][index] & 0x00ff_ffff)
    }

    /// The tone behind the bar's text when the theme paints the bar so strongly that the wallpaper hardly shows:
    /// `Some(true)` for a dark one, `None` when the wallpaper decides.
    pub fn bar_tone_dark(&self) -> Option<bool> {
        let themed = IN_FORCE.read().unwrap_or_else(PoisonError::into_inner);
        tone((*themed)?[usize::from(self.dark)][GLASS_MENUBAR])
    }

    pub fn accent(&self) -> Color {
        token(self.pick(ACCENT, tokens::ACCENT, tokens::DARK_ACCENT), 255)
    }
    pub fn label(&self) -> Color {
        token(self.pick(TEXT, tokens::TEXT, tokens::DARK_TEXT), 235)
    }
    pub fn secondary(&self) -> Color {
        token(self.pick(TEXT_DIM, tokens::TEXT_DIM, tokens::DARK_TEXT_DIM), 255)
    }
    pub fn tertiary(&self) -> Color {
        if self.dark { rgba(235, 235, 245, 0.3) } else { rgba(60, 60, 67, 0.3) }
    }
    pub fn separator(&self) -> Color {
        if self.dark { rgba(255, 255, 255, 0.12) } else { rgba(0, 0, 0, 0.1) }
    }
    /// Opaque-ish material of menus and panels that float over windows.
    pub fn panel(&self) -> Color {
        token(self.pick(GLASS_PANEL, tokens::GLASS_PANEL, tokens::DARK_GLASS_PANEL), 255)
    }
    pub fn panel_border(&self) -> Color {
        if self.dark { rgba(0, 0, 0, 0.55) } else { rgba(0, 0, 0, 0.16) }
    }
    /// Inner highlight line that gives dark panels their edge.
    pub fn panel_rim(&self) -> Color {
        if self.dark { rgba(255, 255, 255, 0.14) } else { rgba(255, 255, 255, 0.55) }
    }
    pub fn shadow(&self) -> Color {
        if self.dark { rgba(0, 0, 0, 0.5) } else { rgba(0, 0, 0, 0.26) }
    }
    /// Dock color when no wallpaper material is available.
    pub fn dock_fallback(&self) -> Color {
        token(self.pick(GLASS_DOCK, tokens::GLASS_DOCK, tokens::DARK_GLASS_DOCK), if self.dark { 219 } else { 209 })
    }
    pub fn tooltip(&self) -> Color {
        if self.dark { rgba(44, 44, 46, 0.94) } else { rgba(240, 240, 242, 0.94) }
    }
    pub fn field_placeholder(&self) -> Color {
        if self.dark { rgba(235, 235, 245, 0.32) } else { rgba(60, 60, 67, 0.32) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_theme_is_read_as_the_kernel_lays_it_out() {
        let mut bytes = [0u8; THEME_BYTES];
        bytes[64 + ACCENT * 4..][..4].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        bytes[64 + PALETTE * 4 + GLASS_PANEL * 4..][..4].copy_from_slice(&0x80ab_cdefu32.to_le_bytes());
        let p = palettes(&bytes);
        assert_eq!(p[0][ACCENT], 0x0012_3456);
        assert_eq!(p[1][GLASS_PANEL], 0x80ab_cdef);
        assert_eq!(64 + 2 * PALETTE * 4, THEME_BYTES);
    }

    #[test]
    fn only_a_strong_tint_sets_the_bar_tone() {
        assert_eq!(tone(0xd018_1818), Some(true));
        assert_eq!(tone(0xd0f6_f6f6), Some(false));
        assert_eq!(tone(0x7018_1818), None);
    }
}
