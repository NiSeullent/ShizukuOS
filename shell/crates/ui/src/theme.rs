//! Colors of the light and dark appearance.

use tiny_skia::Color;

use crate::gfx::rgba;

/// The ShizukuOS design tokens, shared with the kernel's frames and the apps.
#[allow(dead_code)]
mod tokens {
    include!("../../../../shizukudos/win64/design/shz_tokens.rs");
}

fn token(rgb: u32, alpha: u32) -> Color {
    rgba((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8, alpha as f32 / 255.0)
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub dark: bool,
}

impl Theme {
    pub fn accent(&self) -> Color {
        if self.dark { token(tokens::DARK_ACCENT, 255) } else { token(tokens::ACCENT, 255) }
    }
    pub fn label(&self) -> Color {
        if self.dark { token(tokens::DARK_TEXT, 235) } else { token(tokens::TEXT, 235) }
    }
    pub fn secondary(&self) -> Color {
        if self.dark { token(tokens::DARK_TEXT_DIM, 255) } else { token(tokens::TEXT_DIM, 255) }
    }
    pub fn tertiary(&self) -> Color {
        if self.dark { rgba(235, 235, 245, 0.3) } else { rgba(60, 60, 67, 0.3) }
    }
    pub fn separator(&self) -> Color {
        if self.dark { rgba(255, 255, 255, 0.12) } else { rgba(0, 0, 0, 0.1) }
    }
    /// Opaque-ish material of menus and panels that float over windows.
    pub fn panel(&self) -> Color {
        if self.dark { token(tokens::DARK_GLASS_PANEL, 255) } else { token(tokens::GLASS_PANEL, 255) }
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
        if self.dark { token(tokens::DARK_GLASS_DOCK, 219) } else { token(tokens::GLASS_DOCK, 209) }
    }
    pub fn tooltip(&self) -> Color {
        if self.dark { rgba(44, 44, 46, 0.94) } else { rgba(240, 240, 242, 0.94) }
    }
    pub fn field_placeholder(&self) -> Color {
        if self.dark { rgba(235, 235, 245, 0.32) } else { rgba(60, 60, 67, 0.32) }
    }
}
