//! SHZTOUCH.EXE: tablet mode (maximised and split apps, system gestures) and
//! the touch keyboard.

#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod hangul;
mod keyboard;
mod policy;
#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    win::run();
    #[cfg(not(windows))]
    preview::run();
}

/// `cargo run -p shz-touch -- out` draws the keyboard to PNG files.
#[cfg(not(windows))]
mod preview {
    use macrust_ui::Ctx;
    use macrust_ui::strings::Strings;
    use macrust_ui::theme::Theme;
    use macrust_ui::tiny_skia::Pixmap;

    use crate::keyboard::{Keyboard, Layout};

    pub fn run() {
        let out = std::env::args().nth(1).unwrap_or_else(|| ".".into());
        for (name, layout, dark) in [("ko", Layout::Korean, false), ("en-dark", Layout::English, true), ("sym", Layout::Symbols, false)] {
            let ctx = Ctx::new(shz_overlay::fonts(), Theme { dark }, &Strings::KO);
            let mut k = Keyboard::new(layout);
            k.layout_keys(1280.0, 320.0);
            let mut pm = Pixmap::new(1280, 320).unwrap();
            k.draw(&ctx, &mut pm, &[]);
            pm.save_png(format!("{out}/keyboard-{name}.png")).unwrap();
        }
    }
}
