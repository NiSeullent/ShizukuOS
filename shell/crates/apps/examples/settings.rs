//! Renders the Settings window into PNGs: every page, light and dark. Off
//! ShizukuOS the machine reports nothing, so rows that read it are empty.
//! `SHZ_FONTS` names a folder with the Pretendard faces.
//!
//! cargo run --release -p shz-apps --example settings -- out/settings

use macrust_ui::settings::{SettingsWindow, Values, WINDOW_H, WINDOW_W};
use macrust_ui::strings::Strings;
use macrust_ui::text::{Face, Text};
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::Pixmap;
use macrust_ui::{Ctx, Key, Mods};
use shz_apps::pages;

fn text() -> Text {
    let load = |w: &str| {
        let dir = std::env::var("SHZ_FONTS").ok()?;
        let bytes = std::fs::read(format!("{dir}/Pretendard-{w}.otf")).ok()?;
        Face::from_static(bytes.leak())
    };
    match (load("Regular"), load("Medium"), load("Bold")) {
        (Some(r), Some(m), Some(b)) => Text::new(r, m, b),
        _ => Text::bundled(),
    }
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "out/settings".into());
    std::fs::create_dir_all(&out).expect("output folder");
    for dark in [false, true] {
        let ctx = Ctx::new(text(), Theme { dark }, &Strings::EN);
        let theme = if dark { "dark" } else { "light" };
        let mut values = Values::default();
        values.set("appearance", theme);
        let mut win = SettingsWindow::new(pages::all(), values);
        let shot = |win: &mut SettingsWindow, name: &str| {
            let mut pm = Pixmap::new(WINDOW_W as u32, WINDOW_H as u32).expect("pixmap");
            win.draw(&mut pm, &ctx);
            pm.save_png(format!("{out}/{name}-{theme}.png")).expect("png");
        };
        let ids: Vec<&str> = win.page_ids().collect();
        for id in ids {
            win.show_page(id);
            win.refresh();
            shot(&mut win, id);
        }
        "ㅎㅁ".chars().for_each(|c| win.char(c));
        shot(&mut win, "search");
        win.key(Key::Escape, Mods::default(), &ctx);
    }
}
