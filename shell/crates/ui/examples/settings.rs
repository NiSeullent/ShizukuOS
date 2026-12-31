//! Renders the Settings window into PNGs: every page, light and dark, with
//! example machine data. `SHZ_FONTS` names a folder with the Pretendard faces;
//! `SHZ_WALL` one with wallpapers as PNG.
//!
//! cargo run --release -p macrust-ui --example settings -- out/settings

use macrust_ui::settings::{Account, Adapter, Drive, Live, PAGES, SettingsWindow, Values, WINDOW_H, WINDOW_W};
use macrust_ui::strings::Strings;
use macrust_ui::text::{Face, Text};
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::Pixmap;
use macrust_ui::Ctx;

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

fn live() -> Live {
    let pairs = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
    Live {
        drives: vec![
            Drive { name: "Data (E:)".into(), detail: "FAT32".into(), total: 32_000_000_000, free: 21_300_000_000 },
            Drive { name: "시스템 (C:)".into(), detail: "메모리 디스크 · 끄면 지워집니다".into(), total: 512_000_000, free: 91_000_000 },
        ],
        adapters: vec![Adapter {
            name: "이더넷".into(),
            connected: true,
            rows: pairs(&[("IPv4 주소", "10.0.2.15"), ("게이트웨이", "10.0.2.2"), ("DNS 서버", "10.0.2.3")]),
            renew: Some(2),
        }],
        account: Some(Account { user: "nyase".into(), admin: true, count: 1 }),
        audio: true,
        display: pairs(&[("해상도", "1920 × 1080"), ("배율", "100%")]),
        about: pairs(&[("운영체제", "ShizukuOS"), ("프로세서", "x86-64, 4개"), ("메모리", "4GB")]),
        ..Live::default()
    }
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "out/settings".into());
    std::fs::create_dir_all(&out).expect("output folder");
    for dark in [false, true] {
        let ctx = Ctx::new(text(), Theme { dark }, &Strings::EN);
        let theme = if dark { "dark" } else { "light" };
        for page in PAGES {
            let mut win = SettingsWindow::new(Values::parse("volume = 62\nmuted = false\n"), live());
            win.values.set("appearance", theme);
            win.show_page(page);
            let mut pm = Pixmap::new(WINDOW_W as u32, WINDOW_H as u32).expect("pixmap");
            win.draw(&mut pm, &ctx);
            pm.save_png(format!("{out}/{}-{theme}.png", format!("{page:?}").to_lowercase())).expect("png");
        }
    }
}
