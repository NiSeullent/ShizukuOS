//! SHZWIDGT.EXE: widgets on the desktop and in the widget panel (Win+W).

#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod draw;
mod json;
mod model;
mod panel;
mod provider;
#[cfg(any(test, not(windows)))]
mod sample;
mod store;
mod time;
mod weather;
#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    win::run();
    #[cfg(not(windows))]
    preview::run();
}

/// `cargo run -p shz-widgets --bin shzwidgets -- out` draws the desktop
/// widgets, the panel and its gallery to PNG files.
#[cfg(not(windows))]
mod preview {
    use macrust_ui::Ctx;
    use macrust_ui::gfx::rgba;
    use macrust_ui::strings::Strings;
    use macrust_ui::theme::Theme;
    use macrust_ui::tiny_skia::Pixmap;

    use crate::model::{BUILTIN, Instance, Kind, Layout, Place, Size};

    pub fn run() {
        let out = std::env::args().nth(1).unwrap_or_else(|| ".".into());
        let data = crate::sample::data();
        for (name, dark, size) in [("medium", false, Size::Medium), ("large-dark", true, Size::Large)] {
            let ctx = Ctx::new(shz_overlay::fonts(), Theme { dark }, &Strings::KO);
            let (w, h) = size.dims();
            let cols = 3;
            let kinds: Vec<Kind> = BUILTIN.iter().copied().chain([Kind::External]).filter(|k| k.sizes().contains(&size)).collect();
            let rows = kinds.len().div_ceil(cols);
            let mut pm = Pixmap::new(((w + 20.0) * cols as f32 + 20.0) as u32, ((h + 20.0) * rows as f32 + 20.0) as u32).unwrap();
            pm.fill(if dark { rgba(20, 24, 40, 1.0) } else { rgba(120, 160, 210, 1.0) });
            for (i, kind) in kinds.iter().enumerate() {
                let mut inst = Instance::new(*kind, Place::Desktop, size);
                if *kind == Kind::External {
                    inst.config = "sample.uptime".into();
                }
                let (x, y) = (20.0 + (i % cols) as f32 * (w + 20.0), 20.0 + (i / cols) as f32 * (h + 20.0));
                crate::draw::widget(&ctx, &mut pm, x, y, 1.0, &inst, &data);
            }
            pm.save_png(format!("{out}/widgets-{name}.png")).unwrap();
        }
        let layout = Layout::first();
        for (name, view) in [("panel", crate::panel::View::default()), ("panel-edit", crate::panel::View { edit: true, ..Default::default() }),
            ("gallery", crate::panel::View { gallery: true, ..Default::default() })]
        {
            let ctx = Ctx::new(shz_overlay::fonts(), Theme { dark: false }, &Strings::KO);
            let mut pm = Pixmap::new(crate::panel::WIDTH as u32, 900).unwrap();
            let providers = [("sample.uptime".to_string(), "가동 시간".to_string())];
            crate::panel::draw(&ctx, &mut pm, 1.0, &layout, &data, view, &providers, 0.0);
            pm.save_png(format!("{out}/{name}.png")).unwrap();
        }
    }
}
