//! The themes that come with ShizukuOS. Their colours, names and layouts are our own; the taskbar and top-bar themes
//! only arrange the desktop in a way people coming from other systems already know.

use crate::*;

/// Ids in the order Settings lists them.
pub const IDS: [&str; 6] = ["shizuku", "sunset", "aurora", "taskbar", "topbar", "contrast"];

/// The colours of one appearance that a theme changes, over the defaults.
fn paint(theme: &mut Theme, dark: bool, colours: &[(&str, u32)]) {
    let p = if dark { &mut theme.dark } else { &mut theme.light };
    for &(key, value) in colours {
        p.set(key, value);
    }
}

pub fn get(id: &str) -> Option<Theme> {
    let mut t = Theme::default();
    match id {
        "shizuku" => {}
        "sunset" => {
            t.name = "노을".into();
            t.wallpaper = "ember".into();
            t.window_radius = 16;
            t.set_accent(false, 0xd9591f);
            t.set_accent(true, 0xff8a4c);
            paint(&mut t, false, &[
                ("window", 0xfffdf9), ("surface", 0xfaf4ec), ("sidebar", 0xf3eadd), ("card", 0xfffdf9),
                ("control_hover", 0xf8efe3), ("control_down", 0xeee2d2), ("border", 0xe2d5c3), ("line", 0xede3d6),
                ("text", 0x2b211a), ("text_dim", 0x74665a), ("caption", 0xf3eadd), ("caption_off", 0xfaf4ec),
                ("caption_text", 0x2b211a), ("glass_menubar", 0x70fff6ec), ("glass_dock", 0x54fff1e2),
                ("glass_panel", 0xa8fbf3ea), ("glass_menu", 0xd2fbf3ea), ("glass_sidebar", 0xc4f5ebdf),
                ("glass_caption", 0xbcf8efe4), ("glass_caption_off", 0xe8f3ebe1),
            ]);
            paint(&mut t, true, &[
                ("window", 0x221c19), ("surface", 0x2d2521), ("sidebar", 0x28211d), ("card", 0x312824),
                ("control", 0x40352f), ("control_hover", 0x493d36), ("control_down", 0x52453d), ("border", 0x514339),
                ("line", 0x453931), ("text", 0xf6efe8), ("text_dim", 0xb3a498), ("caption", 0x332a25),
                ("caption_off", 0x2a2320), ("glass_menubar", 0x701c120d), ("glass_dock", 0x682c1e17),
                ("glass_panel", 0xb02b211c), ("glass_menu", 0xd02b211c), ("glass_sidebar", 0xc828201b),
                ("glass_caption", 0xb42e2420), ("glass_caption_off", 0xe628201c),
            ]);
        }
        "aurora" => {
            t.name = "오로라".into();
            t.appearance = Appearance::Dark;
            t.wallpaper = "aurora".into();
            t.button_style = ButtonStyle::Round;
            t.window_radius = 18;
            t.set_accent(false, 0x0f8f83);
            t.set_accent(true, 0x3fd6c0);
            paint(&mut t, true, &[
                ("window", 0x141a24), ("surface", 0x1b2330), ("sidebar", 0x18202c), ("card", 0x1f2836),
                ("control", 0x2a3547), ("control_hover", 0x32405a), ("control_down", 0x3a4a66), ("border", 0x34425a),
                ("line", 0x2a364a), ("text", 0xeaf2fb), ("text_dim", 0x93a4bd), ("caption", 0x1d2634),
                ("caption_off", 0x19212d), ("caption_text", 0xeaf2fb), ("glass_menubar", 0x640b1220),
                ("glass_dock", 0x5c131d30), ("glass_panel", 0xa8182234), ("glass_menu", 0xcc182234),
                ("glass_sidebar", 0xc0151e2e), ("glass_caption", 0xac1a2436), ("glass_caption_off", 0xe0172030),
                ("glass_rim", 90),
            ]);
        }
        "taskbar" => {
            t.name = "작업 표시줄".into();
            t.layout = Layout::Taskbar;
            t.button_side = ButtonSide::Right;
            t.button_style = ButtonStyle::Flat;
            t.window_radius = 8;
            t.glass = 45;
            t.wallpaper = "drop".into();
            t.set_accent(false, 0x2456d6);
            t.set_accent(true, 0x6ea2ff);
            paint(&mut t, false, &[
                ("surface", 0xf3f4f6), ("sidebar", 0xeeeff2), ("caption", 0xf3f4f6), ("caption_off", 0xf8f9fa),
            ]);
        }
        "topbar" => {
            t.name = "상단 바".into();
            t.layout = Layout::TopBar;
            t.button_side = ButtonSide::Right;
            t.button_style = ButtonStyle::Round;
            t.window_radius = 12;
            t.glass = 15;
            t.wallpaper = "aurora".into();
            t.set_accent(false, 0x2a6fdb);
            t.set_accent(true, 0x5b9bf5);
            paint(&mut t, false, &[
                ("window", 0xfcfcfc), ("surface", 0xf2f2f2), ("sidebar", 0xe9e9e9), ("control_hover", 0xededed),
                ("control_down", 0xdedede), ("border", 0xd4d4d4), ("line", 0xe4e4e4), ("text", 0x222222),
                ("text_dim", 0x626262), ("caption", 0xe9e9e9), ("caption_off", 0xf2f2f2), ("caption_text", 0x222222),
                ("glass_menubar", 0xd0181818), ("glass_panel", 0xd8f6f6f6), ("glass_caption", 0xf2e9e9e9),
                ("glass_caption_off", 0xfaf2f2f2),
            ]);
            paint(&mut t, true, &[
                ("window", 0x1e1e1e), ("surface", 0x2a2a2a), ("sidebar", 0x262626), ("card", 0x303030),
                ("control", 0x3a3a3a), ("control_hover", 0x444444), ("control_down", 0x4c4c4c), ("border", 0x484848),
                ("line", 0x3c3c3c), ("caption", 0x303030), ("caption_off", 0x2a2a2a), ("glass_menubar", 0xe0101010),
                ("glass_panel", 0xe0282828), ("glass_caption", 0xf2303030), ("glass_caption_off", 0xfa2a2a2a),
            ]);
        }
        "contrast" => {
            t.name = "고대비".into();
            t.glass = 0;
            t.animations = false;
            t.window_radius = 4;
            t.button_side = ButtonSide::Right;
            t.button_style = ButtonStyle::Round;
            t.wallpaper = "drop".into();
            t.set_accent(false, 0x0037b3);
            t.set_accent(true, 0xffd400);
            paint(&mut t, false, &[
                ("window", 0xffffff), ("surface", 0xffffff), ("sidebar", 0xf0f0f0), ("control_hover", 0xe6e6e6),
                ("control_down", 0xcfcfcf), ("border", 0x000000), ("line", 0x5a5a5a), ("text", 0x000000),
                ("text_dim", 0x202020), ("text_off", 0x6a6a6a), ("danger", 0xb00020), ("success", 0x005c24),
                ("warning", 0x7a4b00), ("caption", 0xffffff), ("caption_off", 0xf0f0f0), ("caption_text", 0x000000),
                ("caption_text_off", 0x404040), ("glass_caption", 0xffffffff), ("glass_caption_off", 0xfff0f0f0),
                ("glass_panel", 0xffffffff), ("glass_menu", 0xffffffff),
            ]);
            paint(&mut t, true, &[
                ("window", 0x000000), ("surface", 0x000000), ("sidebar", 0x101010), ("card", 0x000000),
                ("control", 0x161616), ("control_hover", 0x2a2a2a), ("control_down", 0x3c3c3c), ("border", 0xffffff),
                ("line", 0x9a9a9a), ("text", 0xffffff), ("text_dim", 0xe6e6e6), ("text_off", 0x9a9a9a),
                ("caption", 0x000000), ("caption_off", 0x101010), ("caption_text", 0xffffff),
                ("caption_text_off", 0xc0c0c0), ("glass_caption", 0xff000000), ("glass_caption_off", 0xff101010),
                ("glass_panel", 0xff000000), ("glass_menu", 0xff000000),
            ]);
        }
        _ => return None,
    }
    Some(t)
}
