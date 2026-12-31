//! The choices the desktop keeps, in the file and with the keys the Settings
//! app uses (`shz_apps::settings_path`), `key = value` lines.

use shz_apps::clock;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, PostMessageW, RegisterWindowMessageW};
use windows::core::w;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// "light", "dark" or "auto".
    pub appearance: String,
    /// What `appearance` means now.
    pub dark: bool,
    pub magnification: bool,
    pub autohide: bool,
    pub icon_size: f32,
    pub magnified_size: f32,
    /// An installed picture's name, or a JPEG's full path.
    pub wallpaper: String,
    pub transparency: bool,
    pub animations: bool,
    pub clock_24h: bool,
    pub clock_date: bool,
    /// The theme and the person's accent and glass choices on top (`shz_apps::theme`).
    pub theme: String,
    pub theme_accent: String,
    pub theme_glass: String,
    /// Minutes without input before the screen locks; 0 never.
    pub lock_after: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            appearance: "light".into(),
            dark: false,
            magnification: true,
            autohide: false,
            icon_size: 48.0,
            magnified_size: 68.0,
            wallpaper: "drop".into(),
            transparency: true,
            animations: true,
            clock_24h: true,
            clock_date: true,
            theme: shz_apps::theme::DEFAULT.into(),
            theme_accent: String::new(),
            theme_glass: "100".into(),
            lock_after: 10,
        }
    }
}

impl Settings {
    /// Whether it should be dark at this hour ("auto" changes on its own).
    pub fn dark_now(&self) -> bool {
        clock::is_dark(&self.appearance, clock::now().hour)
    }
}

fn wallpaper_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let file = value.get(1..3) == Some(":\\") && (lower.ends_with(".jpg") || lower.ends_with(".jpeg"));
    file || (!value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "appearance" => s.appearance = value.into(),
            "magnification" => s.magnification = value != "false",
            "dock_autohide" => s.autohide = value == "true",
            "icon_size" => s.icon_size = value.parse().unwrap_or(s.icon_size).clamp(24.0, 128.0),
            "magnified_size" => s.magnified_size = value.parse().unwrap_or(s.magnified_size).clamp(24.0, 160.0),
            "lock_after" => s.lock_after = value.parse().unwrap_or(s.lock_after),
            "wallpaper" if wallpaper_value(value) => s.wallpaper = value.into(),
            "transparency" => s.transparency = value != "false",
            "animations" => s.animations = value != "false",
            "clock_24h" => s.clock_24h = value != "false",
            "clock_date" => s.clock_date = value != "false",
            shz_apps::theme::THEME => s.theme = value.into(),
            shz_apps::theme::ACCENT => s.theme_accent = value.into(),
            shz_apps::theme::GLASS => s.theme_glass = value.into(),
            _ => {}
        }
    }
    s.dark = s.dark_now();
    s
}

pub fn load() -> Settings {
    let text = std::fs::read_to_string(shz_apps::settings_path()).unwrap_or_default();
    parse(&text)
}

/// Stores one key the shell changed and tells an open Settings window.
pub fn save(key: &str, value: &str) {
    if let Err(e) = shz_apps::store::write_value(&shz_apps::settings_path(), key, value) {
        super::sys::log(format!("{key} was not saved: {e}"));
        return;
    }
    // SAFETY: a registered message without pointers.
    unsafe {
        let msg = RegisterWindowMessageW(w!("macRust.SettingsChanged"));
        if msg != 0 {
            let _ = PostMessageW(Some(HWND_BROADCAST), msg, WPARAM(0), LPARAM(0));
        }
    }
}
