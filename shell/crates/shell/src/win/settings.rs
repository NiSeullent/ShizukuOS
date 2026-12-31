//! The choices the desktop keeps, in the file and with the keys the Settings
//! app uses: %APPDATA%\macRust\settings.txt, `key = value` lines.

use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub dark: bool,
    pub magnification: bool,
    pub autohide: bool,
    pub icon_size: f32,
    pub magnified_size: f32,
    pub wallpaper: String,
    /// Minutes without input before the screen locks; 0 never.
    pub lock_after: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { dark: false, magnification: true, autohide: false, icon_size: 48.0, magnified_size: 68.0, wallpaper: "drop".into(), lock_after: 10 }
    }
}

fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "appearance" => s.dark = value == "dark",
            "magnification" => s.magnification = value != "false",
            "dock_autohide" => s.autohide = value == "true",
            "icon_size" => s.icon_size = value.parse().unwrap_or(s.icon_size).clamp(24.0, 128.0),
            "magnified_size" => s.magnified_size = value.parse().unwrap_or(s.magnified_size).clamp(24.0, 160.0),
            "lock_after" => s.lock_after = value.parse().unwrap_or(s.lock_after),
            "wallpaper" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') => {
                s.wallpaper = value.into();
            }
            _ => {}
        }
    }
    s
}

fn path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\SHZ"));
    let dir = base.join("macRust");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("settings.txt")
}

pub fn load() -> Settings {
    std::fs::read_to_string(path()).map(|t| parse(&t)).unwrap_or_default()
}

/// Rewrites the keys the shell changes and keeps the others.
pub fn save(s: &Settings) {
    let path = path();
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !matches!(l.split('=').next().map(str::trim), Some("appearance" | "magnification" | "dock_autohide")))
        .map(str::to_string)
        .collect();
    lines.push(format!("appearance = {}", if s.dark { "dark" } else { "light" }));
    lines.push(format!("magnification = {}", s.magnification));
    lines.push(format!("dock_autohide = {}", s.autohide));
    if let Err(e) = std::fs::write(&path, lines.join("\n") + "\n") {
        super::sys::log(format!("settings were not saved: {e}"));
    }
}
