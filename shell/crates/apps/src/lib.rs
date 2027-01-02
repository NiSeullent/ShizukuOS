//! ShizukuOS Files and Settings. The pixels come from macrust-ui; this crate
//! owns their windows and everything they do to the machine.

pub mod alarms;
pub mod bluetooth;
pub mod bluetooth_files;
pub mod clock;
pub mod images;
pub mod machine;
pub mod ops;
pub mod pages;
pub mod store;
pub mod theme;
pub mod zip;

pub use machine::{data_dir, settings_path};

#[cfg(windows)]
mod win;

/// `--files [folder]`. Returns when the window closes.
pub fn run_files(args: &[String]) {
    #[cfg(windows)]
    win::files::run(args);
    #[cfg(not(windows))]
    let _ = args;
}

/// Puts back after a boot the settings that do not stay by themselves. The
/// shell calls it once at start.
pub fn restore_settings() {
    let text = std::fs::read_to_string(machine::settings_path()).unwrap_or_default();
    pages::restore(&mut pages::all(), &macrust_ui::settings::Values::parse(&text));
}

/// `--settings [page]`. Returns when the window closes.
pub fn run_settings(args: &[String]) {
    #[cfg(windows)]
    win::settings::run(args);
    #[cfg(not(windows))]
    let _ = args;
}

/// The sound output for the shell's Control Center, kept in the same
/// settings.txt keys Settings shows.
#[cfg(windows)]
pub mod sound {
    /// Level in percent and mute; `None` without a working sound device.
    pub fn get() -> Option<(u32, bool)> {
        super::win::sys::volume()
    }

    /// Changes the output now; `save` keeps it for the next boot.
    pub fn set(percent: u32, muted: bool) -> bool {
        super::win::sys::set_volume(percent, muted)
    }

    pub fn save(percent: u32, muted: bool) {
        let _ = super::win::sys::write_setting("volume", &percent.min(100).to_string());
        let _ = super::win::sys::write_setting("muted", if muted { "true" } else { "false" });
    }

    /// Puts the saved level back after a boot.
    pub fn restore() {
        let text = std::fs::read_to_string(super::win::sys::settings_path()).unwrap_or_default();
        let value = |key: &str| {
            text.lines().rev().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim())
        };
        let level = value("volume").and_then(|v| v.parse().ok());
        let muted = value("muted") == Some("true");
        if let Some((now, _)) = get()
            && (level.is_some() || muted)
        {
            set(level.unwrap_or(now), muted);
        }
    }
}
