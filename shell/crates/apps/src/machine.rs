//! What pages ask the machine. On ShizukuOS these are the calls in
//! `win/sys.rs`; elsewhere (tests, previews) the machine reports nothing.

use std::path::PathBuf;

/// The folder settings.txt lives in, shared with the shell: %APPDATA% when a
/// session has one, else the profile's AppData, else C:\SHZ.
pub fn data_dir() -> PathBuf {
    let dir = dir_from(|name| std::env::var_os(name).map(PathBuf::from));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn dir_from(var: impl Fn(&str) -> Option<PathBuf>) -> PathBuf {
    let set = |name| var(name).filter(|p| !p.as_os_str().is_empty());
    set("APPDATA")
        .or_else(|| set("USERPROFILE").map(|p| p.join("AppData").join("Roaming")))
        .unwrap_or_else(|| if cfg!(windows) { PathBuf::from("C:\\SHZ") } else { std::env::temp_dir() })
        .join("macRust")
}

pub fn settings_path() -> PathBuf {
    data_dir().join("settings.txt")
}

#[derive(Clone, Debug, PartialEq)]
pub struct Adapter {
    pub name: String,
    pub connected: bool,
    pub rows: Vec<(String, String)>,
    /// Interface index to renew the DHCP lease of.
    pub renew: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    /// The signed-in account's number. ShizukuOS has no call that tells a
    /// program the account's name.
    pub uid: u32,
    pub admin: bool,
    pub count: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Volume {
    pub letter: char,
    pub label: String,
    pub file_system: String,
    pub ram: bool,
    pub removable: bool,
    pub total: u64,
    pub free: u64,
}

impl Volume {
    pub fn root(&self) -> String {
        format!("{}:\\", self.letter)
    }

    /// What the drive is called.
    pub fn title(&self) -> String {
        let fallback = if self.ram {
            "시스템"
        } else if self.removable {
            "이동식 디스크"
        } else {
            "로컬 디스크"
        };
        let name = if self.label.is_empty() { fallback } else { &self.label };
        format!("{name} ({}:)", self.letter)
    }
}

#[cfg(windows)]
pub use crate::win::bluetooth::{bluetooth, bluetooth_file, downloads, user_folders};
#[cfg(windows)]
pub use crate::win::sys::{about, account, adapters, display_modes, run, renew, screen, set_display, set_volume, volume, volumes};

#[cfg(not(windows))]
mod none {
    use super::{Account, Adapter, Volume};
    use crate::bluetooth::{Command, Snapshot};
    use crate::bluetooth_files::{FileReply, FileRequest};

    pub fn about() -> Vec<(String, String)> {
        vec![("운영체제".to_string(), "ShizukuOS".to_string())]
    }
    pub fn bluetooth(_: Option<&Command>) -> (Option<Box<Snapshot>>, u32) {
        (None, 1167)
    }
    pub fn bluetooth_file(_: &mut FileRequest) -> Option<Box<FileReply>> {
        None
    }
    pub fn downloads() -> Option<std::path::PathBuf> {
        None
    }
    pub fn user_folders() -> Vec<std::path::PathBuf> {
        Vec::new()
    }
    pub fn account() -> Option<Account> {
        None
    }
    pub fn run(_program: &str, _arguments: &str) -> bool {
        false
    }
    pub fn adapters() -> Vec<Adapter> {
        Vec::new()
    }
    pub fn renew(_index: u32) -> Result<(), u32> {
        Err(50)
    }
    pub fn display_modes() -> (Vec<(u32, u32)>, u32) {
        (Vec::new(), 0)
    }
    pub fn set_display(_width: u32, _height: u32, _degrees: u32) -> bool {
        false
    }
    pub fn screen() -> (i32, i32) {
        (0, 0)
    }
    pub fn set_volume(_percent: u32, _muted: bool) -> bool {
        false
    }
    pub fn volume() -> Option<(u32, bool)> {
        None
    }
    pub fn volumes() -> Vec<Volume> {
        Vec::new()
    }
}

#[cfg(not(windows))]
pub use none::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_keeps_settings_without_appdata() {
        let only = |name: &'static str, value: &'static str| {
            move |n: &str| (n == name).then(|| PathBuf::from(value))
        };
        assert_eq!(dir_from(only("APPDATA", "a")), PathBuf::from("a").join("macRust"));
        assert_eq!(dir_from(only("USERPROFILE", "u")), PathBuf::from("u").join("AppData").join("Roaming").join("macRust"));
        assert!(dir_from(only("APPDATA", "")).ends_with("macRust"));
    }
}
