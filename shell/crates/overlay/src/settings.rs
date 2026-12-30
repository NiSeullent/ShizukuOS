//! %APPDATA%\macRust\settings.txt, the `key = value` file the shell and the
//! Settings app share. Writers change their own keys and keep the rest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The folder of the desktop's per-user files (created on first use).
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\SHZ"));
    let dir = base.join("macRust");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn parse(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

pub fn load() -> BTreeMap<String, String> {
    std::fs::read_to_string(data_dir().join("settings.txt")).map(|t| parse(&t)).unwrap_or_default()
}

/// `text` with `key` set to `value`, every other line untouched.
pub fn with(text: &str, key: &str, value: &str) -> String {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| l.split_once('=').map(|(k, _)| k.trim()) != Some(key))
        .map(str::to_string)
        .collect();
    lines.push(format!("{key} = {value}"));
    lines.join("\n") + "\n"
}

pub fn set(key: &str, value: &str) -> std::io::Result<()> {
    let path = data_dir().join("settings.txt");
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    write_whole(&path, &with(&old, key, value))
}

/// Writes beside the file and renames, so that a power cut leaves the old or
/// the new content, never half of one.
pub fn write_whole(path: &Path, content: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_replaced_and_the_others_stay() {
        let t = with("appearance = dark\ntablet.mode=auto\n# note\n", "tablet.mode", "on");
        assert_eq!(t, "appearance = dark\n# note\ntablet.mode = on\n");
        assert_eq!(parse(&t).get("tablet.mode").map(String::as_str), Some("on"));
        assert_eq!(parse(&t).get("appearance").map(String::as_str), Some("dark"));
    }
}
