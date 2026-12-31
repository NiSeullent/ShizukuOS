//! settings.txt, shared with the shell: one `key = value` per line.

use std::io::Write;
use std::path::{Path, PathBuf};

/// `text` with `key = value`: every line that sets the key is updated, else one
/// is appended. Other keys, comments and line endings stay as they are.
pub fn set_key(text: &str, key: &str, value: &str) -> String {
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let line = format!("{key} = {value}");
    let mut found = false;
    let mut out = String::with_capacity(text.len() + line.len() + 2);
    for part in text.split_inclusive('\n') {
        let body = part.trim_end_matches(['\r', '\n']);
        if body.split_once('=').is_some_and(|(k, _)| k.trim() == key) {
            out.push_str(&line);
            out.push_str(&part[body.len()..]);
            found = true;
        } else {
            out.push_str(part);
        }
    }
    if !found {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(&line);
        out.push_str(eol);
    }
    out
}

/// Writes through a sibling and renames it into place, so a power cut leaves
/// the old file or the new one.
pub fn write_value(path: &Path, key: &str, value: &str) -> std::io::Result<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        // Unreadable is not empty: never replace what could not be read.
        Err(e) => return Err(e),
    };
    replace(path, set_key(&text, key, value).as_bytes())
}

/// The whole file, written the same careful way.
pub fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp: PathBuf = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_key_changes() {
        let t = "# mine\r\nmagnification=true\r\nfuture_key = 3\r\n";
        assert_eq!(set_key(t, "magnification", "false"), "# mine\r\nmagnification = false\r\nfuture_key = 3\r\n");
        assert_eq!(set_key("a = 1", "b", "2"), "a = 1\nb = 2\n");
    }

    #[test]
    fn writes_keep_other_keys() {
        let dir = std::env::temp_dir().join(format!("shz-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("settings.txt");
        write_value(&f, "a", "1").unwrap();
        write_value(&f, "b", "2").unwrap();
        write_value(&f, "a", "3").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a = 3\nb = 2\n");
        let _ = std::fs::remove_dir_all(dir);
    }
}
