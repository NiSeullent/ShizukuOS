//! The `.shztheme` text format: `key = value` lines, `#` comment lines, UTF-8. The first setting is `shztheme = 1`.
//! What a file leaves out keeps the built-in default.

use std::collections::HashSet;
use std::fmt::{self, Write as _};

use crate::palette::{self, Kind};
use crate::*;

pub const MAX_BYTES: usize = 32 * 1024;
const MAX_LINES: usize = 512;
const MAX_LINE: usize = 256;
const MAX_NAME: usize = 40;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    TooLarge,
    NotText,
    /// The file does not begin with `shztheme = 1`.
    NotATheme,
    /// A version this program does not know.
    Version,
    /// Line number (from 1) of a setting whose form or value is not accepted.
    Line(usize),
    /// A setting that appears twice.
    Repeated(usize),
    /// Text that could not be read in the named appearance.
    Unreadable(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => write!(f, "테마 파일이 너무 큽니다."),
            Error::NotText => write!(f, "테마 파일이 UTF-8 글이 아닙니다."),
            Error::NotATheme => write!(f, "ShizukuOS 테마 파일이 아닙니다."),
            Error::Version => write!(f, "이 버전에서 읽을 수 없는 테마 형식입니다."),
            Error::Line(n) => write!(f, "{n}번째 줄의 설정을 읽을 수 없습니다."),
            Error::Repeated(n) => write!(f, "{n}번째 줄의 설정이 두 번 나옵니다."),
            Error::Unreadable(mode) => {
                let mode = if *mode == "dark" { "다크" } else { "라이트" };
                write!(f, "{mode} 모드의 글자가 배경과 구분되지 않는 테마입니다.")
            }
        }
    }
}

impl std::error::Error for Error {}

fn hex(value: &str, digits: usize) -> Option<u32> {
    let h = value.strip_prefix('#')?;
    if h.len() != digits || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(h, 16).ok()
}

fn number(value: &str, min: u8, max: u8) -> Option<u8> {
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u8>().ok().filter(|n| (min..=max).contains(n))
}

fn set_name(value: &str) -> Option<String> {
    (!value.is_empty() && value.len() <= 32 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        .then(|| value.to_string())
}

/// A name that is safe to show: no control or text-direction characters.
fn display_name(value: &str) -> Option<String> {
    let hidden = |c: char| {
        c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    (!value.is_empty() && value.chars().count() <= MAX_NAME && !value.chars().any(hidden)).then(|| value.to_string())
}

/// Reads a theme file. Unknown keys are skipped, so a newer file still loads; a known key with a bad value rejects the
/// whole file.
pub fn parse(bytes: &[u8]) -> Result<Theme, Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.contains('\0') {
        return Err(Error::NotText);
    }
    let mut theme = Theme::default();
    let mut seen = HashSet::new();
    let mut versioned = false;
    // Accent-derived colours a file sets itself win over the derived ones, whatever the order of the lines.
    let mut explicit: Vec<(bool, usize, u32)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        if n > MAX_LINES {
            return Err(Error::TooLarge);
        }
        if raw.len() > MAX_LINE {
            return Err(Error::Line(n));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(if versioned { Error::Line(n) } else { Error::NotATheme });
        };
        let (key, value) = (key.trim(), value.trim());
        if !versioned {
            if key != "shztheme" {
                return Err(Error::NotATheme);
            }
            if value != "1" {
                return Err(Error::Version);
            }
            versioned = true;
            seen.insert(key);
            continue;
        }
        if !seen.insert(key) {
            return Err(Error::Repeated(n));
        }
        let ok = match key {
            "name" => display_name(value).map(|v| theme.name = v),
            "appearance" => Appearance::from_word(value).map(|v| theme.appearance = v),
            "auto.dark_from" => number(value, 0, 23).map(|v| theme.dark_from = v),
            "auto.light_from" => number(value, 0, 23).map(|v| theme.light_from = v),
            "layout" => Layout::from_word(value).map(|v| theme.layout = v),
            "buttons.side" => ButtonSide::from_word(value).map(|v| theme.button_side = v),
            "buttons.style" => ButtonStyle::from_word(value).map(|v| theme.button_style = v),
            "window.radius" => number(value, 0, RADIUS_MAX).map(|v| theme.window_radius = v),
            "glass" => number(value, 0, 100).map(|v| theme.glass = v),
            "animations" => match value {
                "true" => Some(theme.animations = true),
                "false" => Some(theme.animations = false),
                _ => None,
            },
            "cursor" => Cursor::from_word(value).map(|v| theme.cursor = v),
            "cursor.size" => number(value, 100, 200).map(|v| theme.cursor_size = v),
            "wallpaper" => set_name(value).map(|v| theme.wallpaper = v),
            "icons" => set_name(value).map(|v| theme.icons = v),
            "sounds" => Sounds::from_word(value).map(|v| theme.sounds = v),
            _ => match key.split_once('.') {
                Some((mode @ ("light" | "dark"), colour)) => match palette::index(colour) {
                    Some(index) => match palette::KEYS[index].1 {
                        Kind::Rgb => hex(value, 6),
                        Kind::Argb => hex(value, 8),
                        Kind::Byte => number(value, 0, 255).map(u32::from),
                    }
                    .map(|v| explicit.push((mode == "dark", index, v))),
                    None => Some(()),
                },
                _ => Some(()),
            },
        };
        if ok.is_none() {
            return Err(Error::Line(n));
        }
    }
    if !versioned {
        return Err(Error::NotATheme);
    }
    let accent = palette::index("accent").unwrap_or(0);
    for &(dark, _, value) in explicit.iter().filter(|e| e.1 == accent) {
        theme.set_accent(dark, value);
    }
    for &(dark, index, value) in &explicit {
        let p = if dark { &mut theme.dark } else { &mut theme.light };
        p.0[index] = value;
    }
    match theme.unreadable() {
        Some(mode) => Err(Error::Unreadable(mode)),
        None => Ok(theme),
    }
}

/// Writes every setting, so the file means the same on a build with other defaults.
pub fn export(theme: &Theme) -> String {
    let mut out = String::from("# ShizukuOS 테마\nshztheme = 1\n");
    let name = display_name(theme.name.trim()).unwrap_or_else(|| "내 테마".into());
    let _ = write!(
        out,
        "name = {name}\nappearance = {}\nauto.dark_from = {}\nauto.light_from = {}\nlayout = {}\nbuttons.side = {}\n\
         buttons.style = {}\nwindow.radius = {}\nglass = {}\nanimations = {}\ncursor = {}\ncursor.size = {}\n\
         wallpaper = {}\nicons = {}\nsounds = {}\n",
        theme.appearance.word(),
        theme.dark_from,
        theme.light_from,
        theme.layout.word(),
        theme.button_side.word(),
        theme.button_style.word(),
        theme.window_radius,
        theme.glass,
        theme.animations,
        theme.cursor.word(),
        theme.cursor_size,
        theme.wallpaper,
        theme.icons,
        theme.sounds.word(),
    );
    for (mode, p) in [("light", &theme.light), ("dark", &theme.dark)] {
        out.push('\n');
        for ((key, kind), value) in palette::KEYS.iter().zip(p.0) {
            let _ = match kind {
                Kind::Rgb => writeln!(out, "{mode}.{key} = #{value:06x}"),
                Kind::Argb => writeln!(out, "{mode}.{key} = #{value:08x}"),
                Kind::Byte => writeln!(out, "{mode}.{key} = {value}"),
            };
        }
    }
    out
}
