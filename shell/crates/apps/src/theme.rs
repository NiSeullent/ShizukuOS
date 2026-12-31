//! The theme in force: a built-in one or one of the person's own files, with
//! their accent and glass choices on top. Settings shows it and the shell
//! applies it, from the same settings.txt keys.

use std::io::Read;
use std::path::{Path, PathBuf};

use macrust_ui::settings::Values;
use shz_theme::{MAX_BYTES, Theme, builtin};

/// Which theme: a built-in id or `custom:<file stem>`.
pub const THEME: &str = "theme";
/// `#rrggbb` in place of the theme's accent colour; empty keeps it.
pub const ACCENT: &str = "theme_accent";
/// Percent of the theme's glass strength.
pub const GLASS: &str = "theme_glass";
pub const DEFAULT: &str = "shizuku";
pub const CUSTOM: &str = "custom:";
const EXTENSION: &str = "shztheme";

/// Where the person's own themes live.
pub fn folder() -> PathBuf {
    crate::data_dir().join("themes")
}

/// A file name made from a theme's name. It can never be a path.
pub fn stem(name: &str) -> String {
    let kept: String = name
        .trim()
        .chars()
        .filter_map(|c| match c {
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            ' ' => Some('-'),
            _ => None,
        })
        .take(40)
        .collect();
    let device = ["con", "prn", "aux", "nul"].iter().any(|d| kept.eq_ignore_ascii_case(d))
        || (kept.len() == 4 && kept.is_ascii() && ["com", "lpt"].iter().any(|d| kept[..3].eq_ignore_ascii_case(d)));
    if kept.is_empty() || device { "theme".to_string() } else { kept }
}

/// Reads a theme file someone else may have written.
pub fn read(path: &Path) -> Result<Theme, String> {
    let file = std::fs::File::open(path).map_err(|_| "그 파일을 열 수 없습니다.".to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|_| "그 파일을 읽을 수 없습니다.".to_string())?;
    shz_theme::parse(&bytes).map_err(|e| e.to_string())
}

/// `(id, theme)` of the person's own themes; files that do not parse are left out.
pub fn custom(dir: &Path) -> Vec<(String, Theme)> {
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case(EXTENSION)))
        .filter_map(|e| {
            let id = format!("{CUSTOM}{}", e.path().file_stem()?.to_str()?);
            Some((id, read(&e.path()).ok()?))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn custom_path(id: &str, dir: &Path) -> Option<PathBuf> {
    let name = id.strip_prefix(CUSTOM)?;
    (stem(name) == name).then(|| dir.join(format!("{name}.{EXTENSION}")))
}

/// The theme `id` names, or the default one when it is gone or broken.
pub fn load(id: &str, dir: &Path) -> Theme {
    builtin::get(id).or_else(|| custom_path(id, dir).and_then(|p| read(&p).ok())).unwrap_or_default()
}

/// `#rrggbb` as a number.
pub fn colour(text: &str) -> Option<u32> {
    let hex = text.strip_prefix('#')?;
    (hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u32::from_str_radix(hex, 16).ok()).flatten()
}

/// The theme the settings ask for, with the person's own choices applied.
pub fn current(values: &Values, dir: &Path) -> Theme {
    let mut theme = load(values.get(THEME), dir);
    if let Some(rgb) = colour(values.get(ACCENT)) {
        theme.set_accent(false, rgb);
        theme.set_accent(true, rgb);
    }
    if let Ok(percent) = values.get(GLASS).parse::<f32>()
        && percent.is_finite()
    {
        theme.glass = (f32::from(theme.glass) * percent.clamp(0.0, 100.0) / 100.0).round() as u8;
    }
    theme
}

/// The settings.txt values that change the colours.
pub fn colour_key(values: &Values) -> [String; 3] {
    [THEME, ACCENT, GLASS].map(|k| values.get(k).to_string())
}

/// Draws this process in the colours of the theme the settings ask for.
pub fn use_colours(values: &Values) {
    let bytes = current(values, &folder()).to_kernel();
    // The default theme is the built-in design; drawing it from the tokens keeps it exact.
    macrust_ui::theme::use_theme((bytes != Theme::default().to_kernel()).then_some(&bytes));
}

/// Writes `theme` as `<name>.shztheme` into `dir` and returns its id. An
/// existing file of that name is kept: the new one gets a number.
pub fn add(theme: &Theme, dir: &Path) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|_| "테마 폴더를 만들 수 없습니다.".to_string())?;
    let base = stem(&theme.name);
    for n in 1..100 {
        let name = if n == 1 { base.clone() } else { format!("{base}-{n}") };
        match write_new(&dir.join(format!("{name}.{EXTENSION}")), theme) {
            Ok(()) => return Ok(format!("{CUSTOM}{name}")),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("테마를 저장할 수 없습니다.".to_string()),
        }
    }
    Err("같은 이름의 테마가 너무 많습니다.".to_string())
}

/// Writes to a file that does not exist yet.
pub fn write_new(path: &Path, theme: &Theme) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(shz_theme::export(theme).as_bytes())
}

/// Removes one of the person's own themes.
pub fn remove(id: &str, dir: &Path) -> Result<(), String> {
    let path = custom_path(id, dir).ok_or_else(|| "기본 테마는 지울 수 없습니다.".to_string())?;
    std::fs::remove_file(path).map_err(|_| "테마를 지울 수 없습니다.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("shz-theme-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_name_never_becomes_a_path_or_a_device() {
        assert_eq!(stem(r"..\..\Windows\x"), "Windowsx");
        assert_eq!(stem("내 테마/1"), "내-테마1");
        assert_eq!(stem("CON"), "theme");
        assert_eq!(stem("lpt1"), "theme");
        assert_eq!(stem("../.."), "theme");
        assert!(custom_path(r"custom:..\boot", Path::new("d")).is_none());
    }

    #[test]
    fn own_themes_are_kept_apart_and_broken_ones_left_out() {
        let dir = scratch("own");
        let mut theme = builtin::get("sunset").unwrap();
        theme.name = "바다".into();
        let first = add(&theme, &dir).unwrap();
        let second = add(&theme, &dir).unwrap();
        assert_eq!((first.as_str(), second.as_str()), ("custom:바다", "custom:바다-2"));
        std::fs::write(dir.join("bad.shztheme"), "not a theme").unwrap();
        assert_eq!(custom(&dir).len(), 2);
        assert_eq!(load(&first, &dir).wallpaper, "ember");
        remove(&first, &dir).unwrap();
        assert_eq!(load(&first, &dir), Theme::default());
        assert!(remove("sunset", &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accent_and_glass_go_on_top_of_the_theme() {
        let mut values = Values::parse("theme = sunset\ntheme_accent = #112233\ntheme_glass = 50");
        let dir = scratch("none");
        let theme = current(&values, &dir);
        assert_eq!(theme.light.get("accent"), 0x112233);
        assert_eq!(theme.glass, builtin::get("sunset").unwrap().glass / 2);
        values.set(ACCENT, "");
        values.set(GLASS, "nonsense");
        assert_eq!(current(&values, &dir), builtin::get("sunset").unwrap());
    }
}
