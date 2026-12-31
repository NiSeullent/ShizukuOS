use shz_theme::{builtin, export, parse, Appearance, Error, Theme, KERNEL_BYTES, MAX_BYTES};

#[test]
fn built_ins_are_readable_distinct_and_survive_a_round_trip() {
    let themes: Vec<Theme> = builtin::IDS.iter().map(|id| builtin::get(id).expect(id)).collect();
    for (i, t) in themes.iter().enumerate() {
        assert_eq!(t.unreadable(), None, "{}", builtin::IDS[i]);
        assert_eq!(parse(export(t).as_bytes()).as_ref(), Ok(t), "{}", builtin::IDS[i]);
        for other in &themes[..i] {
            assert_ne!(t.to_kernel(), other.to_kernel(), "{}", builtin::IDS[i]);
            assert_ne!(t.name, other.name);
        }
    }
    assert_eq!(builtin::get("nope"), None);
}

#[test]
fn a_short_file_changes_only_what_it_says() {
    let t = parse("\u{feff}# mine\r\nshztheme = 1\r\nname = 바다\r\nglass = 30\r\nlight.accent = #008060\r\nfuture.key = 7\r\n".as_bytes())
        .unwrap();
    assert_eq!(t.name, "바다");
    assert_eq!(t.glass, 30);
    assert_eq!(t.light.get("accent"), 0x008060);
    assert_ne!(t.light.get("accent_hover"), Theme::default().light.get("accent_hover"));
    assert_eq!(t.dark, Theme::default().dark);
}

#[test]
fn an_explicit_colour_beats_the_one_derived_from_the_accent_in_either_order() {
    let a = parse(b"shztheme = 1\nlight.select = #eeeeee\nlight.accent = #aa0000\n").unwrap();
    let b = parse(b"shztheme = 1\nlight.accent = #aa0000\nlight.select = #eeeeee\n").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.light.get("select"), 0xeeeeee);
}

#[test]
fn refuses_what_it_should() {
    let line = |body: &str| parse(format!("shztheme = 1\n{body}\n").as_bytes());
    assert_eq!(parse(b""), Err(Error::NotATheme));
    assert_eq!(parse(b"name = x\n"), Err(Error::NotATheme));
    assert_eq!(parse(b"shztheme = 2\n"), Err(Error::Version));
    assert_eq!(parse(&[0xff, 0xfe, 0]), Err(Error::NotText));
    assert_eq!(parse(&vec![b'#'; MAX_BYTES + 1]), Err(Error::TooLarge));
    assert_eq!(parse("shztheme = 1\n".repeat(600).as_bytes()), Err(Error::Repeated(2)));
    assert_eq!(parse(("shztheme = 1\n".to_string() + &"#\n".repeat(600)).as_bytes()), Err(Error::TooLarge));
    for bad in [
        "wallpaper = ..\\..\\secret",
        "wallpaper = C:\\x.jpg",
        "icons = a/b",
        "sounds = C:\\boom.wav",
        "glass = 101",
        "glass = -1",
        "glass = 1e1",
        "window.radius = 999999999999",
        "cursor.size = 5000",
        "light.text = red",
        "light.text = #12345",
        "light.glass_dock = #123456",
        "name = a\u{202e}b",
        "name =",
        "layout = windows",
    ] {
        assert_eq!(line(bad), Err(Error::Line(2)), "{bad}");
    }
    assert_eq!(line("glass = 1\nglass = 2"), Err(Error::Repeated(3)));
    assert_eq!(line(&format!("name = {}", "x".repeat(300))), Err(Error::Line(2)));
    assert_eq!(line("light.text = #ffffff"), Err(Error::Unreadable("light")));
    assert_eq!(line("dark.window = #f2f2f4"), Err(Error::Unreadable("dark")));
}

/// Random damage to a good file never panics, and whatever is accepted can be used and written back.
#[test]
fn mutated_files() {
    let good = export(&builtin::get("sunset").unwrap()).into_bytes();
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    for _ in 0..20_000 {
        let mut data = good.clone();
        for _ in 0..1 + next(8) {
            let at = next(data.len());
            match next(5) {
                0 => data[at] = next(256) as u8,
                1 => {
                    let bytes = b"=#\n.-0123456789abcdef ";
                    data.insert(at, bytes[next(bytes.len())]);
                }
                2 => {
                    data.remove(at);
                }
                3 => data.truncate(at),
                _ => {
                    let from = next(data.len());
                    let piece: Vec<u8> = data[from..(from + next(80)).min(data.len())].to_vec();
                    data.splice(at..at, piece);
                }
            }
            if data.is_empty() {
                break;
            }
        }
        if let Ok(t) = parse(&data) {
            assert_eq!(t.to_kernel().len(), KERNEL_BYTES);
            assert!(t.glass <= 100 && t.window_radius <= 20 && (100..=200).contains(&t.cursor_size));
            assert_eq!(parse(export(&t).as_bytes()), Ok(t));
        }
    }
}

#[test]
fn automatic_appearance_follows_the_hours() {
    let mut t = Theme { appearance: Appearance::Auto, ..Theme::default() };
    assert!(t.is_dark(19) && t.is_dark(23) && t.is_dark(0) && t.is_dark(6));
    assert!(!t.is_dark(7) && !t.is_dark(12) && !t.is_dark(18));
    (t.dark_from, t.light_from) = (1, 5);
    assert!(t.is_dark(1) && t.is_dark(4) && !t.is_dark(5) && !t.is_dark(0));
}

/// The bytes must be the ones the C headers describe.
#[test]
fn kernel_structure_matches_the_c_headers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let source = dir.join("theme_abi.c");
    let exe = dir.join("theme_abi");
    std::fs::write(
        &source,
        r#"#include <stdio.h>
#include "shztheme.h"
int main(void)
{
    static const shz_theme_t t = SHZ_THEME_INIT;
    if (!shz_theme_valid(&t)) {
        return 1;
    }
    fwrite(&t, sizeof t, 1, stdout);
    return 0;
}
"#,
    )
    .unwrap();
    let built = std::process::Command::new("cc")
        .args(["-std=gnu11", "-Wall", "-Werror", "-I"])
        .arg(root.join("shizukudos/win64/include"))
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status();
    let Ok(status) = built else {
        eprintln!("skipped: no C compiler");
        return;
    };
    assert!(status.success());
    let out = std::process::Command::new(&exe).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, Theme::default().to_kernel());
}
