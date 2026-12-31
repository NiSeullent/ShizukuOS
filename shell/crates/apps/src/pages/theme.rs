use std::path::{Path, PathBuf};

use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};
use shz_theme::{Layout, Theme, builtin};

use crate::theme::{self, ACCENT, CUSTOM, DEFAULT, GLASS, THEME};

/// Accent colours offered on top of a theme's own.
const ACCENTS: [(&str, &str, u32); 7] = [
    ("#0a6cf5", "파랑", 0x0A6CF5),
    ("#8e44ec", "보라", 0x8E44EC),
    ("#e0457b", "분홍", 0xE0457B),
    ("#d9591f", "주황", 0xD9591F),
    ("#0f8f83", "청록", 0x0F8F83),
    ("#3a8f3a", "초록", 0x3A8F3A),
    ("#6e6e73", "회색", 0x6E6E73),
];

/// The desktop shell applies what is chosen here; this page keeps the choice
/// and the person's own theme files.
pub struct Themes {
    folder: PathBuf,
    /// Built-in ones first. Read again after a change, not on every draw.
    list: Vec<(String, Theme)>,
}

impl Default for Themes {
    fn default() -> Self {
        Self::in_folder(theme::folder())
    }
}

fn layout_name(layout: Layout) -> &'static str {
    match layout {
        Layout::Dock => "메뉴 막대와 Dock",
        Layout::Taskbar => "아래 작업 표시줄",
        Layout::TopBar => "상단 바와 숨는 Dock",
    }
}

/// A full Windows path typed by the person.
fn typed_path(input: &str) -> Result<&str, String> {
    let path = input.trim().trim_matches('"');
    if path.as_bytes().get(1..3) != Some(br":\".as_slice()) && !Path::new(path).is_absolute() {
        return Err(r"드라이브부터 적어 주세요. 예: C:\테마\바다.shztheme".to_string());
    }
    Ok(path)
}

impl Themes {
    fn in_folder(folder: PathBuf) -> Self {
        let mut page = Self { folder, list: Vec::new() };
        page.reload();
        page
    }

    fn reload(&mut self) {
        self.list = builtin::IDS.iter().filter_map(|&id| Some((id.to_string(), builtin::get(id)?))).collect();
        self.list.extend(theme::custom(&self.folder));
    }

    fn chosen(&self, values: &Values) -> Theme {
        let id = values.get(THEME);
        self.list.iter().find(|t| t.0 == id).map(|t| t.1.clone()).unwrap_or_default()
    }

    /// Makes a new theme of the person's own the chosen one.
    fn choose(&mut self, id: String, values: &mut Values) {
        self.reload();
        values.set(THEME, id);
        values.set(ACCENT, "");
        values.set(GLASS, "100");
    }
}

impl PageSource for Themes {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "theme",
            title: "테마",
            summary: "색, 창 단추, 화면 배치, 배경화면, 커서, 소리를 한 번에 바꿉니다.",
            section: Section::Personal,
            order: 0,
            color: 0xAF52DE,
            icon: Icon::Theme,
            keywords: "테마 색 강조색 유리 배치 작업 표시줄 상단 바 가져오기 내보내기 theme accent layout",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[(THEME, DEFAULT), (ACCENT, ""), (GLASS, "100")]
    }

    fn groups(&self, values: &Values) -> Vec<Group> {
        let chosen = self.chosen(values);
        let names: Vec<(String, String)> = self.list.iter().map(|(id, t)| (id.clone(), t.name.clone())).collect();
        let own = (chosen.light.get("accent"), "테마 색");
        let mut swatches = vec![("", own.1, own.0)];
        swatches.extend(ACCENTS);
        let mut mine = vec![
            Row::submit_text("theme.save", "지금 모습 저장", "새 테마 이름", "저장").max_len(40),
            Row::submit_text("theme.import", "가져오기", r"C:\테마\바다.shztheme", "가져오기").max_len(260),
            Row::submit_text("theme.export", "내보내기", r"C:\테마\내보낼-이름.shztheme", "내보내기").max_len(260),
        ];
        if values.get(THEME).starts_with(CUSTOM) {
            mine.push(Row::button("theme.delete", "이 테마 지우기", "지우기").destructive("이 테마 파일을 지울까요?"));
        }
        vec![
            Group::new(vec![
                Row::choice(THEME, "테마", &names),
                Row::info("화면 배치", layout_name(chosen.layout)),
            ]),
            Group::titled(
                "바꿔 쓰기",
                vec![
                    Row::swatches(ACCENT, "강조색", &swatches),
                    Row::slider(GLASS, "유리 세기", 0.0, 100.0, "%").step(5.0).note("0%는 유리를 불투명하게 만듭니다."),
                ],
            ),
            Group::titled("내 테마", mine).footer("테마 파일은 색과 설정 이름만 담습니다. 프로그램은 들어 있지 않습니다."),
        ]
    }

    fn action(&mut self, id: &str, input: &str, values: &mut Values) -> Result<Option<String>, String> {
        match id {
            "theme.save" => {
                let name = input.trim();
                if name.is_empty() {
                    return Err("테마 이름을 적어 주세요.".to_string());
                }
                let mut mine = theme::current(values, &self.folder);
                mine.name = name.to_string();
                let id = theme::add(&mine, &self.folder)?;
                self.choose(id, values);
                Ok(Some(format!("'{name}' 테마를 저장했습니다.")))
            }
            "theme.import" => {
                let read = theme::read(Path::new(typed_path(input)?))?;
                let id = theme::add(&read, &self.folder)?;
                self.choose(id, values);
                Ok(Some(format!("'{}' 테마를 가져왔습니다.", read.name)))
            }
            "theme.export" => {
                let path = typed_path(input)?;
                if !path.to_ascii_lowercase().ends_with(".shztheme") {
                    return Err("파일 이름은 .shztheme으로 끝나야 합니다.".to_string());
                }
                theme::write_new(Path::new(path), &theme::current(values, &self.folder)).map_err(|e| {
                    match e.kind() {
                        std::io::ErrorKind::AlreadyExists => "그 이름의 파일이 이미 있습니다.",
                        _ => "그 위치에 저장할 수 없습니다.",
                    }
                    .to_string()
                })?;
                Ok(Some("테마를 내보냈습니다.".to_string()))
            }
            "theme.delete" => {
                theme::remove(values.get(THEME), &self.folder)?;
                self.choose(DEFAULT.to_string(), values);
                Ok(Some("테마를 지웠습니다.".to_string()))
            }
            _ => Err("알 수 없는 동작입니다.".to_string()),
        }
    }

    /// The folder may change behind the window (the Files app).
    fn sync(&mut self, _: &mut Values) {
        self.reload();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_export_import_and_delete() {
        let dir = std::env::temp_dir().join(format!("shz-themes-page-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut page = Themes::in_folder(dir.join("own"));
        let mut values = Values::parse("theme = aurora\ntheme_accent = #e0457b\ntheme_glass = 40");
        page.action("theme.save", "바다", &mut values).unwrap();
        assert_eq!((values.get(THEME), values.get(ACCENT), values.get(GLASS)), ("custom:바다", "", "100"));
        // What was chosen on top is part of the saved theme.
        assert_eq!(page.chosen(&values).light.get("accent"), 0xE0457B);

        let out = dir.join("out.shztheme");
        let out = out.to_str().unwrap();
        page.action("theme.export", out, &mut values).unwrap();
        assert!(page.action("theme.export", out, &mut values).is_err(), "an existing file is kept");
        assert!(page.action("theme.export", "out.shztheme", &mut values).is_err(), "a full path is asked for");
        page.action("theme.import", out, &mut values).unwrap();
        assert_eq!(values.get(THEME), "custom:바다-2");
        page.action("theme.delete", "", &mut values).unwrap();
        assert_eq!(values.get(THEME), DEFAULT);
        assert_eq!(page.list.len(), builtin::IDS.len() + 1);
        assert!(page.action("theme.delete", "", &mut values).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
