use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};

use macrust_ui::gfx::Image;
use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Tile, Values};
use macrust_ui::tiny_skia::Pixmap;

/// The pictures the image installs: `<name>-light.jpg` and `-dark.jpg`.
const FOLDER: &str = r"C:\SHZ\WALL";

fn label(name: &str) -> String {
    match name {
        "drop" => "물방울".to_string(),
        "aurora" => "오로라".to_string(),
        "ember" => "노을".to_string(),
        _ => name.to_string(),
    }
}

/// `(name, path of the light picture)`, the default first.
fn installed() -> Vec<(String, std::path::PathBuf)> {
    let mut found: Vec<_> = std::fs::read_dir(FOLDER)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let file = e.file_name().to_string_lossy().to_ascii_lowercase();
            let name = file.strip_suffix("-light.jpg")?.to_string();
            Some((name, e.path()))
        })
        .collect();
    found.sort_by_key(|(name, _)| (name != "drop", name.clone()));
    found
}

#[derive(Default)]
pub struct Wallpaper {
    tiles: Vec<Tile>,
    thumbnails: Option<Receiver<(String, Pixmap)>>,
}

impl Wallpaper {
    /// Lists the pictures and decodes them on a thread: large JPEGs are slow.
    fn load(&mut self) {
        let files = installed();
        self.tiles =
            files.iter().map(|(name, _)| Tile { value: name.clone(), label: label(name), image: None }).collect();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (name, path) in files {
                let Some(pm) = std::fs::read(path).ok().and_then(|b| crate::images::decode(&b, 256)) else { continue };
                if tx.send((name, pm)).is_err() {
                    return;
                }
            }
        });
        self.thumbnails = Some(rx);
    }
}

impl PageSource for Wallpaper {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "wallpaper",
            title: "배경화면",
            summary: "바탕 화면의 그림을 고릅니다. 라이트·다크 모드에 맞는 그림이 쓰입니다.",
            section: Section::Personal,
            order: 2,
            color: 0x32ADE6,
            icon: Icon::Wallpaper,
            keywords: "바탕화면 사진 그림 wallpaper background",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("wallpaper", "drop")]
    }

    fn groups(&self, values: &Values) -> Vec<Group> {
        let pictures = if self.tiles.is_empty() {
            Row::info("배경화면", "설치된 배경화면이 없습니다")
        } else {
            Row::gallery("wallpaper", self.tiles.clone())
        };
        let mut shown = vec![pictures];
        // A picture of one's own has no tile to mark, so name it.
        if let Some((_, file)) = values.get("wallpaper").rsplit_once('\\') {
            shown.push(Row::info("지금 쓰는 내 사진", file));
        }
        vec![
            Group::new(shown),
            Group::new(vec![
                Row::submit_text("wallpaper.file", "내 사진 쓰기", r"C:\사진\바다.jpg", "쓰기")
                    .note("JPEG 파일의 전체 경로를 적습니다. 파일 앱의 정보 창에서 경로를 볼 수 있습니다.")
                    .max_len(260),
            ]),
        ]
    }

    fn action(&mut self, id: &str, input: &str, values: &mut Values) -> Result<Option<String>, String> {
        if id != "wallpaper.file" {
            return Err("알 수 없는 동작입니다.".to_string());
        }
        let path = input.trim().trim_matches('"');
        let lower = path.to_ascii_lowercase();
        if !(lower.ends_with(".jpg") || lower.ends_with(".jpeg")) {
            return Err("JPEG 파일(.jpg)만 쓸 수 있습니다.".to_string());
        }
        // The shell takes a path only with its drive letter.
        if path.as_bytes().get(1..3) != Some(br":\".as_slice()) {
            return Err(r"드라이브부터 적어 주세요. 예: C:\사진\바다.jpg".to_string());
        }
        std::fs::metadata(path).map_err(|_| "그 파일을 찾을 수 없습니다.".to_string())?;
        values.set("wallpaper", path);
        Ok(Some("배경화면을 바꿨습니다.".to_string()))
    }

    fn refresh(&mut self) -> bool {
        if self.thumbnails.is_none() {
            self.load();
        }
        let mut changed = false;
        for (name, pm) in self.thumbnails.iter().flat_map(|rx| rx.try_iter()) {
            if let Some(t) = self.tiles.iter_mut().find(|t| t.value == name) {
                t.image = Some(Rc::new(Image::new(pm)));
                changed = true;
            }
        }
        changed
    }
}
