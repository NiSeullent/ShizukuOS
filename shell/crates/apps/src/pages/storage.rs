use std::sync::mpsc::{Receiver, channel};

use macrust_ui::files::format::{self, Lang};
use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine::{self, Volume};
use crate::ops;

/// What is in every drive's trash.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
struct Trash {
    items: usize,
    bytes: u64,
}

enum Report {
    /// The trash, and the temporary folder (None where there is none to clean).
    Counted(Trash, Option<Trash>),
    Emptied { failed: usize },
}

/// What a clean-up button removes.
#[derive(Clone, Copy, PartialEq)]
enum Clean {
    Trash,
    Temp,
}

#[derive(Default)]
pub struct Storage {
    volumes: Vec<Volume>,
    trash: Option<Trash>,
    temp: Option<Trash>,
    working: Option<Receiver<Report>>,
    emptying: Option<Clean>,
    /// Refreshes left before the trash is counted again.
    wait: u32,
}

fn trash_roots(volumes: &[Volume]) -> Vec<std::path::PathBuf> {
    volumes.iter().filter_map(|v| ops::trash_root(&v.root())).collect()
}

fn count(roots: &[std::path::PathBuf]) -> Trash {
    let mut t = Trash::default();
    for root in roots {
        for item in ops::list_trash(root) {
            t.items += 1;
            t.bytes += ops::size_of(&item.path, &ops::Progress::default()).unwrap_or(0);
        }
    }
    t
}

/// The account's temporary folder, only where it is what the system makes for a signed-in account
/// ("X:\Users\<uid>\Temp"): nothing else is ever cleaned, whatever TEMP says.
fn temp_folder(temp: &str) -> Option<std::path::PathBuf> {
    let parts: Vec<&str> = temp.trim_end_matches('\\').split('\\').collect();
    let [drive, users, uid, leaf] = parts[..] else { return None };
    (drive.len() == 2
        && drive.ends_with(':')
        && users.eq_ignore_ascii_case("Users")
        && !uid.is_empty()
        && uid.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && leaf.eq_ignore_ascii_case("Temp"))
    .then(|| std::path::PathBuf::from(temp))
}

fn temp_dir() -> Option<std::path::PathBuf> {
    temp_folder(&std::env::var("TEMP").ok()?)
}

fn count_temp(dir: &std::path::Path) -> Trash {
    let mut t = Trash::default();
    for item in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        t.items += 1;
        t.bytes += ops::size_of(&item.path(), &ops::Progress::default()).unwrap_or(0);
    }
    t
}

/// Deletes what is in the folder, not the folder. Returns how many items stayed (in use, or not allowed).
fn clear_folder(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|item| ops::remove_tree(&item.path(), &ops::Progress::default()).is_err())
        .count()
}

fn size(bytes: u64) -> String {
    format::size(bytes, Lang::Ko)
}

impl Storage {
    fn start(&mut self, clean: Option<Clean>) {
        let roots = trash_roots(&self.volumes);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let failed = match clean {
                Some(Clean::Trash) => Some(
                    roots
                        .iter()
                        .flat_map(|r| ops::list_trash(r))
                        .filter(|item| ops::purge(item, &ops::Progress::default()).is_err())
                        .count(),
                ),
                Some(Clean::Temp) => temp_dir().map(|d| clear_folder(&d)),
                None => None,
            };
            if let Some(failed) = failed {
                let _ = tx.send(Report::Emptied { failed });
            }
            let _ = tx.send(Report::Counted(count(&roots), temp_dir().map(|d| count_temp(&d))));
        });
        self.working = Some(rx);
        self.emptying = clean;
    }
}

impl PageSource for Storage {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "storage",
            title: "저장 공간",
            summary: "드라이브의 남은 공간을 보고 휴지통과 임시 파일을 비웁니다.",
            section: Section::System,
            order: 3,
            color: 0x6E6E76,
            icon: Icon::Storage,
            keywords: "디스크 드라이브 용량 휴지통 임시 파일 정리 disk drive space trash storage temp cleanup",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let drives: Vec<Row> = self
            .volumes
            .iter()
            .map(|v| {
                let used = if v.total == 0 { 0.0 } else { (v.total - v.free.min(v.total)) as f32 / v.total as f32 };
                let detail = if v.ram {
                    "RAM 디스크라서 전원을 끄면 사라집니다.".to_string()
                } else {
                    v.file_system.clone()
                };
                Row::usage(v.title(), used, format!("{} 중 {} 사용 가능", size(v.total), size(v.free))).note(detail)
            })
            .collect();
        let drives =
            if drives.is_empty() { vec![Row::info("디스크", "찾은 드라이브가 없습니다")] } else { drives };
        let shown = |what: Option<Trash>, emptying: bool| match what {
            _ if emptying => ("비우는 중…".to_string(), false),
            None => ("계산 중…".to_string(), false),
            Some(t) if t.items == 0 => ("비어 있음".to_string(), false),
            Some(t) => (format!("{}개 항목, {}", t.items, size(t.bytes)), true),
        };
        let (trash, empty) = shown(self.trash, self.emptying == Some(Clean::Trash));
        let (temp, clean) = shown(self.temp, self.emptying == Some(Clean::Temp));
        let idle = self.emptying.is_none();
        vec![
            Group::titled("드라이브", drives),
            Group::titled(
                "휴지통",
                vec![
                    Row::info("휴지통에 있는 것", trash),
                    Row::button("storage.empty_trash", "휴지통 비우기", "비우기")
                        .note("휴지통의 파일은 되돌릴 수 없게 지워집니다.")
                        .destructive("휴지통의 모든 파일을 영구히 지울까요?")
                        .enabled(empty && idle),
                ],
            ),
            Group::titled(
                "임시 파일",
                vec![
                    Row::info("임시 폴더에 있는 것", temp),
                    Row::button("storage.clean_temp", "임시 파일 지우기", "지우기")
                        .note("앱이 작업 중에 만든 파일입니다. 사용 중인 파일은 남습니다.")
                        .destructive("임시 폴더의 파일을 모두 지울까요?")
                        .enabled(clean && idle),
                ],
            ),
        ]
    }

    fn action(&mut self, id: &str, _: &str, _: &mut Values) -> Result<Option<String>, String> {
        let clean = match id {
            "storage.empty_trash" => Clean::Trash,
            "storage.clean_temp" => Clean::Temp,
            _ => return Err("알 수 없는 동작입니다.".to_string()),
        };
        self.start(Some(clean));
        Ok(None)
    }

    fn refresh(&mut self) -> bool {
        let volumes = machine::volumes();
        let mut changed = volumes != self.volumes;
        self.volumes = volumes;
        let reports: Vec<Report> = self.working.iter().flat_map(|rx| rx.try_iter()).collect();
        for r in reports {
            changed = true;
            match r {
                Report::Emptied { failed } => {
                    self.emptying = None;
                    if failed > 0 {
                        // Counted again below; what stayed is shown.
                        self.wait = 0;
                    }
                }
                Report::Counted(t, temp) => {
                    self.trash = Some(t);
                    self.temp = temp;
                    self.working = None;
                    self.wait = 10;
                }
            }
        }
        if self.working.is_none() {
            if self.wait == 0 {
                self.start(None);
            } else {
                self.wait -= 1;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_account_temp_folder_is_cleaned() {
        assert!(temp_folder("D:\\Users\\1000\\Temp").is_some());
        assert!(temp_folder("C:\\Users\\1000\\Temp\\").is_some());
        for other in ["C:\\", "C:\\Temp", "D:\\Users\\1000", "D:\\Users\\..\\Temp", "D:\\Users\\1000\\Documents", "Users\\1000\\Temp"] {
            assert_eq!(temp_folder(other), None, "{other}");
        }
    }

    #[test]
    fn clearing_keeps_the_folder() {
        let dir = std::env::temp_dir().join(format!("shz-clean-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), "a").unwrap();
        std::fs::write(dir.join("sub").join("b"), "bb").unwrap();
        assert_eq!(count_temp(&dir), Trash { items: 2, bytes: 3 });
        assert_eq!(clear_folder(&dir), 0);
        assert!(dir.is_dir());
        assert_eq!(count_temp(&dir), Trash::default());
        std::fs::remove_dir(&dir).unwrap();
    }
}
