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
    Counted(Trash),
    Emptied { failed: usize },
}

#[derive(Default)]
pub struct Storage {
    volumes: Vec<Volume>,
    trash: Option<Trash>,
    working: Option<Receiver<Report>>,
    emptying: bool,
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

fn size(bytes: u64) -> String {
    format::size(bytes, Lang::Ko)
}

impl Storage {
    fn start(&mut self, empty: bool) {
        let roots = trash_roots(&self.volumes);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            if empty {
                let failed = roots
                    .iter()
                    .flat_map(|r| ops::list_trash(r))
                    .filter(|item| ops::purge(item, &ops::Progress::default()).is_err())
                    .count();
                let _ = tx.send(Report::Emptied { failed });
            }
            let _ = tx.send(Report::Counted(count(&roots)));
        });
        self.working = Some(rx);
        self.emptying = empty;
    }
}

impl PageSource for Storage {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "storage",
            title: "저장 공간",
            summary: "드라이브의 남은 공간을 보고 휴지통을 비웁니다.",
            section: Section::System,
            order: 3,
            color: 0x6E6E76,
            icon: Icon::Storage,
            keywords: "디스크 드라이브 용량 휴지통 disk drive space trash storage",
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
        let (trash, empty) = match self.trash {
            _ if self.emptying => ("비우는 중…".to_string(), false),
            None => ("계산 중…".to_string(), false),
            Some(t) if t.items == 0 => ("비어 있음".to_string(), false),
            Some(t) => (format!("{}개 항목, {}", t.items, size(t.bytes)), true),
        };
        vec![
            Group::titled("드라이브", drives),
            Group::titled(
                "휴지통",
                vec![
                    Row::info("휴지통에 있는 것", trash),
                    Row::button("storage.empty_trash", "휴지통 비우기", "비우기")
                        .note("휴지통의 파일은 되돌릴 수 없게 지워집니다.")
                        .destructive("휴지통의 모든 파일을 영구히 지울까요?")
                        .enabled(empty),
                ],
            ),
        ]
    }

    fn action(&mut self, id: &str, _: &str, _: &mut Values) -> Result<Option<String>, String> {
        if id != "storage.empty_trash" {
            return Err("알 수 없는 동작입니다.".to_string());
        }
        self.start(true);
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
                    self.emptying = false;
                    if failed > 0 {
                        // Counted again below; what stayed is shown.
                        self.wait = 0;
                    }
                }
                Report::Counted(t) => {
                    self.trash = Some(t);
                    self.working = None;
                    self.wait = 10;
                }
            }
        }
        if self.working.is_none() {
            if self.wait == 0 {
                self.start(false);
            } else {
                self.wait -= 1;
            }
        }
        changed
    }
}
