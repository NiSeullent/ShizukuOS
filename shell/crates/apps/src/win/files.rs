//! The Files process: `--files [folder]`. macRust's Finder window on plain
//! Win32. Listing, searching, icons and file operations run on worker threads
//! that send [`Work`] back and post a message; everything that changes a disk
//! goes through [`crate::ops`].

use std::collections::HashMap;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

use macrust_ui::files::art::{Art, PlaceIcon};
use macrust_ui::files::format::{self, Civil, Lang};
use macrust_ui::files::layout::View;
use macrust_ui::files::model::{self, Column, Entry, Sort};
use macrust_ui::files::strings::FileStrings;
use macrust_ui::files::undo::{self, Stamp, Step, Undo};
use macrust_ui::files::view::deep::SearchCommand;
use macrust_ui::files::view::vk;
use macrust_ui::files::{Action, Browser, Place, Section, menu, search};
use macrust_ui::gfx::{self, Image, fade, rgba};
use macrust_ui::menu::{MenuEntry, MenuEvent, PopupMenu};
use macrust_ui::strings::Strings;
use macrust_ui::text::Weight;
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::{Pixmap, PixmapPaint, Transform};
use macrust_ui::{Ctx, Key, Mods};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_APPS, VK_F10};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, SetTimer, SetWindowTextW, WM_APP};

use super::{App, Chrome, GLASS_DARK, GLASS_LIGHT, GLASS_NO_RIM, GLASS_REGULAR, Glass, Input, Spec, shell, sys, wide};
use crate::ops::{self, Progress, Trashed};
use crate::{images, store, zip};

const CLASS: &str = "ShzFilesWindow";
/// The trash is not a folder: it gathers every volume's.
const TRASH: &str = "Trash:\\";
const WM_WORK: u32 = WM_APP + 3;
const TIMER_REFRESH: usize = 2;
const MENU_OWNER: u32 = 0xF17E;
const ICONS_DIR: &str = r"C:\SHZ\ICONS";
const WIN: (i32, i32) = (980, 640);
const MIN: (i32, i32) = (640, 420);
const COPY_WORD: &str = "복사본";

enum Work {
    Listed { generation: u64, refresh: bool, result: Result<Vec<Entry>, u32>, free: Option<u64> },
    Column { path: String, result: Result<Vec<Entry>, u32> },
    Found { id: u64, entries: Vec<Entry>, done: Option<bool> },
    Icon { key: String, picture: Option<Pixmap> },
    Info { path: String, size: u64 },
    Done(Report),
}

/// How a file operation ended.
#[derive(Default)]
struct Report {
    errors: Vec<String>,
    undo: Vec<Step>,
    /// Name to select in the current folder.
    select: Option<String>,
}

#[derive(Clone)]
struct Post {
    tx: Sender<Work>,
    hwnd: isize,
}

impl Post {
    fn send(&self, work: Work) -> bool {
        let ok = self.tx.send(work).is_ok();
        // SAFETY: a message without pointers; a closed window ignores it.
        unsafe { PostMessageW(self.hwnd as HWND, WM_WORK, 0, 0) };
        ok
    }
}

struct OpenMenu {
    menu: PopupMenu,
    /// Window position of the menu's pixmap.
    at: (f32, f32),
}

enum Pending {
    Delete(Vec<String>),
    EmptyTrash,
}

enum Overlay {
    Confirm { title: String, body: String, button: &'static str, action: Pending },
    Info { path: String, rows: Vec<(String, String)> },
}

struct Job {
    title: &'static str,
    progress: Arc<Progress>,
}

struct Files {
    hwnd: HWND,
    b: Browser,
    ctx: Ctx,
    chrome: Vec<Chrome>,
    post: Post,
    rx: Receiver<Work>,
    generation: u64,
    listing: bool,
    signature: u64,
    search: Arc<AtomicU64>,
    menus: Vec<OpenMenu>,
    /// What the context menu was opened on.
    subject: Vec<String>,
    overlay: Option<Overlay>,
    job: Option<Job>,
    toast: Option<(String, u64)>,
    /// Display name in the trash view to the item behind it.
    trashed: HashMap<String, Trashed>,
    drag: Option<Vec<String>>,
    pointer: (f32, f32),
    size: (f32, f32),
    title: String,
    dirty: bool,
}

// ---------------------------------------------------------------------------
// Disk reading

fn entry_of(name: String, meta: &std::fs::Metadata) -> Entry {
    let mut attrs = meta.file_attributes();
    // Hidden even where the file system did not keep the attribute.
    if name.eq_ignore_ascii_case(ops::TRASH_DIR) {
        attrs |= model::ATTR_HIDDEN;
    }
    Entry::new(name, meta.is_dir(), meta.file_size(), meta.last_write_time(), attrs)
}

fn code(e: &std::io::Error) -> u32 {
    e.raw_os_error().map_or(1, |c| c as u32)
}

fn read_folder(path: &str) -> Result<Vec<Entry>, u32> {
    let mut out = Vec::new();
    let profile = std::env::var("USERPROFILE").is_ok_and(|p| p.trim_end_matches('\\').eq_ignore_ascii_case(path.trim_end_matches('\\')));
    for item in std::fs::read_dir(path).map_err(|e| code(&e))? {
        let Ok(item) = item else { continue };
        let Ok(meta) = item.metadata() else { continue };
        let mut entry = entry_of(item.file_name().to_string_lossy().into_owned(), &meta);
        // The apps' own folder: hidden as on Windows, though this file system keeps no attribute.
        if profile && entry.name.eq_ignore_ascii_case("AppData") {
            entry.attrs |= model::ATTR_HIDDEN;
        }
        out.push(entry);
    }
    Ok(out)
}

fn signature(entries: &[Entry]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut all: Vec<_> = entries.iter().map(|e| (&e.name, e.size, e.modified, e.attrs)).collect();
    all.sort();
    let mut h = DefaultHasher::new();
    all.hash(&mut h);
    h.finish()
}

fn free_space(path: &str) -> Option<u64> {
    let root = path.get(..3)?;
    sys::volumes().into_iter().find(|v| v.root().eq_ignore_ascii_case(root)).map(|v| v.free)
}

fn trash_roots() -> Vec<PathBuf> {
    sys::volumes().iter().filter_map(|v| ops::trash_root(&v.root())).collect()
}

fn all_trash() -> Vec<Trashed> {
    let mut all: Vec<Trashed> = trash_roots().iter().flat_map(|r| ops::list_trash(r)).collect();
    all.sort_by(|a, b| b.time.cmp(&a.time));
    all
}

/// The trash view's entries: original names, numbered where two collide.
fn trash_listing() -> (Vec<Entry>, HashMap<String, Trashed>) {
    let mut names: HashMap<String, Trashed> = HashMap::new();
    let mut entries = Vec::new();
    for t in all_trash() {
        let Ok(meta) = std::fs::symlink_metadata(&t.path) else { continue };
        let base = t.original.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let name = ops::free_name(&base, meta.is_dir(), "", |n| names.contains_key(&n.to_lowercase())).replace("  ", " ");
        names.insert(name.to_lowercase(), t);
        entries.push(entry_of(name, &meta));
    }
    (entries, names)
}

fn kinds() -> HashMap<String, String> {
    [
        ("txt", "텍스트 문서"),
        ("md", "Markdown 문서"),
        ("log", "로그 파일"),
        ("ini", "설정 파일"),
        ("png", "PNG 이미지"),
        ("jpg", "JPEG 이미지"),
        ("jpeg", "JPEG 이미지"),
        ("bmp", "BMP 이미지"),
        ("gif", "GIF 이미지"),
        ("webp", "WebP 이미지"),
        ("svg", "SVG 이미지"),
        ("wav", "WAV 오디오"),
        ("mp3", "MP3 오디오"),
        ("mp4", "MPEG-4 동영상"),
        ("zip", "ZIP 압축 파일"),
        ("exe", "응용 프로그램"),
        ("dll", "응용 프로그램 확장"),
        ("html", "웹 문서"),
        ("htm", "웹 문서"),
        ("pdf", "PDF 문서"),
    ]
    .into_iter()
    .map(|(e, n)| (e.to_string(), n.to_string()))
    .collect()
}

/// The design system's icon for an extension.
fn icon_id(ext: &str) -> &'static str {
    match ext {
        "txt" | "md" | "log" | "ini" => "file-text",
        "png" | "jpg" | "jpeg" | "bmp" | "gif" | "webp" | "svg" => "file-image",
        "wav" | "mp3" | "flac" | "ogg" => "file-audio",
        "mp4" | "mkv" | "avi" | "mov" | "webm" => "file-video",
        "zip" | "7z" | "rar" | "gz" | "tar" | "iso" => "file-archive",
        "exe" => "app",
        _ => "file",
    }
}

fn icon_file(id: &str, size: u32) -> PathBuf {
    let size = [32, 64, 128].into_iter().find(|&s| s >= size).unwrap_or(256);
    Path::new(ICONS_DIR).join(format!("{id}_{size}.png"))
}

/// The folder and document art from the icon set, where installed.
fn art() -> Art {
    let mut art = Art::new();
    let load = |id: &str| {
        std::fs::read(icon_file(id, 256)).ok().and_then(|b| images::decode(&b, 256)).map(Image::new)
    };
    if let Some(folder) = load("folder") {
        art.folder = folder;
    }
    if let Some(file) = load("file") {
        art.document = file;
    }
    if let Some(file) = load("file") {
        art.document_dark = file;
    }
    art
}

/// The user's folders that exist; Documents is made if it is missing.
fn known_folders() -> Vec<Place> {
    if let Some(documents) = shell::known(&FOLDERID_Documents) {
        let _ = std::fs::create_dir_all(documents);
    }
    let place = |name: &str, path: Option<PathBuf>, icon| {
        let path = path.filter(|p| p.is_dir())?;
        Some(Place { name: name.to_string(), path: path.to_string_lossy().into_owned(), icon, eject: false })
    };
    [
        place("홈", shell::home(), PlaceIcon::Home),
        place("바탕 화면", shell::known(&FOLDERID_Desktop), PlaceIcon::Desktop),
        place("문서", shell::known(&FOLDERID_Documents), PlaceIcon::Documents),
        place("다운로드", shell::known(&FOLDERID_Downloads), PlaceIcon::Downloads),
        place("그림", shell::known(&FOLDERID_Pictures), PlaceIcon::Pictures),
        place("음악", shell::known(&FOLDERID_Music), PlaceIcon::Music),
        place("동영상", shell::known(&FOLDERID_Videos), PlaceIcon::Videos),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn sidebar() -> (Vec<Section>, Vec<(String, String)>) {
    let mut names = vec![(TRASH.to_string(), "휴지통".to_string())];
    let mut favorites = known_folders();
    favorites.push(Place { name: "휴지통".to_string(), path: TRASH.to_string(), icon: PlaceIcon::Trash, eject: false });
    let drives = sys::volumes()
        .into_iter()
        .map(|v| {
            names.push((v.root(), v.title()));
            let icon = if v.removable { PlaceIcon::Removable } else { PlaceIcon::Drive };
            Place { name: v.title(), path: v.root(), icon, eject: false }
        })
        .collect();
    (
        vec![Section { title: "즐겨찾기", places: favorites }, Section { title: "내 컴퓨터", places: drives }],
        names,
    )
}

/// The local time now and its offset from UTC in seconds.
fn clock() -> (Civil, i64) {
    let t = crate::clock::now();
    let now = Civil { year: t.year as i32, month: t.month, day: t.day, hour: t.hour, minute: t.minute };
    (now, i64::from(crate::clock::offset()) * 60)
}

fn stamp(path: &str) -> Option<Stamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(if meta.is_dir() {
        Stamp { dir: true, len: std::fs::read_dir(path).ok()?.count() as u64, modified: 0 }
    } else {
        Stamp { dir: false, len: meta.len(), modified: meta.last_write_time() }
    })
}

fn moved(from: &Path, to: &Path) -> Option<Step> {
    let to = to.to_string_lossy().into_owned();
    Some(Step::Moved { from: from.to_string_lossy().into_owned(), stamp: stamp(&to)?, to })
}

fn created(path: &Path) -> Option<Step> {
    let path = path.to_string_lossy().into_owned();
    Some(Step::Created { stamp: stamp(&path)?, path })
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn explain(path: &Path, e: &std::io::Error) -> String {
    let name = name_of(path);
    let why = match (e.kind(), e.raw_os_error()) {
        (std::io::ErrorKind::PermissionDenied, _) => "권한이 없거나 시스템에 필요한 항목입니다".to_string(),
        (std::io::ErrorKind::AlreadyExists, _) => "같은 이름의 항목이 이미 있습니다".to_string(),
        (std::io::ErrorKind::Interrupted, _) => "취소했습니다".to_string(),
        (_, Some(19)) => "읽기 전용 디스크입니다".to_string(),
        (_, Some(112)) => "디스크에 빈 공간이 없습니다".to_string(),
        _ => e.to_string(),
    };
    format!("“{}”: {why}", format::shorten(&name, 40))
}

fn denied() -> std::io::Error {
    std::io::ErrorKind::PermissionDenied.into()
}

/// Moves to the volume's trash; never deletes.
fn to_trash(path: &Path) -> std::io::Result<Trashed> {
    let root = ops::trash_root(&path.to_string_lossy()).ok_or_else(denied)?;
    ops::trash(path, &root)
}

/// Copy or move `sources` into `into`, keeping both where names collide.
fn transfer(sources: &[PathBuf], into: &Path, move_them: bool, progress: &Progress) -> Report {
    let mut report = Report::default();
    if !move_them {
        for s in sources {
            progress.total.fetch_add(ops::size_of(s, progress).unwrap_or(0), Ordering::Relaxed);
        }
    }
    for src in sources {
        if move_them && src.parent().is_some_and(|p| model::same_path(&p.to_string_lossy(), &into.to_string_lossy())) {
            continue;
        }
        let result = ops::free_target(src, into, COPY_WORD).and_then(|dst| {
            if move_them {
                if ops::move_item(src, &dst, progress)? == ops::Moved::OriginalKept {
                    report.errors.push(format!("“{}”: 복사했지만 원본을 지우지 못했습니다", name_of(src)));
                    report.undo.extend(created(&dst));
                } else {
                    report.undo.extend(moved(src, &dst));
                }
            } else {
                ops::copy_item(src, &dst, progress)?;
                report.undo.extend(created(&dst));
            }
            Ok(dst)
        });
        match result {
            Ok(dst) => report.select = Some(name_of(&dst)),
            Err(e) => {
                report.errors.push(explain(src, &e));
                if e.kind() == std::io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
    }
    report
}

fn compress(folder: &Path, sources: &[PathBuf], progress: &Progress) -> Report {
    let mut report = Report::default();
    let names: Vec<String> = sources.iter().map(|p| name_of(p)).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let name = zip::archive_name(&names, "보관 파일", |n| ops::exists(&folder.join(n)));
    let target = folder.join(&name);
    let result = (|| {
        let items = zip::collect(sources, &mut || progress.cancel.load(Ordering::Relaxed))?;
        progress.total.store(items.iter().map(|i| i.len).sum(), Ordering::Relaxed);
        let out = std::fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
        let written = zip::write(out, &items, |_| (0, 0x21), &mut |n| {
            progress.done.store(n, Ordering::Relaxed);
            !progress.cancel.load(Ordering::Relaxed)
        })
        .and_then(|f| f.sync_all());
        if written.is_err() {
            // Only the archive this call created.
            let _ = std::fs::remove_file(&target);
        }
        written
    })();
    match result {
        Ok(()) => {
            report.undo.extend(created(&target));
            report.select = Some(name);
        }
        Err(e) => report.errors.push(explain(&target, &e)),
    }
    report
}

fn run_undo(plan: Vec<Undo>, progress: &Progress) -> Report {
    let mut report = Report::default();
    for step in plan {
        let (path, result) = match step {
            Undo::Move { from, to } => {
                let (from, to) = (PathBuf::from(from), PathBuf::from(to));
                // Coming back out of the trash also drops its record.
                let trashed = ops::trash_root(&from.to_string_lossy())
                    .filter(|root| ops::within(&from, root))
                    .and_then(|root| ops::list_trash(&root).into_iter().find(|t| ops::within(&t.path, &from) && ops::within(&from, &t.path)));
                let result = match trashed {
                    Some(t) => ops::restore(&t),
                    None => ops::move_item(&from, &to, progress).map(drop),
                };
                (to, result)
            }
            Undo::Recycle(path) => {
                let path = PathBuf::from(path);
                let result = to_trash(&path).map(drop);
                (path, result)
            }
        };
        if let Err(e) = result {
            report.errors.push(explain(&path, &e));
            break;
        }
    }
    report
}

// ---------------------------------------------------------------------------

impl Files {
    fn new(hwnd: HWND, path: String) -> Self {
        let strings: &'static FileStrings = &FileStrings::KO;
        let mut b = Browser::new(strings, Rc::new(art()), WIN.0 as f32, WIN.1 as f32, 1.0);
        let (now, tz) = clock();
        b.now = now;
        b.tz = tz;
        b.list.kinds.map = kinds();
        let (sections, names) = sidebar();
        b.sections = sections;
        b.root_names = names;
        let (tx, rx) = channel();
        let dark = read_settings(&mut b);
        // SAFETY: our own window.
        unsafe { SetTimer(hwnd, TIMER_REFRESH, 2000, None) };
        let mut files = Self {
            hwnd,
            b,
            ctx: Ctx::new(super::fonts(), Theme { dark }, &Strings::EN),
            chrome: Vec::new(),
            post: Post { tx, hwnd: hwnd as isize },
            rx,
            generation: 0,
            listing: false,
            signature: 0,
            search: Arc::new(AtomicU64::new(0)),
            menus: Vec::new(),
            subject: Vec::new(),
            overlay: None,
            job: None,
            toast: None,
            trashed: HashMap::new(),
            drag: None,
            pointer: (0.0, 0.0),
            size: (WIN.0 as f32, WIN.1 as f32),
            title: String::new(),
            dirty: true,
        };
        let actions = files.b.navigate(&path);
        files.perform(actions);
        files
    }

    fn in_trash(&self) -> bool {
        self.b.path == TRASH
    }

    fn say(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), super::ticks_ms() + 5000));
        self.dirty = true;
    }

    // -- listing --------------------------------------------------------

    fn list(&mut self, refresh: bool) {
        if refresh && (self.listing || self.b.searching_deep()) {
            return;
        }
        if !refresh {
            self.search.store(0, Ordering::Relaxed);
            self.signature = 0;
        }
        self.generation += 1;
        let (generation, path, post) = (self.generation, self.b.path.clone(), self.post.clone());
        if path == TRASH {
            let (entries, names) = trash_listing();
            self.trashed = names;
            if refresh {
                let sig = signature(&entries);
                if sig != self.signature {
                    self.signature = sig;
                    self.b.replaced(entries, Vec::new(), None);
                }
            } else {
                self.signature = signature(&entries);
                self.b.loaded(entries, Vec::new(), true, None);
            }
            return;
        }
        self.listing = true;
        std::thread::spawn(move || {
            let result = read_folder(&path);
            let free = free_space(&path);
            post.send(Work::Listed { generation, refresh, result, free });
        });
    }

    fn columns(&mut self) {
        for path in self.b.column_requests() {
            let post = self.post.clone();
            std::thread::spawn(move || {
                let result = read_folder(&path);
                post.send(Work::Column { path, result });
            });
        }
    }

    fn run_search(&mut self) {
        match self.b.search_command() {
            Some(SearchCommand::Start { id, root, query, hidden }) => {
                if root == TRASH {
                    self.b.search_results(id, Vec::new(), Vec::new(), Some(false));
                    return;
                }
                self.generation += 1;
                self.listing = false;
                self.search.store(id, Ordering::Relaxed);
                let (current, post) = (self.search.clone(), self.post.clone());
                std::thread::spawn(move || {
                    let cancelled = || current.load(Ordering::Relaxed) != id;
                    let truncated = search::Walk { query: &query, show_hidden: hidden, cap: search::CAP }.run(
                        cancelled,
                        |rel| {
                            let dir = if rel.is_empty() { root.clone() } else { model::join(&root, rel) };
                            read_folder(&dir).unwrap_or_default()
                        },
                        |entries| {
                            post.send(Work::Found { id, entries, done: None });
                        },
                    );
                    if !cancelled() {
                        post.send(Work::Found { id, entries: Vec::new(), done: Some(truncated) });
                    }
                });
            }
            Some(SearchCommand::Stop(_)) => {
                self.search.store(0, Ordering::Relaxed);
                self.list(false);
            }
            None => {}
        }
    }

    fn icons(&mut self) {
        let requests = self.b.icon_requests();
        if requests.is_empty() {
            return;
        }
        let post = self.post.clone();
        let paths: Vec<_> = requests
            .into_iter()
            .map(|r| {
                let real = self.real_path(&r.path);
                (r, real)
            })
            .collect();
        std::thread::spawn(move || {
            let mut cache: HashMap<PathBuf, Option<Pixmap>> = HashMap::new();
            for (r, real) in paths {
                let ext = model::extension(&real.to_string_lossy().to_lowercase()).to_string();
                let thumbnail = r.thumbnail && matches!(ext.as_str(), "png" | "jpg" | "jpeg");
                let picture = thumbnail
                    .then(|| std::fs::metadata(&real).ok().filter(|m| m.len() < 24 << 20))
                    .flatten()
                    .and_then(|_| std::fs::read(&real).ok())
                    .and_then(|b| images::decode(&b, r.size.clamp(16, 1024)))
                    .or_else(|| {
                        let file = icon_file(icon_id(&ext), r.size);
                        cache
                            .entry(file.clone())
                            .or_insert_with(|| std::fs::read(&file).ok().and_then(|b| images::decode(&b, 256)))
                            .clone()
                    });
                if !post.send(Work::Icon { key: r.key, picture }) {
                    return;
                }
            }
        });
    }

    fn work(&mut self) {
        while let Ok(work) = self.rx.try_recv() {
            match work {
                Work::Listed { generation, refresh, result, free } => {
                    if generation != self.generation {
                        continue;
                    }
                    self.listing = false;
                    match result {
                        Ok(entries) => {
                            let sig = signature(&entries);
                            if !refresh {
                                self.signature = sig;
                                self.b.loaded(entries, Vec::new(), true, free);
                            } else if sig != self.signature {
                                self.signature = sig;
                                self.b.replaced(entries, Vec::new(), free);
                            }
                        }
                        // A vanished folder or drive is shown; other refresh
                        // errors leave the last listing.
                        Err(code) if !refresh || matches!(code, 2 | 3 | 21) => {
                            self.b.list.set_entries(Vec::new());
                            self.b.failed(code);
                        }
                        Err(_) => {}
                    }
                }
                Work::Column { path, result } => {
                    let failed = result.is_err();
                    self.b.column_loaded(&path, result.unwrap_or_default(), Vec::new(), failed);
                }
                Work::Found { id, entries, done } => self.b.search_results(id, entries, Vec::new(), done),
                Work::Icon { key, picture } => self.b.icon_loaded(key, picture.map(|p| Rc::new(Image::new(p)))),
                Work::Info { path, size } => {
                    if let Some(Overlay::Info { path: open, rows }) = &mut self.overlay
                        && *open == path
                        && let Some(row) = rows.iter_mut().find(|r| r.0 == "크기")
                    {
                        row.1 = format::size(size, Lang::Ko);
                        self.dirty = true;
                    }
                }
                Work::Done(report) => {
                    self.job = None;
                    self.b.undo.push(report.undo);
                    if let Some(first) = report.errors.first() {
                        let more = report.errors.len() - 1;
                        let tail = if more > 0 { format!(" 외 {more}건") } else { String::new() };
                        self.say(format!("{first}{tail}"));
                    }
                    if let Some(name) = report.select {
                        self.b.select_when_listed(&name);
                    }
                    self.signature = 0;
                    self.listing = false;
                    self.list(true);
                    self.dirty = true;
                }
            }
        }
    }

    // -- file operations ------------------------------------------------

    /// Where a path of the view really is.
    fn real_path(&self, path: &str) -> PathBuf {
        match path.strip_prefix(TRASH) {
            Some(name) => self.trashed.get(&name.to_lowercase()).map(|t| t.path.clone()).unwrap_or_default(),
            None => PathBuf::from(path),
        }
    }

    fn start(&mut self, title: &'static str, run: impl FnOnce(&Progress) -> Report + Send + 'static) {
        if self.job.is_some() {
            self.say("다른 파일 작업이 끝난 뒤에 다시 해 주세요.");
            return;
        }
        let progress = Arc::new(Progress::default());
        self.job = Some(Job { title, progress: progress.clone() });
        let post = self.post.clone();
        std::thread::spawn(move || {
            let report = run(&progress);
            post.send(Work::Done(report));
        });
        self.dirty = true;
    }

    fn delete(&mut self, paths: Vec<String>, permanent: bool) {
        if self.in_trash() || permanent {
            let title = if paths.len() == 1 {
                format!("“{}” 항목을 지울까요?", format::shorten(model::leaf(&paths[0]), 28))
            } else {
                format!("{}개 항목을 지울까요?", paths.len())
            };
            self.overlay = Some(Overlay::Confirm {
                title,
                body: "지운 항목은 되돌릴 수 없습니다.".to_string(),
                button: "영구 삭제",
                action: Pending::Delete(paths),
            });
            self.dirty = true;
            return;
        }
        self.start("휴지통으로 옮기는 중", move |_| {
            let mut report = Report::default();
            for p in paths.iter().map(PathBuf::from) {
                match to_trash(&p) {
                    Ok(t) => report.undo.extend(moved(&p, &t.path)),
                    Err(e) => report.errors.push(explain(&p, &e)),
                }
            }
            report
        });
    }

    fn confirmed(&mut self, action: Pending) {
        match action {
            Pending::Delete(paths) => {
                if self.in_trash() {
                    let items: Vec<Trashed> = paths
                        .iter()
                        .filter_map(|p| p.strip_prefix(TRASH))
                        .filter_map(|n| self.trashed.get(&n.to_lowercase()).cloned())
                        .collect();
                    self.start("지우는 중", move |progress| purge(items, progress));
                } else {
                    self.start("지우는 중", move |progress| {
                        let mut report = Report::default();
                        for p in paths.iter().map(PathBuf::from) {
                            let result = if ops::protected(&p.to_string_lossy()) {
                                Err(denied())
                            } else {
                                ops::remove_tree(&p, progress)
                            };
                            if let Err(e) = result {
                                report.errors.push(explain(&p, &e));
                            }
                        }
                        report
                    });
                }
            }
            Pending::EmptyTrash => self.start("휴지통 비우는 중", |progress| purge(all_trash(), progress)),
        }
    }

    fn restore(&mut self, paths: Vec<String>) {
        let items: Vec<Trashed> = paths
            .iter()
            .filter_map(|p| p.strip_prefix(TRASH))
            .filter_map(|n| self.trashed.get(&n.to_lowercase()).cloned())
            .collect();
        self.start("되돌리는 중", move |_| {
            let mut report = Report::default();
            for t in items {
                if let Err(e) = ops::restore(&t) {
                    report.errors.push(explain(&t.original, &e));
                }
            }
            report
        });
    }

    fn paste(&mut self, into: String) {
        if into == TRASH {
            self.say("휴지통에는 붙여 넣을 수 없습니다.");
            return;
        }
        let Some((sources, cut)) = shell::clipboard_files(self.hwnd) else { return };
        if cut {
            // Cut files move once; a second paste has nothing to move.
            shell::clear_clipboard(self.hwnd);
        }
        self.start(if cut { "옮기는 중" } else { "복사하는 중" }, move |progress| {
            transfer(&sources, Path::new(&into), cut, progress)
        });
    }

    fn open(&mut self, path: &Path) {
        if let Err(text) = shell::open(path) {
            self.say(text);
        }
    }

    fn info(&mut self, path: String) {
        let real = self.real_path(&path);
        let Ok(meta) = std::fs::symlink_metadata(&real) else {
            self.say("항목 정보를 읽을 수 없습니다.");
            return;
        };
        let entry = entry_of(name_of(&real), &meta);
        let kind = if entry.dir {
            "폴더".to_string()
        } else {
            self.b.list.kinds.map.get(&entry.ext).cloned().unwrap_or_else(|| "파일".to_string())
        };
        let drive = path.ends_with(":\\").then(|| sys::volumes().into_iter().find(|v| v.root().eq_ignore_ascii_case(&path))).flatten();
        let mut rows = vec![("이름".to_string(), if drive.is_some() { path.clone() } else { name_of(&real) })];
        if let Some(v) = drive {
            rows.push(("종류".to_string(), format!("드라이브 ({})", v.file_system)));
            rows.push(("크기".to_string(), format::size(v.total, Lang::Ko)));
            rows.push(("사용 가능".to_string(), format::size(v.free, Lang::Ko)));
        } else {
            rows.push(("종류".to_string(), kind));
            rows.push(("크기".to_string(), if entry.dir { "계산 중…".to_string() } else { format::size(entry.size, Lang::Ko) }));
            let place = if let Some(t) = path.strip_prefix(TRASH).and_then(|n| self.trashed.get(&n.to_lowercase())) {
                rows.push(("원래 위치".to_string(), t.original.to_string_lossy().into_owned()));
                None
            } else {
                real.parent().map(|p| p.to_string_lossy().into_owned())
            };
            if let Some(p) = place {
                rows.push(("위치".to_string(), p));
            }
            rows.push(("수정한 날짜".to_string(), format::date(entry.modified, self.b.now, self.b.tz, Lang::Ko)));
            if entry.dir {
                let (post, key) = (self.post.clone(), path.clone());
                std::thread::spawn(move || {
                    let size = ops::size_of(&real, &Progress::default()).unwrap_or(0);
                    post.send(Work::Info { path: key, size });
                });
            }
        }
        self.overlay = Some(Overlay::Info { path, rows });
        self.dirty = true;
    }

    fn save_options(&mut self) {
        let view = match self.b.view {
            View::Icons => "icons",
            View::List => "list",
            View::Columns => "columns",
        };
        let sort = self.b.list.sort;
        let column = match sort.column {
            Column::Name => "name",
            Column::Modified => "modified",
            Column::Size => "size",
            Column::Kind => "kind",
        };
        let values = [
            ("files_view", view.to_string()),
            ("files_sort", column.to_string()),
            ("files_sort_ascending", sort.ascending.to_string()),
            ("files_folders_first", sort.folders_first.to_string()),
            ("files_show_hidden", self.b.list.show_hidden.to_string()),
            ("files_show_pathbar", self.b.show_pathbar.to_string()),
            ("files_show_preview", self.b.show_preview.to_string()),
        ];
        // Not broadcast: the other windows keep their own view.
        let path = sys::settings_path();
        for (k, v) in values {
            if store::write_value(&path, k, &v).is_err() {
                self.say("보기 설정을 저장하지 못했습니다.");
                return;
            }
        }
    }

    /// The trash has no folders to edit: only looking, restoring and deleting.
    fn refused_in_trash(&mut self, action: &Action) -> bool {
        let editing = matches!(
            action,
            Action::Rename { .. }
                | Action::NewFolder { .. }
                | Action::Duplicate(_)
                | Action::NewFolderWith { .. }
                | Action::Paste { .. }
        );
        if editing && self.in_trash() {
            self.say("휴지통에서는 할 수 없습니다. 먼저 되돌려 주세요.");
            return true;
        }
        false
    }

    fn perform(&mut self, actions: Vec<Action>) {
        for action in actions {
            if self.refused_in_trash(&action) {
                continue;
            }
            match action {
                Action::Navigate(_) => self.list(false),
                Action::Refresh => {
                    self.signature = 0;
                    self.list(true);
                }
                Action::OpenFiles(paths) => {
                    if self.in_trash() {
                        self.say("휴지통의 항목은 되돌린 뒤에 열 수 있습니다.");
                        continue;
                    }
                    for p in paths.iter().take(8) {
                        self.open(Path::new(p));
                    }
                }
                Action::NewWindow(p) => {
                    if let Err(text) = shell::new_window(&p) {
                        self.say(text);
                    }
                }
                Action::ShellOpen(p) => self.open(Path::new(&p)),
                Action::Rename { path, to } => {
                    let from = PathBuf::from(&path);
                    let target = from.with_file_name(&to);
                    let result = if ops::protected(&path) { Err(denied()) } else { ops::rename_noreplace(&from, &target) };
                    match result {
                        Ok(()) => {
                            self.b.undo.push(moved(&from, &target).into_iter().collect());
                        }
                        Err(e) => {
                            self.b.forget_pending_select();
                            self.say(explain(&from, &e));
                        }
                    }
                    self.signature = 0;
                    self.list(true);
                }
                Action::Delete { paths, permanent } => self.delete(paths, permanent),
                Action::Clipboard { paths, cut } => {
                    if cut && self.in_trash() {
                        self.say("휴지통의 항목은 되돌리기를 사용해 주세요.");
                        continue;
                    }
                    let real: Vec<PathBuf> = paths.iter().map(|p| self.real_path(p)).collect();
                    if !shell::set_clipboard_files(self.hwnd, &real, cut) {
                        self.say("클립보드에 넣지 못했습니다.");
                    }
                }
                Action::Paste { into } => self.paste(into),
                Action::Duplicate(paths) => {
                    let sources: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
                    let folder = sources.first().and_then(|p| p.parent()).map(Path::to_path_buf);
                    if let Some(folder) = folder {
                        self.start("복제하는 중", move |progress| transfer(&sources, &folder, false, progress));
                    }
                }
                Action::NewFolder { path } => {
                    match std::fs::create_dir(&path) {
                        Ok(()) => self.b.undo.push(created(Path::new(&path)).into_iter().collect()),
                        Err(e) => {
                            self.b.forget_pending_select();
                            self.say(explain(Path::new(&path), &e));
                        }
                    }
                    self.signature = 0;
                    self.list(true);
                }
                Action::NewFolderWith { dir, name, paths } => {
                    let folder = Path::new(&dir).join(&name);
                    let sources: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
                    self.start("옮기는 중", move |progress| {
                        if let Err(e) = std::fs::create_dir(&folder) {
                            return Report { errors: vec![explain(&folder, &e)], ..Report::default() };
                        }
                        let mut report = transfer(&sources, &folder, true, progress);
                        let mut undo: Vec<Step> = created(&folder).into_iter().collect();
                        undo.append(&mut report.undo);
                        report.undo = undo;
                        report.select = Some(name);
                        report
                    });
                }
                Action::CopyAsPath(paths) => {
                    let text: Vec<String> =
                        paths.iter().map(|p| self.real_path(p).to_string_lossy().into_owned()).collect();
                    shell::set_clipboard_text(self.hwnd, &text.join("\r\n"));
                }
                Action::Undo(steps) => match undo::plan(&steps, stamp) {
                    Ok(plan) => self.start("실행 취소 중", move |progress| run_undo(plan, progress)),
                    Err(refusal) => {
                        let (path, why) = match refusal {
                            undo::Refusal::Missing(p) => (p, "항목이 없어졌습니다"),
                            undo::Refusal::Changed(p) => (p, "그 뒤에 내용이 바뀌었습니다"),
                            undo::Refusal::Occupied(p) => (p, "원래 자리에 다른 항목이 있습니다"),
                        };
                        self.say(format!("실행 취소하지 않았습니다. “{}”: {why}", model::leaf(&path)));
                    }
                },
                Action::ContextMenu { paths, x, y } => self.context_menu(paths, x, y),
                Action::DragOut(paths) => self.drag = Some(paths),
                Action::Eject(_) => {}
                Action::Close => self.chrome.push(Chrome::Close),
                Action::Minimize => self.chrome.push(Chrome::Minimize),
                Action::Zoom => self.chrome.push(Chrome::Zoom),
                Action::SaveOptions => self.save_options(),
            }
        }
        self.after();
    }

    /// Requests that follow from the browser's state.
    fn after(&mut self) {
        self.columns();
        self.run_search();
        if self.b.dirty {
            self.icons();
        }
        let title = self.b.title();
        if title != self.title {
            self.title = title.to_string();
            let w = wide(&self.title);
            // SAFETY: our own window; the string is NUL-terminated.
            unsafe { SetWindowTextW(self.hwnd, w.as_ptr()) };
        }
    }

    /// "바로 가기 만들기" beside each item, or a shortcut in the Start menu / Startup folder.
    fn shortcuts(&mut self, tag: u32, paths: &[String]) {
        let programs = std::env::var("APPDATA").map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs"));
        for path in paths {
            let target = self.real_path(path);
            let Some(stem) = target.file_stem().map(|s| s.to_string_lossy().into_owned()) else { continue };
            let folder = match (tag, &programs) {
                (menu::ALIAS, _) => target.parent().map(Path::to_path_buf),
                (menu::START_MENU, Ok(p)) => Some(p.clone()),
                (_, Ok(p)) => Some(p.join("Startup")),
                _ => None,
            };
            let Some(folder) = folder else { continue };
            let name = if tag == menu::ALIAS { format!("{stem} - 바로 가기") } else { stem };
            let made = std::fs::create_dir_all(&folder).map_err(|e| e.to_string()).and_then(|()| {
                let mut link = folder.join(format!("{name}.lnk"));
                let mut n = 2;
                while tag == menu::ALIAS && link.exists() {
                    link = folder.join(format!("{name} ({n}).lnk"));
                    n += 1;
                }
                shell::create_shortcut(&link, &target)
            });
            match made {
                Ok(()) if tag == menu::START_MENU => self.say("시작 메뉴에 추가했습니다."),
                Ok(()) if tag == menu::STARTUP => self.say("다음 로그인부터 자동으로 엽니다."),
                Ok(()) => {}
                Err(e) => self.say(format!("바로 가기를 만들지 못했습니다. ({e})")),
            }
        }
    }

    // -- context menu ----------------------------------------------------

    fn context_menu(&mut self, paths: Vec<String>, x: f32, y: f32) {
        const TRASH_RESTORE: u32 = 900;
        let s = self.b.strings;
        let rows = if self.in_trash() {
            if paths.is_empty() {
                vec![MenuEntry::item(s.empty_trash, TRASH_EMPTY).enabled(!self.trashed.is_empty())]
            } else {
                vec![
                    MenuEntry::item(s.restore, TRASH_RESTORE),
                    MenuEntry::item("영구 삭제", menu::TRASH).shortcut("Del"),
                    MenuEntry::sep(),
                    MenuEntry::item(s.get_info, menu::INFO),
                ]
            }
        } else if paths.is_empty() {
            menu::background(&self.b, shell::clipboard_has_files())
        } else if self.b.menu_on_item() {
            menu::items(&self.b)
        } else if paths.first().is_some_and(|p| p == TRASH) {
            vec![
                MenuEntry::item(s.open, menu::OPEN),
                MenuEntry::item(s.empty_trash, TRASH_EMPTY).enabled(!all_trash().is_empty()),
            ]
        } else {
            menu::place(s, false)
        };
        self.subject = paths;
        self.menus.clear();
        self.open_menu(supported(rows), x, y);
    }

    fn open_menu(&mut self, rows: Vec<MenuEntry>, x: f32, y: f32) {
        if rows.is_empty() {
            return;
        }
        let mut m = PopupMenu::new(rows, MENU_OWNER, 1.0, &self.ctx);
        m.limit_height(self.size.1 - 16.0);
        let (ox, oy) = m.body_offset();
        let (w, h) = m.window_size();
        let body_w = w as f32 - 2.0 * ox as f32;
        let body_h = h as f32 - oy as f32 - macrust_ui::menu::MARGIN_BOTTOM;
        let bx = x.min(self.size.0 - body_w - 8.0).max(8.0).round();
        let by = y.min(self.size.1 - body_h - 8.0).max(8.0).round();
        self.menus.push(OpenMenu { menu: m, at: (bx - ox as f32, by - oy as f32) });
        self.dirty = true;
    }

    fn close_menus(&mut self) {
        self.menus.clear();
        self.dirty = true;
    }

    /// The menu under the pointer, or the innermost one.
    fn menu_at(&self, x: f32, y: f32) -> Option<usize> {
        self.menus.iter().rposition(|m| {
            let (ox, oy) = m.menu.body_offset();
            let (w, h) = m.menu.body_size();
            let (bx, by) = (m.at.0 + ox as f32, m.at.1 + oy as f32);
            x >= bx && x < bx + w && y >= by && y < by + h
        })
    }

    fn pump_menus(&mut self) {
        let mut n = 0;
        while n < self.menus.len() {
            let events: Vec<MenuEvent> = std::mem::take(&mut self.menus[n].menu.events);
            for event in events {
                match event {
                    MenuEvent::Submenu { row, y, keyboard } => {
                        self.menus.truncate(n + 1);
                        let parent = &self.menus[n];
                        let Some(children) = parent.menu.entry(row).map(|e| e.children.clone()) else { continue };
                        let (ox, _) = parent.menu.body_offset();
                        let (w, _) = parent.menu.body_size();
                        let left = parent.at.0 + ox as f32;
                        let top = parent.at.1 + y;
                        let mut x = left + w - macrust_ui::menu::SUB_OVERLAP;
                        if x + 200.0 > self.size.0 {
                            x = (left - 200.0).max(8.0);
                        }
                        self.open_menu(children, x, top);
                        if keyboard && let Some(child) = self.menus.last_mut() {
                            child.menu.key(Key::Home);
                        }
                    }
                    MenuEvent::CloseSubmenu => self.menus.truncate(n + 1),
                    MenuEvent::Pick(tag) => {
                        self.close_menus();
                        self.picked(tag);
                        return;
                    }
                }
            }
            n += 1;
        }
    }

    fn picked(&mut self, tag: u32) {
        let paths = std::mem::take(&mut self.subject);
        let first = paths.first().cloned();
        let folder = self.b.path.clone();
        let subject = if paths.is_empty() { vec![folder.clone()] } else { paths.clone() };
        let actions = match tag {
            menu::OPEN => match first {
                Some(p) if !self.b.menu_on_item() => self.b.navigate(&p),
                _ => self.b.open_selection(false),
            },
            menu::NEW_WINDOW => first.map(Action::NewWindow).into_iter().collect(),
            menu::TRASH => vec![Action::Delete { paths, permanent: false }],
            menu::DUPLICATE => vec![Action::Duplicate(paths)],
            menu::ALIAS | menu::START_MENU | menu::STARTUP => {
                self.shortcuts(tag, &paths);
                vec![Action::Refresh]
            }
            menu::COPY => vec![Action::Clipboard { paths, cut: false }],
            menu::COPY_PATH => vec![Action::CopyAsPath(subject)],
            menu::INFO => {
                self.info(subject.into_iter().next().unwrap_or(folder));
                Vec::new()
            }
            menu::COMPRESS => {
                let sources: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
                if let Some(parent) = sources.first().and_then(|p| p.parent()).map(Path::to_path_buf) {
                    self.start("압축하는 중", move |progress| compress(&parent, &sources, progress));
                }
                Vec::new()
            }
            menu::DESKTOP_PICTURE => {
                if let Some(p) = first {
                    match sys::write_setting("wallpaper", &p) {
                        Ok(()) => self.say("배경화면을 바꿨습니다."),
                        Err(_) => self.say("배경화면을 저장하지 못했습니다."),
                    }
                }
                Vec::new()
            }
            900 => {
                self.restore(paths);
                Vec::new()
            }
            TRASH_EMPTY => {
                self.overlay = Some(Overlay::Confirm {
                    title: "휴지통을 비울까요?".to_string(),
                    body: "휴지통의 항목이 영구히 삭제됩니다.".to_string(),
                    button: "비우기",
                    action: Pending::EmptyTrash,
                });
                Vec::new()
            }
            menu::ICONS => self.b.set_view(View::Icons),
            menu::LIST => self.b.set_view(View::List),
            menu::COLUMNS => self.b.set_view(View::Columns),
            t if (menu::SORT..menu::SORT + 4).contains(&t) => {
                let c = [Column::Name, Column::Modified, Column::Size, Column::Kind][(t - menu::SORT) as usize];
                self.b.sort_by(c)
            }
            menu::FOLDERS_FIRST => {
                let mut s = self.b.list.sort;
                s.folders_first = !s.folders_first;
                self.b.list.set_sort(s);
                self.b.dirty = true;
                vec![Action::SaveOptions]
            }
            menu::HIDDEN => self.b.toggle_hidden(),
            menu::PREVIEW => self.b.toggle_preview(),
            menu::PATHBAR => self.b.toggle_pathbar(),
            menu::NEW_FOLDER => self.b.new_folder(),
            menu::PASTE => vec![Action::Paste { into: folder }],
            menu::UNDO => self.b.undo_last(),
            menu::FOLDER_WITH => self.b.new_folder_with_selection(),
            menu::REFRESH => vec![Action::Refresh],
            menu::RENAME => {
                self.b.rename_menu_target();
                Vec::new()
            }
            menu::QUICK_LOOK => {
                self.b.show_quick_look();
                Vec::new()
            }
            _ => Vec::new(),
        };
        self.perform(actions);
    }

    // -- input ------------------------------------------------------------

    fn key(&mut self, vkey: u16, mods: Mods) {
        let key = vkey as u32;
        if let Some(job) = &self.job {
            if key == vk::ESCAPE {
                job.progress.cancel.store(true, Ordering::Relaxed);
                return;
            }
        }
        if self.overlay.is_some() {
            match key {
                vk::ESCAPE => self.overlay = None,
                vk::RETURN => match self.overlay.take() {
                    // Return does not confirm a deletion; a click does.
                    Some(o @ Overlay::Confirm { .. }) => self.overlay = Some(o),
                    _ => {}
                },
                _ => {}
            }
            self.dirty = true;
            return;
        }
        if !self.menus.is_empty() {
            let menu_key = match key {
                vk::UP => Some(Key::Up),
                vk::DOWN => Some(Key::Down),
                vk::RIGHT => Some(Key::Right),
                vk::RETURN | vk::SPACE => Some(Key::Enter),
                vk::HOME => Some(Key::Home),
                vk::END => Some(Key::End),
                vk::LEFT | vk::ESCAPE => {
                    self.menus.pop();
                    None
                }
                _ => None,
            };
            if let (Some(k), Some(m)) = (menu_key, self.menus.last_mut()) {
                m.menu.key(k);
            }
            self.dirty = true;
            self.pump_menus();
            return;
        }
        if vkey == VK_APPS || (vkey == VK_F10 && mods.shift) {
            let actions = self.b.menu_key();
            self.perform(actions);
            return;
        }
        // The text fields' clipboard.
        if mods.ctrl && !mods.alt && matches!(key, vk::C | vk::X | vk::V) && self.b.editing() {
            let selected = self.b.field_selection_text();
            if key == vk::V {
                if let Some(t) = shell::clipboard_text(self.hwnd) {
                    self.b.paste_text(&t);
                }
            } else if let Some(t) = selected.filter(|t| !t.is_empty()) {
                shell::set_clipboard_text(self.hwnd, &t);
            }
        }
        match self.b.key(key, mods) {
            Some(actions) => self.perform(actions),
            None => {
                if mods.alt && key == vk::RETURN {
                    let path = self.b.selected_paths().into_iter().next().unwrap_or_else(|| self.b.path.clone());
                    self.info(path);
                }
            }
        }
    }

    fn down(&mut self, x: f32, y: f32, mods: Mods, double: bool) {
        if self.overlay.is_some() {
            return;
        }
        if !self.menus.is_empty() {
            if self.menu_at(x, y).is_none() {
                self.close_menus();
            }
            return;
        }
        if self.job.is_some() && self.cancel_box().is_some_and(|r| inside(r, x, y)) {
            return;
        }
        let actions = self.b.mouse_down(x, y, mods, double, &self.ctx.text);
        self.perform(actions);
    }

    fn up(&mut self, x: f32, y: f32, mods: Mods) {
        if self.overlay.is_some() {
            let (cancel, ok) = self.dialog_buttons();
            if inside(cancel, x, y) {
                self.overlay = None;
            } else if ok.is_some_and(|r| inside(r, x, y)) {
                if let Some(Overlay::Confirm { action, .. }) = self.overlay.take() {
                    self.confirmed(action);
                }
            }
            self.dirty = true;
            return;
        }
        if !self.menus.is_empty() {
            if let Some(i) = self.menu_at(x, y) {
                let m = &mut self.menus[i];
                m.menu.mouse_up(x - m.at.0, y - m.at.1);
                self.dirty = true;
                self.pump_menus();
            }
            return;
        }
        if let Some(job) = &self.job
            && self.cancel_box().is_some_and(|r| inside(r, x, y))
        {
            job.progress.cancel.store(true, Ordering::Relaxed);
            return;
        }
        let actions = self.b.mouse_up(x, y, &self.ctx.text);
        if let Some(paths) = self.drag.take() {
            let target = self.b.drag_over(x, y, &self.ctx.text);
            self.b.drag_leave();
            if let Some(into) = target {
                self.drop_on(paths, into, mods);
            }
            self.dirty = true;
        }
        self.perform(actions);
    }

    /// Windows' rule: a drop moves within a volume and copies across volumes;
    /// Ctrl forces a copy and Shift a move.
    fn drop_on(&mut self, paths: Vec<String>, into: String, mods: Mods) {
        if paths.iter().any(|p| p.starts_with(TRASH)) {
            self.say("휴지통의 항목은 되돌리기를 사용해 주세요.");
            return;
        }
        if into == TRASH {
            self.delete(paths, false);
            return;
        }
        if paths.iter().any(|p| model::same_path(p, &into) || model::parent(p).is_some_and(|d| model::same_path(&d, &into))) {
            return;
        }
        let same_volume = paths.first().is_some_and(|p| p.get(..2).is_some_and(|d| into.get(..2).is_some_and(|e| d.eq_ignore_ascii_case(e))));
        let move_them = mods.shift || (!mods.ctrl && same_volume);
        let sources: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
        self.start(if move_them { "옮기는 중" } else { "복사하는 중" }, move |progress| {
            transfer(&sources, Path::new(&into), move_them, progress)
        });
    }

    fn moved_pointer(&mut self, x: f32, y: f32, held: bool) {
        self.pointer = (x, y);
        if self.overlay.is_some() {
            return;
        }
        if !self.menus.is_empty() {
            let at = self.menu_at(x, y);
            let i = at.unwrap_or(self.menus.len() - 1);
            let m = &mut self.menus[i];
            if at.is_some() {
                m.menu.mouse_move(x - m.at.0, y - m.at.1);
            } else {
                m.menu.mouse_leave();
            }
            self.dirty = true;
            self.pump_menus();
            return;
        }
        if self.drag.is_some() {
            if held {
                self.b.drag_over(x, y, &self.ctx.text);
                self.dirty = true;
                return;
            }
            self.drag = None;
            self.b.drag_leave();
        }
        let actions = self.b.mouse_move(x, y, &self.ctx.text);
        self.perform(actions);
    }

    // -- overlays ---------------------------------------------------------

    fn card(&self) -> (f32, f32, f32, f32) {
        let h = match &self.overlay {
            Some(Overlay::Info { rows, .. }) => 110.0 + rows.len() as f32 * 26.0,
            _ => 170.0,
        };
        let w = 400.0;
        (((self.size.0 - w) / 2.0).round(), ((self.size.1 - h) / 2.0).round().max(8.0), w, h)
    }

    /// (dismiss, confirm)
    fn dialog_buttons(&self) -> ((f32, f32, f32, f32), Option<(f32, f32, f32, f32)>) {
        let (x, y, w, h) = self.card();
        let by = y + h - 50.0;
        match self.overlay {
            Some(Overlay::Confirm { .. }) => ((x + w - 232.0, by, 104.0, 32.0), Some((x + w - 120.0, by, 104.0, 32.0))),
            _ => ((x + w - 120.0, by, 104.0, 32.0), None),
        }
    }

    fn cancel_box(&self) -> Option<(f32, f32, f32, f32)> {
        self.job.as_ref()?;
        let (w, h) = self.size;
        Some((w / 2.0 + 116.0, h - 92.0, 64.0, 28.0))
    }

    fn panel(&self, pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32) {
        let dark = self.ctx.theme.dark;
        self.ctx.shadow(r, 16.0).draw(pm, x, y + 8.0, w, h, fade(self.ctx.theme.shadow(), 0.8));
        if let Some(p) = gfx::squircle(x, y, w, h, r) {
            gfx::fill(pm, &p, if dark { rgba(44, 45, 50, 0.98) } else { rgba(250, 250, 252, 0.98) });
            gfx::stroke(pm, &p, if dark { rgba(255, 255, 255, 0.16) } else { rgba(0, 0, 0, 0.12) }, 1.0);
        }
    }

    fn button(&self, pm: &mut Pixmap, r: (f32, f32, f32, f32), label: &str, primary: bool) {
        let (x, y, w, h) = r;
        let dark = self.ctx.theme.dark;
        if let Some(p) = gfx::squircle(x, y, w, h, 9.0) {
            let fill = if primary {
                rgba(255, 59, 48, 1.0)
            } else if dark {
                rgba(255, 255, 255, 0.12)
            } else {
                rgba(0, 0, 0, 0.07)
            };
            gfx::fill(pm, &p, fill);
        }
        let color = if primary { rgba(255, 255, 255, 1.0) } else { self.ctx.theme.label() };
        let tw = self.ctx.text.measure(label, 13.0, Weight::Medium);
        self.ctx.text.draw(pm, label, x + (w - tw) / 2.0, y + h / 2.0 + 4.5, 13.0, Weight::Medium, color, None);
    }

    fn draw_overlays(&self, pm: &mut Pixmap) {
        let text = &self.ctx.text;
        let label = self.ctx.theme.label();
        let secondary = self.ctx.theme.secondary();
        let (w, h) = self.size;
        if let Some(job) = &self.job {
            let (x, y) = (w / 2.0 - 200.0, h - 108.0);
            self.panel(pm, x, y, 400.0, 60.0, 16.0);
            let (done, total) = (job.progress.done.load(Ordering::Relaxed), job.progress.total.load(Ordering::Relaxed));
            text.draw(pm, job.title, x + 18.0, y + 25.0, 13.0, Weight::Medium, label, None);
            gfx::fill_rect(pm, x + 18.0, y + 38.0, 280.0, 6.0, rgba(128, 128, 128, 0.3));
            if total > 0 {
                let f = (done as f64 / total as f64).clamp(0.0, 1.0) as f32;
                gfx::fill_rect(pm, x + 18.0, y + 38.0, 280.0 * f, 6.0, self.ctx.theme.accent());
            }
            if let Some(r) = self.cancel_box() {
                self.button(pm, r, "취소", false);
            }
        }
        if let Some((message, _)) = &self.toast {
            let message = text.ellipsize(message, 13.0, Weight::Medium, (w - 80.0).max(120.0));
            let tw = text.measure(&message, 13.0, Weight::Medium) + 36.0;
            let (x, y) = ((w - tw) / 2.0, h - if self.job.is_some() { 160.0 } else { 84.0 });
            self.panel(pm, x, y, tw, 38.0, 19.0);
            text.draw(pm, &message, x + 18.0, y + 24.0, 13.0, Weight::Medium, label, None);
        }
        if let Some(o) = &self.overlay {
            // Dim the window, not the transparent corners around it.
            let radius = if self.b.rounded { macrust_ui::settings::WINDOW_R } else { 0.0 };
            if radius > 0.0
                && let Some(p) = gfx::surface(0.0, 0.0, w, h, radius)
            {
                gfx::fill(pm, &p, rgba(0, 0, 0, 0.22));
            } else {
                gfx::fill_rect(pm, 0.0, 0.0, w, h, rgba(0, 0, 0, 0.22));
            }
            let (x, y, cw, ch) = self.card();
            self.panel(pm, x, y, cw, ch, 18.0);
            let (dismiss, confirm) = self.dialog_buttons();
            match o {
                Overlay::Confirm { title, body, button, .. } => {
                    let title = text.ellipsize(title, 15.0, Weight::Bold, cw - 40.0);
                    text.draw(pm, &title, x + 20.0, y + 40.0, 15.0, Weight::Bold, label, None);
                    text.draw(pm, body, x + 20.0, y + 68.0, 13.0, Weight::Regular, secondary, None);
                    self.button(pm, dismiss, "취소", false);
                    if let Some(r) = confirm {
                        self.button(pm, r, button, true);
                    }
                }
                Overlay::Info { rows, .. } => {
                    text.draw(pm, "정보", x + 20.0, y + 36.0, 15.0, Weight::Bold, label, None);
                    for (i, (k, v)) in rows.iter().enumerate() {
                        let ry = y + 68.0 + i as f32 * 26.0;
                        text.draw(pm, k, x + 20.0, ry, 13.0, Weight::Regular, secondary, None);
                        let v = text.ellipsize(v, 13.0, Weight::Regular, cw - 140.0);
                        text.draw(pm, &v, x + 120.0, ry, 13.0, Weight::Regular, label, None);
                    }
                    self.button(pm, dismiss, "닫기", false);
                }
            }
        }
        if let Some(paths) = &self.drag {
            let badge = if paths.len() == 1 {
                format::shorten(model::leaf(&paths[0]), 32)
            } else {
                format!("{}개 항목", paths.len())
            };
            let tw = text.measure(&badge, 12.0, Weight::Medium) + 20.0;
            let (x, y) = (self.pointer.0 + 12.0, self.pointer.1 + 12.0);
            self.panel(pm, x, y, tw, 26.0, 13.0);
            text.draw(pm, &badge, x + 10.0, y + 17.0, 12.0, Weight::Medium, label, None);
        }
        for m in &self.menus {
            let (mw, mh) = m.menu.window_size();
            let Some(mut layer) = Pixmap::new(mw.max(1) as u32, mh.max(1) as u32) else { continue };
            m.menu.draw(&mut layer, &self.ctx);
            pm.draw_pixmap(m.at.0 as i32, m.at.1 as i32, layer.as_ref(), &PixmapPaint::default(), Transform::identity(), None);
        }
    }
}

const TRASH_EMPTY: u32 = 901;

fn inside(r: (f32, f32, f32, f32), x: f32, y: f32) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

fn purge(items: Vec<Trashed>, progress: &Progress) -> Report {
    let mut report = Report::default();
    for t in items {
        if let Err(e) = ops::purge(&t, progress) {
            report.errors.push(explain(&t.original, &e));
        }
    }
    report
}

/// Drops the menu rows nothing on ShizukuOS can carry out, and the separators
/// they leave behind.
fn supported(rows: Vec<MenuEntry>) -> Vec<MenuEntry> {
    let unsupported = [
        menu::RUN_AS,
        menu::SHARE,
        menu::TO_PNG,
        menu::TO_JPEG,
        menu::MORE,
        menu::OPEN_WITH,
        menu::EXPLORER,
    ];
    let mut out: Vec<MenuEntry> = Vec::new();
    for mut r in rows {
        if r.separator {
            if out.last().is_some_and(|l| !l.separator) {
                out.push(r);
            }
            continue;
        }
        if unsupported.contains(&r.tag) {
            continue;
        }
        if !r.children.is_empty() {
            r.children = supported(std::mem::take(&mut r.children));
            if r.children.is_empty() {
                continue;
            }
        }
        out.push(r);
    }
    if out.last().is_some_and(|l| l.separator) {
        out.pop();
    }
    out
}

/// The view options of settings.txt; returns whether dark mode is on.
fn read_settings(b: &mut Browser) -> bool {
    let text = std::fs::read_to_string(sys::settings_path()).unwrap_or_default();
    let v = macrust_ui::settings::Values::parse(&text);
    b.view = match v.get("files_view") {
        "list" => View::List,
        "columns" => View::Columns,
        _ => View::Icons,
    };
    let column = match v.get("files_sort") {
        "modified" => Column::Modified,
        "size" => Column::Size,
        "kind" => Column::Kind,
        _ => Column::Name,
    };
    b.list.set_sort(Sort {
        column,
        ascending: v.get("files_sort_ascending") != "false",
        folders_first: v.get("files_folders_first") != "false",
    });
    b.list.show_hidden = v.on("files_show_hidden");
    b.show_pathbar = v.get("files_show_pathbar") != "false";
    b.show_preview = v.on("files_show_preview");
    crate::theme::use_colours(&v);
    let hour = crate::clock::now().hour;
    crate::clock::is_dark(v.get("appearance"), hour)
}

impl App for Files {
    fn resize(&mut self, w: u32, h: u32, rounded: bool) {
        self.size = (w as f32, h as f32);
        self.b.rounded = rounded;
        self.b.maximized = !rounded;
        self.b.resize(w as f32, h as f32, 1.0);
        self.menus.clear();
        self.after();
    }

    fn set_glass(&mut self, on: bool) {
        self.b.glass = on;
    }

    fn glass(&self) -> Vec<Glass> {
        if !self.b.glass {
            return Vec::new();
        }
        let r = self.b.frame().sidebar;
        vec![Glass {
            x: r.x.round() as i32,
            y: r.y.round() as i32,
            w: r.w.round() as i32,
            h: r.h.round() as i32,
            radius: macrust_ui::files::layout::SIDEBAR_R.round() as u32,
            material: GLASS_REGULAR,
            tint: 0,
            flags: GLASS_NO_RIM | if self.ctx.theme.dark { GLASS_DARK } else { GLASS_LIGHT },
        }]
    }

    fn draw(&mut self, pm: &mut Pixmap) {
        self.b.draw(pm, &self.ctx);
        self.draw_overlays(pm);
    }

    fn input(&mut self, input: Input) {
        match input {
            Input::Move { x, y, held, .. } => self.moved_pointer(x, y, held),
            Input::Down { x, y, mods, double } => self.down(x, y, mods, double),
            Input::Up { x, y, mods } => self.up(x, y, mods),
            Input::RightDown { x, y, .. } => {
                if !self.menus.is_empty() && self.menu_at(x, y).is_none() {
                    self.close_menus();
                }
            }
            Input::RightUp { x, y, .. } => {
                if self.overlay.is_none() && self.menus.is_empty() {
                    let actions = self.b.right_click(x, y, &self.ctx.text);
                    self.perform(actions);
                }
            }
            Input::Leave => {
                self.b.mouse_leave();
                for m in &mut self.menus {
                    m.menu.mouse_leave();
                }
                self.dirty = true;
            }
            Input::Cancel => {}
            Input::Wheel { delta, horizontal, .. } => {
                if let Some(m) = self.menus.last_mut() {
                    m.menu.wheel(delta);
                    self.dirty = true;
                } else if self.overlay.is_none() {
                    if horizontal {
                        self.b.hwheel(delta, true);
                    } else {
                        self.b.wheel(delta, true);
                    }
                    self.after();
                }
            }
            Input::Key { vk, mods } => self.key(vk, mods),
            Input::Char(c) => {
                if self.overlay.is_none() && self.menus.is_empty() {
                    let actions = self.b.char(c);
                    self.perform(actions);
                }
            }
            Input::Active(on) => {
                self.b.active = on;
                self.b.dirty = true;
                if !on {
                    self.close_menus();
                    self.drag = None;
                } else {
                    let (now, tz) = clock();
                    self.b.now = now;
                    self.b.tz = tz;
                }
            }
            Input::Timer(TIMER_REFRESH) => {
                if self.toast.as_ref().is_some_and(|t| t.1 <= super::ticks_ms()) {
                    self.toast = None;
                    self.dirty = true;
                }
                if self.job.is_none() && self.menus.is_empty() && !self.b.editing() && self.b.path != TRASH {
                    self.list(true);
                }
            }
            Input::Timer(_) => {}
        }
    }

    fn is_caption(&mut self, x: f32, y: f32) -> bool {
        self.overlay.is_none()
            && self.menus.is_empty()
            && self.b.hit(x, y, &self.ctx.text) == macrust_ui::files::view::Hit::Caption
    }

    fn take_dirty(&mut self) -> bool {
        let browser = std::mem::replace(&mut self.b.dirty, false);
        std::mem::replace(&mut self.dirty, false) || browser
    }

    fn animating(&self) -> bool {
        self.b.animating() || self.job.is_some() || self.menus.iter().any(|m| m.menu.animating())
    }

    fn tick(&mut self, dt: f32) {
        self.b.tick(dt);
        for m in &mut self.menus {
            m.menu.update(dt);
        }
        self.pump_menus();
        self.menus.retain(|m| !m.menu.finished());
        if self.job.is_some() {
            self.dirty = true;
        }
        self.after();
    }

    fn take_chrome(&mut self) -> Vec<Chrome> {
        std::mem::take(&mut self.chrome)
    }

    fn message(&mut self, msg: u32, _wp: WPARAM, _lp: LPARAM) {
        if msg == WM_WORK {
            self.work();
            self.after();
        } else if msg == sys::changed_message() {
            let dark = read_settings(&mut self.b);
            self.ctx.theme.dark = dark;
            self.b.dirty = true;
            self.signature = 0;
            self.list(true);
        }
    }
}

pub fn run(args: &[String]) {
    let path = args
        .first()
        .cloned()
        .or_else(|| shell::home().filter(|p| p.is_dir()).map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "C:\\".to_string());
    super::run(Spec { class: CLASS, title: "파일", size: WIN, min: MIN }, move |hwnd| Box::new(Files::new(hwnd, path)));
}
