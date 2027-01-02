//! The programs the desktop can start. An entry appears only when its
//! executable is in the image.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::sys;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// Also the icon name under C:\SHZ\ICONS.
    pub id: &'static str,
    pub name: &'static str,
    pub exe: &'static str,
    pub args: &'static str,
    /// Extra words search matches.
    pub words: &'static str,
    /// Kept in the Dock.
    pub pinned: bool,
}

const fn p(id: &'static str, name: &'static str, exe: &'static str, args: &'static str, words: &'static str, pinned: bool) -> Program {
    Program { id, name, exe, args, words, pinned }
}

/// The shell's own image, which also runs the file manager and Settings.
pub const SELF_EXE: &str = "C:\\SHZ\\SYS64\\SHZSHELL.EXE";

const SANDBOX_EXE: &str = "C:\\SHZ\\SYS64\\SANDBOX.EXE";

pub const ALL: &[Program] = &[
    p("files", "파일", SELF_EXE, "--files", "files explorer finder 탐색기 폴더 문서", true),
    p("browser", "Terrasphere", "C:\\SHZ\\SYS64\\TERRASPHERE.EXE", "", "browser web internet 브라우저 인터넷 웹", true),
    p("editor", "편집기", "C:\\SHZ\\SYS64\\EDITOR.EXE", "", "editor text notepad 메모 텍스트", true),
    p("media-center", "미디어 센터", "C:\\SHZ\\SYS64\\MEDIACENTER.EXE", "", "media center tv music photo 미디어", true),
    p("recorder", "녹음기", "C:\\SHZ\\SYS64\\SHZREC.EXE", "", "record voice recorder microphone mic 녹음 마이크 음성", false),
    p("sound-manager", "사운드 매니저", "C:\\SHZ\\SYS64\\SHZSNDMGR.EXE", "", "sound audio mixer volume equalizer midi synth 소리 음향 볼륨 이퀄라이저 신디사이저 피아노", false),
    p("music", "음악", "C:\\SHZ\\SYS64\\MUSIC.EXE", "", "music muzik 음악 wav 소리", false),
    p("photos", "Sapphire", "C:\\SHZ\\SYS64\\SAPPHIRE.EXE", "", "photo image 사진 그림", false),
    p("paint", "그림판", "C:\\SHZ\\SYS64\\PAINT.EXE", "", "paint draw 그리기", true),
    p("calculator", "계산기", "C:\\SHZ\\SYS64\\CALC.EXE", "", "calc calculator 계산", true),
    p("clock", "시계", "C:\\SHZ\\SYS64\\CLOCK.EXE", "", "clock timer calendar 타이머 달력", false),
    p("archive", "압축", "C:\\SHZ\\SYS64\\ARCHIVE.EXE", "", "archive zip unzip", false),
    p("charmap", "문자표", "C:\\SHZ\\SYS64\\CHARMAP.EXE", "", "charmap 특수 문자", false),
    p("taskmgr", "작업 관리자", "C:\\SHZ\\SYS64\\TASKMGR.EXE", "", "taskmgr task process 프로세스", true),
    p("sysinfo", "시스템 정보", "C:\\SHZ\\SYS64\\SYSINFO.EXE", "", "sysinfo system memory 메모리 정보", false),
    p("drive", "복구와 백업", "C:\\SHZ\\SYS64\\SHZRECOVERY.EXE", "", "backup restore recovery update 백업 복원 복구 업데이트", false),
    p("computer", "디스크", "C:\\SHZ\\SYS64\\SHZDISKS.EXE", "", "disk drive usb format eject exfat ntfs 디스크 드라이브 포맷 제거 검사", false),
    p("popion", "Popion", "C:\\SHZ\\SYS64\\POPION.EXE", "", "popion game arcade 팝이온 게임 오락", false),
    p("mines", "지뢰 찾기", "C:\\SHZ\\SYS64\\GAMES.EXE", "", "games mines 게임", false),
    p("snake", "뱀 게임", "C:\\SHZ\\SYS64\\SNAKE.EXE", "", "snake game 게임", false),
    p("reversi", "리버시", "C:\\SHZ\\SYS64\\REVERSI.EXE", "", "reversi othello 오셀로 게임", false),
    p("camera", "카메라", "C:\\SHZ\\SYS64\\CAMERA.EXE", "", "camera webcam photo 웹캠 사진", false),
    p("accounts", "사용자 계정", "C:\\SHZ\\SYS64\\LOCK.EXE", "--accounts", "account user 사용자 계정 추가 삭제", false),
    p("password", "암호 바꾸기", "C:\\SHZ\\SYS64\\LOCK.EXE", "--password", "password 암호 비밀번호 계정 account", false),
    p("snip", "캡처 도구", "C:\\SHZ\\SYS64\\SNIP.EXE", "", "snip screenshot capture 스크린샷 화면 캡처", false),
    p("record", "화면 녹화", "C:\\SHZ\\SYS64\\SNIP.EXE", "/record", "record video gif 녹화 화면 동영상", false),
    p("sudoku", "스도쿠", "C:\\SHZ\\SYS64\\SUDOKU.EXE", "", "sudoku puzzle 퍼즐 게임", false),
    p("cliphist", "클립보드 기록", "C:\\SHZ\\SYS64\\CLIPHIST.EXE", "", "clipboard history paste 클립보드 붙여넣기 복사 기록", false),
    p("vm", "가상 머신", "C:\\SHZ\\SYS64\\SHZVM.EXE", "", "vm virtual machine iso linux 가상머신 가상 머신 리눅스", false),
    p("ease", "손쉬운 사용", "C:\\SHZ\\SYS64\\EASE.EXE", "", "accessibility magnifier zoom invert night light sticky keys mouse keyboard 접근성 돋보기 확대 색 반전 회색조 야간 조명 고정 키 마우스 키보드 왼손", false),
    p("events", "이벤트 뷰어", "C:\\SHZ\\SYS64\\EVENTS.EXE", "", "events eventvwr viewer log crash security 이벤트 로그 오류 충돌 문제 로그인 기록", false),
    p("terminal", "터미널", "C:\\SHZ\\SYS64\\CMD.EXE", "", "terminal cmd console 명령 콘솔", false),
    p("sandbox", "샌드박스", SANDBOX_EXE, "", "sandbox secure folder private 보안 폴더 비밀", false),
    p("settings", "설정", SELF_EXE, "--settings", "settings control 환경설정 테마", true),
];

/// The Sandbox app writes this file when the person hides it; typing sandbox.exe in search still starts it.
fn sandbox_hidden() -> bool {
    std::env::var("APPDATA").is_ok_and(|dir| sys::exists(&format!("{dir}\\macRust\\sandbox-hidden")))
}

pub fn installed() -> Vec<Program> {
    let hidden = sandbox_hidden();
    ALL.iter()
        .copied()
        .filter(|p| sys::exists(p.exe) && !(hidden && p.exe == SANDBOX_EXE))
        .chain(shortcuts())
        .collect()
}

/// The signed-in account's Start menu folder of shortcuts.
pub fn start_menu() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs"))
}

/// What "시작 프로그램" opens at sign-in.
pub fn startup_items() -> Vec<String> {
    let Some(folder) = start_menu().map(|p| p.join("Startup")) else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(folder) else { return Vec::new() };
    let mut out: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path().to_string_lossy().into_owned())
        .filter(|p| !p.to_ascii_lowercase().ends_with("desktop.ini"))
        .collect();
    out.sort();
    out
}

fn collect(folder: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    for e in entries.flatten() {
        let path = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => {
                if depth < 3 && !e.file_name().eq_ignore_ascii_case("Startup") {
                    collect(&path, depth + 1, out);
                }
            }
            Ok(_) if path.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) && out.len() < 200 => out.push(path),
            _ => {}
        }
    }
}

/// Programs installers (or "시작 메뉴에 추가") put in the Start menu.
fn shortcuts() -> Vec<Program> {
    // Program carries static strings; each shortcut is leaked once and reused.
    static SEEN: Mutex<Vec<Program>> = Mutex::new(Vec::new());
    let mut paths = Vec::new();
    if let Some(folder) = start_menu() {
        collect(&folder, 0, &mut paths);
    }
    paths.sort();
    let Ok(mut seen) = SEEN.lock() else { return Vec::new() };
    paths
        .iter()
        .map(|path| {
            let exe = path.to_string_lossy().into_owned();
            if let Some(p) = seen.iter().find(|p| p.exe == exe) {
                return *p;
            }
            let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
            let p = Program { id: leak(format!("lnk:{exe}")), name: leak(name), exe: leak(exe), args: "", words: "", pinned: false };
            seen.push(p);
            p
        })
        .collect()
}

/// The catalogue entry a window's program belongs to.
pub fn by_exe<'a>(list: &'a [Program], exe: &str) -> Option<&'a Program> {
    let file = |p: &str| p.rsplit('\\').next().unwrap_or(p).to_ascii_uppercase();
    let want = file(exe);
    list.iter().find(|p| p.exe != SELF_EXE && file(p.exe) == want)
}
