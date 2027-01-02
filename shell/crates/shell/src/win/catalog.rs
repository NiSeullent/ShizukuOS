//! The programs the desktop can start. An entry appears only when its
//! executable is in the image.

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
    ALL.iter().copied().filter(|p| sys::exists(p.exe) && !(hidden && p.exe == SANDBOX_EXE)).collect()
}

/// The catalogue entry a window's program belongs to.
pub fn by_exe<'a>(list: &'a [Program], exe: &str) -> Option<&'a Program> {
    let file = |p: &str| p.rsplit('\\').next().unwrap_or(p).to_ascii_uppercase();
    let want = file(exe);
    list.iter().find(|p| p.exe != SELF_EXE && file(p.exe) == want)
}
