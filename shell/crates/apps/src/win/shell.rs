//! The system services Files leans on: the clipboard (CF_HDROP, as other
//! programs read it) and starting the program that opens a file.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, HWND};
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::System::Threading::{CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW};
use windows_sys::Win32::UI::Shell::{FOLDERID_Profile, SHGetKnownFolderPath, ShellExecuteW};
use windows_sys::core::GUID;

use super::{CoTaskMemFree, wide};

const KF_FLAG_CREATE: u32 = 0x8000;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
/// `DROPFILES`: the offset of the list, a point, and whether it is UTF-16.
const DROPFILES_LEN: usize = 20;
const DROPEFFECT_COPY: u32 = 1;
const DROPEFFECT_MOVE: u32 = 2;

/// A shell known folder of this user.
pub fn known(id: &GUID) -> Option<PathBuf> {
    known_with(id, 0)
}

/// `known`, making the folder first when it is missing.
pub fn known_or_create(id: &GUID) -> Option<PathBuf> {
    known_with(id, KF_FLAG_CREATE)
}

fn known_with(id: &GUID, flags: u32) -> Option<PathBuf> {
    let mut path = null_mut();
    // SAFETY: the returned string is freed with CoTaskMemFree.
    unsafe {
        let hr = SHGetKnownFolderPath(id, flags as _, null_mut(), &mut path);
        let found = (hr >= 0 && !path.is_null()).then(|| {
            let mut n = 0;
            while *path.add(n) != 0 {
                n += 1;
            }
            PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(path, n)))
        });
        CoTaskMemFree(path.cast());
        found.filter(|p| !p.as_os_str().is_empty())
    }
}

pub fn home() -> Option<PathBuf> {
    known(&FOLDERID_Profile).or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
}

struct Clipboard;

impl Clipboard {
    fn open(hwnd: HWND) -> Option<Clipboard> {
        // Another program may hold it for a moment.
        for _ in 0..10 {
            // SAFETY: our own window.
            if unsafe { OpenClipboard(hwnd) } != 0 {
                return Some(Clipboard);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        None
    }

    fn put(&self, format: u32, bytes: &[u8]) -> bool {
        // SAFETY: the block is as large as what is copied into it; the
        // clipboard owns it once SetClipboardData succeeds.
        unsafe {
            let block = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
            if block.is_null() {
                return false;
            }
            let to = GlobalLock(block);
            if to.is_null() {
                GlobalFree(block);
                return false;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), to.cast::<u8>(), bytes.len());
            GlobalUnlock(block);
            if SetClipboardData(format, block).is_null() {
                GlobalFree(block);
                return false;
            }
        }
        true
    }

    fn get(&self, format: u32) -> Option<Vec<u8>> {
        // SAFETY: the clipboard owns the block; it is only read while locked.
        unsafe {
            let block = GetClipboardData(format);
            if block.is_null() {
                return None;
            }
            let n = GlobalSize(block);
            let from = GlobalLock(block);
            if from.is_null() {
                return None;
            }
            let out = std::slice::from_raw_parts(from.cast::<u8>(), n).to_vec();
            GlobalUnlock(block);
            Some(out)
        }
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: opened by `open`.
        unsafe { CloseClipboard() };
    }
}

fn drop_effect() -> u32 {
    let name = wide("Preferred DropEffect");
    // SAFETY: NUL-terminated.
    unsafe { RegisterClipboardFormatW(name.as_ptr()) }
}

fn utf16_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

pub fn set_clipboard_text(hwnd: HWND, text: &str) -> bool {
    let Some(c) = Clipboard::open(hwnd) else { return false };
    // SAFETY: the clipboard is open.
    unsafe { EmptyClipboard() };
    c.put(CF_UNICODETEXT, &utf16_bytes(wide(text)))
}

pub fn clipboard_text(hwnd: HWND) -> Option<String> {
    let bytes = Clipboard::open(hwnd)?.get(CF_UNICODETEXT)?;
    let units: Vec<u16> =
        bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    Some(String::from_utf16_lossy(&units))
}

pub fn set_clipboard_files(hwnd: HWND, files: &[PathBuf], cut: bool) -> bool {
    if files.is_empty() || files.iter().any(|f| f.as_os_str().is_empty()) {
        return false;
    }
    let mut data = vec![0u8; DROPFILES_LEN];
    data[..4].copy_from_slice(&(DROPFILES_LEN as u32).to_le_bytes());
    data[16..20].copy_from_slice(&1u32.to_le_bytes());
    for f in files {
        data.extend(utf16_bytes(wide(&f.to_string_lossy())));
    }
    data.extend([0, 0]);
    let Some(c) = Clipboard::open(hwnd) else { return false };
    // SAFETY: the clipboard is open.
    unsafe { EmptyClipboard() };
    let effect = if cut { DROPEFFECT_MOVE } else { DROPEFFECT_COPY };
    c.put(CF_HDROP, &data) && c.put(drop_effect(), &effect.to_le_bytes())
}

pub fn clipboard_has_files() -> bool {
    // SAFETY: no arguments that can fail.
    unsafe { IsClipboardFormatAvailable(CF_HDROP) != 0 }
}

/// The names of a `DROPFILES` block; only absolute drive paths are taken.
fn parse_drop(data: &[u8]) -> Vec<PathBuf> {
    if data.len() < DROPFILES_LEN {
        return Vec::new();
    }
    let at = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let wide_list = data[16..20] != [0; 4];
    let Some(list) = data.get(at..).filter(|_| wide_list) else { return Vec::new() };
    let units: Vec<u16> = list.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    units
        .split(|&u| u == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .filter(|p| p.get(1..3) == Some(":\\"))
        .map(PathBuf::from)
        .collect()
}

/// The files on the clipboard and whether they were cut.
pub fn clipboard_files(hwnd: HWND) -> Option<(Vec<PathBuf>, bool)> {
    let c = Clipboard::open(hwnd)?;
    let files = parse_drop(&c.get(CF_HDROP)?);
    let cut = c
        .get(drop_effect())
        .and_then(|b| b.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        .is_some_and(|e| e & DROPEFFECT_MOVE != 0);
    (!files.is_empty()).then_some((files, cut))
}

pub fn clear_clipboard(hwnd: HWND) {
    if let Some(_c) = Clipboard::open(hwnd) {
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() };
    }
}

/// Quotes one argument for a command line.
fn quote(arg: &str) -> String {
    let trailing = arg.len() - arg.trim_end_matches('\\').len();
    format!("\"{arg}{}\"", "\\".repeat(trailing))
}

fn start(program: &Path, arguments: &str, folder: Option<&Path>) -> std::io::Result<()> {
    let application = wide(&program.to_string_lossy());
    let mut line = wide(&format!("{} {arguments}", quote(&program.to_string_lossy())));
    let folder = folder.map(|f| wide(&f.to_string_lossy()));
    // SAFETY: the strings live through the call; the command line is writable.
    unsafe {
        let mut startup: STARTUPINFOW = zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut info: PROCESS_INFORMATION = zeroed();
        if CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            folder.as_ref().map_or(null(), |f| f.as_ptr()),
            &startup,
            &mut info,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
    }
    Ok(())
}

/// Starts `program` with `arguments`.
pub fn run(program: &str, arguments: &str) -> bool {
    start(Path::new(program), arguments, None).is_ok()
}

/// The program of the image that opens this kind of file, and what goes
/// before the path.
fn association(ext: &str) -> Option<(&'static str, &'static str)> {
    Some(match ext {
        "txt" | "md" | "log" | "ini" => ("EDITOR.EXE", ""),
        "png" | "bmp" | "ppm" | "jpg" | "jpeg" | "gif" | "webp" | "svg" => ("SAPPHIRE.EXE", ""),
        "zip" | "iso" => ("ARCHIVE.EXE", ""),
        "mp3" | "wav" | "flac" | "ogg" | "opus" | "m4a" | "aac" | "wma" | "m3u" | "m3u8" => ("MUSIC.EXE", ""),
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "mpg" | "mpeg" | "m4v" | "ts" => ("PLAYER.EXE", ""),
        "html" | "htm" => ("TERRASPHERE.EXE", ""),
        _ => return None,
    })
}

/// Opens a file the way a double click does; the text explains a failure.
pub fn open(path: &Path) -> Result<(), String> {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let folder = path.parent();
    if ext == "lnk" {
        // shell32 follows the link: its target, arguments and working folder.
        return shell_execute(path);
    }
    let result = if ext == "exe" {
        start(path, "", folder)
    } else {
        let Some((program, before)) = association(&ext) else {
            return Err("이 파일을 열 수 있는 앱이 없습니다.".to_string());
        };
        let program = Path::new(r"C:\SHZ\SYS64").join(program);
        if !program.is_file() {
            return Err(format!("{}이(가) 설치되어 있지 않습니다.", program.display()));
        }
        start(&program, &format!("{before}{}", quote(&path.to_string_lossy())), folder)
    };
    result.map_err(|e| format!("열지 못했습니다. ({e})"))
}

fn shell_execute(path: &Path) -> Result<(), String> {
    let file = wide(&path.to_string_lossy());
    let dir = path.parent().map(|p| wide(&p.to_string_lossy()));
    // SAFETY: NUL-terminated strings that outlive the call.
    let r = unsafe {
        ShellExecuteW(
            null_mut(),
            null(),
            file.as_ptr(),
            null(),
            dir.as_ref().map_or(null(), |d| d.as_ptr()),
            1,
        )
    };
    if r as usize > 32 { Ok(()) } else { Err(format!("바로 가기를 열지 못했습니다. ({})", r as usize)) }
}

/// Writes a .lnk to `target` through shell32's ShellLink object (IShellLinkW + IPersistFile).
pub fn create_shortcut(link: &Path, target: &Path) -> Result<(), String> {
    const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
    const IID_SHELL_LINK_W: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
    const IID_PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);
    type SetStr = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
    type Query = unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32;
    type Save = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;
    type Release = unsafe extern "system" fn(*mut c_void) -> u32;
    // The vtable entry `i` of a COM object.
    unsafe fn method<F: Copy>(object: *mut c_void, i: usize) -> F {
        // SAFETY: the caller passes a live object and an index within its interface.
        unsafe { std::mem::transmute_copy(&*(*(object as *const *const *const c_void)).add(i)) }
    }
    let target = std::path::absolute(target).map_err(|e| e.to_string())?;
    let to = wide(&target.to_string_lossy());
    let dir = target.parent().map(|p| wide(&p.to_string_lossy()));
    let file = wide(&link.to_string_lossy());
    // SAFETY: standard COM calls on the objects just created, released below.
    unsafe {
        let init = CoInitializeEx(null(), 2);
        let mut sl: *mut c_void = null_mut();
        let mut hr = CoCreateInstance(&CLSID_SHELL_LINK, null_mut(), 1, &IID_SHELL_LINK_W, &mut sl);
        if hr >= 0 {
            hr = method::<SetStr>(sl, 20)(sl, to.as_ptr());
            if hr >= 0 && target.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
                if let Some(d) = &dir {
                    hr = method::<SetStr>(sl, 9)(sl, d.as_ptr());
                }
            }
            let mut pf: *mut c_void = null_mut();
            if hr >= 0 {
                hr = method::<Query>(sl, 0)(sl, &IID_PERSIST_FILE, &mut pf);
            }
            if hr >= 0 {
                hr = method::<Save>(pf, 6)(pf, file.as_ptr(), 1);
                method::<Release>(pf, 2)(pf);
            }
            method::<Release>(sl, 2)(sl);
        }
        if init >= 0 {
            CoUninitialize();
        }
        if hr >= 0 { Ok(()) } else { Err(format!("오류 0x{:08X}", hr as u32)) }
    }
}

/// Another Files window on `folder`.
pub fn new_window(folder: &str) -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| format!("새 창을 열지 못했습니다. ({e})"))?;
    start(&me, &format!("--files {}", quote(folder)), None).map_err(|e| format!("새 창을 열지 못했습니다. ({e})"))
}
