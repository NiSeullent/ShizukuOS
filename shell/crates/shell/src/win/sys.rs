//! Thin wrappers over the Win32 calls the desktop needs.

use macrust_ui::{Material, Pane};
use std::sync::OnceLock;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Shutdown::{
    EWX_POWEROFF, EWX_REBOOT, EXIT_WINDOWS_FLAGS, ExitWindowsEx, SHUTDOWN_REASON,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CONVERTIBLESLATEMODE};
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, OpenProcessToken, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCSTR, PCWSTR, PWSTR};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One line on the console the kernel keeps; the boot tests read these.
pub fn log(msg: impl AsRef<str>) {
    use std::io::Write;
    let mut out = std::io::stdout();
    let _ = writeln!(out, "SHZ-SHELL {}", msg.as_ref());
    let _ = out.flush();
}

#[link(name = "user32")]
unsafe extern "system" {
    fn LockWorkStation() -> i32;
    fn GetLastInputInfo(info: *mut [u32; 2]) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount() -> u32;
}

/// Ends the signed-in session; the sign-in screen comes back.
pub fn log_off() -> bool {
    unsafe { ExitWindowsEx(EXIT_WINDOWS_FLAGS(0), SHUTDOWN_REASON(0)).is_ok() }
}

pub fn lock_screen() -> bool {
    unsafe { LockWorkStation() != 0 }
}

/// What happened since boot, from the kernel's event log: (sequence number, SHZ_EVENT_* kind, name), oldest first, and
/// the sequence number of the newest event. abi/shz_auth.h: SHZ_AUTH_EVENTS.
pub fn events() -> Option<(u64, Vec<(u64, u32, String)>)> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Event {
        seq: u64,
        age_ms: u64,
        kind: u32,
        uid: u32,
        code: u32,
        pid: u32,
        address: u64,
        name: [u8; 32],
    }
    #[repr(C)]
    struct Events {
        version: u32,
        count: u32,
        last_seq: u64,
        event: [Event; 64],
    }
    type NtShzToken = unsafe extern "system" fn(usize, usize, usize, *mut Events) -> i32;
    static CALL: OnceLock<Option<NtShzToken>> = OnceLock::new();
    let call = (*CALL.get_or_init(|| proc("ntdll.dll", b"NtShzToken\0").map(|f| unsafe { std::mem::transmute::<_, NtShzToken>(f) })))?;
    // Safety: the kernel writes at most size_of::<Events>() bytes of plain integers and bytes.
    let mut log: Box<Events> = unsafe { Box::new(std::mem::zeroed()) };
    if unsafe { call(0x20e, 0, size_of::<Events>(), &mut *log) } < 0 {
        return None;
    }
    let list = log.event[..(log.count as usize).min(64)]
        .iter()
        .map(|e| (e.seq, e.kind, String::from_utf8_lossy(e.name.split(|&b| b == 0).next().unwrap_or_default()).into_owned()))
        .collect();
    Some((log.last_seq, list))
}

/// Milliseconds since the last key or mouse input.
pub fn idle_ms() -> Option<u32> {
    let mut info = [8u32, 0]; // LASTINPUTINFO { cbSize, dwTime }
    unsafe { (GetLastInputInfo(&mut info) != 0).then(|| GetTickCount().wrapping_sub(info[1])) }
}

pub fn exists(path: &str) -> bool {
    unsafe { GetFileAttributesW(&HSTRING::from(path)) != INVALID_FILE_ATTRIBUTES }
}

/// Starts `exe` with `args`; true when the process was created.
pub fn spawn(exe: &str, args: &str) -> bool {
    let mut line = wide(&if args.is_empty() { format!("\"{exe}\"") } else { format!("\"{exe}\" {args}") });
    let si = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut pi = PROCESS_INFORMATION::default();
    let dir = HSTRING::from("C:\\SHZ");
    let started = unsafe {
        CreateProcessW(
            &HSTRING::from(exe),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            false,
            PROCESS_CREATION_FLAGS(0),
            None,
            &dir,
            &si,
            &mut pi,
        )
    };
    match started {
        Ok(()) => {
            unsafe {
                let _ = CloseHandle(pi.hThread);
                let _ = CloseHandle(pi.hProcess);
            }
            true
        }
        Err(e) => {
            log(format!("launch failed: {exe}: {e}"));
            false
        }
    }
}

/// Opens a file the way a double click would (shortcuts, documents, programs).
pub fn shell_open(path: &str) -> bool {
    let r = unsafe { ShellExecuteW(None, PCWSTR::null(), &HSTRING::from(path), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    let ok = r.0 as usize > 32;
    if !ok {
        log(format!("open failed: {path}: {}", r.0 as usize));
    }
    ok
}

/// Weekday (0 = Sunday), day, month (0..11), year.
pub struct Now {
    pub weekday: usize,
    pub day: u32,
    pub month: usize,
    pub year: i32,
}

/// The local date.
pub fn now() -> Now {
    let t = shz_apps::clock::now();
    Now {
        weekday: t.weekday as usize,
        day: t.day,
        month: (t.month as usize).saturating_sub(1),
        year: t.year as i32,
    }
}

/// Restarts or powers off the machine.
pub fn power(restart: bool) -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_ok() {
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(PCWSTR::null(), SE_SHUTDOWN_NAME, &mut luid).is_ok() {
                let tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
                };
                let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
            }
            let _ = CloseHandle(token);
        }
        let flags = if restart { EWX_REBOOT } else { EWX_POWEROFF };
        match ExitWindowsEx(flags, SHUTDOWN_REASON(0)) {
            Ok(()) => true,
            Err(e) => {
                log(format!("power request failed: {e}"));
                false
            }
        }
    }
}

/// A function a system DLL may or may not have: the ShizukuOS extensions, and
/// the compositor entry points that arrive with a newer build.
pub fn proc(dll: &str, name: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    debug_assert!(name.ends_with(b"\0"));
    unsafe {
        let dll = HSTRING::from(dll);
        let module = GetModuleHandleW(&dll).or_else(|_| LoadLibraryW(&dll)).ok()?;
        GetProcAddress(module, PCSTR(name.as_ptr()))
    }
}

const LOOK_DARK: u32 = 1;
const LOOK_SHADOWS: u32 = 2;
const LOOK_NO_GLASS: u32 = 4;
const LOOK_NO_ANIM: u32 = 8;

/// Window frames and system colours; only the shell's process may set them.
pub fn set_appearance(dark: bool, glass: bool, animations: bool) {
    static SET: OnceLock<Option<unsafe extern "system" fn(u32) -> i32>> = OnceLock::new();
    let f = SET.get_or_init(|| proc("user32.dll", b"ShzSetDesktopAppearance\0").map(|f| unsafe { std::mem::transmute(f) }));
    let mut flags = LOOK_SHADOWS | if dark { LOOK_DARK } else { 0 };
    flags |= if glass { 0 } else { LOOK_NO_GLASS };
    flags |= if animations { 0 } else { LOOK_NO_ANIM };
    if let Some(f) = f {
        unsafe {
            f(flags);
        }
    }
    // The compositor's glass, shadows and window animations (dwmapi).
    if let Some(f) = proc("dwmapi.dll", b"DwmShzSetAppearance\0") {
        // SAFETY: it takes the same flags and returns an HRESULT.
        unsafe {
            let f: unsafe extern "system" fn(u32) -> i32 = std::mem::transmute(f);
            f(flags);
        }
    }
}

/// dwmapi's slab of liquid glass under a layered window (`shz_glass_t`).
#[repr(C)]
struct Glass {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    radius: u32,
    material: u32,
    tint: u32,
    flags: u32,
}

const GLASS_MAX: usize = 16;
const GLASS_NO_RIM: u32 = 4;
const LOOK_GLASS_OFF: u32 = 4;

type SetGlass = unsafe extern "system" fn(HWND, *const Glass, u32) -> i32;

fn set_glass_proc() -> Option<SetGlass> {
    static SET: OnceLock<Option<SetGlass>> = OnceLock::new();
    // SAFETY: the documented signature of DwmShzSetGlass.
    *SET.get_or_init(|| proc("dwmapi.dll", b"DwmShzSetGlass\0").map(|f| unsafe { std::mem::transmute(f) }))
}

/// Whether the system draws glass under windows and the look has it on.
pub fn glass_available() -> bool {
    let Some(get) = proc("dwmapi.dll", b"DwmShzGetAppearance\0") else { return false };
    let mut flags = 0u32;
    // SAFETY: it writes one DWORD and returns an HRESULT.
    let hr = unsafe {
        let get: unsafe extern "system" fn(*mut u32) -> i32 = std::mem::transmute(get);
        get(&mut flags)
    };
    hr >= 0 && flags & LOOK_SHADOWS != 0 && flags & LOOK_GLASS_OFF == 0 && set_glass_proc().is_some()
}

/// Puts glass under `panes` of the layered window `hwnd`; none removes it.
pub fn set_glass(hwnd: HWND, panes: &[Pane]) {
    let Some(set) = set_glass_proc() else { return };
    let slabs: Vec<Glass> = panes
        .iter()
        .take(GLASS_MAX)
        .map(|p| Glass {
            x: p.x.round() as i32,
            y: p.y.round() as i32,
            w: p.w.round() as i32,
            h: p.h.round() as i32,
            radius: p.radius.round().max(0.0) as u32,
            material: p.material as u32,
            tint: 0,
            flags: if p.material == Material::MenuBar { GLASS_NO_RIM } else { 0 },
        })
        .collect();
    // SAFETY: `slabs` holds `len` entries for the length of the call.
    unsafe {
        set(hwnd, slabs.as_ptr(), slabs.len() as u32);
    }
}

/// Where minimized windows of `hwnd` should fly to, for a compositor that
/// animates it.
pub fn set_minimize_target(hwnd: HWND, rect: windows::Win32::Foundation::RECT) {
    type Fn_ = unsafe extern "system" fn(HWND, *const windows::Win32::Foundation::RECT) -> i32;
    static SET: OnceLock<Option<Fn_>> = OnceLock::new();
    let f = SET.get_or_init(|| proc("dwmapi.dll", b"DwmShzSetMinimizeTarget\0").map(|f| unsafe { std::mem::transmute(f) }));
    if let Some(f) = f {
        unsafe {
            f(hwnd, &rect);
        }
    }
}

/// Registers the desktop window as the shell's (not in the SDK headers).
pub fn set_shell_window(hwnd: windows::Win32::Foundation::HWND) -> bool {
    let Some(f) = proc("user32.dll", b"SetShellWindow\0") else { return false };
    // SAFETY: user32's SetShellWindow takes one window and returns a BOOL.
    unsafe {
        let f: unsafe extern "system" fn(windows::Win32::Foundation::HWND) -> i32 = std::mem::transmute(f);
        f(hwnd) != 0
    }
}

/// The window manager's part of the theme (`shz_theme_t`); only the shell's process may set it.
pub fn set_theme(theme: &[u8; macrust_ui::theme::THEME_BYTES]) {
    let Some(f) = proc("user32.dll", b"ShzSetDesktopTheme\0") else { return };
    // SAFETY: it reads `sizeof(shz_theme_t)` bytes, which the array holds, and returns a BOOL.
    let ok = unsafe {
        let f: unsafe extern "system" fn(*const u8) -> i32 = std::mem::transmute(f);
        f(theme.as_ptr())
    };
    if ok == 0 {
        log("the theme was refused".to_string());
    }
}

/// Mutes every system sound, or gives them back, in `%WINDIR%\SHZSOUND.INI` (`shz_theme::sounds`).
pub fn set_system_sounds(on: bool) {
    let windir = std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    let ini = std::path::PathBuf::from(windir).join("SHZSOUND.INI");
    let bytes = match std::fs::read(&ini) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !on => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => return log(format!("the sound scheme could not be read: {e}")),
    };
    // Windows writes these files as UTF-16 too; a code page that is not UTF-8 is left alone.
    let wide = bytes.starts_with(&[0xff, 0xfe]);
    let text = if wide {
        String::from_utf16(&bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).ok()
    } else {
        String::from_utf8(bytes.clone()).ok()
    };
    let Some(text) = text else { return log("the sound scheme is not readable text".to_string()) };
    let new = shz_theme::sounds::switch(&text, on);
    let new = if wide {
        [0xff, 0xfe].into_iter().chain(new.encode_utf16().flat_map(u16::to_le_bytes)).collect()
    } else {
        new.into_bytes()
    };
    if new != bytes {
        if let Err(e) = shz_apps::store::replace(&ini, &new) {
            log(format!("the sound scheme was not changed: {e}"));
        }
    }
}

/// Is the machine used as a tablet? Windows' SM_CONVERTIBLESLATEMODE is 0 in
/// slate mode, which ShizukuOS keeps while tablet mode is on.
pub fn tablet_mode() -> bool {
    // SAFETY: plain queries.
    unsafe { GetSystemMetrics(SM_CONVERTIBLESLATEMODE) == 0 }
}
