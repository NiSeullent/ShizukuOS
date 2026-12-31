//! Thin wrappers over the Win32 calls the desktop needs.

use std::sync::OnceLock;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Shutdown::{EWX_POWEROFF, EWX_REBOOT, ExitWindowsEx, SHUTDOWN_REASON};
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, OpenProcessToken, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
};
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

pub fn lock_screen() -> bool {
    unsafe { LockWorkStation() != 0 }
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

/// Weekday (0 = Sunday), day, month (0..11), year, hour, minute.
pub struct Now {
    pub weekday: usize,
    pub day: u32,
    pub month: usize,
    pub year: i32,
    pub hour: u32,
    pub minute: u32,
}

pub fn now() -> Now {
    let t = unsafe { GetLocalTime() };
    Now {
        weekday: t.wDayOfWeek as usize,
        day: t.wDay as u32,
        month: (t.wMonth as usize).saturating_sub(1),
        year: t.wYear as i32,
        hour: t.wHour as u32,
        minute: t.wMinute as u32,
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

/// Window frames and system colours; only the shell's process may set them.
pub fn set_appearance(dark: bool) {
    static SET: OnceLock<Option<unsafe extern "system" fn(u32) -> i32>> = OnceLock::new();
    let f = SET.get_or_init(|| proc("user32.dll", b"ShzSetDesktopAppearance\0").map(|f| unsafe { std::mem::transmute(f) }));
    let flags = LOOK_SHADOWS | if dark { LOOK_DARK } else { 0 };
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
