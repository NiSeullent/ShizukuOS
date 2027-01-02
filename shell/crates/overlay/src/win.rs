//! Small wrappers over the Win32 calls both programs need.

use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{CreateProcessW, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW};
use windows::Win32::UI::WindowsAndMessaging::{
    CS_DBLCLKS, IDC_ARROW, LoadCursorW, RegisterClassExW, RegisterWindowMessageW, WNDCLASSEXW,
};
use windows::core::{HSTRING, PCSTR, PCWSTR, PWSTR};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One line on the console the kernel keeps; the boot tests read these.
pub fn log(tag: &str, msg: impl AsRef<str>) {
    use std::io::Write;
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{tag} {}", msg.as_ref());
    let _ = out.flush();
}

/// Starts `exe` with `args`; true when the process was created.
pub fn spawn(exe: &str, args: &str) -> bool {
    let mut line = wide(&if args.is_empty() { format!("\"{exe}\"") } else { format!("\"{exe}\" {args}") });
    let si = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every pointer lives over the call.
    let started = unsafe {
        CreateProcessW(&HSTRING::from(exe), Some(PWSTR(line.as_mut_ptr())), None, None, false, PROCESS_CREATION_FLAGS(0), None,
            PCWSTR::null(), &si, &mut pi)
    };
    if started.is_ok() {
        // SAFETY: handles we were just given.
        unsafe {
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        }
    }
    started.is_ok()
}

/// A function a system DLL may or may not have (the ShizukuOS extensions).
pub fn proc(dll: &str, name: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    debug_assert!(name.ends_with(b"\0"));
    // SAFETY: the name is zero terminated.
    unsafe {
        let dll = HSTRING::from(dll);
        let module = GetModuleHandleW(&dll).or_else(|_| LoadLibraryW(&dll)).ok()?;
        GetProcAddress(module, PCSTR(name.as_ptr()))
    }
}

/// The number of a message other programs can send by its name.
pub fn registered(name: &str) -> u32 {
    // SAFETY: a plain string.
    unsafe { RegisterWindowMessageW(&HSTRING::from(name)) }
}

pub type WndProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

pub fn register_class(name: PCWSTR, wndproc: WndProc) {
    // SAFETY: the class name is a static string and wndproc has the right type.
    unsafe {
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DBLCLKS,
            lpfnWndProc: Some(wndproc),
            hInstance: GetModuleHandleW(PCWSTR::null()).unwrap_or_default().into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: name,
            ..Default::default()
        };
        RegisterClassExW(&wc);
    }
}

/// The point of a mouse message or a packed screen point.
pub fn point(lp: LPARAM) -> (i32, i32) {
    ((lp.0 & 0xffff) as u16 as i16 as i32, ((lp.0 >> 16) & 0xffff) as u16 as i16 as i32)
}

/// Messages both programs broadcast or listen to.
pub const WM_TABLET_TOGGLE: &str = "ShizukuOS.TabletMode.Toggle";
pub const WM_KEYBOARD_TOGGLE: &str = "ShizukuOS.Keyboard.Toggle";
pub const WM_KEYBOARD_SHOW: &str = "ShizukuOS.Keyboard.Show";
pub const WM_WIDGETS_PANEL: &str = "ShizukuOS.Widgets.TogglePanel";
pub const WM_SETTINGS_CHANGED: &str = "macRust.SettingsChanged";
