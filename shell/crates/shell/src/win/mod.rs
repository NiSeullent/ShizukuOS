//! The Windows side of the desktop: window classes, the message loop and the
//! frame pacing.

mod catalog;
mod desktop;
mod fonts;
mod icons;
mod overview;
mod settings;
mod shell;
mod surface;
mod sys;
mod tasks;
mod theme;
mod wallpaper;

use std::cell::RefCell;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    DefWindowProcW, DispatchMessageW, GetMessageW, IDC_ARROW, LoadCursorW, MSG, PM_REMOVE, PeekMessageW, PostMessageW,
    RegisterClassExW, TranslateMessage, WM_APP, WM_HOTKEY, WM_PAINT, WM_QUIT, WM_TIMER, WNDCLASSEXW,
};
use windows::core::{PCWSTR, w};

use shell::Shell;

thread_local! {
    static SHELL: RefCell<Option<Shell>> = const { RefCell::new(None) };
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // A call made while handling a message can deliver another one
    // synchronously; the shell is busy then and the nested one gets the default.
    let handled = SHELL.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => guard.as_mut().and_then(|shell| shell.handle(hwnd, msg, wp, lp)),
        Err(_) => {
            // Left invalid, to be painted from the message loop.
            if msg == WM_PAINT {
                return Some(LRESULT(0));
            }
            // Hot keys, timers and posted notices must not be lost.
            if (msg >= WM_APP || msg == WM_TIMER || msg == WM_HOTKEY) && unsafe { PostMessageW(Some(hwnd), msg, wp, lp) }.is_ok() {
                return Some(LRESULT(0));
            }
            None
        }
    });
    handled.unwrap_or_else(|| unsafe { DefWindowProcW(hwnd, msg, wp, lp) })
}

fn register_classes() {
    unsafe {
        let hinst = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        for class in [surface::CLASS, surface::MENUBAR_CLASS, surface::DOCK_CLASS] {
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassExW(&wc);
        }
    }
}

fn with_shell<R>(f: impl FnOnce(&mut Shell) -> R) -> Option<R> {
    SHELL.with(|cell| cell.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

fn desktop() {
    unsafe {
        let _mutex = CreateMutexW(None, true, w!("Local\\ShizukuOS.Shell"));
        if GetLastError() == ERROR_ALREADY_EXISTS {
            sys::log("another desktop is running");
            return;
        }
    }
    register_classes();
    let shell = Shell::new();
    SHELL.with(|cell| *cell.borrow_mut() = Some(shell));
    with_shell(|s| s.start());
    startup_sound();

    let mut msg = MSG::default();
    loop {
        if with_shell(|s| s.animating()).unwrap_or(false) {
            let began = Instant::now();
            unsafe {
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    if msg.message == WM_QUIT {
                        return;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            with_shell(|s| s.frame());
            // About 60 frames a second, less when a frame is expensive.
            let spent = began.elapsed();
            std::thread::sleep(Duration::from_millis(16).saturating_sub(spent).max(Duration::from_millis(2)));
        } else {
            if unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 <= 0 {
                return;
            }
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

/// The sound scheme's "SystemStart" event, through winmm. A missing device or
/// file means silence.
fn startup_sound() {
    const SND_ASYNC: u32 = 0x1;
    const SND_NODEFAULT: u32 = 0x2;
    const SND_ALIAS: u32 = 0x1_0000;
    let event = w!("SystemStart");
    if let Some(f) = sys::proc("winmm.dll", b"PlaySoundW\0") {
        // SAFETY: PlaySoundW takes a name, an unused module and flags.
        unsafe {
            let play: unsafe extern "system" fn(PCWSTR, isize, u32) -> i32 = std::mem::transmute(f);
            play(event, 0, SND_ALIAS | SND_ASYNC | SND_NODEFAULT);
        }
    }
}

pub fn run() {
    std::panic::set_hook(Box::new(|info| {
        sys::log(format!("PANIC {info}"));
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        // Account creation is still done by the earlier shell's screen.
        Some(flag @ ("--firstboot" | "--firstboot-complete")) => {
            sys::spawn("C:\\SHZ\\SYS64\\SHZDESK.EXE", flag);
        }
        Some("--files") => shz_apps::run_files(&args[1..]),
        Some("--settings") => shz_apps::run_settings(&args[1..]),
        _ => desktop(),
    }
}
