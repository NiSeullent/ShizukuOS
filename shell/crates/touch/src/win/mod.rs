//! The Windows side of SHZTOUCH.EXE. One thread: a hidden controller window
//! for gestures, broadcasts and the timer, and the keyboard's window. The
//! shell holds Win+Ctrl+T and Win+Ctrl+K and broadcasts them.

mod apps;
mod keys;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use macrust_ui::{Ctx, WinRect};
use macrust_ui::strings::Strings;
use macrust_ui::theme::Theme;
use shz_overlay::surface::Surface;
use shz_overlay::{settings, win as sys};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Input::Touch::{
    CloseTouchInputHandle, GetTouchInputInfo, HTOUCHINPUT, REGISTER_TOUCH_WINDOW_FLAGS, RegisterTouchWindow,
    TOUCHEVENTF_DOWN, TOUCHEVENTF_UP, TOUCHINPUT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetForegroundWindow, GetMessageW, GetSystemMetrics, MA_NOACTIVATE,
    MSG, PostQuitMessage, SM_CXSCREEN, SM_CYSCREEN, SetTimer, TranslateMessage, WM_DESTROY, WM_DISPLAYCHANGE,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEACTIVATE, WM_MOUSEMOVE, WM_TIMER, WM_TOUCH, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_POPUP,
};
use windows::core::{PCWSTR, w};

use crate::keyboard::{Keyboard, Layout, Output};
use crate::policy::{self, Command, Hardware, Mode};

const CONTROLLER_CLASS: PCWSTR = w!("ShzTouchController");
const PANEL_CLASS: PCWSTR = w!("ShzTouchPanel");
const WM_SYSGESTURE: u32 = 0x8001; // WM_APP + 1
const TIMER_POLL: usize = 1;
const MOUSE_CONTACT: u32 = u32::MAX;

pub(crate) fn log(msg: impl AsRef<str>) {
    sys::log("SHZ-TOUCH", msg);
}

struct Messages {
    toggle_tablet: u32,
    toggle_keyboard: u32,
    show_keyboard: u32,
    widgets_panel: u32,
    settings_changed: u32,
}

struct App {
    controller: HWND,
    msgs: Messages,
    ctx: Ctx,
    screen: (i32, i32),
    mode: Mode,
    auto_keyboard: bool,
    hardware: Option<Hardware>,
    /// The work area the maximised windows were last fitted to.
    work: (i32, i32, i32, i32),
    keyboard: Keyboard,
    panel: Surface,
    panel_open: bool,
    /// contact id -> key index
    pressed: HashMap<u32, usize>,
    repeat: Option<(u32, u32)>, // (contact, ticks held) for Backspace and arrows
    last_front: HWND,
    maximized: HashSet<isize>,
    lifted: Option<apps::Lifted>,
    split: Option<apps::Split>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|c| c.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

impl App {
    fn new(controller: HWND) -> Self {
        let screen = screen_size();
        let ctx = Ctx::new(shz_overlay::fonts(), Theme { dark: false }, &Strings::KO);
        let panel = Surface::new(PANEL_CLASS, "ShizukuOS Touch Keyboard", WS_EX_NOACTIVATE, true);
        // SAFETY: our own window.
        unsafe {
            let _ = RegisterTouchWindow(panel.hwnd, REGISTER_TOUCH_WINDOW_FLAGS(0));
        }
        let mut app = Self {
            controller,
            msgs: Messages {
                toggle_tablet: sys::registered(sys::WM_TABLET_TOGGLE),
                toggle_keyboard: sys::registered(sys::WM_KEYBOARD_TOGGLE),
                show_keyboard: sys::registered(sys::WM_KEYBOARD_SHOW),
                widgets_panel: sys::registered(sys::WM_WIDGETS_PANEL),
                settings_changed: sys::registered(sys::WM_SETTINGS_CHANGED),
            },
            ctx,
            screen,
            mode: Mode::Auto,
            auto_keyboard: true,
            hardware: None,
            work: (0, 0, 0, 0),
            keyboard: Keyboard::new(Layout::Korean),
            panel,
            panel_open: false,
            pressed: HashMap::new(),
            repeat: None,
            last_front: HWND::default(),
            maximized: HashSet::new(),
            lifted: None,
            split: None,
        };
        app.load_settings();
        app
    }

    fn load_settings(&mut self) {
        let s = settings::load();
        let mode = s.get("tablet.mode").map_or(Mode::Auto, |v| Mode::parse(v));
        // Only a new tablet choice is applied at the next look: every other settings change (the theme, the
        // screen) must leave a tablet mode that was switched by hand as it is.
        if mode != self.mode {
            self.mode = mode;
            self.hardware = None;
        }
        self.auto_keyboard = s.get("tablet.keyboard").is_none_or(|v| v != "manual");
        self.ctx.theme.dark = s.get("appearance").is_some_and(|v| v == "dark");
        if self.panel_open {
            self.draw_panel();
        }
    }

    fn panel_rect(&self) -> WinRect {
        let h = (self.screen.1 * 38 / 100).clamp(240, 460.min(self.screen.1 * 6 / 10));
        WinRect { x: 0, y: self.screen.1 - h, w: self.screen.0, h }
    }

    fn draw_panel(&mut self) {
        let r = self.panel_rect();
        self.panel.prepare(r);
        self.keyboard.layout_keys(r.w as f32, r.h as f32);
        let pressed: Vec<usize> = self.pressed.values().copied().collect();
        self.keyboard.draw(&self.ctx, &mut self.panel.pm, &pressed);
        self.panel.present();
    }

    fn show_keyboard(&mut self, show: bool) {
        if show == self.panel_open {
            return;
        }
        self.panel_open = show;
        self.keyboard.reset();
        self.pressed.clear();
        self.repeat = None;
        if show {
            self.draw_panel();
            self.panel.raise();
            self.lifted = apps::lift_above(self.panel_rect().y, self.panel.hwnd);
        } else {
            self.panel.hide();
            if let Some(l) = self.lifted.take() {
                l.restore();
            }
        }
        log(if show { "keyboard shown" } else { "keyboard hidden" });
    }

    fn press(&mut self, contact: u32, x: f32, y: f32) {
        let Some(i) = self.keyboard.hit(x, y) else { return };
        let action = self.keyboard.keys[i].action;
        self.pressed.insert(contact, i);
        self.fire(action);
        use crate::keyboard::Action::{Backspace, Left, Right};
        if matches!(action, Backspace | Left | Right) {
            self.repeat = Some((contact, 0));
        }
    }

    fn release(&mut self, contact: u32) {
        if self.repeat.is_some_and(|r| r.0 == contact) {
            self.repeat = None;
        }
        if self.pressed.remove(&contact).is_some() && self.panel_open {
            self.draw_panel();
        }
    }

    fn fire(&mut self, action: crate::keyboard::Action) {
        match self.keyboard.press(action) {
            Output::Hide => return self.show_keyboard(false),
            out => keys::send(&out),
        }
        if self.panel_open {
            self.draw_panel();
        }
    }

    fn command(&mut self, c: Command) {
        log(format!("gesture: {c:?}"));
        match c {
            Command::Widgets => keys::broadcast(self.msgs.widgets_panel),
            Command::Keyboard => self.show_keyboard(!self.panel_open),
            Command::Split => {
                let work = apps::work_area(self.screen);
                match self.split.take() {
                    Some(s) => s.end(),
                    None => self.split = apps::Split::begin(work, self.controller),
                }
            }
            other => keys::chord(other),
        }
    }

    fn set_tablet(&mut self, on: bool) {
        type SetMode = unsafe extern "system" fn(i32) -> i32;
        let Some(f) = sys::proc("user32.dll", b"ShzSetTabletMode\0") else { return };
        // SAFETY: the export has this signature.
        let ok = unsafe { std::mem::transmute::<_, SetMode>(f)(on as i32) } != 0;
        if ok {
            log(if on { "tablet mode on" } else { "tablet mode off" });
        }
    }

    /// Four times a second: follow the hardware, look after the windows.
    fn poll(&mut self) {
        let hw = hardware();
        if let Some(on) = policy::wanted(self.mode, hw, self.hardware) {
            self.set_tablet(on);
        }
        let now = Hardware { tablet: self::hardware().tablet, ..hw };
        self.hardware = Some(now);
        if now.tablet {
            // The shell sets the new work area some time after the screen has turned or the Dock has changed.
            let a = apps::work_area(self.screen);
            if self.work != (a.left, a.top, a.right, a.bottom) {
                self.work = (a.left, a.top, a.right, a.bottom);
                apps::refit(&self.maximized);
            }
            apps::maximize_new(&mut self.maximized, self.split.as_ref());
        } else if !self.maximized.is_empty() {
            apps::restore_all(&mut self.maximized);
            if let Some(s) = self.split.take() {
                s.end();
            }
        }
        // SAFETY: a plain query.
        let front = unsafe { GetForegroundWindow() };
        if front != self.last_front {
            self.last_front = front;
            self.keyboard.reset();
        }
        if let Some(s) = &self.split
            && !s.alive()
        {
            self.split = None;
        }
    }

    fn repeat_tick(&mut self) {
        let Some((contact, ticks)) = self.repeat else { return };
        self.repeat = Some((contact, ticks + 1));
        // After half a second, about ten a second.
        if ticks >= 5 && let Some(&i) = self.pressed.get(&contact) {
            let action = self.keyboard.keys[i].action;
            self.fire(action);
        }
    }

    fn handle(&mut self, hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        if hwnd == self.panel.hwnd {
            return self.panel_message(msg, wp, lp);
        }
        if let Some(s) = self.split.as_mut()
            && hwnd == s.divider()
        {
            return s.message(msg, wp, lp);
        }
        if hwnd != self.controller {
            return None;
        }
        match msg {
            WM_SYSGESTURE => {
                let (x, y) = sys::point(lp);
                if let Some(c) = policy::gesture((wp.0 & 0xffff) as u32, x, y, self.screen.0) {
                    self.command(c);
                }
            }
            WM_TIMER if wp.0 == TIMER_POLL => {
                self.repeat_tick();
                self.poll();
            }
            WM_DISPLAYCHANGE => {
                self.screen = screen_size();
                if let Some(s) = self.split.take() {
                    s.end(); // its halves were cut for the old screen
                }
                if self.panel_open {
                    self.draw_panel();
                }
            }
            m if m == self.msgs.toggle_tablet => self.toggle_tablet(),
            m if m == self.msgs.toggle_keyboard => self.show_keyboard(!self.panel_open),
            m if m == self.msgs.show_keyboard => {
                if self.auto_keyboard && hardware().tablet {
                    self.show_keyboard(true);
                }
            }
            m if m == self.msgs.settings_changed => self.load_settings(),
            WM_DESTROY => {
                // SAFETY: ends this thread's loop.
                unsafe { PostQuitMessage(0) };
            }
            _ => return None,
        }
        Some(LRESULT(0))
    }

    fn toggle_tablet(&mut self) {
        let hw = hardware();
        self.set_tablet(!hw.tablet);
        self.hardware = Some(Hardware { tablet: !hw.tablet, ..hw });
        if self.mode != Mode::Auto {
            self.mode = if hw.tablet { Mode::Off } else { Mode::On };
            let _ = settings::set("tablet.mode", self.mode.name());
        }
    }

    fn panel_message(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_TOUCH => {
                let n = (wp.0 & 0xffff).min(10);
                let mut t = [TOUCHINPUT::default(); 10];
                let h = HTOUCHINPUT(lp.0 as *mut _);
                // SAFETY: room for n contacts.
                if unsafe { GetTouchInputInfo(h, &mut t[..n], size_of::<TOUCHINPUT>() as i32) }.is_ok() {
                    let r = self.panel_rect();
                    for c in &t[..n] {
                        let (x, y) = ((c.x / 100 - r.x) as f32, (c.y / 100 - r.y) as f32);
                        if c.dwFlags.0 & TOUCHEVENTF_DOWN.0 != 0 {
                            self.press(c.dwID, x, y);
                        } else if c.dwFlags.0 & TOUCHEVENTF_UP.0 != 0 {
                            self.release(c.dwID);
                        }
                    }
                }
                // SAFETY: the handle of this message.
                unsafe {
                    let _ = CloseTouchInputHandle(h);
                }
            }
            WM_LBUTTONDOWN => {
                let (x, y) = sys::point(lp);
                self.press(MOUSE_CONTACT, x as f32, y as f32);
            }
            WM_LBUTTONUP => self.release(MOUSE_CONTACT),
            WM_MOUSEMOVE => {}
            WM_MOUSEACTIVATE => return Some(LRESULT(MA_NOACTIVATE as isize)),
            _ => return None,
        }
        Some(LRESULT(0))
    }
}

fn screen_size() -> (i32, i32) {
    // SAFETY: plain queries.
    unsafe { (GetSystemMetrics(SM_CXSCREEN).max(640), GetSystemMetrics(SM_CYSCREEN).max(480)) }
}

fn hardware() -> Hardware {
    type State = unsafe extern "system" fn() -> u32;
    let Some(f) = sys::proc("user32.dll", b"ShzTabletState\0") else { return Hardware { keyboard: true, ..Default::default() } };
    // SAFETY: the export has this signature.
    Hardware::from_bits(unsafe { std::mem::transmute::<_, State>(f)() })
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    with_app(|a| a.handle(hwnd, msg, wp, lp))
        .flatten()
        // SAFETY: the arguments are those we were given.
        .unwrap_or_else(|| unsafe { DefWindowProcW(hwnd, msg, wp, lp) })
}

pub fn run() {
    // SAFETY: a named mutex: one instance per session.
    unsafe {
        let _m = CreateMutexW(None, true, w!("Local\\ShizukuOS.Touch"));
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }
    }
    std::panic::set_hook(Box::new(|i| log(format!("PANIC {i}"))));
    sys::register_class(CONTROLLER_CLASS, wndproc);
    sys::register_class(PANEL_CLASS, wndproc);
    sys::register_class(apps::DIVIDER_CLASS, wndproc);
    // SAFETY: a hidden top-level window (broadcasts reach only those).
    let controller = unsafe {
        CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, CONTROLLER_CLASS, w!("ShizukuOS Tablet"), WS_POPUP, 0, 0, 0, 0,
            None, None, None, None)
    };
    let Ok(controller) = controller else {
        log("no controller window");
        return;
    };
    APP.with(|a| *a.borrow_mut() = Some(App::new(controller)));
    type Register = unsafe extern "system" fn(HWND, u32) -> i32;
    let gestures = sys::proc("user32.dll", b"ShzRegisterSystemGestures\0")
        // SAFETY: the export has this signature.
        .map(|f| unsafe { std::mem::transmute::<_, Register>(f)(controller, WM_SYSGESTURE) != 0 })
        .unwrap_or(false);
    // SAFETY: our own window.
    unsafe {
        SetTimer(Some(controller), TIMER_POLL, 100, None);
    }
    log(format!("READY gestures={}", gestures as u8));
    let mut msg = MSG::default();
    // SAFETY: the usual loop.
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
