//! The desktop itself: what is on screen, what the input does, and the frames.

use std::time::{Duration, Instant};

use macrust_ui::apps::{AppItem, Apps, AppsEvent};
use macrust_ui::control::{ControlCenter, ControlEvent, ControlState};
use macrust_ui::dock::{Dock, DockConfig, DockEntry, DockEvent, Fallback, Section};
use macrust_ui::menu::{MenuEntry, MenuEvent, PopupMenu};
use macrust_ui::menubar::{BarEvent, BarItem, BarStyle, MenuBar, Status};
use macrust_ui::notify::{Banner, NoteEvent, NoteView, NotificationCenter, Today};
use macrust_ui::search::{self, Entry, Index, Kind};
use macrust_ui::spotlight::{Glyph, Row, SpotEvent, Spotlight};
use macrust_ui::strings::Strings;
use macrust_ui::switcher::{Switcher, SwitcherItem};
use macrust_ui::symbols::Symbol;
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::Color;
use macrust_ui::wallpaper::Vibrancy;
use macrust_ui::{Ctx, Key, Mods, WinRect};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey, UnregisterHotKey, VK_A,
    VK_BACK, VK_CONTROL, VK_D, VK_DELETE, VK_DOWN, VK_E, VK_END, VK_ESCAPE, VK_HOME, VK_I, VK_L, VK_LEFT, VK_LWIN, VK_MENU, VK_N,
    VK_NEXT, VK_PRIOR, VK_R, VK_RETURN, VK_RIGHT, VK_RWIN, VK_S, VK_SHIFT, VK_SNAPSHOT, VK_SPACE, VK_TAB, VK_UP,
    VK_K, VK_T, VK_W,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, KillTimer, HWND_BROADCAST, MA_NOACTIVATE, PostMessageW, RegisterWindowMessageW, SM_CXSCREEN, SM_CYSCREEN, SetForegroundWindow, SetTimer, WINDOW_EX_STYLE, WM_CHAR, WM_DISPLAYCHANGE, WM_HOTKEY, WM_KEYDOWN, WM_SETTINGCHANGE,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEACTIVATE, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_PAINT, WM_RBUTTONUP, WM_SYSKEYDOWN,
    WM_TIMER, WS_EX_NOACTIVATE,
};
use shz_theme::{Layout, Theme as Look};
use windows::core::w;

use super::catalog::{self, Program};
use super::desktop::Desktop;
use super::icons::Icons;
use super::overview::{Card, Overview};
use super::settings::{self, Settings};
use super::surface::{CLASS, DOCK_CLASS, MENUBAR_CLASS, Surface};
use super::{fonts, sys, tasks, theme, wallpaper};

/// Tells the companion programs, by the registered message they listen for.
fn broadcast(name: &str) {
    unsafe {
        let msg = RegisterWindowMessageW(&windows::core::HSTRING::from(name));
        let _ = PostMessageW(Some(HWND_BROADCAST), msg, WPARAM(0), LPARAM(0));
    }
}

/// How much larger the desktop is drawn for fingers.
const TABLET_SCALE: f32 = 1.3;

const HK_WIN: i32 = 1;
const HK_SEARCH: i32 = 2;
const HK_APPS: i32 = 3;
const HK_SWITCH: i32 = 4;
const HK_SWITCH_BACK: i32 = 5;
const HK_OVERVIEW: i32 = 6;
const HK_DESKTOP: i32 = 7;
const HK_FILES: i32 = 8;
const HK_CONTROL: i32 = 9;
const HK_NOTES: i32 = 10;
const HK_SETTINGS: i32 = 11;
const HK_LEFT: i32 = 12;
const HK_RIGHT: i32 = 13;
const HK_UP: i32 = 14;
const HK_DOWN: i32 = 15;
const HK_TASKMGR: i32 = 16;
const HK_SHOT: i32 = 17;
const HK_OVERVIEW2: i32 = 18;
const HK_RUN: i32 = 19;
const HK_SNIP: i32 = 20;
const HK_LOCK: i32 = 22;
/// Win+Shift+R: start or stop recording the screen (SNIP.EXE /record).
const HK_RECORD: i32 = 23;
const HK_ZOOM_IN: i32 = 24;
const HK_ZOOM_OUT: i32 = 25;
const HK_ZOOM_OFF: i32 = 26;
const HK_FILTER: i32 = 27;
const HK_WIDGETS: i32 = 28;
const HK_TABLET: i32 = 29;
const HK_KEYBOARD: i32 = 30;
const VK_C: u16 = 0x43;
const VK_OEM_PLUS: u16 = 0xBB;
const VK_OEM_MINUS: u16 = 0xBD;
/// The accessibility settings: magnifier, colour filters, keyboard and mouse.
const EASE: &str = r"C:\SHZ\SYS64\EASE.EXE";

/// The snipping tool: PrtSc captures the whole screen, Win+Shift+S a dragged rectangle.
const SNIP: &str = "C:\\SHZ\\SYS64\\SNIP.EXE";
/// Escape, held only while a menu or panel is open: they never take the focus.
const HK_ESC: i32 = 21;

const TIMER_STATUS: usize = 1;
const TIMER_WIN: usize = 2;
const TIMER_SWITCH: usize = 3;
const TIMER_CORNER: usize = 4;
const TIMER_BANNER: usize = 5;
const TIMER_CARET: usize = 6;

const T_ABOUT: u32 = 1;
const T_SETTINGS: u32 = 2;
const T_APPS: u32 = 3;
const T_TASKMGR: u32 = 4;
const T_RESTART: u32 = 5;
const T_SHUTDOWN: u32 = 6;
const T_RESTART_NOW: u32 = 7;
const T_SHUTDOWN_NOW: u32 = 8;
const T_CANCEL: u32 = 9;
const T_CLOSE_APP: u32 = 10;
const T_HIDE_APP: u32 = 11;
const T_HIDE_OTHERS: u32 = 12;
const T_SHOW_ALL: u32 = 13;
const T_MINIMIZE: u32 = 14;
const T_ZOOM: u32 = 15;
const T_TILE_LEFT: u32 = 16;
const T_TILE_RIGHT: u32 = 17;
const T_CENTER: u32 = 18;
const T_DARK: u32 = 19;
const T_NEXT_WALL: u32 = 20;
const T_SHOW_DESKTOP: u32 = 21;
const T_MAGNIFY: u32 = 22;
const T_AUTOHIDE: u32 = 23;
const T_OPEN: u32 = 24;
const T_QUIT_DOCK: u32 = 25;
const T_OVERVIEW: u32 = 26;
const T_LOCK: u32 = 27;
const T_LOGOUT: u32 = 28;
const T_LOGOUT_NOW: u32 = 29;
/// Window rows of a menu: T_WINDOW + index into `menu_windows`.
const T_WINDOW: u32 = 1000;

const WALLPAPERS: [&str; 3] = ["drop", "aurora", "ember"];

#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Bar,
    Confirm,
    Dock,
    Desktop,
}

#[derive(Clone)]
enum Target {
    Launch(Program),
    Copy(String),
    Run(String, String),
}

pub struct Shell {
    ctx: Ctx,
    settings: Settings,
    programs: Vec<Program>,
    icons: Icons,
    screen: (i32, i32),
    scale: f32,
    /// The scale of the screen alone, without tablet mode.
    base_scale: f32,
    tablet: bool,
    desktop: Desktop,
    wallpaper_drawn: bool,
    vibrancy: Option<Vibrancy>,

    bar: MenuBar,
    bar_s: Surface,
    dock: Dock,
    dock_s: Surface,
    /// Invisible strip as tall as the resting Dock: user32 keeps maximized
    /// windows above the window of this class.
    reserve_s: Surface,
    dock_hidden: bool,
    /// The theme in force; it decides the layout.
    theme: Look,
    /// A full-screen app is in front: the bar and Dock are out of its way.
    fullscreen: bool,

    /// Whether HK_ESC is registered.
    esc_held: bool,
    /// Catches the click outside an open menu or panel.
    shield: Surface,
    menu: Option<PopupMenu>,
    menu_s: Surface,
    menu_owner: Owner,
    menu_windows: Vec<HWND>,
    dock_menu_key: String,

    spot: Spotlight,
    spot_s: Surface,
    spot_targets: Vec<Target>,
    index: Index,

    apps: Apps,
    apps_s: Surface,
    apps_list: Vec<Program>,

    control: Option<ControlCenter>,
    control_s: Surface,
    center: Option<NotificationCenter>,
    center_s: Surface,
    banner: Option<(Banner, Instant)>,
    banner_s: Surface,
    notes: Vec<NoteView>,
    next_note: i64,
    do_not_disturb: bool,
    /// Level (percent) and mute waiting to be written to settings.txt.
    sound_unsaved: Option<(u32, bool)>,

    switcher: Option<Switcher>,
    switcher_s: Surface,
    switch_list: Vec<HWND>,
    switch_index: usize,

    overview: Overview,

    wins: Vec<tasks::Win>,
    front: Option<HWND>,
    /// Windows the "show desktop" action minimized.
    hidden_all: Vec<HWND>,
    win_pending: bool,
    /// The idle time has passed and the lock was asked for.
    idle_locked: bool,
    /// Newest event of the kernel's event log already seen (crash notifications).
    events_seen: Option<u64>,
    corner_armed: bool,
    last_frame: Option<Instant>,
    settings_msg: u32,
}

fn lparam_point(lp: LPARAM) -> (f32, f32) {
    let v = lp.0 as u32;
    ((v & 0xffff) as i16 as f32, (v >> 16) as i16 as f32)
}

fn key_down(vk: u16) -> bool {
    unsafe { GetAsyncKeyState(vk as i32) as u16 & 0x8000 != 0 }
}

fn map_key(vk: u16) -> Option<Key> {
    Some(match vk {
        v if v == VK_UP.0 => Key::Up,
        v if v == VK_DOWN.0 => Key::Down,
        v if v == VK_LEFT.0 => Key::Left,
        v if v == VK_RIGHT.0 => Key::Right,
        v if v == VK_HOME.0 => Key::Home,
        v if v == VK_END.0 => Key::End,
        v if v == VK_PRIOR.0 => Key::PageUp,
        v if v == VK_NEXT.0 => Key::PageDown,
        v if v == VK_RETURN.0 => Key::Enter,
        v if v == VK_ESCAPE.0 => Key::Escape,
        v if v == VK_BACK.0 => Key::Backspace,
        v if v == VK_DELETE.0 => Key::Delete,
        v if v == VK_TAB.0 => Key::Tab,
        v if v == VK_A.0 && key_down(VK_CONTROL.0) => Key::SelectAll,
        _ => return None,
    })
}

fn screen_size() -> (i32, i32) {
    // SAFETY: no arguments that can fail.
    unsafe { (GetSystemMetrics(SM_CXSCREEN).max(480), GetSystemMetrics(SM_CYSCREEN).max(480)) }
}

fn scale_for(screen: (i32, i32)) -> f32 {
    match screen.1 {
        h if h >= 2000 => 2.0,
        h if h >= 1350 => 1.5,
        _ => 1.0,
    }
}

fn mods() -> Mods {
    Mods { ctrl: key_down(VK_CONTROL.0), shift: key_down(VK_SHIFT.0), alt: key_down(VK_MENU.0) }
}

impl Shell {
    pub fn new() -> Self {
        let settings = settings::load();
        let screen = screen_size();
        let scale = scale_for(screen);
        let ctx = Ctx::new(fonts::load(), Theme { dark: settings.dark }, &Strings::KO);
        let programs = catalog::installed();
        let index = search_index(&programs);
        let none = WINDOW_EX_STYLE(0);
        Self {
            desktop: Desktop::new(screen.0, screen.1),
            dock: Dock::new(DockConfig { icon: settings.icon_size, magnified: settings.magnified_size, magnify: settings.magnification, ..DockConfig::default() }),
            // The bar and Dock never take the focus from the window in front.
            bar_s: Surface::new(MENUBAR_CLASS, "ShizukuOS Menu Bar", WS_EX_NOACTIVATE, true),
            dock_s: Surface::new(CLASS, "ShizukuOS Dock", WS_EX_NOACTIVATE, true),
            reserve_s: Surface::new(DOCK_CLASS, "ShizukuOS Dock Space", WS_EX_NOACTIVATE, false),
            shield: Surface::new(CLASS, "ShizukuOS Shield", WS_EX_NOACTIVATE, true),
            menu_s: Surface::new(CLASS, "ShizukuOS Menu", WS_EX_NOACTIVATE, true),
            spot_s: Surface::new(CLASS, "ShizukuOS Search", none, true),
            apps_s: Surface::new(CLASS, "ShizukuOS Apps", none, true),
            control_s: Surface::new(CLASS, "ShizukuOS Control Center", WS_EX_NOACTIVATE, true),
            center_s: Surface::new(CLASS, "ShizukuOS Notifications", WS_EX_NOACTIVATE, true),
            banner_s: Surface::new(CLASS, "ShizukuOS Banner", WS_EX_NOACTIVATE, true),
            switcher_s: Surface::new(CLASS, "ShizukuOS Switcher", WS_EX_NOACTIVATE, true),
            overview: Overview::new(),
            ctx,
            settings,
            programs,
            icons: Icons::default(),
            screen,
            scale,
            base_scale: scale,
            tablet: false,
            wallpaper_drawn: false,
            vibrancy: None,
            bar: MenuBar::new(),
            dock_hidden: false,
            theme: Look::default(),
            fullscreen: false,
            menu: None,
            menu_owner: Owner::Bar,
            menu_windows: Vec::new(),
            dock_menu_key: String::new(),
            spot: Spotlight::new(),
            spot_targets: Vec::new(),
            index,
            apps: Apps::new(),
            apps_list: Vec::new(),
            control: None,
            esc_held: false,
            center: None,
            banner: None,
            notes: Vec::new(),
            next_note: 1,
            do_not_disturb: false,
            sound_unsaved: None,
            switcher: None,
            switch_list: Vec::new(),
            switch_index: 0,
            wins: Vec::new(),
            front: None,
            hidden_all: Vec::new(),
            win_pending: false,
            idle_locked: false,
            events_seen: None,
            corner_armed: true,
            last_frame: None,
            settings_msg: 0,
        }
    }

    pub fn start(&mut self) {
        self.apply_theme();
        self.apply_appearance();
        self.ctx.compositor = sys::glass_available();
        sys::log(format!("glass={}", u8::from(self.ctx.compositor)));
        shz_apps::restore_settings();
        let registered = self.desktop.show();
        self.load_wallpaper();
        let (w, h) = (self.screen.0 as f32, self.screen.1 as f32);
        self.bar.set_screen(w, self.scale, &self.ctx);
        self.dock.set_screen(w, h, self.scale);
        self.spot.set_screen(w, h, self.scale);
        self.apps.set_screen(w, h, self.scale);
        self.fill_launcher();
        self.refresh(true);
        self.apply_work_area();
        self.render();
        self.register_keys();
        unsafe {
            self.settings_msg = RegisterWindowMessageW(w!("macRust.SettingsChanged"));
            SetTimer(Some(self.bar_s.hwnd), TIMER_STATUS, 500, None);
            SetTimer(Some(self.bar_s.hwnd), TIMER_CORNER, 150, None);
        }
        self.follow_tablet_mode();
        // Keyboard, mouse and screen settings last until sign-out: apply this account's choices again.
        if std::env::var_os("APPDATA").is_some_and(|a| std::path::PathBuf::from(a).join(r"ShizukuOS\ease.cfg").exists()) {
            self.ease("/apply");
        }
        for item in catalog::startup_items() {
            sys::log(format!("startup: {item}"));
            if !sys::shell_open(&item) {
                self.notify("시작 프로그램", "열 수 없습니다", &item);
            }
        }
        // The boot tests read this line.
        sys::log(format!(
            "READY registered={} desktop_painted={} tray_painted={}",
            u8::from(registered),
            u8::from(self.wallpaper_drawn),
            u8::from(self.dock_s.shown && self.bar_s.shown),
        ));
        self.welcome();
        // Tablet mode with the touch keyboard, and the widgets: programs of their
        // own, so that neither can take the desktop down.
        for exe in ["C:\\SHZ\\SYS64\\SHZTOUCH.EXE", "C:\\SHZ\\SYS64\\SHZWIDGT.EXE"] {
            if std::path::Path::new(exe).exists() {
                sys::spawn(exe, "");
            }
        }
    }

    /// Tablet mode came or went: finger-sized menu bar, Dock and panels.
    fn follow_tablet_mode(&mut self) {
        let tablet = sys::tablet_mode();
        if tablet == self.tablet {
            return;
        }
        self.tablet = tablet;
        self.scale = if tablet { self.base_scale * TABLET_SCALE } else { self.base_scale };
        self.dismiss();
        let (w, h) = (self.screen.0 as f32, self.screen.1 as f32);
        self.dock.set_screen(w, h, self.scale);
        self.spot.set_screen(w, h, self.scale);
        self.apps.set_screen(w, h, self.scale);
        self.apply_work_area();
        self.redraw();
        sys::log(format!("tablet={}", u8::from(tablet)));
    }

    fn welcome(&mut self) {
        let marker = shz_apps::data_dir().join("welcomed");
        if marker.exists() {
            return;
        }
        let _ = std::fs::write(marker, "1");
        self.notify(
            "ShizukuOS",
            "ShizukuOS에 오신 것을 환영합니다",
            "Win 키는 앱, Win+Space는 검색, Win+Tab은 모든 윈도우입니다.",
        );
    }

    fn register_keys(&mut self) {
        let win = MOD_WIN | MOD_NOREPEAT;
        let keys: [(i32, HOT_KEY_MODIFIERS, u16); 29] = [
            (HK_WIN, win, VK_LWIN.0),
            (HK_SEARCH, win, VK_SPACE.0),
            (HK_APPS, MOD_CONTROL | MOD_NOREPEAT, VK_ESCAPE.0),
            (HK_SWITCH, MOD_ALT, VK_TAB.0),
            (HK_SWITCH_BACK, MOD_ALT | MOD_SHIFT, VK_TAB.0),
            (HK_OVERVIEW, win, VK_TAB.0),
            (HK_DESKTOP, win, VK_D.0),
            (HK_FILES, win, VK_E.0),
            (HK_CONTROL, win, VK_A.0),
            (HK_NOTES, win, VK_N.0),
            (HK_SETTINGS, win, VK_I.0),
            (HK_LEFT, win, VK_LEFT.0),
            (HK_RIGHT, win, VK_RIGHT.0),
            (HK_UP, win, VK_UP.0),
            (HK_DOWN, win, VK_DOWN.0),
            (HK_TASKMGR, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, VK_ESCAPE.0),
            (HK_SHOT, MOD_NOREPEAT, VK_SNAPSHOT.0),
            (HK_SNIP, win | MOD_SHIFT, VK_S.0),
            (HK_RECORD, win | MOD_SHIFT, VK_R.0),
            (HK_RUN, win, VK_R.0),
            (HK_LOCK, win, VK_L.0),
            (HK_OVERVIEW2, MOD_CONTROL | MOD_NOREPEAT, VK_UP.0),
            (HK_ZOOM_IN, win, VK_OEM_PLUS),
            (HK_ZOOM_OUT, win, VK_OEM_MINUS),
            (HK_ZOOM_OFF, win, VK_ESCAPE.0),
            (HK_FILTER, win | MOD_CONTROL, VK_C),
            // SHZTOUCH.EXE and SHZWIDGT.EXE act on these. Registered here so that Win used with them does not
            // open the apps on release.
            (HK_WIDGETS, win, VK_W.0),
            (HK_TABLET, win | MOD_CONTROL, VK_T.0),
            (HK_KEYBOARD, win | MOD_CONTROL, VK_K.0),
        ];
        let mut on = 0;
        for (id, m, vk) in keys {
            if unsafe { RegisterHotKey(Some(self.bar_s.hwnd), id, m, vk as u32) }.is_ok() {
                on += 1;
            }
        }
        sys::log(format!("shortcuts registered={on} of={}", keys.len()));
    }

    fn load_wallpaper(&mut self) {
        let pm = wallpaper::load(&self.settings.wallpaper, self.settings.dark, self.screen.0 as u32, self.screen.1 as u32);
        self.wallpaper_drawn = self.desktop.set_wallpaper(&pm);
        let vibrancy = Vibrancy::new(&pm);
        self.bar.contrast_with(&vibrancy);
        // Without the blurred copy the bar and Dock are drawn solid.
        self.ctx.vibrancy = self.settings.transparency.then(|| Vibrancy::new(&pm));
        self.vibrancy = Some(vibrancy);
    }

    /// Keeps maximized windows above the Dock.
    fn apply_work_area(&mut self) {
        let h = if self.taskbar() { self.bar.height_px() } else { self.dock.reserved_height() };
        if self.autohide() || h <= 0 {
            self.reserve_s.hide();
            return;
        }
        self.reserve_s.prepare(WinRect { x: 0, y: self.screen.1 - h, w: self.screen.0, h });
        self.reserve_s.present();
    }

    // --- windows --------------------------------------------------------

    fn app_key(&self, w: &tasks::Win) -> String {
        let class = tasks::class_name(w.hwnd);
        if class.starts_with("ShzFiles") {
            return "files".into();
        }
        if class.starts_with("ShzSettings") {
            return "settings".into();
        }
        match catalog::by_exe(&self.programs, &w.exe) {
            Some(p) => p.id.into(),
            None if w.exe.is_empty() => format!("title:{}", w.title),
            None => w.exe.clone(),
        }
    }

    fn app_name(&self, key: &str, w: Option<&tasks::Win>) -> String {
        if let Some(p) = self.programs.iter().find(|p| p.id == key) {
            return p.name.into();
        }
        w.map(|w| w.title.clone()).unwrap_or_default()
    }

    fn windows_of(&self, key: &str) -> Vec<tasks::Win> {
        self.wins.iter().filter(|w| self.app_key(w) == key).cloned().collect()
    }

    /// Re-reads the window list; redraws the bar and Dock when it changed.
    fn refresh(&mut self, force: bool) {
        let wins = tasks::snapshot();
        let fg = tasks::foreground();
        if wins.iter().any(|w| w.hwnd == fg) {
            self.front = Some(fg);
        } else if fg == self.desktop.hwnd || self.front.is_some_and(|h| !wins.iter().any(|w| w.hwnd == h && !w.minimized)) {
            self.front = None;
        }
        let changed = force || wins != self.wins;
        self.wins = wins;
        if changed {
            self.rebuild_dock();
        }
        self.update_status();
        self.check_fullscreen();
    }

    fn check_fullscreen(&mut self) {
        let full = self.front.is_some_and(|h| {
            let r = tasks::rect(h);
            r.left <= 0 && r.top <= 0 && r.right >= self.screen.0 && r.bottom >= self.screen.1
        });
        if full == self.fullscreen {
            return;
        }
        self.fullscreen = full;
        if full {
            self.bar_s.hide();
            self.dock_s.hide();
        } else {
            self.bar_s.dirty = true;
            self.dock_s.dirty = true;
            self.bar_s.raise();
            self.dock_s.raise();
        }
    }

    fn rebuild_dock(&mut self) {
        let mut entries: Vec<DockEntry> = Vec::new();
        let keys: Vec<String> = self.wins.iter().rev().map(|w| self.app_key(w)).collect();
        let entry = |key: &str, label: String, icon_id: &str, running: bool, pinned: bool, icons: &Icons| DockEntry {
            key: key.into(),
            label,
            icon: icons.get(icon_id).or_else(|| icons.get("app")),
            picture: None,
            running,
            section: Section::Apps,
            fallback: Fallback::App,
            pinned,
        };
        for p in self.programs.iter().filter(|p| p.pinned) {
            let running = keys.iter().any(|k| k == p.id);
            entries.push(entry(p.id, p.name.into(), p.id, running, true, &self.icons));
        }
        for key in &keys {
            if entries.iter().any(|e| &e.key == key) {
                continue;
            }
            let w = self.wins.iter().find(|w| &self.app_key(w) == key);
            entries.push(entry(key, self.app_name(key, w), key, true, false, &self.icons));
        }
        self.dock.set_entries(entries);
        self.dock_s.dirty = true;
        // Where each window flies when it is minimized.
        for w in &self.wins {
            if let Some((x, y, iw, ih)) = self.dock.icon_rect(&self.app_key(w)) {
                sys::set_minimize_target(w.hwnd, RECT { left: x as i32, top: y as i32, right: (x + iw) as i32, bottom: (y + ih) as i32 });
            }
        }
    }

    fn update_status(&mut self) {
        let front = self.front.and_then(|h| self.wins.iter().find(|w| w.hwnd == h));
        let app = match front {
            Some(w) => self.app_name(&self.app_key(w), Some(w)),
            None => "ShizukuOS".into(),
        };
        let t = sys::now();
        let time = shz_apps::clock::hours(shz_apps::clock::now(), self.settings.clock_24h);
        let status = Status {
            app: self.ctx.text.ellipsize(&app, 13.0 * self.scale, macrust_ui::text::Weight::Bold, 220.0 * self.scale),
            clock: if self.settings.clock_date {
                self.ctx.strings.clock_with(t.weekday, t.day, t.month, &time)
            } else {
                time
            },
            focus: self.do_not_disturb,
            ..Status::default()
        };
        if self.bar.set_status(status, &self.ctx) {
            self.bar_s.dirty = true;
        }
    }

    fn fill_launcher(&mut self) {
        self.apps.set_catalogue(self.programs.iter().map(|p| AppItem { name: p.name.into(), target: p.id.into(), words: p.words.into() }), false);
        // The launcher sorts, and speaks of apps by their sorted position.
        self.apps_list = self.apps.items().iter().filter_map(|a| self.programs.iter().find(|p| p.id == a.target).copied()).collect();
    }

    /// Picks up shortcuts added to the Start menu since the last look.
    fn reload_programs(&mut self) {
        let programs = catalog::installed();
        if programs != self.programs {
            self.programs = programs;
            self.index = search_index(&self.programs);
            self.fill_launcher();
        }
    }

    fn launch(&mut self, p: Program) {
        if p.exe.to_ascii_lowercase().ends_with(".lnk") {
            if !sys::shell_open(p.exe) {
                self.notify(p.name, "바로 가기를 열 수 없습니다", p.exe);
            }
            return;
        }
        if p.exe == catalog::SELF_EXE {
            // The file manager and Settings are their own processes; an open
            // one comes forward.
            if let Some(w) = self.windows_of(p.id).first() {
                tasks::activate(w.hwnd);
                return;
            }
        }
        self.dock.bounce(p.id);
        self.dock_s.dirty = true;
        if !sys::spawn(p.exe, p.args) {
            self.notify(p.name, "앱을 열 수 없습니다", p.exe);
        }
    }

    fn launch_id(&mut self, id: &str) {
        match self.programs.iter().find(|p| p.id == id).copied() {
            Some(p) => self.launch(p),
            None => self.notify("ShizukuOS", "이 앱은 설치되어 있지 않습니다", id),
        }
    }

    /// The window a Win+arrow shortcut acts on: the one in front now, since
    /// `front` can lag behind a just-opened one.
    fn target(&self) -> Option<HWND> {
        let now = tasks::foreground();
        if self.wins.iter().any(|w| w.hwnd == now) { Some(now) } else { self.front }
    }

    fn show_desktop(&mut self) {
        let open: Vec<HWND> = self.wins.iter().filter(|w| !w.minimized).map(|w| w.hwnd).collect();
        if open.is_empty() {
            for h in std::mem::take(&mut self.hidden_all).into_iter().rev() {
                if tasks::alive(h) {
                    tasks::activate(h);
                }
            }
        } else {
            for &h in &open {
                tasks::minimize(h);
            }
            self.hidden_all = open;
        }
        self.refresh(false);
    }

    fn work_area(&self) -> RECT {
        let bottom = match () {
            () if self.taskbar() => self.bar.height_px(),
            () if self.autohide() => 0,
            () => self.dock.reserved_height(),
        };
        RECT { left: 0, top: self.top_inset(), right: self.screen.0, bottom: self.screen.1 - bottom }
    }

    fn tile(&mut self, part: u32) {
        let Some(h) = self.target() else { return };
        let a = self.work_area();
        let half = (a.right - a.left) / 2;
        match part {
            T_TILE_LEFT => tasks::place(h, RECT { right: a.left + half, ..a }),
            T_TILE_RIGHT => tasks::place(h, RECT { left: a.left + half, ..a }),
            _ => {
                let r = tasks::rect(h);
                let (w, ht) = ((r.right - r.left).min(a.right - a.left), (r.bottom - r.top).min(a.bottom - a.top));
                let (x, y) = (a.left + (a.right - a.left - w) / 2, a.top + (a.bottom - a.top - ht) / 2);
                tasks::place(h, RECT { left: x, top: y, right: x + w, bottom: y + ht });
            }
        }
    }

    // --- menus and panels -----------------------------------------------

    fn raise_chrome(&self) {
        self.bar_s.raise();
        // A taskbar's icons are the Dock's window on top of it.
        if self.taskbar() {
            self.dock_s.raise();
        }
    }

    // --- the theme ------------------------------------------------------

    fn taskbar(&self) -> bool {
        self.theme.layout == Layout::Taskbar
    }

    /// Height taken from the top of the screen.
    fn top_inset(&self) -> i32 {
        if self.taskbar() { 0 } else { self.bar.height_px() }
    }

    /// A panel that drops from the top bar rises from a taskbar instead.
    fn anchor(&self, r: WinRect) -> WinRect {
        if self.taskbar() { WinRect { y: self.screen.1 - self.bar.height_px() - r.h, ..r } } else { r }
    }

    /// The top bar layout keeps the Dock out of the way; a taskbar stays.
    fn autohide(&self) -> bool {
        match self.theme.layout {
            Layout::Dock => self.settings.autohide,
            Layout::Taskbar => false,
            Layout::TopBar => true,
        }
    }

    fn dock_config(&self) -> DockConfig {
        if self.taskbar() {
            return DockConfig::taskbar();
        }
        let s = &self.settings;
        DockConfig { icon: s.icon_size, magnified: s.magnified_size, magnify: s.magnification, ..DockConfig::default() }
    }

    /// Colours, frames, pointer, sounds and the bars' layout.
    fn apply_theme(&mut self) {
        self.theme = theme::load(&self.settings);
        theme::apply(&self.theme);
        let style = match self.theme.layout {
            Layout::Dock => BarStyle::Menu,
            Layout::Taskbar => BarStyle::Taskbar,
            Layout::TopBar => BarStyle::Centred,
        };
        self.bar.set_style(style, self.screen.1 as f32, &self.ctx);
        self.dock.cfg = self.dock_config();
    }

    /// A newly chosen theme also sets the wallpaper, the appearance and the effects; each can be changed afterwards.
    fn adopt_theme(&mut self) {
        let t = theme::load(&self.settings);
        self.settings.wallpaper = t.wallpaper.clone();
        self.settings.appearance = t.appearance.word().into();
        self.settings.dark = self.settings.dark_now();
        self.settings.animations = t.animations;
        self.settings.transparency = t.glass > 0;
        self.save_wallpaper_choice();
        settings::save("appearance", &self.settings.appearance);
        settings::save("animations", &self.settings.animations.to_string());
        settings::save("transparency", &self.settings.transparency.to_string());
    }

    fn show_shield(&mut self) {
        self.shield.prepare(WinRect { x: 0, y: 0, w: self.screen.0, h: self.screen.1 });
        // Alpha 1 is invisible and still catches the click.
        self.shield.pm.fill(Color::from_rgba8(0, 0, 0, 1));
        self.shield.present();
        self.shield.raise();
        self.raise_chrome();
    }

    /// Closes whatever is open over the desktop.
    fn dismiss(&mut self) {
        if let Some(m) = &mut self.menu {
            m.close();
        }
        if let Some(c) = &mut self.control {
            c.close();
        }
        if let Some(c) = &mut self.center {
            c.close();
        }
        self.spot.hide();
        self.apps.hide();
        self.shield.hide();
        self.bar.set_open(None);
        self.dock.set_menu_open(false);
        self.bar_s.dirty = true;
        self.dock_s.dirty = true;
        self.menu_s.dirty = true;
        self.spot_s.dirty = true;
        self.apps_s.dirty = true;
        self.control_s.dirty = true;
        self.center_s.dirty = true;
        unsafe {
            let _ = KillTimer(Some(self.bar_s.hwnd), TIMER_CARET);
        }
    }

    /// Opens a menu with its body's top-left at `at`, or centred above it.
    fn open_menu(&mut self, entries: Vec<MenuEntry>, owner: Owner, at: (f32, f32), above: bool) {
        let mut m = PopupMenu::new(entries, 0, self.scale, &self.ctx);
        m.limit_height(self.screen.1 as f32 - self.bar.height_px() as f32 - 16.0);
        let (w, h) = m.window_size();
        let (ox, oy) = m.body_offset();
        let (bw, bh) = m.body_size();
        let (mut x, mut y) = at;
        if above {
            x -= bw / 2.0;
            y -= bh;
        }
        let x = x.min(self.screen.0 as f32 - bw - 4.0).max(4.0).round() as i32;
        let y = y.min(self.screen.1 as f32 - bh - 4.0).max(0.0).round() as i32;
        self.show_shield();
        self.menu_s.prepare(WinRect { x: x - ox, y: y - oy, w, h });
        self.menu = Some(m);
        self.menu_owner = owner;
        self.menu_s.dirty = true;
        self.dock.set_menu_open(owner == Owner::Dock);
        self.render();
        self.menu_s.raise();
    }

    fn window_rows(&mut self, list: &[tasks::Win]) -> Vec<MenuEntry> {
        self.menu_windows = list.iter().map(|w| w.hwnd).collect();
        list.iter()
            .enumerate()
            .map(|(i, w)| {
                let title = self.ctx.text.ellipsize(&w.title, 13.0 * self.scale, macrust_ui::text::Weight::Regular, 260.0 * self.scale);
                MenuEntry::item(title, T_WINDOW + i as u32).checked(Some(w.hwnd) == self.front)
            })
            .collect()
    }

    fn bar_menu(&mut self, item: BarItem) -> Vec<MenuEntry> {
        let s = self.ctx.strings;
        let has = self.front.is_some();
        let app = self.bar.status().app.clone();
        match item {
            BarItem::Logo => vec![
                MenuEntry::item(s.about, T_ABOUT).icon(Symbol::Computer),
                MenuEntry::sep(),
                MenuEntry::item(s.settings, T_SETTINGS).icon(Symbol::Gear),
                MenuEntry::item(s.store, T_APPS),
                MenuEntry::sep(),
                MenuEntry::item(s.force_quit, T_TASKMGR).icon(Symbol::XCircle).shortcut("Ctrl+Shift+Esc"),
                MenuEntry::sep(),
                MenuEntry::item(s.lock, T_LOCK).shortcut("Win+L"),
                MenuEntry::item(s.log_out, T_LOGOUT),
                MenuEntry::item(s.restart, T_RESTART).icon(Symbol::Restart),
                MenuEntry::item(s.shut_down, T_SHUTDOWN).icon(Symbol::Power),
            ],
            BarItem::App if has => vec![
                MenuEntry::item(s.with_app(s.hide, &app), T_HIDE_APP),
                MenuEntry::item(s.hide_others, T_HIDE_OTHERS),
                MenuEntry::item(s.show_all, T_SHOW_ALL),
                MenuEntry::sep(),
                MenuEntry::item(s.with_app(s.quit, &app), T_CLOSE_APP).shortcut("Alt+F4"),
            ],
            BarItem::App => vec![
                MenuEntry::item(s.about, T_ABOUT),
                MenuEntry::item(s.desktop, T_SHOW_DESKTOP).shortcut("Win+D"),
                MenuEntry::item("모든 윈도우 보기", T_OVERVIEW).shortcut("Win+Tab"),
            ],
            _ => {
                let mut e = vec![
                    MenuEntry::item(s.minimize, T_MINIMIZE).enabled(has),
                    MenuEntry::item(s.zoom, T_ZOOM).enabled(has).shortcut("Win+↑"),
                    MenuEntry::item(s.tile_left, T_TILE_LEFT).enabled(has).shortcut("Win+←"),
                    MenuEntry::item(s.tile_right, T_TILE_RIGHT).enabled(has).shortcut("Win+→"),
                    MenuEntry::item(s.center, T_CENTER).enabled(has),
                    MenuEntry::sep(),
                    MenuEntry::item("모든 윈도우 보기", T_OVERVIEW).shortcut("Win+Tab"),
                    MenuEntry::item(s.desktop, T_SHOW_DESKTOP).shortcut("Win+D"),
                ];
                let wins = self.wins.clone();
                if !wins.is_empty() {
                    e.push(MenuEntry::sep());
                    e.extend(self.window_rows(&wins));
                }
                e
            }
        }
    }

    fn dock_menu(&mut self, key: &str) -> Vec<MenuEntry> {
        let s = self.ctx.strings;
        self.dock_menu_key = key.to_string();
        let wins = self.windows_of(key);
        let mut e = self.window_rows(&wins);
        if !e.is_empty() {
            e.push(MenuEntry::sep());
        }
        if self.programs.iter().any(|p| p.id == key) {
            e.push(MenuEntry::item(if wins.is_empty() { s.open } else { s.new_window }, T_OPEN));
        }
        if !wins.is_empty() {
            e.push(MenuEntry::item(s.quit, T_QUIT_DOCK));
        }
        e
    }

    fn desktop_menu(&self) -> Vec<MenuEntry> {
        let s = self.ctx.strings;
        vec![
            MenuEntry::item("다음 배경화면", T_NEXT_WALL),
            MenuEntry::item(s.dark_mode, T_DARK).checked(self.settings.dark),
            MenuEntry::sep(),
            MenuEntry::item(s.magnification_on, T_MAGNIFY).checked(self.settings.magnification),
            MenuEntry::item(s.hiding_on, T_AUTOHIDE).checked(self.settings.autohide),
            MenuEntry::sep(),
            MenuEntry::item("모든 윈도우 보기", T_OVERVIEW).shortcut("Win+Tab"),
            MenuEntry::item(s.settings, T_SETTINGS).icon(Symbol::Gear),
        ]
    }

    fn pick(&mut self, tag: u32) {
        let s = self.ctx.strings;
        let bar_at = (4.0, self.bar.height_px() as f32 + 2.0);
        match tag {
            T_ABOUT => self.launch_id("sysinfo"),
            T_SETTINGS => self.launch_id("settings"),
            T_APPS => self.toggle_apps(),
            T_TASKMGR => self.launch_id("taskmgr"),
            T_LOCK => self.lock(),
            T_LOGOUT => {
                let e = vec![MenuEntry::item(s.log_out_now, T_LOGOUT_NOW), MenuEntry::item(s.cancel, T_CANCEL)];
                self.open_menu(e, Owner::Confirm, bar_at, false);
            }
            T_LOGOUT_NOW => {
                if !sys::log_off() {
                    self.notify("ShizukuOS", "로그아웃할 수 없습니다", "로그인 화면으로 들어온 세션에서만 로그아웃할 수 있습니다.");
                }
            }
            T_RESTART => {
                let e = vec![MenuEntry::item(s.restart_now, T_RESTART_NOW), MenuEntry::item(s.cancel, T_CANCEL)];
                self.open_menu(e, Owner::Confirm, bar_at, false);
            }
            T_SHUTDOWN => {
                let e = vec![MenuEntry::item(s.shut_down_now, T_SHUTDOWN_NOW), MenuEntry::item(s.cancel, T_CANCEL)];
                self.open_menu(e, Owner::Confirm, bar_at, false);
            }
            T_RESTART_NOW | T_SHUTDOWN_NOW => {
                if !sys::power(tag == T_RESTART_NOW) {
                    self.notify("ShizukuOS", "전원 작업에 실패했습니다", "열려 있는 작업을 저장한 뒤 다시 시도하세요.");
                }
            }
            T_CLOSE_APP | T_QUIT_DOCK => {
                let key = if tag == T_QUIT_DOCK {
                    Some(self.dock_menu_key.clone())
                } else {
                    self.front.and_then(|h| self.wins.iter().find(|w| w.hwnd == h)).map(|w| self.app_key(w))
                };
                if let Some(key) = key {
                    for w in self.windows_of(&key) {
                        tasks::close(w.hwnd);
                    }
                }
            }
            T_HIDE_APP | T_HIDE_OTHERS => {
                let front = self.front.and_then(|h| self.wins.iter().find(|w| w.hwnd == h)).map(|w| self.app_key(w));
                for w in self.wins.clone() {
                    let same = front.as_ref() == Some(&self.app_key(&w));
                    if same == (tag == T_HIDE_APP) {
                        tasks::minimize(w.hwnd);
                    }
                }
            }
            T_SHOW_ALL => {
                for w in self.wins.clone().iter().rev().filter(|w| w.minimized) {
                    tasks::activate(w.hwnd);
                }
            }
            T_MINIMIZE => {
                if let Some(h) = self.front {
                    tasks::minimize(h);
                }
            }
            T_ZOOM => {
                if let Some(h) = self.front {
                    tasks::toggle_zoom(h);
                }
            }
            T_TILE_LEFT | T_TILE_RIGHT | T_CENTER => self.tile(tag),
            T_DARK => self.set_dark(!self.settings.dark),
            T_NEXT_WALL => {
                let i = WALLPAPERS.iter().position(|&n| n == self.settings.wallpaper).map_or(0, |i| (i + 1) % WALLPAPERS.len());
                self.settings.wallpaper = WALLPAPERS[i].into();
                self.save_wallpaper_choice();
                self.load_wallpaper();
                self.redraw();
            }
            T_SHOW_DESKTOP => self.show_desktop(),
            T_OVERVIEW => self.toggle_overview(),
            T_MAGNIFY => {
                self.settings.magnification = !self.settings.magnification;
                self.dock.cfg.magnify = self.settings.magnification;
                settings::save("magnification", &self.settings.magnification.to_string());
                self.dock_s.dirty = true;
            }
            T_AUTOHIDE => {
                self.settings.autohide = !self.settings.autohide;
                settings::save("dock_autohide", &self.settings.autohide.to_string());
                self.set_dock_hidden(self.autohide());
                self.apply_work_area();
            }
            T_OPEN => {
                let key = self.dock_menu_key.clone();
                match self.programs.iter().find(|p| p.id == key).copied() {
                    Some(p) if p.exe != catalog::SELF_EXE => {
                        self.dock.bounce(p.id);
                        sys::spawn(p.exe, p.args);
                    }
                    Some(p) => self.launch(p),
                    None => {}
                }
            }
            t if t >= T_WINDOW => {
                if let Some(&h) = self.menu_windows.get((t - T_WINDOW) as usize) {
                    tasks::activate(h);
                }
            }
            _ => {}
        }
        self.refresh(false);
    }

    fn save_wallpaper_choice(&self) {
        settings::save("wallpaper", &self.settings.wallpaper);
    }

    fn redraw(&mut self) {
        self.bar.set_screen(self.screen.0 as f32, self.scale, &self.ctx);
        self.bar_s.dirty = true;
        self.dock_s.dirty = true;
    }

    fn set_dark(&mut self, dark: bool) {
        self.settings.dark = dark;
        self.settings.appearance = if dark { "dark" } else { "light" }.into();
        settings::save("appearance", &self.settings.appearance);
        self.apply_look();
    }

    fn apply_appearance(&self) {
        sys::set_appearance(self.settings.dark, self.settings.transparency, self.settings.animations);
    }

    /// Redraws everything in the colours and effects of the settings.
    fn apply_look(&mut self) {
        self.ctx.theme.dark = self.settings.dark;
        self.apply_appearance();
        self.ctx.compositor = sys::glass_available();
        self.load_wallpaper();
        self.redraw();
    }

    fn reload_settings(&mut self) {
        let new = settings::load();
        if new == self.settings {
            return;
        }
        let chosen = new.theme != self.settings.theme;
        let themed = chosen || new.theme_accent != self.settings.theme_accent || new.theme_glass != self.settings.theme_glass;
        let was_hidden = self.autohide();
        let look = themed
            || new.dark != self.settings.dark
            || new.wallpaper != self.settings.wallpaper
            || new.transparency != self.settings.transparency
            || new.animations != self.settings.animations;
        self.settings = new;
        if chosen {
            self.adopt_theme();
        }
        if themed {
            self.apply_theme();
        }
        self.dock.cfg = self.dock_config();
        if look {
            self.apply_look();
        }
        if was_hidden != self.autohide() {
            self.set_dock_hidden(self.autohide());
        }
        self.dock.set_screen(self.screen.0 as f32, self.screen.1 as f32, self.scale);
        self.apply_work_area();
        self.redraw();
        self.refresh(false);
    }

    /// A new resolution or rotation: everything is laid out again for it.
    fn screen_changed(&mut self) {
        let screen = screen_size();
        if screen == self.screen {
            return;
        }
        self.dismiss();
        self.screen = screen;
        self.base_scale = scale_for(screen);
        self.scale = if self.tablet { self.base_scale * TABLET_SCALE } else { self.base_scale };
        let (w, h) = (screen.0 as f32, screen.1 as f32);
        self.desktop.resize(screen.0, screen.1);
        self.load_wallpaper();
        self.dock.set_screen(w, h, self.scale);
        self.spot.set_screen(w, h, self.scale);
        self.apps.set_screen(w, h, self.scale);
        self.bar.set_screen(w, self.scale, &self.ctx);
        self.bar.set_style(self.bar.style(), h, &self.ctx); // a taskbar sits at the bottom of the new screen
        self.apply_work_area();
        self.redraw();
        self.refresh(true);
        sys::log(format!("screen={}x{}", screen.0, screen.1));
    }

    fn set_dock_hidden(&mut self, hidden: bool) {
        self.dock_hidden = hidden;
        self.dock.set_shown(!hidden, true);
        self.dock_s.dirty = true;
    }

    fn toggle_search(&mut self) {
        let open = self.spot.is_visible();
        self.dismiss();
        if open {
            return;
        }
        self.spot_targets.clear();
        self.reload_programs();
        self.show_shield();
        self.spot.show();
        self.spot.set_rows(Vec::new());
        self.spot_s.dirty = true;
        self.render();
        self.spot_s.raise();
        self.focus(self.spot_s.hwnd);
    }

    fn toggle_apps(&mut self) {
        let open = self.apps.is_visible();
        self.dismiss();
        if open {
            return;
        }
        self.reload_programs();
        self.show_shield();
        self.apps.show();
        self.apps_s.dirty = true;
        self.render();
        self.apps_s.raise();
        self.focus(self.apps_s.hwnd);
    }

    fn focus(&self, h: HWND) {
        unsafe {
            let _ = SetForegroundWindow(h);
            SetTimer(Some(self.bar_s.hwnd), TIMER_CARET, 265, None);
        }
    }

    fn control_state(&self) -> ControlState {
        let sound = shz_apps::sound::get();
        ControlState {
            compact: true,
            volume: sound.map(|(level, _)| level as f32 / 100.0),
            muted: sound.is_some_and(|(_, muted)| muted),
            dark: self.settings.dark,
            focus: self.do_not_disturb,
            ..ControlState::default()
        }
    }

    fn set_sound(&mut self, percent: Option<u32>, muted: bool) {
        let level = percent.or_else(|| shz_apps::sound::get().map(|(level, _)| level));
        let Some(level) = level else { return };
        if shz_apps::sound::set(level, muted) {
            self.sound_unsaved = Some((level, muted));
        }
    }

    fn toggle_control(&mut self) {
        let open = self.control.as_ref().is_some_and(|c| !c.closing());
        self.dismiss();
        if open {
            return;
        }
        let c = ControlCenter::new(self.control_state(), self.scale);
        self.show_shield();
        self.control_s.prepare(self.anchor(c.window_rect(self.screen.0, self.bar.height_px())));
        self.control = Some(c);
        self.control_s.dirty = true;
        self.render();
        self.control_s.raise();
    }

    fn today(&self) -> Today {
        let t = sys::now();
        Today { year: t.year, month: t.month, day: t.day, weekday: t.weekday }
    }

    fn toggle_center(&mut self) {
        let open = self.center.as_ref().is_some_and(|c| !c.closing());
        self.dismiss();
        if open {
            return;
        }
        self.banner = None;
        self.banner_s.hide();
        let max_h = (self.screen.1 - self.bar.height_px()) as f32;
        let c = NotificationCenter::new(self.notes.clone(), self.today(), self.scale, max_h);
        self.show_shield();
        self.place_center(&c);
        self.center = Some(c);
        self.center_s.dirty = true;
        self.render();
        self.center_s.raise();
    }

    fn place_center(&mut self, c: &NotificationCenter) {
        let (w, h) = c.window_size(&self.ctx);
        self.center_s.prepare(self.anchor(WinRect { x: self.screen.0 - w, y: self.bar.height_px(), w, h }));
    }

    /// Keeps a notice in the Notification Center and shows it for a moment.
    fn notify(&mut self, app: &str, title: &str, body: &str) {
        let note = NoteView {
            id: self.next_note,
            app: app.into(),
            title: title.into(),
            body: body.into(),
            time: self.ctx.strings.now.into(),
            icon: self.icons.get("shizukuos"),
            image: None,
        };
        self.next_note += 1;
        self.notes.insert(0, note.clone());
        self.notes.truncate(40);
        sys::log(format!("notice app={app} title={title}"));
        if self.do_not_disturb {
            return;
        }
        let b = Banner::new(note, self.scale);
        let (w, h) = b.window_size(&self.ctx);
        self.banner_s.prepare(self.anchor(WinRect { x: self.screen.0 - w, y: self.bar.height_px(), w, h }));
        self.banner = Some((b, Instant::now() + Duration::from_secs(6)));
        self.banner_s.dirty = true;
        self.render();
        self.banner_s.raise();
        unsafe {
            SetTimer(Some(self.bar_s.hwnd), TIMER_BANNER, 500, None);
        }
    }

    fn lock(&mut self) {
        self.dismiss();
        if !sys::lock_screen() {
            self.notify("화면 잠금", "화면을 잠글 수 없습니다", "로그인한 계정에서만 잠글 수 있습니다");
        }
    }

    /// Locks once after `lock_after` minutes without input (settings.txt; 0 turns it off).
    fn lock_when_idle(&mut self) {
        let limit = self.settings.lock_after.saturating_mul(60_000);
        let idle = limit != 0 && sys::idle_ms().is_some_and(|ms| ms >= limit);
        if idle && !self.idle_locked {
            sys::lock_screen();
        }
        self.idle_locked = idle;
    }

    /// A notification for each program that ended unexpectedly since the shell started.
    fn report_crashes(&mut self) {
        let Some((last, events)) = sys::events() else { return };
        let Some(seen) = self.events_seen.replace(last) else { return };
        for (_, _, name) in events.into_iter().filter(|(seq, kind, _)| *seq > seen && *kind == 1) {
            self.notify("문제 보고", &format!("{name}이(가) 예기치 않게 종료되었습니다"), "이벤트 뷰어에서 자세히 볼 수 있습니다");
        }
    }

    fn ease(&mut self, args: &str) {
        if !sys::spawn(EASE, args) {
            self.notify("손쉬운 사용", "설정을 적용할 수 없습니다", EASE);
        }
    }

    fn snip(&mut self, args: &str) {
        self.dismiss();
        if !sys::spawn(SNIP, args) {
            self.notify("캡처 도구", "캡처 도구를 열 수 없습니다", SNIP);
        }
    }

    fn toggle_overview(&mut self) {
        if self.overview.is_open() {
            self.overview.close(None);
            return;
        }
        self.dismiss();
        self.refresh(false);
        let cards = self
            .wins
            .iter()
            .map(|w| {
                let key = self.app_key(w);
                let from = match (w.minimized, self.dock.icon_rect(&key)) {
                    (true, Some((x, y, iw, ih))) => macrust_ui::scale::Rect { x, y, w: iw, h: ih },
                    _ => {
                        let r = tasks::rect(w.hwnd);
                        macrust_ui::scale::Rect {
                            x: r.left as f32,
                            y: r.top as f32,
                            w: (r.right - r.left).max(1) as f32,
                            h: (r.bottom - r.top).max(1) as f32,
                        }
                    }
                };
                Card::new(w.hwnd, w.title.clone(), self.icons.get(&key).or_else(|| self.icons.get("app")), from)
            })
            .collect();
        self.overview.open(cards, self.screen, self.top_inset(), self.scale);
        self.render();
        self.bar_s.raise();
        self.overview.focus();
    }

    // --- switcher ---------------------------------------------------------

    fn switch(&mut self, back: bool) {
        if self.switcher.is_none() {
            self.dismiss();
            self.refresh(false);
            if self.wins.is_empty() {
                return;
            }
            self.switch_list = self.wins.iter().map(|w| w.hwnd).collect();
            let n = self.switch_list.len();
            // The window before the one in front.
            self.switch_index = if back { n - 1 } else { 1 % n };
            if self.front.is_none() && !back {
                self.switch_index = 0;
            }
            let items = self
                .wins
                .iter()
                .map(|w| {
                    let key = self.app_key(w);
                    SwitcherItem { name: self.app_name(&key, Some(w)), icon: self.icons.get(&key).or_else(|| self.icons.get("app")) }
                })
                .collect();
            let s = Switcher::new(items, self.switch_index, self.scale, self.screen.0 as f32);
            let (w, h) = s.window_size();
            self.switcher_s.prepare(WinRect { x: (self.screen.0 - w) / 2, y: (self.screen.1 - h) / 2, w, h });
            self.switcher = Some(s);
            unsafe {
                SetTimer(Some(self.bar_s.hwnd), TIMER_SWITCH, 30, None);
            }
        } else if let Some(s) = &mut self.switcher {
            let n = self.switch_list.len().max(1);
            self.switch_index = (self.switch_index + if back { n - 1 } else { 1 }) % n;
            s.select(self.switch_index);
        }
        self.switcher_s.dirty = true;
        self.render();
        self.switcher_s.raise();
    }

    fn switch_done(&mut self, take: bool) {
        unsafe {
            let _ = KillTimer(Some(self.bar_s.hwnd), TIMER_SWITCH);
        }
        self.switcher = None;
        self.switcher_s.hide();
        if take && let Some(&h) = self.switch_list.get(self.switch_index) {
            tasks::activate(h);
        }
        self.refresh(false);
    }

    // --- events -----------------------------------------------------------

    fn hot_key(&mut self, id: i32) {
        if id != HK_WIN {
            // Win was used as a modifier: releasing it does not open the apps.
            self.win_pending = false;
        }
        match id {
            HK_WIN => {
                self.win_pending = true;
                unsafe {
                    SetTimer(Some(self.bar_s.hwnd), TIMER_WIN, 30, None);
                }
            }
            HK_SEARCH => self.toggle_search(),
            HK_APPS => self.toggle_apps(),
            HK_SWITCH => self.switch(false),
            HK_SWITCH_BACK => self.switch(true),
            HK_OVERVIEW | HK_OVERVIEW2 => self.toggle_overview(),
            HK_DESKTOP => self.show_desktop(),
            HK_FILES => {
                self.dismiss();
                self.launch_id("files");
            }
            HK_CONTROL => self.toggle_control(),
            HK_NOTES => self.toggle_center(),
            HK_SETTINGS => {
                self.dismiss();
                self.launch_id("settings");
            }
            HK_ESC => self.dismiss(),
            HK_LEFT => self.tile(T_TILE_LEFT),
            HK_RIGHT => self.tile(T_TILE_RIGHT),
            HK_UP => {
                if let Some(h) = self.target() {
                    tasks::toggle_zoom(h);
                }
            }
            HK_DOWN => {
                if let Some(h) = self.target() {
                    tasks::minimize(h);
                }
            }
            HK_TASKMGR => {
                self.dismiss();
                self.launch_id("taskmgr");
            }
            HK_SHOT => self.snip("/full"),
            HK_SNIP => self.snip(""),
            HK_RECORD => self.snip("/record"),
            HK_RUN => self.toggle_search(),
            HK_WIDGETS => broadcast("ShizukuOS.Widgets.TogglePanel"),
            HK_TABLET => broadcast("ShizukuOS.TabletMode.Toggle"),
            HK_KEYBOARD => broadcast("ShizukuOS.Keyboard.Toggle"),
            HK_LOCK => self.lock(),
            HK_ZOOM_IN => self.ease("/zoom-in"),
            HK_ZOOM_OUT => self.ease("/zoom-out"),
            HK_ZOOM_OFF => self.ease("/zoom-off"),
            HK_FILTER => self.ease("/filter"),
            _ => {}
        }
    }

    fn timer(&mut self, id: usize) {
        match id {
            TIMER_STATUS => {
                // "auto" turns at seven in the morning and in the evening.
                if self.settings.dark_now() != self.settings.dark {
                    self.settings.dark = self.settings.dark_now();
                    self.apply_look();
                }
                self.lock_when_idle();
                self.report_crashes();
                self.refresh(false);
                if self.center.is_some() {
                    self.center_s.dirty = true;
                }
            }
            TIMER_WIN => {
                let other = (0x30..=0x5Au16)
                    .chain([VK_LEFT.0, VK_RIGHT.0, VK_UP.0, VK_DOWN.0, VK_TAB.0, VK_SPACE.0, VK_CONTROL.0, VK_SHIFT.0, VK_OEM_PLUS, VK_OEM_MINUS, VK_ESCAPE.0])
                    .any(key_down);
                if other {
                    self.win_pending = false;
                }
                if !key_down(VK_LWIN.0) && !key_down(VK_RWIN.0) {
                    unsafe {
                        let _ = KillTimer(Some(self.bar_s.hwnd), TIMER_WIN);
                    }
                    if std::mem::take(&mut self.win_pending) {
                        self.toggle_apps();
                    }
                }
            }
            TIMER_SWITCH => {
                if key_down(VK_ESCAPE.0) {
                    self.switch_done(false);
                } else if !key_down(VK_MENU.0) {
                    self.switch_done(true);
                }
            }
            TIMER_CORNER => self.corners(),
            TIMER_BANNER => {
                if let Some((b, until)) = &mut self.banner
                    && !b.hovered()
                    && Instant::now() >= *until
                {
                    b.close();
                    self.banner_s.dirty = true;
                }
                if self.banner.is_none() {
                    unsafe {
                        let _ = KillTimer(Some(self.bar_s.hwnd), TIMER_BANNER);
                    }
                }
            }
            TIMER_CARET => {
                if self.spot.is_visible() {
                    self.spot.update(0.265);
                    self.spot_s.dirty = true;
                } else if self.apps.is_visible() {
                    self.apps.blink();
                    self.apps_s.dirty = true;
                }
            }
            _ => {}
        }
    }

    /// Bottom-left shows every window, bottom-right the desktop; the Dock
    /// comes back when it hides and the pointer reaches its edge.
    fn corners(&mut self) {
        let mut p = POINT::default();
        if unsafe { GetCursorPos(&mut p) }.is_err() {
            return;
        }
        if self.autohide() {
            let strip = self.dock.edge_strip();
            let at_edge = p.y >= self.screen.1 - 2 && p.x >= strip.x && p.x < strip.x + strip.w;
            if self.dock_hidden && at_edge {
                self.set_dock_hidden(false);
                self.dock_s.raise();
            } else if !self.dock_hidden && !self.dock.pointer_inside() && !self.dock.captures() && p.y < self.screen.1 - self.dock.reserved_height() - 40 {
                self.set_dock_hidden(true);
            }
        }
        let bottom = p.y >= self.screen.1 - 2;
        let left = bottom && p.x <= 1;
        let right = bottom && p.x >= self.screen.0 - 2;
        if !left && !right {
            self.corner_armed = true;
        } else if self.corner_armed && !self.fullscreen {
            self.corner_armed = false;
            if left {
                self.toggle_overview();
            } else {
                self.show_desktop();
            }
        }
    }

    fn on_query(&mut self, q: &str) {
        let mut rows = Vec::new();
        self.spot_targets.clear();
        if let Some(v) = search::calc(q) {
            let text = search::format_number(v);
            rows.push(Row { title: text.clone(), subtitle: self.ctx.strings.calc_hint.into(), icon: None, glyph: Glyph::Calculator });
            self.spot_targets.push(Target::Copy(text));
        }
        if let Some((exe, args)) = run_command(q).filter(|(exe, _)| sys::exists(exe)) {
            rows.push(Row { title: format!("실행: {}", q.trim()), subtitle: exe.clone(), icon: None, glyph: Glyph::App });
            self.spot_targets.push(Target::Run(exe, args));
        }
        if !q.trim().is_empty() {
            let mut seen: Vec<String> = Vec::new();
            for i in self.index.search(q, 24) {
                let id = self.index.get(i).target.clone();
                if seen.contains(&id) || rows.len() >= 8 {
                    continue;
                }
                let Some(p) = self.programs.iter().find(|p| p.id == id).copied() else { continue };
                rows.push(Row { title: p.name.into(), subtitle: self.ctx.strings.kind_app.into(), icon: self.icons.get(p.id), glyph: Glyph::App });
                self.spot_targets.push(Target::Launch(p));
                seen.push(id);
            }
        }
        self.spot.set_rows(rows);
    }

    fn run_row(&mut self, i: usize) {
        let Some(target) = self.spot_targets.get(i).cloned() else { return };
        self.dismiss();
        match target {
            Target::Launch(p) => self.launch(p),
            Target::Run(exe, args) => {
                // A folder or document typed here opens as a double click would.
                let started = if exe.to_ascii_lowercase().ends_with(".exe") {
                    sys::spawn(&exe, &args)
                } else {
                    sys::shell_open(&exe)
                };
                if !started {
                    self.notify("실행", "프로그램을 열 수 없습니다", &exe);
                }
            }
            Target::Copy(text) => {
                if set_clipboard(self.bar_s.hwnd, &text) {
                    self.notify("계산기", self.ctx.strings.copied, &text);
                }
            }
        }
    }

    /// Acts on what the components reported.
    fn pump(&mut self) {
        for e in std::mem::take(&mut self.bar.events) {
            match e {
                BarEvent::Open { item, x, bottom } => {
                    self.dismiss();
                    self.menu = None;
                    self.menu_s.hide();
                    self.bar.set_open(Some(item));
                    let entries = self.bar_menu(item);
                    let at = if self.taskbar() { (x, (self.screen.1 - self.bar.height_px()) as f32) } else { (x, bottom) };
                    self.open_menu(entries, Owner::Bar, at, self.taskbar());
                }
                BarEvent::CloseMenus => self.dismiss(),
                BarEvent::Click(BarItem::Search) => self.toggle_search(),
                BarEvent::Click(BarItem::Clock) => self.toggle_center(),
                BarEvent::Click(BarItem::Control | BarItem::Focus | BarItem::Privacy) => self.toggle_control(),
                BarEvent::Click(BarItem::Desktop) => self.show_desktop(),
                BarEvent::Click(BarItem::Logo) if self.theme.layout == Layout::TopBar => self.toggle_overview(),
                BarEvent::Click(BarItem::Logo) => self.toggle_apps(),
                BarEvent::Click(_) | BarEvent::Context { .. } => {}
            }
        }
        for e in std::mem::take(&mut self.dock.events) {
            match e {
                DockEvent::Click(key) => {
                    self.dismiss();
                    self.refresh(false);
                    let wins = self.windows_of(&key);
                    match wins.first() {
                        Some(w) if Some(w.hwnd) == self.front && !w.minimized => tasks::minimize(w.hwnd),
                        Some(w) => tasks::activate(w.hwnd),
                        None => self.launch_id(&key),
                    }
                    self.refresh(false);
                }
                DockEvent::Menu { key, x, y } => {
                    self.dismiss();
                    let entries = self.dock_menu(&key);
                    let r = self.dock.window_rect();
                    if !entries.is_empty() {
                        self.open_menu(entries, Owner::Dock, (r.x as f32 + x, r.y as f32 + y - 10.0 * self.scale), true);
                    }
                }
                DockEvent::SeparatorMenu { x, y } => {
                    self.dismiss();
                    let r = self.dock.window_rect();
                    let entries = self.desktop_menu();
                    self.open_menu(entries, Owner::Dock, (r.x as f32 + x, r.y as f32 + y - 10.0 * self.scale), true);
                }
                DockEvent::Pins(_) => self.rebuild_dock(),
            }
        }
        let picked = self.menu.as_mut().and_then(|m| {
            std::mem::take(&mut m.events).into_iter().find_map(|e| match e {
                MenuEvent::Pick(tag) => Some(tag),
                _ => None,
            })
        });
        if let Some(tag) = picked {
            self.dismiss();
            self.pick(tag);
        }
        for e in std::mem::take(&mut self.spot.events) {
            match e {
                SpotEvent::Query(q) => self.on_query(&q),
                SpotEvent::Run(i) | SpotEvent::Reveal(i) => self.run_row(i),
                SpotEvent::Close => self.dismiss(),
            }
            self.spot_s.dirty = true;
        }
        for e in std::mem::take(&mut self.apps.events) {
            match e {
                AppsEvent::Open(i) => {
                    if let Some(p) = self.apps_list.get(i).copied() {
                        self.dismiss();
                        self.launch(p);
                    }
                }
                AppsEvent::Close => self.dismiss(),
                AppsEvent::Menu { .. } | AppsEvent::ViewMenu { .. } => {}
            }
        }
        let events = self.control.as_mut().map(|c| std::mem::take(&mut c.events)).unwrap_or_default();
        for e in events {
            match e {
                ControlEvent::Volume(v) => self.set_sound(Some((v.clamp(0.0, 1.0) * 100.0).round() as u32), false),
                ControlEvent::Muted(m) => self.set_sound(None, m),
                ControlEvent::DarkMode(d) => self.set_dark(d),
                ControlEvent::Focus(f) => self.do_not_disturb = f,
                ControlEvent::Screenshot => {
                    self.dismiss();
                    self.control = None;
                    self.control_s.hide();
                    self.snip("");
                }
                ControlEvent::Calculator => {
                    self.dismiss();
                    self.launch_id("calculator");
                }
                ControlEvent::Settings(_) => {
                    self.dismiss();
                    self.launch_id("settings");
                }
                _ => {}
            }
            let state = self.control_state();
            if let Some(c) = &mut self.control {
                c.set_state(state);
                self.control_s.dirty = true;
            }
        }
        let note_events: Vec<NoteEvent> = self
            .center
            .as_mut()
            .map(|c| std::mem::take(&mut c.events))
            .into_iter()
            .chain(self.banner.as_mut().map(|b| std::mem::take(&mut b.0.events)))
            .flatten()
            .collect();
        if !note_events.is_empty() {
            for e in note_events {
                match e {
                    NoteEvent::Dismiss(id) => self.notes.retain(|n| n.id != id),
                    NoteEvent::ClearAll => self.notes.clear(),
                    NoteEvent::Open(_) => {}
                }
            }
            let today = self.today();
            if let Some(c) = &mut self.center {
                c.set_notes(self.notes.clone(), today);
                self.center_s.dirty = true;
            }
        }
    }

    pub fn animating(&self) -> bool {
        self.dock.animating()
            || self.spot.animating()
            || self.apps.animating()
            || self.menu.as_ref().is_some_and(|m| m.animating() || m.closing())
            || self.control.as_ref().is_some_and(|c| c.animating() || c.closing())
            || self.center.as_ref().is_some_and(|c| c.animating() || c.closing())
            || self.banner.as_ref().is_some_and(|b| b.0.animating() || b.0.finished())
            || self.switcher.as_ref().is_some_and(|s| s.animating())
            || self.overview.animating()
    }

    pub fn frame(&mut self) {
        let now = Instant::now();
        let dt = self.last_frame.map(|l| (now - l).as_secs_f32()).unwrap_or(1.0 / 60.0).min(0.05);
        self.last_frame = Some(now);
        if self.dock.animating() {
            self.dock.update(dt);
            self.dock_s.dirty = true;
        }
        if self.spot.animating() {
            self.spot.update(dt);
            self.spot_s.dirty = true;
        }
        if self.apps.animating() {
            self.apps.update(dt);
            self.apps_s.dirty = true;
        }
        if let Some(m) = &mut self.menu
            && m.animating()
        {
            m.update(dt);
            self.menu_s.dirty = true;
        }
        if let Some(c) = &mut self.control
            && c.animating()
        {
            c.update(dt);
            self.control_s.dirty = true;
        }
        if let Some(c) = &mut self.center
            && c.animating()
        {
            c.update(dt);
            self.center_s.dirty = true;
        }
        if let Some((b, _)) = &mut self.banner
            && b.animating()
        {
            b.update(dt);
            self.banner_s.dirty = true;
        }
        if let Some(s) = &mut self.switcher
            && s.animating()
        {
            s.update(dt);
            self.switcher_s.dirty = true;
        }
        self.overview.update(dt);
        self.pump();
        self.render();
        if !self.animating() {
            self.last_frame = None;
        }
    }

    /// Draws every surface that changed and drops the ones that faded out.
    fn render(&mut self) {
        if self.menu.as_ref().is_some_and(|m| m.finished()) {
            self.menu = None;
            self.menu_s.hide();
        }
        if self.control.as_ref().is_some_and(|c| c.finished()) {
            self.control = None;
            self.control_s.hide();
            if let Some((level, muted)) = self.sound_unsaved.take() {
                shz_apps::sound::save(level, muted);
            }
        }
        if self.center.as_ref().is_some_and(|c| c.finished()) {
            self.center = None;
            self.center_s.hide();
        }
        let panel = self.menu.is_some() || self.control.is_some() || self.center.is_some();
        if panel != self.esc_held {
            // SAFETY: a hotkey on our own window.
            self.esc_held = unsafe {
                if panel {
                    RegisterHotKey(Some(self.bar_s.hwnd), HK_ESC, MOD_NOREPEAT, VK_ESCAPE.0 as u32).is_ok()
                } else {
                    UnregisterHotKey(Some(self.bar_s.hwnd), HK_ESC).is_err()
                }
            };
        }
        if self.banner.as_ref().is_some_and(|b| b.0.finished()) {
            self.banner = None;
            self.banner_s.hide();
        }
        if !self.spot.shown() {
            self.spot_s.hide();
        }
        if !self.apps.shown() {
            self.apps_s.hide();
        }
        if !self.fullscreen && self.bar_s.dirty {
            self.bar_s.prepare(self.bar.window_rect());
            self.bar.draw(&mut self.bar_s.pm, &self.ctx);
            self.bar_s.glass(self.ctx.take_panes());
            self.bar_s.present();
        }
        if !self.fullscreen && self.dock_s.dirty {
            self.dock_s.prepare(self.dock.window_rect());
            self.dock.draw(&mut self.dock_s.pm, &self.ctx);
            self.dock_s.glass(self.ctx.take_panes());
            self.dock_s.present();
        }
        if self.spot_s.dirty && self.spot.shown() {
            self.spot_s.prepare(self.spot.window_rect());
            self.spot.draw(&mut self.spot_s.pm, &self.ctx);
            self.spot_s.glass(self.ctx.take_panes());
            self.spot_s.present();
        }
        if self.apps_s.dirty && self.apps.shown() {
            self.apps_s.prepare(self.apps.window_rect());
            let (list, icons) = (&self.apps_list, &self.icons);
            self.apps.draw(&mut self.apps_s.pm, &self.ctx, &|i| list.get(i).and_then(|p| icons.get(p.id).or_else(|| icons.get("app"))));
            self.apps_s.glass(self.ctx.take_panes());
            self.apps_s.present();
        }
        if self.menu_s.dirty
            && let Some(m) = &self.menu
        {
            let r = self.menu_s.rect;
            self.menu_s.prepare(r);
            m.draw(&mut self.menu_s.pm, &self.ctx);
            self.menu_s.glass(self.ctx.take_panes());
            self.menu_s.present();
        }
        if self.control_s.dirty
            && let Some(c) = &self.control
        {
            self.control_s.prepare(self.anchor(c.window_rect(self.screen.0, self.bar.height_px())));
            c.draw(&mut self.control_s.pm, &self.ctx);
            self.control_s.glass(self.ctx.take_panes());
            self.control_s.present();
        }
        if self.center_s.dirty && self.center.is_some() {
            let c = self.center.take().expect("checked");
            self.place_center(&c);
            c.draw(&mut self.center_s.pm, &self.ctx);
            self.center_s.glass(self.ctx.take_panes());
            self.center_s.present();
            self.center = Some(c);
        }
        if self.banner_s.dirty
            && let Some((b, _)) = &self.banner
        {
            let r = self.banner_s.rect;
            self.banner_s.prepare(r);
            b.draw(&mut self.banner_s.pm, &self.ctx);
            self.banner_s.glass(self.ctx.take_panes());
            self.banner_s.present();
        }
        if self.switcher_s.dirty
            && let Some(s) = &self.switcher
        {
            let r = self.switcher_s.rect;
            self.switcher_s.prepare(r);
            s.draw(&mut self.switcher_s.pm, &self.ctx);
            self.switcher_s.glass(self.ctx.take_panes());
            self.switcher_s.present();
        }
        self.overview.render(&self.ctx, self.scale);
    }

    fn mouse(&mut self, hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) {
        let (x, y) = lparam_point(lp);
        let wheel = ((wp.0 >> 16) as u16 as i16) as f32 / 120.0;
        let ctx = &self.ctx;
        if hwnd == self.bar_s.hwnd {
            match msg {
                WM_MOUSEMOVE => {
                    self.bar_s.track_leave();
                    self.bar.mouse_move(x, y);
                }
                WM_MOUSELEAVE => {
                    self.bar_s.left();
                    self.bar.mouse_leave();
                }
                WM_LBUTTONDOWN => self.bar.mouse_down(x, y),
                WM_LBUTTONUP => self.bar.mouse_up(x, y),
                WM_RBUTTONUP => self.bar.right_click(x),
                _ => return,
            }
            self.bar_s.dirty = true;
        } else if hwnd == self.dock_s.hwnd {
            match msg {
                WM_MOUSEMOVE => {
                    self.dock_s.track_leave();
                    self.dock.mouse_move(x, y);
                }
                WM_MOUSELEAVE => {
                    self.dock_s.left();
                    self.dock.mouse_leave();
                }
                WM_LBUTTONDOWN => self.dock.mouse_down(x, y),
                WM_LBUTTONUP => self.dock.mouse_up(x, y),
                WM_RBUTTONUP => self.dock.right_click(x, y),
                _ => return,
            }
            self.dock_s.dirty = true;
        } else if hwnd == self.shield.hwnd {
            if msg == WM_LBUTTONDOWN || msg == WM_RBUTTONUP {
                self.dismiss();
            }
        } else if hwnd == self.menu_s.hwnd {
            let Some(m) = &mut self.menu else { return };
            match msg {
                WM_MOUSEMOVE => {
                    self.menu_s.track_leave();
                    m.mouse_move(x, y);
                }
                WM_MOUSELEAVE => {
                    self.menu_s.left();
                    m.mouse_leave();
                }
                WM_LBUTTONUP => {
                    m.mouse_up(x, y);
                }
                WM_MOUSEWHEEL => m.wheel(wheel),
                _ => return,
            }
            self.menu_s.dirty = true;
        } else if hwnd == self.spot_s.hwnd {
            match msg {
                WM_MOUSEMOVE => self.spot.mouse_move(x, y),
                WM_LBUTTONDOWN => {
                    self.spot.mouse_down(x, y, ctx);
                }
                WM_MOUSEWHEEL => self.spot.wheel(wheel),
                _ => return,
            }
            self.spot_s.dirty = true;
        } else if hwnd == self.apps_s.hwnd {
            match msg {
                WM_MOUSEMOVE => {
                    self.apps_s.track_leave();
                    if !self.apps.mouse_move(x, y) {
                        return;
                    }
                }
                WM_MOUSELEAVE => {
                    self.apps_s.left();
                    self.apps.mouse_leave();
                }
                WM_LBUTTONDOWN => {
                    self.apps.mouse_down(x, y);
                }
                WM_LBUTTONUP => self.apps.mouse_up(x, y),
                WM_MOUSEWHEEL => self.apps.wheel(wheel),
                _ => return,
            }
            self.apps_s.dirty = true;
        } else if hwnd == self.control_s.hwnd {
            let Some(c) = &mut self.control else { return };
            match msg {
                WM_MOUSEMOVE => {
                    self.control_s.track_leave();
                    c.mouse_move(x, y);
                }
                WM_MOUSELEAVE => {
                    self.control_s.left();
                    c.mouse_leave();
                }
                WM_LBUTTONDOWN => c.mouse_down(x, y),
                WM_LBUTTONUP => c.mouse_up(x, y),
                _ => return,
            }
            self.control_s.dirty = true;
        } else if hwnd == self.center_s.hwnd {
            let Some(c) = &mut self.center else { return };
            match msg {
                WM_MOUSEMOVE => {
                    self.center_s.track_leave();
                    c.mouse_move(ctx, x, y);
                }
                WM_MOUSELEAVE => {
                    self.center_s.left();
                    c.mouse_leave();
                }
                WM_LBUTTONDOWN => c.mouse_down(ctx, x, y),
                WM_LBUTTONUP => c.mouse_up(ctx, x, y),
                _ => return,
            }
            self.center_s.dirty = true;
        } else if hwnd == self.banner_s.hwnd {
            let Some((b, _)) = &mut self.banner else { return };
            match msg {
                WM_MOUSEMOVE => {
                    self.banner_s.track_leave();
                    b.mouse_move(ctx, x, y);
                }
                WM_MOUSELEAVE => {
                    self.banner_s.left();
                    b.mouse_leave();
                }
                WM_LBUTTONDOWN => b.mouse_down(),
                WM_LBUTTONUP => b.mouse_up(),
                _ => return,
            }
            self.banner_s.dirty = true;
        } else if hwnd == self.overview.s.hwnd {
            match msg {
                WM_MOUSEMOVE => self.overview.mouse_move(x, y),
                WM_LBUTTONUP => self.overview.click(x, y),
                _ => return,
            }
        } else if hwnd == self.desktop.hwnd && msg == WM_RBUTTONUP {
            self.dismiss();
            let entries = self.desktop_menu();
            self.open_menu(entries, Owner::Desktop, (x, y), false);
        } else if hwnd == self.desktop.hwnd && msg == WM_LBUTTONDOWN {
            self.dismiss();
            self.front = None;
            self.update_status();
        }
    }

    fn keyboard(&mut self, msg: u32, wp: WPARAM) {
        let vk = wp.0 as u16;
        if self.overview.is_open() {
            if msg != WM_CHAR && vk == VK_ESCAPE.0 {
                self.overview.close(None);
            }
            return;
        }
        if msg == WM_CHAR {
            let Some(c) = char::from_u32(wp.0 as u32).filter(|c| !c.is_control()) else { return };
            if self.spot.is_visible() {
                self.spot.char_input(c);
                self.spot_s.dirty = true;
            } else if self.apps.is_visible() {
                self.apps.char_input(c);
                self.apps_s.dirty = true;
            }
            return;
        }
        let Some(key) = map_key(vk) else { return };
        if self.spot.is_visible() {
            self.spot.key(key, mods());
            self.spot_s.dirty = true;
        } else if self.apps.is_visible() {
            self.apps.key(key, mods());
            self.apps_s.dirty = true;
        } else if let Some(m) = &mut self.menu {
            if key == Key::Escape {
                self.dismiss();
            } else {
                m.key(key);
                self.menu_s.dirty = true;
            }
        } else if key == Key::Escape {
            self.dismiss();
        }
    }

    pub fn handle(&mut self, hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        if msg == self.settings_msg && msg != 0 {
            if hwnd == self.bar_s.hwnd {
                self.reload_settings();
            }
            self.pump();
            self.render();
            return Some(LRESULT(0));
        }
        match msg {
            WM_SETTINGCHANGE if hwnd == self.bar_s.hwnd => {
                self.follow_tablet_mode();
                self.pump();
                self.render();
                return Some(LRESULT(0));
            }
            // Every top-level window is told; the shell lays out once.
            WM_DISPLAYCHANGE if hwnd == self.desktop.hwnd => self.screen_changed(),
            WM_PAINT if hwnd == self.desktop.hwnd => {
                self.desktop.paint();
                return Some(LRESULT(0));
            }
            WM_MOUSEACTIVATE => {
                let takes_focus = hwnd == self.spot_s.hwnd || hwnd == self.apps_s.hwnd || hwnd == self.overview.s.hwnd;
                return (!takes_focus).then_some(LRESULT(MA_NOACTIVATE as isize));
            }
            WM_HOTKEY => self.hot_key(wp.0 as i32),
            WM_TIMER => self.timer(wp.0),
            WM_KEYDOWN | WM_SYSKEYDOWN | WM_CHAR => self.keyboard(msg, wp),
            WM_MOUSEMOVE | WM_MOUSELEAVE | WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONUP | WM_MOUSEWHEEL => {
                self.mouse(hwnd, msg, wp, lp);
            }
            _ => return None,
        }
        self.pump();
        self.render();
        // Let Alt+F4 and the like reach the default handler only for keys the
        // shell does not own.
        Some(LRESULT(0))
    }
}

/// What the search box finds programs by.
fn search_index(programs: &[Program]) -> Index {
    let mut index = Index::default();
    for p in programs {
        index.push(Entry::new(p.name, p.id, Kind::App));
        for word in p.words.split_whitespace() {
            index.push(Entry::new(word, p.id, Kind::Setting));
        }
    }
    index
}

/// What a query typed like a Run command starts: a path to a program (quoted when it holds spaces) or a program's file
/// name, then its arguments. Bare names are looked up in the system directory.
fn run_command(q: &str) -> Option<(String, String)> {
    let q = q.trim();
    let (exe, args) = if let Some(rest) = q.strip_prefix('"') {
        rest.split_once('"')?
    } else if let Some(end) = q.to_ascii_lowercase().find(".exe").map(|i| i + 4) {
        q.split_at(end)
    } else if q.contains('\\') {
        (q, "")
    } else {
        return None;
    };
    if !args.is_empty() && !args.starts_with(' ') {
        return None;
    }
    let exe = if exe.contains('\\') {
        exe.to_string()
    } else {
        // Names Windows users type for programs that have another one here.
        let name = match exe.to_ascii_lowercase().as_str() {
            "notepad.exe" => "EDITOR.EXE",
            "mspaint.exe" => "PAINT.EXE",
            "snippingtool.exe" => "SNIP.EXE",
            _ => exe,
        };
        format!("C:\\SHZ\\SYS64\\{name}")
    };
    Some((exe, args.trim().to_string()))
}

fn set_clipboard(owner: HWND, text: &str) -> bool {
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    let wide = sys::wide(text);
    unsafe {
        if OpenClipboard(Some(owner)).is_err() {
            return false;
        }
        let done = EmptyClipboard().is_ok()
            && GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2).is_ok_and(|mem| {
                let p = GlobalLock(mem) as *mut u16;
                if p.is_null() {
                    return false;
                }
                std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
                let _ = GlobalUnlock(mem);
                SetClipboardData(CF_UNICODETEXT, Some(windows::Win32::Foundation::HANDLE(mem.0))).is_ok()
            });
        let _ = CloseClipboard();
        done
    }
}
