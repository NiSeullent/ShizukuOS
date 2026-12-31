//! The Settings process: `--settings [page]`. One per session; a second launch
//! brings the first forward. Changes go to settings.txt, which the shell reads;
//! the sound level is also set on the device.

use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};

use macrust_ui::gfx::Image;
use macrust_ui::settings::{
    Command, Event, Hit, Live, MIN_H, MIN_W, PAGES, Page, SettingsWindow, TITLE, Values, WINDOW_H, WINDOW_W, Wallpaper,
};
use macrust_ui::strings::Strings;
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::Pixmap;
use macrust_ui::{Ctx, Key};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetSystemMetrics, IsIconic, PostMessageW, SM_CXSCREEN, SM_CYSCREEN, SW_RESTORE, SetForegroundWindow,
    SetTimer, ShowWindow, WM_APP,
};

use super::{App, Chrome, GLASS_DARK, GLASS_LIGHT, GLASS_NO_RIM, GLASS_REGULAR, Glass, Input, Spec, sys, wide};

const CLASS: &str = "ShzSettingsWindow";
const WM_SHOW_PAGE: u32 = WM_APP + 1;
const WM_THUMBNAIL: u32 = WM_APP + 2;
const TIMER_LIVE: usize = 2;
const WALLPAPERS: &str = r"C:\SHZ\WALL";

struct Host {
    hwnd: HWND,
    win: SettingsWindow,
    ctx: Ctx,
    chrome: Vec<Chrome>,
    thumbnails: Receiver<(String, Pixmap)>,
}

fn label(name: &str) -> String {
    match name {
        "drop" => "물방울".to_string(),
        "aurora" => "오로라".to_string(),
        "ember" => "노을".to_string(),
        _ => name.to_string(),
    }
}

/// The wallpapers the image installs, as `(value, path of the light picture)`.
fn wallpaper_files() -> Vec<(String, std::path::PathBuf)> {
    let mut found: Vec<_> = std::fs::read_dir(WALLPAPERS)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let file = e.file_name().to_string_lossy().to_ascii_lowercase();
            let name = file.strip_suffix("-light.jpg")?.to_string();
            Some((name, e.path()))
        })
        .collect();
    found.sort_by_key(|(name, _)| (name != "drop", name.clone()));
    found
}

fn display() -> Vec<(String, String)> {
    // SAFETY: no arguments that can fail.
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    vec![
        ("해상도".to_string(), format!("{w} × {h}")),
        ("배율".to_string(), "100% (96 DPI)".to_string()),
    ]
}

/// Everything that can change while the window is open.
fn refresh(live: &mut Live) {
    live.drives = sys::volumes()
        .into_iter()
        .map(|v| {
            let mut detail = v.file_system.clone();
            if v.ram {
                detail = "RAM 디스크, 전원을 끄면 사라집니다".to_string();
            }
            macrust_ui::settings::Drive { name: v.title(), detail, total: v.total, free: v.free }
        })
        .collect();
    live.adapters = sys::adapters();
    live.audio = sys::volume().is_some();
    live.display = display();
}

fn read_values() -> Values {
    let text = std::fs::read_to_string(sys::settings_path()).unwrap_or_default();
    let mut values = Values::parse(&text);
    macrust_ui::settings::defaults(&mut values);
    // The device is the truth about the level it plays at.
    if let Some((level, muted)) = sys::volume() {
        values.set("volume", level.to_string());
        values.set("muted", muted.to_string());
    }
    values
}

impl Host {
    fn new(hwnd: HWND, page: Page) -> Self {
        let values = read_values();
        let dark = values.get("appearance") == "dark";
        let mut live = Live { account: sys::account(), about: sys::about(), ..Live::default() };
        refresh(&mut live);
        let files = wallpaper_files();
        live.wallpapers =
            files.iter().map(|(name, _)| Wallpaper { value: name.clone(), label: label(name), thumb: None }).collect();

        // Decoding large JPEGs takes a while; the window opens without them.
        let (tx, thumbnails) = channel();
        let target = hwnd as isize;
        std::thread::spawn(move || {
            for (name, path) in files {
                let Some(pm) = std::fs::read(path).ok().and_then(|b| crate::images::decode(&b, 256)) else { continue };
                if tx.send((name, pm)).is_err() {
                    return;
                }
                // SAFETY: a message without pointers; a closed window ignores it.
                unsafe { PostMessageW(target as HWND, WM_THUMBNAIL, 0, 0) };
            }
        });

        let mut win = SettingsWindow::new(values, live);
        win.show_page(page);
        // SAFETY: our own window.
        unsafe { SetTimer(hwnd, TIMER_LIVE, 3000, None) };
        Self {
            hwnd,
            win,
            ctx: Ctx::new(super::fonts(), Theme { dark }, &Strings::EN),
            chrome: Vec::new(),
            thumbnails,
        }
    }

    fn sync_theme(&mut self) {
        let dark = self.win.values.get("appearance") == "dark";
        if dark != self.ctx.theme.dark {
            self.ctx.theme.dark = dark;
            self.win.dirty = true;
        }
    }

    fn change(&mut self, key: &str, value: &str) {
        if key == "volume" || key == "muted" {
            let level = self.win.values.get("volume").parse().unwrap_or(100);
            if !sys::set_volume(level, self.win.values.on("muted")) {
                self.notice(Page::Sound, "음량을 바꾸지 못했습니다.".to_string());
                return;
            }
        }
        if let Err(e) = sys::write_setting(key, value) {
            let page = self.win.page;
            self.notice(page, format!("설정을 저장하지 못했습니다. ({e})"));
        }
    }

    fn notice(&mut self, page: Page, text: String) {
        self.win.live.notice = Some((page, text));
        self.win.dirty = true;
    }

    fn events(&mut self) {
        while !self.win.events.is_empty() {
            for event in std::mem::take(&mut self.win.events) {
                match event {
                    Event::Change { key, value } => self.change(key, &value),
                    Event::Run(Command::RenewAddress(index)) => {
                        let text = match sys::renew(index) {
                            Ok(()) => "주소를 새로 요청했습니다.".to_string(),
                            Err(code) => format!("주소를 새로 받지 못했습니다. (오류 {code})"),
                        };
                        let mut live = self.win.live.clone();
                        refresh(&mut live);
                        live.notice = Some((Page::Network, text));
                        self.win.set_live(live);
                    }
                    Event::Run(Command::OpenSoundManager) => {
                        let program = std::path::Path::new(r"C:\SHZ\SYS64\SHZSNDMGR.EXE");
                        if let Err(e) = super::shell::start(program, "", None) {
                            self.notice(Page::Sound, format!("사운드 매니저를 열지 못했습니다. ({e})"));
                        }
                    }
                    Event::Close => self.chrome.push(Chrome::Close),
                    Event::Minimize => self.chrome.push(Chrome::Minimize),
                    Event::Zoom => self.chrome.push(Chrome::Zoom),
                }
            }
        }
        self.sync_theme();
    }

    /// Re-reads what may have changed, without disturbing an open menu.
    fn poll(&mut self) {
        if self.win.menu_open() || self.win.dragging() {
            return;
        }
        let mut live = self.win.live.clone();
        refresh(&mut live);
        let changed = live.drives != self.win.live.drives
            || live.adapters != self.win.live.adapters
            || live.audio != self.win.live.audio
            || live.display != self.win.live.display;
        if changed {
            self.win.set_live(live);
        }
    }
}

impl App for Host {
    fn resize(&mut self, w: u32, h: u32, rounded: bool) {
        self.win.rounded = rounded;
        self.win.resize(w as f32, h as f32, 1.0);
    }

    fn set_glass(&mut self, on: bool) {
        self.win.glass = on;
    }

    fn glass(&self) -> Vec<Glass> {
        if !self.win.glass {
            return Vec::new();
        }
        let r = self.win.sidebar();
        vec![Glass {
            x: r.x.round() as i32,
            y: r.y.round() as i32,
            w: r.w.round() as i32,
            h: r.h.round() as i32,
            radius: self.win.sidebar_radius().round() as u32,
            material: GLASS_REGULAR,
            tint: 0,
            flags: GLASS_NO_RIM | if self.ctx.theme.dark { GLASS_DARK } else { GLASS_LIGHT },
        }]
    }

    fn draw(&mut self, pm: &mut Pixmap) {
        self.win.draw(pm, &self.ctx);
    }

    fn input(&mut self, input: Input) {
        match input {
            Input::Move { x, y, .. } => self.win.mouse_move(x, y, &self.ctx.text),
            Input::Down { x, y, .. } => self.win.mouse_down(x, y, &self.ctx),
            Input::Up { x, y, .. } => self.win.mouse_up(x, y, &self.ctx),
            Input::Leave => self.win.mouse_leave(),
            Input::Cancel => self.win.cancel(),
            Input::Wheel { delta, horizontal: false, .. } => self.win.wheel(delta, &self.ctx.text),
            Input::Key { vk, mods } => {
                let key = match vk {
                    VK_UP => Some(Key::Up),
                    VK_DOWN => Some(Key::Down),
                    VK_LEFT => Some(Key::Left),
                    VK_RIGHT => Some(Key::Right),
                    VK_HOME => Some(Key::Home),
                    VK_END => Some(Key::End),
                    VK_PRIOR => Some(Key::PageUp),
                    VK_NEXT => Some(Key::PageDown),
                    VK_RETURN | VK_SPACE => Some(Key::Enter),
                    VK_ESCAPE => Some(Key::Escape),
                    VK_TAB => Some(Key::Tab),
                    _ => None,
                };
                if mods.ctrl && vk == u16::from(b'W') {
                    self.chrome.push(Chrome::Close);
                } else if let Some(key) = key {
                    self.win.key(key, mods, &self.ctx);
                }
            }
            Input::Active(on) => {
                self.win.active = on;
                self.win.dirty = true;
            }
            Input::Timer(TIMER_LIVE) => {
                // SAFETY: our own window.
                if unsafe { IsIconic(self.hwnd) } == 0 {
                    self.poll();
                }
            }
            _ => {}
        }
        self.events();
    }

    fn is_caption(&mut self, x: f32, y: f32) -> bool {
        !self.win.menu_open() && self.win.hit(x, y, &self.ctx.text) == Hit::Caption
    }

    fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.win.dirty, false)
    }

    fn animating(&self) -> bool {
        self.win.animating()
    }

    fn tick(&mut self, dt: f32) {
        self.win.update(dt);
        self.events();
    }

    fn take_chrome(&mut self) -> Vec<Chrome> {
        std::mem::take(&mut self.chrome)
    }

    fn message(&mut self, msg: u32, wp: WPARAM, _lp: LPARAM) {
        if msg == WM_SHOW_PAGE {
            if let Some(&page) = PAGES.get(wp) {
                self.win.show_page(page);
            }
        } else if msg == WM_THUMBNAIL {
            for (name, pm) in self.thumbnails.try_iter() {
                if let Some(w) = self.win.live.wallpapers.iter_mut().find(|w| w.value == name) {
                    w.thumb = Some(Rc::new(Image::new(pm)));
                    self.win.dirty = true;
                }
            }
        } else if msg == sys::changed_message() {
            self.win.set_values(read_values());
            self.sync_theme();
        }
    }
}

pub fn run(args: &[String]) {
    let page = args.first().and_then(|a| Page::from_name(a));
    let class = wide(CLASS);
    // SAFETY: the class name is NUL-terminated; the message has no pointers.
    unsafe {
        let other = FindWindowW(class.as_ptr(), std::ptr::null());
        if !other.is_null() {
            if let Some(i) = page.and_then(|p| PAGES.iter().position(|&q| q == p)) {
                PostMessageW(other, WM_SHOW_PAGE, i, 0);
            }
            if IsIconic(other) != 0 {
                ShowWindow(other, SW_RESTORE);
            }
            SetForegroundWindow(other);
            return;
        }
    }
    super::run(
        Spec { class: CLASS, title: TITLE, size: (WINDOW_W as i32, WINDOW_H as i32), min: (MIN_W as i32, MIN_H as i32) },
        move |hwnd| Box::new(Host::new(hwnd, page.unwrap_or(Page::Appearance))),
    );
}
