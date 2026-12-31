//! The Settings process: `--settings [page]`. One per session; a second launch
//! brings the first forward. The pages apply each change; this host stores it
//! in settings.txt, which the shell reads.

use macrust_ui::settings::{
    Event, Hit, MIN_H, MIN_W, SettingsWindow, TITLE, Values, WINDOW_H, WINDOW_W,
};
use macrust_ui::strings::Strings;
use macrust_ui::theme::Theme;
use macrust_ui::tiny_skia::Pixmap;
use macrust_ui::{Ctx, Key};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SPACE, VK_TAB,
    VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IsIconic, PostMessageW, SW_RESTORE, SetForegroundWindow, SetTimer, ShowWindow, WM_APP,
};

use super::{App, Chrome, GLASS_DARK, GLASS_LIGHT, GLASS_NO_RIM, GLASS_REGULAR, Glass, Input, Spec, shell, sys, wide};
use crate::{clock, pages};

const CLASS: &str = "ShzSettingsWindow";
const WM_SHOW_PAGE: u32 = WM_APP + 1;
const TIMER_LIVE: usize = 2;

struct Host {
    hwnd: HWND,
    win: SettingsWindow,
    ctx: Ctx,
    /// The theme values the colours in use come from.
    look: [String; 3],
    chrome: Vec<Chrome>,
    /// Where the pointer was last, to tell which side the wheel turns.
    pointer: f32,
}

fn read_values() -> Values {
    Values::parse(&std::fs::read_to_string(sys::settings_path()).unwrap_or_default())
}

fn dark(values: &Values) -> bool {
    clock::is_dark(values.get("appearance"), clock::now().hour)
}

impl Host {
    fn new(hwnd: HWND, page: Option<&str>) -> Self {
        let mut win = SettingsWindow::new(pages::all(), read_values());
        if let Some(page) = page {
            win.show_page(page);
        }
        let ctx = Ctx::new(super::fonts(), Theme { dark: dark(&win.values) }, &Strings::EN);
        crate::theme::use_colours(&win.values);
        let look = crate::theme::colour_key(&win.values);
        // SAFETY: our own window.
        unsafe { SetTimer(hwnd, TIMER_LIVE, 1000, None) };
        Self { hwnd, win, ctx, look, chrome: Vec::new(), pointer: WINDOW_W }
    }

    fn sync_theme(&mut self) {
        let look = crate::theme::colour_key(&self.win.values);
        if look != self.look {
            self.look = look;
            crate::theme::use_colours(&self.win.values);
            self.win.dirty = true;
        }
        let dark = dark(&self.win.values);
        if dark != self.ctx.theme.dark {
            self.ctx.theme.dark = dark;
            self.win.dirty = true;
        }
    }

    fn events(&mut self) {
        while !self.win.events.is_empty() {
            for event in std::mem::take(&mut self.win.events) {
                match event {
                    Event::Change { key, value } => {
                        if let Err(e) = sys::write_setting(&key, &value) {
                            self.win.notify(format!("설정을 저장하지 못했습니다. ({e})"), true);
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

    fn key(&mut self, vk: u16, mods: macrust_ui::Mods) {
        if mods.ctrl {
            match u8::try_from(vk) {
                Ok(b'W') => self.chrome.push(Chrome::Close),
                Ok(b'F') => self.win.find(),
                Ok(b'A') => self.win.key(Key::SelectAll, mods, &self.ctx),
                Ok(b'V') => {
                    if let Some(text) = shell::clipboard_text(self.hwnd) {
                        self.win.paste(&text);
                    }
                }
                _ => {}
            }
        }
        let key = match vk {
            VK_UP => Key::Up,
            VK_DOWN => Key::Down,
            VK_LEFT => Key::Left,
            VK_RIGHT => Key::Right,
            VK_HOME => Key::Home,
            VK_END => Key::End,
            VK_PRIOR => Key::PageUp,
            VK_NEXT => Key::PageDown,
            VK_DELETE => Key::Delete,
            VK_RETURN => Key::Enter,
            // While typing, Space arrives as a character.
            VK_SPACE if !self.win.typing() => Key::Enter,
            VK_ESCAPE => Key::Escape,
            VK_TAB => Key::Tab,
            _ => return,
        };
        self.win.key(key, mods, &self.ctx);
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
            Input::Move { x, y, .. } => {
                self.pointer = x;
                self.win.mouse_move(x, y, &self.ctx.text);
            }
            Input::Down { x, y, .. } => self.win.mouse_down(x, y, &self.ctx),
            Input::Up { x, y, .. } => self.win.mouse_up(x, y, &self.ctx),
            Input::Leave => self.win.mouse_leave(),
            Input::Cancel => self.win.cancel(),
            Input::Wheel { delta, horizontal: false, .. } => self.win.wheel(self.pointer, delta, &self.ctx.text),
            Input::Key { vk, mods } => self.key(vk, mods),
            Input::Char(c) => self.win.char(c),
            Input::Active(on) => {
                self.win.active = on;
                self.win.dirty = true;
            }
            // SAFETY: our own window.
            Input::Timer(TIMER_LIVE) if unsafe { IsIconic(self.hwnd) } == 0 => self.win.refresh(),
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
            let id = self.win.page_ids().nth(wp);
            if let Some(id) = id {
                self.win.show_page(id);
            }
        } else if msg == sys::changed_message() {
            self.win.set_values(read_values());
        }
        self.sync_theme();
    }
}

pub fn run(args: &[String]) {
    let page = args.first().cloned();
    let class = wide(CLASS);
    // SAFETY: the class name is NUL-terminated; the message has no pointers.
    unsafe {
        let other = FindWindowW(class.as_ptr(), std::ptr::null());
        if !other.is_null() {
            let index = page.as_deref().and_then(|p| pages::all().iter().position(|q| q.info().id.eq_ignore_ascii_case(p)));
            if let Some(i) = index {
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
        move |hwnd| Box::new(Host::new(hwnd, page.as_deref())),
    );
}
