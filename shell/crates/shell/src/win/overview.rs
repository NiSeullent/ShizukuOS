//! Every open window at once (Win+Tab, Ctrl+Up, the bottom-left corner):
//! the windows fly into a grid over the dimmed desktop. Where the compositor
//! offers DWM thumbnails the cards show the live windows; otherwise each card
//! carries the app's icon and title.

use std::rc::Rc;

use macrust_ui::gfx::{self, Image};
use macrust_ui::mission::{self, Motion};
use macrust_ui::scale::Rect;
use macrust_ui::text::Weight;
use macrust_ui::tiny_skia::{Color, PixmapPaint, Transform};
use macrust_ui::{Ctx, WinRect};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::UI::WindowsAndMessaging::{SW_SHOW, SetForegroundWindow, ShowWindow, WINDOW_EX_STYLE};

use super::surface::{CLASS, Surface};
use super::sys;

pub struct Card {
    pub hwnd: HWND,
    pub title: String,
    pub icon: Option<Rc<Image>>,
    /// Where the window is now; a minimized one starts from its Dock icon.
    pub from: Rect,
    slot: Rect,
    thumb: isize,
}

impl Card {
    pub fn new(hwnd: HWND, title: String, icon: Option<Rc<Image>>, from: Rect) -> Self {
        Self { hwnd, title, icon, from, slot: from, thumb: 0 }
    }
}

#[repr(C)]
struct ThumbnailProps {
    flags: u32,
    dest: RECT,
    source: RECT,
    opacity: u8,
    visible: i32,
    client_only: i32,
}

type Register = unsafe extern "system" fn(HWND, HWND, *mut isize) -> i32;
type Update = unsafe extern "system" fn(isize, *const ThumbnailProps) -> i32;
type Unregister = unsafe extern "system" fn(isize) -> i32;

#[derive(Clone, Copy)]
struct Thumbs {
    register: Register,
    update: Update,
    unregister: Unregister,
}

fn thumbnails() -> Option<Thumbs> {
    let register = sys::proc("dwmapi.dll", b"DwmRegisterThumbnail\0")?;
    let update = sys::proc("dwmapi.dll", b"DwmUpdateThumbnailProperties\0")?;
    let unregister = sys::proc("dwmapi.dll", b"DwmUnregisterThumbnail\0")?;
    // SAFETY: these are the documented dwmapi signatures.
    unsafe {
        Some(Thumbs {
            register: std::mem::transmute::<unsafe extern "system" fn() -> isize, Register>(register),
            update: std::mem::transmute::<unsafe extern "system" fn() -> isize, Update>(update),
            unregister: std::mem::transmute::<unsafe extern "system" fn() -> isize, Unregister>(unregister),
        })
    }
}

pub struct Overview {
    pub s: Surface,
    cards: Vec<Card>,
    motion: Motion,
    hover: Option<usize>,
    /// The window to bring forward once the cards have flown back.
    chosen: Option<HWND>,
    thumbs: Option<Thumbs>,
}

impl Overview {
    pub fn new() -> Self {
        // A new Motion is already opening (upstream makes one per showing).
        // This one lives as long as the shell, so it starts closed; otherwise
        // the overview swallows every key until something closes it.
        let mut motion = Motion::new(false);
        motion.set_open(false);
        Self {
            s: Surface::new(CLASS, "ShizukuOS Overview", WINDOW_EX_STYLE(0), true),
            cards: Vec::new(),
            motion,
            hover: None,
            chosen: None,
            thumbs: None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.motion.is_open()
    }


    pub fn animating(&self) -> bool {
        self.s.shown && self.motion.animating()
    }

    pub fn open(&mut self, mut cards: Vec<Card>, screen: (i32, i32), top: i32, scale: f32) {
        self.drop_thumbnails();
        let area = Rect {
            x: 24.0 * scale,
            y: top as f32 + 24.0 * scale,
            w: screen.0 as f32 - 48.0 * scale,
            h: screen.1 as f32 - top as f32 - 120.0 * scale,
        };
        let shown: Vec<Rect> = cards.iter().map(|c| c.from).collect();
        for (card, slot) in cards.iter_mut().zip(mission::arrange(&shown, area, 28.0 * scale)) {
            card.slot = slot;
        }
        self.cards = cards;
        self.hover = None;
        self.chosen = None;
        self.s.prepare(WinRect { x: 0, y: 0, w: screen.0, h: screen.1 });
        self.thumbs = thumbnails();
        if let Some(t) = self.thumbs {
            for card in &mut self.cards {
                let mut id = 0isize;
                // SAFETY: both windows are top-level windows; `id` receives the handle.
                if unsafe { (t.register)(self.s.hwnd, card.hwnd, &mut id) } == 0 {
                    card.thumb = id;
                }
            }
        }
        self.motion.set_open(true);
        self.s.dirty = true;
        self.s.raise();
    }

    /// Flies the windows back; `chosen` comes to the front.
    pub fn close(&mut self, chosen: Option<HWND>) {
        if !self.motion.is_open() {
            return;
        }
        self.chosen = chosen;
        self.motion.set_open(false);
        self.s.dirty = true;
    }

    fn drop_thumbnails(&mut self) {
        if let Some(t) = self.thumbs {
            for card in &mut self.cards {
                if card.thumb != 0 {
                    // SAFETY: a handle `register` returned, released once.
                    unsafe { (t.unregister)(card.thumb) };
                    card.thumb = 0;
                }
            }
        }
    }

    pub fn update(&mut self, dt: f32) {
        if !self.s.shown && !self.motion.is_open() {
            return;
        }
        if self.motion.animating() {
            self.motion.step(dt);
            self.s.dirty = true;
        }
        if self.motion.closed() {
            self.drop_thumbnails();
            self.cards.clear();
            self.s.hide();
            if let Some(h) = self.chosen.take() {
                super::tasks::activate(h);
            }
        }
    }

    fn card_at(&self, x: f32, y: f32) -> Option<usize> {
        self.cards.iter().position(|c| x >= c.slot.x && y >= c.slot.y && x < c.slot.x + c.slot.w && y < c.slot.y + c.slot.h)
    }

    pub fn mouse_move(&mut self, x: f32, y: f32) {
        let hover = self.card_at(x, y);
        if hover != self.hover {
            self.hover = hover;
            self.s.dirty = true;
        }
    }

    pub fn click(&mut self, x: f32, y: f32) {
        let chosen = self.card_at(x, y).map(|i| self.cards[i].hwnd);
        self.close(chosen);
    }

    /// Takes the keyboard so Escape closes it.
    pub fn focus(&self) {
        unsafe {
            let _ = ShowWindow(self.s.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.s.hwnd);
        }
    }

    pub fn render(&mut self, ctx: &Ctx, scale: f32) {
        if !self.s.dirty || self.cards.is_empty() && !self.motion.is_open() {
            return;
        }
        let rect = self.s.rect;
        self.s.prepare(rect);
        let fade = self.motion.fade();
        self.s.pm.fill(Color::from_rgba(0.04, 0.05, 0.09, 0.55 * fade).unwrap_or(Color::TRANSPARENT));
        for (i, card) in self.cards.iter().enumerate() {
            let r = self.motion.place(card.from, card.slot);
            if let Some(p) = gfx::squircle(r.x, r.y, r.w, r.h, 12.0 * scale) {
                let body = if ctx.theme.dark { gfx::rgba(44, 46, 54, 0.96) } else { gfx::rgba(246, 247, 250, 0.96) };
                gfx::fill(&mut self.s.pm, &p, body);
            }
            if card.thumb == 0 {
                if let Some(icon) = &card.icon {
                    let size = (r.w.min(r.h) * 0.45).min(128.0 * scale);
                    icon.draw(&mut self.s.pm, r.x + (r.w - size) / 2.0, r.y + (r.h - size) / 2.0, size, 1.0, false);
                }
            } else if let Some(t) = self.thumbs {
                let props = ThumbnailProps {
                    flags: 1 | 4 | 8,
                    dest: RECT { left: r.x as i32, top: r.y as i32, right: (r.x + r.w) as i32, bottom: (r.y + r.h) as i32 },
                    source: RECT::default(),
                    opacity: 255,
                    visible: 1,
                    client_only: 0,
                };
                // SAFETY: a live thumbnail handle and a filled structure.
                unsafe { (t.update)(card.thumb, &props) };
            }
            let fs = 13.0 * scale;
            let title = ctx.text.ellipsize(&card.title, fs, Weight::Medium, card.slot.w);
            let tw = ctx.text.measure(&title, fs, Weight::Medium);
            let base = r.y + r.h + 18.0 * scale;
            ctx.text.draw(&mut self.s.pm, &title, r.x + (r.w - tw) / 2.0, base, fs, Weight::Medium, gfx::rgba(255, 255, 255, 0.95 * fade), None);
            if self.hover == Some(i) && self.motion.is_open() {
                let (at, pm) = mission::hover(ctx, r, "", scale);
                if let Some(pm) = pm {
                    self.s.pm.draw_pixmap(at.x, at.y, pm.as_ref(), &PixmapPaint::default(), Transform::identity(), None);
                }
            }
        }
        if self.cards.is_empty() {
            let text = "열린 윈도우가 없습니다";
            let fs = 17.0 * scale;
            let tw = ctx.text.measure(text, fs, Weight::Medium);
            let (x, y) = ((rect.w as f32 - tw) / 2.0, rect.h as f32 / 2.0);
            ctx.text.draw(&mut self.s.pm, text, x, y, fs, Weight::Medium, gfx::rgba(255, 255, 255, 0.9 * fade), None);
        }
        self.s.present();
    }
}
