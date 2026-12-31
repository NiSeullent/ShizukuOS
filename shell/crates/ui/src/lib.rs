//! Platform-independent part of macRust: every shell component renders itself
//! into a premultiplied RGBA pixmap and keeps its own animation state, so the
//! Windows host only moves pixels to layered windows and feeds input back.

pub mod anim;
pub mod appmenu;
pub mod apps;
pub mod dock;
pub mod extras;
pub mod files;
pub mod genie;
pub mod gfx;
pub mod glass;
pub mod launch;
pub mod glyphs;
pub mod hud;
pub mod menu;
pub mod menubar;
pub mod mission;
pub mod panel;
pub mod scale;
pub mod control;
pub mod notify;
pub mod search;
pub mod settings;
pub mod spotlight;
pub mod switcher;
pub mod stack;
pub mod strings;
pub mod symbols;
pub mod text;
pub mod theme;
pub mod wifi;
pub mod wallpaper;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

pub use tiny_skia;

use gfx::ShadowTex;
use strings::Strings;
use text::Text;
use theme::Theme;
use wallpaper::Vibrancy;

/// The compositor's glass materials, numbered as ShizukuOS dwmapi takes them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Material {
    Regular = 0,
    Clear = 1,
    Menu = 2,
    MenuBar = 5,
}

/// One glass slab of a window, in its pixels.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Pane {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub radius: f32,
    pub material: Material,
}

/// Shared drawing context: fonts, colors, copy and caches.
pub struct Ctx {
    pub text: Text,
    pub theme: Theme,
    pub strings: &'static Strings,
    pub vibrancy: Option<Vibrancy>,
    /// The system blurs what is behind the shell's windows: slabs are reported
    /// with `pane` and left unpainted.
    pub compositor: bool,
    panes: RefCell<Vec<Pane>>,
    shadows: RefCell<HashMap<(u32, u32), Rc<ShadowTex>>>,
}

impl Ctx {
    pub fn new(text: Text, theme: Theme, strings: &'static Strings) -> Self {
        Self { text, theme, strings, vibrancy: None, compositor: false, panes: RefCell::new(Vec::new()), shadows: RefCell::new(HashMap::new()) }
    }

    /// Under a compositor, records a glass slab and returns true: the caller
    /// then draws only what lies on it (no fill, shadow or rim of its own).
    pub fn pane(&self, x: f32, y: f32, w: f32, h: f32, radius: f32, material: Material) -> bool {
        if self.compositor && w >= 1.0 && h >= 1.0 {
            self.panes.borrow_mut().push(Pane { x, y, w, h, radius, material });
        }
        self.compositor
    }

    /// The slabs recorded since the last call, for the window just drawn.
    pub fn take_panes(&self) -> Vec<Pane> {
        std::mem::take(&mut self.panes.borrow_mut())
    }

    /// A cached shadow texture for a shape with corner `radius` blurred by `sigma` px.
    pub fn shadow(&self, radius: f32, sigma: f32) -> Rc<ShadowTex> {
        let key = ((radius * 4.0) as u32, (sigma * 4.0) as u32);
        self.shadows.borrow_mut().entry(key).or_insert_with(|| Rc::new(ShadowTex::new(radius, sigma))).clone()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Escape,
    Backspace,
    Delete,
    Tab,
    SelectAll,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Mods {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
}

/// A window's place on screen, in physical pixels.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct WinRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}
