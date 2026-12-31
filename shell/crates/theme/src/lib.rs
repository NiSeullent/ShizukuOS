//! ShizukuOS desktop themes.
//!
//! A theme is everything a person picks at once: colours of the light and dark appearance, which of them to show, the
//! desktop's layout, window buttons and corners, glass strength, cursor, wallpaper, icons and system sounds. The shell
//! applies one; the window manager keeps the part it draws with as `shz_theme_t` ([`Theme::to_kernel`]).
//!
//! A `.shztheme` file that someone else wrote is untrusted input: [`parse`] bounds its size, accepts only the keys and
//! value forms below, never takes a path (wallpapers, icons and sounds are names of installed sets) and refuses colour
//! combinations that would leave text unreadable.

#![forbid(unsafe_code)]

pub mod builtin;
mod file;
pub mod palette;
pub mod sounds;

pub use file::{export, parse, Error, MAX_BYTES};
pub use palette::Palette;

macro_rules! choice {
    ($(#[$doc:meta])* $name:ident { $($variant:ident = $text:literal),+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            /// The word a theme file uses.
            pub fn word(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
            pub fn from_word(word: &str) -> Option<Self> {
                match word { $($text => Some($name::$variant),)+ _ => None }
            }
        }
    };
}

choice!(
    /// Which palette the desktop shows.
    Appearance { Light = "light", Dark = "dark", Auto = "auto" }
);
choice!(
    /// Where the shell puts its bars. Dock: menu bar on top, Dock below. Taskbar: one bar at the bottom with the start
    /// button. TopBar: one bar on top with a centred clock, and an overview with a dash.
    Layout { Dock = "dock", Taskbar = "taskbar", TopBar = "topbar" }
);
choice!(ButtonSide { Left = "left", Right = "right" });
choice!(ButtonStyle { Dots = "dots", Flat = "flat", Round = "round" });
choice!(Cursor { Dark = "dark", Light = "light", Accent = "accent" });
choice!(
    /// The system sound set.
    Sounds { Shizuku = "shizuku", Off = "off" }
);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Theme {
    pub name: String,
    pub appearance: Appearance,
    /// Hours (0..=23) at which [`Appearance::Auto`] turns dark and light again.
    pub dark_from: u8,
    pub light_from: u8,
    pub layout: Layout,
    pub button_side: ButtonSide,
    pub button_style: ButtonStyle,
    pub window_radius: u8,
    /// 0..=100: how much shows through glass surfaces; 0 makes them opaque.
    pub glass: u8,
    pub animations: bool,
    pub cursor: Cursor,
    /// Percent, 100..=200.
    pub cursor_size: u8,
    /// Names of installed sets (`a-z`, `0-9`, `-`).
    pub wallpaper: String,
    pub icons: String,
    pub sounds: Sounds,
    pub light: Palette,
    pub dark: Palette,
}

pub const RADIUS_MAX: u8 = 20;
pub const KERNEL_VERSION: u32 = 1;
/// `sizeof(shz_theme_t)`.
pub const KERNEL_BYTES: usize = 16 * 4 + 2 * 34 * 4;

impl Default for Theme {
    fn default() -> Self {
        Theme {
            name: "시즈쿠".into(),
            appearance: Appearance::Light,
            dark_from: 19,
            light_from: 7,
            layout: Layout::Dock,
            button_side: ButtonSide::Left,
            button_style: ButtonStyle::Dots,
            window_radius: 14,
            glass: 100,
            animations: true,
            cursor: Cursor::Light,
            cursor_size: 100,
            wallpaper: "drop".into(),
            icons: "default".into(),
            sounds: Sounds::Shizuku,
            light: Palette::LIGHT,
            dark: Palette::DARK,
        }
    }
}

impl Theme {
    /// Whether the dark palette shows at `hour` (local time, 0..=23).
    pub fn is_dark(&self, hour: u8) -> bool {
        match self.appearance {
            Appearance::Light => false,
            Appearance::Dark => true,
            Appearance::Auto => {
                let (from, to) = (self.dark_from, self.light_from);
                if from <= to { hour >= from && hour < to } else { hour >= from || hour < to }
            }
        }
    }

    /// Replaces the accent of one appearance and the colours that follow from it.
    pub fn set_accent(&mut self, dark: bool, rgb: u32) {
        let p = if dark { &mut self.dark } else { &mut self.light };
        let rgb = rgb & 0xff_ffff;
        p.set("accent", rgb);
        for (key, value) in accent_family(rgb, p.get("window"), dark) {
            p.set(key, value);
        }
    }

    /// The bytes of `shz_theme_t`, little-endian, for `ShzSetDesktopTheme`.
    pub fn to_kernel(&self) -> [u8; KERNEL_BYTES] {
        let mut words = [0u32; KERNEL_BYTES / 4];
        words[0] = KERNEL_BYTES as u32;
        words[1] = KERNEL_VERSION;
        words[2] = (self.button_side == ButtonSide::Right) as u32;
        words[3] = match self.button_style {
            ButtonStyle::Dots => 0,
            ButtonStyle::Flat => 1,
            ButtonStyle::Round => 2,
        };
        words[4] = u32::from(self.window_radius.min(RADIUS_MAX));
        words[5] = u32::from(self.glass.min(100));
        words[6] = match self.cursor {
            Cursor::Dark => 0,
            Cursor::Light => 1,
            Cursor::Accent => 2,
        };
        words[7] = u32::from(self.cursor_size.clamp(100, 200));
        for (i, (light, dark)) in self.light.0.iter().zip(self.dark.0.iter()).enumerate() {
            let fit = |v: u32| match palette::KEYS[i].1 {
                palette::Kind::Rgb => v & 0xff_ffff,
                palette::Kind::Argb => v,
                palette::Kind::Byte => v.min(255),
            };
            words[16 + i] = fit(*light);
            words[16 + 34 + i] = fit(*dark);
        }
        let mut out = [0u8; KERNEL_BYTES];
        for (chunk, word) in out.chunks_exact_mut(4).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// What makes text hard to read, if anything.
    pub fn unreadable(&self) -> Option<&'static str> {
        for (p, mode) in [(&self.light, "light"), (&self.dark, "dark")] {
            let low = |fg: &str, bg: &str, min: f32| palette::contrast(p.get(fg), p.get(bg)) < min;
            if ["window", "surface", "sidebar", "card", "control"].iter().any(|bg| low("text", bg, 3.0))
                || low("caption_text", "caption", 3.0)
                || low("on_accent", "accent", 2.0)
            {
                return Some(mode);
            }
        }
        None
    }
}

/// The hover, pressed, selection and on-accent colours that go with `accent`.
pub(crate) fn accent_family(accent: u32, window: u32, dark: bool) -> [(&'static str, u32); 4] {
    let white = palette::contrast(accent, 0xffffff);
    let ink = if white >= 3.0 || white >= palette::contrast(accent, 0x101014) { 0xffffff } else { 0x101014 };
    [
        ("accent_hover", palette::mix(accent, 0xffffff, 36)),
        ("accent_down", palette::mix(accent, 0x000000, 44)),
        ("select", palette::mix(window, accent, if dark { 90 } else { 40 })),
        ("on_accent", ink),
    ]
}
