//! The touch keyboard: layouts, what a key does, and how it is drawn. No
//! system calls; `main.rs` puts it on a window and sends the input.

use macrust_ui::Ctx;
use macrust_ui::gfx::{fade, fill, rgba, surface};
use macrust_ui::text::Weight;
use macrust_ui::tiny_skia::Pixmap;

use crate::hangul::{Composer, Edit};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    Korean,
    English,
    Symbols,
    MoreSymbols,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// A letter, digit or sign (Korean jamo are composed).
    Char(char),
    Shift,
    Backspace,
    Enter,
    Space,
    Left,
    Right,
    /// Korean <-> English.
    Language,
    Symbols,
    MoreSymbols,
    Hide,
}

/// What the host must type into the program in front.
#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    Text(Edit),
    Backspace,
    Enter,
    Left,
    Right,
    Hide,
    /// Only the keyboard changed.
    Redraw,
}

#[derive(Clone, Copy, Debug)]
pub struct KeyRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: Action,
}

pub struct Keyboard {
    pub layout: Layout,
    letters: Layout,
    pub shift: bool,
    /// Shift stays until tapped again (double tap).
    pub caps: bool,
    composer: Composer,
    pub keys: Vec<KeyRect>,
    size: (f32, f32),
}

/// (action, width in key units)
type Row = Vec<(Action, f32)>;

fn chars(s: &str) -> Row {
    s.chars().map(|c| (Action::Char(c), 1.0)).collect()
}

fn rows(layout: Layout, shift: bool) -> [Row; 4] {
    let (a, b, c): (&str, &str, &str) = match layout {
        Layout::Korean if shift => ("ㅃㅉㄸㄲㅆㅛㅕㅑㅒㅖ", "ㅁㄴㅇㄹㅎㅗㅓㅏㅣ", "ㅋㅌㅊㅍㅠㅜㅡ"),
        Layout::Korean => ("ㅂㅈㄷㄱㅅㅛㅕㅑㅐㅔ", "ㅁㄴㅇㄹㅎㅗㅓㅏㅣ", "ㅋㅌㅊㅍㅠㅜㅡ"),
        Layout::English if shift => ("QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"),
        Layout::English => ("qwertyuiop", "asdfghjkl", "zxcvbnm"),
        Layout::Symbols => ("1234567890", "-/:;()₩&@", ".,?!'\"~"),
        Layout::MoreSymbols => ("[]{}#%^*+=", "_\\|<>$€£¥", ".,?!·…`"),
    };
    let mut third = vec![match layout {
        Layout::Symbols => (Action::MoreSymbols, 1.5),
        Layout::MoreSymbols => (Action::Symbols, 1.5),
        _ => (Action::Shift, 1.5),
    }];
    third.extend(chars(c));
    third.push((Action::Backspace, 1.5));
    let symbols = if matches!(layout, Layout::Symbols | Layout::MoreSymbols) { Action::Language } else { Action::Symbols };
    let bottom = vec![
        (symbols, 1.5),
        (Action::Language, 1.2),
        (Action::Left, 0.9),
        (Action::Space, 4.0),
        (Action::Right, 0.9),
        (Action::Enter, 1.6),
        (Action::Hide, 1.2),
    ];
    [chars(a), chars(b), third, bottom]
}

impl Keyboard {
    pub fn new(layout: Layout) -> Self {
        Self { layout, letters: layout, shift: false, caps: false, composer: Composer::default(), keys: Vec::new(), size: (0.0, 0.0) }
    }

    /// The program in front changed, or the caret moved: stop composing.
    pub fn reset(&mut self) {
        self.composer.reset();
    }

    /// Places the keys in a panel of `w` x `h` pixels.
    pub fn layout_keys(&mut self, w: f32, h: f32) {
        self.size = (w, h);
        self.keys.clear();
        let gap = (h * 0.025).clamp(4.0, 10.0);
        let pad = gap;
        let row_h = (h - pad * 2.0 - gap * 3.0) / 4.0;
        let all = rows(self.layout, self.shift || self.caps);
        // Fit the widest row; very wide screens do not stretch keys beyond a
        // comfortable size.
        let widest = all.iter().map(|r| r.iter().map(|k| k.1).sum::<f32>()).fold(10.0, f32::max);
        let unit = ((w - pad * 2.0) / widest).min(row_h * 2.0);
        for (i, row) in all.iter().enumerate() {
            let units: f32 = row.iter().map(|k| k.1).sum();
            let total = units * unit;
            let mut x = (w - total) / 2.0;
            let y = pad + i as f32 * (row_h + gap);
            for &(action, width) in row {
                let kw = width * unit;
                self.keys.push(KeyRect { x: x + gap / 2.0, y, w: kw - gap, h: row_h, action });
                x += kw;
            }
        }
    }

    /// The key at a point; the gaps between keys belong to the nearest key.
    pub fn hit(&self, x: f32, y: f32) -> Option<usize> {
        let dist = |k: &KeyRect| {
            let dx = (k.x - x).max(x - (k.x + k.w)).max(0.0);
            let dy = (k.y - y).max(y - (k.y + k.h)).max(0.0);
            dx * dx + dy * dy
        };
        let (i, d) = self.keys.iter().enumerate().map(|(i, k)| (i, dist(k))).min_by(|a, b| a.1.total_cmp(&b.1))?;
        (d <= 14.0 * 14.0).then_some(i)
    }

    fn relayout(&mut self) {
        let (w, h) = self.size;
        self.layout_keys(w, h);
    }

    pub fn press(&mut self, action: Action) -> Output {
        match action {
            Action::Char(c) => {
                let out = if self.layout == Layout::Korean {
                    self.composer.input(c)
                } else {
                    self.composer.reset();
                    Edit { erase: 0, insert: c.to_string() }
                };
                if self.shift && !self.caps {
                    self.shift = false;
                    self.relayout();
                }
                Output::Text(out)
            }
            Action::Space => {
                self.composer.reset();
                Output::Text(Edit { erase: 0, insert: " ".into() })
            }
            Action::Backspace => match self.composer.backspace() {
                Some(e) => Output::Text(e),
                None => Output::Backspace,
            },
            Action::Enter | Action::Left | Action::Right | Action::Hide => {
                self.composer.reset();
                match action {
                    Action::Enter => Output::Enter,
                    Action::Left => Output::Left,
                    Action::Right => Output::Right,
                    _ => Output::Hide,
                }
            }
            Action::Shift => {
                // shift -> caps (second tap) -> off
                if self.caps {
                    self.caps = false;
                    self.shift = false;
                } else if self.shift {
                    self.caps = true;
                } else {
                    self.shift = true;
                }
                self.relayout();
                Output::Redraw
            }
            Action::Language => {
                self.composer.reset();
                self.letters = match self.layout {
                    Layout::Korean => Layout::English,
                    Layout::English => Layout::Korean,
                    _ => self.letters,
                };
                self.layout = self.letters;
                self.shift = false;
                self.caps = false;
                self.relayout();
                Output::Redraw
            }
            Action::Symbols | Action::MoreSymbols => {
                self.composer.reset();
                self.layout = if action == Action::Symbols { Layout::Symbols } else { Layout::MoreSymbols };
                self.shift = false;
                self.caps = false;
                self.relayout();
                Output::Redraw
            }
        }
    }

    fn label(&self, a: Action) -> String {
        match a {
            Action::Char(c) => c.to_string(),
            Action::Shift => if self.caps { "⇪" } else { "⇧" }.into(),
            Action::Backspace => "⌫".into(),
            Action::Enter => "Enter".into(),
            Action::Space => if self.letters == Layout::Korean { "간격" } else { "space" }.into(),
            Action::Left => "◀".into(),
            Action::Right => "▶".into(),
            Action::Language => if matches!(self.layout, Layout::Symbols | Layout::MoreSymbols) { "가/A" } else { "한/영" }.into(),
            Action::Symbols => "123".into(),
            Action::MoreSymbols => "#+=".into(),
            Action::Hide => "닫기".into(),
        }
    }

    /// Draws the panel; `pressed` keys are highlighted.
    pub fn draw(&self, ctx: &Ctx, pm: &mut Pixmap, pressed: &[usize]) {
        let dark = ctx.theme.dark;
        let (w, h) = (pm.width() as f32, pm.height() as f32);
        if let Some(p) = surface(0.0, 0.0, w, h + 40.0, 22.0) {
            fill(pm, &p, if dark { rgba(30, 30, 34, 0.94) } else { rgba(214, 217, 224, 0.94) });
        }
        for (i, k) in self.keys.iter().enumerate() {
            let special = !matches!(k.action, Action::Char(_) | Action::Space);
            let on = pressed.contains(&i) || (k.action == Action::Shift && (self.shift || self.caps));
            let Some(path) = surface(k.x, k.y, k.w, k.h, (k.h * 0.18).min(12.0)) else { continue };
            if let Some(shadow) = surface(k.x, k.y + 1.5, k.w, k.h, (k.h * 0.18).min(12.0)) {
                fill(pm, &shadow, ctx.theme.shadow());
            }
            let base = match (dark, special) {
                (true, false) => rgba(92, 92, 98, 1.0),
                (true, true) => rgba(62, 62, 68, 1.0),
                (false, false) => rgba(255, 255, 255, 1.0),
                (false, true) => rgba(176, 182, 193, 1.0),
            };
            let color = if on {
                ctx.theme.accent()
            } else if k.action == Action::Enter {
                fade(ctx.theme.accent(), 0.92)
            } else {
                base
            };
            fill(pm, &path, color);
            let label = self.label(k.action);
            let single = label.chars().count() == 1;
            let size = if single { (k.h * 0.42).min(30.0) } else { (k.h * 0.28).min(19.0) };
            let weight = if single { Weight::Regular } else { Weight::Medium };
            let text_color = if on || k.action == Action::Enter { rgba(255, 255, 255, 1.0) } else { ctx.theme.label() };
            let tw = ctx.text.measure(&label, size, weight);
            let baseline = k.y + (k.h + ctx.text.cap_height(size)) / 2.0;
            ctx.text.draw(pm, &label, k.x + (k.w - tw) / 2.0, baseline, size, weight, text_color, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(k: &Keyboard, a: Action) -> usize {
        k.keys.iter().position(|r| r.action == a).unwrap()
    }

    #[test]
    fn every_row_fits_and_keys_do_not_overlap() {
        for (w, h) in [(800.0, 260.0), (1024.0, 300.0), (1920.0, 420.0)] {
            for layout in [Layout::Korean, Layout::English, Layout::Symbols, Layout::MoreSymbols] {
                let mut k = Keyboard::new(layout);
                k.layout_keys(w, h);
                for (i, a) in k.keys.iter().enumerate() {
                    assert!(a.x >= 0.0 && a.x + a.w <= w && a.y >= 0.0 && a.y + a.h <= h, "{w}x{h} {layout:?} {a:?}");
                    assert!(a.w > 20.0 && a.h > 40.0, "{a:?}");
                    for b in &k.keys[i + 1..] {
                        assert!(a.x + a.w <= b.x + 0.01 || b.x + b.w <= a.x + 0.01 || a.y + a.h <= b.y || b.y + b.h <= a.y);
                    }
                }
                assert_eq!(k.hit(k.keys[0].x + 2.0, k.keys[0].y + 2.0), Some(0));
            }
        }
    }

    #[test]
    fn shift_once_and_caps() {
        let mut k = Keyboard::new(Layout::Korean);
        k.layout_keys(1000.0, 300.0);
        k.press(Action::Shift);
        assert!(k.keys.iter().any(|r| r.action == Action::Char('ㅃ')));
        assert_eq!(k.press(Action::Char('ㅃ')), Output::Text(Edit { erase: 0, insert: "ㅃ".into() }));
        assert!(k.keys.iter().any(|r| r.action == Action::Char('ㅂ')));
        k.press(Action::Shift);
        k.press(Action::Shift);
        k.press(Action::Char('ㄲ'));
        assert!(k.caps);
        k.press(Action::Shift);
        assert!(!k.caps && !k.shift);
    }

    #[test]
    fn language_and_symbols_come_back() {
        let mut k = Keyboard::new(Layout::Korean);
        k.layout_keys(1000.0, 300.0);
        k.press(Action::Symbols);
        assert_eq!(k.layout, Layout::Symbols);
        let back = k.keys[key(&k, Action::Language)].action;
        k.press(back);
        assert_eq!(k.layout, Layout::Korean);
        k.press(Action::Language);
        assert_eq!(k.layout, Layout::English);
        assert_eq!(k.press(Action::Char('a')), Output::Text(Edit { erase: 0, insert: "a".into() }));
        assert_eq!(k.press(Action::Backspace), Output::Backspace);
    }
}
