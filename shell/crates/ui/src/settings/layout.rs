//! Where everything on the window is, in window pixels.

use crate::text::{Text, Weight};

use super::model::{Control, Group, Row};
use super::{SettingsWindow, segmented};

pub const INSET: f32 = 8.0;
pub const SIDEBAR_W: f32 = 216.0;
pub const SIDEBAR_R: f32 = 14.0;
pub const TOOLBAR_H: f32 = 52.0;

pub const SEARCH_TOP: f32 = 50.0;
pub const SEARCH_H: f32 = 28.0;
pub const SB_LIST_TOP: f32 = 88.0;
pub const SB_ROW: f32 = 31.0;
pub const SB_PILL: f32 = 29.0;
pub const SB_GAP: f32 = 10.0;
pub const SB_TILE: f32 = 20.0;

pub const MARGIN: f32 = 20.0;
pub const CARD_MAX: f32 = 640.0;
pub const ROW_H: f32 = 40.0;
pub const NOTE_FONT: f32 = 11.0;
pub const NOTE_LINE: f32 = 15.0;
pub const FONT: f32 = 13.0;
pub const PAD: f32 = 12.0;
pub const CARD_R: f32 = 12.0;
pub const GROUP_GAP: f32 = 16.0;
pub const HEADER_H: f32 = 30.0;
pub const HERO_H: f32 = 76.0;
pub const HERO_TILE: f32 = 44.0;
pub const SWITCH_W: f32 = 38.0;
pub const SWITCH_H: f32 = 20.0;
pub const SLIDER_W: f32 = 170.0;
pub const VALUE_W: f32 = 52.0;
pub const SEG_W: f32 = 72.0;
pub const SEG_H: f32 = 24.0;
pub const CHEVRON_D: f32 = 18.0;
pub const BUTTON_H: f32 = 26.0;
pub const FIELD_W: f32 = 200.0;
pub const FIELD_H: f32 = 26.0;
pub const SWATCH_D: f32 = 18.0;
pub const SWATCH_PITCH: f32 = 26.0;
pub const WHEEL_STEP: f32 = 48.0;
pub const THUMB_W: f32 = 112.0;
pub const THUMB_H: f32 = 70.0;
pub const THUMB_GAP: f32 = 12.0;
pub const THUMB_LABEL: f32 = 20.0;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w / 2.0, self.y + self.h / 2.0)
    }
    pub fn grow(&self, by: f32) -> Rect {
        Rect::new(self.x - by, self.y - by, self.w + 2.0 * by, self.h + 2.0 * by)
    }
}

/// A row placed on the page, with the scroll applied.
pub struct Placed {
    pub row: Row,
    pub rect: Rect,
    /// The control; for a text field with a button, the field.
    pub control: Rect,
    /// The button after a text field.
    pub button: Option<Rect>,
    /// The note, already wrapped.
    pub note: Vec<String>,
}

pub struct Card {
    pub title: Option<(String, f32)>,
    pub rect: Rect,
    pub rows: std::ops::Range<usize>,
    /// Wrapped footer lines and the centre of the first.
    pub footer: Option<(Vec<String>, f32)>,
}

pub struct PageLayout {
    /// The page's title card.
    pub hero: Option<Rect>,
    /// The result of the last action or a failure.
    pub notice: Option<(Rect, Vec<String>, bool)>,
    pub cards: Vec<Card>,
    pub rows: Vec<Placed>,
    pub height: f32,
}

impl SettingsWindow {
    pub(super) fn px(&self, v: f32) -> f32 {
        v * self.scale
    }

    /// The glass sidebar, for the compositor.
    pub fn sidebar(&self) -> Rect {
        let i = self.px(INSET);
        Rect::new(i, i, self.px(SIDEBAR_W), (self.h - 2.0 * i).max(0.0))
    }

    pub fn sidebar_radius(&self) -> f32 {
        self.px(SIDEBAR_R)
    }

    pub fn light(&self, i: usize) -> Rect {
        use crate::files::layout::{LIGHT_CY, LIGHT_D, LIGHT_PITCH, LIGHT_X};
        let d = self.px(LIGHT_D);
        Rect::new(self.px(LIGHT_X + LIGHT_PITCH * i as f32), self.px(LIGHT_CY) - d / 2.0, d, d)
    }

    pub fn search_box(&self) -> Rect {
        let sb = self.sidebar();
        Rect::new(sb.x + self.px(10.0), self.px(SEARCH_TOP), sb.w - self.px(20.0), self.px(SEARCH_H))
    }

    pub(super) fn search_clear(&self) -> Rect {
        let b = self.search_box();
        Rect::new(b.x + b.w - b.h, b.y, b.h, b.h)
    }

    /// The part of the sidebar the page list scrolls in.
    pub(super) fn list_area(&self) -> Rect {
        let sb = self.sidebar();
        let top = self.px(SB_LIST_TOP);
        Rect::new(sb.x, top, sb.w, (sb.y + sb.h - self.px(6.0) - top).max(0.0))
    }

    /// Offset of entry `i` of the page list from its top.
    fn entry_offset(&self, i: usize) -> f32 {
        let gaps = (1..=i).filter(|&k| self.starts_section(k)).count() as f32;
        self.px(SB_ROW * i as f32 + SB_GAP * gaps)
    }

    fn starts_section(&self, i: usize) -> bool {
        i > 0 && self.infos[self.order[i]].section != self.infos[self.order[i - 1]].section
    }

    pub(super) fn list_height(&self) -> f32 {
        match self.order.len() {
            0 => 0.0,
            n => self.entry_offset(n - 1) + self.px(SB_ROW),
        }
    }

    /// The pill of entry `i` in the sidebar, scrolled.
    pub fn page_row(&self, i: usize) -> Rect {
        let area = self.list_area();
        let y = area.y + self.entry_offset(i) - self.side_scroll + self.px((SB_ROW - SB_PILL) / 2.0);
        Rect::new(area.x + self.px(8.0), y.round(), area.w - self.px(16.0), self.px(SB_PILL))
    }

    pub(super) fn viewport(&self) -> Rect {
        let x = self.sidebar().x + self.sidebar().w;
        let y = self.px(TOOLBAR_H);
        Rect::new(x, y, (self.w - x).max(0.0), (self.h - y).max(0.0))
    }

    pub(super) fn nav(&self) -> Rect {
        use crate::files::layout::LIGHT_CY;
        Rect::new(self.viewport().x + self.px(12.0), self.px(LIGHT_CY - 15.0), self.px(68.0), self.px(30.0))
    }

    fn gallery_columns(&self, cw: f32) -> usize {
        (((cw - self.px(2.0 * PAD) + self.px(THUMB_GAP)) / self.px(THUMB_W + THUMB_GAP)).floor() as usize).max(1)
    }

    /// Picture `n` of a gallery row.
    pub fn thumb(&self, rect: Rect, n: usize) -> Rect {
        let cols = self.gallery_columns(rect.w);
        let used = cols as f32 * self.px(THUMB_W + THUMB_GAP) - self.px(THUMB_GAP);
        let x0 = rect.x + (rect.w - used) / 2.0;
        Rect::new(
            (x0 + (n % cols) as f32 * self.px(THUMB_W + THUMB_GAP)).round(),
            (rect.y + self.px(PAD) + (n / cols) as f32 * self.px(THUMB_H + THUMB_LABEL + THUMB_GAP)).round(),
            self.px(THUMB_W).round(),
            self.px(THUMB_H).round(),
        )
    }

    /// Swatch `n` of a swatch control, right aligned in it.
    pub fn swatch(&self, control: Rect, n: usize) -> Rect {
        let d = self.px(SWATCH_D);
        let x = control.x + self.px(SWATCH_PITCH) * n as f32 + (self.px(SWATCH_PITCH) - d) / 2.0;
        Rect::new(x.round(), (control.center().1 - d / 2.0).round(), d.round(), d.round())
    }

    pub(super) fn button_width(&self, label: &str, text: &Text) -> f32 {
        (text.measure(label, self.px(FONT), Weight::Regular) + self.px(24.0)).ceil()
    }

    fn control_width(&self, row: &Row, text: &Text) -> f32 {
        let fs = self.px(FONT);
        let wide = |t: &str| text.measure(t, fs, Weight::Regular);
        match &row.control {
            Control::Switch => self.px(SWITCH_W),
            Control::Choice(o) if segmented(o) => {
                let w = o.iter().map(|c| wide(&c.label) + self.px(20.0)).fold(self.px(SEG_W), f32::max);
                w.ceil() * o.len() as f32
            }
            Control::Choice(o) => {
                let w = o.iter().map(|c| wide(&c.label)).fold(0.0, f32::max);
                w.ceil() + self.px(8.0 + CHEVRON_D)
            }
            Control::Slider { .. } => self.px(SLIDER_W + VALUE_W),
            Control::Button { label, .. } => self.button_width(label, text),
            Control::Info(t) => wide(t).ceil(),
            Control::Usage { text: t, .. } => wide(t).ceil().max(self.px(200.0)),
            Control::Text { submit, .. } => {
                let button = submit.as_deref().filter(|b| !b.is_empty());
                self.px(FIELD_W) + button.map_or(0.0, |b| self.px(8.0) + self.button_width(b, text))
            }
            Control::Link { value, .. } => wide(value).ceil() + self.px(16.0),
            Control::Swatches(c) => self.px(SWATCH_PITCH) * c.len() as f32,
            Control::Gallery(_) => 0.0,
        }
    }

    fn control_height(&self, control: &Control) -> f32 {
        self.px(match control {
            Control::Switch => SWITCH_H,
            Control::Choice(_) => SEG_H,
            Control::Slider { .. } => 20.0,
            Control::Button { .. } => BUTTON_H,
            Control::Text { .. } => FIELD_H,
            Control::Swatches(_) => SWATCH_PITCH,
            Control::Link { .. } | Control::Info(_) | Control::Usage { .. } | Control::Gallery(_) => ROW_H,
        })
    }

    /// Lays out the hero, the notice and the groups of the page shown now.
    pub fn layout(&self, text: &Text) -> PageLayout {
        let view = self.viewport();
        let cw = (view.w - self.px(2.0 * MARGIN)).clamp(0.0, self.px(CARD_MAX));
        let cx = (view.x + (view.w - cw) / 2.0).round();
        let top = view.y + self.px(4.0) - self.scroll;
        let mut y = top;
        let searching = self.searching();

        let hero = (!searching).then(|| {
            let r = Rect::new(cx, y.round(), cw, self.px(HERO_H));
            y += self.px(HERO_H + GROUP_GAP);
            r
        });
        let notice = self.notice.as_ref().filter(|n| !searching && n.0 == self.cur).map(|(_, t, error)| {
            let lines = text.wrap(t, self.px(FONT), Weight::Regular, cw - self.px(3.0 * PAD + 20.0), 4);
            let h = self.px(20.0 + NOTE_LINE * lines.len() as f32 + 2.0 * (lines.len() as f32 - 1.0));
            let r = Rect::new(cx, y.round(), cw, h.round());
            y += r.h + self.px(GROUP_GAP);
            (r, lines, *error)
        });

        let groups: Vec<Group> = self.shown_groups();
        let mut cards = Vec::new();
        let mut rows = Vec::new();
        for (gi, g) in groups.into_iter().enumerate() {
            if gi > 0 {
                y += self.px(GROUP_GAP);
            }
            let title = g.title.map(|t| {
                let at = y + self.px(HEADER_H - 14.0);
                y += self.px(HEADER_H);
                (t, at)
            });
            let card_top = y;
            let first = rows.len();
            for row in g.rows {
                if let Control::Gallery(tiles) = &row.control {
                    let lines = tiles.len().div_ceil(self.gallery_columns(cw)).max(1);
                    let h = (self.px(2.0 * PAD) + lines as f32 * self.px(THUMB_H + THUMB_LABEL + THUMB_GAP)
                        - self.px(THUMB_GAP))
                    .round();
                    let rect = Rect::new(cx, y, cw, h);
                    rows.push(Placed { row, rect, control: rect, button: None, note: Vec::new() });
                    y += h;
                    continue;
                }
                let control_w = self.control_width(&row, text).min((cw - self.px(3.0 * PAD + 90.0)).max(0.0));
                let text_w = (cw - self.px(3.0 * PAD) - control_w).max(self.px(80.0));
                let note = if row.note.is_empty() {
                    Vec::new()
                } else {
                    text.wrap(&row.note, self.px(NOTE_FONT), Weight::Regular, text_w, 4)
                };
                let extra = if note.is_empty() { 0.0 } else { note.len() as f32 * NOTE_LINE + 2.0 };
                let h = self.px(ROW_H + extra).round();
                let rect = Rect::new(cx, y, cw, h);
                let ch = self.control_height(&row.control);
                let mut control =
                    Rect::new(cx + cw - self.px(PAD) - control_w, (y + (h - ch) / 2.0).round(), control_w, ch.round());
                let mut button = None;
                if let Control::Text { submit: Some(b), .. } = &row.control
                    && !b.is_empty()
                {
                    let bw = self.button_width(b, text).min(control.w);
                    button = Some(Rect::new(control.x + control.w - bw, control.y, bw, control.h));
                    control.w = (control.w - bw - self.px(8.0)).max(0.0);
                }
                rows.push(Placed { row, rect, control, button, note });
                y += h;
            }
            let rect = Rect::new(cx, card_top, cw, y - card_top);
            let footer = g.footer.map(|f| {
                let lines = text.wrap(&f, self.px(NOTE_FONT), Weight::Regular, cw - self.px(2.0 * PAD), 6);
                let at = y + self.px(6.0 + NOTE_LINE / 2.0);
                y += self.px(8.0 + NOTE_LINE * lines.len() as f32);
                (lines, at)
            });
            cards.push(Card { title, rect, rows: first..rows.len(), footer });
        }
        PageLayout { hero, notice, cards, rows, height: y - top + self.px(MARGIN) }
    }

    pub(super) fn max_scroll(&self, text: &Text) -> f32 {
        (self.layout(text).height - self.viewport().h).max(0.0)
    }

    pub(super) fn max_side_scroll(&self) -> f32 {
        (self.list_height() - self.list_area().h).max(0.0)
    }

    /// The slider track inside its control.
    pub fn track(&self, control: Rect) -> Rect {
        let x = control.x + self.px(VALUE_W);
        let h = self.px(4.0);
        Rect::new(x, control.y + (control.h - h) / 2.0, control.x + control.w - x, h)
    }
}
