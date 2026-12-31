//! The widget panel at the right edge: the panel's widgets in two columns, an
//! edit mode, and the gallery that adds widgets to the panel or the desktop.

use macrust_ui::Ctx;
use macrust_ui::gfx::{self, rgba};
use macrust_ui::text::Weight;
use macrust_ui::tiny_skia::Pixmap;

use crate::draw::{self, Action, Align, Data, Painter};
use crate::model::{BUILTIN, CELL, GAP, Kind, Layout, Place};

/// Logical width: two small widgets with a margin.
pub const WIDTH: f32 = CELL * 2.0 + GAP + 40.0;
const HEADER: f32 = 64.0;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PanelAction {
    Close,
    Tablet,
    Edit,
    Gallery,
    /// Indices are into the layout's widgets.
    Remove(usize),
    Resize(usize),
    Earlier(usize),
    ToDesktop(usize),
    /// Kind and, for a program's widget, its provider id.
    Add(Kind, String, Place),
    Widget(usize, Action),
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct View {
    pub edit: bool,
    pub gallery: bool,
    pub tablet: bool,
}

pub struct PanelHit {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: PanelAction,
}

/// Where each panel widget goes: (index, x, y) in logical pixels below the
/// header, and the height of it all.
pub fn flow(layout: &Layout) -> (Vec<(usize, f32, f32)>, f32) {
    let mut out = Vec::new();
    let (mut y, mut half) = (0.0, false);
    for (i, w) in layout.widgets.iter().enumerate().filter(|(_, w)| w.place == Place::Panel) {
        let (ww, wh) = w.size.dims();
        if ww > CELL {
            if half {
                y += CELL + GAP;
                half = false;
            }
            out.push((i, 20.0, y));
            y += wh + GAP;
        } else if half {
            out.push((i, 20.0 + CELL + GAP, y));
            y += CELL + GAP;
            half = false;
        } else {
            out.push((i, 20.0, y));
            half = true;
        }
    }
    if half {
        y += CELL + GAP;
    }
    (out, y)
}

/// The height the content below the header needs, for scrolling.
pub fn content_height(layout: &Layout, view: View, providers: &[(String, String)]) -> f32 {
    if view.gallery {
        (BUILTIN.len() + providers.len()) as f32 * 56.0 + 40.0
    } else {
        flow(layout).1 + 8.0
    }
}

/// Draws the whole panel into `pm` (its size is the panel's, in pixels).
#[allow(clippy::too_many_arguments)]
pub fn draw(ctx: &Ctx, pm: &mut Pixmap, s: f32, layout: &Layout, data: &Data, view: View, providers: &[(String, String)], scroll: f32)
    -> Vec<PanelHit>
{
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    let mut hits = Vec::new();
    let background = if ctx.theme.dark { rgba(24, 25, 31, 0.96) } else { rgba(232, 234, 241, 0.96) };
    if let Some(path) = gfx::surface(0.0, 0.0, w + 40.0 * s, h, 26.0 * s) {
        gfx::fill(pm, &path, background);
    }

    // The widgets or the gallery, under the header.
    let top = HEADER - scroll;
    if view.gallery {
        gallery(ctx, pm, s, top, providers, &mut hits);
    } else {
        let (cells, _) = flow(layout);
        if cells.is_empty() {
            let mut p = painter(ctx, pm, s, 0.0, HEADER * s, WIDTH, 200.0);
            let dim = p.dim();
            p.text("+ 를 눌러 위젯을 추가하세요", WIDTH / 2.0, 80.0, WIDTH - 40.0, 14.0, Weight::Regular, dim, Align::Centre);
        }
        for (index, x, y) in cells {
            let inst = &layout.widgets[index];
            let (ww, wh) = inst.size.dims();
            let (px, py) = (x * s, (top + y) * s);
            if py > h || py + wh * s < HEADER * s {
                continue;
            }
            let inside = draw::widget(ctx, pm, px, py, s, inst, data);
            if view.edit {
                let mut p = painter(ctx, pm, s, px, py, ww, wh);
                let veil = if ctx.theme.dark { rgba(20, 21, 26, 0.6) } else { rgba(255, 255, 255, 0.6) };
                p.round(0.0, 0.0, ww, wh, 22.0, veil);
                let red = rgba(229, 72, 77, 1.0);
                p.circle(16.0, 16.0, 12.0, red);
                let white = rgba(255, 255, 255, 1.0);
                p.lines(&[(11.0, 16.0), (21.0, 16.0)], 2.5, white);
                p.button(ww - 78.0, wh - 34.0, 70.0, 26.0, inst.size.label(), true, Action::OpenSystem);
                p.button(8.0, wh - 34.0, 70.0, 26.0, "바탕화면", true, Action::OpenSystem);
                p.button(ww - 34.0, 6.0, 28.0, 24.0, "↑", true, Action::OpenSystem);
                for (bx, by, bw, bh, action) in [(0.0, 0.0, 34.0, 34.0, PanelAction::Remove(index)),
                    (ww - 82.0, wh - 38.0, 80.0, 34.0, PanelAction::Resize(index)),
                    (4.0, wh - 38.0, 80.0, 34.0, PanelAction::ToDesktop(index)),
                    (ww - 38.0, 2.0, 36.0, 32.0, PanelAction::Earlier(index))]
                {
                    hits.push(PanelHit { x: px + bx * s, y: py + by * s, w: bw * s, h: bh * s, action });
                }
            } else {
                hits.extend(inside.into_iter().map(|h| PanelHit { x: h.x, y: h.y, w: h.w, h: h.h, action: PanelAction::Widget(index, h.action) }));
            }
        }
    }
    // What scrolled under the header is covered again.
    hits.retain(|hit| hit.y + hit.h / 2.0 >= HEADER * s);
    if let Some(path) = gfx::surface(0.0, -30.0 * s, w + 40.0 * s, (HEADER + 30.0) * s, 26.0 * s) {
        let solid = if ctx.theme.dark { rgba(24, 25, 31, 1.0) } else { rgba(232, 234, 241, 1.0) };
        gfx::fill(pm, &path, solid);
    }
    let mut p = painter(ctx, pm, s, 0.0, 0.0, WIDTH, HEADER);
    let label = p.label();
    let title = if view.gallery { "위젯 추가" } else { "위젯" };
    p.text(title, 22.0, 41.0, 130.0, 22.0, Weight::Bold, label, Align::Left);
    let buttons: [(f32, f32, &str, bool, PanelAction); 4] = [
        (WIDTH - 46.0, 30.0, "", false, PanelAction::Close),
        (WIDTH - 84.0, 30.0, if view.gallery { "‹" } else { "+" }, view.gallery, PanelAction::Gallery),
        (WIDTH - 142.0, 50.0, if view.edit { "완료" } else { "편집" }, view.edit, PanelAction::Edit),
        (WIDTH - 248.0, 98.0, "태블릿 모드", view.tablet, PanelAction::Tablet),
    ];
    for (x, bw, text, on, action) in buttons {
        p.button(x, 18.0, bw, 30.0, text, on, Action::OpenSystem);
        hits.push(PanelHit { x: x * s, y: 14.0 * s, w: bw * s, h: 38.0 * s, action });
    }
    // The close button's cross (not every face has the glyph).
    let (cx, cy) = (WIDTH - 31.0, 33.0);
    p.lines(&[(cx - 5.0, cy - 5.0), (cx + 5.0, cy + 5.0)], 2.0, label);
    p.lines(&[(cx + 5.0, cy - 5.0), (cx - 5.0, cy + 5.0)], 2.0, label);
    hits
}

fn painter<'a>(ctx: &'a Ctx, pm: &'a mut Pixmap, s: f32, ox: f32, oy: f32, w: f32, h: f32) -> Painter<'a> {
    Painter { ctx, pm, s, ox, oy, w, h, hits: Vec::new() }
}

fn gallery(ctx: &Ctx, pm: &mut Pixmap, s: f32, top: f32, providers: &[(String, String)], hits: &mut Vec<PanelHit>) {
    let entries = BUILTIN.iter().map(|k| (*k, String::new(), k.title().to_string()))
        .chain(providers.iter().map(|(id, name)| (Kind::External, id.clone(), name.clone())));
    for (i, (kind, id, name)) in entries.enumerate() {
        let y = top + i as f32 * 56.0 + 4.0;
        if (y + 56.0) * s < 0.0 || y * s > pm.height() as f32 {
            continue;
        }
        draw::card(ctx, pm, 16.0 * s, y * s, (WIDTH - 32.0) * s, 48.0 * s, s);
        let mut p = painter(ctx, pm, s, 16.0 * s, y * s, WIDTH - 32.0, 48.0);
        let (label, w) = (p.label(), p.w);
        p.text(&name, 16.0, 29.0, w - 190.0, 14.0, Weight::Medium, label, Align::Left);
        p.button(w - 170.0, 10.0, 60.0, 28.0, "패널", false, Action::OpenSystem);
        p.button(w - 102.0, 10.0, 92.0, 28.0, "바탕화면", true, Action::OpenSystem);
        for (x, bw, place) in [(w - 170.0, 60.0, Place::Panel), (w - 102.0, 92.0, Place::Desktop)] {
            hits.push(PanelHit { x: (16.0 + x) * s, y: (y + 6.0) * s, w: bw * s, h: 36.0 * s, action: PanelAction::Add(kind, id.clone(), place) });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Instance, Size};

    #[test]
    fn two_small_widgets_share_a_row() {
        let mut l = Layout::default();
        for size in [Size::Small, Size::Small, Size::Small, Size::Medium, Size::Large] {
            l.widgets.push(Instance::new(Kind::Clock, Place::Panel, size));
        }
        l.widgets.push(Instance::new(Kind::Clock, Place::Desktop, Size::Large));
        let (cells, height) = flow(&l);
        assert_eq!(cells, vec![(0, 20.0, 0.0), (1, 206.0, 0.0), (2, 20.0, 186.0), (3, 20.0, 372.0), (4, 20.0, 558.0)]);
        assert_eq!(height, 558.0 + 356.0 + 16.0);
    }
}
