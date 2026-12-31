//! The pixels of the Settings window.

use tiny_skia::{BlendMode, Color, FillRule, Paint, PathBuilder, Pixmap, PixmapPaint, Transform};

use crate::files::art::light_glyph;
use crate::gfx::{self, fade, rgba};
use crate::glyphs;
use crate::text::{Text, Weight};
use crate::Ctx;

use super::icons::tile_glyph;
use super::layout::*;
use super::model::{Control, Tile};
use super::{Focus, Hit, SettingsWindow, WINDOW_R, segmented};

struct Pal {
    window: Color,
    sidebar: Color,
    glass: Color,
    edge: Color,
    shadow: Color,
    card: Color,
    card_edge: Color,
    separator: Color,
    label: Color,
    secondary: Color,
    tertiary: Color,
    accent: Color,
    danger: Color,
    hover: Color,
    inactive_pill: Color,
    switch_off: Color,
    button: Color,
    button_hover: Color,
    chosen: Color,
    field: Color,
    light_off: Color,
    scrollbar: Color,
}

impl Pal {
    fn new(dark: bool) -> Self {
        let theme = crate::theme::Theme { dark };
        let ink = |a| if dark { rgba(255, 255, 255, a) } else { rgba(0, 0, 0, a) };
        Self {
            window: if dark { rgba(30, 30, 32, 1.0) } else { rgba(246, 246, 248, 1.0) },
            sidebar: if dark { rgba(43, 43, 46, 1.0) } else { rgba(232, 232, 236, 1.0) },
            glass: if dark { rgba(44, 44, 50, 0.45) } else { rgba(250, 250, 252, 0.45) },
            edge: if dark { rgba(255, 255, 255, 0.12) } else { rgba(0, 0, 0, 0.06) },
            shadow: if dark { rgba(0, 0, 0, 0.35) } else { rgba(0, 0, 0, 0.07) },
            card: if dark { rgba(44, 44, 47, 1.0) } else { rgba(255, 255, 255, 1.0) },
            card_edge: ink(if dark { 0.08 } else { 0.05 }),
            separator: ink(if dark { 0.09 } else { 0.07 }),
            label: theme.label(),
            secondary: theme.secondary(),
            tertiary: theme.tertiary(),
            accent: theme.accent(),
            danger: if dark { rgba(255, 105, 97, 1.0) } else { rgba(215, 0, 21, 1.0) },
            hover: ink(0.05),
            inactive_pill: ink(if dark { 0.12 } else { 0.09 }),
            switch_off: if dark { rgba(74, 74, 78, 1.0) } else { rgba(224, 224, 228, 1.0) },
            button: ink(if dark { 0.10 } else { 0.06 }),
            button_hover: ink(if dark { 0.16 } else { 0.11 }),
            chosen: if dark { rgba(108, 108, 112, 1.0) } else { rgba(255, 255, 255, 1.0) },
            field: if dark { rgba(28, 28, 30, 1.0) } else { rgba(255, 255, 255, 1.0) },
            light_off: ink(if dark { 0.18 } else { 0.13 }),
            scrollbar: ink(0.28),
        }
    }
}

fn rgb(c: u32) -> Color {
    rgba((c >> 16) as u8, (c >> 8) as u8, c as u8, 1.0)
}

fn white() -> Color {
    rgba(255, 255, 255, 1.0)
}

impl SettingsWindow {
    pub fn draw(&mut self, pm: &mut Pixmap, ctx: &Ctx) {
        let p = Pal::new(ctx.theme.dark);
        pm.fill(p.window);
        let mut layout = self.layout(&ctx.text);
        let most = (layout.height - self.viewport().h).max(0.0);
        if self.scroll > most {
            self.scroll = most;
            layout = self.layout(&ctx.text);
        }
        self.draw_page(pm, ctx, &p, &layout);
        self.draw_toolbar(pm, ctx, &p);
        self.draw_sidebar(pm, ctx, &p);
        self.draw_lights(pm, &p);
        if let Some(popup) = &mut self.popup {
            let (w, h) = popup.menu.window_size();
            if let Some(mut sheet) = Pixmap::new(w.max(1) as u32, h.max(1) as u32) {
                let mut behind = sheet.clone();
                behind.fill(p.window);
                let paint = PixmapPaint::default();
                behind.draw_pixmap(-popup.at.0 as i32, -popup.at.1 as i32, pm.as_ref(), &paint, Transform::identity(), None);
                popup.menu.set_backdrop(&behind);
                popup.menu.draw(&mut sheet, ctx);
                pm.draw_pixmap(popup.at.0 as i32, popup.at.1 as i32, sheet.as_ref(), &paint, Transform::identity(), None);
            }
        }
        self.draw_confirm(pm, ctx, &p);
        if self.rounded {
            round_corners(pm, self.px(WINDOW_R), if ctx.theme.dark { 0.16 } else { 0.10 }, self.scale);
        }
        self.dirty = false;
    }

    fn draw_sidebar(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal) {
        let s = self.scale;
        let sb = self.sidebar();
        let r = SIDEBAR_R * s;
        if self.glass {
            // Replace, not blend: the compositor's glass shows through.
            replace(pm, sb, r, p.glass);
        } else {
            ctx.shadow(r, 5.0 * s).draw(pm, sb.x, sb.y + s, sb.w, sb.h, p.shadow);
            rounded(pm, sb, r, p.sidebar);
        }
        stroke(pm, sb, r, p.edge, (0.75 * s).max(0.75));
        self.draw_search(pm, ctx, p);
        self.draw_page_list(pm, ctx, p);
    }

    fn draw_search(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal) {
        let s = self.scale;
        let b = self.search_box();
        let focused = self.focus == Focus::Search;
        rounded(pm, b, 8.0 * s, if focused { p.field } else { p.button });
        if focused {
            stroke(pm, b.grow(1.5 * s), 9.5 * s, fade(p.accent, 0.6), 2.5 * s);
        }
        let fs = self.px(12.5);
        glyphs::magnifier(pm, b.x + 8.0 * s, b.center().1 - 6.0 * s, 12.0 * s, p.secondary);
        let x = b.x + self.px(26.0);
        let right = if self.searching() { self.search_clear().x } else { b.x + b.w - self.px(8.0) };
        if self.search.is_empty() {
            let cy = b.center().1;
            ctx.text.draw(pm, "검색", x, baseline(&ctx.text, cy, fs), fs, Weight::Regular, p.tertiary, None);
            if focused {
                gfx::fill_rect(pm, x, cy - 7.0 * s, s.max(1.0), 14.0 * s, p.accent);
            }
        } else {
            let text = self.search.text();
            let area = Rect::new(x, b.y, right - x, b.h);
            self.draw_line(pm, ctx, p, &text, focused.then(|| (self.search.caret, self.search.selection())), area, fs, p.label);
            let c = self.search_clear();
            let (cx, cy) = c.center();
            if let Some(path) = gfx::circle(cx, cy, 6.5 * s) {
                gfx::fill(pm, &path, if self.hover == Hit::SearchClear { p.secondary } else { p.tertiary });
            }
            for d in [-1.0f32, 1.0] {
                polyline(pm, &[(cx - 2.4 * s, cy - 2.4 * s * d), (cx + 2.4 * s, cy + 2.4 * s * d)], p.field, 1.4 * s);
            }
        }
    }

    /// One line of an edited field, scrolled so that the caret stays in `area`.
    #[allow(clippy::too_many_arguments)]
    fn draw_line(
        &self,
        pm: &mut Pixmap,
        ctx: &Ctx,
        p: &Pal,
        text: &str,
        caret: Option<(usize, (usize, usize))>,
        area: Rect,
        fs: f32,
        color: Color,
    ) {
        let s = self.scale;
        let upto = |n: usize| {
            let head: String = text.chars().take(n).collect();
            ctx.text.measure(&head, fs, Weight::Regular)
        };
        let shift = caret.map_or(0.0, |(c, _)| (upto(c) - area.w + 2.0 * s).max(0.0));
        let x = area.x - shift;
        let cy = area.center().1;
        if let Some((_, (a, b))) = caret
            && a != b
        {
            let (xa, xb) = ((x + upto(a)).max(area.x), (x + upto(b)).min(area.x + area.w));
            gfx::fill_rect(pm, xa, cy - 8.0 * s, xb - xa, 16.0 * s, fade(p.accent, 0.3));
        }
        let clip = (area.x as i32, area.y as i32, (area.x + area.w).ceil() as i32, (area.y + area.h).ceil() as i32);
        ctx.text.draw(pm, text, x, baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, Some(clip));
        if let Some((c, _)) = caret {
            gfx::fill_rect(pm, (x + upto(c)).round(), cy - 7.5 * s, s.max(1.0), 15.0 * s, p.accent);
        }
    }

    fn draw_page_list(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal) {
        let s = self.scale;
        let area = self.list_area();
        if area.w < 1.0 || area.h < 1.0 {
            return;
        }
        // Drawn apart so that scrolled entries are cut at the list's edges.
        let Some(mut list) = Pixmap::new(area.w.ceil() as u32, area.h.ceil() as u32) else { return };
        let fs = self.px(FONT);
        let current = self.entry_of(self.cur).filter(|_| !self.searching());
        for (i, &page) in self.order.iter().enumerate() {
            let mut row = self.page_row(i);
            row.x -= area.x;
            row.y -= area.y;
            if row.y + row.h < 0.0 || row.y > area.h {
                continue;
            }
            let info = &self.infos[page];
            let here = current == Some(i);
            if here {
                rounded(&mut list, row, 8.0 * s, if self.active { p.accent } else { p.inactive_pill });
            } else if self.hover == Hit::Page(i) {
                rounded(&mut list, row, 8.0 * s, p.hover);
            }
            if here && self.keyboard && self.focus == Focus::Sidebar {
                stroke(&mut list, row, 8.0 * s, fade(p.label, 0.5), 2.0 * s);
            }
            let cy = row.center().1;
            let d = (SB_TILE * s).round().min(row.h - 4.0 * s);
            let tile = Rect::new(row.x + self.px(6.0), (cy - d / 2.0).round(), d, d);
            rounded(&mut list, tile, 5.0 * s, rgb(info.color));
            tile_glyph(&mut list, info.icon, tile);
            let tx = tile.x + tile.w + self.px(8.0);
            let name = ctx.text.ellipsize(info.title, fs, Weight::Regular, row.x + row.w - tx - self.px(4.0));
            let color = if here && self.active { white() } else { p.label };
            ctx.text.draw(&mut list, &name, tx.round(), baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
        }
        let paint = PixmapPaint::default();
        pm.draw_pixmap(area.x.round() as i32, area.y.round() as i32, list.as_ref(), &paint, Transform::identity(), None);
        let total = self.list_height();
        if total > area.h && self.side_scroll > 0.0 {
            gfx::fill_rect(pm, area.x + 8.0 * s, area.y - 1.0, area.w - 16.0 * s, s.max(1.0), p.separator);
        }
    }

    /// The parent's title before a sub-page's, and where it is.
    pub(super) fn crumb(&self, text: &Text) -> Option<(&'static str, Rect)> {
        if self.searching() {
            return None;
        }
        let parent = self.parent_of(self.cur)?;
        let title = self.infos[parent].title;
        let nav = self.nav();
        let x = nav.x + nav.w + self.px(14.0);
        let w = text.measure(title, self.px(16.0), Weight::Regular);
        Some((title, Rect::new(x, nav.y, w.ceil(), nav.h)))
    }

    fn draw_toolbar(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal) {
        let s = self.scale;
        let view = self.viewport();
        gfx::fill_rect(pm, view.x, 0.0, view.w, view.y, p.window);
        if self.scroll > 0.0 {
            gfx::fill_rect(pm, view.x, view.y - 1.0, view.w, 1.0, p.separator);
        }
        let nav = self.nav();
        rounded(pm, nav, nav.h / 2.0, p.button);
        for (hit, enabled, left) in [(Hit::Back, !self.back.is_empty(), true), (Hit::Forward, !self.forward.is_empty(), false)] {
            let cx = nav.x + nav.w * if left { 0.25 } else { 0.75 };
            let cy = nav.center().1;
            if enabled && self.hover == hit {
                rounded(pm, Rect::new(cx - 15.0 * s, cy - 12.0 * s, 30.0 * s, 24.0 * s), 12.0 * s, p.hover);
            }
            let d = if left { -1.0 } else { 1.0 };
            let color = if enabled { p.label } else { p.tertiary };
            polyline(pm, &[(cx - 3.0 * s * d, cy - 5.5 * s), (cx + 3.0 * s * d, cy), (cx - 3.0 * s * d, cy + 5.5 * s)], color, 1.7 * s);
        }
        gfx::fill_rect(pm, nav.x + nav.w / 2.0, nav.y + 7.0 * s, s.max(1.0), nav.h - 14.0 * s, p.separator);
        let fs = self.px(16.0);
        let mut x = nav.x + nav.w + self.px(14.0);
        let cy = self.px(crate::files::layout::LIGHT_CY);
        if let Some((parent, r)) = self.crumb(&ctx.text) {
            let color = if self.hover == Hit::Crumb { p.accent } else { p.secondary };
            ctx.text.draw(pm, parent, r.x.round(), baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
            x = r.x + r.w + self.px(8.0);
            polyline(pm, &[(x, cy - 4.0 * s), (x + 4.0 * s, cy), (x, cy + 4.0 * s)], p.tertiary, 1.5 * s);
            x += self.px(12.0);
        }
        let title = if self.searching() { "검색 결과" } else { self.infos[self.cur].title };
        let title = ctx.text.ellipsize(title, fs, Weight::Bold, self.w - x - self.px(MARGIN));
        ctx.text.draw(pm, &title, x.round(), baseline(&ctx.text, cy, fs), fs, Weight::Bold, p.label, None);
    }

    fn draw_lights(&self, pm: &mut Pixmap, p: &Pal) {
        let colors = [rgba(255, 95, 87, 1.0), rgba(254, 188, 46, 1.0), rgba(40, 200, 64, 1.0)];
        let hovered = matches!(self.hover, Hit::Light(_));
        for (i, color) in colors.into_iter().enumerate() {
            let r = self.light(i);
            let fill = if self.active || hovered { color } else { p.light_off };
            let (cx, cy) = r.center();
            if let Some(path) = gfx::circle(cx, cy, r.w / 2.0) {
                gfx::fill(pm, &path, fill);
                if self.active || hovered {
                    gfx::stroke(pm, &path, rgba(0, 0, 0, 0.12), (0.5 * self.scale).max(0.6));
                }
            }
            if hovered {
                light_glyph(pm, i, r.x, r.y, r.w, rgba(0, 0, 0, 0.55));
            }
        }
    }

    fn draw_card(&self, pm: &mut Pixmap, p: &Pal, rect: Rect) {
        let s = self.scale;
        rounded(pm, rect, CARD_R * s, p.card);
        stroke(pm, rect, CARD_R * s, p.card_edge, s.max(1.0));
    }

    fn draw_hero(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, r: Rect) {
        let s = self.scale;
        let info = self.infos[self.cur];
        self.draw_card(pm, p, r);
        let d = (HERO_TILE * s).round();
        let tile = Rect::new(r.x + self.px(PAD + 4.0), (r.center().1 - d / 2.0).round(), d, d);
        ctx.shadow(11.0 * s, 4.0 * s).draw(pm, tile.x, tile.y + 2.0 * s, tile.w, tile.h, fade(rgb(info.color), 0.35));
        rounded(pm, tile, 11.0 * s, rgb(info.color));
        tile_glyph(pm, info.icon, tile.grow(-4.0 * s));
        let x = tile.x + tile.w + self.px(14.0);
        let w = r.x + r.w - x - self.px(PAD);
        let lines = ctx.text.wrap(info.summary, self.px(12.0), Weight::Regular, w, 2);
        let block = 22.0 + 15.0 * lines.len() as f32;
        let mut cy = r.center().1 - self.px(block / 2.0) + self.px(9.0);
        let title = ctx.text.ellipsize(info.title, self.px(17.0), Weight::Bold, w);
        ctx.text.draw(pm, &title, x, baseline(&ctx.text, cy, self.px(17.0)), self.px(17.0), Weight::Bold, p.label, None);
        cy += self.px(21.0);
        for line in &lines {
            ctx.text.draw(pm, line, x, baseline(&ctx.text, cy, self.px(12.0)), self.px(12.0), Weight::Regular, p.secondary, None);
            cy += self.px(15.0);
        }
    }

    fn draw_notice(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, r: Rect, lines: &[String], error: bool) {
        let s = self.scale;
        let tone = if error { p.danger } else { p.accent };
        rounded(pm, r, CARD_R * s, fade(tone, 0.12));
        stroke(pm, r, CARD_R * s, fade(tone, 0.35), s.max(1.0));
        let (cx, cy) = (r.x + self.px(PAD + 6.0), r.y + self.px(10.0 + NOTE_LINE / 2.0));
        if let Some(path) = gfx::circle(cx, cy, 7.0 * s) {
            gfx::fill(pm, &path, tone);
        }
        if error {
            gfx::fill_rect(pm, cx - s, cy - 4.0 * s, 2.0 * s, 5.0 * s, p.card);
            gfx::fill_rect(pm, cx - s, cy + 2.0 * s, 2.0 * s, 2.0 * s, p.card);
        } else {
            glyphs::checkmark(pm, cx - 5.0 * s, cy - 5.0 * s, 10.0 * s, p.card);
        }
        let fs = self.px(FONT);
        for (i, line) in lines.iter().enumerate() {
            let y = cy + self.px((NOTE_LINE + 2.0) * i as f32);
            ctx.text.draw(pm, line, r.x + self.px(PAD + 20.0), baseline(&ctx.text, y, fs), fs, Weight::Regular, p.label, None);
        }
    }

    fn draw_page(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, layout: &PageLayout) {
        let s = self.scale;
        let fs = self.px(FONT);
        let view = self.viewport();
        if let Some(r) = layout.hero {
            self.draw_hero(pm, ctx, p, r);
        }
        if let Some((r, lines, error)) = &layout.notice {
            self.draw_notice(pm, ctx, p, *r, lines, *error);
        }
        for card in &layout.cards {
            if let Some((title, cy)) = &card.title {
                ctx.text.draw(pm, title, card.rect.x + self.px(PAD), baseline(&ctx.text, *cy, fs), fs, Weight::Bold, p.label, None);
            }
            self.draw_card(pm, p, card.rect);
            for i in card.rows.clone().skip(1) {
                let r = layout.rows[i].rect;
                gfx::fill_rect(pm, r.x + self.px(PAD), r.y.round(), r.w - self.px(2.0 * PAD), s.max(1.0).floor(), p.separator);
            }
            if let Some((lines, at)) = &card.footer {
                let nf = self.px(NOTE_FONT);
                for (n, line) in lines.iter().enumerate() {
                    let cy = at + self.px(NOTE_LINE * n as f32);
                    ctx.text.draw(pm, line, card.rect.x + self.px(PAD), baseline(&ctx.text, cy, nf), nf, Weight::Regular, p.secondary, None);
                }
            }
        }
        for (i, placed) in layout.rows.iter().enumerate() {
            if placed.rect.y > self.h || placed.rect.y + placed.rect.h < view.y {
                continue;
            }
            self.draw_row(pm, ctx, p, i, placed);
        }
        if layout.height > view.h && view.h > 0.0 {
            let len = (view.h * view.h / layout.height).max(self.px(30.0));
            let y = view.y + (view.h - len) * self.scroll / (layout.height - view.h);
            let bar = Rect::new(self.w - self.px(8.0), y + self.px(2.0), self.px(5.0), len - self.px(4.0));
            rounded(pm, bar, bar.w / 2.0, p.scrollbar);
        }
    }

    fn draw_gallery(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, i: usize, placed: &Placed, tiles: &[Tile]) {
        let s = self.scale;
        let fs = self.px(11.5);
        let current = self.values.get(&placed.row.key);
        for (n, w) in tiles.iter().enumerate() {
            let t = self.thumb(placed.rect, n);
            if t.y > self.h || t.y + t.h + self.px(THUMB_LABEL) < 0.0 {
                continue;
            }
            let chosen = w.value == current;
            if let Some(img) = &w.image {
                cover(pm, img.base(), t);
                // Round the thumbnail's corners by repainting them in the card colour.
                mask_corners(pm, t, 9.0 * s, p.card);
            } else {
                rounded(pm, t, 9.0 * s, p.button);
            }
            stroke(pm, t, 9.0 * s, p.edge, s.max(1.0));
            if chosen {
                stroke(pm, t.grow(3.5 * s), 12.0 * s, p.accent, 2.5 * s);
            } else if self.hover == Hit::Control(i, n) {
                stroke(pm, t.grow(2.5 * s), 11.0 * s, fade(p.accent, 0.4), 2.0 * s);
            }
            let name = ctx.text.ellipsize(&w.label, fs, Weight::Regular, t.w);
            let tw = ctx.text.measure(&name, fs, Weight::Regular);
            let cy = t.y + t.h + self.px(THUMB_LABEL / 2.0 + 2.0);
            let color = if chosen { p.label } else { p.secondary };
            ctx.text.draw(pm, &name, t.x + (t.w - tw) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
        }
        if self.keyboard && self.focus == Focus::Row(i) {
            stroke(pm, placed.rect.grow(-2.0 * s), CARD_R * s, fade(p.accent, 0.55), 2.5 * s);
        }
    }

    fn draw_row(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, i: usize, placed: &Placed) {
        let s = self.scale;
        let fs = self.px(FONT);
        let Placed { row, rect, control, button, note } = placed;
        if let Control::Gallery(tiles) = &row.control {
            self.draw_gallery(pm, ctx, p, i, placed, tiles);
            return;
        }
        let hovered = matches!(self.hover, Hit::Control(r, _) if r == i);
        if matches!(row.control, Control::Link { .. }) && (hovered || (self.keyboard && self.focus == Focus::Row(i))) {
            rounded(pm, rect.grow(-3.0 * s), 9.0 * s, p.hover);
        }
        if let Some((label, t)) = &self.flash
            && *label == row.label
        {
            rounded(pm, rect.grow(-3.0 * s), 9.0 * s, fade(p.accent, 0.22 * t.min(1.0)));
        }
        let ink = if row.enabled { p.label } else { p.tertiary };
        let x = rect.x + self.px(PAD);
        let block = if note.is_empty() { 0.0 } else { 3.0 + NOTE_LINE * note.len() as f32 };
        let label_cy = rect.center().1 - self.px(block / 2.0);
        let max = (control.x - x - self.px(PAD)).max(0.0);
        let label = ctx.text.ellipsize(&row.label, fs, Weight::Regular, max);
        ctx.text.draw(pm, &label, x, baseline(&ctx.text, label_cy, fs), fs, Weight::Regular, ink, None);
        let nf = self.px(NOTE_FONT);
        for (n, line) in note.iter().enumerate() {
            let cy = label_cy + self.px(17.0 + NOTE_LINE * n as f32);
            let color = if row.enabled { p.secondary } else { p.tertiary };
            ctx.text.draw(pm, line, x, baseline(&ctx.text, cy, nf), nf, Weight::Regular, color, None);
        }
        let c = *control;
        let cy = c.center().1;
        let value = self.values.get(&row.key);
        match &row.control {
            Control::Switch => {
                let on = value == "true";
                let track = if on { p.accent } else { p.switch_off };
                rounded(pm, c, c.h / 2.0, if row.enabled { track } else { fade(track, 0.45) });
                let (kw, kh) = (self.px(22.0), self.px(16.0));
                let kx = if on { c.x + c.w - kw - self.px(2.0) } else { c.x + self.px(2.0) };
                let knob = Rect::new(kx, c.y + (c.h - kh) / 2.0, kw, kh);
                ctx.shadow(kh / 2.0, 1.5 * s).draw(pm, knob.x, knob.y + 0.5 * s, knob.w, knob.h, rgba(0, 0, 0, 0.18));
                rounded(pm, knob, kh / 2.0, white());
            }
            Control::Choice(options) if segmented(options) => {
                rounded(pm, c, c.h / 2.0, p.button);
                let w = c.w / options.len().max(1) as f32;
                for (n, o) in options.iter().enumerate() {
                    let seg = Rect::new(c.x + w * n as f32, c.y, w, c.h);
                    let pill = seg.grow(-2.0 * s);
                    if o.value == value {
                        ctx.shadow(pill.h / 2.0, 2.0 * s).draw(pm, pill.x, pill.y + s, pill.w, pill.h, rgba(0, 0, 0, 0.14));
                        rounded(pm, pill, pill.h / 2.0, p.chosen);
                    } else if self.hover == Hit::Control(i, n) {
                        rounded(pm, pill, pill.h / 2.0, p.hover);
                    }
                    let tw = ctx.text.measure(&o.label, fs, Weight::Regular);
                    ctx.text.draw(pm, &o.label, seg.x + (w - tw) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Regular, ink, None);
                }
            }
            Control::Choice(options) => {
                let name = options.iter().find(|o| o.value == value).map_or(value, |o| o.label.as_str());
                let disc = self.px(CHEVRON_D);
                let dx = c.x + c.w - disc / 2.0;
                if let Some(path) = gfx::circle(dx, cy, disc / 2.0) {
                    gfx::fill(pm, &path, if hovered { p.button_hover } else { p.button });
                }
                for d in [-1.0f32, 1.0] {
                    let y = cy + d * 2.2 * s;
                    polyline(pm, &[(dx - 3.0 * s, y), (dx, y + d * 2.8 * s), (dx + 3.0 * s, y)], ink, 1.3 * s);
                }
                let name = ctx.text.ellipsize(name, fs, Weight::Regular, c.w - disc - self.px(8.0));
                let tw = ctx.text.measure(&name, fs, Weight::Regular);
                ctx.text.draw(pm, &name, c.x + c.w - disc - self.px(8.0) - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, ink, None);
            }
            Control::Slider { min, max, unit, step } => {
                let t = self.track(c);
                let v = self.values.number(&row.key, *min, *max);
                let f = (v - min) / (max - min).max(f32::EPSILON);
                let (kw, kh) = (self.px(22.0), self.px(16.0));
                let kx = t.x + (t.w - kw) * f;
                rounded(pm, t, t.h / 2.0, p.switch_off);
                let filled = Rect::new(t.x, t.y, (kx - t.x + kw / 2.0).max(t.h), t.h);
                rounded(pm, filled, t.h / 2.0, if row.enabled { p.accent } else { p.tertiary });
                let knob = Rect::new(kx, cy - kh / 2.0, kw, kh);
                ctx.shadow(kh / 2.0, 2.0 * s).draw(pm, knob.x, knob.y + s, knob.w, knob.h, rgba(0, 0, 0, 0.22));
                rounded(pm, knob, kh / 2.0, if row.enabled { white() } else { rgba(200, 200, 204, 1.0) });
                stroke(pm, knob, kh / 2.0, rgba(0, 0, 0, 0.08), 0.75);
                let number = format!("{}{}", super::number(v, *step), unit);
                let tw = ctx.text.measure(&number, fs, Weight::Regular);
                let color = if row.enabled { p.secondary } else { p.tertiary };
                ctx.text.draw(pm, &number, t.x - self.px(10.0) - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
            }
            Control::Button { label, destructive, .. } => {
                rounded(pm, c, c.h / 2.0, if hovered { p.button_hover } else { p.button });
                let color = if !row.enabled { p.tertiary } else if *destructive { p.danger } else { p.label };
                centered(pm, &ctx.text, label, c, fs, color);
            }
            Control::Text { placeholder, secret, submit, .. } => {
                let edit = self.edit.as_ref().filter(|e| e.key == row.key);
                rounded(pm, c, 7.0 * s, p.field);
                if edit.is_some() {
                    stroke(pm, c.grow(1.5 * s), 8.5 * s, fade(p.accent, 0.6), 2.5 * s);
                } else {
                    stroke(pm, c, 7.0 * s, p.separator, s.max(1.0));
                }
                let text = self.field_text(row);
                let shown = if *secret { "•".repeat(text.chars().count()) } else { text };
                let area = Rect::new(c.x + self.px(8.0), c.y, (c.w - self.px(16.0)).max(0.0), c.h);
                if shown.is_empty() {
                    let hint = ctx.text.ellipsize(placeholder, fs, Weight::Regular, area.w);
                    ctx.text.draw(pm, &hint, area.x, baseline(&ctx.text, cy, fs), fs, Weight::Regular, p.tertiary, None);
                    if edit.is_some() {
                        gfx::fill_rect(pm, area.x, cy - 7.5 * s, s.max(1.0), 15.0 * s, p.accent);
                    }
                } else {
                    let caret = edit.map(|e| (e.field.caret, e.field.selection()));
                    self.draw_line(pm, ctx, p, &shown, caret, area, fs, ink);
                }
                if let (Some(b), Some(label)) = (button, submit) {
                    rounded(pm, *b, b.h / 2.0, if self.hover == Hit::Button(i) { p.button_hover } else { p.button });
                    centered(pm, &ctx.text, label, *b, fs, ink);
                }
            }
            Control::Link { value: shown, .. } => {
                let chev = self.px(12.0);
                glyphs::chevron_right(pm, c.x + c.w - chev, cy - chev / 2.0, chev, p.tertiary);
                if !shown.is_empty() {
                    let shown = ctx.text.ellipsize(shown, fs, Weight::Regular, c.w - chev - self.px(4.0));
                    let tw = ctx.text.measure(&shown, fs, Weight::Regular);
                    ctx.text.draw(pm, &shown, c.x + c.w - chev - self.px(4.0) - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, p.secondary, None);
                }
            }
            Control::Info(t) => {
                let t = ctx.text.ellipsize(t, fs, Weight::Regular, c.w);
                let tw = ctx.text.measure(&t, fs, Weight::Regular);
                ctx.text.draw(pm, &t, c.x + c.w - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, p.secondary, None);
            }
            Control::Usage { used, text } => {
                let bar = Rect::new(c.x, cy + self.px(3.0), c.w, self.px(6.0));
                rounded(pm, bar, bar.h / 2.0, p.switch_off);
                if *used > 0.0 {
                    let fill = Rect::new(bar.x, bar.y, (bar.w * used.clamp(0.0, 1.0)).max(bar.h), bar.h);
                    rounded(pm, fill, bar.h / 2.0, if *used > 0.9 { p.danger } else { p.accent });
                }
                let nf = self.px(NOTE_FONT);
                let tw = ctx.text.measure(text, nf, Weight::Regular);
                ctx.text.draw(pm, text, c.x + c.w - tw, baseline(&ctx.text, cy - self.px(7.0), nf), nf, Weight::Regular, p.secondary, None);
            }
            Control::Swatches(colors) => {
                for (n, sw) in colors.iter().enumerate() {
                    let r = self.swatch(c, n);
                    let (cx, cy) = r.center();
                    if let Some(path) = gfx::circle(cx, cy, r.w / 2.0) {
                        gfx::fill(pm, &path, rgb(sw.color));
                        gfx::stroke(pm, &path, rgba(0, 0, 0, 0.15), s.max(1.0));
                    }
                    let ring = sw.value == value || self.hover == Hit::Control(i, n);
                    if ring && let Some(path) = gfx::circle(cx, cy, r.w / 2.0 + 3.0 * s) {
                        let tone = if sw.value == value { rgb(sw.color) } else { p.tertiary };
                        gfx::stroke(pm, &path, tone, 2.0 * s);
                    }
                }
            }
            Control::Gallery(_) => {}
        }
        if self.keyboard && self.focus == Focus::Row(i) && !matches!(row.control, Control::Link { .. } | Control::Text { .. }) {
            stroke(pm, c.grow(3.0 * s), (c.h / 2.0).min(10.0 * s) + 3.0 * s, fade(p.accent, 0.55), 2.5 * s);
        }
    }

    fn draw_confirm(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal) {
        let Some(confirm) = &self.confirm else { return };
        let s = self.scale;
        gfx::fill_rect(pm, 0.0, 0.0, self.w, self.h, rgba(0, 0, 0, 0.28));
        let (sheet, cancel, ok) = self.confirm_rects();
        ctx.shadow(16.0 * s, 24.0 * s).draw(pm, sheet.x, sheet.y + 8.0 * s, sheet.w, sheet.h, rgba(0, 0, 0, 0.35));
        rounded(pm, sheet, 16.0 * s, p.card);
        stroke(pm, sheet, 16.0 * s, p.edge, s.max(1.0));
        let fs = self.px(FONT);
        let lines = ctx.text.wrap(&confirm.question, fs, Weight::Medium, sheet.w - self.px(32.0), 3);
        let mut cy = sheet.y + self.px(36.0) - self.px(9.0 * (lines.len() as f32 - 1.0));
        for line in &lines {
            let w = ctx.text.measure(line, fs, Weight::Medium);
            ctx.text.draw(pm, line, sheet.x + (sheet.w - w) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Medium, p.label, None);
            cy += self.px(18.0);
        }
        let tone = if confirm.destructive { p.danger } else { p.accent };
        rounded(pm, cancel, cancel.h / 2.0, if self.hover == Hit::ConfirmCancel { p.button_hover } else { p.button });
        centered(pm, &ctx.text, "취소", cancel, fs, p.label);
        rounded(pm, ok, ok.h / 2.0, if self.hover == Hit::ConfirmOk { fade(tone, 0.85) } else { tone });
        centered(pm, &ctx.text, &confirm.button, ok, fs, white());
        if self.keyboard {
            let at = if confirm.on_ok { ok } else { cancel };
            stroke(pm, at.grow(3.0 * s), at.h / 2.0 + 3.0 * s, fade(p.accent, 0.6), 2.5 * s);
        }
    }
}

fn centered(pm: &mut Pixmap, text: &Text, s: &str, r: Rect, size: f32, color: Color) {
    let s = text.ellipsize(s, size, Weight::Regular, r.w - 8.0);
    let w = text.measure(&s, size, Weight::Regular);
    text.draw(pm, &s, r.x + (r.w - w) / 2.0, baseline(text, r.center().1, size), size, Weight::Regular, color, None);
}

pub(super) fn baseline(text: &Text, cy: f32, size: f32) -> f32 {
    (cy + text.cap_height(size) / 2.0).round()
}

pub(super) fn rounded(pm: &mut Pixmap, r: Rect, radius: f32, color: Color) {
    if let Some(p) = gfx::surface(r.x, r.y, r.w, r.h, radius) {
        gfx::fill(pm, &p, color);
    }
}

/// Writes `color` over the shape, alpha included.
fn replace(pm: &mut Pixmap, r: Rect, radius: f32, color: Color) {
    if let Some(p) = gfx::surface(r.x, r.y, r.w, r.h, radius) {
        let mut paint = Paint { anti_alias: true, blend_mode: BlendMode::Source, ..Paint::default() };
        paint.set_color(color);
        pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
    }
}

/// Fills `r` with the middle of the picture, keeping its proportions.
fn cover(pm: &mut Pixmap, src: &Pixmap, r: Rect) {
    let k = (r.w / src.width() as f32).max(r.h / src.height() as f32);
    let dx = r.x + (r.w - src.width() as f32 * k) / 2.0;
    let dy = r.y + (r.h - src.height() as f32 * k) / 2.0;
    let shader = tiny_skia::Pattern::new(
        src.as_ref(),
        tiny_skia::SpreadMode::Pad,
        tiny_skia::FilterQuality::Bilinear,
        1.0,
        Transform::from_row(k, 0.0, 0.0, k, dx, dy),
    );
    let paint = Paint { shader, ..Paint::default() };
    if let Some(area) = tiny_skia::Rect::from_xywh(r.x, r.y, r.w, r.h) {
        pm.fill_rect(area, &paint, Transform::identity(), None);
    }
}

/// The area of `r` outside its own rounded shape, painted `color`.
fn mask_corners(pm: &mut Pixmap, r: Rect, radius: f32, color: Color) {
    let Some(inner) = gfx::surface(r.x, r.y, r.w, r.h, radius) else { return };
    let mut b = PathBuilder::new();
    if let Some(outer) = tiny_skia::Rect::from_xywh(r.x, r.y, r.w, r.h) {
        b.push_rect(outer);
    }
    b.push_path(&inner);
    if let Some(p) = b.finish() {
        let mut paint = Paint { anti_alias: true, ..Paint::default() };
        paint.set_color(color);
        pm.fill_path(&p, &paint, FillRule::EvenOdd, Transform::identity(), None);
    }
}

/// Makes the window's corners transparent and draws its hairline edge.
pub(crate) fn round_corners(pm: &mut Pixmap, radius: f32, edge: f32, scale: f32) {
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    let Some(inner) = gfx::surface(0.0, 0.0, w, h, radius) else { return };
    let mut b = PathBuilder::new();
    if let Some(outer) = tiny_skia::Rect::from_xywh(0.0, 0.0, w, h) {
        b.push_rect(outer);
    }
    b.push_path(&inner);
    if let Some(p) = b.finish() {
        let paint = Paint { anti_alias: true, blend_mode: BlendMode::DestinationOut, ..Paint::default() };
        pm.fill_path(&p, &paint, FillRule::EvenOdd, Transform::identity(), None);
    }
    stroke(pm, Rect::new(0.0, 0.0, w, h), radius, rgba(128, 128, 128, edge + 0.15), scale.max(1.0));
}

pub(super) fn stroke(pm: &mut Pixmap, r: Rect, radius: f32, color: Color, width: f32) {
    let h = width / 2.0;
    if let Some(p) = gfx::surface(r.x + h, r.y + h, r.w - width, r.h - width, radius - h) {
        gfx::stroke(pm, &p, color, width);
    }
}

pub(super) fn polyline(pm: &mut Pixmap, pts: &[(f32, f32)], color: Color, width: f32) {
    let mut b = PathBuilder::new();
    for (i, &(x, y)) in pts.iter().enumerate() {
        if i == 0 {
            b.move_to(x, y);
        } else {
            b.line_to(x, y);
        }
    }
    if let Some(p) = b.finish() {
        gfx::stroke_round(pm, &p, color, width);
    }
}
