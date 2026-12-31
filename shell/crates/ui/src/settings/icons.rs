//! The white marks on the pages' coloured tiles, drawn in a 20x20 unit square.

use tiny_skia::{Color, Pixmap};

use crate::gfx::{self, rgba};
use crate::glyphs;

use super::draw::{polyline, stroke};
use super::layout::Rect;
use super::model::Icon;

pub fn tile_glyph(pm: &mut Pixmap, icon: Icon, t: Rect) {
    let u = t.w / 20.0;
    let white: Color = rgba(255, 255, 255, 0.96);
    let at = |x: f32, y: f32| (t.x + x * u, t.y + y * u);
    let line = |pm: &mut Pixmap, pts: &[(f32, f32)]| {
        let p: Vec<_> = pts.iter().map(|&(x, y)| at(x, y)).collect();
        polyline(pm, &p, white, 1.5 * u);
    };
    let dot = |pm: &mut Pixmap, x: f32, y: f32, r: f32| {
        let (cx, cy) = at(x, y);
        if let Some(p) = gfx::circle(cx, cy, r * u) {
            gfx::fill(pm, &p, white);
        }
    };
    let ring = |pm: &mut Pixmap, x: f32, y: f32, r: f32| {
        let (cx, cy) = at(x, y);
        if let Some(p) = gfx::circle(cx, cy, r * u) {
            gfx::stroke(pm, &p, white, 1.4 * u);
        }
    };
    let frame = |pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32| {
        let (x, y) = at(x, y);
        stroke(pm, Rect::new(x, y, w * u, h * u), r * u, white, 1.4 * u);
    };
    let fill = |pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32| {
        let (x, y) = at(x, y);
        if let Some(p) = gfx::surface(x, y, w * u, h * u, r * u) {
            gfx::fill(pm, &p, white);
        }
    };
    let (gx, gy) = at(3.0, 3.0);
    let gs = 14.0 * u;
    match icon {
        Icon::Appearance => {
            ring(pm, 10.0, 10.0, 5.8);
            let (cx, cy) = at(10.0, 10.0);
            let r = 5.8 * u;
            let k = 0.552 * r;
            let mut b = tiny_skia::PathBuilder::new();
            b.move_to(cx, cy - r);
            b.cubic_to(cx + k, cy - r, cx + r, cy - k, cx + r, cy);
            b.cubic_to(cx + r, cy + k, cx + k, cy + r, cx, cy + r);
            b.close();
            if let Some(p) = b.finish() {
                gfx::fill(pm, &p, white);
            }
        }
        Icon::Wallpaper => {
            frame(pm, 3.5, 4.5, 13.0, 11.0, 2.5);
            line(pm, &[(4.5, 13.5), (8.0, 9.8), (10.5, 12.2), (12.5, 10.6), (15.5, 13.5)]);
            dot(pm, 13.0, 7.8, 1.2);
        }
        Icon::Theme => {
            ring(pm, 10.0, 10.0, 6.4);
            dot(pm, 7.4, 8.4, 1.3);
            dot(pm, 11.0, 6.8, 1.3);
            dot(pm, 13.4, 9.8, 1.3);
            dot(pm, 9.6, 13.2, 1.8);
        }
        Icon::Dock => {
            frame(pm, 3.5, 4.5, 13.0, 11.0, 2.5);
            line(pm, &[(7.0, 12.4), (13.0, 12.4)]);
        }
        Icon::Widgets => {
            fill(pm, 4.0, 4.0, 5.3, 5.3, 1.5);
            fill(pm, 10.7, 4.0, 5.3, 5.3, 2.6);
            fill(pm, 4.0, 10.7, 12.0, 5.3, 1.5);
        }
        Icon::Tablet => {
            frame(pm, 5.0, 3.0, 10.0, 14.0, 2.0);
            dot(pm, 10.0, 14.6, 0.9);
        }
        Icon::Display => {
            frame(pm, 3.0, 4.0, 14.0, 9.5, 2.0);
            line(pm, &[(7.0, 16.0), (13.0, 16.0)]);
            line(pm, &[(10.0, 14.0), (10.0, 16.0)]);
        }
        Icon::Sound => glyphs::speaker(pm, gx, gy, gs, white, 2),
        Icon::Music => glyphs::music_note(pm, gx, gy, gs, white),
        Icon::Network => {
            ring(pm, 10.0, 10.0, 6.2);
            line(pm, &[(3.8, 10.0), (16.2, 10.0)]);
            line(pm, &[(10.0, 3.8), (7.6, 7.0), (7.6, 13.0), (10.0, 16.2), (12.4, 13.0), (12.4, 7.0), (10.0, 3.8)]);
        }
        Icon::Wifi => glyphs::wifi(pm, gx, at(3.0, 5.0).1, gs, white, true),
        Icon::Bluetooth => glyphs::bluetooth(pm, gx, gy, gs, white),
        Icon::Keyboard => {
            frame(pm, 2.8, 5.5, 14.4, 9.0, 2.0);
            for x in [6.0, 8.7, 11.3, 14.0] {
                dot(pm, x, 8.5, 0.8);
            }
            line(pm, &[(7.0, 11.8), (13.0, 11.8)]);
        }
        Icon::Mouse => {
            frame(pm, 6.0, 3.0, 8.0, 14.0, 4.0);
            line(pm, &[(10.0, 5.4), (10.0, 8.6)]);
        }
        Icon::Touchpad => {
            frame(pm, 3.0, 4.5, 14.0, 11.0, 2.0);
            line(pm, &[(3.0, 12.0), (17.0, 12.0)]);
            line(pm, &[(10.0, 12.0), (10.0, 15.5)]);
        }
        Icon::Gamepad => {
            frame(pm, 2.8, 6.0, 14.4, 8.5, 4.2);
            line(pm, &[(6.0, 10.2), (8.6, 10.2)]);
            line(pm, &[(7.3, 8.9), (7.3, 11.5)]);
            dot(pm, 12.4, 11.2, 0.9);
            dot(pm, 14.0, 9.4, 0.9);
        }
        Icon::Printer => {
            frame(pm, 3.5, 8.0, 13.0, 6.0, 1.5);
            line(pm, &[(6.0, 8.0), (6.0, 3.8), (14.0, 3.8), (14.0, 8.0)]);
            line(pm, &[(6.0, 12.0), (6.0, 16.2), (14.0, 16.2), (14.0, 12.0)]);
        }
        Icon::Files => line(pm, &[(3.8, 14.8), (3.8, 5.2), (8.2, 5.2), (10.0, 7.0), (16.2, 7.0), (16.2, 14.8), (3.8, 14.8)]),
        Icon::Apps => {
            for (x, y) in [(4.2, 4.2), (10.9, 4.2), (4.2, 10.9), (10.9, 10.9)] {
                fill(pm, x, y, 4.9, 4.9, 1.4);
            }
        }
        Icon::Users => {
            ring(pm, 10.0, 7.2, 2.8);
            line(pm, &[(4.8, 16.0), (5.8, 12.8), (8.2, 11.8), (11.8, 11.8), (14.2, 12.8), (15.2, 16.0)]);
        }
        Icon::Lock => {
            fill(pm, 4.8, 9.0, 10.4, 7.6, 2.0);
            line(pm, &[(7.0, 9.0), (7.0, 6.2), (8.4, 4.2), (10.0, 3.7), (11.6, 4.2), (13.0, 6.2), (13.0, 9.0)]);
        }
        Icon::Privacy => line(
            pm,
            &[(10.0, 3.0), (16.0, 5.2), (15.4, 11.4), (13.0, 14.8), (10.0, 17.0), (7.0, 14.8), (4.6, 11.4), (4.0, 5.2), (10.0, 3.0)],
        ),
        Icon::Accessibility => {
            dot(pm, 10.0, 4.6, 1.7);
            line(pm, &[(3.8, 8.0), (10.0, 8.8), (16.2, 8.0)]);
            line(pm, &[(10.0, 8.8), (10.0, 12.0), (7.2, 16.6)]);
            line(pm, &[(10.0, 12.0), (12.8, 16.6)]);
        }
        Icon::Notification => {
            line(pm, &[(4.4, 13.6), (6.0, 11.8), (6.0, 8.0), (7.6, 5.4), (10.0, 4.4), (12.4, 5.4), (14.0, 8.0), (14.0, 11.8), (15.6, 13.6), (4.4, 13.6)]);
            line(pm, &[(8.6, 16.0), (11.4, 16.0)]);
        }
        Icon::Clock => {
            ring(pm, 10.0, 10.0, 6.4);
            line(pm, &[(10.0, 6.2), (10.0, 10.0), (12.8, 11.6)]);
        }
        // A speech bubble with two lines of text.
        Icon::Language => {
            frame(pm, 3.0, 4.0, 14.0, 10.0, 3.0);
            line(pm, &[(6.4, 14.0), (6.4, 16.8), (9.6, 14.0)]);
            line(pm, &[(6.4, 7.6), (13.6, 7.6)]);
            line(pm, &[(6.4, 10.4), (11.0, 10.4)]);
        }
        Icon::Power => {
            line(pm, &[(10.0, 3.6), (10.0, 9.4)]);
            line(pm, &[(6.6, 5.8), (4.6, 8.4), (4.4, 11.6), (6.0, 14.6), (8.6, 16.2), (11.4, 16.2), (14.0, 14.6), (15.6, 11.6), (15.4, 8.4), (13.4, 5.8)]);
        }
        Icon::Storage => {
            frame(pm, 3.0, 6.0, 14.0, 8.0, 2.0);
            dot(pm, 13.6, 10.0, 1.1);
            line(pm, &[(5.8, 10.0), (9.5, 10.0)]);
        }
        Icon::Update => {
            line(pm, &[(15.6, 8.4), (13.6, 5.2), (10.0, 4.0), (6.4, 5.2), (4.4, 8.4)]);
            line(pm, &[(4.4, 11.6), (6.4, 14.8), (10.0, 16.0), (13.6, 14.8), (15.6, 11.6)]);
            line(pm, &[(15.8, 4.6), (15.6, 8.4), (11.8, 8.2)]);
            line(pm, &[(4.2, 15.4), (4.4, 11.6), (8.2, 11.8)]);
        }
        Icon::Recovery => {
            line(pm, &[(5.0, 7.0), (8.0, 4.6), (11.6, 4.2), (14.8, 6.0), (16.2, 9.4), (15.6, 13.0), (13.0, 15.6), (9.4, 16.2), (6.2, 14.8)]);
            line(pm, &[(4.0, 3.8), (4.8, 7.6), (8.6, 7.4)]);
        }
        Icon::Backup => {
            ring(pm, 10.0, 10.0, 6.4);
            line(pm, &[(10.0, 13.0), (10.0, 7.0)]);
            line(pm, &[(7.4, 9.4), (10.0, 6.8), (12.6, 9.4)]);
        }
        Icon::Vm => {
            frame(pm, 3.0, 3.8, 14.0, 12.4, 2.0);
            frame(pm, 6.4, 7.2, 7.2, 5.6, 1.0);
        }
        Icon::About => {
            let (x, y) = at(10.0, 10.0);
            glyphs::gear(pm, x - 7.0 * u, y - 7.0 * u, 14.0 * u, white);
        }
        Icon::General => glyphs::cog(pm, gx, gy, gs, white),
    }
}
