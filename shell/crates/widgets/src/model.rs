//! Which widgets there are, where they sit and how big they are, and the file
//! that remembers it (%APPDATA%\macRust\widgets.txt).
//!
//! The file is one line per widget, tab separated:
//! `kind  place  size  x  y  config`. Positions are logical pixels from the
//! top left of the work area, so a layout survives a change of scale.

pub const GAP: f32 = 16.0;
pub const CELL: f32 = 170.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Clock,
    WorldClock,
    Calendar,
    System,
    Storage,
    Battery,
    Music,
    Photos,
    Notes,
    Reminders,
    Launch,
    Weather,
    /// A program's widget; the config is its provider id.
    External,
}

pub const BUILTIN: [Kind; 12] = [
    Kind::Clock,
    Kind::WorldClock,
    Kind::Calendar,
    Kind::Weather,
    Kind::System,
    Kind::Storage,
    Kind::Battery,
    Kind::Music,
    Kind::Photos,
    Kind::Notes,
    Kind::Reminders,
    Kind::Launch,
];

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Kind::Clock => "clock",
            Kind::WorldClock => "worldclock",
            Kind::Calendar => "calendar",
            Kind::System => "system",
            Kind::Storage => "storage",
            Kind::Battery => "battery",
            Kind::Music => "music",
            Kind::Photos => "photos",
            Kind::Notes => "notes",
            Kind::Reminders => "reminders",
            Kind::Launch => "launch",
            Kind::Weather => "weather",
            Kind::External => "ext",
        }
    }

    pub fn from_id(s: &str) -> Option<Kind> {
        BUILTIN.iter().copied().chain([Kind::External]).find(|k| k.id() == s)
    }

    pub fn title(self) -> &'static str {
        match self {
            Kind::Clock => "시계",
            Kind::WorldClock => "세계 시계",
            Kind::Calendar => "달력",
            Kind::System => "시스템 사용량",
            Kind::Storage => "저장 공간",
            Kind::Battery => "배터리",
            Kind::Music => "음악",
            Kind::Photos => "사진",
            Kind::Notes => "메모",
            Kind::Reminders => "할 일",
            Kind::Launch => "빠른 실행",
            Kind::Weather => "날씨",
            Kind::External => "프로그램 위젯",
        }
    }

    pub fn sizes(self) -> &'static [Size] {
        match self {
            Kind::Battery => &[Size::Small, Size::Medium],
            _ => &[Size::Small, Size::Medium, Size::Large],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Size {
    Small,
    Medium,
    Large,
}

impl Size {
    pub fn id(self) -> &'static str {
        match self {
            Size::Small => "s",
            Size::Medium => "m",
            Size::Large => "l",
        }
    }

    pub fn from_id(s: &str) -> Option<Size> {
        match s {
            "s" => Some(Size::Small),
            "m" => Some(Size::Medium),
            "l" => Some(Size::Large),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Size::Small => "작게",
            Size::Medium => "보통",
            Size::Large => "크게",
        }
    }

    /// Logical width and height.
    pub fn dims(self) -> (f32, f32) {
        match self {
            Size::Small => (CELL, CELL),
            Size::Medium => (CELL * 2.0 + GAP, CELL),
            Size::Large => (CELL * 2.0 + GAP, CELL * 2.0 + GAP),
        }
    }

    /// The offered size nearest to what a resize drag asks for.
    pub fn nearest(w: f32, h: f32, offered: &[Size]) -> Size {
        let d = |s: &Size| {
            let (sw, sh) = s.dims();
            (sw - w).powi(2) + (sh - h).powi(2)
        };
        offered.iter().copied().min_by(|a, b| d(a).total_cmp(&d(b))).unwrap_or(Size::Small)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Desktop,
    Panel,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Instance {
    pub kind: Kind,
    pub place: Place,
    pub size: Size,
    pub x: f32,
    pub y: f32,
    /// What this one shows: cities, a photo folder, a provider id.
    pub config: String,
}

impl Instance {
    pub fn new(kind: Kind, place: Place, size: Size) -> Self {
        Self { kind, place, size, x: 0.0, y: 0.0, config: String::new() }
    }

    pub fn rect(&self) -> (f32, f32, f32, f32) {
        let (w, h) = self.size.dims();
        (self.x, self.y, w, h)
    }
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Layout {
    pub widgets: Vec<Instance>,
}

/// Lines beyond this are ignored: a damaged file must not fill the screen.
const MAX_WIDGETS: usize = 64;

impl Layout {
    /// What a new account starts with.
    pub fn first() -> Self {
        let mut l = Self::default();
        for (kind, size, x, y) in [(Kind::Clock, Size::Medium, 24.0, 24.0), (Kind::Calendar, Size::Small, 24.0, 210.0)] {
            l.widgets.push(Instance { x, y, ..Instance::new(kind, Place::Desktop, size) });
        }
        for (kind, size) in [(Kind::Calendar, Size::Medium), (Kind::System, Size::Small), (Kind::Storage, Size::Small),
            (Kind::Music, Size::Medium), (Kind::Reminders, Size::Medium)] {
            l.widgets.push(Instance::new(kind, Place::Panel, size));
        }
        l
    }

    pub fn parse(text: &str) -> Self {
        let mut l = Self::default();
        for line in text.lines() {
            if l.widgets.len() >= MAX_WIDGETS {
                break;
            }
            let mut f = line.splitn(6, '\t');
            let (Some(kind), Some(place), Some(size), Some(x), Some(y)) = (f.next(), f.next(), f.next(), f.next(), f.next()) else {
                continue;
            };
            let Some(kind) = Kind::from_id(kind) else { continue };
            let place = match place {
                "desktop" => Place::Desktop,
                "panel" => Place::Panel,
                _ => continue,
            };
            let Some(size) = Size::from_id(size) else { continue };
            let size = if kind.sizes().contains(&size) { size } else { kind.sizes()[0] };
            let coord = |s: &str| s.parse::<f32>().ok().filter(|v| v.is_finite()).map(|v| v.clamp(0.0, 16384.0));
            let (Some(x), Some(y)) = (coord(x), coord(y)) else { continue };
            let config = f.next().unwrap_or("").chars().take(200).collect();
            l.widgets.push(Instance { kind, place, size, x, y, config });
        }
        l
    }

    pub fn save(&self) -> String {
        self.widgets
            .iter()
            .map(|w| {
                let place = if w.place == Place::Desktop { "desktop" } else { "panel" };
                let config: String = w.config.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
                format!("{}\t{}\t{}\t{:.0}\t{:.0}\t{}\n", w.kind.id(), place, w.size.id(), w.x, w.y, config)
            })
            .collect()
    }

    /// A free spot for a new desktop widget: columns from the left, top down,
    /// inside a work area of `w` by `h` logical pixels.
    pub fn free_spot(&self, size: Size, w: f32, h: f32) -> (f32, f32) {
        let (sw, sh) = size.dims();
        let step = CELL + GAP;
        let mut x = 24.0;
        while x + sw <= w {
            let mut y = 24.0;
            while y + sh <= h {
                let free = self.widgets.iter().filter(|i| i.place == Place::Desktop).all(|i| {
                    let (ix, iy, iw, ih) = i.rect();
                    x >= ix + iw || ix >= x + sw || y >= iy + ih || iy >= y + sh
                });
                if free {
                    return (x, y);
                }
                y += step;
            }
            x += step;
        }
        (24.0, 24.0)
    }

    /// Moves the desktop widgets that `keep` now covers to free spots: the one
    /// the person just sized or dropped stays where they put it.
    pub fn make_room(&mut self, keep: usize, w: f32, h: f32) {
        let Some(k) = self.widgets.get(keep).filter(|i| i.place == Place::Desktop).map(Instance::rect) else { return };
        let overlaps = |a: (f32, f32, f32, f32), b: (f32, f32, f32, f32)| {
            a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
        };
        for i in 0..self.widgets.len() {
            if i == keep || self.widgets[i].place != Place::Desktop || !overlaps(k, self.widgets[i].rect()) {
                continue;
            }
            // Out of the way first, so that it does not block its own search.
            self.widgets[i].place = Place::Panel;
            let (x, y) = self.free_spot(self.widgets[i].size, w, h);
            let moved = &mut self.widgets[i];
            (moved.place, moved.x, moved.y) = (Place::Desktop, x, y);
        }
    }

    /// Keeps a dragged widget wholly on the screen, on an 8 px grid.
    pub fn settle(x: f32, y: f32, size: Size, w: f32, h: f32) -> (f32, f32) {
        let (sw, sh) = size.dims();
        let snap = |v: f32| (v / 8.0).round() * 8.0;
        (snap(x).clamp(0.0, (w - sw).max(0.0)), snap(y).clamp(0.0, (h - sh).max(0.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layout_is_read_back_as_written() {
        let mut l = Layout::first();
        l.widgets[0].config = "Asia/Seoul,a\tb\n".into();
        let back = Layout::parse(&l.save());
        assert_eq!(back.widgets.len(), l.widgets.len());
        assert_eq!(back.widgets[0].config, "Asia/Seoul,ab");
        assert_eq!(back.widgets[1], l.widgets[1]);
    }

    #[test]
    fn damaged_lines_are_skipped_and_values_are_bounded() {
        let l = Layout::parse("junk\nclock\tdesktop\ts\tNaN\t0\t\nclock\tmoon\ts\t0\t0\nbattery\tdesktop\tl\t-9\t99999\n");
        assert_eq!(l.widgets.len(), 1);
        let w = &l.widgets[0];
        assert_eq!((w.kind, w.size, w.x, w.y), (Kind::Battery, Size::Small, 0.0, 16384.0));
        let many = "clock\tpanel\ts\t0\t0\t\n".repeat(200);
        assert_eq!(Layout::parse(&many).widgets.len(), MAX_WIDGETS);
    }

    #[test]
    fn new_widgets_do_not_cover_old_ones() {
        let l = Layout::first();
        let (x, y) = l.free_spot(Size::Small, 1920.0, 1000.0);
        for i in l.widgets.iter().filter(|i| i.place == Place::Desktop) {
            let (ix, iy, iw, ih) = i.rect();
            assert!(x >= ix + iw || ix >= x + CELL || y >= iy + ih || iy >= y + CELL);
        }
        let mut m = Layout::first();
        m.widgets[1].size = Size::Medium;
        (m.widgets[1].x, m.widgets[1].y) = (24.0, 100.0);
        m.make_room(1, 1920.0, 1000.0);
        let desk: Vec<_> = m.widgets.iter().filter(|i| i.place == Place::Desktop).map(Instance::rect).collect();
        assert_eq!(desk[1], (24.0, 100.0, 356.0, 170.0));
        assert!(desk[0].0 >= 380.0 || desk[0].1 >= 270.0 || desk[0].1 + desk[0].3 <= 100.0);
        assert_eq!(Layout::settle(-40.0, 995.0, Size::Small, 1920.0, 1000.0), (0.0, 830.0));
        assert_eq!(Size::nearest(360.0, 180.0, Kind::Clock.sizes()), Size::Medium);
        assert_eq!(Size::nearest(360.0, 360.0, Kind::Battery.sizes()), Size::Medium);
    }
}
