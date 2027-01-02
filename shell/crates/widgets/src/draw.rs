//! How each widget looks. Everything is laid out in logical pixels from the
//! widget's top left corner and drawn at the scale of the surface; the places
//! that react to a tap are returned in the surface's pixels.

use std::collections::BTreeMap;
use std::rc::Rc;

use macrust_ui::Ctx;
use macrust_ui::gfx::{self, rgba};
use macrust_ui::text::Weight;
use macrust_ui::tiny_skia::{Color, FilterQuality, FillRule, Mask, PathBuilder, Pixmap, PixmapPaint, Transform};

use crate::model::{Instance, Kind, Size};
use crate::provider::{Frame, Row};
use crate::store::Reminder;
use crate::time::{self, DateTime, WEEKDAYS};
use crate::weather;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Tick(usize),
    OpenNotes,
    OpenReminders,
    MediaPrevious,
    MediaPlay,
    MediaNext,
    OpenMusic,
    OpenPhoto,
    Launch(usize),
    Month(i32),
    WeatherOn,
    NextCity,
    Button(String),
    OpenSystem,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Hit {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: Action,
}

impl Hit {
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Drive {
    pub letter: char,
    pub free: u64,
    pub total: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Battery {
    /// None when the system reports no charge.
    pub percent: Option<u8>,
    pub charging: bool,
}

#[derive(Clone, PartialEq, Default, Debug)]
pub enum Weather {
    #[default]
    Off,
    Loading,
    Report(weather::Report),
    Failed(String),
}

/// What the widgets show, gathered by the program.
#[derive(Default)]
pub struct Data {
    pub now: DateTime,
    pub utc: DateTime,
    pub cpu: Option<u8>,
    pub cpu_history: Vec<u8>,
    /// Used and total bytes.
    pub memory: (u64, u64),
    pub drives: Vec<Drive>,
    /// None on a machine without a battery, or when the system cannot tell.
    pub battery: Option<Battery>,
    /// The music player's window title when it is open.
    pub music: Option<String>,
    pub photo: Option<Rc<Pixmap>>,
    pub notes: String,
    pub reminders: Vec<Reminder>,
    /// By city id.
    pub weather: BTreeMap<String, Weather>,
    pub weather_on: bool,
    pub launch: Vec<(String, Option<Rc<Pixmap>>)>,
    /// By provider id.
    pub frames: BTreeMap<String, Frame>,
    pub provider_names: BTreeMap<String, String>,
    /// Months away from today that a calendar shows.
    pub month: i32,
    /// Clocks move a second hand (the panel; desktop clocks redraw once a minute).
    pub sweep: bool,
}

pub(crate) struct Painter<'a> {
    pub(crate) ctx: &'a Ctx,
    pub(crate) pm: &'a mut Pixmap,
    pub(crate) s: f32,
    pub(crate) ox: f32,
    pub(crate) oy: f32,
    pub(crate) w: f32,
    pub(crate) h: f32,
    pub(crate) hits: Vec<Hit>,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Align {
    Left,
    Centre,
    Right,
}

impl Painter<'_> {
    pub(crate) fn label(&self) -> Color {
        self.ctx.theme.label()
    }
    pub(crate) fn dim(&self) -> Color {
        self.ctx.theme.secondary()
    }
    pub(crate) fn accent(&self) -> Color {
        self.ctx.theme.accent()
    }
    pub(crate) fn track(&self) -> Color {
        if self.ctx.theme.dark { rgba(255, 255, 255, 0.14) } else { rgba(0, 0, 0, 0.09) }
    }

    pub(crate) fn round(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, c: Color) {
        let s = self.s;
        if let Some(p) = gfx::surface(self.ox + x * s, self.oy + y * s, w * s, h * s, r * s) {
            gfx::fill(self.pm, &p, c);
        }
    }

    pub(crate) fn circle(&mut self, x: f32, y: f32, r: f32, c: Color) {
        let s = self.s;
        if let Some(p) = gfx::circle(self.ox + x * s, self.oy + y * s, r * s) {
            gfx::fill(self.pm, &p, c);
        }
    }

    /// A polyline through points in widget coordinates.
    pub(crate) fn lines(&mut self, points: &[(f32, f32)], width: f32, c: Color) {
        let s = self.s;
        let mut p = PathBuilder::new();
        for (i, &(x, y)) in points.iter().enumerate() {
            let (x, y) = (self.ox + x * s, self.oy + y * s);
            if i == 0 {
                p.move_to(x, y);
            } else {
                p.line_to(x, y);
            }
        }
        if let Some(path) = p.finish() {
            gfx::stroke_round(self.pm, &path, c, width * s);
        }
    }

    /// Text with its baseline at `y`, no wider than `max`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn text(&mut self, text: &str, x: f32, y: f32, max: f32, size: f32, weight: Weight, c: Color, align: Align) -> f32 {
        let s = self.s;
        let px = size * s;
        let text = self.ctx.text.ellipsize(text, px, weight, max * s);
        let width = self.ctx.text.measure(&text, px, weight);
        let left = match align {
            Align::Left => self.ox + x * s,
            Align::Centre => self.ox + x * s - width / 2.0,
            Align::Right => self.ox + x * s - width,
        };
        self.ctx.text.draw(self.pm, &text, left, self.oy + y * s, px, weight, c, None);
        width / s
    }

    fn hit(&mut self, x: f32, y: f32, w: f32, h: f32, action: Action) {
        let s = self.s;
        self.hits.push(Hit { x: self.ox + x * s, y: self.oy + y * s, w: w * s, h: h * s, action });
    }

    pub(crate) fn heading(&mut self, text: &str) {
        let (w, c) = (self.w, self.accent());
        self.text(text, 16.0, 28.0, w - 32.0, 13.0, Weight::Bold, c, Align::Left);
    }

    /// A small centred note where there is nothing to show.
    pub(crate) fn empty(&mut self, text: &str) {
        let (w, h, c) = (self.w, self.h, self.dim());
        self.text(text, w / 2.0, h / 2.0 + 16.0, w - 24.0, 13.0, Weight::Regular, c, Align::Centre);
    }

    fn bar(&mut self, x: f32, y: f32, w: f32, fraction: f32, c: Color) {
        let track = self.track();
        self.round(x, y, w, 6.0, 3.0, track);
        let f = fraction.clamp(0.0, 1.0);
        if f > 0.0 {
            self.round(x, y, (w * f).max(6.0), 6.0, 3.0, c);
        }
    }

    pub(crate) fn button(&mut self, x: f32, y: f32, w: f32, h: f32, text: &str, primary: bool, action: Action) {
        let (fill, ink) = if primary { (self.accent(), rgba(255, 255, 255, 1.0)) } else { (self.track(), self.label()) };
        self.round(x, y, w, h, h / 2.0, fill);
        self.text(text, x + w / 2.0, y + h / 2.0 + 4.5, w - 8.0, 13.0, Weight::Medium, ink, Align::Centre);
        self.hit(x, y, w, h, action);
    }
}

fn gigabytes(bytes: u64) -> String {
    let g = bytes as f64 / (1u64 << 30) as f64;
    if g >= 100.0 {
        format!("{g:.0} GB")
    } else if g >= 1.0 {
        format!("{g:.1} GB")
    } else {
        format!("{:.0} MB", bytes as f64 / (1u64 << 20) as f64)
    }
}

/// What the picture of `inst` depends on: it is drawn again when this changes.
pub fn signature(inst: &Instance, d: &Data) -> String {
    let minute = (d.now.minutes(), if d.sweep { d.now.second } else { 0 });
    let what = match inst.kind {
        Kind::Clock | Kind::WorldClock => format!("{minute:?}"),
        Kind::Calendar => format!("{}{:?}", d.month, (d.now.year, d.now.month, d.now.day)),
        Kind::System => format!("{:?}{:?}{:?}{:?}", d.cpu, d.cpu_history, (d.memory.0 >> 20, d.memory.1), d.drives),
        Kind::Storage => format!("{:?}", d.drives),
        Kind::Battery => format!("{:?}", d.battery),
        Kind::Music => format!("{:?}", d.music),
        Kind::Photos => format!("{:?}", d.photo.as_ref().map(Rc::as_ptr)),
        Kind::Notes => d.notes.clone(),
        // The minute, for one that falls due.
        Kind::Reminders => format!("{:?}{}", d.reminders, minute.0),
        Kind::Launch => format!("{:?}", d.launch.iter().map(|l| (&l.0, l.1.is_some())).collect::<Vec<_>>()),
        Kind::Weather => format!("{}{:?}", d.weather_on, d.weather.get(&inst.config).or_else(|| d.weather.get("seoul"))),
        Kind::External => format!("{:?}{:?}", d.frames.get(&inst.config), d.provider_names.get(&inst.config)),
    };
    format!("{inst:?}{what}")
}

/// The background of a widget: a rounded slab with a soft edge.
pub fn card(ctx: &Ctx, pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, s: f32) {
    let Some(path) = gfx::surface(x, y, w, h, 22.0 * s) else { return };
    let fill = if ctx.theme.dark { rgba(38, 39, 46, 0.93) } else { rgba(250, 250, 253, 0.93) };
    gfx::fill(pm, &path, fill);
    gfx::stroke(pm, &path, ctx.theme.panel_rim(), s);
}

/// Draws one widget with its top left corner at (x, y) of `pm`.
pub fn widget(ctx: &Ctx, pm: &mut Pixmap, x: f32, y: f32, s: f32, inst: &Instance, data: &Data) -> Vec<Hit> {
    let (w, h) = inst.size.dims();
    card(ctx, pm, x, y, w * s, h * s, s);
    let mut p = Painter { ctx, pm, s, ox: x, oy: y, w, h, hits: Vec::new() };
    match inst.kind {
        Kind::Clock => clock(&mut p, inst.size, data),
        Kind::WorldClock => world_clock(&mut p, inst, data),
        Kind::Calendar => calendar(&mut p, inst.size, data),
        Kind::System => system(&mut p, inst.size, data),
        Kind::Storage => storage(&mut p, inst.size, data),
        Kind::Battery => battery(&mut p, data),
        Kind::Music => music(&mut p, data),
        Kind::Photos => photos(&mut p, data),
        Kind::Notes => notes(&mut p, data),
        Kind::Reminders => reminders(&mut p, data),
        Kind::Launch => launch(&mut p, inst.size, data),
        Kind::Weather => weather_card(&mut p, inst, data),
        Kind::External => external(&mut p, inst, data),
    }
    p.hits
}

fn dial(p: &mut Painter, cx: f32, cy: f32, r: f32, t: DateTime, seconds: bool, night: bool) {
    let face = if night { rgba(30, 31, 36, 1.0) } else { rgba(255, 255, 255, 1.0) };
    let ink = if night { rgba(240, 240, 245, 1.0) } else { rgba(30, 30, 35, 1.0) };
    p.circle(cx, cy, r, face);
    let at = |turn: f32, len: f32| {
        let a = turn * std::f32::consts::TAU;
        (cx + a.sin() * len, cy - a.cos() * len)
    };
    for i in 0..12 {
        let t = i as f32 / 12.0;
        let width = if i % 3 == 0 { 2.0 } else { 1.0 };
        p.lines(&[at(t, r * 0.82), at(t, r * 0.92)], width, ink);
    }
    let minute = t.minute as f32 + t.second as f32 / 60.0;
    let hour = (t.hour % 12) as f32 + minute / 60.0;
    p.lines(&[(cx, cy), at(hour / 12.0, r * 0.5)], (r * 0.075).max(2.0), ink);
    p.lines(&[(cx, cy), at(minute / 60.0, r * 0.76)], (r * 0.05).max(1.5), ink);
    if seconds {
        let c = p.accent();
        p.lines(&[at(t.second as f32 / 60.0, -r * 0.18), at(t.second as f32 / 60.0, r * 0.84)], 1.5, c);
    }
    p.circle(cx, cy, (r * 0.06).max(2.0), ink);
}

fn date_line(t: DateTime) -> String {
    format!("{}월 {}일 ({})", t.month, t.day, WEEKDAYS[t.weekday() as usize])
}

fn clock(p: &mut Painter, size: Size, d: &Data) {
    let t = d.now;
    let (label, dim) = (p.label(), p.dim());
    let hm = format!("{:02}:{:02}", t.hour, t.minute);
    match size {
        Size::Small => dial(p, 85.0, 85.0, 68.0, t, d.sweep, p.ctx.theme.dark),
        Size::Medium => {
            dial(p, 85.0, 85.0, 68.0, t, d.sweep, p.ctx.theme.dark);
            p.text(&hm, 176.0, 88.0, 164.0, 52.0, Weight::Medium, label, Align::Left);
            p.text(&date_line(t), 178.0, 116.0, 160.0, 15.0, Weight::Medium, dim, Align::Left);
        }
        Size::Large => {
            dial(p, p.w / 2.0, 140.0, 118.0, t, d.sweep, p.ctx.theme.dark);
            let w = p.w;
            p.text(&hm, w / 2.0, 310.0, w - 40.0, 40.0, Weight::Medium, label, Align::Centre);
            p.text(&date_line(t), w / 2.0, 336.0, w - 40.0, 15.0, Weight::Medium, dim, Align::Centre);
        }
    }
}

pub const DEFAULT_CITIES: &str = "seoul,london,newyork,tokyo";

fn world_clock(p: &mut Painter, inst: &Instance, d: &Data) {
    let list = if inst.config.is_empty() { DEFAULT_CITIES } else { &inst.config };
    let cities: Vec<_> = list.split(',').filter_map(|id| time::find_city(id.trim())).collect();
    let (label, dim) = (p.label(), p.dim());
    if cities.is_empty() {
        return p.empty("도시가 없습니다");
    }
    let today = time::days_from_civil(d.now.year, d.now.month, d.now.day);
    let offset_note = |t: DateTime| match time::days_from_civil(t.year, t.month, t.day) - today {
        0 => "오늘",
        x if x > 0 => "내일",
        _ => "어제",
    };
    match inst.size {
        Size::Small | Size::Medium => {
            let n = if inst.size == Size::Small { 1 } else { 2 };
            for (i, c) in cities.iter().take(n).enumerate() {
                let t = c.local(d.utc);
                let cx = 85.0 + i as f32 * 186.0;
                dial(p, cx, 66.0, 48.0, t, false, !(6..18).contains(&t.hour));
                p.text(c.name, cx, 134.0, 150.0, 14.0, Weight::Bold, label, Align::Centre);
                let line = format!("{:02}:{:02} · {}", t.hour, t.minute, offset_note(t));
                p.text(&line, cx, 154.0, 150.0, 12.0, Weight::Regular, dim, Align::Centre);
            }
        }
        Size::Large => {
            p.heading("세계 시계");
            for (i, c) in cities.iter().take(6).enumerate() {
                let t = c.local(d.utc);
                let y = 44.0 + i as f32 * 50.0;
                dial(p, 36.0, y + 24.0, 19.0, t, false, !(6..18).contains(&t.hour));
                p.text(c.name, 66.0, y + 22.0, 150.0, 15.0, Weight::Bold, label, Align::Left);
                p.text(offset_note(t), 66.0, y + 40.0, 150.0, 12.0, Weight::Regular, dim, Align::Left);
                p.text(&format!("{:02}:{:02}", t.hour, t.minute), p.w - 18.0, y + 33.0, 110.0, 26.0, Weight::Regular, label, Align::Right);
            }
        }
    }
}

/// The month `offset` months from (year, month).
pub fn shift_month(year: i32, month: u32, offset: i32) -> (i32, u32) {
    let total = year * 12 + month as i32 - 1 + offset;
    (total.div_euclid(12), total.rem_euclid(12) as u32 + 1)
}

fn month_grid(p: &mut Painter, x: f32, y: f32, cell_w: f32, cell_h: f32, size: f32, year: i32, month: u32, today: u32) {
    let (label, dim, accent) = (p.label(), p.dim(), p.accent());
    let red = rgba(229, 72, 77, 1.0);
    for (i, name) in WEEKDAYS.iter().enumerate() {
        let c = if i == 0 { red } else { dim };
        p.text(name, x + cell_w * (i as f32 + 0.5), y, cell_w, size - 1.0, Weight::Medium, c, Align::Centre);
    }
    let first = time::weekday(year, month, 1);
    for day in 1..=time::days_in_month(year, month) {
        let at = first + day - 1;
        let (col, row) = (at % 7, at / 7);
        let (cx, base) = (x + cell_w * (col as f32 + 0.5), y + cell_h * (row as f32 + 1.0));
        let mut ink = if col == 0 { red } else { label };
        if day == today {
            p.circle(cx, base - size * 0.36, size * 0.9, accent);
            ink = rgba(255, 255, 255, 1.0);
        }
        p.text(&day.to_string(), cx, base, cell_w, size, Weight::Medium, ink, Align::Centre);
    }
}

fn calendar(p: &mut Painter, size: Size, d: &Data) {
    let t = d.now;
    let (label, dim, accent) = (p.label(), p.dim(), p.accent());
    match size {
        Size::Small => {
            p.text(&format!("{}요일", WEEKDAYS[t.weekday() as usize]), 85.0, 44.0, 150.0, 16.0, Weight::Bold, accent, Align::Centre);
            p.text(&t.day.to_string(), 85.0, 118.0, 150.0, 72.0, Weight::Regular, label, Align::Centre);
            p.text(&format!("{}년 {}월", t.year, t.month), 85.0, 148.0, 150.0, 13.0, Weight::Regular, dim, Align::Centre);
        }
        Size::Medium => {
            p.text(&format!("{}월", t.month), 20.0, 38.0, 90.0, 16.0, Weight::Bold, accent, Align::Left);
            p.text(&t.day.to_string(), 20.0, 104.0, 100.0, 60.0, Weight::Regular, label, Align::Left);
            p.text(&format!("{}요일", WEEKDAYS[t.weekday() as usize]), 20.0, 130.0, 90.0, 13.0, Weight::Medium, dim, Align::Left);
            month_grid(p, 120.0, 28.0, 33.0, 22.0, 11.0, t.year, t.month, t.day);
        }
        Size::Large => {
            let (year, month) = shift_month(t.year, t.month, d.month);
            p.text(&format!("{year}년 {month}월"), 20.0, 38.0, 220.0, 20.0, Weight::Bold, label, Align::Left);
            let w = p.w;
            p.button(w - 84.0, 18.0, 30.0, 30.0, "‹", false, Action::Month(-1));
            p.button(w - 46.0, 18.0, 30.0, 30.0, "›", false, Action::Month(1));
            let today = if d.month == 0 { t.day } else { 0 };
            month_grid(p, 14.0, 80.0, 48.8, 43.0, 15.0, year, month, today);
        }
    }
}

fn system(p: &mut Painter, size: Size, d: &Data) {
    let (label, dim, accent) = (p.label(), p.dim(), p.accent());
    let green = rgba(52, 199, 89, 1.0);
    p.heading("시스템");
    let (used, total) = d.memory;
    let mem = if total > 0 { used as f32 / total as f32 } else { 0.0 };
    let cpu = d.cpu.map_or("—".to_string(), |c| format!("{c}%"));
    let width = if size == Size::Small { p.w - 32.0 } else { 150.0 };
    for (i, (name, value, f, c)) in [("CPU", cpu, d.cpu.unwrap_or(0) as f32 / 100.0, accent),
        ("메모리", format!("{:.0}%", mem * 100.0), mem, green)].into_iter().enumerate()
    {
        let y = 58.0 + i as f32 * 48.0;
        p.text(name, 16.0, y, 80.0, 13.0, Weight::Medium, dim, Align::Left);
        p.text(&value, 16.0 + width, y, 70.0, 17.0, Weight::Bold, label, Align::Right);
        p.bar(16.0, y + 9.0, width, f, c);
    }
    if total > 0 && size == Size::Small {
        p.text(&format!("{} / {}", gigabytes(used), gigabytes(total)), 16.0, 154.0, width, 12.0, Weight::Regular, dim, Align::Left);
    }
    if size != Size::Small {
        let (x, y, w, h) = (188.0, 42.0, p.w - 204.0, 104.0);
        let track = p.track();
        p.round(x, y, w, h, 10.0, track);
        let n = d.cpu_history.len().min(40);
        if n > 1 {
            let points: Vec<(f32, f32)> = d.cpu_history[d.cpu_history.len() - n..].iter().enumerate()
                .map(|(i, &v)| (x + 4.0 + (w - 8.0) * i as f32 / 39.0, y + h - 4.0 - (h - 8.0) * v.min(100) as f32 / 100.0))
                .collect();
            p.lines(&points, 2.0, accent);
        }
        if total > 0 {
            p.text(&format!("{} / {}", gigabytes(used), gigabytes(total)), 16.0, 154.0, 160.0, 12.0, Weight::Regular, dim, Align::Left);
        }
    }
    if size == Size::Large {
        let w = p.w;
        p.text("저장 공간", 16.0, 196.0, 120.0, 13.0, Weight::Bold, accent, Align::Left);
        drive_rows(p, d, 212.0, 3);
        p.button(16.0, 314.0, w - 32.0, 28.0, "작업 관리자 열기", false, Action::OpenSystem);
    }
}

fn drive_rows(p: &mut Painter, d: &Data, top: f32, n: usize) {
    let (label, dim, accent) = (p.label(), p.dim(), p.accent());
    let w = p.w - 32.0;
    for (i, drive) in d.drives.iter().take(n).enumerate() {
        let y = top + i as f32 * 34.0 + 12.0;
        let f = if drive.total > 0 { 1.0 - drive.free as f32 / drive.total as f32 } else { 0.0 };
        p.text(&format!("{}:", drive.letter), 16.0, y, 30.0, 13.0, Weight::Bold, label, Align::Left);
        let free = format!("{} 남음", gigabytes(drive.free));
        p.text(&free, 16.0 + w, y, w - 34.0, 12.0, Weight::Regular, dim, Align::Right);
        let c = if f > 0.9 { rgba(229, 72, 77, 1.0) } else { accent };
        p.bar(16.0, y + 7.0, w, f, c);
    }
}

fn storage(p: &mut Painter, size: Size, d: &Data) {
    p.heading("저장 공간");
    if d.drives.is_empty() {
        return p.empty("드라이브 정보 없음");
    }
    let n = match size {
        Size::Small | Size::Medium => 3,
        Size::Large => 8,
    };
    drive_rows(p, d, 40.0, n);
}

fn battery(p: &mut Painter, d: &Data) {
    let (label, dim) = (p.label(), p.dim());
    p.heading("배터리");
    let Some(Battery { percent: Some(percent), charging }) = d.battery else {
        return p.empty("배터리 정보 없음");
    };
    let cx = p.w / 2.0;
    let colour = if percent <= 20 && !charging { rgba(229, 72, 77, 1.0) } else { rgba(52, 199, 89, 1.0) };
    p.text(&format!("{percent}%"), cx, 96.0, p.w - 24.0, 40.0, Weight::Medium, label, Align::Centre);
    p.bar(24.0, 112.0, p.w - 48.0, percent as f32 / 100.0, colour);
    p.text(if charging { "충전 중" } else { "배터리 사용 중" }, cx, 146.0, p.w - 24.0, 13.0, Weight::Regular, dim, Align::Centre);
}

fn music(p: &mut Painter, d: &Data) {
    let (label, dim) = (p.label(), p.dim());
    p.heading("음악");
    let (w, h) = (p.w, p.h);
    let Some(title) = &d.music else {
        p.text("음악 앱이 닫혀 있습니다", w / 2.0, h / 2.0, w - 24.0, 13.0, Weight::Regular, dim, Align::Centre);
        p.button(w / 2.0 - 50.0, h / 2.0 + 16.0, 100.0, 30.0, "음악 열기", true, Action::OpenMusic);
        return;
    };
    let track = title.strip_suffix(" - 음악").unwrap_or(if title == "음악" { "곡을 고르세요" } else { title });
    p.text(track, w / 2.0, 62.0, w - 28.0, 16.0, Weight::Bold, label, Align::Centre);
    p.hit(14.0, 40.0, w - 28.0, 32.0, Action::OpenMusic);
    let (cx, cy) = (w / 2.0, (h - 52.0).max(108.0));
    let gap = if w > 200.0 { 70.0 } else { 50.0 };
    let track_bg = p.track();
    for (x, action) in [(cx - gap, Action::MediaPrevious), (cx, Action::MediaPlay), (cx + gap, Action::MediaNext)] {
        p.circle(x, cy, 22.0, track_bg);
        match action {
            // The app does not report whether it is playing: one button does both.
            Action::MediaPlay => {
                p.lines(&[(x - 9.0, cy - 8.0), (x - 9.0, cy + 8.0), (x + 1.0, cy), (x - 9.0, cy - 8.0)], 2.5, label);
                p.lines(&[(x + 6.0, cy - 8.0), (x + 6.0, cy + 8.0)], 2.5, label);
                p.lines(&[(x + 11.0, cy - 8.0), (x + 11.0, cy + 8.0)], 2.5, label);
            }
            Action::MediaPrevious => {
                p.lines(&[(x + 7.0, cy - 7.0), (x - 3.0, cy), (x + 7.0, cy + 7.0), (x + 7.0, cy - 7.0)], 2.5, label);
                p.lines(&[(x - 8.0, cy - 7.0), (x - 8.0, cy + 7.0)], 2.5, label);
            }
            _ => {
                p.lines(&[(x - 7.0, cy - 7.0), (x + 3.0, cy), (x - 7.0, cy + 7.0), (x - 7.0, cy - 7.0)], 2.5, label);
                p.lines(&[(x + 8.0, cy - 7.0), (x + 8.0, cy + 7.0)], 2.5, label);
            }
        }
        p.hit(x - 24.0, cy - 24.0, 48.0, 48.0, action);
    }
}

fn photos(p: &mut Painter, d: &Data) {
    let Some(img) = &d.photo else {
        p.heading("사진");
        return p.empty("사진 폴더가 비어 있습니다");
    };
    let (s, ox, oy, w, h) = (p.s, p.ox, p.oy, p.w * p.s, p.h * p.s);
    // Cover the card, clipped to its rounded corners.
    let k = (w / img.width() as f32).max(h / img.height() as f32);
    let dx = ox + (w - img.width() as f32 * k) / 2.0;
    let dy = oy + (h - img.height() as f32 * k) / 2.0;
    if let Some(path) = gfx::surface(ox, oy, w, h, 22.0 * s)
        && let Some(mut mask) = Mask::new(p.pm.width(), p.pm.height())
    {
        mask.fill_path(&path, FillRule::Winding, true, Transform::identity());
        let paint = PixmapPaint { quality: FilterQuality::Bilinear, ..Default::default() };
        p.pm.draw_pixmap(0, 0, img.as_ref().as_ref(), &paint, Transform::from_row(k, 0.0, 0.0, k, dx, dy), Some(&mask));
    }
    let (pw, ph) = (p.w, p.h);
    p.hit(0.0, 0.0, pw, ph, Action::OpenPhoto);
}

fn notes(p: &mut Painter, d: &Data) {
    let (label, dim) = (p.label(), p.dim());
    p.heading("메모");
    let (w, h) = (p.w, p.h);
    p.hit(0.0, 0.0, w, h, Action::OpenNotes);
    let text = d.notes.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        p.text("눌러서 메모 쓰기", w / 2.0, h / 2.0 + 16.0, w - 24.0, 13.0, Weight::Regular, dim, Align::Centre);
        return;
    }
    let rows = ((h - 50.0) / 20.0) as usize;
    let lines = p.ctx.text.wrap(text, 13.0 * p.s, Weight::Regular, (w - 32.0) * p.s, rows);
    for (i, line) in lines.iter().enumerate() {
        p.text(line, 16.0, 52.0 + i as f32 * 20.0, w - 32.0, 13.0, Weight::Regular, label, Align::Left);
    }
}

fn reminders(p: &mut Painter, d: &Data) {
    let (label, dim, accent) = (p.label(), p.dim(), p.accent());
    let red = rgba(229, 72, 77, 1.0);
    p.heading("할 일");
    let (w, h) = (p.w, p.h);
    p.button(w - 40.0, 10.0, 28.0, 26.0, "+", false, Action::OpenReminders);
    let list = crate::store::in_order(d.reminders.clone());
    if list.is_empty() {
        return p.empty("할 일이 없습니다");
    }
    let rows = ((h - 40.0) / 30.0) as usize;
    let now = d.now.minutes();
    for (i, r) in list.iter().take(rows).enumerate() {
        let y = 44.0 + i as f32 * 30.0;
        p.circle(24.0, y + 10.0, 8.0, accent);
        if r.done {
            p.lines(&[(20.0, y + 10.0), (23.0, y + 13.0), (28.0, y + 7.0)], 1.8, rgba(255, 255, 255, 1.0));
        } else {
            let hole = if p.ctx.theme.dark { rgba(38, 39, 46, 1.0) } else { rgba(250, 250, 253, 1.0) };
            p.circle(24.0, y + 10.0, 6.4, hole);
        }
        let late = !r.done && r.due.is_some_and(|due| due.minutes() <= now);
        let ink = if r.done { dim } else if late { red } else { label };
        let due = r.due.map(|t| format!("{}/{} {:02}:{:02}", t.month, t.day, t.hour, t.minute));
        let room = if due.is_some() && w > 200.0 { w - 130.0 } else { w - 52.0 };
        p.text(&r.text, 40.0, y + 15.0, room, 13.0, Weight::Medium, ink, Align::Left);
        if let Some(due) = due.filter(|_| w > 200.0) {
            p.text(&due, w - 14.0, y + 15.0, 80.0, 11.0, Weight::Regular, if late { red } else { dim }, Align::Right);
        }
        p.hit(10.0, y - 4.0, w - 20.0, 30.0, Action::Tick(r.line));
    }
}

fn launch(p: &mut Painter, size: Size, d: &Data) {
    let label = p.label();
    let (cols, rows, cell_w, cell_h) = match size {
        Size::Small => (2usize, 2usize, 77.0, 77.0),
        Size::Medium => (4, 2, 87.0, 77.0),
        Size::Large => (4, 4, 87.0, 87.0),
    };
    if d.launch.is_empty() {
        return p.empty("앱이 없습니다");
    }
    for (i, (name, icon)) in d.launch.iter().take(cols * rows).enumerate() {
        let (x, y) = (8.0 + (i % cols) as f32 * cell_w, 8.0 + (i / cols) as f32 * cell_h);
        let side = 44.0;
        let (ix, iy) = (x + (cell_w - side) / 2.0, y + 6.0);
        match icon {
            Some(img) => {
                let k = side * p.s / img.width() as f32;
                let paint = PixmapPaint { quality: FilterQuality::Bilinear, ..Default::default() };
                let t = Transform::from_row(k, 0.0, 0.0, k, p.ox + ix * p.s, p.oy + iy * p.s);
                p.pm.draw_pixmap(0, 0, img.as_ref().as_ref(), &paint, t, None);
            }
            None => {
                let accent = p.accent();
                p.round(ix, iy, side, side, 12.0, accent);
                let first: String = name.chars().take(1).collect();
                p.text(&first, ix + side / 2.0, iy + 29.0, side, 20.0, Weight::Bold, rgba(255, 255, 255, 1.0), Align::Centre);
            }
        }
        p.text(name, x + cell_w / 2.0, y + 66.0, cell_w - 4.0, 11.0, Weight::Regular, label, Align::Centre);
        p.hit(x, y, cell_w, cell_h, Action::Launch(i));
    }
}

/// A small sun, cloud, rain or snow sign.
fn weather_sign(p: &mut Painter, cx: f32, cy: f32, r: f32, code: u32) {
    let sun = rgba(255, 184, 0, 1.0);
    let cloud = if p.ctx.theme.dark { rgba(190, 195, 210, 1.0) } else { rgba(150, 160, 180, 1.0) };
    let drop = rgba(48, 140, 255, 1.0);
    if code <= 2 {
        p.circle(cx, cy, r * 0.55, sun);
        for i in 0..8 {
            let a = i as f32 * std::f32::consts::FRAC_PI_4;
            p.lines(&[(cx + a.cos() * r * 0.75, cy + a.sin() * r * 0.75), (cx + a.cos() * r, cy + a.sin() * r)], 2.0, sun);
        }
        if code == 0 {
            return;
        }
    }
    let k = if code <= 2 { 0.6 } else { 1.0 };
    let (cx, cy) = if code <= 2 { (cx + r * 0.3, cy + r * 0.3) } else { (cx, cy - r * 0.1) };
    p.circle(cx - r * 0.45 * k, cy + r * 0.15 * k, r * 0.4 * k, cloud);
    p.circle(cx + r * 0.05 * k, cy - r * 0.1 * k, r * 0.55 * k, cloud);
    p.circle(cx + r * 0.5 * k, cy + r * 0.2 * k, r * 0.35 * k, cloud);
    p.round(cx - r * 0.85 * k, cy + r * 0.15 * k, r * 1.7 * k, r * 0.4 * k, r * 0.2 * k, cloud);
    for i in 0..3 {
        let x = cx - r * 0.45 + i as f32 * r * 0.45;
        match code {
            51..=67 | 80..=82 | 95..=99 => p.lines(&[(x, cy + r * 0.75), (x - r * 0.12, cy + r * 1.05)], 2.0, drop),
            71..=77 | 85 | 86 => p.circle(x, cy + r * 0.9, r * 0.09, drop),
            _ => {}
        }
    }
}

fn weather_card(p: &mut Painter, inst: &Instance, d: &Data) {
    let (label, dim) = (p.label(), p.dim());
    let city = time::find_city(&inst.config).unwrap_or(&time::CITIES[0]);
    let (w, h) = (p.w, p.h);
    if !d.weather_on {
        p.heading("날씨");
        let mid = h / 2.0;
        p.text("켜면 선택한 도시의 좌표를", w / 2.0, mid - 16.0, w - 16.0, 12.0, Weight::Regular, dim, Align::Centre);
        p.text("Open-Meteo.com에 보냅니다", w / 2.0, mid + 2.0, w - 16.0, 12.0, Weight::Regular, dim, Align::Centre);
        p.button(w / 2.0 - 45.0, mid + 18.0, 90.0, 30.0, "날씨 켜기", true, Action::WeatherOn);
        return;
    }
    let name = p.text(city.name, 16.0, 28.0, w - 32.0, 14.0, Weight::Bold, label, Align::Left);
    p.hit(10.0, 8.0, name + 20.0, 30.0, Action::NextCity);
    let report = match d.weather.get(city.id) {
        Some(Weather::Report(r)) => r,
        Some(Weather::Failed(why)) => return p.empty(why),
        _ => return p.empty("불러오는 중…"),
    };
    p.text(&format!("{:.0}°", report.now), 16.0, 82.0, 100.0, 44.0, Weight::Regular, label, Align::Left);
    weather_sign(p, 130.0, 52.0, 20.0, report.code);
    p.text(weather::describe(report.code), 16.0, 110.0, 140.0, 13.0, Weight::Medium, label, Align::Left);
    if let Some(today) = report.days.first() {
        let range = format!("최고 {:.0}° 최저 {:.0}°", today.high, today.low);
        p.text(&range, 16.0, 130.0, 140.0, 12.0, Weight::Regular, dim, Align::Left);
    }
    let weekday = |date: &str| {
        let mut v = date.split('-').map(|x| x.parse::<u32>().unwrap_or(1));
        let (y, m, dd) = (v.next().unwrap_or(2000), v.next().unwrap_or(1).clamp(1, 12), v.next().unwrap_or(1));
        WEEKDAYS[time::weekday(y as i32, m, dd) as usize]
    };
    if inst.size == Size::Medium {
        for (i, day) in report.days.iter().skip(1).take(3).enumerate() {
            let x = 196.0 + i as f32 * 56.0;
            p.text(weekday(&day.date), x, 50.0, 50.0, 12.0, Weight::Medium, dim, Align::Centre);
            weather_sign(p, x, 82.0, 14.0, day.code);
            p.text(&format!("{:.0}°", day.high), x, 124.0, 50.0, 13.0, Weight::Bold, label, Align::Centre);
            p.text(&format!("{:.0}°", day.low), x, 142.0, 50.0, 12.0, Weight::Regular, dim, Align::Centre);
        }
    } else if inst.size == Size::Large {
        for (i, day) in report.days.iter().enumerate() {
            let y = 176.0 + i as f32 * 36.0;
            p.text(weekday(&day.date), 20.0, y, 40.0, 14.0, Weight::Medium, label, Align::Left);
            weather_sign(p, 80.0, y - 6.0, 12.0, day.code);
            p.text(weather::describe(day.code), 110.0, y, 110.0, 13.0, Weight::Regular, dim, Align::Left);
            p.text(&format!("{:.0}° / {:.0}°", day.high, day.low), w - 20.0, y, 110.0, 14.0, Weight::Medium, label, Align::Right);
        }
    }
    let foot = if inst.size == Size::Small { "Open-Meteo.com" } else { weather::ATTRIBUTION };
    p.text(foot, 16.0, h - 12.0, w - 32.0, 9.5, Weight::Regular, dim, Align::Left);
}

fn external(p: &mut Painter, inst: &Instance, d: &Data) {
    let (label, dim) = (p.label(), p.dim());
    let (w, h) = (p.w, p.h);
    let Some(frame) = d.frames.get(&inst.config) else {
        let name = d.provider_names.get(&inst.config);
        p.heading(name.map_or("위젯", String::as_str));
        return p.empty(if name.is_some() { "불러오는 중…" } else { "이 위젯의 프로그램이 없습니다" });
    };
    let title = if frame.title.is_empty() { d.provider_names.get(&inst.config).cloned().unwrap_or_default() } else { frame.title.clone() };
    p.heading(&title);
    let mut y = 40.0;
    for row in &frame.rows {
        let need = match row {
            Row::Big(_) => 42.0,
            Row::Line(_) => 20.0,
            Row::Bar(..) => 28.0,
            Row::Button(..) => 34.0,
        };
        if y + need > h - 6.0 {
            break;
        }
        match row {
            Row::Big(t) => {
                p.text(t, 16.0, y + 34.0, w - 32.0, 32.0, Weight::Medium, label, Align::Left);
            }
            Row::Line(t) => {
                p.text(t, 16.0, y + 14.0, w - 32.0, 13.0, Weight::Regular, label, Align::Left);
            }
            Row::Bar(v, t) => {
                p.text(t, 16.0, y + 12.0, w - 32.0, 12.0, Weight::Regular, dim, Align::Left);
                let accent = p.accent();
                p.bar(16.0, y + 17.0, w - 32.0, *v as f32 / 100.0, accent);
            }
            Row::Button(id, t) => p.button(16.0, y + 3.0, (w - 32.0).min(140.0), 28.0, t, false, Action::Button(id.clone())),
        }
        y += need;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BUILTIN, Place};

    #[test]
    fn every_widget_draws_in_every_size_and_stays_inside_its_hits() {
        let ctx = Ctx::new(shz_overlay::fonts(), macrust_ui::theme::Theme { dark: false }, &macrust_ui::strings::Strings::KO);
        let mut data = crate::sample::data();
        for weather_on in [true, false] {
            data.weather_on = weather_on;
            for kind in BUILTIN.iter().copied().chain([Kind::External]) {
                for &size in kind.sizes() {
                    let (w, h) = size.dims();
                    let mut inst = Instance::new(kind, Place::Desktop, size);
                    if kind == Kind::External {
                        inst.config = "sample.uptime".into();
                    }
                    let mut pm = Pixmap::new(w as u32 * 2, h as u32 * 2).unwrap();
                    for hit in widget(&ctx, &mut pm, 0.0, 0.0, 2.0, &inst, &data) {
                        assert!(hit.x >= 0.0 && hit.y >= 0.0, "{kind:?} {size:?} {hit:?}");
                        assert!(hit.x + hit.w <= w * 2.0 + 1.0 && hit.y + hit.h <= h * 2.0 + 1.0, "{kind:?} {size:?} {hit:?}");
                    }
                    assert!(pm.pixel(w as u32, h as u32).is_some_and(|p| p.alpha() > 0));
                }
            }
        }
    }

    #[test]
    fn months_wrap_over_years() {
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2027, 1, -1), (2026, 12));
        assert_eq!(shift_month(2027, 1, -25), (2024, 12));
    }
}
