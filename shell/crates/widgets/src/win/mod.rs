//! The Windows side of SHZWIDGT.EXE. One thread: a hidden controller window
//! for broadcasts (the shell holds Win+W and sends one) and the timer, one
//! layered window per desktop widget, the panel and a toast for reminders that
//! fall due.

mod http;
mod providers;
mod system;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use macrust_ui::strings::Strings;
use macrust_ui::theme::Theme;
use macrust_ui::{Ctx, WinRect};
use shz_overlay::surface::Surface;
use shz_overlay::{settings, win as sys};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Input::KeyboardAndMouse::{ReleaseCapture, SetCapture, VK_ESCAPE};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW,
    GetSystemMetrics, HWND_BROADCAST, IsIconic, MA_NOACTIVATE, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage,
    SM_CONVERTIBLESLATEMODE, SM_CXSCREEN, SM_CYSCREEN, SW_RESTORE, SetForegroundWindow, SetTimer, ShowWindow, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_ACTIVATE, WM_APPCOMMAND, WM_DESTROY, WM_DISPLAYCHANGE,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEACTIVATE, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_RBUTTONUP, WM_TIMER,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{HSTRING, PCWSTR, w};

use crate::draw::{self, Action, Data, Hit, Weather};
use crate::model::{Instance, Kind, Layout, Place, Size};
use crate::panel::{self, PanelAction, View};
use crate::provider::{Frame, Manifest, Row};
use crate::store;
use crate::time;
use crate::weather;

const CONTROLLER_CLASS: PCWSTR = w!("ShzWidgetsController");
const DESK_CLASS: PCWSTR = w!("ShzWidget");
const PANEL_CLASS: PCWSTR = w!("ShzWidgetPanel");
const TOAST_CLASS: PCWSTR = w!("ShzWidgetToast");
const TIMER: usize = 1;
const TICK_MS: u32 = 250;
const WEATHER_EVERY: Duration = Duration::from_secs(30 * 60);
const WEATHER_RETRY: Duration = Duration::from_secs(5 * 60);
const PHOTO_EVERY: u64 = 30 * 4;
/// Pixels a press may wander and still be a tap.
const SLOP: i32 = 6;

fn log(msg: impl AsRef<str>) {
    sys::log("SHZ-WIDGETS", msg);
}

struct Messages {
    panel: u32,
    settings_changed: u32,
    tablet: u32,
}

struct Desk {
    surface: Surface,
    /// Index into the layout.
    index: usize,
    signature: String,
    hits: Vec<Hit>,
}

struct Drag {
    hwnd: HWND,
    index: usize,
    start: POINT,
    rect: WinRect,
    moved: bool,
    resizing: bool,
}

struct Running {
    process: Option<providers::Provider>,
    failures: u32,
    retry_at: Instant,
}

/// What the message handler wants done once the state is free again (a menu
/// runs its own message loop).
enum After {
    Nothing,
    Menu(usize),
}

struct App {
    controller: HWND,
    msgs: Messages,
    ctx: Ctx,
    screen: (i32, i32),
    work: RECT,
    tablet: bool,
    layout: Layout,
    data: Data,
    desks: Vec<Desk>,
    panel: Surface,
    panel_open: bool,
    panel_closed_at: Instant,
    view: View,
    scroll: f32,
    panel_hits: Vec<panel::PanelHit>,
    panel_signature: String,
    drag: Option<Drag>,
    cpu: system::Cpu,
    manifests: Vec<Manifest>,
    providers: BTreeMap<String, Running>,
    weather_send: Sender<(String, Result<weather::Report, String>)>,
    weather_receive: Receiver<(String, Result<weather::Report, String>)>,
    weather_next: BTreeMap<String, Instant>,
    photo_files: Vec<PathBuf>,
    photo_at: usize,
    photo_path: Option<PathBuf>,
    programs: Vec<system::Program>,
    launch_choice: Option<String>,
    toast: Surface,
    toast_ticks: u32,
    notified: HashSet<String>,
    ticks: u64,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|c| c.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

fn screen_size() -> (i32, i32) {
    // SAFETY: plain queries.
    unsafe { (GetSystemMetrics(SM_CXSCREEN).max(640), GetSystemMetrics(SM_CYSCREEN).max(480)) }
}

fn tablet_mode() -> bool {
    // SAFETY: a plain query.
    unsafe { GetSystemMetrics(SM_CONVERTIBLESLATEMODE) == 0 }
}

fn layout_path() -> PathBuf {
    settings::data_dir().join("widgets.txt")
}

fn notes_path() -> PathBuf {
    settings::data_dir().join("notes.txt")
}

fn reminders_path() -> PathBuf {
    settings::data_dir().join("reminders.txt")
}

impl App {
    fn new(controller: HWND) -> Self {
        let screen = screen_size();
        let path = layout_path();
        let layout = if path.exists() { Layout::parse(&system::read(&path)) } else { Layout::first() };
        let (weather_send, weather_receive) = channel();
        let mut app = Self {
            controller,
            msgs: Messages {
                panel: sys::registered(sys::WM_WIDGETS_PANEL),
                settings_changed: sys::registered(sys::WM_SETTINGS_CHANGED),
                tablet: sys::registered(sys::WM_TABLET_TOGGLE),
            },
            ctx: Ctx::new(shz_overlay::fonts(), Theme { dark: false }, &Strings::KO),
            screen,
            work: system::work_area(screen),
            tablet: tablet_mode(),
            layout,
            data: Data::default(),
            desks: Vec::new(),
            panel: Surface::new(PANEL_CLASS, "ShizukuOS Widgets", Default::default(), true),
            panel_open: false,
            panel_closed_at: Instant::now(),
            view: View::default(),
            scroll: 0.0,
            panel_hits: Vec::new(),
            panel_signature: String::new(),
            drag: None,
            cpu: system::Cpu::default(),
            manifests: system::manifests(),
            providers: BTreeMap::new(),
            weather_send,
            weather_receive,
            weather_next: BTreeMap::new(),
            photo_files: Vec::new(),
            photo_at: 0,
            photo_path: None,
            programs: Vec::new(),
            launch_choice: None,
            toast: Surface::new(TOAST_CLASS, "ShizukuOS Reminder", WS_EX_NOACTIVATE, true),
            toast_ticks: 0,
            notified: HashSet::new(),
            ticks: 0,
        };
        app.data.provider_names = app.manifests.iter().map(|m| (m.id.clone(), m.name.clone())).collect();
        app.load_settings();
        app.gather();
        app.rebuild();
        app
    }

    fn load_settings(&mut self) {
        let s = settings::load();
        self.ctx.theme.dark = s.get("appearance").is_some_and(|v| v == "dark");
        self.data.weather_on = s.get("widgets.weather").is_some_and(|v| v == "on");
        if !self.data.weather_on {
            self.data.weather.clear();
            self.weather_next.clear();
        }
        let choice = s.get("widgets.launch").cloned();
        if self.programs.is_empty() || choice != self.launch_choice {
            self.launch_choice = choice;
            self.programs = system::programs(self.launch_choice.as_ref());
            self.data.launch = self.programs.iter().map(|p| (p.name.to_string(), p.icon.clone())).collect();
        }
        for d in &mut self.desks {
            d.signature.clear();
        }
        self.panel_signature.clear();
    }

    fn scale(&self) -> f32 {
        let base = (self.screen.1 as f32 / 1080.0).clamp(1.0, 2.0);
        if self.tablet { base * 1.2 } else { base }
    }

    /// The work area in logical pixels.
    fn room(&self) -> (f32, f32) {
        let s = self.scale();
        ((self.work.right - self.work.left) as f32 / s, (self.work.bottom - self.work.top) as f32 / s)
    }

    fn desk_rect(&self, i: &Instance) -> WinRect {
        let s = self.scale();
        let (w, h) = i.size.dims();
        let (rw, rh) = self.room();
        // A layout from a larger screen stays reachable.
        let x = i.x.min((rw - w).max(0.0));
        let y = i.y.min((rh - h).max(0.0));
        WinRect { x: self.work.left + (x * s) as i32, y: self.work.top + (y * s) as i32, w: (w * s).ceil() as i32, h: (h * s).ceil() as i32 }
    }

    fn save(&self) {
        if let Err(e) = settings::write_whole(&layout_path(), &self.layout.save()) {
            log(format!("the layout was not saved: {e}"));
        }
    }

    /// The windows of the desktop widgets, after the layout changed.
    fn rebuild(&mut self) {
        let wanted: Vec<usize> =
            self.layout.widgets.iter().enumerate().filter(|(_, w)| w.place == Place::Desktop).map(|(i, _)| i).collect();
        self.desks.truncate(wanted.len());
        while self.desks.len() < wanted.len() {
            let surface = Surface::new(DESK_CLASS, "ShizukuOS Widget", WS_EX_NOACTIVATE, false);
            self.desks.push(Desk { surface, index: 0, signature: String::new(), hits: Vec::new() });
        }
        for (d, index) in self.desks.iter_mut().zip(wanted) {
            d.index = index;
            d.signature.clear();
        }
        self.panel_signature.clear();
        self.start_providers();
    }

    fn changed(&mut self) {
        self.save();
        self.rebuild();
        self.refresh();
    }

    /// Draws what changed.
    fn refresh(&mut self) {
        let s = self.scale();
        self.data.sweep = false;
        let dragged = self.drag.as_ref().map(|d| d.index);
        for k in 0..self.desks.len() {
            let index = self.desks[k].index;
            let Some(inst) = self.layout.widgets.get(index) else { continue };
            let signature = draw::signature(inst, &self.data);
            if signature == self.desks[k].signature || (dragged == Some(index) && !self.drag.as_ref().is_some_and(|d| d.resizing)) {
                continue;
            }
            let rect = self.desk_rect(inst);
            let d = &mut self.desks[k];
            d.signature = signature;
            d.surface.prepare(rect);
            d.hits = draw::widget(&self.ctx, &mut d.surface.pm, 0.0, 0.0, s, inst, &self.data);
            let first = !d.surface.shown;
            d.surface.present();
            if first {
                d.surface.lower();
            }
        }
        if self.panel_open {
            self.draw_panel(false);
        }
    }

    fn panel_rect(&self) -> WinRect {
        let w = (panel::WIDTH * self.scale()).ceil() as i32;
        WinRect { x: self.work.right - w, y: self.work.top, w, h: self.work.bottom - self.work.top }
    }

    fn providers_list(&self) -> Vec<(String, String)> {
        self.manifests.iter().map(|m| (m.id.clone(), m.name.clone())).collect()
    }

    fn draw_panel(&mut self, always: bool) {
        let s = self.scale();
        self.data.sweep = true;
        let mut signature = format!("{:?}{}", self.view, self.scroll);
        for w in self.layout.widgets.iter().filter(|w| w.place == Place::Panel) {
            signature.push_str(&draw::signature(w, &self.data));
        }
        if always || signature != self.panel_signature {
            self.panel_signature = signature;
            let providers = self.providers_list();
            self.view.tablet = self.tablet;
            let rect = self.panel_rect();
            self.panel.prepare(rect);
            self.panel_hits = panel::draw(&self.ctx, &mut self.panel.pm, s, &self.layout, &self.data, self.view, &providers, self.scroll * s);
            self.panel.present();
        }
        self.data.sweep = false;
    }

    fn show_panel(&mut self, show: bool) {
        if show == self.panel_open {
            return;
        }
        self.panel_open = show;
        if show {
            self.manifests = system::manifests();
            self.data.provider_names = self.manifests.iter().map(|m| (m.id.clone(), m.name.clone())).collect();
            self.view = View::default();
            self.scroll = 0.0;
            self.data.month = 0;
            self.draw_panel(true);
            self.panel.raise();
            // SAFETY: our own window.
            unsafe {
                let _ = SetForegroundWindow(self.panel.hwnd);
            }
        } else {
            self.panel.hide();
            self.panel_closed_at = Instant::now();
            self.data.month = 0;
            self.refresh();
        }
        log(if show { "panel shown" } else { "panel hidden" });
    }

    fn toggle_panel(&mut self) {
        // The press that toggles may first have closed the panel by taking the
        // focus: do not open it again at once.
        if !self.panel_open && self.panel_closed_at.elapsed() < Duration::from_millis(250) {
            return;
        }
        self.show_panel(!self.panel_open);
    }

    /// Reads what the widgets show.
    fn gather(&mut self) {
        let t = self.ticks;
        let used = |k: Kind| self.layout.widgets.iter().any(|w| w.kind == k);
        let (system_used, storage, battery, music, photos) =
            (used(Kind::System), used(Kind::Storage) || used(Kind::System), used(Kind::Battery), used(Kind::Music), used(Kind::Photos));
        (self.data.now, self.data.utc) = system::now();
        if system_used && t % 8 == 0 {
            self.data.cpu = self.cpu.percent().or(self.data.cpu);
            if let Some(c) = self.data.cpu {
                self.data.cpu_history.push(c);
                let over = self.data.cpu_history.len().saturating_sub(40);
                self.data.cpu_history.drain(..over);
            }
            self.data.memory = system::memory();
        }
        if storage && (t % 40 == 0 || self.data.drives.is_empty()) {
            self.data.drives = system::drives();
        }
        if battery && t % 40 == 0 {
            self.data.battery = system::battery();
        }
        if music && t % 4 == 0 {
            self.data.music = system::music_window().map(system::title);
        }
        if t % 8 == 0 {
            self.data.notes = system::read(&notes_path());
            self.data.reminders = store::reminders(&system::read(&reminders_path()));
        }
        if photos && (t % PHOTO_EVERY == 0 || self.data.photo.is_none() && t % 40 == 0) {
            let folder = self.layout.widgets.iter().find(|w| w.kind == Kind::Photos).map(|w| w.config.clone()).unwrap_or_default();
            self.photo_files = system::pictures(&folder);
            // The first readable one from where we are.
            for _ in 0..self.photo_files.len().min(8) {
                let path = &self.photo_files[self.photo_at % self.photo_files.len()];
                self.photo_at += 1;
                if let Some(p) = system::picture(path, 720) {
                    self.photo_path = Some(path.clone());
                    self.data.photo = Some(p);
                    break;
                }
            }
        }
    }

    fn fetch_weather(&mut self) {
        if !self.data.weather_on {
            return;
        }
        let now = Instant::now();
        let cities: Vec<&time::City> = self
            .layout
            .widgets
            .iter()
            .filter(|w| w.kind == Kind::Weather)
            .map(|w| time::find_city(&w.config).unwrap_or(&time::CITIES[0]))
            .collect();
        for city in cities {
            if self.weather_next.get(city.id).is_some_and(|&t| now < t) {
                continue;
            }
            self.weather_next.insert(city.id.into(), now + WEATHER_EVERY);
            self.data.weather.entry(city.id.into()).or_insert(Weather::Loading);
            let send = self.weather_send.clone();
            let (id, path) = (city.id.to_string(), weather::path(city));
            std::thread::spawn(move || {
                let answer = http::get(weather::HOST, &path, weather::MAX_ANSWER)
                    .and_then(|b| weather::parse(&String::from_utf8_lossy(&b)).ok_or_else(|| "읽을 수 없는 응답".to_string()));
                let _ = send.send((id, answer));
            });
        }
    }

    fn take_weather(&mut self) {
        while let Ok((city, answer)) = self.weather_receive.try_recv() {
            if !self.data.weather_on {
                continue;
            }
            match answer {
                Ok(report) => {
                    log(format!("weather {city}: {:.0} C, code {}", report.now, report.code));
                    self.data.weather.insert(city, Weather::Report(report));
                }
                Err(why) => {
                    log(format!("weather {city} failed: {why}"));
                    self.weather_next.insert(city.clone(), Instant::now() + WEATHER_RETRY);
                    // An older report stays.
                    if !matches!(self.data.weather.get(&city), Some(Weather::Report(_))) {
                        self.data.weather.insert(city, Weather::Failed("날씨를 받지 못했습니다".into()));
                    }
                }
            }
        }
    }

    /// Starts the programs of the widgets that are placed, stops the others.
    fn start_providers(&mut self) {
        let wanted: HashSet<String> =
            self.layout.widgets.iter().filter(|w| w.kind == Kind::External).map(|w| w.config.clone()).collect();
        self.providers.retain(|id, _| wanted.contains(id));
        self.data.frames.retain(|id, _| wanted.contains(id));
        for id in wanted {
            let now = Instant::now();
            let state = self.providers.entry(id.clone()).or_insert(Running { process: None, failures: 0, retry_at: now });
            if state.process.is_some() || state.failures >= 3 || now < state.retry_at {
                continue;
            }
            let Some(m) = self.manifests.iter().find(|m| m.id == id) else { continue };
            state.process = providers::Provider::start(m);
            if state.process.is_some() {
                log(format!("provider {id} started"));
            } else {
                state.failures += 1;
                state.retry_at = now + Duration::from_secs(5);
                log(format!("provider {id} did not start ({})", m.exe));
            }
        }
    }

    fn poll_providers(&mut self) {
        let mut restart = false;
        for (id, state) in &mut self.providers {
            let Some(p) = state.process.as_mut() else {
                restart |= state.failures < 3 && Instant::now() >= state.retry_at;
                continue;
            };
            let (frame, alive) = p.poll();
            if let Some(f) = frame {
                if !self.data.frames.contains_key(id) {
                    log(format!("provider {id} drew its first frame"));
                }
                self.data.frames.insert(id.clone(), f);
            }
            if !alive {
                log(format!("provider {id} ended"));
                state.process = None;
                state.failures += 1;
                state.retry_at = Instant::now() + Duration::from_secs(5);
                self.data.frames.insert(id.clone(), Frame { title: String::new(), rows: vec![Row::Line("위젯 프로그램이 종료되었습니다".into())] });
            }
        }
        if restart {
            self.start_providers();
        }
    }

    /// A toast for a reminder that fell due in the last ten minutes.
    fn check_due(&mut self) {
        let now = self.data.now.minutes();
        let due = self.data.reminders.iter().find(|r| {
            !r.done && r.due.is_some_and(|d| (now - 10..=now).contains(&d.minutes())) && !self.notified.contains(&r.text)
        });
        let Some(r) = due else { return };
        let text = r.text.clone();
        self.notified.insert(text.clone());
        let s = self.scale();
        let (w, h) = ((320.0 * s) as i32, (76.0 * s) as i32);
        let rect = WinRect { x: self.work.right - w - (12.0 * s) as i32, y: self.work.top + (12.0 * s) as i32, w, h };
        self.toast.prepare(rect);
        draw::card(&self.ctx, &mut self.toast.pm, 0.0, 0.0, w as f32, h as f32, s);
        use macrust_ui::text::Weight;
        let t = &self.ctx.text;
        t.draw(&mut self.toast.pm, "할 일 알림", 18.0 * s, 28.0 * s, 13.0 * s, Weight::Bold, self.ctx.theme.accent(), None);
        let line = t.ellipsize(&text, 15.0 * s, Weight::Medium, 284.0 * s);
        t.draw(&mut self.toast.pm, &line, 18.0 * s, 55.0 * s, 15.0 * s, Weight::Medium, self.ctx.theme.label(), None);
        self.toast.present();
        self.toast.raise();
        self.toast_ticks = 15 * 4;
        log("reminder due");
    }

    fn tick(&mut self) {
        self.ticks += 1;
        if self.ticks % 4 == 0 {
            let screen = screen_size();
            let work = system::work_area(screen);
            let tablet = tablet_mode();
            if screen != self.screen || work != self.work || tablet != self.tablet {
                (self.screen, self.work, self.tablet) = (screen, work, tablet);
                self.rebuild();
            }
        }
        self.gather();
        self.take_weather();
        self.poll_providers();
        if self.ticks % 4 == 0 {
            self.fetch_weather();
            self.check_due();
        }
        if self.toast_ticks > 0 {
            self.toast_ticks -= 1;
            if self.toast_ticks == 0 {
                self.toast.hide();
            }
        }
        self.refresh();
    }

    fn open_file(&self, path: PathBuf, first: &str) {
        if !path.exists() {
            let _ = settings::write_whole(&path, first);
        }
        sys::spawn("C:\\SHZ\\SYS64\\EDITOR.EXE", &format!("\"{}\"", path.display()));
    }

    fn act(&mut self, index: usize, action: Action) {
        match action {
            Action::Tick(line) => {
                let path = reminders_path();
                if let Some(t) = store::toggle(&system::read(&path), line) {
                    if let Err(e) = settings::write_whole(&path, &t) {
                        log(format!("the reminder was not saved: {e}"));
                    }
                    self.data.reminders = store::reminders(&t);
                }
            }
            Action::OpenNotes => self.open_file(notes_path(), ""),
            Action::OpenReminders => self.open_file(reminders_path(), "# 한 줄에 하나: - [ ] 할 일 @2027-01-04 09:00\n- [ ] \n"),
            Action::MediaPrevious | Action::MediaPlay | Action::MediaNext => {
                // APPCOMMAND_MEDIA_PREVIOUSTRACK / PLAY_PAUSE / NEXTTRACK.
                let command: isize = match action {
                    Action::MediaPrevious => 12,
                    Action::MediaNext => 11,
                    _ => 14,
                };
                if let Some(h) = system::music_window() {
                    // SAFETY: a message with no pointers.
                    unsafe {
                        let _ = PostMessageW(Some(h), WM_APPCOMMAND, WPARAM(h.0 as usize), LPARAM(command << 16));
                    }
                }
            }
            Action::OpenMusic => match system::music_window() {
                // SAFETY: another program's window.
                Some(h) => unsafe {
                    if IsIconic(h).as_bool() {
                        let _ = ShowWindow(h, SW_RESTORE);
                    }
                    let _ = SetForegroundWindow(h);
                },
                None => {
                    sys::spawn("C:\\SHZ\\SYS64\\MUSIC.EXE", "");
                }
            },
            Action::OpenPhoto => {
                if let Some(p) = &self.photo_path {
                    sys::spawn("C:\\SHZ\\SYS64\\SAPPHIRE.EXE", &format!("\"{}\"", p.display()));
                }
            }
            Action::Launch(n) => {
                if let Some(p) = self.programs.get(n) {
                    sys::spawn(p.exe, p.args);
                }
                if self.panel_open {
                    self.show_panel(false);
                }
            }
            Action::Month(by) => self.data.month = (self.data.month + by).clamp(-1200, 1200),
            Action::WeatherOn => {
                if let Err(e) = settings::set("widgets.weather", "on") {
                    log(format!("the setting was not saved: {e}"));
                }
                self.data.weather_on = true;
                self.fetch_weather();
            }
            Action::NextCity => {
                if let Some(w) = self.layout.widgets.get_mut(index) {
                    let at = time::CITIES.iter().position(|c| c.id == w.config).unwrap_or(0);
                    w.config = time::CITIES[(at + 1) % time::CITIES.len()].id.into();
                    self.save();
                    self.fetch_weather();
                }
            }
            Action::Button(id) => {
                if let Some(w) = self.layout.widgets.get(index)
                    && let Some(p) = self.providers.get(&w.config).and_then(|r| r.process.as_ref())
                {
                    p.send(&format!("click {id}"));
                }
            }
            Action::OpenSystem => {
                sys::spawn("C:\\SHZ\\SYS64\\TASKMGR.EXE", "");
            }
        }
        self.refresh();
    }

    fn panel_action(&mut self, action: PanelAction) {
        match action {
            PanelAction::Close => self.show_panel(false),
            PanelAction::Tablet => {
                // SAFETY: a broadcast with no pointers.
                unsafe {
                    let _ = PostMessageW(Some(HWND_BROADCAST), self.msgs.tablet, WPARAM(0), LPARAM(0));
                }
                self.show_panel(false);
            }
            PanelAction::Edit => {
                self.view.edit = !self.view.edit;
                self.view.gallery = false;
                self.draw_panel(true);
            }
            PanelAction::Gallery => {
                self.view.gallery = !self.view.gallery;
                self.view.edit = false;
                self.scroll = 0.0;
                self.draw_panel(true);
            }
            PanelAction::Remove(i) => {
                if i < self.layout.widgets.len() {
                    self.layout.widgets.remove(i);
                    self.changed();
                }
            }
            PanelAction::Resize(i) => {
                if let Some(w) = self.layout.widgets.get_mut(i) {
                    let sizes = w.kind.sizes();
                    let at = sizes.iter().position(|&s| s == w.size).unwrap_or(0);
                    w.size = sizes[(at + 1) % sizes.len()];
                    let (rw, rh) = self.room();
                    self.layout.make_room(i, rw, rh);
                    self.changed();
                }
            }
            PanelAction::Earlier(i) => {
                let before = self.layout.widgets.iter().take(i).rposition(|w| w.place == Place::Panel);
                if let Some(b) = before
                    && i < self.layout.widgets.len()
                {
                    self.layout.widgets.swap(i, b);
                    self.changed();
                }
            }
            PanelAction::ToDesktop(i) => {
                let (rw, rh) = self.room();
                if let Some(size) = self.layout.widgets.get(i).map(|w| w.size) {
                    let (x, y) = self.layout.free_spot(size, rw, rh);
                    let w = &mut self.layout.widgets[i];
                    (w.place, w.x, w.y) = (Place::Desktop, x, y);
                    self.changed();
                }
            }
            PanelAction::Add(kind, id, place) => self.add(kind, id, place),
            PanelAction::Widget(i, a) => self.act(i, a),
        }
    }

    fn add(&mut self, kind: Kind, id: String, place: Place) {
        let size = if kind == Kind::External {
            self.manifests.iter().find(|m| m.id == id).and_then(|m| m.sizes.first().copied()).unwrap_or(Size::Small)
        } else {
            match kind {
                Kind::Calendar | Kind::Music | Kind::Reminders | Kind::Launch | Kind::Weather => Size::Medium,
                _ => Size::Small,
            }
        };
        let mut w = Instance::new(kind, place, size);
        w.config = id;
        if place == Place::Desktop {
            let (rw, rh) = self.room();
            (w.x, w.y) = self.layout.free_spot(size, rw, rh);
        }
        log(format!("added {} to the {}", kind.id(), if place == Place::Desktop { "desktop" } else { "panel" }));
        self.layout.widgets.push(w);
        if place == Place::Panel {
            self.view.gallery = false;
        }
        self.ticks = 0;
        self.gather();
        self.changed();
        self.fetch_weather();
    }

    fn desk_message(&mut self, k: usize, msg: u32, _wp: WPARAM, lp: LPARAM) -> Option<(LRESULT, After)> {
        let index = self.desks[k].index;
        let hwnd = self.desks[k].surface.hwnd;
        let mut after = After::Nothing;
        match msg {
            WM_LBUTTONDOWN => {
                let (x, y) = sys::point(lp);
                let mut start = POINT::default();
                // SAFETY: a POINT to fill, and capture for our own window.
                unsafe {
                    let _ = GetCursorPos(&mut start);
                    SetCapture(hwnd);
                }
                let rect = self.desks[k].surface.rect;
                let grip = (28.0 * self.scale()) as i32;
                self.drag = Some(Drag { hwnd, index, start, rect, moved: false, resizing: x >= rect.w - grip && y >= rect.h - grip });
            }
            WM_MOUSEMOVE => {
                let s = self.scale();
                let Some(d) = self.drag.as_mut().filter(|d| d.hwnd == hwnd) else { return Some((LRESULT(0), after)) };
                let mut now = POINT::default();
                // SAFETY: a POINT to fill.
                unsafe {
                    let _ = GetCursorPos(&mut now);
                }
                let (dx, dy) = (now.x - d.start.x, now.y - d.start.y);
                d.moved |= dx.abs() > SLOP || dy.abs() > SLOP;
                if !d.moved {
                } else if d.resizing {
                    if let Some(w) = self.layout.widgets.get_mut(d.index) {
                        let size = Size::nearest((d.rect.w + dx) as f32 / s, (d.rect.h + dy) as f32 / s, w.kind.sizes());
                        if size != w.size {
                            w.size = size;
                            self.refresh();
                        }
                    }
                } else {
                    let desk = &mut self.desks[k];
                    desk.surface.rect = WinRect { x: d.rect.x + dx, y: d.rect.y + dy, ..d.rect };
                    desk.surface.present();
                }
            }
            WM_LBUTTONUP => {
                // SAFETY: gives up our capture.
                unsafe {
                    let _ = ReleaseCapture();
                }
                let d = self.drag.take().filter(|d| d.hwnd == hwnd)?;
                if !d.moved {
                    let (x, y) = sys::point(lp);
                    let action = self.desks[k].hits.iter().find(|h| h.contains(x as f32, y as f32)).map(|h| h.action.clone());
                    if let Some(a) = action {
                        self.act(index, a);
                    }
                } else {
                    let s = self.scale();
                    let (rw, rh) = self.room();
                    let r = self.desks[k].surface.rect;
                    let work = self.work;
                    if let Some(w) = self.layout.widgets.get_mut(d.index) {
                        if !d.resizing {
                            (w.x, w.y) = ((r.x - work.left) as f32 / s, (r.y - work.top) as f32 / s);
                        }
                        (w.x, w.y) = Layout::settle(w.x, w.y, w.size, rw, rh);
                        log(format!("moved {} to {:.0},{:.0} size {}", w.kind.id(), w.x, w.y, w.size.id()));
                        self.layout.make_room(d.index, rw, rh);
                        self.changed();
                    }
                }
            }
            WM_RBUTTONUP => {
                self.drag = None;
                // SAFETY: gives up a capture we may hold.
                unsafe {
                    let _ = ReleaseCapture();
                }
                after = After::Menu(index);
            }
            WM_MOUSEACTIVATE => return Some((LRESULT(MA_NOACTIVATE as isize), after)),
            _ => return None,
        }
        Some((LRESULT(0), after))
    }

    fn panel_message(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_LBUTTONUP => {
                let (x, y) = sys::point(lp);
                let (x, y) = (x as f32, y as f32);
                let hit = self
                    .panel_hits
                    .iter()
                    .rev()
                    .find(|h| x >= h.x && y >= h.y && x < h.x + h.w && y < h.y + h.h)
                    .map(|h| h.action.clone());
                if let Some(a) = hit {
                    self.panel_action(a);
                }
            }
            WM_LBUTTONDOWN => {}
            WM_MOUSEWHEEL => {
                let notches = ((wp.0 >> 16) & 0xffff) as u16 as i16 as f32 / 120.0;
                let providers = self.providers_list();
                let room = self.panel_rect().h as f32 / self.scale() - 72.0;
                let most = (panel::content_height(&self.layout, self.view, &providers) - room).max(0.0);
                self.scroll = (self.scroll - notches * 60.0).clamp(0.0, most);
                self.draw_panel(false);
            }
            WM_KEYDOWN if wp.0 == VK_ESCAPE.0 as usize => self.show_panel(false),
            WM_ACTIVATE if wp.0 & 0xffff == 0 => self.show_panel(false),
            _ => return None,
        }
        Some(LRESULT(0))
    }

    fn handle(&mut self, hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<(LRESULT, After)> {
        if hwnd == self.panel.hwnd {
            return self.panel_message(msg, wp, lp).map(|r| (r, After::Nothing));
        }
        if let Some(k) = self.desks.iter().position(|d| d.surface.hwnd == hwnd) {
            return self.desk_message(k, msg, wp, lp);
        }
        if hwnd == self.toast.hwnd {
            if msg == WM_LBUTTONUP {
                self.toast_ticks = 0;
                self.toast.hide();
                return Some((LRESULT(0), After::Nothing));
            }
            return (msg == WM_MOUSEACTIVATE).then_some((LRESULT(MA_NOACTIVATE as isize), After::Nothing));
        }
        if hwnd != self.controller {
            return None;
        }
        match msg {
            WM_TIMER if wp.0 == TIMER => self.tick(),
            WM_DISPLAYCHANGE => self.ticks |= 3,
            m if m == self.msgs.panel => self.toggle_panel(),
            m if m == self.msgs.settings_changed => {
                self.load_settings();
                self.refresh();
            }
            WM_DESTROY => {
                // SAFETY: ends this thread's loop.
                unsafe { PostQuitMessage(0) };
            }
            _ => return None,
        }
        Some((LRESULT(0), After::Nothing))
    }

    fn menu_command(&mut self, index: usize, command: i32) {
        let Some(w) = self.layout.widgets.get_mut(index) else { return };
        match command {
            1..=3 => {
                let size = [Size::Small, Size::Medium, Size::Large][command as usize - 1];
                if w.kind.sizes().contains(&size) {
                    w.size = size;
                    let (rw, rh) = self.room();
                    self.layout.make_room(index, rw, rh);
                }
            }
            4 => w.place = Place::Panel,
            5 => {
                self.layout.widgets.remove(index);
            }
            _ => return,
        }
        self.changed();
    }
}

/// The right click (or long press) menu of a desktop widget.
fn menu(controller: HWND, sizes: &[Size], current: Size) -> i32 {
    // SAFETY: a menu of our own, destroyed before returning.
    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return 0 };
        for (id, size) in [Size::Small, Size::Medium, Size::Large].into_iter().enumerate() {
            if sizes.contains(&size) {
                let mark = if size == current { "✓ " } else { "" };
                let _ = AppendMenuW(menu, MF_STRING, id + 1, &HSTRING::from(format!("{mark}{}", size.label())));
            }
        }
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, 4, w!("위젯 패널로 옮기기"));
        let _ = AppendMenuW(menu, MF_STRING, 5, w!("바탕화면에서 제거"));
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        let _ = SetForegroundWindow(controller);
        let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, None, controller, None);
        let _ = DestroyMenu(menu);
        chosen.0
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match with_app(|a| a.handle(hwnd, msg, wp, lp)).flatten() {
        Some((result, After::Menu(index))) => {
            let shown = with_app(|a| a.layout.widgets.get(index).map(|w| (a.controller, w.kind.sizes(), w.size))).flatten();
            if let Some((controller, sizes, current)) = shown {
                let chosen = menu(controller, sizes, current);
                with_app(|a| a.menu_command(index, chosen));
            }
            result
        }
        Some((result, After::Nothing)) => result,
        // SAFETY: the arguments are those we were given.
        None => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

pub fn run() {
    // SAFETY: a named mutex: one instance per session.
    unsafe {
        let _m = CreateMutexW(None, true, w!("Local\\ShizukuOS.Widgets"));
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }
    }
    std::panic::set_hook(Box::new(|i| log(format!("PANIC {i}"))));
    for class in [CONTROLLER_CLASS, DESK_CLASS, PANEL_CLASS, TOAST_CLASS] {
        sys::register_class(class, wndproc);
    }
    // SAFETY: a hidden top-level window (broadcasts reach only those).
    let controller = unsafe {
        CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, CONTROLLER_CLASS, w!("ShizukuOS Widget Service"), WS_POPUP, 0, 0, 0, 0,
            None, None, None, None)
    };
    let Ok(controller) = controller else {
        log("no controller window");
        return;
    };
    let app = App::new(controller);
    let (placed, providers) = (app.desks.len(), app.manifests.len());
    APP.with(|a| *a.borrow_mut() = Some(app));
    with_app(|a| a.tick());
    // SAFETY: our own window.
    unsafe {
        SetTimer(Some(controller), TIMER, TICK_MS, None);
    }
    log(format!("READY desktop={placed} providers={providers}"));
    let mut msg = MSG::default();
    // SAFETY: the usual loop.
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
