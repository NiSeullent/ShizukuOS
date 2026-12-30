//! The ShizukuOS Settings window, Korean first. The layout follows macRust's
//! (a floating glass sidebar and grouped cards); the pages are only those that
//! change or report something real on ShizukuOS.
//!
//! The host fills [`Live`] with what the machine reports, feeds input in window
//! pixels and carries out the [`Event`]s. Keys in [`Values`] are lines of
//! settings.txt, which the shell reads too; `volume` and `muted` are applied to
//! the sound device by the host.

use std::collections::BTreeMap;
use std::rc::Rc;

use tiny_skia::{BlendMode, Color, FillRule, Paint, PathBuilder, Pixmap, PixmapPaint, Transform};

use crate::files::art::light_glyph;
use crate::files::format::{self, Lang};
use crate::gfx::{self, Image, fade, rgba};
use crate::menu::{MenuEntry, MenuEvent, PopupMenu};
use crate::text::{Text, Weight};
use crate::{Ctx, Key, Mods, glyphs};

pub const WINDOW_W: f32 = 760.0;
pub const WINDOW_H: f32 = 620.0;
pub const MIN_W: f32 = 620.0;
pub const MIN_H: f32 = 420.0;
pub const TITLE: &str = "설정";

/// Corner radius of the window itself, drawn by its own alpha.
pub const WINDOW_R: f32 = 20.0;
const INSET: f32 = 8.0;
const SIDEBAR_W: f32 = 210.0;
const SIDEBAR_R: f32 = 14.0;
const TOOLBAR_H: f32 = 52.0;
const LIGHT_D: f32 = crate::files::layout::LIGHT_D;
const LIGHT_PITCH: f32 = crate::files::layout::LIGHT_PITCH;
const LIGHT_X: f32 = crate::files::layout::LIGHT_X;
const LIGHT_CY: f32 = crate::files::layout::LIGHT_CY;

const SB_TOP: f32 = 52.0;
const SB_ROW: f32 = 31.0;
const SB_PILL: f32 = 29.0;
const SB_GAP: f32 = 10.0;
const SB_TILE: f32 = 20.0;

const MARGIN: f32 = 20.0;
const CARD_MAX: f32 = 620.0;
const ROW_H: f32 = 40.0;
const NOTE_FONT: f32 = 11.0;
const NOTE_LINE: f32 = 15.0;
const FONT: f32 = 13.0;
const PAD: f32 = 12.0;
const CARD_R: f32 = 12.0;
const GROUP_GAP: f32 = 16.0;
const HEADER_H: f32 = 30.0;
const SWITCH_W: f32 = 38.0;
const SWITCH_H: f32 = 20.0;
const SLIDER_W: f32 = 170.0;
const VALUE_W: f32 = 52.0;
const SEG_W: f32 = 72.0;
const SEG_H: f32 = 24.0;
const CHEVRON_D: f32 = 18.0;
const BUTTON_H: f32 = 26.0;
const WHEEL_STEP: f32 = 48.0;
const THUMB_W: f32 = 112.0;
const THUMB_H: f32 = 70.0;
const THUMB_GAP: f32 = 12.0;
const THUMB_LABEL: f32 = 20.0;

const MENU_OWNER: u32 = 0x5E77;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Appearance,
    Wallpaper,
    Dock,
    Display,
    Sound,
    Network,
    Keyboard,
    Files,
    Users,
    Storage,
    About,
}

pub const PAGES: [Page; 11] = [
    Page::Appearance,
    Page::Wallpaper,
    Page::Dock,
    Page::Display,
    Page::Sound,
    Page::Network,
    Page::Keyboard,
    Page::Files,
    Page::Users,
    Page::Storage,
    Page::About,
];

/// A sidebar gap goes before these.
const fn starts_group(p: Page) -> bool {
    matches!(p, Page::Display | Page::Files | Page::Users)
}

impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Page::Appearance => "화면 모드",
            Page::Wallpaper => "배경화면",
            Page::Dock => "Dock 및 메뉴 막대",
            Page::Display => "디스플레이",
            Page::Sound => "사운드",
            Page::Network => "네트워크",
            Page::Keyboard => "키보드",
            Page::Files => "파일",
            Page::Users => "사용자",
            Page::Storage => "저장 공간",
            Page::About => "이 컴퓨터",
        }
    }

    /// The name `--settings <name>` opens.
    pub fn from_name(name: &str) -> Option<Page> {
        Some(match name.to_ascii_lowercase().as_str() {
            "appearance" => Page::Appearance,
            "wallpaper" => Page::Wallpaper,
            "dock" => Page::Dock,
            "display" => Page::Display,
            "sound" => Page::Sound,
            "network" => Page::Network,
            "keyboard" => Page::Keyboard,
            "files" => Page::Files,
            "users" => Page::Users,
            "storage" => Page::Storage,
            "about" => Page::About,
            _ => return None,
        })
    }

    fn tile(self) -> Color {
        match self {
            Page::Appearance => rgba(44, 44, 50, 1.0),
            Page::Wallpaper => rgba(50, 173, 230, 1.0),
            Page::Dock => rgba(88, 86, 214, 1.0),
            Page::Display => rgba(0, 122, 255, 1.0),
            Page::Sound => rgba(255, 45, 85, 1.0),
            Page::Network => rgba(52, 199, 89, 1.0),
            Page::Keyboard => rgba(142, 142, 147, 1.0),
            Page::Files => rgba(30, 144, 255, 1.0),
            Page::Users => rgba(255, 149, 0, 1.0),
            Page::Storage => rgba(110, 110, 118, 1.0),
            Page::About => rgba(0, 122, 255, 1.0),
        }
    }
}

/// The settings as `key = value` text.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Values(BTreeMap<String, String>);

impl Values {
    pub fn parse(text: &str) -> Self {
        Self(
            text.lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", String::as_str)
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.0.insert(key.to_string(), value.into());
    }

    pub fn on(&self, key: &str) -> bool {
        self.get(key) == "true"
    }

    /// Fills `key` when the file does not set it.
    pub fn default_to(&mut self, key: &str, value: &str) {
        self.0.entry(key.to_string()).or_insert_with(|| value.to_string());
    }

    fn number(&self, key: &str, min: f32, max: f32) -> f32 {
        self.get(key).parse::<f32>().ok().filter(|v| v.is_finite()).unwrap_or(min).clamp(min, max)
    }
}

/// The shell's own defaults for the keys this window shows, so that a fresh
/// install reads the way the shell behaves.
pub fn defaults(v: &mut Values) {
    for (k, d) in [
        ("appearance", "light"),
        ("wallpaper", "drop"),
        ("icon_size", "52"),
        ("magnification", "true"),
        ("magnified_size", "72"),
        ("dock_autohide", "false"),
        ("reserve_dock_space", "true"),
        ("minimize_effect", "genie"),
        ("minimize_to_app", "false"),
        ("apps_in_dock", "true"),
        ("animate_opening", "true"),
        ("app_switcher", "true"),
        ("mission_control_keys", "true"),
        ("show_desktop_button", "true"),
        ("hot_corner_tl", "none"),
        ("hot_corner_tr", "none"),
        ("hot_corner_bl", "none"),
        ("hot_corner_br", "none"),
        ("files_show_hidden", "false"),
        ("files_show_pathbar", "true"),
        ("files_folders_first", "true"),
    ] {
        v.default_to(k, d);
    }
}

#[derive(Clone)]
pub struct Wallpaper {
    /// The value written to `wallpaper`: a name or a full path.
    pub value: String,
    pub label: String,
    pub thumb: Option<Rc<Image>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Drive {
    pub name: String,
    /// File system and, for the RAM disk, that it is lost at power off.
    pub detail: String,
    pub total: u64,
    pub free: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Adapter {
    pub name: String,
    pub connected: bool,
    pub rows: Vec<(String, String)>,
    /// Interface index to renew the DHCP lease of.
    pub renew: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub user: String,
    pub admin: bool,
    pub count: u32,
}

/// What the machine reports right now.
#[derive(Clone, Default)]
pub struct Live {
    pub wallpapers: Vec<Wallpaper>,
    pub drives: Vec<Drive>,
    pub adapters: Vec<Adapter>,
    pub account: Option<Account>,
    /// `None` when there is no working audio device.
    pub audio: bool,
    pub display: Vec<(String, String)>,
    pub about: Vec<(String, String)>,
    /// Result of the last command, shown on the page it belongs to.
    pub notice: Option<(Page, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command {
    RenewAddress(u32),
}

#[derive(Clone, PartialEq, Debug)]
pub enum Event {
    Change { key: &'static str, value: String },
    Run(Command),
    Close,
    Minimize,
    Zoom,
}

type Choices = Vec<(&'static str, &'static str)>;

#[derive(Clone, PartialEq, Debug)]
pub enum Control {
    Switch,
    Segmented(Choices),
    Popup(Choices),
    Slider { min: f32, max: f32, unit: &'static str },
    Button { label: &'static str, command: Command },
    Info(String),
    /// Used space of a disk, 0..=1, with its caption.
    Usage { used: f32, text: String },
    /// The wallpapers of [`Live`], as thumbnails.
    Gallery,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub key: Option<&'static str>,
    pub label: String,
    pub note: String,
    pub control: Control,
    pub enabled: bool,
}

pub struct Group {
    pub title: Option<String>,
    pub rows: Vec<Row>,
}

fn row(key: Option<&'static str>, label: impl Into<String>, note: impl Into<String>, control: Control) -> Row {
    Row { key, label: label.into(), note: note.into(), control, enabled: true }
}

fn switch(key: &'static str, label: &str, note: &str) -> Row {
    row(Some(key), label, note, Control::Switch)
}

fn info(label: impl Into<String>, value: impl Into<String>) -> Row {
    row(None, label, "", Control::Info(value.into()))
}

fn group(title: impl Into<Option<&'static str>>, rows: Vec<Row>) -> Group {
    Group { title: title.into().map(str::to_string), rows }
}

/// The rows of a page.
pub fn groups(page: Page, v: &Values, live: &Live) -> Vec<Group> {
    let slider = |key, label: &str, min, max, unit, enabled| Row {
        key: Some(key),
        label: label.to_string(),
        note: String::new(),
        control: Control::Slider { min, max, unit },
        enabled,
    };
    let mut out = match page {
        Page::Appearance => vec![group(
            None,
            vec![row(
                Some("appearance"),
                "화면 모드",
                "창, 메뉴 막대, Dock의 색을 바꿉니다.",
                Control::Segmented(vec![("light", "라이트"), ("dark", "다크")]),
            )],
        )],
        Page::Wallpaper => {
            if live.wallpapers.is_empty() {
                vec![group(None, vec![info("배경화면", "설치된 배경화면이 없습니다")])]
            } else {
                vec![group(None, vec![row(Some("wallpaper"), "", "", Control::Gallery)])]
            }
        }
        Page::Dock => {
            let actions = vec![
                ("none", "없음"),
                ("mission", "모든 창 보기"),
                ("app_windows", "현재 앱의 창"),
                ("desktop", "바탕화면 보기"),
                ("notifications", "알림 센터"),
            ];
            let corner = |key, label: &str, note: &str| row(Some(key), label, note, Control::Popup(actions.clone()));
            vec![
                group(
                    "Dock",
                    vec![
                        slider("icon_size", "아이콘 크기", 32.0, 96.0, "pt", true),
                        switch("magnification", "확대", "포인터 아래의 아이콘이 커집니다."),
                        slider("magnified_size", "확대했을 때 크기", 40.0, 128.0, "pt", v.on("magnification")),
                        switch("dock_autohide", "자동으로 가리기", "포인터를 화면 아래 끝에 두면 나타납니다."),
                        switch("reserve_dock_space", "창이 Dock을 가리지 않기", "최대화한 창이 Dock 위에서 끝납니다."),
                        row(
                            Some("minimize_effect"),
                            "최소화 효과",
                            "",
                            Control::Popup(vec![("genie", "지니"), ("scale", "크기 조절")]),
                        ),
                        switch("minimize_to_app", "최소화한 창을 앱 아이콘에 넣기", ""),
                        switch("apps_in_dock", "Dock에 앱 목록 보이기", ""),
                        switch("animate_opening", "실행할 때 아이콘 튀기기", ""),
                    ],
                ),
                group(
                    "메뉴 막대와 창",
                    vec![
                        switch("show_desktop_button", "바탕화면 보기 버튼", "메뉴 막대 오른쪽 끝에 둡니다."),
                        switch("app_switcher", "Alt+Tab 앱 전환기", ""),
                        switch("mission_control_keys", "Ctrl+↑로 모든 창 보기", ""),
                    ],
                ),
                group(
                    "화면 모서리",
                    vec![
                        corner("hot_corner_tl", "왼쪽 위", "포인터를 모서리에 대면 실행합니다."),
                        corner("hot_corner_tr", "오른쪽 위", ""),
                        corner("hot_corner_bl", "왼쪽 아래", ""),
                        corner("hot_corner_br", "오른쪽 아래", ""),
                    ],
                ),
            ]
        }
        Page::Display => vec![group("화면", live.display.iter().map(|(k, val)| info(k.clone(), val.clone())).collect())],
        Page::Sound => {
            if live.audio {
                vec![group(
                    "출력",
                    vec![
                        slider("volume", "출력 음량", 0.0, 100.0, "%", !v.on("muted")),
                        switch("muted", "음소거", ""),
                    ],
                )]
            } else {
                vec![group("출력", vec![info("출력 장치", "사용할 수 있는 오디오 장치가 없습니다")])]
            }
        }
        Page::Network => {
            if live.adapters.is_empty() {
                vec![group(None, vec![info("네트워크 어댑터", "찾은 어댑터가 없습니다")])]
            } else {
                live.adapters
                    .iter()
                    .map(|a| {
                        let mut rows = vec![info("상태", if a.connected { "연결됨" } else { "연결 안 됨" })];
                        rows.extend(a.rows.iter().map(|(k, val)| info(k.clone(), val.clone())));
                        if let Some(index) = a.renew {
                            rows.push(row(
                                None,
                                "IP 주소 자동 설정",
                                "DHCP 서버에서 주소를 다시 받습니다.",
                                Control::Button { label: "다시 받기", command: Command::RenewAddress(index) },
                            ));
                        }
                        Group { title: Some(a.name.clone()), rows }
                    })
                    .collect()
            }
        }
        Page::Keyboard => vec![
            group("한글 입력", vec![info("한/영 전환", "Shift + Space"), info("자판", "두벌식")]),
            group(
                "파일에서 쓰는 단축키",
                vec![
                    info("복사 · 잘라내기 · 붙여넣기", "Ctrl+C · Ctrl+X · Ctrl+V"),
                    info("휴지통으로 · 완전히 삭제", "Delete · Shift+Delete"),
                    info("이름 바꾸기 · 정보 보기", "F2 · Alt+Enter"),
                    info("미리 보기 · 실행 취소", "Space · Ctrl+Z"),
                    info("경로 입력 · 검색", "Ctrl+L · Ctrl+F"),
                ],
            ),
        ],
        Page::Files => vec![group(
            None,
            vec![
                switch("files_folders_first", "폴더를 위에 두기", ""),
                switch("files_show_pathbar", "경로 막대 보이기", ""),
                switch("files_show_hidden", "숨긴 파일 보이기", ""),
            ],
        )],
        Page::Users => match &live.account {
            Some(a) => vec![group(
                None,
                vec![
                    info("로그인한 사용자", a.user.clone()),
                    info("계정 종류", if a.admin { "관리자" } else { "일반 사용자" }),
                    info("이 컴퓨터의 계정 수", format!("{}개", a.count)),
                ],
            )],
            None => vec![group(None, vec![info("사용자", "계정 정보를 읽을 수 없습니다")])],
        },
        Page::Storage => {
            if live.drives.is_empty() {
                vec![group(None, vec![info("디스크", "찾은 드라이브가 없습니다")])]
            } else {
                vec![group(
                    None,
                    live.drives
                        .iter()
                        .map(|d| {
                            let used = if d.total == 0 { 0.0 } else { (d.total - d.free.min(d.total)) as f32 / d.total as f32 };
                            let text = format!(
                                "{} 중 {} 사용 가능",
                                format::size(d.total, Lang::Ko),
                                format::size(d.free, Lang::Ko)
                            );
                            row(None, d.name.clone(), d.detail.clone(), Control::Usage { used, text })
                        })
                        .collect(),
                )]
            }
        }
        Page::About => vec![group(None, live.about.iter().map(|(k, val)| info(k.clone(), val.clone())).collect())],
    };
    if let Some((p, text)) = &live.notice
        && *p == page
    {
        out.push(group(None, vec![info("알림", text.clone())]));
    }
    out
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w / 2.0, self.y + self.h / 2.0)
    }
}

/// A row placed on the page, in window pixels with the scroll applied.
pub struct Placed {
    pub row: Row,
    pub rect: Rect,
    pub control: Rect,
    /// The note, already wrapped.
    note: Vec<String>,
}

struct Card {
    title: Option<(String, f32)>,
    rect: Rect,
    rows: std::ops::Range<usize>,
}

pub struct PageLayout {
    cards: Vec<Card>,
    pub rows: Vec<Placed>,
    height: f32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hit {
    None,
    /// The window is dragged from here.
    Caption,
    Light(usize),
    Page(usize),
    Back,
    Forward,
    /// Control of a row; the segment or thumbnail index.
    Control(usize, usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Focus {
    Sidebar,
    Row(usize),
}

struct Popup {
    menu: PopupMenu,
    row: usize,
    at: (f32, f32),
}

pub struct SettingsWindow {
    pub values: Values,
    pub live: Live,
    pub page: Page,
    /// The compositor blurs what is behind the sidebar; draw it translucent.
    pub glass: bool,
    /// Rounded corners drawn by alpha (off when maximized).
    pub rounded: bool,
    back: Vec<Page>,
    forward: Vec<Page>,
    scroll: f32,
    w: f32,
    h: f32,
    scale: f32,
    hover: Hit,
    focus: Focus,
    keyboard: bool,
    drag: Option<usize>,
    pressed: Hit,
    popup: Option<Popup>,
    pub active: bool,
    pub dirty: bool,
    pub events: Vec<Event>,
}

impl SettingsWindow {
    pub fn new(mut values: Values, live: Live) -> Self {
        defaults(&mut values);
        Self {
            values,
            live,
            page: Page::Appearance,
            glass: false,
            rounded: true,
            back: Vec::new(),
            forward: Vec::new(),
            scroll: 0.0,
            w: WINDOW_W,
            h: WINDOW_H,
            scale: 1.0,
            hover: Hit::None,
            focus: Focus::Sidebar,
            keyboard: false,
            drag: None,
            pressed: Hit::None,
            popup: None,
            active: true,
            dirty: true,
            events: Vec::new(),
        }
    }

    pub fn resize(&mut self, w: f32, h: f32, scale: f32) {
        (self.w, self.h, self.scale) = (w, h, scale);
        self.popup = None;
        self.dirty = true;
    }

    /// Fresh values from the file. A slider in the hand keeps its value.
    pub fn set_values(&mut self, mut values: Values) {
        defaults(&mut values);
        for k in ["volume", "muted"] {
            values.default_to(k, self.values.get(k));
        }
        if let Some(key) = self.dragging_key() {
            values.set(key, self.values.get(key));
        }
        if values != self.values {
            self.values = values;
            self.popup = None;
            self.dirty = true;
        }
    }

    pub fn set_live(&mut self, live: Live) {
        self.live = live;
        self.popup = None;
        self.dirty = true;
    }

    pub fn dragging(&self) -> bool {
        self.drag.is_some()
    }

    fn dragging_key(&self) -> Option<&'static str> {
        let i = self.drag?;
        self.rows().get(i)?.key
    }

    fn rows(&self) -> Vec<Row> {
        groups(self.page, &self.values, &self.live).into_iter().flat_map(|g| g.rows).collect()
    }

    // -- geometry -------------------------------------------------------

    fn px(&self, v: f32) -> f32 {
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
        let d = self.px(LIGHT_D);
        Rect::new(self.px(LIGHT_X + LIGHT_PITCH * i as f32), self.px(LIGHT_CY) - d / 2.0, d, d)
    }

    fn row_step(&self) -> f32 {
        // Short windows pack the sidebar so that every page stays reachable.
        let gaps = PAGES.iter().filter(|&&p| starts_group(p)).count() as f32;
        let room = self.h / self.scale - SB_TOP - 2.0 * INSET - gaps * SB_GAP;
        (room / PAGES.len() as f32).min(SB_ROW).max(24.0)
    }

    pub fn page_row(&self, i: usize) -> Rect {
        let gaps = PAGES.iter().take(i + 1).filter(|&&p| starts_group(p)).count();
        let step = self.row_step();
        let pill = SB_PILL.min(step - 1.0);
        let y = SB_TOP + step * i as f32 + SB_GAP * gaps as f32;
        let sb = self.sidebar();
        Rect::new(sb.x + self.px(8.0), self.px(y + (step - pill) / 2.0), sb.w - self.px(16.0), self.px(pill))
    }

    fn viewport(&self) -> Rect {
        let x = self.sidebar().x + self.sidebar().w;
        let y = self.px(TOOLBAR_H);
        Rect::new(x, y, (self.w - x).max(0.0), (self.h - y).max(0.0))
    }

    fn nav(&self) -> Rect {
        Rect::new(self.viewport().x + self.px(12.0), self.px(LIGHT_CY - 15.0), self.px(68.0), self.px(30.0))
    }

    fn gallery_columns(&self, cw: f32) -> usize {
        (((cw - self.px(2.0 * PAD) + self.px(THUMB_GAP)) / self.px(THUMB_W + THUMB_GAP)).floor() as usize).max(1)
    }

    /// Thumbnail `n` of a gallery row.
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

    pub fn layout(&self, text: &Text) -> PageLayout {
        let view = self.viewport();
        let cw = (view.w - self.px(2.0 * MARGIN)).clamp(0.0, self.px(CARD_MAX));
        let cx = (view.x + (view.w - cw) / 2.0).round();
        let mut y = view.y + self.px(4.0) - self.scroll;
        let top = y;
        let mut cards = Vec::new();
        let mut rows = Vec::new();
        for (gi, g) in groups(self.page, &self.values, &self.live).into_iter().enumerate() {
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
                if row.control == Control::Gallery {
                    let cols = self.gallery_columns(cw);
                    let lines = self.live.wallpapers.len().div_ceil(cols).max(1);
                    let h = (self.px(2.0 * PAD) + lines as f32 * self.px(THUMB_H + THUMB_LABEL + THUMB_GAP)
                        - self.px(THUMB_GAP))
                    .round();
                    let rect = Rect::new(cx, y, cw, h);
                    rows.push(Placed { row, rect, control: rect, note: Vec::new() });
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
                let ch = self.px(match row.control {
                    Control::Switch => SWITCH_H,
                    Control::Segmented(_) | Control::Popup(_) => SEG_H,
                    Control::Slider { .. } => 20.0,
                    Control::Button { .. } => BUTTON_H,
                    Control::Info(_) | Control::Usage { .. } | Control::Gallery => ROW_H,
                });
                let control =
                    Rect::new(cx + cw - self.px(PAD) - control_w, (y + (h - ch) / 2.0).round(), control_w, ch.round());
                rows.push(Placed { row, rect, control, note });
                y += h;
            }
            cards.push(Card { title, rect: Rect::new(cx, card_top, cw, y - card_top), rows: first..rows.len() });
        }
        PageLayout { cards, rows, height: y - top + self.px(MARGIN) }
    }

    fn control_width(&self, row: &Row, text: &Text) -> f32 {
        let fs = self.px(FONT);
        let wide = |t: &str| text.measure(t, fs, Weight::Regular);
        match &row.control {
            Control::Switch => self.px(SWITCH_W),
            Control::Segmented(o) => {
                let w = o.iter().map(|c| wide(c.1) + self.px(20.0)).fold(self.px(SEG_W), f32::max);
                w.ceil() * o.len() as f32
            }
            Control::Popup(o) => {
                let w = o.iter().map(|c| wide(c.1)).fold(0.0, f32::max);
                w.ceil() + self.px(8.0 + CHEVRON_D)
            }
            Control::Slider { .. } => self.px(SLIDER_W + VALUE_W),
            Control::Button { label, .. } => wide(label).ceil() + self.px(24.0),
            Control::Info(t) => wide(t).ceil(),
            Control::Usage { text: t, .. } => wide(t).ceil().max(self.px(200.0)),
            Control::Gallery => 0.0,
        }
    }

    fn max_scroll(&self, text: &Text) -> f32 {
        (self.layout(text).height - self.viewport().h).max(0.0)
    }

    pub fn track(&self, control: Rect) -> Rect {
        let x = control.x + self.px(VALUE_W);
        let h = self.px(4.0);
        Rect::new(x, control.y + (control.h - h) / 2.0, control.x + control.w - x, h)
    }

    pub fn hit(&self, x: f32, y: f32, text: &Text) -> Hit {
        let pad = self.px(3.0);
        for i in 0..3 {
            let r = self.light(i);
            if Rect::new(r.x - pad, r.y - pad, r.w + 2.0 * pad, r.h + 2.0 * pad).contains(x, y) {
                return Hit::Light(i);
            }
        }
        if self.sidebar().contains(x, y) {
            if let Some(i) = (0..PAGES.len()).find(|&i| self.page_row(i).contains(x, y)) {
                return Hit::Page(i);
            }
            return if y < self.px(TOOLBAR_H) { Hit::Caption } else { Hit::None };
        }
        if y < self.px(TOOLBAR_H) {
            let nav = self.nav();
            if nav.contains(x, y) {
                return if x < nav.x + nav.w / 2.0 { Hit::Back } else { Hit::Forward };
            }
            return Hit::Caption;
        }
        if !self.viewport().contains(x, y) {
            return Hit::None;
        }
        for (i, p) in self.layout(text).rows.iter().enumerate() {
            if !p.row.enabled {
                continue;
            }
            let c = p.control;
            let grow = Rect::new(c.x - pad, c.y - 2.0 * pad, c.w + 2.0 * pad, c.h + 4.0 * pad);
            match &p.row.control {
                Control::Switch if p.rect.contains(x, y) => return Hit::Control(i, 0),
                Control::Segmented(o) if grow.contains(x, y) => {
                    let n = o.len().max(1);
                    let seg = ((x - c.x) / (c.w / n as f32)).floor().max(0.0) as usize;
                    return Hit::Control(i, seg.min(n - 1));
                }
                Control::Popup(_) | Control::Button { .. } if grow.contains(x, y) => return Hit::Control(i, 0),
                Control::Slider { .. } if grow.contains(x, y) && x >= self.track(c).x - self.px(10.0) => {
                    return Hit::Control(i, 0);
                }
                Control::Gallery if p.rect.contains(x, y) => {
                    let n = (0..self.live.wallpapers.len()).find(|&n| {
                        let t = self.thumb(p.rect, n);
                        Rect::new(t.x, t.y, t.w, t.h + self.px(THUMB_LABEL)).contains(x, y)
                    });
                    return n.map_or(Hit::None, |n| Hit::Control(i, n));
                }
                _ => {}
            }
        }
        Hit::None
    }

    // -- changes --------------------------------------------------------

    fn change(&mut self, key: &'static str, value: String) {
        if self.values.get(key) != value {
            self.values.set(key, value.clone());
            self.events.push(Event::Change { key, value });
            self.dirty = true;
        }
    }

    pub fn show_page(&mut self, page: Page) {
        if page != self.page {
            self.back.push(self.page);
            self.forward.clear();
            self.enter(page);
        }
    }

    fn enter(&mut self, page: Page) {
        self.page = page;
        self.scroll = 0.0;
        self.popup = None;
        self.drag = None;
        self.focus = Focus::Sidebar;
        self.dirty = true;
    }

    fn go_back(&mut self) {
        if let Some(p) = self.back.pop() {
            self.forward.push(self.page);
            self.enter(p);
        }
    }

    fn go_forward(&mut self) {
        if let Some(p) = self.forward.pop() {
            self.back.push(self.page);
            self.enter(p);
        }
    }

    fn slide(&mut self, row: usize, x: f32, text: &Text) {
        let layout = self.layout(text);
        let Some(p) = layout.rows.get(row) else { return };
        let (Some(key), Control::Slider { min, max, .. }) = (p.row.key, &p.row.control) else { return };
        let t = self.track(p.control);
        let knob = self.px(20.0);
        let f = ((x - t.x - knob / 2.0) / (t.w - knob).max(1.0)).clamp(0.0, 1.0);
        let v = (min + f * (max - min)).round();
        self.change(key, format!("{v}"));
    }

    fn activate(&mut self, row: usize, segment: usize, ctx: &Ctx) {
        let layout = self.layout(&ctx.text);
        let Some(p) = layout.rows.get(row) else { return };
        if !p.row.enabled {
            return;
        }
        match (&p.row.control, p.row.key) {
            (Control::Switch, Some(key)) => {
                let on = !self.values.on(key);
                self.change(key, on.to_string());
            }
            (Control::Segmented(o), Some(key)) => {
                if let Some(c) = o.get(segment) {
                    self.change(key, c.0.to_string());
                }
            }
            (Control::Popup(o), Some(key)) => self.open_popup(row, p.control, o, self.values.get(key).to_string(), ctx),
            (Control::Gallery, Some(key)) => {
                if let Some(w) = self.live.wallpapers.get(segment) {
                    let v = w.value.clone();
                    self.change(key, v);
                }
            }
            (Control::Button { command, .. }, _) => self.events.push(Event::Run(*command)),
            _ => {}
        }
        self.dirty = true;
    }

    fn open_popup(&mut self, row: usize, control: Rect, options: &Choices, current: String, ctx: &Ctx) {
        let entries: Vec<MenuEntry> =
            options.iter().enumerate().map(|(i, c)| MenuEntry::item(c.1, i as u32).checked(c.0 == current)).collect();
        let mut menu = PopupMenu::new(entries, MENU_OWNER, self.scale, ctx);
        menu.limit_height(self.h - self.px(16.0));
        let (bw, bh) = menu.body_size();
        let (ox, oy) = menu.body_offset();
        let selected = options.iter().position(|c| c.0 == current).unwrap_or(0) as f32;
        let x = (control.x + control.w - bw).clamp(self.px(8.0), (self.w - bw - self.px(8.0)).max(self.px(8.0)));
        let y = (control.center().1 - self.px(5.0 + 11.0 + 22.0 * selected))
            .clamp(self.px(8.0), (self.h - bh - self.px(8.0)).max(self.px(8.0)));
        self.popup = Some(Popup { menu, row, at: ((x - ox as f32).round(), (y - oy as f32).round()) });
        self.dirty = true;
    }

    pub fn menu_open(&self) -> bool {
        self.popup.is_some()
    }

    pub fn animating(&self) -> bool {
        self.popup.as_ref().is_some_and(|p| p.menu.animating())
    }

    pub fn update(&mut self, dt: f32) {
        let Some(p) = &mut self.popup else { return };
        p.menu.update(dt);
        self.dirty = true;
        self.pump_menu();
    }

    fn pump_menu(&mut self) {
        let Some(p) = &mut self.popup else { return };
        let row = p.row;
        let picks: Vec<u32> =
            p.menu.events.drain(..).filter_map(|e| if let MenuEvent::Pick(t) = e { Some(t) } else { None }).collect();
        let done = p.menu.finished();
        for t in picks {
            if let Some(r) = self.rows().get(row)
                && let (Control::Popup(o), Some(key)) = (&r.control, r.key)
                && let Some(c) = o.get(t as usize)
            {
                self.change(key, c.0.to_string());
            }
        }
        if done {
            self.popup = None;
            self.dirty = true;
        }
    }

    // -- pointer --------------------------------------------------------

    pub fn mouse_move(&mut self, x: f32, y: f32, text: &Text) {
        if let Some(p) = &mut self.popup {
            p.menu.mouse_move(x - p.at.0, y - p.at.1);
            self.dirty = true;
            return;
        }
        if let Some(row) = self.drag {
            self.slide(row, x, text);
            return;
        }
        let hit = self.hit(x, y, text);
        if hit != self.hover {
            self.hover = hit;
            self.dirty = true;
        }
    }

    pub fn mouse_leave(&mut self) {
        if let Some(p) = &mut self.popup {
            p.menu.mouse_leave();
        }
        self.hover = Hit::None;
        self.dirty = true;
    }

    pub fn mouse_down(&mut self, x: f32, y: f32, ctx: &Ctx) {
        self.keyboard = false;
        self.dirty = true;
        if let Some(p) = &self.popup {
            let (ox, oy) = p.menu.body_offset();
            let (bw, bh) = p.menu.body_size();
            if !Rect::new(p.at.0 + ox as f32, p.at.1 + oy as f32, bw, bh).contains(x, y) {
                self.popup = None;
            }
            return;
        }
        self.pressed = self.hit(x, y, &ctx.text);
        if let Hit::Control(row, _) = self.pressed {
            self.focus = Focus::Row(row);
            if self.rows().get(row).is_some_and(|r| matches!(r.control, Control::Slider { .. })) {
                self.drag = Some(row);
                self.slide(row, x, &ctx.text);
            }
        }
    }

    pub fn mouse_up(&mut self, x: f32, y: f32, ctx: &Ctx) {
        self.dirty = true;
        if let Some(p) = &mut self.popup {
            p.menu.mouse_up(x - p.at.0, y - p.at.1);
            self.pump_menu();
            return;
        }
        let pressed = std::mem::replace(&mut self.pressed, Hit::None);
        if self.drag.take().is_some() || pressed != self.hit(x, y, &ctx.text) {
            return;
        }
        match pressed {
            Hit::Light(0) => self.events.push(Event::Close),
            Hit::Light(1) => self.events.push(Event::Minimize),
            Hit::Light(_) => self.events.push(Event::Zoom),
            Hit::Page(i) => {
                if let Some(&p) = PAGES.get(i) {
                    self.show_page(p);
                }
            }
            Hit::Back => self.go_back(),
            Hit::Forward => self.go_forward(),
            Hit::Control(row, seg) => self.activate(row, seg, ctx),
            Hit::None | Hit::Caption => {}
        }
    }

    /// The capture was lost: nothing stays held.
    pub fn cancel(&mut self) {
        self.drag = None;
        self.pressed = Hit::None;
    }

    /// `delta` in wheel units, 120 per notch, positive away from the user.
    pub fn wheel(&mut self, delta: f32, text: &Text) {
        if let Some(p) = &mut self.popup {
            p.menu.wheel(delta);
            self.dirty = true;
            return;
        }
        let v = (self.scroll - delta / 120.0 * self.px(WHEEL_STEP)).clamp(0.0, self.max_scroll(text));
        if v != self.scroll {
            self.scroll = v.round();
            self.hover = Hit::None;
            self.dirty = true;
        }
    }

    // -- keyboard -------------------------------------------------------

    fn focusable(&self) -> Vec<Focus> {
        let rows = self.rows();
        std::iter::once(Focus::Sidebar)
            .chain(
                rows.iter()
                    .enumerate()
                    .filter(|(_, r)| r.enabled && !matches!(r.control, Control::Info(_) | Control::Usage { .. }))
                    .map(|(i, _)| Focus::Row(i)),
            )
            .collect()
    }

    fn step_focus(&mut self, by: isize, wrap: bool, text: &Text) {
        let all = self.focusable();
        let n = all.len() as isize;
        let at = all.iter().position(|&f| f == self.focus).unwrap_or(0) as isize;
        let next = if wrap { (at + by).rem_euclid(n) } else { (at + by).clamp(0, n - 1) };
        self.focus = all[next as usize];
        self.reveal(text);
    }

    fn reveal(&mut self, text: &Text) {
        let Focus::Row(i) = self.focus else { return };
        let layout = self.layout(text);
        let Some(p) = layout.rows.get(i) else { return };
        let view = self.viewport();
        let pad = self.px(HEADER_H);
        let mut v = self.scroll;
        if p.rect.y - pad < view.y {
            v -= view.y - (p.rect.y - pad);
        } else if p.rect.y + p.rect.h + pad > view.y + view.h {
            v += p.rect.y + p.rect.h + pad - (view.y + view.h);
        }
        self.scroll = v.clamp(0.0, self.max_scroll(text)).round();
    }

    pub fn focus(&self) -> Focus {
        self.focus
    }

    /// The host sends Space as `Key::Enter`.
    pub fn key(&mut self, key: Key, mods: Mods, ctx: &Ctx) {
        self.dirty = true;
        if let Some(p) = &mut self.popup {
            if key == Key::Escape || key == Key::Tab {
                self.popup = None;
            } else {
                p.menu.key(key);
                self.pump_menu();
            }
            return;
        }
        self.keyboard = true;
        match key {
            Key::Tab => self.step_focus(if mods.shift { -1 } else { 1 }, true, &ctx.text),
            Key::Left if mods.alt => self.go_back(),
            Key::Right if mods.alt => self.go_forward(),
            Key::Up | Key::Down => {
                let by: isize = if key == Key::Up { -1 } else { 1 };
                if self.focus == Focus::Sidebar {
                    let at = PAGES.iter().position(|&p| p == self.page).unwrap_or(0) as isize;
                    self.show_page(PAGES[(at + by).clamp(0, PAGES.len() as isize - 1) as usize]);
                } else {
                    self.step_focus(by, false, &ctx.text);
                }
            }
            Key::Left | Key::Right => {
                let forward = key == Key::Right;
                let Focus::Row(i) = self.focus else {
                    if forward {
                        self.step_focus(1, false, &ctx.text);
                    }
                    return;
                };
                let Some(r) = self.rows().into_iter().nth(i) else { return };
                let Some(k) = r.key else { return };
                match r.control {
                    Control::Slider { min, max, .. } => {
                        let by = if mods.shift { 10.0 } else { 2.0 };
                        let v = self.values.number(k, min, max).round() + if forward { by } else { -by };
                        self.change(k, format!("{}", v.clamp(min, max)));
                    }
                    Control::Segmented(o) => {
                        let at = o.iter().position(|c| c.0 == self.values.get(k)).unwrap_or(0);
                        let next = if forward { (at + 1).min(o.len() - 1) } else { at.saturating_sub(1) };
                        self.change(k, o[next].0.to_string());
                    }
                    Control::Gallery => {
                        let n = self.live.wallpapers.len();
                        if n > 0 {
                            let at = self.live.wallpapers.iter().position(|w| w.value == self.values.get(k)).unwrap_or(0);
                            let next = if forward { (at + 1).min(n - 1) } else { at.saturating_sub(1) };
                            let v = self.live.wallpapers[next].value.clone();
                            self.change(k, v);
                        }
                    }
                    Control::Switch => self.change(k, forward.to_string()),
                    _ => {}
                }
            }
            Key::Enter => {
                if let Focus::Row(i) = self.focus {
                    let seg = self.rows().get(i).map_or(0, |r| match (&r.control, r.key) {
                        (Control::Segmented(o), Some(k)) => {
                            (o.iter().position(|c| c.0 == self.values.get(k)).unwrap_or(0) + 1) % o.len().max(1)
                        }
                        (Control::Gallery, Some(k)) => {
                            let n = self.live.wallpapers.len().max(1);
                            (self.live.wallpapers.iter().position(|w| w.value == self.values.get(k)).unwrap_or(0) + 1) % n
                        }
                        _ => 0,
                    });
                    self.activate(i, seg, ctx);
                }
            }
            Key::Escape => self.focus = Focus::Sidebar,
            _ => {}
        }
    }

    // -- drawing --------------------------------------------------------

    pub fn draw(&mut self, pm: &mut Pixmap, ctx: &Ctx) {
        let p = Pal::new(ctx.theme.dark);
        pm.fill(p.window);
        let layout = self.layout(&ctx.text);
        self.scroll = self.scroll.min((layout.height - self.viewport().h).max(0.0));
        let layout = self.layout(&ctx.text);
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
        let fs = self.px(FONT);
        for (i, &page) in PAGES.iter().enumerate() {
            let row = self.page_row(i);
            let current = page == self.page;
            if current {
                rounded(pm, row, 8.0 * s, if self.active { p.accent } else { p.inactive_pill });
            } else if self.hover == Hit::Page(i) {
                rounded(pm, row, 8.0 * s, p.hover);
            }
            if current && self.keyboard && self.focus == Focus::Sidebar {
                stroke(pm, grow(row, 2.0 * s), 10.0 * s, fade(p.accent, 0.55), 2.5 * s);
            }
            let cy = row.center().1;
            let d = (SB_TILE * s).round().min(row.h - 4.0 * s);
            let tile = Rect::new(row.x + self.px(6.0), (cy - d / 2.0).round(), d, d);
            rounded(pm, tile, 5.0 * s, page.tile());
            tile_glyph(pm, page, tile);
            let tx = tile.x + tile.w + self.px(8.0);
            let name = ctx.text.ellipsize(page.title(), fs, Weight::Regular, row.x + row.w - tx - self.px(4.0));
            let color = if current && self.active { rgba(255, 255, 255, 1.0) } else { p.label };
            ctx.text.draw(pm, &name, tx.round(), baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
        }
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
        let x = nav.x + nav.w + self.px(14.0);
        let title = ctx.text.ellipsize(self.page.title(), fs, Weight::Bold, self.w - x - self.px(MARGIN));
        ctx.text.draw(pm, &title, x.round(), baseline(&ctx.text, self.px(LIGHT_CY), fs), fs, Weight::Bold, p.label, None);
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

    fn draw_page(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, layout: &PageLayout) {
        let s = self.scale;
        let fs = self.px(FONT);
        for card in &layout.cards {
            if let Some((title, cy)) = &card.title {
                ctx.text.draw(pm, title, card.rect.x + self.px(PAD), baseline(&ctx.text, *cy, fs), fs, Weight::Bold, p.label, None);
            }
            rounded(pm, card.rect, CARD_R * s, p.card);
            stroke(pm, card.rect, CARD_R * s, p.card_edge, s.max(1.0));
            for i in card.rows.clone().skip(1) {
                let r = layout.rows[i].rect;
                gfx::fill_rect(pm, r.x + self.px(PAD), r.y.round(), r.w - self.px(2.0 * PAD), s.max(1.0).floor(), p.separator);
            }
        }
        for (i, placed) in layout.rows.iter().enumerate() {
            self.draw_row(pm, ctx, p, i, placed);
        }
        let view = self.viewport();
        if layout.height > view.h && view.h > 0.0 {
            let len = (view.h * view.h / layout.height).max(self.px(30.0));
            let y = view.y + (view.h - len) * self.scroll / (layout.height - view.h);
            let bar = Rect::new(self.w - self.px(8.0), y + self.px(2.0), self.px(5.0), len - self.px(4.0));
            rounded(pm, bar, bar.w / 2.0, p.scrollbar);
        }
    }

    fn draw_gallery(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, i: usize, rect: Rect) {
        let s = self.scale;
        let fs = self.px(11.5);
        let current = self.values.get("wallpaper");
        for (n, w) in self.live.wallpapers.iter().enumerate() {
            let t = self.thumb(rect, n);
            if t.y > self.h || t.y + t.h + self.px(THUMB_LABEL) < 0.0 {
                continue;
            }
            let chosen = w.value == current;
            if let Some(img) = &w.thumb {
                cover(pm, img.base(), t);
                // Round the thumbnail's corners by repainting them in the card colour.
                mask_corners(pm, t, 9.0 * s, p.card);
            } else {
                rounded(pm, t, 9.0 * s, p.button);
            }
            stroke(pm, t, 9.0 * s, p.edge, s.max(1.0));
            if chosen {
                stroke(pm, grow(t, 3.5 * s), 12.0 * s, p.accent, 2.5 * s);
            } else if self.hover == Hit::Control(i, n) {
                stroke(pm, grow(t, 2.5 * s), 11.0 * s, fade(p.accent, 0.4), 2.0 * s);
            }
            let name = ctx.text.ellipsize(&w.label, fs, Weight::Regular, t.w);
            let tw = ctx.text.measure(&name, fs, Weight::Regular);
            let cy = t.y + t.h + self.px(THUMB_LABEL / 2.0 + 2.0);
            let color = if chosen { p.label } else { p.secondary };
            ctx.text.draw(pm, &name, t.x + (t.w - tw) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
        }
    }

    fn draw_row(&self, pm: &mut Pixmap, ctx: &Ctx, p: &Pal, i: usize, placed: &Placed) {
        let s = self.scale;
        let fs = self.px(FONT);
        let Placed { row, rect, control, note } = placed;
        if row.control == Control::Gallery {
            self.draw_gallery(pm, ctx, p, i, *rect);
            return;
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
        let hovered = matches!(self.hover, Hit::Control(r, _) if r == i);
        let value = row.key.map_or("", |k| self.values.get(k));
        match &row.control {
            Control::Switch => {
                let on = value == "true";
                let track = if on { p.accent } else { p.switch_off };
                rounded(pm, c, c.h / 2.0, if row.enabled { track } else { fade(track, 0.45) });
                let (kw, kh) = (self.px(22.0), self.px(16.0));
                let kx = if on { c.x + c.w - kw - self.px(2.0) } else { c.x + self.px(2.0) };
                let knob = Rect::new(kx, c.y + (c.h - kh) / 2.0, kw, kh);
                ctx.shadow(kh / 2.0, 1.5 * s).draw(pm, knob.x, knob.y + 0.5 * s, knob.w, knob.h, rgba(0, 0, 0, 0.18));
                rounded(pm, knob, kh / 2.0, rgba(255, 255, 255, 1.0));
            }
            Control::Segmented(options) => {
                rounded(pm, c, c.h / 2.0, p.button);
                let w = c.w / options.len().max(1) as f32;
                for (n, (v, name)) in options.iter().enumerate() {
                    let seg = Rect::new(c.x + w * n as f32, c.y, w, c.h);
                    let pill = grow(seg, -2.0 * s);
                    if *v == value {
                        ctx.shadow(pill.h / 2.0, 2.0 * s).draw(pm, pill.x, pill.y + s, pill.w, pill.h, rgba(0, 0, 0, 0.14));
                        rounded(pm, pill, pill.h / 2.0, p.chosen);
                    } else if self.hover == Hit::Control(i, n) {
                        rounded(pm, pill, pill.h / 2.0, p.hover);
                    }
                    let tw = ctx.text.measure(name, fs, Weight::Regular);
                    ctx.text.draw(pm, name, seg.x + (w - tw) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Regular, p.label, None);
                }
            }
            Control::Popup(options) => {
                let name = options.iter().find(|o| o.0 == value).map_or(value, |o| o.1);
                let disc = self.px(CHEVRON_D);
                let dx = c.x + c.w - disc / 2.0;
                if let Some(path) = gfx::circle(dx, cy, disc / 2.0) {
                    gfx::fill(pm, &path, if hovered { p.button_hover } else { p.button });
                }
                for d in [-1.0f32, 1.0] {
                    let y = cy + d * 2.2 * s;
                    polyline(pm, &[(dx - 3.0 * s, y), (dx, y + d * 2.8 * s), (dx + 3.0 * s, y)], ink, 1.3 * s);
                }
                let tw = ctx.text.measure(name, fs, Weight::Regular);
                ctx.text.draw(pm, name, c.x + c.w - disc - self.px(8.0) - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, ink, None);
            }
            Control::Slider { min, max, unit } => {
                let t = self.track(c);
                let v = row.key.map_or(*min, |k| self.values.number(k, *min, *max));
                let f = (v - min) / (max - min).max(1.0);
                let (kw, kh) = (self.px(22.0), self.px(16.0));
                let kx = t.x + (t.w - kw) * f;
                rounded(pm, t, t.h / 2.0, p.switch_off);
                let filled = Rect::new(t.x, t.y, (kx - t.x + kw / 2.0).max(t.h), t.h);
                rounded(pm, filled, t.h / 2.0, if row.enabled { p.accent } else { p.tertiary });
                let knob = Rect::new(kx, cy - kh / 2.0, kw, kh);
                ctx.shadow(kh / 2.0, 2.0 * s).draw(pm, knob.x, knob.y + s, knob.w, knob.h, rgba(0, 0, 0, 0.22));
                rounded(pm, knob, kh / 2.0, if row.enabled { rgba(255, 255, 255, 1.0) } else { rgba(200, 200, 204, 1.0) });
                stroke(pm, knob, kh / 2.0, rgba(0, 0, 0, 0.08), 0.75);
                let number = format!("{}{}", v.round(), unit);
                let tw = ctx.text.measure(&number, fs, Weight::Regular);
                let color = if row.enabled { p.secondary } else { p.tertiary };
                ctx.text.draw(pm, &number, t.x - self.px(10.0) - tw, baseline(&ctx.text, cy, fs), fs, Weight::Regular, color, None);
            }
            Control::Button { label, .. } => {
                rounded(pm, c, c.h / 2.0, if hovered { p.button_hover } else { p.button });
                let tw = ctx.text.measure(label, fs, Weight::Regular);
                ctx.text.draw(pm, label, c.x + (c.w - tw) / 2.0, baseline(&ctx.text, cy, fs), fs, Weight::Regular, ink, None);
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
                    rounded(pm, fill, bar.h / 2.0, if *used > 0.9 { rgba(255, 69, 58, 1.0) } else { p.accent });
                }
                let nf = self.px(NOTE_FONT);
                let tw = ctx.text.measure(text, nf, Weight::Regular);
                ctx.text.draw(pm, text, c.x + c.w - tw, baseline(&ctx.text, cy - self.px(7.0), nf), nf, Weight::Regular, p.secondary, None);
            }
            Control::Gallery => {}
        }
        if self.keyboard && self.focus == Focus::Row(i) {
            stroke(pm, grow(c, 3.0 * s), (c.h / 2.0).min(10.0 * s) + 3.0 * s, fade(p.accent, 0.55), 2.5 * s);
        }
    }
}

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
    hover: Color,
    inactive_pill: Color,
    switch_off: Color,
    button: Color,
    button_hover: Color,
    chosen: Color,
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
            hover: ink(0.05),
            inactive_pill: ink(if dark { 0.12 } else { 0.09 }),
            switch_off: if dark { rgba(74, 74, 78, 1.0) } else { rgba(224, 224, 228, 1.0) },
            button: ink(if dark { 0.10 } else { 0.06 }),
            button_hover: ink(if dark { 0.16 } else { 0.11 }),
            chosen: if dark { rgba(108, 108, 112, 1.0) } else { rgba(255, 255, 255, 1.0) },
            light_off: ink(if dark { 0.18 } else { 0.13 }),
            scrollbar: ink(0.28),
        }
    }
}

fn baseline(text: &Text, cy: f32, size: f32) -> f32 {
    (cy + text.cap_height(size) / 2.0).round()
}

fn grow(r: Rect, by: f32) -> Rect {
    Rect::new(r.x - by, r.y - by, r.w + 2.0 * by, r.h + 2.0 * by)
}

fn rounded(pm: &mut Pixmap, r: Rect, radius: f32, color: Color) {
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
    let mut paint = Paint::default();
    paint.shader = tiny_skia::Pattern::new(
        src.as_ref(),
        tiny_skia::SpreadMode::Pad,
        tiny_skia::FilterQuality::Bilinear,
        1.0,
        Transform::from_row(k, 0.0, 0.0, k, dx, dy),
    );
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

fn stroke(pm: &mut Pixmap, r: Rect, radius: f32, color: Color, width: f32) {
    let h = width / 2.0;
    if let Some(p) = gfx::surface(r.x + h, r.y + h, r.w - width, r.h - width, radius - h) {
        gfx::stroke(pm, &p, color, width);
    }
}

fn polyline(pm: &mut Pixmap, pts: &[(f32, f32)], color: Color, width: f32) {
    let mut b = tiny_skia::PathBuilder::new();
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

/// The white mark on a sidebar tile.
fn tile_glyph(pm: &mut Pixmap, page: Page, t: Rect) {
    let u = t.w / 20.0;
    let white = rgba(255, 255, 255, 0.96);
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
    let frame = |pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32| {
        let (x, y) = at(x, y);
        stroke(pm, Rect::new(x, y, w * u, h * u), 2.5 * u, white, 1.4 * u);
    };
    match page {
        Page::Appearance => {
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
        Page::Wallpaper => {
            frame(pm, 3.5, 4.5, 13.0, 11.0);
            line(pm, &[(4.5, 13.5), (8.0, 9.8), (10.5, 12.2), (12.5, 10.6), (15.5, 13.5)]);
            dot(pm, 13.0, 7.8, 1.2);
        }
        Page::Dock => {
            frame(pm, 3.5, 4.5, 13.0, 11.0);
            line(pm, &[(7.0, 12.4), (13.0, 12.4)]);
        }
        Page::Display => {
            frame(pm, 3.0, 4.0, 14.0, 9.5);
            line(pm, &[(7.0, 16.0), (13.0, 16.0)]);
            line(pm, &[(10.0, 14.0), (10.0, 16.0)]);
        }
        Page::Sound => {
            line(pm, &[(4.0, 8.2), (6.5, 8.2), (10.0, 5.0), (10.0, 15.0), (6.5, 11.8), (4.0, 11.8), (4.0, 8.2)]);
            line(pm, &[(12.4, 8.0), (13.4, 10.0), (12.4, 12.0)]);
            line(pm, &[(14.4, 6.2), (16.2, 10.0), (14.4, 13.8)]);
        }
        Page::Network => {
            ring(pm, 10.0, 10.0, 6.2);
            line(pm, &[(3.8, 10.0), (16.2, 10.0)]);
            line(pm, &[(10.0, 3.8), (7.6, 7.0), (7.6, 13.0), (10.0, 16.2), (12.4, 13.0), (12.4, 7.0), (10.0, 3.8)]);
        }
        Page::Keyboard => {
            frame(pm, 2.8, 5.5, 14.4, 9.0);
            for x in [6.0, 8.7, 11.3, 14.0] {
                dot(pm, x, 8.5, 0.8);
            }
            line(pm, &[(7.0, 11.8), (13.0, 11.8)]);
        }
        Page::Files => {
            line(pm, &[(3.8, 14.8), (3.8, 5.2), (8.2, 5.2), (10.0, 7.0), (16.2, 7.0), (16.2, 14.8), (3.8, 14.8)]);
        }
        Page::Users => {
            ring(pm, 10.0, 7.2, 2.8);
            line(pm, &[(4.8, 16.0), (5.8, 12.8), (8.2, 11.8), (11.8, 11.8), (14.2, 12.8), (15.2, 16.0)]);
        }
        Page::Storage => {
            frame(pm, 3.0, 6.0, 14.0, 8.0);
            dot(pm, 13.6, 10.0, 1.1);
            line(pm, &[(5.8, 10.0), (9.5, 10.0)]);
        }
        Page::About => {
            let (x, y) = at(10.0, 10.0);
            glyphs::gear(pm, x - 7.0 * u, y - 7.0 * u, 14.0 * u, white);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::Strings;
    use crate::theme::Theme;

    fn ctx() -> Ctx {
        Ctx::new(Text::bundled(), Theme { dark: false }, &Strings::EN)
    }

    fn live() -> Live {
        Live {
            wallpapers: ["drop", "dune"]
                .iter()
                .map(|n| Wallpaper { value: n.to_string(), label: n.to_string(), thumb: None })
                .collect(),
            audio: true,
            ..Live::default()
        }
    }

    fn click(w: &mut SettingsWindow, ctx: &Ctx, x: f32, y: f32) {
        w.mouse_down(x, y, ctx);
        w.mouse_up(x, y, ctx);
    }

    #[test]
    fn every_page_draws_and_fits_small_windows() {
        let ctx = ctx();
        for page in PAGES {
            let mut w = SettingsWindow::new(Values::default(), live());
            w.resize(MIN_W, MIN_H, 1.0);
            w.show_page(page);
            let mut pm = Pixmap::new(MIN_W as u32, MIN_H as u32).unwrap();
            w.draw(&mut pm, &ctx);
            // Every sidebar row stays inside the window.
            let last = w.page_row(PAGES.len() - 1);
            assert!(last.y + last.h <= MIN_H, "{last:?}");
            // Corners are transparent.
            assert_eq!(pm.pixel(0, 0).unwrap().alpha(), 0);
        }
    }

    #[test]
    fn switch_changes_its_key() {
        let ctx = ctx();
        let mut w = SettingsWindow::new(Values::default(), live());
        w.show_page(Page::Files);
        let r = w.layout(&ctx.text).rows[2].rect;
        click(&mut w, &ctx, r.x + 20.0, r.center().1);
        assert_eq!(w.events, vec![Event::Change { key: "files_show_hidden", value: "true".into() }]);
    }

    #[test]
    fn gallery_picks_a_wallpaper() {
        let ctx = ctx();
        let mut w = SettingsWindow::new(Values::default(), live());
        w.show_page(Page::Wallpaper);
        let rect = w.layout(&ctx.text).rows[0].rect;
        let t = w.thumb(rect, 1);
        click(&mut w, &ctx, t.center().0, t.center().1);
        assert_eq!(w.events, vec![Event::Change { key: "wallpaper", value: "dune".into() }]);
    }

    #[test]
    fn volume_slider_is_disabled_while_muted() {
        let mut v = Values::default();
        v.set("muted", "true");
        v.set("volume", "40");
        let g = groups(Page::Sound, &v, &live());
        assert!(!g[0].rows[0].enabled);
    }

    #[test]
    fn no_audio_device_offers_no_control() {
        let g = groups(Page::Sound, &Values::default(), &Live::default());
        assert!(g.iter().flat_map(|g| &g.rows).all(|r| r.key.is_none()));
    }
}
