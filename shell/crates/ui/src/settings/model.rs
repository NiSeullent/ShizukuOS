//! What a settings page is made of. A page implements [`PageSource`]; the
//! window in this module's parent draws it, searches it and keeps its values.
//!
//! Every row must change or report something real: a switch nothing reads is a
//! bug, not a placeholder.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::gfx::Image;

/// The settings as `key = value` text (settings.txt, which the shell reads too).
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

    /// The value of `key`, or "" when nothing set it.
    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", String::as_str)
    }

    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.0.insert(key.to_string(), value.into());
    }

    pub fn remove(&mut self, key: &str) {
        self.0.remove(key);
    }

    pub fn on(&self, key: &str) -> bool {
        self.get(key) == "true"
    }

    /// Fills `key` when the file does not set it.
    pub fn default_to(&mut self, key: &str, value: &str) {
        self.0.entry(key.to_string()).or_insert_with(|| value.to_string());
    }

    /// `key` as a number inside `min..=max`; `min` when it is not one.
    pub fn number(&self, key: &str, min: f32, max: f32) -> f32 {
        self.get(key).parse::<f32>().ok().filter(|v| v.is_finite()).unwrap_or(min).clamp(min, max)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// The sidebar is split into these, in this order, with a gap between them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Section {
    /// Wi-Fi, Bluetooth, wired network.
    Connect,
    /// Appearance, wallpaper, Dock, themes, widgets.
    Personal,
    /// Display, sound, keyboard, mouse, gamepad.
    Devices,
    /// Files, applications.
    Apps,
    /// Accounts, lock screen, privacy, accessibility.
    Account,
    /// Date and time, power, storage, updates, this computer.
    System,
}

/// The white mark on a page's coloured tile.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Appearance,
    Wallpaper,
    Theme,
    Dock,
    Widgets,
    Tablet,
    Display,
    Sound,
    Music,
    Network,
    Wifi,
    Bluetooth,
    Keyboard,
    Mouse,
    Touchpad,
    Gamepad,
    Printer,
    Files,
    Apps,
    Users,
    Lock,
    Privacy,
    Accessibility,
    Notification,
    Clock,
    Language,
    Power,
    Storage,
    Update,
    Recovery,
    Backup,
    Vm,
    About,
    General,
}

#[derive(Clone, Copy, Debug)]
pub struct PageInfo {
    /// Stable name, also what `--settings <id>` opens. "network.wifi" is a
    /// sub-page of "network".
    pub id: &'static str,
    pub title: &'static str,
    /// One sentence shown at the top of the page.
    pub summary: &'static str,
    pub section: Section,
    /// Position inside the section.
    pub order: u32,
    /// Tile colour, 0xRRGGBB.
    pub color: u32,
    pub icon: Icon,
    /// Extra words search finds the page by, space separated.
    pub keywords: &'static str,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Choice {
    pub value: String,
    pub label: String,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Swatch {
    pub value: String,
    pub label: String,
    /// 0xRRGGBB.
    pub color: u32,
}

/// A picture to choose, such as a wallpaper.
#[derive(Clone)]
pub struct Tile {
    pub value: String,
    pub label: String,
    pub image: Option<Rc<Image>>,
}

#[derive(Clone)]
pub enum Control {
    Switch,
    /// A segmented control when the options are few and short, else a menu.
    Choice(Vec<Choice>),
    Slider { min: f32, max: f32, step: f32, unit: String },
    Info(String),
    /// Calls [`PageSource::action`] with the row's key.
    Button { label: String, destructive: bool, confirm: Option<String> },
    /// A one-line field. With `submit` it calls [`PageSource::action`] with the
    /// typed text; without, Enter stores the text under the row's key.
    Text { placeholder: String, secret: bool, submit: Option<String>, max: usize },
    /// Opens another page.
    Link { page: String, value: String },
    /// Used space of a disk, 0..=1, with its caption.
    Usage { used: f32, text: String },
    /// One colour of a few.
    Swatches(Vec<Swatch>),
    /// Pictures in a grid.
    Gallery(Vec<Tile>),
}

#[derive(Clone)]
pub struct Row {
    /// The settings.txt key the control shows, or the action id of a button or
    /// a submitting text field. Empty for rows that only report.
    pub key: String,
    pub label: String,
    /// Explanation under the label.
    pub note: String,
    pub control: Control,
    pub enabled: bool,
}

impl Row {
    fn new(key: impl Into<String>, label: impl Into<String>, control: Control) -> Self {
        Self { key: key.into(), label: label.into(), note: String::new(), control, enabled: true }
    }

    pub fn switch(key: impl Into<String>, label: impl Into<String>) -> Self {
        Self::new(key, label, Control::Switch)
    }

    /// `options` are `(stored value, shown label)`.
    pub fn choice<V: Into<String> + Clone, L: Into<String> + Clone>(
        key: impl Into<String>,
        label: impl Into<String>,
        options: &[(V, L)],
    ) -> Self {
        let options = options.iter().map(|(v, l)| Choice { value: v.clone().into(), label: l.clone().into() }).collect();
        Self::new(key, label, Control::Choice(options))
    }

    pub fn slider(key: impl Into<String>, label: impl Into<String>, min: f32, max: f32, unit: impl Into<String>) -> Self {
        Self::new(key, label, Control::Slider { min, max, step: 1.0, unit: unit.into() })
    }

    pub fn info(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new("", label, Control::Info(value.into()))
    }

    pub fn button(id: impl Into<String>, label: impl Into<String>, button: impl Into<String>) -> Self {
        Self::new(id, label, Control::Button { label: button.into(), destructive: false, confirm: None })
    }

    pub fn text(key: impl Into<String>, label: impl Into<String>, placeholder: impl Into<String>) -> Self {
        let control = Control::Text { placeholder: placeholder.into(), secret: false, submit: None, max: 128 };
        Self::new(key, label, control)
    }

    /// A field with its own button; the text is handed to the action.
    pub fn submit_text(
        id: impl Into<String>,
        label: impl Into<String>,
        placeholder: impl Into<String>,
        button: impl Into<String>,
    ) -> Self {
        let control =
            Control::Text { placeholder: placeholder.into(), secret: false, submit: Some(button.into()), max: 128 };
        Self::new(id, label, control)
    }

    /// A password or PIN field. Never written to settings.txt: its text is only
    /// handed to the action. An empty `button` leaves out the button, for
    /// fields that another field's button reads.
    pub fn secret(
        id: impl Into<String>,
        label: impl Into<String>,
        placeholder: impl Into<String>,
        button: impl Into<String>,
    ) -> Self {
        let control =
            Control::Text { placeholder: placeholder.into(), secret: true, submit: Some(button.into()), max: 128 };
        Self::new(id, label, control)
    }

    pub fn link(label: impl Into<String>, page: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new("", label, Control::Link { page: page.into(), value: value.into() })
    }

    pub fn usage(label: impl Into<String>, used: f32, text: impl Into<String>) -> Self {
        Self::new("", label, Control::Usage { used, text: text.into() })
    }

    /// `colors` are `(stored value, name, 0xRRGGBB)`.
    pub fn swatches(key: impl Into<String>, label: impl Into<String>, colors: &[(&str, &str, u32)]) -> Self {
        let colors = colors
            .iter()
            .map(|&(value, label, color)| Swatch { value: value.to_string(), label: label.to_string(), color })
            .collect();
        Self::new(key, label, Control::Swatches(colors))
    }

    pub fn gallery(key: impl Into<String>, tiles: Vec<Tile>) -> Self {
        Self::new(key, "", Control::Gallery(tiles))
    }

    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    pub fn enabled(mut self, on: bool) -> Self {
        self.enabled = on;
        self
    }

    /// Asks `question` before a button does its work, in red.
    pub fn destructive(mut self, question: impl Into<String>) -> Self {
        if let Control::Button { destructive, confirm, .. } = &mut self.control {
            *destructive = true;
            *confirm = Some(question.into());
        }
        self
    }

    /// Asks `question` before a button does its work.
    pub fn confirm(mut self, question: impl Into<String>) -> Self {
        if let Control::Button { confirm, .. } = &mut self.control {
            *confirm = Some(question.into());
        }
        self
    }

    /// Longest text a field takes, in characters.
    pub fn max_len(mut self, n: usize) -> Self {
        if let Control::Text { max, .. } = &mut self.control {
            *max = n;
        }
        self
    }

    /// Step of a slider.
    pub fn step(mut self, by: f32) -> Self {
        if let Control::Slider { step, .. } = &mut self.control {
            *step = by.max(f32::EPSILON);
        }
        self
    }

    /// Takes the pointer and the keyboard.
    pub(crate) fn interactive(&self) -> bool {
        self.enabled && !matches!(self.control, Control::Info(_) | Control::Usage { .. })
    }

    /// Whether the row's value lives in settings.txt.
    pub(crate) fn stored(&self) -> bool {
        matches!(
            self.control,
            Control::Switch
                | Control::Choice(_)
                | Control::Slider { .. }
                | Control::Swatches(_)
                | Control::Gallery(_)
                | Control::Text { submit: None, .. }
        )
    }
}

#[derive(Clone, Default)]
pub struct Group {
    pub title: Option<String>,
    /// Small text under the card.
    pub footer: Option<String>,
    pub rows: Vec<Row>,
}

impl Group {
    pub fn new(rows: Vec<Row>) -> Self {
        Self { title: None, footer: None, rows }
    }

    pub fn titled(title: impl Into<String>, rows: Vec<Row>) -> Self {
        Self { title: Some(title.into()), footer: None, rows }
    }

    pub fn footer(mut self, text: impl Into<String>) -> Self {
        self.footer = Some(text.into());
        self
    }
}

/// One settings page. Add a file under `shell/crates/apps/src/pages/` and list
/// it in `pages::all()`.
///
/// `groups` must be quick: it runs for drawing and for search. Slow work
/// (scans, downloads, disk walks) belongs on a thread the page owns, with
/// `refresh` picking up its results.
pub trait PageSource {
    fn info(&self) -> PageInfo;

    /// The keys this page owns in settings.txt and their defaults. They fill in
    /// unset values, "reset" returns to them, and only they are applied again
    /// after a restart.
    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[]
    }

    fn groups(&self, values: &Values) -> Vec<Group>;

    /// Makes `key` take effect now. Also called after a restart for every
    /// owned key that settings.txt holds. An error puts the old value back and
    /// is shown on the page. Keys the shell reads need nothing here: it is told
    /// after the file is written.
    fn apply(&mut self, _key: &str, _values: &Values) -> Result<(), String> {
        Ok(())
    }

    /// A button, or a text field's button. `input` is the field's text (empty
    /// for a button); `values` also holds the current text of every field on
    /// the page under its key. Changed values are stored and applied; the
    /// returned message is shown on the page.
    fn action(&mut self, _id: &str, _input: &str, _values: &mut Values) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// Reads what the machine is the truth about (a device's volume) into
    /// `values`, when the window opens or the file changes.
    fn sync(&mut self, _values: &mut Values) {}

    /// Keys whose stored value lives in the system, not in settings.txt: they
    /// are not applied again at sign-in.
    fn kept_by_system(&self) -> &[&str] {
        &[]
    }

    /// Called when the page is shown and then about once a second; `true`
    /// redraws.
    fn refresh(&mut self) -> bool {
        false
    }
}
