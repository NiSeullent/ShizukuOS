//! The ShizukuOS Settings window, Korean first: a glass sidebar of pages with a
//! search field, and on the right the page's title card and grouped rows.
//!
//! The pages are [`PageSource`]s the host supplies; this module draws them,
//! searches them, keeps their values and applies each change at once. The host
//! feeds input in window pixels and carries out the [`Event`]s: it writes each
//! changed key to settings.txt, which the shell reads too.

mod draw;
mod icons;
mod layout;
mod model;
mod search;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

pub(crate) use draw::round_corners;
pub use layout::{Card, PageLayout, Placed, Rect};
pub use model::{Choice, Control, Group, Icon, PageInfo, PageSource, Row, Section, Swatch, Tile, Values};

use layout::{HEADER_H, PAD, WHEEL_STEP};

use crate::files::field::Field;
use crate::menu::{MenuEntry, MenuEvent, PopupMenu};
use crate::text::Text;
use crate::{Ctx, Key, Mods};

pub const WINDOW_W: f32 = 780.0;
pub const WINDOW_H: f32 = 620.0;
pub const MIN_W: f32 = 640.0;
pub const MIN_H: f32 = 420.0;
pub const TITLE: &str = "설정";

/// Corner radius of the window itself, drawn by its own alpha.
pub const WINDOW_R: f32 = 20.0;

const MENU_OWNER: u32 = 0x5E77;
const FLASH_S: f32 = 1.8;
/// Action ids the window handles itself.
const RESET_PAGE: &str = "shz.reset_page";
/// A page offers "reset everything" with a button of this id.
pub const RESET_ALL: &str = "shz.reset_all";

#[derive(Clone, PartialEq, Debug)]
pub enum Event {
    /// The change has taken effect; store it.
    Change { key: String, value: String },
    Close,
    Minimize,
    Zoom,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hit {
    None,
    /// The window is dragged from here.
    Caption,
    Light(usize),
    /// An entry of the sidebar, in its order.
    Page(usize),
    Back,
    Forward,
    /// The parent's name before a sub-page's title.
    Crumb,
    Search,
    SearchClear,
    /// Control of a row; the segment, swatch or picture index.
    Control(usize, usize),
    /// The button after a text field.
    Button(usize),
    ConfirmOk,
    ConfirmCancel,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Focus {
    Sidebar,
    Search,
    Row(usize),
}

struct Popup {
    menu: PopupMenu,
    key: String,
    values: Vec<String>,
    at: (f32, f32),
}

/// A question before a destructive button does its work.
struct Confirm {
    question: String,
    button: String,
    destructive: bool,
    id: String,
    input: String,
    /// The keyboard is on the action rather than on "취소".
    on_ok: bool,
}

struct Edit {
    key: String,
    field: Field,
    secret: bool,
    max: usize,
}

pub struct SettingsWindow {
    pub values: Values,
    /// The compositor blurs what is behind the sidebar; draw it translucent.
    pub glass: bool,
    /// Rounded corners drawn by alpha (off when maximized).
    pub rounded: bool,
    pub active: bool,
    pub dirty: bool,
    pub events: Vec<Event>,

    pages: Vec<Box<dyn PageSource>>,
    infos: Vec<PageInfo>,
    /// Top-level pages in sidebar order.
    order: Vec<usize>,
    cur: usize,
    back: Vec<usize>,
    forward: Vec<usize>,
    scroll: f32,
    side_scroll: f32,
    w: f32,
    h: f32,
    scale: f32,
    hover: Hit,
    pressed: Hit,
    focus: Focus,
    keyboard: bool,
    drag: Option<String>,
    popup: Option<Popup>,
    confirm: Option<Confirm>,
    notice: Option<(usize, String, bool)>,
    search: Field,
    results: Vec<Group>,
    edit: Option<Edit>,
    /// Text typed into fields of the page shown, not yet stored.
    drafts: BTreeMap<String, String>,
    /// The row a search result led to, lit for a moment.
    flash: Option<(String, f32)>,
}

impl SettingsWindow {
    /// `values` is settings.txt as read; the pages' defaults fill the rest.
    pub fn new(pages: Vec<Box<dyn PageSource>>, values: Values) -> Self {
        assert!(!pages.is_empty(), "Settings needs a page");
        let infos: Vec<PageInfo> = pages.iter().map(|p| p.info()).collect();
        let mut order: Vec<usize> = (0..infos.len()).filter(|&i| !infos[i].id.contains('.')).collect();
        order.sort_by_key(|&i| (infos[i].section, infos[i].order));
        let cur = order.first().copied().unwrap_or(0);
        let mut win = Self {
            values: Values::default(),
            glass: false,
            rounded: true,
            active: true,
            dirty: true,
            events: Vec::new(),
            pages,
            infos,
            order,
            cur,
            back: Vec::new(),
            forward: Vec::new(),
            scroll: 0.0,
            side_scroll: 0.0,
            w: WINDOW_W,
            h: WINDOW_H,
            scale: 1.0,
            hover: Hit::None,
            pressed: Hit::None,
            focus: Focus::Sidebar,
            keyboard: false,
            drag: None,
            popup: None,
            confirm: None,
            notice: None,
            search: Field::default(),
            results: Vec::new(),
            edit: None,
            drafts: BTreeMap::new(),
            flash: None,
        };
        win.values = win.completed(values);
        win.pages[cur].refresh();
        win
    }

    fn completed(&mut self, mut values: Values) -> Values {
        for page in &mut self.pages {
            for (k, d) in page.defaults() {
                values.default_to(k, d);
            }
            page.sync(&mut values);
        }
        values
    }

    pub fn resize(&mut self, w: f32, h: f32, scale: f32) {
        (self.w, self.h, self.scale) = (w, h, scale);
        self.popup = None;
        self.side_scroll = self.side_scroll.min(self.max_side_scroll()).max(0.0);
        self.dirty = true;
    }

    /// Fresh values from the file. A slider in the hand keeps its value.
    pub fn set_values(&mut self, values: Values) {
        let mut values = self.completed(values);
        if let Some(key) = &self.drag {
            values.set(key, self.values.get(key));
        }
        if values != self.values {
            self.values = values;
            self.popup = None;
            self.refresh_results();
            self.dirty = true;
        }
    }

    /// Lets the page shown pick up what changed on the machine.
    pub fn refresh(&mut self) {
        if self.popup.is_some() || self.drag.is_some() || self.confirm.is_some() {
            return;
        }
        let cur = self.cur;
        let focused = self.focused_key();
        let mut changed = self.pages[cur].refresh();
        let mut values = self.values.clone();
        self.pages[cur].sync(&mut values);
        if values != self.values {
            self.values = values;
            changed = true;
        }
        if changed {
            self.refocus(focused);
            self.refresh_results();
            self.dirty = true;
        }
    }

    /// Shows the outcome of something on the current page.
    pub fn notify(&mut self, text: impl Into<String>, error: bool) {
        self.notice = Some((self.cur, text.into(), error));
        self.dirty = true;
    }

    /// The id of the page shown.
    pub fn page(&self) -> &'static str {
        self.infos[self.cur].id
    }

    pub fn page_ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.infos.iter().map(|i| i.id)
    }

    pub fn info(&self) -> &PageInfo {
        &self.infos[self.cur]
    }

    fn index_of(&self, id: &str) -> Option<usize> {
        self.infos.iter().position(|i| i.id.eq_ignore_ascii_case(id))
    }

    fn parent_of(&self, i: usize) -> Option<usize> {
        let (parent, _) = self.infos[i].id.rsplit_once('.')?;
        self.index_of(parent)
    }

    /// The sidebar entry of a page or of the sub-page's top parent.
    fn entry_of(&self, i: usize) -> Option<usize> {
        let top = self.infos[i].id.split('.').next().unwrap_or_default();
        self.order.iter().position(|&o| self.infos[o].id == top)
    }

    /// Whether the key is owned by some page's defaults, and by which.
    fn owner_of(&self, key: &str) -> usize {
        let owns = |p: &dyn PageSource| p.defaults().iter().any(|(k, _)| *k == key);
        if owns(self.pages[self.cur].as_ref()) {
            return self.cur;
        }
        self.pages.iter().position(|p| owns(p.as_ref())).unwrap_or(self.cur)
    }

    // -- the rows shown -------------------------------------------------

    pub fn searching(&self) -> bool {
        !self.search.is_empty()
    }

    /// The page's groups, or the search results.
    fn shown_groups(&self) -> Vec<Group> {
        if self.searching() {
            return self.results.clone();
        }
        let page = &self.pages[self.cur];
        let mut groups = page.groups(&self.values);
        let linked = |id: &str| {
            groups.iter().flat_map(|g| &g.rows).any(|r| matches!(&r.control, Control::Link { page, .. } if page == id))
        };
        let me = self.cur;
        let mut children: Vec<usize> = (0..self.infos.len())
            .filter(|&i| self.parent_of(i) == Some(me) && !linked(self.infos[i].id))
            .collect();
        children.sort_by_key(|&i| self.infos[i].order);
        if !children.is_empty() {
            let rows =
                children.iter().map(|&i| Row::link(self.infos[i].title, self.infos[i].id, "").note(self.infos[i].summary));
            groups.push(Group::new(rows.collect()));
        }
        let changed = page.defaults().iter().any(|(k, d)| self.values.get(k) != *d);
        if changed {
            let row = Row::button(RESET_PAGE, "이 페이지의 설정", "기본값으로 되돌리기")
                .confirm("이 페이지의 설정을 처음 값으로 되돌릴까요?");
            groups.push(Group::new(vec![row]));
        }
        groups
    }

    fn rows(&self) -> Vec<Row> {
        self.shown_groups().into_iter().flat_map(|g| g.rows).collect()
    }

    /// The key of the row the keyboard is on.
    fn focused_key(&self) -> Option<String> {
        let Focus::Row(i) = self.focus else { return None };
        self.rows().into_iter().nth(i).map(|r| r.key).filter(|k| !k.is_empty())
    }

    /// Rows can appear and go with a value: the focus stays on its own.
    fn refocus(&mut self, key: Option<String>) {
        let (Some(key), Focus::Row(i)) = (key, self.focus) else { return };
        let rows = self.rows();
        if rows.get(i).is_none_or(|r| r.key != key) {
            self.focus = rows.iter().position(|r| r.key == key).map_or(Focus::Sidebar, Focus::Row);
        }
    }

    fn refresh_results(&mut self) {
        self.results.clear();
        let needle = search::fold(&self.search.text());
        if needle.is_empty() {
            return;
        }
        // Sidebar order, each page followed by its sub-pages.
        let mut pages = Vec::new();
        for &top in &self.order {
            pages.push(top);
            let id = self.infos[top].id;
            pages.extend((0..self.infos.len()).filter(|&i| {
                self.infos[i].id.strip_prefix(id).is_some_and(|rest| rest.starts_with('.'))
            }));
        }
        let mut found: Vec<(u8, Row)> = Vec::new();
        for i in pages {
            let info = self.infos[i];
            let title = search::find(info.title, &needle);
            let page_rank = match title {
                Some(true) => Some(0),
                Some(false) => Some(2),
                None => search::find(info.keywords, &needle)
                    .or_else(|| search::find(info.summary, &needle))
                    .map(|_| 4),
            };
            if let Some(rank) = page_rank {
                found.push((rank, Row::link(info.title, info.id, "").note(info.summary)));
            }
            for group in self.pages[i].groups(&self.values) {
                for row in group.rows {
                    // The page's own entry already says it.
                    if row.label.is_empty() || (page_rank.is_some() && row.label == info.title) {
                        continue;
                    }
                    let in_choices = match &row.control {
                        Control::Choice(c) => c.iter().any(|c| search::find(&c.label, &needle).is_some()),
                        _ => false,
                    };
                    let rank = match search::find(&row.label, &needle) {
                        Some(true) => 1,
                        Some(false) => 3,
                        None if in_choices || search::find(&row.note, &needle).is_some() => 5,
                        None => continue,
                    };
                    let path = match &group.title {
                        Some(g) => format!("{} › {g}", info.title),
                        None => info.title.to_string(),
                    };
                    let mut hit = Row::link(row.label.clone(), info.id, "").note(path);
                    hit.key = row.label;
                    found.push((rank, hit));
                }
            }
        }
        found.sort_by_key(|f| f.0);
        let rows: Vec<Row> = found.into_iter().take(40).map(|f| f.1).collect();
        self.results = vec![if rows.is_empty() {
            Group::new(vec![Row::info("검색 결과가 없습니다", "")])
        } else {
            Group::new(rows)
        }];
    }

    fn set_search(&mut self, text: &str) {
        self.search.set_text(text);
        self.search_changed();
    }

    fn search_changed(&mut self) {
        self.refresh_results();
        self.scroll = 0.0;
        self.popup = None;
        self.edit = None;
        self.hover = Hit::None;
        self.dirty = true;
    }

    /// Ctrl+F.
    pub fn find(&mut self) {
        if self.confirm.is_some() {
            return;
        }
        self.popup = None;
        self.edit = None;
        self.focus = Focus::Search;
        self.search.select_all();
        self.keyboard = true;
        self.dirty = true;
    }

    // -- navigation -----------------------------------------------------

    /// Opens a page by id; `false` when there is none of that name.
    pub fn show_page(&mut self, id: &str) -> bool {
        let Some(i) = self.index_of(id) else { return false };
        self.open(i);
        true
    }

    fn open(&mut self, page: usize) {
        if page != self.cur {
            self.back.push(self.cur);
            self.forward.clear();
        }
        self.enter(page);
    }

    fn enter(&mut self, page: usize) {
        self.cur = page;
        self.scroll = 0.0;
        self.popup = None;
        self.confirm = None;
        self.drag = None;
        self.edit = None;
        self.drafts.clear();
        self.flash = None;
        self.search.set_text("");
        self.results.clear();
        self.focus = Focus::Sidebar;
        self.hover = Hit::None;
        self.pages[page].refresh();
        self.pages[page].sync(&mut self.values);
        self.reveal_entry();
        self.dirty = true;
    }

    fn reveal_entry(&mut self) {
        let Some(i) = self.entry_of(self.cur) else { return };
        let area = self.list_area();
        let r = self.page_row(i);
        let mut v = self.side_scroll;
        if r.y < area.y {
            v -= area.y - r.y;
        } else if r.y + r.h > area.y + area.h {
            v += r.y + r.h - (area.y + area.h);
        }
        self.side_scroll = v.clamp(0.0, self.max_side_scroll()).round();
    }

    fn go_back(&mut self) {
        if let Some(p) = self.back.pop() {
            self.forward.push(self.cur);
            self.enter(p);
        }
    }

    fn go_forward(&mut self) {
        if let Some(p) = self.forward.pop() {
            self.back.push(self.cur);
            self.enter(p);
        }
    }

    /// Opens the page of a search result and lights its row.
    fn open_result(&mut self, page: &str, label: String, text: &Text) {
        let Some(i) = self.index_of(page) else { return };
        self.open(i);
        if label.is_empty() {
            return;
        }
        let layout = self.layout(text);
        if let Some(row) = layout.rows.iter().position(|p| p.row.label == label) {
            if layout.rows[row].row.interactive() {
                self.focus = Focus::Row(row);
            }
            self.reveal(row, text);
            self.flash = Some((label, FLASH_S));
        }
    }

    // -- changes --------------------------------------------------------

    /// Applies a value; if the page refuses it the old one stays.
    fn change(&mut self, key: &str, value: String) -> bool {
        if self.values.has(key) && self.values.get(key) == value {
            return true;
        }
        let owner = self.owner_of(key);
        let focused = self.focused_key();
        let old = self.values.has(key).then(|| self.values.get(key).to_string());
        self.values.set(key, value.clone());
        self.dirty = true;
        match self.pages[owner].apply(key, &self.values) {
            Ok(()) => {
                self.refocus(focused);
                self.events.push(Event::Change { key: key.to_string(), value });
                true
            }
            Err(e) => {
                match old {
                    Some(old) => self.values.set(key, old),
                    None => self.values.remove(key),
                }
                self.notify(e, true);
                false
            }
        }
    }

    fn reset(&mut self, pages: std::ops::Range<usize>) {
        let keys: Vec<(&'static str, &'static str)> =
            self.pages[pages].iter().flat_map(|p| p.defaults().to_vec()).collect();
        let mut failed = false;
        for (k, d) in keys {
            failed |= !self.change(k, d.to_string());
        }
        if !failed {
            self.notify("기본값으로 되돌렸습니다.", false);
        }
    }

    /// A button or a field's button was chosen.
    fn run(&mut self, id: &str, input: &str) {
        self.notice = None;
        if id == RESET_PAGE {
            let cur = self.cur;
            self.reset(cur..cur + 1);
            return;
        }
        if id == RESET_ALL {
            self.reset(0..self.pages.len());
            return;
        }
        // Text fields that are not stored are handed to the action.
        let loose: Vec<String> = self
            .rows()
            .into_iter()
            .filter(|r| matches!(r.control, Control::Text { submit: Some(_), .. }))
            .map(|r| r.key)
            .collect();
        let mut values = self.values.clone();
        for key in &loose {
            values.set(key, self.drafts.get(key).map_or("", String::as_str));
        }
        let before = values.clone();
        let cur = self.cur;
        let focused = self.focused_key();
        match self.pages[cur].action(id, input, &mut values) {
            Ok(message) => {
                self.drafts.clear();
                self.edit = None;
                let changed: Vec<(String, String)> = values
                    .iter()
                    .filter(|(k, v)| !loose.iter().any(|l| l == k) && (!before.has(k) || before.get(k) != *v))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                for (k, v) in changed {
                    self.change(&k, v);
                }
                if let Some(m) = message {
                    self.notify(m, false);
                }
            }
            Err(e) => self.notify(e, true),
        }
        self.pages[cur].refresh();
        self.pages[cur].sync(&mut self.values);
        self.refocus(focused);
        self.dirty = true;
    }

    /// Commits the field being edited: stores a plain field's text.
    fn end_edit(&mut self) {
        let Some(edit) = self.edit.take() else { return };
        let text = edit.field.text();
        let stored = self.rows().iter().any(|r| r.key == edit.key && r.stored());
        if stored {
            self.drafts.remove(&edit.key);
            self.change(&edit.key, text);
        }
        self.dirty = true;
    }

    fn start_edit(&mut self, row: &Row) {
        let Control::Text { secret, max, .. } = row.control else { return };
        if self.edit.as_ref().is_some_and(|e| e.key == row.key) {
            return;
        }
        self.end_edit();
        let text = match self.drafts.get(&row.key) {
            Some(t) => t.clone(),
            None if row.stored() => self.values.get(&row.key).to_string(),
            None => String::new(),
        };
        self.edit = Some(Edit { key: row.key.clone(), field: Field::new(&text), secret, max });
        self.dirty = true;
    }

    /// The text a field shows.
    fn field_text(&self, row: &Row) -> String {
        match &self.edit {
            Some(e) if e.key == row.key => e.field.text(),
            _ => match self.drafts.get(&row.key) {
                Some(t) => t.clone(),
                None if row.stored() => self.values.get(&row.key).to_string(),
                None => String::new(),
            },
        }
    }

    fn typed(&mut self) {
        if let Some(e) = &self.edit {
            self.drafts.insert(e.key.clone(), e.field.text());
        }
        self.dirty = true;
    }

    fn slide(&mut self, key: &str, x: f32, text: &Text) {
        let layout = self.layout(text);
        let Some(p) = layout.rows.iter().find(|p| p.row.key == key) else { return };
        let Control::Slider { min, max, step, .. } = p.row.control else { return };
        let t = self.track(p.control);
        let knob = self.px(20.0);
        let f = ((x - t.x - knob / 2.0) / (t.w - knob).max(1.0)).clamp(0.0, 1.0);
        let v = (min + ((f * (max - min)) / step).round() * step).min(max);
        let key = key.to_string();
        self.change(&key, number(v, step));
    }

    fn activate(&mut self, row: usize, index: usize, ctx: &Ctx) {
        let layout = self.layout(&ctx.text);
        let Some(p) = layout.rows.get(row) else { return };
        if !p.row.interactive() {
            return;
        }
        let r = p.row.clone();
        let control_rect = p.control;
        self.dirty = true;
        match &r.control {
            Control::Switch => {
                let on = !self.values.on(&r.key);
                self.change(&r.key, on.to_string());
            }
            Control::Choice(o) if segmented(o) => {
                if let Some(c) = o.get(index) {
                    self.change(&r.key, c.value.clone());
                }
            }
            Control::Choice(o) => self.open_popup(&r.key, control_rect, o, ctx),
            Control::Swatches(c) => {
                if let Some(c) = c.get(index) {
                    self.change(&r.key, c.value.clone());
                }
            }
            Control::Gallery(tiles) => {
                if let Some(t) = tiles.get(index) {
                    self.change(&r.key, t.value.clone());
                }
            }
            Control::Button { label, destructive, confirm } => match confirm {
                Some(q) => {
                    self.confirm = Some(Confirm {
                        question: q.clone(),
                        button: label.clone(),
                        destructive: *destructive,
                        id: r.key.clone(),
                        input: String::new(),
                        on_ok: !destructive,
                    });
                }
                None => self.run(&r.key, ""),
            },
            Control::Text { .. } => self.start_edit(&r),
            Control::Link { page, .. } => {
                if self.searching() {
                    self.open_result(page, r.key.clone(), &ctx.text);
                } else if let Some(i) = self.index_of(page) {
                    self.open(i);
                }
            }
            Control::Slider { .. } | Control::Info(_) | Control::Usage { .. } => {}
        }
    }

    fn submit(&mut self, row: usize, text: &Text) {
        let layout = self.layout(text);
        let Some(p) = layout.rows.get(row) else { return };
        let r = p.row.clone();
        let Control::Text { submit: Some(_), .. } = r.control else { return };
        let input = self.field_text(&r);
        self.run(&r.key, &input);
    }

    fn open_popup(&mut self, key: &str, control: Rect, options: &[Choice], ctx: &Ctx) {
        let current = self.values.get(key);
        let entries: Vec<MenuEntry> = options
            .iter()
            .enumerate()
            .map(|(i, c)| MenuEntry::item(&c.label, i as u32).checked(c.value == current))
            .collect();
        let mut menu = PopupMenu::new(entries, MENU_OWNER, self.scale, ctx);
        menu.limit_height(self.h - self.px(16.0));
        let (bw, bh) = menu.body_size();
        let (ox, oy) = menu.body_offset();
        let selected = options.iter().position(|c| c.value == current).unwrap_or(0) as f32;
        let x = (control.x + control.w - bw).clamp(self.px(8.0), (self.w - bw - self.px(8.0)).max(self.px(8.0)));
        let y = (control.center().1 - self.px(5.0 + 11.0 + 22.0 * selected))
            .clamp(self.px(8.0), (self.h - bh - self.px(8.0)).max(self.px(8.0)));
        self.popup = Some(Popup {
            menu,
            key: key.to_string(),
            values: options.iter().map(|c| c.value.clone()).collect(),
            at: ((x - ox as f32).round(), (y - oy as f32).round()),
        });
        self.dirty = true;
    }

    /// A menu, a drag or a question is open: leave the rows as they are.
    pub fn busy(&self) -> bool {
        self.popup.is_some() || self.drag.is_some() || self.confirm.is_some()
    }

    pub fn menu_open(&self) -> bool {
        self.popup.is_some()
    }

    /// A text field or the search field takes characters.
    pub fn typing(&self) -> bool {
        self.confirm.is_none() && self.popup.is_none() && (self.edit.is_some() || self.focus == Focus::Search)
    }

    pub fn animating(&self) -> bool {
        self.popup.as_ref().is_some_and(|p| p.menu.animating()) || self.flash.is_some()
    }

    pub fn update(&mut self, dt: f32) {
        if let Some((_, t)) = &mut self.flash {
            *t -= dt;
            if *t <= 0.0 {
                self.flash = None;
            }
            self.dirty = true;
        }
        let Some(p) = &mut self.popup else { return };
        p.menu.update(dt);
        self.dirty = true;
        self.pump_menu();
    }

    fn pump_menu(&mut self) {
        let Some(p) = &mut self.popup else { return };
        let picks: Vec<u32> =
            p.menu.events.drain(..).filter_map(|e| if let MenuEvent::Pick(t) = e { Some(t) } else { None }).collect();
        let done = p.menu.finished();
        let key = p.key.clone();
        let picked: Vec<String> = picks.iter().filter_map(|&t| p.values.get(t as usize).cloned()).collect();
        for v in picked {
            self.change(&key, v);
        }
        if done {
            self.popup = None;
            self.dirty = true;
        }
    }

    // -- pointer --------------------------------------------------------

    /// The buttons of the question sheet, as laid out in `draw`.
    fn confirm_rects(&self) -> (Rect, Rect, Rect) {
        let w = self.px(320.0).min(self.w - self.px(32.0));
        let h = self.px(140.0);
        let sheet = Rect::new(((self.w - w) / 2.0).round(), ((self.h - h) / 2.0).round(), w, h);
        let bw = (w - self.px(3.0 * PAD)) / 2.0;
        let y = sheet.y + sheet.h - self.px(PAD + 30.0);
        let cancel = Rect::new(sheet.x + self.px(PAD), y, bw, self.px(30.0));
        let ok = Rect::new(sheet.x + self.px(2.0 * PAD) + bw, y, bw, self.px(30.0));
        (sheet, cancel, ok)
    }

    pub fn hit(&self, x: f32, y: f32, text: &Text) -> Hit {
        let pad = self.px(3.0);
        if self.confirm.is_some() {
            let (_, cancel, ok) = self.confirm_rects();
            return if cancel.contains(x, y) {
                Hit::ConfirmCancel
            } else if ok.contains(x, y) {
                Hit::ConfirmOk
            } else {
                Hit::None
            };
        }
        for i in 0..3 {
            if self.light(i).grow(pad).contains(x, y) {
                return Hit::Light(i);
            }
        }
        if self.sidebar().contains(x, y) {
            if self.searching() && self.search_clear().contains(x, y) {
                return Hit::SearchClear;
            }
            if self.search_box().contains(x, y) {
                return Hit::Search;
            }
            if self.list_area().contains(x, y)
                && let Some(i) = (0..self.order.len()).find(|&i| self.page_row(i).contains(x, y))
            {
                return Hit::Page(i);
            }
            return if y < self.px(layout::TOOLBAR_H) { Hit::Caption } else { Hit::None };
        }
        if y < self.px(layout::TOOLBAR_H) {
            let nav = self.nav();
            if nav.contains(x, y) {
                return if x < nav.x + nav.w / 2.0 { Hit::Back } else { Hit::Forward };
            }
            if self.crumb(text).is_some_and(|(_, r)| r.contains(x, y)) {
                return Hit::Crumb;
            }
            return Hit::Caption;
        }
        if !self.viewport().contains(x, y) {
            return Hit::None;
        }
        for (i, p) in self.layout(text).rows.iter().enumerate() {
            if !p.row.interactive() {
                continue;
            }
            let c = p.control;
            let grown = Rect::new(c.x - pad, c.y - 2.0 * pad, c.w + 2.0 * pad, c.h + 4.0 * pad);
            match &p.row.control {
                Control::Switch | Control::Link { .. } if p.rect.contains(x, y) => return Hit::Control(i, 0),
                Control::Choice(o) if segmented(o) && grown.contains(x, y) => {
                    let n = o.len().max(1);
                    let seg = ((x - c.x) / (c.w / n as f32)).floor().max(0.0) as usize;
                    return Hit::Control(i, seg.min(n - 1));
                }
                Control::Choice(_) | Control::Button { .. } if grown.contains(x, y) => return Hit::Control(i, 0),
                Control::Slider { .. } if grown.contains(x, y) && x >= self.track(c).x - self.px(10.0) => {
                    return Hit::Control(i, 0);
                }
                Control::Text { .. } => {
                    if p.button.is_some_and(|b| b.grow(pad).contains(x, y)) {
                        return Hit::Button(i);
                    }
                    if grown.contains(x, y) {
                        return Hit::Control(i, 0);
                    }
                }
                Control::Swatches(colors) => {
                    if let Some(n) = (0..colors.len()).find(|&n| self.swatch(c, n).grow(pad).contains(x, y)) {
                        return Hit::Control(i, n);
                    }
                }
                Control::Gallery(tiles) if p.rect.contains(x, y) => {
                    let n = (0..tiles.len()).find(|&n| {
                        let t = self.thumb(p.rect, n);
                        Rect::new(t.x, t.y, t.w, t.h + self.px(layout::THUMB_LABEL)).contains(x, y)
                    });
                    return n.map_or(Hit::None, |n| Hit::Control(i, n));
                }
                _ => {}
            }
        }
        Hit::None
    }

    pub fn mouse_move(&mut self, x: f32, y: f32, text: &Text) {
        if let Some(p) = &mut self.popup {
            p.menu.mouse_move(x - p.at.0, y - p.at.1);
            self.dirty = true;
            return;
        }
        if let Some(key) = self.drag.clone() {
            self.slide(&key, x, text);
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
        let row = match self.pressed {
            Hit::Control(row, _) | Hit::Button(row) => self.rows().into_iter().nth(row).map(|r| (row, r)),
            _ => None,
        };
        // A press anywhere but the edited field finishes it.
        if let Some(e) = &self.edit
            && !row.as_ref().is_some_and(|(_, r)| r.key == e.key)
        {
            self.end_edit();
        }
        match self.pressed {
            Hit::Search => self.focus = Focus::Search,
            Hit::Control(..) | Hit::Button(..) => {
                if let Some((i, r)) = row {
                    self.focus = Focus::Row(i);
                    if matches!(r.control, Control::Slider { .. }) {
                        self.drag = Some(r.key.clone());
                        self.slide(&r.key, x, &ctx.text);
                    }
                }
            }
            Hit::SearchClear | Hit::ConfirmOk | Hit::ConfirmCancel | Hit::Light(_) => {}
            _ => {
                if self.focus == Focus::Search {
                    self.focus = Focus::Sidebar;
                }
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
            Hit::Light(0) => {
                self.end_edit();
                self.events.push(Event::Close);
            }
            Hit::Light(1) => self.events.push(Event::Minimize),
            Hit::Light(_) => self.events.push(Event::Zoom),
            Hit::Page(i) => {
                if let Some(&p) = self.order.get(i) {
                    self.open(p);
                }
            }
            Hit::Back => self.go_back(),
            Hit::Forward => self.go_forward(),
            Hit::Crumb => {
                if let Some(p) = self.parent_of(self.cur) {
                    self.open(p);
                }
            }
            Hit::SearchClear => self.set_search(""),
            Hit::Control(row, index) => self.activate(row, index, ctx),
            Hit::Button(row) => self.submit(row, &ctx.text),
            Hit::ConfirmCancel => self.confirm = None,
            Hit::ConfirmOk => self.confirmed(),
            Hit::None | Hit::Caption | Hit::Search => {}
        }
    }

    fn confirmed(&mut self) {
        if let Some(c) = self.confirm.take() {
            self.run(&c.id, &c.input);
        }
    }

    /// The capture was lost: nothing stays held.
    pub fn cancel(&mut self) {
        self.drag = None;
        self.pressed = Hit::None;
    }

    /// `delta` in wheel units, 120 per notch, positive away from the user.
    pub fn wheel(&mut self, x: f32, delta: f32, text: &Text) {
        if let Some(p) = &mut self.popup {
            p.menu.wheel(delta);
            self.dirty = true;
            return;
        }
        if self.confirm.is_some() {
            return;
        }
        let by = delta / 120.0 * self.px(WHEEL_STEP);
        if x < self.viewport().x {
            let v = (self.side_scroll - by).clamp(0.0, self.max_side_scroll()).round();
            if v != self.side_scroll {
                self.side_scroll = v;
                self.hover = Hit::None;
                self.dirty = true;
            }
            return;
        }
        let v = (self.scroll - by).clamp(0.0, self.max_scroll(text)).round();
        if v != self.scroll {
            self.scroll = v;
            self.hover = Hit::None;
            self.dirty = true;
        }
    }

    // -- keyboard -------------------------------------------------------

    fn focusable(&self) -> Vec<Focus> {
        let rows = self.rows();
        [Focus::Sidebar, Focus::Search]
            .into_iter()
            .chain(rows.iter().enumerate().filter(|(_, r)| r.interactive()).map(|(i, _)| Focus::Row(i)))
            .collect()
    }

    fn step_focus(&mut self, by: isize, wrap: bool, text: &Text) {
        self.end_edit();
        let all = self.focusable();
        let n = all.len() as isize;
        let at = all.iter().position(|&f| f == self.focus).unwrap_or(0) as isize;
        let next = if wrap { (at + by).rem_euclid(n) } else { (at + by).clamp(0, n - 1) };
        self.focus = all[next as usize];
        if let Focus::Row(i) = self.focus {
            self.reveal(i, text);
            if let Some(r) = self.rows().into_iter().nth(i)
                && matches!(r.control, Control::Text { .. })
            {
                self.start_edit(&r);
                if let Some(e) = &mut self.edit {
                    e.field.select_all();
                }
            }
        }
    }

    fn reveal(&mut self, row: usize, text: &Text) {
        let layout = self.layout(text);
        let Some(p) = layout.rows.get(row) else { return };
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

    /// A typed character, including the IME's backspace (U+0008) and
    /// Ctrl+Backspace (U+007F).
    pub fn char(&mut self, c: char) {
        if self.confirm.is_some() || self.popup.is_some() {
            return;
        }
        let back = c == '\u{8}' || c == '\u{7f}';
        if let Some(e) = &mut self.edit {
            if back {
                e.field.backspace(c == '\u{7f}');
            } else if !c.is_control() && (e.field.len() < e.max || !e.field.selected_text().is_empty()) {
                e.field.insert(c.encode_utf8(&mut [0; 4]));
            }
            self.typed();
            return;
        }
        if back {
            if self.focus == Focus::Search || self.searching() {
                self.focus = Focus::Search;
                self.search.backspace(c == '\u{7f}');
                self.search_changed();
            }
            return;
        }
        // Typing anywhere else starts a search.
        if c.is_control() || (c == ' ' && self.focus != Focus::Search) {
            return;
        }
        self.focus = Focus::Search;
        self.keyboard = true;
        self.search.insert(c.encode_utf8(&mut [0; 4]));
        self.search_changed();
    }

    /// Clipboard text for the field being typed in.
    pub fn paste(&mut self, text: &str) {
        let line: String = text.lines().next().unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
        for c in line.chars() {
            if self.typing() {
                self.char(c);
            }
        }
    }

    /// Editing keys of a field; `true` when the key was taken. Backspace comes
    /// as a character, which is how the Korean IME sends it.
    fn field_key(field: &mut Field, key: Key, mods: Mods) -> bool {
        match key {
            Key::Left => field.left(mods.shift, mods.ctrl),
            Key::Right => field.right(mods.shift, mods.ctrl),
            Key::Home => field.home(mods.shift),
            Key::End => field.end(mods.shift),
            Key::Delete => field.delete(mods.ctrl),
            Key::SelectAll => field.select_all(),
            Key::Backspace => {}
            _ => return false,
        }
        true
    }

    /// The host sends Space as `Key::Enter` when nothing is being typed.
    pub fn key(&mut self, key: Key, mods: Mods, ctx: &Ctx) {
        self.dirty = true;
        if let Some(c) = &mut self.confirm {
            match key {
                Key::Escape => self.confirm = None,
                Key::Tab | Key::Left | Key::Right => c.on_ok = !c.on_ok,
                Key::Enter => {
                    if c.on_ok {
                        self.confirmed();
                    } else {
                        self.confirm = None;
                    }
                }
                _ => {}
            }
            return;
        }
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
        if let Some(e) = &mut self.edit {
            match key {
                Key::Escape => {
                    let key = e.key.clone();
                    let secret = e.secret;
                    self.edit = None;
                    if !secret {
                        self.drafts.remove(&key);
                    }
                    return;
                }
                Key::Enter => {
                    let key = e.key.clone();
                    let row = self.rows().into_iter().find(|r| r.key == key);
                    if let Some(r) = row {
                        if r.stored() {
                            self.end_edit();
                        } else {
                            let input = self.field_text(&r);
                            self.run(&r.key, &input);
                        }
                    }
                    return;
                }
                _ => {
                    if Self::field_key(&mut e.field, key, mods) {
                        self.typed();
                        return;
                    }
                }
            }
        }
        if self.focus == Focus::Search {
            match key {
                Key::Escape => {
                    if self.searching() {
                        self.set_search("");
                    } else {
                        self.focus = Focus::Sidebar;
                    }
                    return;
                }
                Key::Down | Key::Enter if self.searching() => {
                    let first = self.rows().iter().position(Row::interactive);
                    if let Some(i) = first {
                        if key == Key::Enter {
                            self.activate(i, 0, ctx);
                        } else {
                            self.focus = Focus::Row(i);
                        }
                    }
                    return;
                }
                Key::Down => {
                    self.focus = Focus::Sidebar;
                    return;
                }
                _ => {
                    if Self::field_key(&mut self.search, key, mods) {
                        if key == Key::Delete {
                            self.search_changed();
                        }
                        return;
                    }
                }
            }
        }
        match key {
            Key::Tab => self.step_focus(if mods.shift { -1 } else { 1 }, true, &ctx.text),
            Key::Left if mods.alt => self.go_back(),
            Key::Right if mods.alt => self.go_forward(),
            Key::Up | Key::Down => {
                let by: isize = if key == Key::Up { -1 } else { 1 };
                if self.focus == Focus::Sidebar && !self.searching() {
                    let at = self.entry_of(self.cur).unwrap_or(0) as isize;
                    let next = (at + by).clamp(0, self.order.len() as isize - 1) as usize;
                    self.open(self.order[next]);
                } else {
                    self.step_focus(by, false, &ctx.text);
                }
            }
            Key::Left | Key::Right => self.adjust(key == Key::Right, mods, &ctx.text),
            Key::Enter => {
                if let Focus::Row(i) = self.focus {
                    let Some(r) = self.rows().into_iter().nth(i) else { return };
                    let index = match &r.control {
                        Control::Choice(o) if segmented(o) => {
                            (o.iter().position(|c| c.value == self.values.get(&r.key)).unwrap_or(0) + 1) % o.len().max(1)
                        }
                        Control::Swatches(o) => {
                            (o.iter().position(|c| c.value == self.values.get(&r.key)).unwrap_or(0) + 1) % o.len().max(1)
                        }
                        Control::Gallery(o) => {
                            (o.iter().position(|c| c.value == self.values.get(&r.key)).unwrap_or(0) + 1) % o.len().max(1)
                        }
                        _ => 0,
                    };
                    self.activate(i, index, ctx);
                }
            }
            Key::PageUp => self.wheel(self.viewport().x, 360.0, &ctx.text),
            Key::PageDown => self.wheel(self.viewport().x, -360.0, &ctx.text),
            Key::Escape => {
                if self.searching() {
                    self.set_search("");
                }
                self.focus = Focus::Sidebar;
            }
            _ => {}
        }
    }

    /// Left and right change the focused control.
    fn adjust(&mut self, forward: bool, mods: Mods, text: &Text) {
        let Focus::Row(i) = self.focus else {
            if forward {
                self.step_focus(1, false, text);
            }
            return;
        };
        let Some(r) = self.rows().into_iter().nth(i) else { return };
        if !r.enabled {
            return;
        }
        let step_index = |o: Vec<&String>, current: &str| {
            let n = o.len();
            if n == 0 {
                return None;
            }
            let at = o.iter().position(|v| *v == current).unwrap_or(0);
            let next = if forward { (at + 1).min(n - 1) } else { at.saturating_sub(1) };
            Some(o[next].clone())
        };
        let next = match &r.control {
            Control::Slider { min, max, step, .. } => {
                let by = if mods.shift { 10.0 } else { 2.0_f32.max(*step) };
                let v = self.values.number(&r.key, *min, *max) + if forward { by } else { -by };
                let v = (((v - min) / step).round() * step + min).clamp(*min, *max);
                Some(number(v, *step))
            }
            Control::Choice(o) => step_index(o.iter().map(|c| &c.value).collect(), self.values.get(&r.key)),
            Control::Swatches(o) => step_index(o.iter().map(|c| &c.value).collect(), self.values.get(&r.key)),
            Control::Gallery(o) => step_index(o.iter().map(|c| &c.value).collect(), self.values.get(&r.key)),
            Control::Switch => Some(forward.to_string()),
            _ => None,
        };
        if let Some(v) = next {
            self.change(&r.key, v);
        }
    }
}

/// A few short options are shown side by side.
fn segmented(options: &[Choice]) -> bool {
    options.len() <= 3 && options.iter().map(|c| c.label.chars().count()).sum::<usize>() <= 16
}

/// A slider value with as many decimals as its step needs.
fn number(v: f32, step: f32) -> String {
    if step >= 1.0 {
        format!("{}", v.round())
    } else if step >= 0.1 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}
