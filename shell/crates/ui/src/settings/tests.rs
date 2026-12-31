use std::cell::RefCell;
use std::rc::Rc;

use tiny_skia::Pixmap;

use super::*;
use crate::strings::Strings;
use crate::theme::Theme;

/// What the fake pages were asked to do.
#[derive(Default)]
struct Log {
    applied: Vec<(String, String)>,
    actions: Vec<(String, String, String)>,
}

struct Page {
    info: PageInfo,
    log: Rc<RefCell<Log>>,
}

fn info(id: &'static str, title: &'static str, section: Section, order: u32) -> PageInfo {
    PageInfo { id, title, summary: "설명 문장입니다.", section, order, color: 0x007AFF, icon: Icon::About, keywords: "" }
}

impl PageSource for Page {
    fn info(&self) -> PageInfo {
        self.info
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        match self.info.id {
            "a" => &[("flag", "false"), ("level", "50"), ("mode", "one"), ("colour", "#ff0000")],
            "b" => &[("name", "pc"), ("locked", "false")],
            _ => &[],
        }
    }

    fn groups(&self, v: &Values) -> Vec<Group> {
        match self.info.id {
            "a" => vec![Group::new(vec![
                Row::switch("flag", "스위치"),
                Row::slider("level", "화면 밝기", 0.0, 100.0, "%"),
                Row::choice("mode", "방식", &[("one", "하나"), ("two", "둘")]),
                Row::swatches("colour", "색", &[("#ff0000", "빨강", 0xFF0000), ("#0000ff", "파랑", 0x0000FF)]),
            ])],
            "b" => vec![Group::new(if v.on("locked_note") { vec![Row::info("알림", "잠김")] } else { vec![] }), Group::new(vec![
                Row::text("name", "이름", "이름"),
                Row::secret("pin.old", "현재 PIN", "", ""),
                Row::secret("pin.new", "새 PIN", "", "바꾸기"),
                Row::button("wipe", "지우기", "지우기").destructive("지울까요?"),
                Row::switch("locked", "잠금"),
            ])],
            _ => vec![Group::new(vec![Row::info("값", "1")])],
        }
    }

    fn apply(&mut self, key: &str, v: &Values) -> Result<(), String> {
        if key == "locked" && v.on(key) {
            return Err("잠글 수 없습니다.".into());
        }
        self.log.borrow_mut().applied.push((key.into(), v.get(key).into()));
        Ok(())
    }

    fn action(&mut self, id: &str, input: &str, v: &mut Values) -> Result<Option<String>, String> {
        self.log.borrow_mut().actions.push((id.into(), input.into(), v.get("pin.old").into()));
        Ok(Some("했습니다.".into()))
    }
}

fn ctx() -> Ctx {
    Ctx::new(Text::bundled(), Theme { dark: false }, &Strings::EN)
}

fn window() -> (SettingsWindow, Rc<RefCell<Log>>) {
    let log = Rc::new(RefCell::new(Log::default()));
    let page = |info| Box::new(Page { info, log: log.clone() }) as Box<dyn PageSource>;
    let pages = vec![
        page(info("b", "계정", Section::Account, 1)),
        page(info("a", "화면", Section::Personal, 1)),
        page(info("a.more", "자세히 보기", Section::Personal, 1)),
    ];
    (SettingsWindow::new(pages, Values::default()), log)
}

fn click(w: &mut SettingsWindow, ctx: &Ctx, r: Rect) {
    let (x, y) = r.center();
    w.mouse_down(x, y, ctx);
    w.mouse_up(x, y, ctx);
}

fn row(w: &SettingsWindow, ctx: &Ctx, key: &str) -> (usize, Rect, Rect, Option<Rect>) {
    let l = w.layout(&ctx.text);
    let i = l.rows.iter().position(|p| p.row.key == key).unwrap_or_else(|| panic!("no row {key}"));
    (i, l.rows[i].rect, l.rows[i].control, l.rows[i].button)
}

fn change(key: &str, value: &str) -> Event {
    Event::Change { key: key.into(), value: value.into() }
}

#[test]
fn pages_are_ordered_by_section_and_every_one_draws() {
    let ctx = ctx();
    let (mut w, _) = window();
    assert_eq!(w.page(), "a");
    w.resize(MIN_W, MIN_H, 1.0);
    for id in ["a", "a.more", "b"] {
        assert!(w.show_page(id));
        let mut pm = Pixmap::new(MIN_W as u32, MIN_H as u32).unwrap();
        w.draw(&mut pm, &ctx);
        assert_eq!(pm.pixel(0, 0).unwrap().alpha(), 0, "rounded corners");
    }
    assert!(!w.show_page("nothing"));
}

#[test]
fn a_change_is_applied_then_reported_and_refusals_revert() {
    let ctx = ctx();
    let (mut w, log) = window();
    let (_, rect, ..) = row(&w, &ctx, "flag");
    click(&mut w, &ctx, rect);
    assert_eq!(w.events, vec![change("flag", "true")]);
    assert_eq!(log.borrow().applied, vec![("flag".to_string(), "true".to_string())]);

    w.events.clear();
    w.show_page("b");
    let (_, rect, ..) = row(&w, &ctx, "locked");
    click(&mut w, &ctx, rect);
    assert!(w.events.is_empty());
    assert_eq!(w.values.get("locked"), "false");
    assert!(w.layout(&ctx.text).notice.is_some_and(|n| n.2), "the failure is shown");
}

#[test]
fn reset_returns_the_page_to_its_defaults() {
    let ctx = ctx();
    let (mut w, _) = window();
    assert!(!w.layout(&ctx.text).rows.iter().any(|p| p.row.key == RESET_PAGE), "nothing to reset yet");
    let (_, rect, ..) = row(&w, &ctx, "flag");
    click(&mut w, &ctx, rect);
    w.events.clear();
    let (_, _, button, _) = row(&w, &ctx, RESET_PAGE);
    click(&mut w, &ctx, button);
    assert!(w.events.is_empty(), "it asks first");
    let (_, _, ok) = w.confirm_rects();
    click(&mut w, &ctx, ok);
    assert_eq!(w.events, vec![change("flag", "false")]);
}

#[test]
fn search_finds_rows_on_other_pages_and_opens_them() {
    let ctx = ctx();
    let (mut w, _) = window();
    w.show_page("b");
    for c in "ㅎㅁㅂㄱ".chars() {
        w.char(c);
    }
    assert!(w.searching());
    let labels: Vec<String> = w.layout(&ctx.text).rows.iter().map(|p| p.row.label.clone()).collect();
    assert_eq!(labels, ["화면 밝기"]);
    w.key(Key::Enter, Mods::default(), &ctx);
    assert_eq!(w.page(), "a");
    assert!(!w.searching());
    assert_eq!(w.focus(), Focus::Row(1));
    assert!(w.animating(), "the row found is lit for a moment");

    // Backspace arrives as a character.
    w.char('x');
    w.char('\u{8}');
    assert!(!w.searching());
}

#[test]
fn sub_pages_are_listed_and_back_returns() {
    let ctx = ctx();
    let (mut w, _) = window();
    let l = w.layout(&ctx.text);
    let link = l.rows.iter().find(|p| matches!(&p.row.control, Control::Link { page, .. } if page == "a.more"));
    let rect = link.expect("a link to the sub-page").rect;
    click(&mut w, &ctx, rect);
    assert_eq!(w.page(), "a.more");
    assert!(w.crumb(&ctx.text).is_some());
    w.key(Key::Left, Mods { alt: true, ..Mods::default() }, &ctx);
    assert_eq!(w.page(), "a");
}

#[test]
fn text_fields_store_plain_text_and_hand_secrets_to_the_action() {
    let ctx = ctx();
    let (mut w, log) = window();
    w.show_page("b");
    let (_, _, field, _) = row(&w, &ctx, "name");
    click(&mut w, &ctx, field);
    assert!(w.typing());
    w.key(Key::SelectAll, Mods::default(), &ctx);
    for c in "서버x".chars() {
        w.char(c);
    }
    w.char('\u{8}');
    w.key(Key::Enter, Mods::default(), &ctx);
    assert_eq!(w.events, vec![change("name", "서버")]);

    w.events.clear();
    let (_, _, field, _) = row(&w, &ctx, "pin.old");
    click(&mut w, &ctx, field);
    "12".chars().for_each(|c| w.char(c));
    let (_, _, field, button) = row(&w, &ctx, "pin.new");
    click(&mut w, &ctx, field);
    "34".chars().for_each(|c| w.char(c));
    click(&mut w, &ctx, button.expect("the button"));
    assert_eq!(log.borrow().actions, vec![("pin.new".to_string(), "34".to_string(), "12".to_string())]);
    assert!(w.events.is_empty(), "secrets are never stored");
    assert!(!w.values.has("pin.old"));
}

#[test]
fn a_destructive_button_waits_for_the_answer() {
    let ctx = ctx();
    let (mut w, log) = window();
    w.show_page("b");
    let (_, _, button, _) = row(&w, &ctx, "wipe");
    click(&mut w, &ctx, button);
    // Enter chooses "취소" for a destructive question.
    w.key(Key::Enter, Mods::default(), &ctx);
    assert!(log.borrow().actions.is_empty());
    click(&mut w, &ctx, button);
    w.key(Key::Tab, Mods::default(), &ctx);
    w.key(Key::Enter, Mods::default(), &ctx);
    assert_eq!(log.borrow().actions.len(), 1);
}

#[test]
fn keyboard_changes_sliders_choices_and_swatches() {
    let ctx = ctx();
    let (mut w, _) = window();
    // Sidebar, search, then the rows.
    w.key(Key::Tab, Mods::default(), &ctx);
    w.key(Key::Tab, Mods::default(), &ctx);
    w.key(Key::Tab, Mods::default(), &ctx);
    assert_eq!(w.focus(), Focus::Row(1));
    w.key(Key::Right, Mods::default(), &ctx);
    w.key(Key::Tab, Mods::default(), &ctx);
    w.key(Key::Right, Mods::default(), &ctx);
    w.key(Key::Tab, Mods::default(), &ctx);
    w.key(Key::Right, Mods::default(), &ctx);
    assert_eq!(w.events, vec![change("level", "52"), change("mode", "two"), change("colour", "#0000ff")]);
}

#[test]
fn keyboard_focus_stays_on_its_row_when_another_appears_above() {
    let (mut w, _) = window();
    w.show_page("b");
    let at = |w: &SettingsWindow, key: &str| w.rows().iter().position(|r| r.key == key).unwrap();
    w.focus = Focus::Row(at(&w, "locked"));
    assert!(w.change("locked_note", "true".into()));
    assert_eq!(w.focus, Focus::Row(at(&w, "locked")));
}
