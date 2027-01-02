//! The person's notes and reminders: plain UTF-8 files in the desktop's data
//! folder that the editor opens too.
//!
//! notes.txt is free text. reminders.txt has one reminder per line:
//! `- [ ] 우유 사기` or `- [x] 보고서 @2027-01-04 09:00`. Other lines are kept
//! as they are and not shown.

use crate::time::DateTime;

/// What of a note or reminder file is read: a widget shows a few lines.
pub const MAX_FILE: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Reminder {
    /// The line of the file, to tick it.
    pub line: usize,
    pub done: bool,
    pub text: String,
    pub due: Option<DateTime>,
}

fn parse_due(s: &str) -> Option<DateTime> {
    let (date, time) = s.split_once(' ').unwrap_or((s, "09:00"));
    let mut d = date.split('-').map(|v| v.parse::<i32>().ok());
    let mut t = time.split(':').map(|v| v.parse::<u32>().ok());
    let (year, month, day) = (d.next()??, d.next()?? as u32, d.next()?? as u32);
    let (hour, minute) = (t.next()??, t.next()??);
    let ok = d.next().is_none()
        && (1970..3000).contains(&year)
        && (1..=12).contains(&month)
        && (1..=crate::time::days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60;
    ok.then_some(DateTime { year, month, day, hour, minute, second: 0 })
}

pub fn reminders(text: &str) -> Vec<Reminder> {
    text.lines()
        .enumerate()
        .filter_map(|(line, l)| {
            let l = l.trim_start();
            let (done, rest) = if let Some(r) = l.strip_prefix("- [ ] ") {
                (false, r)
            } else {
                (true, l.strip_prefix("- [x] ")?)
            };
            let (text, due) = match rest.rsplit_once('@') {
                Some((t, d)) => match parse_due(d.trim()) {
                    Some(due) => (t, Some(due)),
                    None => (rest, None),
                },
                None => (rest, None),
            };
            Some(Reminder { line, done, text: text.trim().to_string(), due })
        })
        .take(200)
        .collect()
}

/// `text` with the box on `line` ticked or cleared; None when that line is not
/// a reminder (the file changed under the widget).
pub fn toggle(text: &str, line: usize) -> Option<String> {
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    let l = lines.get_mut(line)?;
    if let Some(at) = l.find("- [ ] ").filter(|&i| l[..i].trim().is_empty()) {
        l.replace_range(at..at + 6, "- [x] ");
    } else if let Some(at) = l.find("- [x] ").filter(|&i| l[..i].trim().is_empty()) {
        l.replace_range(at..at + 6, "- [ ] ");
    } else {
        return None;
    }
    Some(lines.concat())
}

/// Open ones first, the earliest due first.
pub fn in_order(mut r: Vec<Reminder>) -> Vec<Reminder> {
    r.sort_by_key(|r| (r.done, r.due.map_or(i64::MAX, |d| d.minutes()), r.line));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "할 일\r\n- [ ] 우유 사기\r\n- [x] 끝낸 일 @2027-01-04\r\n- [ ] 메일 a@b.kr\r\n- [ ] 회의 @2027-01-02 15:30";

    #[test]
    fn reminders_are_read_ticked_and_ordered() {
        let r = reminders(FILE);
        assert_eq!(r.len(), 4);
        assert_eq!(r[0].text, "우유 사기");
        assert_eq!(r[1].due.map(|d| (d.day, d.hour)), Some((4, 9)));
        assert_eq!(r[2].text, "메일 a@b.kr");
        let t = toggle(FILE, r[0].line).unwrap();
        assert!(t.contains("- [x] 우유 사기\r\n"));
        assert_eq!(toggle(&t, r[0].line).unwrap(), FILE);
        assert_eq!(toggle(FILE, 0), None);
        assert_eq!(toggle(FILE, 99), None);
        let o = in_order(r);
        assert_eq!(o[0].text, "회의");
        assert!(o.last().unwrap().done);
        assert_eq!(reminders("- [ ] x @2027-13-40 99:99")[0].due, None);
    }
}
