//! A silent theme mutes the system sounds by editing `%WINDIR%\SHZSOUND.INI`,
//! where winmm reads "-" in `[Events]` as muted and no entry as the default.
//! The edit can be taken back: what the person had written for an event is
//! kept in a comment next to the theme's own entry.

/// The events of the sound scheme (winmm's sndscheme.c).
pub const EVENTS: [&str; 14] = [
    "SystemStart", "WindowsLogon", "WindowsLogoff", "SystemExit", "SystemAsterisk", "Notification.Default", "MailBeep",
    "SystemExclamation", "SystemHand", ".Default", "DeviceConnect", "DeviceDisconnect", "MenuCommand", "Navigating",
];

/// Starts the comment that says which entry below is the theme's and what it replaced.
const MARK: &str = ";shz-theme ";

fn entry(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with(';') || line.starts_with('[') {
        return None;
    }
    line.split_once('=').map(|(k, v)| (k.trim(), v.trim()))
}

/// The lines as they were before a theme muted anything.
fn unmuted<'a>(text: &'a str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(before) = line.strip_prefix(MARK) else {
            out.push(line);
            continue;
        };
        let Some((key, value)) = before.split_once('=') else { continue };
        // Only the theme's own entry goes; one changed since then stays and wins.
        let ours = |l: &&str| entry(l).is_some_and(|(k, v)| k.eq_ignore_ascii_case(key) && v == "-");
        if lines.next_if(ours).is_some() && !value.is_empty() {
            out.push(before);
        }
    }
    out
}

/// The file's new text with every event muted (`on == false`), or with the
/// theme's mutes taken back. Entries the person wrote survive both ways.
pub fn switch(text: &str, on: bool) -> String {
    let mut lines: Vec<String> = unmuted(text).into_iter().map(String::from).collect();
    if !on {
        for event in EVENTS {
            mute(&mut lines, event);
        }
    }
    lines.iter().map(|l| format!("{l}\r\n")).collect()
}

fn mute(lines: &mut Vec<String>, event: &str) {
    let header = |l: &str| l.trim().strip_prefix('[').map(|h| h.split(']').next().unwrap_or("").trim().to_ascii_lowercase());
    let start = match lines.iter().position(|l| header(l).as_deref() == Some("events")) {
        Some(at) => at + 1,
        None => {
            lines.push("[Events]".into());
            lines.len()
        }
    };
    let end = lines[start..].iter().position(|l| header(l).is_some()).map_or(lines.len(), |n| start + n);
    let found = (start..end).find(|&i| entry(&lines[i]).is_some_and(|(k, _)| k.eq_ignore_ascii_case(event)));
    let (at, was) = match found {
        Some(i) => {
            let was = entry(&lines[i]).map(|(_, v)| v.to_string()).unwrap_or_default();
            if was == "-" {
                return;
            }
            lines.remove(i);
            (i, was)
        }
        None => (end, String::new()),
    };
    lines.insert(at, format!("{MARK}{event}={was}"));
    lines.insert(at + 1, format!("{event}=-"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn muting_and_back_keeps_what_the_person_wrote() {
        let mine = "; mine\r\n[Events]\r\nSystemAsterisk=C:\\my.wav\r\nSystemHand=-\r\nother = 1\r\n[Else]\r\nMailBeep=x\r\n";
        let quiet = switch(mine, false);
        for event in EVENTS {
            let first = quiet.lines().filter_map(entry).find(|(k, _)| *k == event);
            assert_eq!(first, Some((event, "-")), "{event}");
        }
        assert!(quiet.ends_with("[Else]\r\nMailBeep=x\r\n"));
        assert_eq!(switch(&quiet, false), quiet);
        assert_eq!(switch(&quiet, true), mine);
    }

    #[test]
    fn an_empty_file_gains_a_section_and_loses_the_entries_again() {
        let quiet = switch("", false);
        assert!(quiet.starts_with("[Events]\r\n"));
        assert_eq!(switch(&quiet, true), "[Events]\r\n");
        assert_eq!(switch("", true), "");
    }

    #[test]
    fn a_sound_chosen_while_muted_stays() {
        let quiet = switch("[Events]\r\n", false).replace("SystemExit=-", "SystemExit=C:\\new.wav");
        assert_eq!(switch(&quiet, true), "[Events]\r\nSystemExit=C:\\new.wav\r\n");
    }
}
