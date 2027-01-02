//! Alarms and the countdown timer the clock app leaves in
//! `%APPDATA%\ShizukuOS\alarms.cfg`, so that the shell rings them when the clock
//! app is closed. Lines: `a HH MM 0|1` for a daily alarm (local time), `t SECS`
//! for the running timer's end, in seconds after 1970.

use crate::clock::Time;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ring {
    Alarm { hour: u32, minute: u32 },
    Timer,
}

/// A timer that ended longer ago than this is not rung any more (the account signed in again later).
const LATE: u64 = 300;

/// Remembers what has rung, so that each rings once.
#[derive(Default)]
pub struct Ringer {
    minute: Option<(u32, u32, u32)>,
    timer: u64,
}

impl Ringer {
    pub fn check(&mut self, file: &str, now: Time, secs: u64) -> Vec<Ring> {
        let mut out = Vec::new();
        for line in file.lines() {
            let mut words = line.split_whitespace();
            let (kind, first) = (words.next(), words.next().and_then(|w| w.parse::<u64>().ok()));
            match (kind, first) {
                (Some("a"), Some(hour)) => {
                    let minute = words.next().and_then(|w| w.parse::<u32>().ok());
                    let due = minute == Some(now.minute) && hour == u64::from(now.hour) && words.next() == Some("1");
                    let at = (now.day, now.hour, now.minute);
                    if due && self.minute != Some(at) {
                        self.minute = Some(at);
                        out.push(Ring::Alarm { hour: now.hour, minute: now.minute });
                    }
                }
                (Some("t"), Some(end)) => {
                    if secs >= end && secs - end < LATE && self.timer != end {
                        self.timer = end;
                        out.push(Ring::Timer);
                    }
                }
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::civil;

    #[test]
    fn each_rings_once_and_only_when_due() {
        let file = "a 7 30 1\na 7 31 0\nt 1000\nnonsense\n";
        let mut r = Ringer::default();
        let at = |h: i64, m: i64| civil(h * 3600 + m * 60);
        assert_eq!(r.check(file, at(7, 29), 999), []);
        assert_eq!(r.check(file, at(7, 30), 1000), [Ring::Alarm { hour: 7, minute: 30 }, Ring::Timer]);
        assert_eq!(r.check(file, at(7, 30), 1001), []);
        assert_eq!(r.check(file, at(7, 31), 1060), []);
        assert_eq!(r.check(file, civil(86_400 + 7 * 3600 + 30 * 60), 90_000), [Ring::Alarm { hour: 7, minute: 30 }]);
        assert_eq!(Ringer::default().check("t 1000", at(8, 0), 1000 + LATE), []);
    }
}
