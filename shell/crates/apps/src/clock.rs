//! The clock as the shell and the apps show it. ShizukuOS keeps its clock in
//! UTC and turns it into local time with the account's time zone, which
//! Settings and the clock app choose.

/// The zone Windows calls it when none is chosen.
pub const DEFAULT_ZONE: &str = "Korea Standard Time";

/// `(Windows key name, shown name)`: the zones the system knows.
pub const ZONES: &[(&str, &str)] = &[
    ("Hawaiian Standard Time", "호놀룰루 (UTC−10)"),
    ("Alaskan Standard Time", "앵커리지 (UTC−9)"),
    ("Pacific Standard Time", "로스앤젤레스 (UTC−8)"),
    ("Mountain Standard Time", "덴버 (UTC−7)"),
    ("Central Standard Time", "시카고 (UTC−6)"),
    ("Eastern Standard Time", "뉴욕 (UTC−5)"),
    ("E. South America Standard Time", "상파울루 (UTC−3)"),
    ("UTC", "협정 세계시 (UTC)"),
    ("GMT Standard Time", "런던 (UTC+0)"),
    ("W. Europe Standard Time", "베를린 (UTC+1)"),
    ("Romance Standard Time", "파리 (UTC+1)"),
    ("Russian Standard Time", "모스크바 (UTC+3)"),
    ("Arabian Standard Time", "두바이 (UTC+4)"),
    ("India Standard Time", "뉴델리 (UTC+5:30)"),
    ("SE Asia Standard Time", "방콕 (UTC+7)"),
    ("China Standard Time", "베이징 (UTC+8)"),
    ("Singapore Standard Time", "싱가포르 (UTC+8)"),
    (DEFAULT_ZONE, "서울 (UTC+9)"),
    ("Tokyo Standard Time", "도쿄 (UTC+9)"),
    ("AUS Eastern Standard Time", "시드니 (UTC+10)"),
    ("New Zealand Standard Time", "오클랜드 (UTC+12)"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub year: i64,
    /// 1..=12.
    pub month: u32,
    pub day: u32,
    /// 0 is Sunday.
    pub weekday: u32,
    pub hour: u32,
    pub minute: u32,
}

/// The calendar reading of `secs` after 1970-01-01 00:00.
pub fn civil(secs: i64) -> Time {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-date algorithm (public domain).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    Time {
        year: yoe + era * 400 + i64::from(month <= 2),
        month,
        day,
        weekday: (days + 4).rem_euclid(7) as u32,
        hour: (rest / 3600) as u32,
        minute: (rest / 60 % 60) as u32,
    }
}

#[cfg(windows)]
mod system {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation, SetDynamicTimeZoneInformation,
    };

    use super::Time;

    pub fn now() -> Time {
        let mut t = SYSTEMTIME::default();
        // SAFETY: it fills the structure given.
        unsafe { GetLocalTime(&mut t) };
        Time {
            year: t.wYear.into(),
            month: t.wMonth.into(),
            day: t.wDay.into(),
            weekday: t.wDayOfWeek.into(),
            hour: t.wHour.into(),
            minute: t.wMinute.into(),
        }
    }

    fn empty() -> DYNAMIC_TIME_ZONE_INFORMATION {
        // SAFETY: a structure of integers, valid when zeroed.
        unsafe { std::mem::zeroed() }
    }

    pub fn zone() -> (String, i32) {
        let mut info = empty();
        // SAFETY: it fills the structure given.
        let id = unsafe { GetDynamicTimeZoneInformation(&mut info) };
        let name = &info.TimeZoneKeyName;
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        // 2 is TIME_ZONE_ID_DAYLIGHT: summer time is on.
        let extra = if id == 2 { info.DaylightBias } else { info.StandardBias };
        (String::from_utf16_lossy(&name[..len]), -(info.Bias + extra))
    }

    pub fn set_zone(key: &str) -> bool {
        let mut info = empty();
        for (to, from) in info.TimeZoneKeyName.iter_mut().zip(key.encode_utf16().take(127)) {
            *to = from;
        }
        // SAFETY: a filled structure that outlives the call.
        unsafe { SetDynamicTimeZoneInformation(&info) != 0 }
    }
}

/// Previews and tests off ShizukuOS read the clock as Seoul does.
#[cfg(not(windows))]
mod system {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{DEFAULT_ZONE, Time, civil};

    pub fn now() -> Time {
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        civil(secs + 9 * 3600)
    }

    pub fn zone() -> (String, i32) {
        (DEFAULT_ZONE.to_string(), 540)
    }

    pub fn set_zone(_: &str) -> bool {
        true
    }
}

/// The local time now.
pub fn now() -> Time {
    system::now()
}

/// The account's zone, by its Windows key name.
pub fn zone() -> String {
    system::zone().0
}

/// Minutes east of UTC right now, summer time included.
pub fn offset() -> i32 {
    system::zone().1
}

/// Chooses the zone for this account; false when it can't be kept.
pub fn set_zone(key: &str) -> bool {
    system::set_zone(key)
}

/// "14:05" or "오후 2:05".
pub fn hours(t: Time, h24: bool) -> String {
    if h24 {
        return format!("{:02}:{:02}", t.hour, t.minute);
    }
    let half = if t.hour < 12 { "오전" } else { "오후" };
    let h = match t.hour % 12 {
        0 => 12,
        h => h,
    };
    format!("{half} {h}:{:02}", t.minute)
}

/// What the `appearance` value means at this hour: "auto" is dark from 19:00
/// to 07:00.
pub fn is_dark(appearance: &str, hour: u32) -> bool {
    match appearance {
        "dark" => true,
        "auto" => !(7..19).contains(&hour),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_the_dark_hours() {
        assert_eq!(civil(0), Time { year: 1970, month: 1, day: 1, weekday: 4, hour: 0, minute: 0 });
        // 2026-12-30 18:25 UTC is 2026-12-31 03:25 in Seoul, a Thursday.
        let t = civil(1_798_655_100 + 540 * 60);
        assert_eq!((t.year, t.month, t.day, t.weekday, t.hour, t.minute), (2026, 12, 31, 4, 3, 25));
        assert_eq!(hours(t, true), "03:25");
        assert_eq!(hours(t, false), "오전 3:25");
        assert_eq!(hours(civil(12 * 3600), false), "오후 12:00");
        assert!(ZONES.iter().any(|z| z.0 == DEFAULT_ZONE));
        assert!(is_dark("auto", 3) && !is_dark("auto", 12) && is_dark("dark", 12) && !is_dark("light", 3));
    }
}
