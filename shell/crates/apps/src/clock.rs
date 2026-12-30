//! The clock as settings.txt wants it read. ShizukuOS keeps its clock in UTC
//! and has no time zone database, so the zone is an offset this setting adds.

use std::time::{SystemTime, UNIX_EPOCH};

/// Minutes east of UTC when settings.txt does not say: Korea.
pub const DEFAULT_ZONE: i32 = 540;

/// `(minutes east of UTC, shown name)`. No daylight saving time.
pub const ZONES: &[(i32, &str)] = &[
    (-600, "호놀룰루 (UTC−10)"),
    (-480, "로스앤젤레스 (UTC−8)"),
    (-300, "뉴욕 (UTC−5)"),
    (-180, "상파울루 (UTC−3)"),
    (0, "런던 · UTC"),
    (60, "베를린 · 파리 (UTC+1)"),
    (180, "모스크바 (UTC+3)"),
    (240, "두바이 (UTC+4)"),
    (330, "뉴델리 (UTC+5:30)"),
    (420, "방콕 (UTC+7)"),
    (480, "베이징 · 싱가포르 (UTC+8)"),
    (540, "서울 · 도쿄 (UTC+9)"),
    (600, "시드니 (UTC+10)"),
    (720, "오클랜드 (UTC+12)"),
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

/// The zone offset a `timezone` value names.
pub fn zone(value: &str) -> i32 {
    value.parse().ok().filter(|m| (-720..=840).contains(m)).unwrap_or(DEFAULT_ZONE)
}

/// The time now, `offset` minutes east of UTC.
pub fn now(offset: i32) -> Time {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    civil(secs + i64::from(offset) * 60)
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
    fn dates_zones_and_the_dark_hours() {
        assert_eq!(civil(0), Time { year: 1970, month: 1, day: 1, weekday: 4, hour: 0, minute: 0 });
        // 2026-12-30 18:25 UTC is 2026-12-31 03:25 in Seoul, a Thursday.
        let t = civil(1_798_655_100 + 540 * 60);
        assert_eq!((t.year, t.month, t.day, t.weekday, t.hour, t.minute), (2026, 12, 31, 4, 3, 25));
        assert_eq!(hours(t, true), "03:25");
        assert_eq!(hours(t, false), "오전 3:25");
        assert_eq!(hours(civil(12 * 3600), false), "오후 12:00");
        assert_eq!(zone("nonsense"), DEFAULT_ZONE);
        assert_eq!(zone("-480"), -480);
        assert!(is_dark("auto", 3) && !is_dark("auto", 12) && is_dark("dark", 12) && !is_dark("light", 3));
    }
}
