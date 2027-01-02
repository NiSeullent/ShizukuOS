//! Calendar arithmetic and the world clock's daylight saving rules.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DateTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Days since 1970-01-01 of a Gregorian date.
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((yoe + era * 400 + if m <= 2 { 1 } else { 0 }) as i32, m, d)
}

/// 0 is Sunday.
pub fn weekday(y: i32, m: u32, d: u32) -> u32 {
    (days_from_civil(y, m, d) + 4).rem_euclid(7) as u32
}

pub fn days_in_month(y: i32, m: u32) -> u32 {
    let next = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (days_from_civil(next.0, next.1, 1) - days_from_civil(y, m, 1)) as u32
}

pub const WEEKDAYS: [&str; 7] = ["일", "월", "화", "수", "목", "금", "토"];

impl DateTime {
    /// Minutes since 1970-01-01 00:00 of this wall clock reading.
    pub fn minutes(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 1440 + self.hour as i64 * 60 + self.minute as i64
    }

    pub fn from_minutes(t: i64) -> Self {
        let (year, month, day) = civil_from_days(t.div_euclid(1440));
        let m = t.rem_euclid(1440);
        DateTime { year, month, day, hour: (m / 60) as u32, minute: (m % 60) as u32, second: 0 }
    }

    pub fn weekday(&self) -> u32 {
        weekday(self.year, self.month, self.day)
    }
}

/// The n-th (from 1) Sunday of a month, or the last one for n = 0.
fn sunday(y: i32, m: u32, n: u32) -> u32 {
    let first = 1 + (7 - weekday(y, m, 1)) % 7;
    if n > 0 {
        return first + 7 * (n - 1);
    }
    let mut d = first;
    while d + 7 <= days_in_month(y, m) {
        d += 7;
    }
    d
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dst {
    None,
    /// Second Sunday of March to first Sunday of November, at 02:00 local.
    Us,
    /// Last Sunday of March to last Sunday of October, at 01:00 UTC.
    Eu,
    /// First Sunday of October to first Sunday of April, at 02:00 standard.
    AustraliaSouth,
}

pub struct City {
    pub id: &'static str,
    pub name: &'static str,
    /// Standard offset from UTC in minutes.
    pub offset: i32,
    pub dst: Dst,
    pub lat: f64,
    pub lon: f64,
}

const fn city(id: &'static str, name: &'static str, offset: i32, dst: Dst, lat: f64, lon: f64) -> City {
    City { id, name, offset, dst, lat, lon }
}

/// The cities the world clock and the weather widget offer.
pub const CITIES: [City; 16] = [
    city("seoul", "서울", 540, Dst::None, 37.57, 126.98),
    city("busan", "부산", 540, Dst::None, 35.18, 129.08),
    city("jeju", "제주", 540, Dst::None, 33.50, 126.53),
    city("tokyo", "도쿄", 540, Dst::None, 35.68, 139.69),
    city("beijing", "베이징", 480, Dst::None, 39.90, 116.40),
    city("singapore", "싱가포르", 480, Dst::None, 1.35, 103.82),
    city("delhi", "델리", 330, Dst::None, 28.61, 77.21),
    city("dubai", "두바이", 240, Dst::None, 25.20, 55.27),
    city("moscow", "모스크바", 180, Dst::None, 55.76, 37.62),
    city("paris", "파리", 60, Dst::Eu, 48.86, 2.35),
    city("berlin", "베를린", 60, Dst::Eu, 52.52, 13.40),
    city("london", "런던", 0, Dst::Eu, 51.51, -0.13),
    city("newyork", "뉴욕", -300, Dst::Us, 40.71, -74.01),
    city("chicago", "시카고", -360, Dst::Us, 41.88, -87.63),
    city("losangeles", "로스앤젤레스", -480, Dst::Us, 34.05, -118.24),
    city("sydney", "시드니", 600, Dst::AustraliaSouth, -33.87, 151.21),
];

pub fn find_city(id: &str) -> Option<&'static City> {
    CITIES.iter().find(|c| c.id == id)
}

impl City {
    /// Whether summer time is in force at `utc`.
    pub fn summer(&self, utc: DateTime) -> bool {
        let t = utc.minutes();
        let y = utc.year;
        let at = |y: i32, m: u32, d: u32, hour: i64| days_from_civil(y, m, d) * 1440 + hour * 60;
        match self.dst {
            Dst::None => false,
            Dst::Us => {
                // 02:00 standard in spring, 02:00 daylight in autumn.
                let begin = at(y, 3, sunday(y, 3, 2), 2) - self.offset as i64;
                let end = at(y, 11, sunday(y, 11, 1), 2) - self.offset as i64 - 60;
                t >= begin && t < end
            }
            Dst::Eu => t >= at(y, 3, sunday(y, 3, 0), 1) && t < at(y, 10, sunday(y, 10, 0), 1),
            Dst::AustraliaSouth => {
                let begin = at(y, 10, sunday(y, 10, 1), 2) - self.offset as i64;
                let end = at(y, 4, sunday(y, 4, 1), 2) - self.offset as i64;
                t >= begin || t < end
            }
        }
    }

    pub fn local(&self, utc: DateTime) -> DateTime {
        let shift = self.offset as i64 + if self.summer(utc) { 60 } else { 0 };
        let mut out = DateTime::from_minutes(utc.minutes() + shift);
        out.second = utc.second;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime {
        DateTime { year, month, day, hour, minute, second: 0 }
    }

    #[test]
    fn dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(weekday(2026, 12, 31), 4);
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        for z in (-800_000..800_000).step_by(997) {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }

    #[test]
    fn summer_time_changes_at_the_right_minute() {
        let ny = find_city("newyork").unwrap();
        // 2027: 14 March 07:00 UTC and 7 November 06:00 UTC.
        assert!(!ny.summer(utc(2027, 3, 14, 6, 59)));
        assert!(ny.summer(utc(2027, 3, 14, 7, 0)));
        assert!(ny.summer(utc(2027, 11, 7, 5, 59)));
        assert!(!ny.summer(utc(2027, 11, 7, 6, 0)));
        let london = find_city("london").unwrap();
        assert!(!london.summer(utc(2027, 3, 28, 0, 59)));
        assert!(london.summer(utc(2027, 3, 28, 1, 0)));
        assert!(!london.summer(utc(2027, 10, 31, 1, 0)));
        let sydney = find_city("sydney").unwrap();
        assert!(sydney.summer(utc(2027, 1, 15, 0, 0)));
        assert!(!sydney.summer(utc(2027, 6, 15, 0, 0)));
        assert_eq!(find_city("seoul").unwrap().local(utc(2026, 12, 31, 16, 30)), utc(2027, 1, 1, 1, 30));
    }
}
