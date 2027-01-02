//! The weather widget's one source: Open-Meteo (https://open-meteo.com), which
//! needs no key and is free for non-commercial use (10,000 calls a day; data
//! under CC BY 4.0). Nothing is sent until the person turns it on, and then only
//! the coordinates of the city they chose.

use crate::json::Json;
use crate::time::City;

pub const HOST: &str = "api.open-meteo.com";
pub const ATTRIBUTION: &str = "Open-Meteo.com · CC BY 4.0";
pub const MAX_ANSWER: usize = 64 * 1024;

pub fn path(city: &City) -> String {
    format!(
        "/v1/forecast?latitude={:.2}&longitude={:.2}&current=temperature_2m,weather_code\
         &daily=weather_code,temperature_2m_max,temperature_2m_min&timezone=auto&forecast_days=4",
        city.lat, city.lon
    )
}

#[derive(Clone, PartialEq, Debug)]
pub struct Day {
    /// "2027-01-02".
    pub date: String,
    pub code: u32,
    pub high: f64,
    pub low: f64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Report {
    pub now: f64,
    pub code: u32,
    pub days: Vec<Day>,
}

pub fn parse(body: &str) -> Option<Report> {
    let v = Json::parse(body)?;
    let current = v.get("current")?;
    let temp = |j: &Json| j.num().filter(|t| (-100.0..=70.0).contains(t));
    let code = |j: &Json| j.num().filter(|c| (0.0..=99.0).contains(c)).map(|c| c as u32);
    let daily = v.get("daily")?;
    let mut days = Vec::new();
    for i in 0..4 {
        let get = |k: &str| daily.get(k).and_then(|a| a.at(i));
        let Some(Json::Str(date)) = get("time") else { break };
        days.push(Day {
            date: date.chars().take(10).collect(),
            code: code(get("weather_code")?)?,
            high: temp(get("temperature_2m_max")?)?,
            low: temp(get("temperature_2m_min")?)?,
        });
    }
    Some(Report { now: temp(current.get("temperature_2m")?)?, code: code(current.get("weather_code")?)?, days })
}

/// WMO weather codes.
pub fn describe(code: u32) -> &'static str {
    match code {
        0 => "맑음",
        1 => "대체로 맑음",
        2 => "구름 조금",
        3 => "흐림",
        45 | 48 => "안개",
        51..=57 => "이슬비",
        61..=67 => "비",
        71..=77 => "눈",
        80..=82 => "소나기",
        85 | 86 => "눈 소나기",
        95..=99 => "뇌우",
        _ => "알 수 없음",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_read_and_a_wrong_one_refused() {
        let body = r#"{"latitude":37.55,"current":{"time":"2027-01-01T00:00","temperature_2m":-4.3,"weather_code":71},
            "daily":{"time":["2027-01-01","2027-01-02"],"weather_code":[71,0],
            "temperature_2m_max":[0.5,3.0],"temperature_2m_min":[-8,-6.5]}}"#;
        let r = parse(body).unwrap();
        assert_eq!((r.now, r.code, r.days.len()), (-4.3, 71, 2));
        assert_eq!(describe(r.code), "눈");
        assert_eq!(r.days[1].date, "2027-01-02");
        assert_eq!(parse("{\"error\":true,\"reason\":\"x\"}"), None);
        assert_eq!(parse(&body.replace("-4.3", "1e9")), None);
        assert!(path(crate::time::find_city("seoul").unwrap()).starts_with("/v1/forecast?latitude=37.57&longitude=126.98&"));
    }
}
