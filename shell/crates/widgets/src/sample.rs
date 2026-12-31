//! Made-up data for the previews and the tests (never shipped to Windows).

use crate::draw::{Battery, Data, Drive, Weather};
use crate::provider::{Frame, Row};
use crate::store;
use crate::time::DateTime;
use crate::weather;

pub fn data() -> Data {
    let utc = DateTime { year: 2027, month: 1, day: 2, hour: 1, minute: 9, second: 35 };
    let now = DateTime { hour: 10, ..utc };
    let report = weather::Report {
        now: -3.0,
        code: 71,
        days: (2..6).map(|d| weather::Day { date: format!("2027-01-0{d}"), code: [71, 0, 3, 61][d - 2], high: 2.0, low: -6.0 }).collect(),
    };
    let names = ["파일", "Terrasphere", "편집기", "설정", "그림판", "계산기", "음악", "시계"];
    Data {
        now,
        utc,
        cpu: Some(23),
        cpu_history: (0..60).map(|i| (30 + (i * 37 % 41)) as u8).collect(),
        memory: (1400 << 20, 4096 << 20),
        drives: vec![Drive { letter: 'C', free: 5 << 30, total: 8 << 30 }, Drive { letter: 'E', free: 1 << 30, total: 32 << 30 }],
        battery: Some(Battery { percent: Some(76), charging: true }),
        music: Some("밤편지 - 음악".into()),
        photo: macrust_ui::tiny_skia::Pixmap::new(64, 48).map(|mut p| {
            p.fill(macrust_ui::gfx::rgba(120, 160, 220, 1.0));
            std::rc::Rc::new(p)
        }),
        notes: "장보기\n우유, 계란, 김치\n저녁에 산책".into(),
        reminders: store::reminders("- [ ] 우유 사기\n- [ ] 회의 @2027-01-02 09:00\n- [x] 메일 보내기\n- [ ] 병원 예약 @2027-01-09 14:00\n"),
        weather: [("seoul".to_string(), Weather::Report(report))].into(),
        weather_on: true,
        launch: names.iter().map(|n| (n.to_string(), None)).collect(),
        frames: [("sample.uptime".to_string(), Frame {
            title: "가동 시간".into(),
            rows: vec![Row::Big("3:12:05".into()), Row::Bar(40, "부하".into()), Row::Line("누른 횟수 2".into()), Row::Button("count".into(), "세기".into())],
        })].into(),
        provider_names: [("sample.uptime".to_string(), "가동 시간".to_string())].into(),
        month: 0,
        sweep: true,
    }
}
