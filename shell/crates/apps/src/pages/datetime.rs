use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::clock;

#[derive(Default)]
pub struct DateTime {
    shown: Option<clock::Time>,
}

const WEEKDAYS: [&str; 7] = ["일", "월", "화", "수", "목", "금", "토"];

impl PageSource for DateTime {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "datetime",
            title: "날짜와 시간",
            summary: "시간대와 메뉴 막대의 시계를 정합니다.",
            section: Section::System,
            order: 1,
            color: 0x0A84FF,
            icon: Icon::Clock,
            keywords: "시계 시간대 24시간 오전 오후 date time zone clock",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("timezone", clock::DEFAULT_ZONE), ("clock_24h", "true"), ("clock_date", "true")]
    }

    fn groups(&self, v: &Values) -> Vec<Group> {
        let now = clock::now();
        let date = format!(
            "{}년 {}월 {}일 ({})",
            now.year,
            now.month,
            now.day,
            WEEKDAYS[now.weekday as usize % 7]
        );
        let zones: Vec<(String, String)> =
            clock::ZONES.iter().map(|&(key, name)| (key.to_string(), name.to_string())).collect();
        vec![
            Group::titled(
                "지금",
                vec![Row::info("날짜", date), Row::info("시각", clock::hours(now, v.get("clock_24h") != "false"))],
            ),
            Group::new(vec![Row::choice("timezone", "시간대", &zones)])
                .footer("이 계정의 시간대입니다. 모든 앱의 시각에 적용됩니다."),
            Group::titled(
                "메뉴 막대",
                vec![Row::switch("clock_24h", "24시간 표시"), Row::switch("clock_date", "날짜와 요일 표시")],
            ),
        ]
    }

    fn apply(&mut self, key: &str, values: &Values) -> Result<(), String> {
        if key == "timezone" && !clock::set_zone(values.get(key)) {
            return Err("시간대를 저장할 수 없습니다. 로그인한 계정에서만 바꿀 수 있습니다.".to_string());
        }
        Ok(())
    }

    fn sync(&mut self, values: &mut Values) {
        // The system keeps the zone: the clock app may have changed it.
        values.set("timezone", clock::zone());
    }

    fn kept_by_system(&self) -> &[&str] {
        &["timezone"]
    }

    fn refresh(&mut self) -> bool {
        // Redraws when the minute turns.
        let now = Some(clock::now());
        let changed = now != self.shown;
        self.shown = now;
        changed
    }
}
