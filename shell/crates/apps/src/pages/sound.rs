use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

#[derive(Default)]
pub struct Sound {
    device: Option<(u32, bool)>,
}

impl PageSource for Sound {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "sound",
            title: "사운드",
            summary: "스피커와 헤드폰의 음량을 조절합니다.",
            section: Section::Devices,
            order: 2,
            color: 0xFF2D55,
            icon: Icon::Sound,
            keywords: "소리 음량 볼륨 음소거 스피커 이퀄라이저 믹서 sound volume mute audio equalizer mixer",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("volume", "70"), ("muted", "false")]
    }

    fn groups(&self, v: &Values) -> Vec<Group> {
        if self.device.is_none() {
            return vec![Group::titled("출력", vec![Row::info("출력 장치", "사용할 수 있는 오디오 장치가 없습니다")])];
        }
        vec![
            Group::titled(
                "출력",
                vec![
                    Row::slider("volume", "출력 음량", 0.0, 100.0, "%").enabled(!v.on("muted")),
                    Row::switch("muted", "음소거"),
                ],
            ),
            Group::titled(
                "사운드 매니저",
                vec![Row::button("sound.manager", "자세한 음향 설정", "열기")
                    .note("프로그램별 음량, 이퀄라이저, 가상 서라운드, MIDI 신디사이저")],
            ),
        ]
    }

    fn action(&mut self, id: &str, _: &str, _: &mut Values) -> Result<Option<String>, String> {
        if id != "sound.manager" {
            return Err("알 수 없는 동작입니다.".to_string());
        }
        if !machine::run(r"C:\SHZ\SYS64\SHZSNDMGR.EXE", "") {
            return Err("사운드 매니저를 열지 못했습니다.".to_string());
        }
        Ok(None)
    }

    fn apply(&mut self, _: &str, v: &Values) -> Result<(), String> {
        let now = machine::volume().ok_or("오디오 장치가 없습니다.")?;
        let level = v.get("volume").parse().unwrap_or(now.0);
        let muted = if v.has("muted") { v.on("muted") } else { now.1 };
        if !machine::set_volume(level, muted) {
            return Err("음량을 바꾸지 못했습니다.".to_string());
        }
        self.device = Some((level, muted));
        Ok(())
    }

    /// The device is the truth about the level it plays at.
    fn sync(&mut self, v: &mut Values) {
        if let Some((level, muted)) = machine::volume() {
            v.set("volume", level.to_string());
            v.set("muted", muted.to_string());
        }
    }

    fn refresh(&mut self) -> bool {
        let now = machine::volume();
        let changed = now != self.device;
        self.device = now;
        changed
    }
}
