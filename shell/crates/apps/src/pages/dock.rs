use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

/// The keys here are carried out by the desktop shell.
pub struct Dock;

impl PageSource for Dock {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "dock",
            title: "Dock",
            summary: "화면 아래의 앱 모음이 보이는 방식을 정합니다.",
            section: Section::Personal,
            order: 3,
            color: 0x5856D6,
            icon: Icon::Dock,
            keywords: "독 작업 표시줄 아이콘 확대 가리기 taskbar dock",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("icon_size", "48"), ("magnification", "true"), ("magnified_size", "68"), ("dock_autohide", "false")]
    }

    fn groups(&self, v: &Values) -> Vec<Group> {
        vec![
            Group::titled(
                "크기",
                vec![
                    Row::slider("icon_size", "아이콘 크기", 32.0, 96.0, "pt"),
                    Row::switch("magnification", "확대").note("포인터 아래의 아이콘이 커집니다."),
                    Row::slider("magnified_size", "확대했을 때 크기", 40.0, 128.0, "pt").enabled(v.on("magnification")),
                ],
            ),
            Group::titled(
                "보기",
                vec![Row::switch("dock_autohide", "자동으로 가리기").note("포인터를 화면 아래 끝에 두면 나타납니다.")],
            ),
        ]
    }
}
