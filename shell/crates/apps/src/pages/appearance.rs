use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

/// The keys here are carried out by the desktop shell.
pub struct Appearance;

impl PageSource for Appearance {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "appearance",
            title: "화면 모드",
            summary: "창과 메뉴 막대, Dock의 색과 효과를 정합니다.",
            section: Section::Personal,
            order: 1,
            color: 0x3A3A44,
            icon: Icon::Appearance,
            keywords: "다크 라이트 테마 투명 유리 애니메이션 dark light mode liquid glass",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("appearance", "light"), ("transparency", "true"), ("animations", "true")]
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        vec![
            Group::new(vec![
                Row::choice("appearance", "화면 모드", &[("light", "라이트"), ("dark", "다크"), ("auto", "자동")])
                    .note("자동은 낮(7시~19시)에는 라이트, 밤에는 다크입니다."),
            ]),
            Group::titled(
                "효과",
                vec![
                    Row::switch("transparency", "투명 효과")
                        .note("Dock과 메뉴, 사이드바가 유리처럼 뒤를 비춥니다. 끄면 느린 컴퓨터에서 빨라집니다."),
                    Row::switch("animations", "창 애니메이션").note("창을 열고 닫거나 최소화할 때의 움직임입니다."),
                ],
            ),
        ]
    }
}
