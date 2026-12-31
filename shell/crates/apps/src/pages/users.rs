use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

pub struct Users;

impl PageSource for Users {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "users",
            title: "사용자",
            summary: "로그인한 계정을 보고 화면 잠금을 정합니다.",
            section: Section::Account,
            order: 1,
            color: 0xFF9500,
            icon: Icon::Users,
            keywords: "계정 관리자 화면 잠금 자동 account user admin lock",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("lock_after", "10")]
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let minutes = [("1", "1분"), ("5", "5분"), ("10", "10분"), ("15", "15분"), ("30", "30분"), ("0", "안 함")];
        let minutes: Vec<(String, String)> = minutes.iter().map(|&(v, l)| (v.to_string(), l.to_string())).collect();
        let lock = Group::titled("화면 잠금", vec![Row::choice("lock_after", "자동 잠금", &minutes)])
            .footer("이 시간 동안 입력이 없으면 화면을 잠급니다. 풀 때는 계정 암호를 씁니다.");
        let account = match machine::account() {
            Some(a) => Group::new(vec![
                Row::info("계정 번호", a.uid.to_string()),
                Row::info("계정 종류", if a.admin { "관리자" } else { "일반 사용자" }),
                Row::info("이 컴퓨터의 계정 수", format!("{}개", a.count)),
            ]),
            None => Group::new(vec![Row::info("사용자", "계정 정보를 읽을 수 없습니다")]),
        };
        vec![account, lock]
    }
}
