use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

pub struct Users;

impl PageSource for Users {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "users",
            title: "사용자",
            summary: "로그인한 계정을 봅니다.",
            section: Section::Account,
            order: 1,
            color: 0xFF9500,
            icon: Icon::Users,
            keywords: "계정 관리자 account user admin",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        match machine::account() {
            Some(a) => vec![Group::new(vec![
                Row::info("계정 번호", a.uid.to_string()),
                Row::info("계정 종류", if a.admin { "관리자" } else { "일반 사용자" }),
                Row::info("이 컴퓨터의 계정 수", format!("{}개", a.count)),
            ])],
            None => vec![Group::new(vec![Row::info("사용자", "계정 정보를 읽을 수 없습니다")])],
        }
    }
}
