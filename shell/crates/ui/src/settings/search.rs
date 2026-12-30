//! Matching for the search field: case and spaces do not matter, and a query of
//! Korean initial consonants ("ㅂㄱ") finds the words they start ("밝기").

const CHOSEONG: [char; 19] =
    ['ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ'];

/// Lower case without spaces or middle dots.
pub fn fold(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && *c != '·').flat_map(char::to_lowercase).collect()
}

/// The initial consonant of each Hangul syllable; other characters stay.
fn initials(s: &str) -> String {
    s.chars()
        .map(|c| match c as u32 {
            u @ 0xAC00..=0xD7A3 => CHOSEONG[((u - 0xAC00) / 588) as usize],
            _ => c,
        })
        .collect()
}

/// Where `needle` (already [`fold`]ed) is in `text`: `Some(true)` at its start.
pub fn find(text: &str, needle: &str) -> Option<bool> {
    if needle.is_empty() {
        return None;
    }
    let hay = fold(text);
    let at = if needle.chars().all(|c| CHOSEONG.contains(&c)) {
        let hay = initials(&hay);
        hay.find(needle)
    } else {
        hay.find(needle)
    };
    at.map(|i| i == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_case_spaces_and_hangul_initials() {
        assert_eq!(find("Dock 자동 가리기", &fold("dock자동")), Some(true));
        assert_eq!(find("화면 밝기", &fold("ㅂㄱ")), Some(false));
        assert_eq!(find("밝기", &fold("ㅂㄱ")), Some(true));
        assert_eq!(find("밝기", &fold("밝")), Some(true));
        assert_eq!(find("음량", &fold("ㅂ")), None);
        assert_eq!(find("Wi-Fi", &fold("wi-fi")), Some(true));
        assert_eq!(find("anything", ""), None);
    }
}
