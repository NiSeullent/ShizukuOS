//! Matching for the search field: case and spaces do not matter, a query of
//! Korean initial consonants ("ㅂㄱ") finds the words they start ("밝기"), and
//! a syllable still being typed ("화며") finds the one it will become ("화면").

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

/// Whether the last character typed, `typed`, can become `whole`.
fn unfinished(typed: char, whole: char) -> bool {
    let syllable = |c: char| (c as u32).checked_sub(0xAC00).filter(|i| *i < 11_172);
    match (syllable(typed), syllable(whole)) {
        // No final consonant yet: any with the same initial and vowel.
        (Some(t), Some(w)) => t % 28 == 0 && w / 28 == t / 28,
        (None, Some(w)) => CHOSEONG.get((w / 588) as usize) == Some(&typed),
        _ => false,
    }
}

/// The byte where `needle` first is in `hay`, its last character allowed to be
/// unfinished.
fn position(hay: &str, needle: &str) -> Option<usize> {
    let mut rest = needle.chars();
    let last = rest.next_back()?;
    let head = rest.as_str();
    hay.char_indices().map(|(i, _)| i).find(|&i| {
        let Some(after) = hay[i..].strip_prefix(head) else { return false };
        after.chars().next().is_some_and(|c| c == last || unfinished(last, c))
    })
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
        position(&hay, needle)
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
        assert_eq!(find("화면 모드", &fold("화며")), Some(true));
        assert_eq!(find("배경화면", &fold("화ㅁ")), Some(false));
        assert_eq!(find("화면", &fold("화면")), Some(true));
        assert_eq!(find("화면", &fold("화멸")), None);
        assert_eq!(find("화면", &fold("며며")), None);
        assert_eq!(find("anything", ""), None);
    }
}
