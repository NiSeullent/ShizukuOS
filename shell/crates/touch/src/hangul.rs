//! Two-set (dubeolsik) Hangul composition for the touch keyboard: the same
//! automaton as user32's `user32_hangul.h`, plus deleting jamo by jamo.
//!
//! The keyboard composes by itself and types characters, so it works whether
//! or not the program in front has the Korean input method switched on.

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composer {
    cho: u8,  // initial consonant index + 1
    jung: u8, // vowel index + 1
    jong: u8, // final consonant index
}

/// What to do to the text: delete `erase` characters, then type `insert`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Edit {
    pub erase: u8,
    pub insert: String,
}

const CHO: [char; 19] = ['ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ'];
const JONG: [char; 28] = ['\0', 'ㄱ', 'ㄲ', 'ㄳ', 'ㄴ', 'ㄵ', 'ㄶ', 'ㄷ', 'ㄹ', 'ㄺ', 'ㄻ', 'ㄼ', 'ㄽ', 'ㄾ', 'ㄿ', 'ㅀ', 'ㅁ', 'ㅂ', 'ㅄ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ'];
/// (first, second, combined) as vowel indices.
const VOWELS: [(u8, u8, u8); 7] = [(8, 0, 9), (8, 1, 10), (8, 20, 11), (13, 4, 14), (13, 5, 15), (13, 20, 16), (18, 20, 19)];
/// (first, second, combined) as final consonant indices.
const FINALS: [(u8, u8, u8); 11] = [(1, 19, 3), (4, 22, 5), (4, 27, 6), (8, 1, 9), (8, 16, 10), (8, 17, 11), (8, 19, 12), (8, 25, 13), (8, 26, 14), (8, 27, 15), (17, 19, 18)];

fn cho_of(c: char) -> Option<u8> {
    CHO.iter().position(|&x| x == c).map(|i| i as u8)
}
fn jong_of(c: char) -> u8 {
    JONG.iter().position(|&x| x == c).unwrap_or(0) as u8
}
fn vowel_of(c: char) -> Option<u8> {
    let u = c as u32;
    (0x314F..=0x3163).contains(&u).then(|| (u - 0x314F) as u8)
}

impl Composer {
    pub fn composing(&self) -> bool {
        self.cho != 0 || self.jung != 0
    }

    /// Forgets the syllable being built (it stays as typed).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    fn current(&self) -> Option<char> {
        match (self.cho, self.jung) {
            (0, 0) => None,
            (c, 0) => Some(CHO[c as usize - 1]),
            (0, v) => char::from_u32(0x314F + v as u32 - 1),
            (c, v) => char::from_u32(0xAC00 + ((c as u32 - 1) * 21 + v as u32 - 1) * 28 + self.jong as u32),
        }
    }

    /// Feeds one compatibility jamo.
    pub fn input(&mut self, jamo: char) -> Edit {
        let erase = u8::from(self.composing());
        let mut done = String::new(); // characters that are finished
        if let Some(v) = vowel_of(jamo) {
            if self.jong != 0 {
                // The final consonant moves on to start the next syllable.
                let (keep, carry) = match FINALS.iter().find(|f| f.2 == self.jong) {
                    Some(&(a, b, _)) => (a, JONG[b as usize]),
                    None => (0, JONG[self.jong as usize]),
                };
                self.jong = keep;
                done.extend(self.current());
                *self = Composer { cho: cho_of(carry).map_or(0, |c| c + 1), jung: v + 1, jong: 0 };
            } else if self.jung != 0 {
                match VOWELS.iter().find(|x| x.0 == self.jung - 1 && x.1 == v) {
                    Some(x) => self.jung = x.2 + 1,
                    None => {
                        done.extend(self.current());
                        *self = Composer { cho: 0, jung: v + 1, jong: 0 };
                    }
                }
            } else {
                self.jung = v + 1;
            }
        } else if let Some(c) = cho_of(jamo) {
            let jong = jong_of(jamo);
            if self.cho != 0 && self.jung != 0 && self.jong == 0 && jong != 0 {
                self.jong = jong;
            } else if self.jong != 0
                && let Some(x) = FINALS.iter().find(|x| x.0 == self.jong && x.1 == jong)
            {
                self.jong = x.2;
            } else {
                done.extend(self.current());
                *self = Composer { cho: c + 1, jung: 0, jong: 0 };
            }
        } else {
            done.extend(self.current());
            done.push(jamo);
            self.reset();
            return Edit { erase, insert: done };
        }
        done.extend(self.current());
        Edit { erase, insert: done }
    }

    /// Backspace: removes the last jamo of the syllable being built. `None`
    /// when nothing is being composed (the program gets a plain Backspace).
    pub fn backspace(&mut self) -> Option<Edit> {
        if !self.composing() {
            return None;
        }
        if self.jong != 0 {
            self.jong = FINALS.iter().find(|f| f.2 == self.jong).map_or(0, |f| f.0);
        } else if self.jung != 0 {
            self.jung = VOWELS.iter().find(|x| x.2 == self.jung - 1).map_or(0, |x| x.0 + 1);
        } else {
            self.cho = 0;
        }
        Some(Edit { erase: 1, insert: self.current().into_iter().collect() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_all(keys: &str) -> String {
        let mut c = Composer::default();
        let mut text = String::new();
        for k in keys.chars() {
            let e = if k == '<' {
                c.backspace().unwrap_or(Edit { erase: 1, insert: String::new() })
            } else if k == ' ' {
                c.reset();
                Edit { erase: 0, insert: " ".into() }
            } else {
                c.input(k)
            };
            for _ in 0..e.erase {
                text.pop();
            }
            text.push_str(&e.insert);
        }
        text
    }

    #[test]
    fn words() {
        assert_eq!(type_all("ㅎㅏㄴㄱㅡㄹ"), "한글");
        assert_eq!(type_all("ㅇㅏㄴㄴㅕㅇ"), "안녕");
        assert_eq!(type_all("ㄷㅏㄹㄱㅇㅣ"), "닭이");
        assert_eq!(type_all("ㄱㅏㅂㅅㅣ"), "갑시");
        assert_eq!(type_all("ㅇㅗㅏㄴ"), "완");
        assert_eq!(type_all("ㄱㅏㅃㅏ"), "가빠");
        assert_eq!(type_all("ㅋㅋㅋ"), "ㅋㅋㅋ");
        assert_eq!(type_all("ㅏㅑ"), "ㅏㅑ");
        assert_eq!(type_all("ㄱㅏ ㄴ"), "가 ㄴ");
        assert_eq!(type_all("ㅅㅣㅈㅜㅋㅜ"), "시주쿠");
    }

    #[test]
    fn backspace_takes_one_jamo() {
        assert_eq!(type_all("ㄷㅏㄹㄱ<"), "달");
        assert_eq!(type_all("ㄷㅏㄹㄱ<<"), "다");
        assert_eq!(type_all("ㄷㅏㄹㄱ<<<"), "ㄷ");
        assert_eq!(type_all("ㄷㅏㄹㄱ<<<<"), "");
        assert_eq!(type_all("ㅇㅗㅏ<"), "오");
        assert_eq!(type_all("ㅎㅏ <"), "하");
    }
}
