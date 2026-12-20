//! Random passwords.

use crate::vault::Secret;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT: &[u8] = b"0123456789";
/// No quotes, backslash, `$`, spaces or URL delimiters: these survive shells,
/// YAML and most connection strings.
const SYMBOL: &[u8] = b"-_.~!*+=^";

pub const DEFAULT_LEN: usize = 32;

/// A password with at least one character of every class. `len` is clamped to
/// 8..=256.
pub fn password(len: usize, symbols: bool) -> Secret {
    let mut classes = vec![LOWER, UPPER, DIGIT];
    if symbols {
        classes.push(SYMBOL);
    }
    let all = classes.concat();
    loop {
        let s: zeroize::Zeroizing<Vec<u8>> =
            zeroize::Zeroizing::new((0..len.clamp(8, 256)).map(|_| pick(&all)).collect());
        // Retrying whole passwords keeps every valid one equally likely.
        if classes.iter().all(|c| s.iter().any(|b| c.contains(b))) {
            return Secret::new(String::from_utf8_lossy(&s));
        }
    }
}

fn pick(set: &[u8]) -> u8 {
    // Rejects the uneven tail so no character is favoured.
    let limit = 256 - 256 % set.len();
    loop {
        let mut b = [0u8];
        getrandom::fill(&mut b).expect("the OS random source works");
        if (b[0] as usize) < limit {
            return set[b[0] as usize % set.len()];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_every_class_and_the_right_length() {
        for _ in 0..200 {
            let p = password(8, true);
            assert_eq!(p.expose().len(), 8);
            for c in [LOWER, UPPER, DIGIT, SYMBOL] {
                assert!(p.expose().bytes().any(|b| c.contains(&b)));
            }
        }
        assert!(
            password(64, false)
                .expose()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        );
        assert_ne!(password(32, true), password(32, true));
    }
}
