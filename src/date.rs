//! Just enough calendar for expiry dates.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

pub fn format_days(z: i64) -> String {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{:02}", doy - (153 * mp + 2) / 5 + 1)
}

/// `YYYY-MM-DD` as days since 1970, or None if it is not a real date.
pub fn parse(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let z = days(n(0..4)?, n(5..7)?, n(8..10)?);
    // Rejects 2027-02-30 and month 13: they do not survive the round trip.
    (format_days(z) == s).then_some(z)
}

/// Today in the local time zone, as days since 1970.
pub fn today_days() -> i64 {
    // Inferred, because naming `time_t` is deprecated on musl.
    let t = now() as _;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call.
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return now().div_euclid(86400);
    }
    days(
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        i64::from(tm.tm_mday),
    )
}

pub fn today() -> String {
    format_days(today_days())
}

/// Accepts `YYYY-MM-DD` or `90d` (from today).
pub fn parse_input(s: &str) -> Option<String> {
    if let Some(n) = s.strip_suffix('d') {
        let n: i64 = n.parse().ok().filter(|n| (0..=36500).contains(n))?;
        return Some(format_days(today_days() + n));
    }
    parse(s).map(format_days)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse("1970-01-01"), Some(0));
        assert_eq!(parse("2000-03-01"), Some(11017));
        assert!(parse("2028-02-29").is_some());
        for bad in [
            "2027-02-29",
            "2027-13-01",
            "2027-1-01",
            "27-01-01",
            "+027-01-01",
            "2027-01-0é",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        for z in (-200_000..200_000).step_by(997) {
            assert_eq!(parse(&format_days(z)), Some(z));
        }
        assert_eq!(parse_input("0d"), Some(today()));
        assert_eq!(parse_input("-5d"), None);
    }
}
