//! Certificate periods and calendar time.

/// One certificate's turn: a week of Unix time, numbered from 1970.
///
/// The certificate for a period is valid from [`Period::MARGIN_SECONDS`]
/// before the week starts until the same margin after it ends, thirteen days
/// in all, which stays inside the two weeks browsers allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Period(pub u64);

impl Period {
    /// How long a device uses one certificate: seven days.
    pub const SECONDS: u64 = 7 * 24 * 3600;
    /// How far the certificate's validity extends either side of its
    /// period, and so how far apart the device's and the browser's clocks
    /// may be: three days.
    pub const MARGIN_SECONDS: u64 = 3 * 24 * 3600;

    /// The period containing a moment in Unix time.
    pub const fn at(unix_seconds: u64) -> Self {
        Self(unix_seconds / Self::SECONDS)
    }

    /// The previous, current and next period at a moment in Unix time.
    pub const fn around(unix_seconds: u64) -> [Self; 3] {
        let now = Self::at(unix_seconds).0;
        [
            Self(now.saturating_sub(1)),
            Self(now),
            Self(now.saturating_add(1)),
        ]
    }

    /// Start of the certificate's validity, in Unix time.
    pub const fn not_before(self) -> u64 {
        self.0
            .saturating_mul(Self::SECONDS)
            .saturating_sub(Self::MARGIN_SECONDS)
    }

    /// End of the certificate's validity, in Unix time.
    pub const fn not_after(self) -> u64 {
        self.0
            .saturating_add(1)
            .saturating_mul(Self::SECONDS)
            .saturating_add(Self::MARGIN_SECONDS)
    }
}

/// A moment as X.509 writes it.
pub(crate) struct Timestamp {
    /// `YYYYMMDDHHMMSSZ`.
    text: [u8; 15],
    year: u64,
}

impl Timestamp {
    pub(crate) fn new(unix_seconds: u64) -> Self {
        let days = unix_seconds / 86_400;
        let seconds = unix_seconds % 86_400;

        // Days since 1970 to a calendar date (Howard Hinnant's algorithm,
        // for non-negative day counts).
        let z = days + 719_468;
        let era = z / 146_097;
        let day_of_era = z % 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        // Years past 9999 cannot be written; no clock should say so.
        let year = (year_of_era + era * 400 + u64::from(month <= 2)).min(9999);

        let mut text = [b'Z'; 15];
        let mut put = |at: usize, digits: usize, mut value: u64| {
            for i in (0..digits).rev() {
                text[at + i] = b'0' + (value % 10) as u8;
                value /= 10;
            }
        };
        put(0, 4, year);
        put(4, 2, month);
        put(6, 2, day);
        put(8, 2, seconds / 3600);
        put(10, 2, seconds / 60 % 60);
        put(12, 2, seconds % 60);
        Self { text, year }
    }

    /// The ASN.1 tag and text: `UTCTime` through 2049 and `GeneralizedTime`
    /// from 2050, as RFC 5280 requires.
    pub(crate) fn asn1(&self) -> (u8, &[u8]) {
        if self.year < 2050 {
            (0x17, &self.text[2..])
        } else {
            (0x18, &self.text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(unix: u64) -> (u8, [u8; 15], usize) {
        let t = Timestamp::new(unix);
        let (tag, s) = t.asn1();
        let mut out = [0u8; 15];
        out[..s.len()].copy_from_slice(s);
        (tag, out, s.len())
    }

    #[test]
    fn calendar_dates() {
        let check = |unix: u64, tag: u8, expected: &str| {
            let (t, s, n) = text(unix);
            assert_eq!(core::str::from_utf8(&s[..n]).unwrap(), expected, "{unix}");
            assert_eq!(t, tag);
        };
        check(0, 0x17, "700101000000Z");
        check(951_782_399, 0x17, "000228235959Z");
        check(951_782_400, 0x17, "000229000000Z"); // leap day, century divisible by 400
        check(1_709_210_096, 0x17, "240229123456Z");
        check(1_735_689_599, 0x17, "241231235959Z");
        check(1_765_584_000, 0x17, "251213000000Z");
        check(2_524_607_999, 0x17, "491231235959Z");
        check(2_524_608_000, 0x18, "20500101000000Z");
        check(4_107_542_400, 0x18, "21000301000000Z"); // 2100 is not a leap year
    }

    #[test]
    fn every_day_for_two_centuries_is_consecutive() {
        let days_in = |y: u64, m: u64| match m {
            2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let (mut y, mut m, mut d) = (1970u64, 1u64, 1u64);
        for day in 0..73_050u64 {
            let t = Timestamp::new(day * 86_400 + 86_399);
            let n = |r: core::ops::Range<usize>| {
                core::str::from_utf8(&t.text[r])
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            };
            assert_eq!((n(0..4), n(4..6), n(6..8)), (y, m, d));
            assert_eq!(&t.text[8..], b"235959Z");
            d += 1;
            if d > days_in(y, m) {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }

    #[test]
    fn periods() {
        let week = Period::SECONDS;
        assert_eq!(Period::at(0), Period(0));
        assert_eq!(Period::at(week - 1), Period(0));
        assert_eq!(Period::at(week), Period(1));
        assert_eq!(
            Period::around(5 * week + 9),
            [Period(4), Period(5), Period(6)]
        );
        assert_eq!(Period::around(3), [Period(0), Period(0), Period(1)]);

        let p = Period(2900);
        assert_eq!(p.not_after() - p.not_before(), 13 * 86_400);
        assert_eq!(p.not_before(), 2900 * week - 3 * 86_400);
        // Certificates of neighbouring periods overlap by six days.
        assert_eq!(p.not_after() - Period(2901).not_before(), 6 * 86_400);
        assert_eq!(Period(0).not_before(), 0);
    }
}
