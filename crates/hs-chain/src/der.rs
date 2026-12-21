//! Just enough DER to walk a certificate.

use crate::Error;

/// One element: its tag and its contents.
#[derive(Clone, Copy)]
pub(crate) struct Element<'a> {
    pub(crate) tag: u8,
    pub(crate) contents: &'a [u8],
    /// The whole element, header and all.
    pub(crate) whole: &'a [u8],
}

/// Reads elements one after another.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next element, whatever it is.
    pub(crate) fn any(&mut self) -> Result<Element<'a>, Error> {
        let bytes = self.rest;
        let (&tag, rest) = bytes.split_first().ok_or(Error::Malformed)?;
        // Multi-byte tags appear nowhere a certificate needs reading.
        if tag & 0x1f == 0x1f {
            return Err(Error::Malformed);
        }
        let (&first, rest) = rest.split_first().ok_or(Error::Malformed)?;
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81..=0x83 => {
                let (len, rest) = rest
                    .split_at_checked(usize::from(first & 0x7f))
                    .ok_or(Error::Malformed)?;
                // DER: the shortest form, so no leading zero and nothing a
                // single byte could have said.
                if len[0] == 0 || (len.len() == 1 && len[0] < 0x80) {
                    return Err(Error::Malformed);
                }
                (len.iter().fold(0, |n, &b| n << 8 | usize::from(b)), rest)
            }
            _ => return Err(Error::Malformed),
        };
        let (contents, rest) = rest.split_at_checked(len).ok_or(Error::Malformed)?;
        self.rest = rest;
        Ok(Element {
            tag,
            contents,
            whole: &bytes[..bytes.len() - rest.len()],
        })
    }

    /// The next element, which must have this tag.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<Element<'a>, Error> {
        let element = self.any()?;
        if element.tag != tag {
            return Err(Error::Malformed);
        }
        Ok(element)
    }

    /// The next element if it has this tag.
    pub(crate) fn optional(&mut self, tag: u8) -> Result<Option<Element<'a>>, Error> {
        if self.peek() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// The contents of a SEQUENCE, to read on their own.
    pub(crate) fn sequence(&mut self) -> Result<Reader<'a>, Error> {
        Ok(Reader::new(self.expect(SEQUENCE)?.contents))
    }

    /// Nothing may be left.
    pub(crate) fn end(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// A BIT STRING with no unused bits: its bytes.
pub(crate) fn whole_bits(element: Element<'_>) -> Result<&[u8], Error> {
    match element.contents.split_first() {
        Some((0, bits)) => Ok(bits),
        _ => Err(Error::Malformed),
    }
}

/// A time, in seconds since 1970.
pub(crate) fn time(element: Element<'_>) -> Result<u64, Error> {
    let text = element.contents;
    let digits = |range: core::ops::Range<usize>| -> Result<u64, Error> {
        text.get(range)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit))
            .ok_or(Error::Malformed)
            .map(|digits| digits.iter().fold(0, |n, &d| n * 10 + u64::from(d - b'0')))
    };
    let (year, at) = match (element.tag, text.len()) {
        // YYMMDDHHMMSSZ: 1950 to 2049 (RFC 5280 §4.1.2.5.1).
        (UTC_TIME, 13) => {
            let yy = digits(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        // YYYYMMDDHHMMSSZ.
        (GENERALIZED_TIME, 15) => (digits(0..4)?, 4),
        _ => return Err(Error::Malformed),
    };
    if text.last() != Some(&b'Z') {
        return Err(Error::Malformed);
    }
    let (month, day) = (digits(at..at + 2)?, digits(at + 2..at + 4)?);
    let (hour, minute, second) = (
        digits(at + 4..at + 6)?,
        digits(at + 6..at + 8)?,
        digits(at + 8..at + 10)?,
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || year < 1970
    {
        return Err(Error::Malformed);
    }
    // Days since 1970 of a date in the proleptic Gregorian calendar
    // (Howard Hinnant's days_from_civil).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let year_of_era = y - era * 400;
    let day_of_year = (153 * m + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era)
        .checked_sub(719_468)
        .ok_or(Error::Malformed)?;
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn element(tag: u8, contents: &[u8]) -> Element<'_> {
        Element {
            tag,
            contents,
            whole: contents,
        }
    }

    #[test]
    fn times() {
        assert_eq!(time(element(UTC_TIME, b"700101000000Z")), Ok(0));
        assert_eq!(time(element(UTC_TIME, b"491231235959Z")), Ok(2_524_607_999));
        assert_eq!(
            time(element(GENERALIZED_TIME, b"20261216120000Z")),
            Ok(1_797_422_400)
        );
        assert_eq!(
            time(element(GENERALIZED_TIME, b"20240229000000Z")),
            Ok(1_709_164_800)
        );
        assert!(time(element(UTC_TIME, b"261216120000")).is_err());
        assert!(time(element(UTC_TIME, b"261316120000Z")).is_err());
        assert!(time(element(GENERALIZED_TIME, b"19691231235959Z")).is_err());
    }

    #[test]
    fn lengths_must_be_der() {
        assert!(
            Reader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
                .any()
                .is_err()
        );
        assert!(Reader::new(&[0x04, 0x82, 0x00, 0x80]).any().is_err());
        assert!(Reader::new(&[0x04, 0x80]).any().is_err());
        assert!(Reader::new(&[0x04, 0x03, 1, 2]).any().is_err());
        let mut long = [0u8; 3 + 0x80];
        long[..3].copy_from_slice(&[0x04, 0x81, 0x80]);
        assert_eq!(Reader::new(&long).any().unwrap().contents.len(), 0x80);
    }
}
