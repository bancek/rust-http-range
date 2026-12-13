//! # http-range
//!
//! HTTP Range header parser.
//! Inspired by Go's net/http library.

use std::cmp::Ordering;

const PREFIX_LEN: usize = 6;

fn has_bytes_unit(header: &[u8]) -> bool {
    if header.len() < PREFIX_LEN {
        return false;
    }

    let unit = &header[..PREFIX_LEN];
    ((unit[0] | 0x20) == b'b')
        & ((unit[1] | 0x20) == b'y')
        & ((unit[2] | 0x20) == b't')
        & ((unit[3] | 0x20) == b'e')
        & ((unit[4] | 0x20) == b's')
        & (unit[5] == b'=')
}

/// Range parsing error
#[derive(Debug)]
pub enum HttpRangeParseError {
    /// Returned if range is invalid.
    InvalidRange,
    /// Returned if first-byte-pos of all of the byte-range-spec
    /// values is greater than the content size.
    /// See https://github.com/golang/go/commit/aa9b3d7
    NoOverlap,
}

/// HTTP Range header representation.
#[derive(Debug, Clone, Copy)]
pub struct HttpRange {
    pub start: u64,
    pub length: u64,
}

enum ParsedPos {
    Value(u64),
    Overflow,
}

fn parse_pos(digits: &[u8]) -> ParsedPos {
    let mut res = 0u64;
    for &b in digits {
        match res
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
        {
            Some(v) => res = v,
            None => return ParsedPos::Overflow,
        }
    }
    ParsedPos::Value(res)
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b != b'0') {
        Some(idx) => &bytes[idx..],
        None => &[],
    }
}

fn cmp_decimal(a: &[u8], b: &[u8]) -> Ordering {
    let a = trim_leading_zeros(a);
    let b = trim_leading_zeros(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

impl HttpRange {
    /// Parses a Range HTTP header string as specified in [RFC 9110 §14.1.1].
    ///
    /// `header` is HTTP Range header (e.g. `bytes=0-9`).
    /// `size` is full size of response (file).
    ///
    /// [RFC 9110 §14.1.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.1
    pub fn parse(header: &str, size: u64) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        Self::parse_bytes(header.as_bytes(), size)
    }

    pub fn parse_bytes(header: &[u8], size: u64) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        if !has_bytes_unit(header) {
            return Err(HttpRangeParseError::InvalidRange);
        }

        let mut ranges = Vec::new();
        let mut has_spec = false;

        for raw in header[PREFIX_LEN..].split(|&b| b == b',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }

            has_spec = true;

            if let Some(range) = Self::parse_single_range(raw, size)? {
                ranges.push(range);
            }
        }

        // RFC 9110 §14.1.1: range-set = 1#range-spec requires at least one range-spec.
        if !has_spec {
            return Err(HttpRangeParseError::InvalidRange);
        }

        if ranges.is_empty() {
            return Err(HttpRangeParseError::NoOverlap);
        }

        Ok(ranges)
    }

    fn parse_single_range(
        bytes: &[u8],
        size: u64,
    ) -> Result<Option<HttpRange>, HttpRangeParseError> {
        let dash = bytes
            .iter()
            .position(|&b| b == b'-')
            .ok_or(HttpRangeParseError::InvalidRange)?;

        let start_bytes = &bytes[..dash];
        let end_bytes = &bytes[dash + 1..];

        if (start_bytes.is_empty() && end_bytes.is_empty())
            || !start_bytes.iter().all(u8::is_ascii_digit)
            || !end_bytes.iter().all(u8::is_ascii_digit)
        {
            return Err(HttpRangeParseError::InvalidRange);
        }

        // Suffix-range: "-suffix-length"
        if start_bytes.is_empty() {
            return match parse_pos(end_bytes) {
                ParsedPos::Value(0) => Ok(None),
                ParsedPos::Value(n) => {
                    let length = n.min(size);
                    Ok(Some(HttpRange {
                        start: size - length,
                        length,
                    }))
                }
                ParsedPos::Overflow => Ok(Some(HttpRange {
                    start: 0,
                    length: size,
                })),
            };
        }

        // Open-ended int-range: "first-pos-"
        if end_bytes.is_empty() {
            return match parse_pos(start_bytes) {
                ParsedPos::Value(start) if start < size => Ok(Some(HttpRange {
                    start,
                    length: size - start,
                })),
                ParsedPos::Value(_) | ParsedPos::Overflow => Ok(None),
            };
        }

        // Bounded int-range: "first-pos-last-pos"
        if cmp_decimal(start_bytes, end_bytes) == Ordering::Greater {
            return Err(HttpRangeParseError::InvalidRange);
        }

        let start = match parse_pos(start_bytes) {
            ParsedPos::Value(start) if start < size => start,
            ParsedPos::Value(_) | ParsedPos::Overflow => return Ok(None),
        };

        let end = match parse_pos(end_bytes) {
            ParsedPos::Value(end) => end.min(size - 1),
            ParsedPos::Overflow => size - 1,
        };

        Ok(Some(HttpRange {
            start,
            length: end - start + 1,
        }))
    }
}

trait SliceExt {
    fn trim(&self) -> &Self;
}

impl SliceExt for [u8] {
    fn trim(&self) -> &[u8] {
        fn is_whitespace(c: &u8) -> bool {
            *c == b'\t' || *c == b' '
        }

        fn is_not_whitespace(c: &u8) -> bool {
            !is_whitespace(c)
        }

        if let Some(first) = self.iter().position(is_not_whitespace) {
            if let Some(last) = self.iter().rposition(is_not_whitespace) {
                &self[first..last + 1]
            } else {
                unreachable!();
            }
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct T(&'static str, u64, Vec<HttpRange>);

    #[test]
    fn test_parse() {
        let tests = vec![
            T("", 0, vec![]),
            T("", 1000, vec![]),
            T("foo", 0, vec![]),
            T("bytes=", 0, vec![]),
            T("bytes=", 200, vec![]),
            T("bytes=7", 10, vec![]),
            T("bytes= 7 ", 10, vec![]),
            T("bytes=1-", 0, vec![]),
            T("bytes=5-4", 10, vec![]),
            T("bytes=--6", 200, vec![]),
            T("bytes=--0", 200, vec![]),
            T("bytes=---0", 200, vec![]),
            T(
                "bytes=-6",
                200,
                vec![HttpRange {
                    start: 194,
                    length: 6,
                }],
            ),
            T(
                "bytes=6-",
                200,
                vec![HttpRange {
                    start: 6,
                    length: 194,
                }],
            ),
            T("bytes=-6-", 0, vec![]),
            T("bytes=-0", 200, vec![]),
            T("bytes=0-2,5-4", 10, vec![]),
            T("bytes=2-5,4-3", 10, vec![]),
            T("bytes=--5,4--3", 10, vec![]),
            T("bytes=A-", 10, vec![]),
            T("bytes=A- ", 10, vec![]),
            T("bytes=A-Z", 10, vec![]),
            T("bytes= -Z", 10, vec![]),
            T("bytes=5-Z", 10, vec![]),
            T("bytes=Ran-dom, garbage", 10, vec![]),
            T("bytes=0x01-0x02", 10, vec![]),
            T("bytes=         ", 10, vec![]),
            T("bytes= , , ,   ", 10, vec![]),
            T(
                "bytes=0-9",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 10,
                }],
            ),
            T(
                "bytes=0-",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 10,
                }],
            ),
            T(
                "bytes=5-",
                10,
                vec![HttpRange {
                    start: 5,
                    length: 5,
                }],
            ),
            T(
                "bytes=0-20",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 10,
                }],
            ),
            T(
                "bytes=15-,0-5",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 6,
                }],
            ),
            T(
                "bytes=1-2,5-",
                10,
                vec![
                    HttpRange {
                        start: 1,
                        length: 2,
                    },
                    HttpRange {
                        start: 5,
                        length: 5,
                    },
                ],
            ),
            T(
                "bytes=-2 , 7-",
                11,
                vec![
                    HttpRange {
                        start: 9,
                        length: 2,
                    },
                    HttpRange {
                        start: 7,
                        length: 4,
                    },
                ],
            ),
            T(
                "bytes=0-0 ,2-2, 7-",
                11,
                vec![
                    HttpRange {
                        start: 0,
                        length: 1,
                    },
                    HttpRange {
                        start: 2,
                        length: 1,
                    },
                    HttpRange {
                        start: 7,
                        length: 4,
                    },
                ],
            ),
            T(
                "bytes=-5",
                10,
                vec![HttpRange {
                    start: 5,
                    length: 5,
                }],
            ),
            T(
                "bytes=-15",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 10,
                }],
            ),
            T(
                "bytes=0-499",
                10000,
                vec![HttpRange {
                    start: 0,
                    length: 500,
                }],
            ),
            T(
                "bytes=500-999",
                10000,
                vec![HttpRange {
                    start: 500,
                    length: 500,
                }],
            ),
            T(
                "bytes=-500",
                10000,
                vec![HttpRange {
                    start: 9500,
                    length: 500,
                }],
            ),
            T(
                "bytes=9500-",
                10000,
                vec![HttpRange {
                    start: 9500,
                    length: 500,
                }],
            ),
            T(
                "bytes=0-0,-1",
                10000,
                vec![
                    HttpRange {
                        start: 0,
                        length: 1,
                    },
                    HttpRange {
                        start: 9999,
                        length: 1,
                    },
                ],
            ),
            T(
                "bytes=500-600,601-999",
                10000,
                vec![
                    HttpRange {
                        start: 500,
                        length: 101,
                    },
                    HttpRange {
                        start: 601,
                        length: 399,
                    },
                ],
            ),
            T(
                "bytes=500-700,601-999",
                10000,
                vec![
                    HttpRange {
                        start: 500,
                        length: 201,
                    },
                    HttpRange {
                        start: 601,
                        length: 399,
                    },
                ],
            ),
            // Allow whitespace and empty elements in the range list.
            T(
                "bytes=   1-2   ,  4-5, 7-8 , ,,",
                11,
                vec![
                    HttpRange {
                        start: 1,
                        length: 2,
                    },
                    HttpRange {
                        start: 4,
                        length: 2,
                    },
                    HttpRange {
                        start: 7,
                        length: 2,
                    },
                ],
            ),
            T(
                "bytes=50-60,2-3",
                10,
                vec![HttpRange {
                    start: 2,
                    length: 2,
                }],
            ),
            T(
                "bytes=50-60,-5",
                10,
                vec![HttpRange {
                    start: 5,
                    length: 5,
                }],
            ),
            T(
                "bytes=50-60,7-",
                10,
                vec![HttpRange {
                    start: 7,
                    length: 3,
                }],
            ),
            T("bytes=50-60,20-", 10, vec![]),
            T(
                "bytes=50-60,20-,3-4",
                10,
                vec![HttpRange {
                    start: 3,
                    length: 2,
                }],
            ),
            T(
                "bytes=9-20,-5",
                10,
                vec![
                    HttpRange {
                        start: 9,
                        length: 1,
                    },
                    HttpRange {
                        start: 5,
                        length: 5,
                    },
                ],
            ),
            T("bytes=15-20,-0", 10, vec![]),
            T(
                "bytes=15-20,-0",
                20,
                vec![HttpRange {
                    start: 15,
                    length: 5,
                }],
            ),
            T("bytes=1-2,bytes=3-4", 10, vec![]),
            T("bytes=1-2,blergh=3-4", 10, vec![]),
            T("blergh=1-2,bytes=3-4", 10, vec![]),
            T("bytes=-0", 0, vec![]),
            T("bytes=-0", 5, vec![]),
            T(
                "bytes=-1",
                0,
                vec![HttpRange {
                    start: 0,
                    length: 0,
                }],
            ),
            T(
                "bytes=0-99999999999999999999999999999999999999999999",
                10,
                vec![HttpRange {
                    start: 0,
                    length: 10,
                }],
            ),
            T(
                "Bytes=2-4",
                10,
                vec![HttpRange {
                    start: 2,
                    length: 3,
                }],
            ),
            T(
                "BYTES=2-4",
                10,
                vec![HttpRange {
                    start: 2,
                    length: 3,
                }],
            ),
            T(
                "bYtEs=2-4",
                10,
                vec![HttpRange {
                    start: 2,
                    length: 3,
                }],
            ),
        ];

        for t in tests {
            let header = t.0;
            let size = t.1;
            let expected = t.2;

            let res = HttpRange::parse(header, size);

            if let Err(err) = res {
                if expected.is_empty() {
                    continue;
                } else {
                    panic!("parse({}, {}) returned error {:?}", header, size, err);
                }
            }

            let got = res.unwrap();

            if got.len() != expected.len() {
                panic!(
                    "len(parseRange({}, {})) = {}, want {}",
                    header,
                    size,
                    got.len(),
                    expected.len()
                );
            }

            for i in 0..expected.len() {
                if got[i].start != expected[i].start {
                    panic!(
                        "parseRange({}, {})[{}].start = {}, want {}",
                        header, size, i, got[i].start, expected[i].start
                    );
                }
                if got[i].length != expected[i].length {
                    panic!(
                        "parseRange({}, {})[{}].length = {}, want {}",
                        header, size, i, got[i].length, expected[i].length
                    );
                }
            }
        }
    }

    #[test]
    fn test_parse_rejects_malformed_positions() {
        for header in [
            "bytes=+0-+1",
            "bytes=+0-1",
            "bytes=0-+1",
            "bytes=+0-",
            "bytes=-+1",
            "bytes=0 - 1",
            "bytes=0 -1",
            "bytes=0- 1",
            "bytes=0 -",
            "bytes=- 1",
            "bytes=-\t1",
            "bytes=0\t-\t1",
            "bytes=0-1, +2-3",
            "bytes=0-1, 2 -3",
            "bytes=20 -30, 0-1",
            "bytes=20-+30, 0-1",
            "bytes=20--30, 0-1",
            "bytes=\u{a0}0-1",
            "bytes=0-\u{a0}1",
            "bytes=\u{660}-\u{661}",
        ] {
            let err = HttpRange::parse(header, 10).unwrap_err();
            assert!(
                matches!(err, HttpRangeParseError::InvalidRange),
                "Range {:?} should fail with InvalidRange",
                header
            );
        }

        let err = HttpRange::parse_bytes(b"bytes=0-1,\xff", 10).unwrap_err();
        assert!(matches!(err, HttpRangeParseError::InvalidRange));
    }

    #[test]
    fn test_parse_large_decimal_numerals() {
        let huge = "99999999999999999999999999999";
        let z50 = "0".repeat(50);

        // Large last-pos clamps to size - 1.
        let ranges = HttpRange::parse(&format!("bytes=0-{huge}"), 10).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (0, 10));

        // Large suffix-length clamps to size.
        let ranges = HttpRange::parse(&format!("bytes=-{huge}"), 10).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (0, 10));

        // Large first-pos is unsatisfiable (skipped when another valid range exists).
        let ranges = HttpRange::parse(&format!("bytes={huge}-,0-5"), 10).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (0, 6));

        // Valid large bounded range beyond file is skipped; subsequent valid range is served.
        let ranges = HttpRange::parse(
            &format!("bytes=999999999999999999998-{z50}999999999999999999999,0-5"),
            10,
        )
        .unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (0, 6));

        // Reversed large int-range is still invalid syntax (first-pos > last-pos).
        let err = HttpRange::parse(
            &format!("bytes={z50}999999999999999999999-999999999999999999998"),
            10,
        )
        .unwrap_err();
        assert!(matches!(err, HttpRangeParseError::InvalidRange));

        // Equal and standalone large ranges return NoOverlap (not InvalidRange).
        for header in [format!("bytes={huge}-"), format!("bytes={huge}-{huge}")] {
            let err = HttpRange::parse(&header, 10).unwrap_err();
            assert!(matches!(err, HttpRangeParseError::NoOverlap));
        }

        // Boundaries near u64::MAX do not overflow end - start + 1.
        let ranges = HttpRange::parse(&format!("bytes=0-{}", u64::MAX - 1), u64::MAX).unwrap();
        assert_eq!((ranges[0].start, ranges[0].length), (0, u64::MAX));

        let ranges =
            HttpRange::parse(&format!("bytes={}-{}", u64::MAX - 1, u64::MAX), u64::MAX).unwrap();
        assert_eq!((ranges[0].start, ranges[0].length), (u64::MAX - 1, 1));

        let err =
            HttpRange::parse(&format!("bytes={}-{}", u64::MAX, u64::MAX), u64::MAX).unwrap_err();
        assert!(matches!(err, HttpRangeParseError::NoOverlap));
    }

    #[test]
    fn test_parse_rejects_empty_range_set() {
        for header in ["", "bytes=", "bytes=   ", "bytes= , , "] {
            let err = HttpRange::parse(header, 10).unwrap_err();
            assert!(
                matches!(err, HttpRangeParseError::InvalidRange),
                "Range {:?} should fail with InvalidRange",
                header
            );
        }
    }

    #[test]
    fn test_parse_rfc_syntax_and_error_kinds() {
        let z50 = "0".repeat(50);

        // Case-insensitive unit and leading zeros.
        let ranges = HttpRange::parse(&format!("ByTeS={z50}0-{z50}5"), 10).unwrap();
        assert_eq!((ranges[0].start, ranges[0].length), (0, 6));

        let ranges = HttpRange::parse(&format!("bytes=-{z50}3"), 10).unwrap();
        assert_eq!((ranges[0].start, ranges[0].length), (7, 3));

        // Zero suffix is unsatisfiable (skipped when paired with valid range; NoOverlap alone).
        let ranges = HttpRange::parse("bytes=-000,0-1", 10).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (0, 2));

        for header in [
            "bytes=-0".to_owned(),
            format!("bytes=-{z50}0"),
            "bytes=10-".to_owned(),
            "bytes=10-15".to_owned(),
        ] {
            let err = HttpRange::parse(&header, 10).unwrap_err();
            assert!(
                matches!(err, HttpRangeParseError::NoOverlap),
                "Range {:?} should fail with NoOverlap",
                header
            );
        }

        // Invalid syntax anywhere in the list poisons the whole header with InvalidRange.
        for header in [
            "items=0-1",
            " bytes=0-1",
            "bytes =0-1",
            "bytes=-",
            "bytes=005-002",
            "bytes=20-10, 0-1",
            "bytes=0-1, bytes=2-3",
            "bytes=0-1\r",
            "bytes=0-1\n",
            "bytes=0-1\0",
            "bytes=0-1\x0b",
            "bytes=0-1\x0c",
        ] {
            let err = HttpRange::parse(header, 10).unwrap_err();
            assert!(
                matches!(err, HttpRangeParseError::InvalidRange),
                "Range {:?} should fail with InvalidRange",
                header
            );
        }
    }
}
