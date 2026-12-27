//! # http-range
//!
//! HTTP `Range` header parser.
//!
//! [`HttpRange::parse`] and [`HttpRange::parse_bytes`] use the
//! [`ParseOptions::lax`] profile, which matches Go's net/http behavior. For
//! strict [RFC 9110] parsing with a default limit of 200 ranges, use
//! [`ParseOptions::strict`].
//!
//! An empty result means no range should be served; the caller should send the
//! full representation.
//!
//! ```
//! use http_range::{HttpRange, ParseOptions};
//!
//! // Go-compatible parsing.
//! assert_eq!(HttpRange::parse("bytes=0-8", 10).unwrap().len(), 1);
//!
//! // Strict RFC 9110 parsing with a default limit of 200 ranges.
//! assert_eq!(ParseOptions::strict().parse("bytes=0-8", 10).unwrap().len(), 1);
//! ```
//!
//! [RFC 9110]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14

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

/// Range parsing error.
#[derive(Debug)]
pub enum HttpRangeParseError {
    /// Returned if the header is not a valid `bytes` range specifier.
    InvalidRange,
    /// Returned if the header is valid but none of the ranges are satisfiable
    /// for the given content size (RFC 9110 §14.1.2).
    NoOverlap,
}

/// HTTP Range header representation.
///
/// The range covers bytes `start..start + length`. HTTP `Range` and
/// `Content-Range` headers address the last byte inclusively, so use
/// [`HttpRange::end_inclusive`] for those headers and
/// [`HttpRange::end_exclusive`] for Rust slices.
#[derive(Debug, Clone, Copy)]
pub struct HttpRange {
    /// Byte offset of the first byte in the range.
    pub start: u64,
    /// Number of bytes in the range.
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

/// Configuration options for parsing HTTP `Range` headers.
///
/// Choose an explicit parsing mode:
///
/// - [`ParseOptions::strict`]: Strict [RFC 9110 §14.1.1] and [RFC 9110 §14.1.2]
///   syntax validation, overflow clamping, and a default range count limit of
///   `Some(200)` to mitigate range-flood DoS headers. Recommended for new code
///   and untrusted inputs.
/// - [`ParseOptions::lax`]: Go-compatible behavior matching
///   [`HttpRange::parse`] (allows empty headers/range-sets, allows whitespace
///   around `-`, rejects `> u64::MAX` numerals as `InvalidRange`, skips
///   end validation when `first-pos >= size`, and imposes no range count limit).
///
/// [RFC 9110 §14.1.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.1
/// [RFC 9110 §14.1.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    allow_empty: bool,
    allow_whitespace_around_dash: bool,
    clamp_overflow: bool,
    validate_out_of_bounds_end: bool,
    max_ranges: Option<usize>,
}

impl ParseOptions {
    /// Creates options matching Go's net/http behavior, which is what
    /// [`HttpRange::parse`] uses:
    ///
    /// - `allow_empty`: `true`: returns `Ok(vec![])` for `""`, `"bytes="`, and
    ///   `"bytes= , , "`.
    /// - `allow_whitespace_around_dash`: `true`: trims `' '` / `'\t'` around `-`.
    /// - `clamp_overflow`: `false`: returns `Err(InvalidRange)` for decimal
    ///   numerals exceeding `u64::MAX`.
    /// - `validate_out_of_bounds_end`: `false`: skips `last-pos` validation and
    ///   `first-pos <= last-pos` when `first-pos >= size`.
    /// - `max_ranges`: `None`: no limit on the number of non-empty range-specs.
    ///
    /// For RFC 9110 compliance and a default range limit, use
    /// [`ParseOptions::strict`].
    #[must_use]
    pub const fn lax() -> Self {
        Self {
            allow_empty: true,
            allow_whitespace_around_dash: true,
            clamp_overflow: false,
            validate_out_of_bounds_end: false,
            max_ranges: None,
        }
    }

    /// Creates options for strict [RFC 9110 §14.1.1] and [RFC 9110 §14.1.2] parsing:
    ///
    /// - `allow_empty`: `false`: rejects empty headers and empty range-sets
    ///   (`""`, `"bytes="`, `"bytes= , , "`).
    /// - `allow_whitespace_around_dash`: `false`: rejects whitespace around `-`
    ///   inside a range-spec (`"bytes=0 - 1"`, `"bytes=- 1"`).
    /// - `clamp_overflow`: `true`: handles decimal numerals larger than `u64::MAX`
    ///   without failing with `InvalidRange`: overflowing `last-pos` /
    ///   `suffix-length` clamps to the resource bounds, while an overflowing
    ///   `first-pos` is skipped as unsatisfiable.
    /// - `validate_out_of_bounds_end`: `true`: validates `last-pos` syntax and
    ///   `first-pos <= last-pos` even when `first-pos >= size`.
    /// - `max_ranges`: `Some(200)`: ignores headers with more than 200 non-empty
    ///   range-specs by returning `Ok(vec![])`.
    ///
    /// [RFC 9110 §14.1.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.1
    /// [RFC 9110 §14.1.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_empty: false,
            allow_whitespace_around_dash: false,
            clamp_overflow: true,
            validate_out_of_bounds_end: true,
            max_ranges: Some(200),
        }
    }

    /// Whether empty headers (`""`) and empty range-sets (`"bytes="`, `"bytes= , , "`)
    /// return `Ok(vec![])` instead of `Err(HttpRangeParseError::InvalidRange)`.
    ///
    /// Default: `true` in [`ParseOptions::lax`], `false` in [`ParseOptions::strict`].
    #[must_use]
    pub const fn allow_empty(mut self, allow: bool) -> Self {
        self.allow_empty = allow;
        self
    }

    /// Whether optional whitespace (`' '` / `'\t'`) around `'-'` inside a range-spec
    /// is trimmed instead of rejected.
    ///
    /// Default: `true` in [`ParseOptions::lax`], `false` in [`ParseOptions::strict`].
    #[must_use]
    pub const fn allow_whitespace_around_dash(mut self, allow: bool) -> Self {
        self.allow_whitespace_around_dash = allow;
        self
    }

    /// Whether decimal numerals exceeding `u64::MAX` are handled per [RFC 9110 §14.1.2]
    /// instead of returning `Err(HttpRangeParseError::InvalidRange)`.
    ///
    /// When enabled, an overflowing `last-pos` or `suffix-length` clamps to the
    /// resource bounds (`size - 1` or `size`), while an overflowing `first-pos`
    /// is skipped as unsatisfiable (`Err(HttpRangeParseError::NoOverlap)` if no
    /// other range matches).
    ///
    /// Default: `false` in [`ParseOptions::lax`], `true` in [`ParseOptions::strict`].
    ///
    /// [RFC 9110 §14.1.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
    #[must_use]
    pub const fn clamp_overflow(mut self, clamp: bool) -> Self {
        self.clamp_overflow = clamp;
        self
    }

    /// Whether `last-pos` syntax and `first-pos <= last-pos` are validated even when
    /// `first-pos >= size`.
    ///
    /// Default: `false` in [`ParseOptions::lax`], `true` in [`ParseOptions::strict`].
    #[must_use]
    pub const fn validate_out_of_bounds_end(mut self, validate: bool) -> Self {
        self.validate_out_of_bounds_end = validate;
        self
    }

    /// Maximum number of non-empty range-specs allowed in a single header.
    ///
    /// Empty comma-separated elements (e.g. `", ,"`) do not count toward this
    /// limit. If more than `max` non-empty range-specs are present, parsing stops
    /// immediately and returns `Ok(vec![])` (the header is ignored) rather than
    /// returning an error. Set to `None` to disable the limit.
    ///
    /// The limit is checked before each range-spec is parsed, so an oversized
    /// header is ignored even when it also contains malformed elements.
    /// `Some(0)` therefore ignores any header with at least one non-empty
    /// range-spec.
    ///
    /// Default: `None` in [`ParseOptions::lax`], `Some(200)` in [`ParseOptions::strict`].
    #[must_use]
    pub const fn max_ranges(mut self, max: Option<usize>) -> Self {
        self.max_ranges = max;
        self
    }

    /// Parses a `Range` HTTP header string using these options.
    pub fn parse(&self, header: &str, size: u64) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        self.parse_bytes(header.as_bytes(), size)
    }

    /// Parses a raw `Range` HTTP header byte slice using these options.
    pub fn parse_bytes(
        &self,
        header: &[u8],
        size: u64,
    ) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        if self.allow_empty && header.is_empty() {
            return Ok(Vec::new());
        }

        if !has_bytes_unit(header) {
            return Err(HttpRangeParseError::InvalidRange);
        }

        let mut ranges = Vec::new();
        let mut range_count = 0usize;

        for raw in header[PREFIX_LEN..].split(|&b| b == b',') {
            // OWS is valid around `,` (RFC 9110 §5.6.1.2) and after `=` (RFC 9110 §14.1.2, Errata 7306).
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }

            range_count += 1;
            if let Some(max) = self.max_ranges {
                if range_count > max {
                    return Ok(Vec::new());
                }
            }

            if let Some(range) = self.parse_single_range(raw, size)? {
                ranges.push(range);
            }
        }

        if range_count == 0 {
            return if self.allow_empty {
                Ok(ranges)
            } else {
                Err(HttpRangeParseError::InvalidRange)
            };
        }

        if ranges.is_empty() {
            return Err(HttpRangeParseError::NoOverlap);
        }

        Ok(ranges)
    }

    fn parse_single_range(
        &self,
        bytes: &[u8],
        size: u64,
    ) -> Result<Option<HttpRange>, HttpRangeParseError> {
        let dash = bytes
            .iter()
            .position(|&b| b == b'-')
            .ok_or(HttpRangeParseError::InvalidRange)?;

        let (start_bytes, end_bytes) = if self.allow_whitespace_around_dash {
            (bytes[..dash].trim(), bytes[dash + 1..].trim())
        } else {
            (&bytes[..dash], &bytes[dash + 1..])
        };

        // Suffix-range: "-suffix-length"
        if start_bytes.is_empty() {
            if end_bytes.is_empty() || !end_bytes.iter().all(u8::is_ascii_digit) {
                return Err(HttpRangeParseError::InvalidRange);
            }

            return match parse_pos(end_bytes) {
                ParsedPos::Value(0) => Ok(None),
                ParsedPos::Value(n) => {
                    let length = n.min(size);
                    Ok(Some(HttpRange {
                        start: size - length,
                        length,
                    }))
                }
                ParsedPos::Overflow => {
                    if self.clamp_overflow {
                        Ok(Some(HttpRange {
                            start: 0,
                            length: size,
                        }))
                    } else {
                        Err(HttpRangeParseError::InvalidRange)
                    }
                }
            };
        }

        if !start_bytes.iter().all(u8::is_ascii_digit) {
            return Err(HttpRangeParseError::InvalidRange);
        }

        // Open-ended int-range: "first-pos-"
        if end_bytes.is_empty() {
            return match parse_pos(start_bytes) {
                ParsedPos::Value(start) if start < size => Ok(Some(HttpRange {
                    start,
                    length: size - start,
                })),
                ParsedPos::Value(_) => Ok(None),
                ParsedPos::Overflow => {
                    if self.clamp_overflow {
                        Ok(None)
                    } else {
                        Err(HttpRangeParseError::InvalidRange)
                    }
                }
            };
        }

        // Bounded int-range: "first-pos-last-pos"
        if self.validate_out_of_bounds_end {
            if !end_bytes.iter().all(u8::is_ascii_digit) {
                return Err(HttpRangeParseError::InvalidRange);
            }
            if cmp_decimal(start_bytes, end_bytes) == Ordering::Greater {
                return Err(HttpRangeParseError::InvalidRange);
            }
        }

        let start = match parse_pos(start_bytes) {
            ParsedPos::Value(start) => start,
            ParsedPos::Overflow => {
                return if self.clamp_overflow {
                    Ok(None)
                } else {
                    Err(HttpRangeParseError::InvalidRange)
                };
            }
        };

        if start >= size {
            if self.validate_out_of_bounds_end
                && !self.clamp_overflow
                && matches!(parse_pos(end_bytes), ParsedPos::Overflow)
            {
                return Err(HttpRangeParseError::InvalidRange);
            }
            return Ok(None);
        }

        if !self.validate_out_of_bounds_end && !end_bytes.iter().all(u8::is_ascii_digit) {
            return Err(HttpRangeParseError::InvalidRange);
        }

        let end = match parse_pos(end_bytes) {
            ParsedPos::Value(end) => {
                if start > end {
                    return Err(HttpRangeParseError::InvalidRange);
                }
                end.min(size - 1)
            }
            ParsedPos::Overflow => {
                if self.clamp_overflow {
                    size - 1
                } else {
                    return Err(HttpRangeParseError::InvalidRange);
                }
            }
        };

        Ok(Some(HttpRange {
            start,
            length: end - start + 1,
        }))
    }
}

impl HttpRange {
    /// Offset of the last byte, as used in HTTP `Range` and `Content-Range`.
    ///
    /// Returns `None` for an empty range or if the last offset exceeds `u64::MAX`.
    ///
    /// ```
    /// use http_range::HttpRange;
    ///
    /// let range = HttpRange::parse("bytes=2-5", 10).unwrap()[0];
    /// assert_eq!(range.length, 4);
    /// assert_eq!(range.end_inclusive(), Some(5));
    /// assert_eq!(range.end_exclusive(), Some(6));
    /// assert_eq!(
    ///     format!(
    ///         "bytes {}-{}/10",
    ///         range.start,
    ///         range.end_inclusive().unwrap()
    ///     ),
    ///     "bytes 2-5/10"
    /// );
    /// ```
    pub const fn end_inclusive(&self) -> Option<u64> {
        if self.length == 0 {
            None
        } else {
            self.start.checked_add(self.length - 1)
        }
    }

    /// Offset just past the last byte, suitable for a Rust `start..end` range.
    ///
    /// Returns `start` for an empty range and `None` if the sum exceeds `u64::MAX`.
    pub const fn end_exclusive(&self) -> Option<u64> {
        self.start.checked_add(self.length)
    }

    /// Parses a `Range` HTTP header string with the [`ParseOptions::lax`]
    /// profile, which matches Go's net/http behavior.
    ///
    /// `header` is the HTTP `Range` header value (e.g. `"bytes=0-9"`).
    /// `size` is the full size of the response (file).
    ///
    /// **Note:** [`ParseOptions::strict`] is the better choice for new code and
    /// untrusted input. It validates per RFC 9110 and limits a header to
    /// 200 ranges.
    pub fn parse(header: &str, size: u64) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        ParseOptions::lax().parse(header, size)
    }

    /// Parses a raw `Range` HTTP header byte slice with the
    /// [`ParseOptions::lax`] profile, which matches Go's net/http behavior.
    ///
    /// **Note:** [`ParseOptions::strict`] is the better choice for new code and
    /// untrusted input. It validates per RFC 9110 and limits a header to
    /// 200 ranges.
    pub fn parse_bytes(header: &[u8], size: u64) -> Result<Vec<HttpRange>, HttpRangeParseError> {
        ParseOptions::lax().parse_bytes(header, size)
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
    fn range_endpoints() {
        for (header, start, last) in [
            ("bytes=0-0", 0, 0),
            ("bytes=2-5", 2, 5),
            ("bytes=8-", 8, 9),
            ("bytes=-3", 7, 9),
            ("bytes=7-99", 7, 9),
        ] {
            let range = HttpRange::parse(header, 10).unwrap()[0];
            assert_eq!(range.start, start);
            assert_eq!(range.end_inclusive(), Some(last));
            assert_eq!(range.end_exclusive(), Some(last + 1));
        }
    }

    #[test]
    fn empty_and_overflowing_endpoints() {
        let empty = HttpRange::parse("bytes=-1", 0).unwrap()[0];
        assert_eq!(empty.end_inclusive(), None);
        assert_eq!(empty.end_exclusive(), Some(0));

        let last = HttpRange {
            start: u64::MAX,
            length: 1,
        };
        assert_eq!(last.end_inclusive(), Some(u64::MAX));
        assert_eq!(last.end_exclusive(), None);
        let overflow = HttpRange { length: 2, ..last };
        assert_eq!(overflow.end_inclusive(), None);
        assert_eq!(overflow.end_exclusive(), None);
    }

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
            // Apache laxity:
            T(
                "bytes=   1 -2   ,  4- 5, 7 - 8 , ,,",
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
                vec![],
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

    /// Pins exact Ok/Err variants for legacy defaults that `test_parse` does not distinguish.
    #[test]
    fn test_legacy_compat() {
        for header in ["", "bytes=", "bytes=   ", "bytes= , , "] {
            assert!(
                HttpRange::parse(header, 10).unwrap().is_empty(),
                "legacy parse({:?}) should return Ok(vec![])",
                header
            );
        }

        // Legacy trims whitespace around '-' for suffix ranges too.
        let ranges = HttpRange::parse("bytes=- 3", 10).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].length), (7, 3));

        // Legacy rejects >u64::MAX numerals with InvalidRange.
        let huge = "99999999999999999999999999999";
        for header in [
            format!("bytes=0-{huge}"),
            format!("bytes=-{huge}"),
            format!("bytes={huge}-"),
        ] {
            assert!(matches!(
                HttpRange::parse(&header, 10),
                Err(HttpRangeParseError::InvalidRange)
            ));
        }

        // Legacy skips out-of-bounds ranges before validating end.
        for header in ["bytes=20-10, 0-5", "bytes=20-abc, 0-5"] {
            let ranges = HttpRange::parse(header, 10).unwrap();
            assert_eq!(ranges.len(), 1);
            assert_eq!((ranges[0].start, ranges[0].length), (0, 6));
        }

        // Legacy still returns NoOverlap when all specs are unsatisfiable.
        assert!(matches!(
            HttpRange::parse("bytes=10-", 10),
            Err(HttpRangeParseError::NoOverlap)
        ));
    }

    #[test]
    fn test_strict_rfc9110() {
        let strict = ParseOptions::strict();
        let huge = "99999999999999999999999999999";
        let z50 = "0".repeat(50);

        // Empty headers and empty range-sets are invalid (RFC 9110 §14.1.1).
        for header in ["", "bytes=", "bytes= , , "] {
            assert!(
                matches!(
                    strict.parse(header, 10),
                    Err(HttpRangeParseError::InvalidRange)
                ),
                "strict parse({:?}) should fail with InvalidRange",
                header
            );
        }

        // Malformed syntax, OWS around '-', signs, out-of-bounds reversed/invalid end, control/non-ASCII bytes.
        for header in [
            "bytes=0 - 1",
            "bytes=- 1",
            "bytes=0\t-\t1",
            "bytes=+0-1",
            "bytes=0-+1",
            "bytes=-",
            "bytes=20-10, 0-5",
            "bytes=20-abc, 0-5",
            "bytes=0-1\r",
            "bytes=\u{a0}0-1",
            "bytes=\u{660}-\u{661}",
        ] {
            assert!(
                matches!(
                    strict.parse(header, 10),
                    Err(HttpRangeParseError::InvalidRange)
                ),
                "strict parse({:?}) should fail with InvalidRange",
                header
            );
        }
        assert!(matches!(
            strict.parse_bytes(b"bytes=0-1,\xff", 10),
            Err(HttpRangeParseError::InvalidRange)
        ));

        // Large decimal numerals (>u64::MAX) per RFC 9110 §14.1.2.
        let r = strict.parse(&format!("bytes=0-{huge}"), 10).unwrap();
        assert_eq!((r[0].start, r[0].length), (0, 10));

        let r = strict.parse(&format!("bytes=-{huge}"), 10).unwrap();
        assert_eq!((r[0].start, r[0].length), (0, 10));

        let r = strict.parse(&format!("bytes={huge}-, 0-5"), 10).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].start, r[0].length), (0, 6));

        let r = strict
            .parse(
                &format!("bytes=999999999999999999998-{z50}999999999999999999999, 0-5"),
                10,
            )
            .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].start, r[0].length), (0, 6));

        // Reversed huge range is InvalidRange; equal/open huge ranges are NoOverlap.
        assert!(matches!(
            strict.parse(
                &format!("bytes={z50}999999999999999999999-999999999999999999998"),
                10
            ),
            Err(HttpRangeParseError::InvalidRange)
        ));
        for header in [
            format!("bytes={huge}-"),
            format!("bytes={huge}-{huge}"),
            format!("bytes=-{z50}0"),
            "bytes=10-15".to_owned(),
        ] {
            assert!(
                matches!(
                    strict.parse(&header, 10),
                    Err(HttpRangeParseError::NoOverlap)
                ),
                "strict parse({:?}) should fail with NoOverlap",
                header
            );
        }

        // u64::MAX boundary arithmetic does not overflow `end - start + 1`.
        let r = strict
            .parse(&format!("bytes=0-{}", u64::MAX - 1), u64::MAX)
            .unwrap();
        assert_eq!((r[0].start, r[0].length), (0, u64::MAX));

        let r = strict
            .parse(&format!("bytes={}-{}", u64::MAX - 1, u64::MAX), u64::MAX)
            .unwrap();
        assert_eq!((r[0].start, r[0].length), (u64::MAX - 1, 1));

        assert!(matches!(
            strict.parse(&format!("bytes={}-{}", u64::MAX, u64::MAX), u64::MAX),
            Err(HttpRangeParseError::NoOverlap)
        ));

        // Leading zeros and case-insensitive unit.
        let r = strict
            .parse(&format!("ByTeS={z50}0-{z50}5, -{z50}0"), 10)
            .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].start, r[0].length), (0, 6));

        // RFC 9110 §14.1.2 example with OWS after '=' and ','.
        let r = strict
            .parse("bytes= 0-999, 4500-5499, -1000", 10000)
            .unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].start, r[0].length), (0, 1000));
        assert_eq!((r[1].start, r[1].length), (4500, 1000));
        assert_eq!((r[2].start, r[2].length), (9000, 1000));
    }

    #[test]
    fn test_parse_options_flags() {
        let huge = "99999999999999999999999999999";

        // allow_empty
        let opts = ParseOptions::lax().allow_empty(false);
        assert!(matches!(
            opts.parse("bytes=", 10),
            Err(HttpRangeParseError::InvalidRange)
        ));
        assert!(opts.parse("bytes=0 - 1", 10).is_ok());

        // allow_whitespace_around_dash
        let opts = ParseOptions::lax().allow_whitespace_around_dash(false);
        assert!(matches!(
            opts.parse("bytes=0 - 1", 10),
            Err(HttpRangeParseError::InvalidRange)
        ));
        assert!(opts.parse("bytes=", 10).unwrap().is_empty());

        // clamp_overflow
        let opts = ParseOptions::lax().clamp_overflow(true);
        let r = opts.parse(&format!("bytes=0-{huge}"), 10).unwrap();
        assert_eq!((r[0].start, r[0].length), (0, 10));
        assert!(opts.parse("bytes=20-10, 0-5", 10).is_ok());

        // validate_out_of_bounds_end (with clamp_overflow still false)
        let opts = ParseOptions::lax().validate_out_of_bounds_end(true);
        assert!(matches!(
            opts.parse("bytes=20-10, 0-5", 10),
            Err(HttpRangeParseError::InvalidRange)
        ));
        assert!(matches!(
            opts.parse(&format!("bytes=20-{huge}, 0-5"), 10),
            Err(HttpRangeParseError::InvalidRange)
        ));
    }

    #[test]
    fn test_max_ranges() {
        let make_header = |n: usize| {
            let specs: Vec<_> = (0..n).map(|i| format!("{i}-{i}")).collect();
            format!("bytes={}", specs.join(","))
        };

        let strict = ParseOptions::strict();
        let lax = ParseOptions::lax();

        // strict() allows 200 ranges and ignores > 200 with Ok(vec![]).
        let h200 = make_header(200);
        let r200 = strict.parse(&h200, 1000).unwrap();
        assert_eq!(r200.len(), 200);

        let h201 = make_header(201);
        assert!(strict.parse(&h201, 1000).unwrap().is_empty());

        // Empty elements do not count toward max_ranges.
        let h200_with_empties = format!("{h200}, , , ,   ,");
        assert_eq!(strict.parse(&h200_with_empties, 1000).unwrap().len(), 200);

        // Bails out as soon as the limit is exceeded (201st element is never parsed).
        let h200_plus_garbage = format!("{h200}, garbage");
        assert!(strict.parse(&h200_plus_garbage, 1000).unwrap().is_empty());

        // strict() can disable or override max_ranges.
        assert_eq!(
            strict.max_ranges(None).parse(&h201, 1000).unwrap().len(),
            201
        );
        assert_eq!(
            strict
                .max_ranges(Some(2))
                .parse("bytes=0-0,1-1", 10)
                .unwrap()
                .len(),
            2
        );
        assert!(strict
            .max_ranges(Some(2))
            .parse("bytes=0-0,1-1,2-2", 10)
            .unwrap()
            .is_empty());

        // lax() has no limit by default, and can set a limit.
        assert_eq!(lax.parse(&h201, 1000).unwrap().len(), 201);
        assert!(lax
            .max_ranges(Some(2))
            .parse("bytes=0-0,1-1,2-2", 10)
            .unwrap()
            .is_empty());

        // max_ranges(Some(0)) ignores non-empty headers, while empty headers follow allow_empty.
        assert!(strict
            .max_ranges(Some(0))
            .parse("bytes=0-0", 10)
            .unwrap()
            .is_empty());
        assert!(matches!(
            strict.max_ranges(Some(0)).parse("bytes=", 10),
            Err(HttpRangeParseError::InvalidRange)
        ));
        assert!(lax
            .max_ranges(Some(0))
            .parse("bytes=0-0", 10)
            .unwrap()
            .is_empty());
        assert!(lax
            .max_ranges(Some(0))
            .parse("bytes=", 10)
            .unwrap()
            .is_empty());
    }
}
