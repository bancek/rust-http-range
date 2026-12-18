# rust-http-range

HTTP `Range` header parser for Rust, following the byte-range syntax of
[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-14).

Inspired by Go's net/http library. The default behavior matches Go's net/http.
Strict RFC 9110 parsing is opt-in via `ParseOptions::strict()`.

## Usage

```rust
use http_range::ParseOptions;

fn main() {
    match ParseOptions::strict().parse("bytes=0-8", 10) {
        Ok(ranges) => {
            for r in ranges {
                println!("start {}, length {}", r.start, r.length);
            }
        }
        Err(err) => println!("invalid Range header: {:?}", err),
    }
}
```

## Parsing modes

| Behavior                        | `ParseOptions::lax()` (Go-compatible) | `ParseOptions::strict()`        |
| ------------------------------- | ------------------------------------- | ------------------------------- |
| Empty header or empty range-set | `Ok(vec![])`                          | `InvalidRange`                  |
| Whitespace around `-`           | trimmed                               | rejected                        |
| Numerals above `u64::MAX`       | `InvalidRange`                        | clamped or skipped per RFC 9110 |
| Out-of-bounds reversed ranges   | skipped                               | `InvalidRange`                  |
| Default range limit             | none                                  | 200                             |

`ParseOptions` has no `Default` implementation; pick `lax()` or `strict()`
explicitly. `HttpRange::parse` and `HttpRange::parse_bytes` use `lax()`.
Both profiles can be adjusted with the builder methods, for example
`ParseOptions::lax().max_ranges(Some(200))`.

An empty `Ok` result means there is no range to serve and the caller should
send the full representation. `InvalidRange` means the header is malformed;
`NoOverlap` means it is valid but none of the ranges are satisfiable for the
given size.

## Used in

- [actix-files](https://crates.io/crates/actix-files)
- [iron-send-file](https://github.com/bancek/iron-send-file)

## Author

Luka Zakrajšek

## License

MIT
