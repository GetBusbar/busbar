// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HTTP/1.1 head pieces for the plugins that must touch HTTP text outside busbar-transport-http (S6): a
//! response head reader with its body framing (`Content-Length`, one chunked coding, a chunk decoder), the
//! line writers, RFC 9110 token/value/list checks, the registered reason phrases and an RFC 8288 `Link`
//! reader. Lifted from the plugin code they replace (busbar-transport-ws's handshake, busbar-auth-github's
//! Link parser, busbar-hook-webrequest's reason table), with those plugins' accept sets and error texts, so
//! a plugin that moves to them keeps its behaviour byte for byte. Plain bytes: no socket, no dependency.

use std::collections::VecDeque;

/// The blank line that ends a head.
pub const HEAD_END: &[u8] = b"\r\n\r\n";

/// The most bytes a response head may take, blank line included, before it is judged malformed.
pub const RESPONSE_HEAD_MAX: usize = 64 * 1024;

/// The longest chunk-size or trailer line [`Dechunk`] reads before it judges the coding malformed.
pub const CHUNK_LINE_MAX: usize = 4096;

/// A name that is an HTTP token (RFC 9110 section 5.6.2): one or more `tchar`.
#[must_use]
pub fn is_token(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_tchar)
}

/// An RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A field value with no line break, NUL or other control byte (HTAB excepted).
#[must_use]
pub fn is_field_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Whether the comma-separated `value` lists `token`, compared ASCII case-insensitively.
#[must_use]
pub fn lists_token(value: &[u8], token: &str) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

/// Append one field line: `name: value\r\n`. The caller has judged both ([`is_token`], [`is_field_value`]).
pub fn push_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// Append an HTTP/1.1 status line: `HTTP/1.1 <code> <reason>\r\n`, the reason [`reason_phrase`]'s (empty
/// for an unregistered code). `status` is written as three digits when it is 100-999.
pub fn push_status_line(out: &mut Vec<u8>, status: u16) {
    out.extend_from_slice(b"HTTP/1.1 ");
    let mut digits = [0_u8; 5];
    let mut n = status;
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
    out.push(b' ');
    out.extend_from_slice(reason_phrase(status).unwrap_or("").as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// The registered reason phrase of `status`, as the `http` crate's `StatusCode::canonical_reason` words it;
/// `None` for a code it does not register.
#[must_use]
pub fn reason_phrase(status: u16) -> Option<&'static str> {
    Some(match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => return None,
    })
}

/// A response head: its status, its field lines (names lowercased, values trimmed), and how many bytes
/// the head took, blank line included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub head_len: usize,
}

impl ResponseHead {
    /// The values of the lines named `name` (lowercase), in order.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, value)| value.as_slice())
    }

    /// The value of the first line named `name` (lowercase).
    #[must_use]
    pub fn first(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value.as_slice())
    }
}

/// Read the response head at the start of `seen` (every byte read since the request): `Ok(None)` while it
/// is not whole, `Err` (a fixed text) when it can never be one. Bytes before `search_from` cannot start the
/// [`HEAD_END`]. Busbar-transport-ws's `read_answer`, with its texts.
///
/// # Errors
/// The status line is not `HTTP/1.x <3 digits>`, a field line has no colon, a name that is not a token or
/// a value with a control byte, or the head is over [`RESPONSE_HEAD_MAX`].
pub fn read_response_head(
    seen: &[u8],
    search_from: usize,
) -> Result<Option<ResponseHead>, &'static str> {
    const TOO_LONG: &str = "the answer's head is over 64 KiB";
    let Some(end) = seen
        .get(search_from..)
        .unwrap_or_default()
        .windows(HEAD_END.len())
        .position(|w| w == HEAD_END)
    else {
        return if seen.len() > RESPONSE_HEAD_MAX {
            Err(TOO_LONG)
        } else {
            Ok(None)
        };
    };
    let end = search_from + end;
    let head_len = end + HEAD_END.len();
    if head_len > RESPONSE_HEAD_MAX {
        return Err(TOO_LONG);
    }
    let mut lines = seen[..end]
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let status_line = lines.next().ok_or("the answer has no status line")?;
    let text = std::str::from_utf8(status_line).map_err(|_| "the status line is not UTF-8")?;
    let mut parts = text.splitn(3, ' ');
    if !parts.next().unwrap_or_default().starts_with("HTTP/1.") {
        return Err("the answer is not HTTP/1.x");
    }
    let code = parts.next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("the status code is not three digits");
    }
    let status: u16 = code
        .parse()
        .map_err(|_| "the status code is not a number")?;
    let mut headers = Vec::new();
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err("a header line has no colon");
        };
        let name = std::str::from_utf8(&line[..colon]).map_err(|_| "a header name is not UTF-8")?;
        if !is_token(name) {
            return Err("a header name is not a token");
        }
        let value = line[colon + 1..].trim_ascii();
        if !is_field_value(value) {
            return Err("a header value carries a control byte");
        }
        headers.push((name.to_ascii_lowercase(), value.to_vec()));
    }
    Ok(Some(ResponseHead {
        status,
        headers,
        head_len,
    }))
}

/// The body's end cannot be known from the head (RFC 9112 section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFraming;

/// `s` as a number in `radix` when it is all digits of it and at least one: no sign, no space.
fn digits(s: &str, radix: u32) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| char::from(b).is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(s, radix).ok()
}

/// The `Content-Length` a head declares: `Ok(None)` when it states none.
///
/// # Errors
/// [`BadFraming`] when what it states is not a length or its values disagree.
pub fn content_length(head: &ResponseHead) -> Result<Option<u64>, BadFraming> {
    let mut declared = None;
    for value in head.all("content-length") {
        let text = std::str::from_utf8(value).map_err(|_| BadFraming)?;
        for member in text.split(',') {
            let n = digits(member.trim(), 10).ok_or(BadFraming)?;
            if *declared.get_or_insert(n) != n {
                return Err(BadFraming);
            }
        }
    }
    Ok(declared)
}

/// Whether the body is a single chunked coding (RFC 9112 section 6.1).
///
/// # Errors
/// [`BadFraming`] for any other transfer coding, or `chunked` stated twice.
pub fn chunked(head: &ResponseHead) -> Result<bool, BadFraming> {
    let mut chunked = false;
    for value in head.all("transfer-encoding") {
        let text = std::str::from_utf8(value).map_err(|_| BadFraming)?;
        for coding in text.split(',') {
            if chunked || !coding.trim().eq_ignore_ascii_case("chunked") {
                return Err(BadFraming);
            }
            chunked = true;
        }
    }
    Ok(chunked)
}

/// Where a chunked body's decoder stands (RFC 9112 section 7.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Reading a chunk-size line (extensions ignored).
    #[default]
    Size,
    /// This many data bytes of the current chunk are still to come.
    Data(u64),
    /// The line end after a chunk's data.
    DataEnd,
    /// The trailer section, after the last chunk: it ends at an empty line.
    Trailer,
    /// The body ended at its last chunk and trailers.
    Done,
    /// The coding was malformed: the body is not whole.
    Malformed,
}

/// A chunked body, decoded as it arrives: the data without its chunk markers, ended at the last chunk and
/// its trailers (dropped).
#[derive(Debug, Default)]
pub struct Dechunk {
    stage: Stage,
    line: Vec<u8>,
}

impl Dechunk {
    /// Decode what `inbound` holds into `body`; `Some(whole)` once nothing more is read: `true` at the last
    /// chunk and trailers, `false` at a malformed coding (a line over [`CHUNK_LINE_MAX`] included).
    pub fn feed(&mut self, inbound: &mut VecDeque<u8>, body: &mut Vec<u8>) -> Option<bool> {
        loop {
            match self.stage {
                Stage::Done => return Some(true),
                Stage::Malformed => return Some(false),
                Stage::Data(n) => {
                    if inbound.is_empty() {
                        return None;
                    }
                    let take = usize::try_from(n).map_or(inbound.len(), |n| n.min(inbound.len()));
                    body.extend(inbound.drain(..take));
                    let rest = n - take as u64;
                    self.stage = if rest == 0 {
                        Stage::DataEnd
                    } else {
                        Stage::Data(rest)
                    };
                    continue;
                }
                Stage::Size | Stage::DataEnd | Stage::Trailer => {}
            }
            let b = inbound.pop_front()?;
            if b != b'\n' {
                if self.line.len() >= CHUNK_LINE_MAX {
                    self.stage = Stage::Malformed;
                    return Some(false);
                }
                self.line.push(b);
                continue;
            }
            let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
            self.stage = match self.stage {
                Stage::Size => {
                    let size = line.split(|c| *c == b';').next().unwrap_or_default();
                    match std::str::from_utf8(size)
                        .ok()
                        .and_then(|t| digits(t.trim(), 16))
                    {
                        Some(0) => Stage::Trailer,
                        Some(n) => Stage::Data(n),
                        None => Stage::Malformed,
                    }
                }
                Stage::DataEnd if line.is_empty() => Stage::Size,
                Stage::Trailer if line.is_empty() => Stage::Done,
                Stage::Trailer => Stage::Trailer,
                _ => Stage::Malformed,
            };
            self.line.clear();
        }
    }
}

/// The contents of a quoted Link parameter (escapes kept) and the rest after its closing quote.
fn quoted_param(param: &str) -> Option<(&str, &str)> {
    let mut chars = param.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((&param[..at], &param[at + 1..])),
            '\\' => {
                // An escaped character belongs to the value even when it is a quote or backslash.
                chars.next()?;
            }
            _ => {}
        }
    }
    None
}

/// Whether a `rel` value (escapes still in it) names `rel` among its space-separated relation types,
/// ASCII case-insensitively; `None` when it names none at all.
fn rel_names(value: &str, rel: &str) -> Option<bool> {
    let decoded;
    let value = if value.contains('\\') {
        let mut chars = value.chars();
        decoded = std::iter::from_fn(|| match chars.next()? {
            '\\' => chars.next(),
            c => Some(c),
        })
        .collect::<String>();
        decoded.as_str()
    } else {
        value
    };
    let mut relations = value.split_ascii_whitespace().peekable();
    relations.peek()?;
    Some(relations.any(|r| r.eq_ignore_ascii_case(rel)))
}

/// Read an RFC 8288 `Link` field for the target of its first link whose relation is `rel`:
/// `Some(Some(target))` for the first unanchored link whose first `rel` parameter names `rel`, `Some(None)`
/// for a readable field with no such link, `None` when any part of the field is unreadable. A `rel` may list
/// several relation types; names and values match ASCII case-insensitively; only a link's first `rel`
/// counts (section 3.3); a quoted value is one quoted-string; links with an `anchor` are skipped (section
/// 3.2); every link must carry a `rel`. Busbar-auth-github's `read_link`, over any relation.
#[must_use]
pub fn link_with_rel<'a>(field: &'a str, rel: &str) -> Option<Option<&'a str>> {
    const OWS: [char; 2] = [' ', '\t'];
    let tchar = |c: char| u8::try_from(c).is_ok_and(is_tchar);
    let mut rest = field;
    let mut found = None;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(found);
        }
        let after = rest.strip_prefix('<')?;
        let close = after.find('>')?;
        let target = &after[..close];
        rest = &after[close + 1..];
        let mut named: Option<bool> = None;
        let mut anchored = false;
        loop {
            rest = rest.trim_start_matches(OWS);
            let Some(param) = rest.strip_prefix(';') else {
                break;
            };
            rest = param.trim_start_matches(OWS);
            let name_end = rest.find(|c: char| !tchar(c)).unwrap_or(rest.len());
            let name = &rest[..name_end];
            if name.is_empty() {
                return None;
            }
            rest = rest[name_end..].trim_start_matches(OWS);
            let mut value = "";
            if let Some(v) = rest.strip_prefix('=') {
                rest = v.trim_start_matches(OWS);
                if let Some(quoted) = rest.strip_prefix('"') {
                    (value, rest) = quoted_param(quoted)?;
                } else {
                    let end = rest.find(|c: char| !tchar(c)).unwrap_or(rest.len());
                    if end == 0 {
                        return None;
                    }
                    (value, rest) = rest.split_at(end);
                }
            }
            if name.eq_ignore_ascii_case("anchor") {
                anchored = true;
            } else if named.is_none() && name.eq_ignore_ascii_case("rel") {
                named = Some(rel_names(value, rel)?);
            }
        }
        if !(rest.is_empty() || rest.starts_with(',')) {
            return None;
        }
        let is_rel = named?;
        if found.is_none() && !anchored && is_rel {
            found = Some(target.trim());
        }
    }
}
