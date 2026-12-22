// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3's refusal catalog (RC3-DESIGN §1.1, budget 500). M2 generates every code, status and text from
//! `errors.toml`; until then this crate holds the one shape every refusal takes.

/// One refusal: its stable code and the operator-facing text rc1 prints for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The `BUSBAR-nnnn` number.
    pub code: u16,
    /// The text, exactly as rc1 words it.
    pub text: String,
}

impl Refusal {
    /// A refusal with `code` and `text`.
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}

/// The operator error pages; a code's page is this base and its `BUSBAR-nnnn`.
pub const DOCS: &str = "https://getbusbar.com/docs/1.6/errors/";

/// rc1's one line: `BUSBAR-nnnn: <text>. See <docs page>` (the text's own final period is not doubled).
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = self.text.strip_suffix('.').unwrap_or(&self.text);
        write!(
            f,
            "BUSBAR-{0:04}: {text}. See {DOCS}BUSBAR-{0:04}",
            self.code
        )
    }
}

impl std::error::Error for Refusal {}

/// `text` as a JSON string, escaped as rc1's `serde_json` escapes it: `"` and `\`, the short `\b \f \n \r \t`, every other
/// control character as `\u00xx`; the rest (non-ASCII included) as is.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    quote_into(&mut out, text);
    out
}

impl_one! {
    /// [`quote`], appended to `out`.
    pub fn quote_into(out: &mut String, text: &str) { const HEX: &[u8; 16] = b"0123456789abcdef"; out.push('"'); let mut start = 0; for (i, &b) in text.as_bytes().iter().enumerate() { let esc: &[u8] = match b { b'"' => b"\\\"", b'\\' => b"\\\\", b'\n' => b"\\n", b'\r' => b"\\r", b'\t' => b"\\t", 0x08 => b"\\b", 0x0c => b"\\f", 0..=0x1f => { if start < i { out.push_str(&text[start..i]); } let buf = [b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]]; if let Ok(s) = std::str::from_utf8(&buf) { out.push_str(s); } start = i + 1; continue; } _ => continue }; if start < i { out.push_str(&text[start..i]); }; if let Ok(s) = std::str::from_utf8(esc) { out.push_str(s); } start = i + 1; }; if start < text.len() { out.push_str(&text[start..]); } out.push('"'); }
}

#[cfg(test)]
mod tests {
    use super::{quote, quote_into, Refusal};

    #[test]
    fn a_refusal_reads_as_rc1_codes_it() {
        let text = "unrecognized argument '--x'; try 'busbar --help'";
        assert_eq!(
            Refusal::new(9101, text).to_string(),
            format!("BUSBAR-9101: {text}. See https://getbusbar.com/docs/1.6/errors/BUSBAR-9101")
        );
        assert!(Refusal::new(7, "done.")
            .to_string()
            .starts_with("BUSBAR-0007: done. See "));
    }

    #[test]
    fn a_json_string_is_escaped_as_serde_json_escapes_it() {
        assert_eq!(quote("\u{8}\u{c}\n\r\t"), r#""\b\f\n\r\t""#);
        assert_eq!(quote("\u{0}\u{1f}\u{b}"), r#""\u0000\u001f\u000b""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("é→😀\u{7f}"), "\"é→😀\u{7f}\"");
        let mut out = String::from("x:");
        quote_into(&mut out, "\n");
        assert_eq!(out, r#"x:"\n""#);
    }

    #[test]
    fn quote_into_handles_all_ascii_controls_without_extra_reallocation() {
        let mut raw = String::new();
        for b in 0u8..=0x7f {
            raw.push(b as char);
        }
        let mut out = String::with_capacity(raw.len() * 6 + 2);
        let ptr = out.as_ptr();
        quote_into(&mut out, &raw);
        assert_eq!(
            out.as_ptr(),
            ptr,
            "quote_into must not reallocate when buffer is sized"
        );
        assert!(out.starts_with(r#""\u0000\u0001"#));
        assert!(out.contains(r#"\b"#));
        assert!(out.contains(r#"\f"#));
        assert!(out.contains(r#"\n"#));
        assert!(out.contains(r#"\r"#));
        assert!(out.contains(r#"\t"#));
        assert!(out.contains(r#"\u001f"#));
    }
}
