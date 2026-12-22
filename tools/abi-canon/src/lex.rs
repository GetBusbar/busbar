// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A small Rust lexer: enough of the language to read the contract's macro blocks as token trees. Comments
//! (doc comments included) are dropped, so a wording change never reaches the canonical text.

/// One token. Groups hold their contents; `(`/`[`/`{` are the delimiters.
#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Lifetime(String),
    /// A literal as written (suffix included): numbers, strings, byte strings, chars.
    Lit(Lit),
    /// A punctuation run the parser cares about: `::`, `->`, `=>`, `<<`, `>>`, `<=`, `>=`, `==`, `!=`, `&&`,
    /// `||`, or one character.
    Punct(String),
    Group(char, Vec<Tok>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Lit {
    /// The digits and suffix as written (`0x0100`, `1_000u32`).
    Int(String),
    Float(String),
    /// The decoded value.
    Str(String),
    /// The decoded bytes.
    Bytes(Vec<u8>),
    Char(char),
    Byte(u8),
}

const MULTI: [&str; 11] = [
    "::", "->", "=>", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
];

/// Lexes `src` into a token tree.
pub fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut at = 0;
    let (toks, close) = group(&chars, &mut at, None)?;
    if close.is_some() {
        return Err("unbalanced closing delimiter".into());
    }
    Ok(toks)
}

fn line_of(chars: &[char], at: usize) -> usize {
    chars[..at.min(chars.len())]
        .iter()
        .filter(|c| **c == '\n')
        .count()
        + 1
}

fn group(
    chars: &[char],
    at: &mut usize,
    open: Option<char>,
) -> Result<(Vec<Tok>, Option<char>), String> {
    let mut out = Vec::new();
    while *at < chars.len() {
        let c = chars[*at];
        let next = chars.get(*at + 1).copied();
        if c.is_whitespace() {
            *at += 1;
            continue;
        }
        if c == '/' && next == Some('/') {
            while *at < chars.len() && chars[*at] != '\n' {
                *at += 1;
            }
            continue;
        }
        if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            loop {
                if *at + 1 >= chars.len() {
                    return Err(format!(
                        "unterminated block comment (line {})",
                        line_of(chars, *at)
                    ));
                }
                if chars[*at] == '/' && chars[*at + 1] == '*' {
                    depth += 1;
                    *at += 2;
                } else if chars[*at] == '*' && chars[*at + 1] == '/' {
                    depth -= 1;
                    *at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    *at += 1;
                }
            }
            continue;
        }
        match c {
            '(' | '[' | '{' => {
                *at += 1;
                let (inner, close) = group(chars, at, Some(c))?;
                let want = match c {
                    '(' => ')',
                    '[' => ']',
                    _ => '}',
                };
                if close != Some(want) {
                    return Err(format!("unbalanced `{c}` (line {})", line_of(chars, *at)));
                }
                out.push(Tok::Group(c, inner));
                continue;
            }
            ')' | ']' | '}' => {
                *at += 1;
                if open.is_none() {
                    return Err(format!("unexpected `{c}` (line {})", line_of(chars, *at)));
                }
                return Ok((out, Some(c)));
            }
            _ => {}
        }
        // Raw strings and byte strings, before identifiers.
        if let Some(tok) = string_like(chars, at)? {
            out.push(tok);
            continue;
        }
        if c == '\'' {
            out.push(quote(chars, at)?);
            continue;
        }
        if c.is_ascii_digit() {
            out.push(number(chars, at));
            continue;
        }
        if c == '_' || c.is_alphabetic() {
            let start = *at;
            while *at < chars.len() && (chars[*at] == '_' || chars[*at].is_alphanumeric()) {
                *at += 1;
            }
            out.push(Tok::Ident(chars[start..*at].iter().collect()));
            continue;
        }
        let two: String = chars[*at..(*at + 2).min(chars.len())].iter().collect();
        if MULTI.contains(&two.as_str()) {
            *at += 2;
            out.push(Tok::Punct(two));
        } else {
            *at += 1;
            out.push(Tok::Punct(c.to_string()));
        }
    }
    if open.is_some() {
        return Err("unterminated group".into());
    }
    Ok((out, None))
}

fn escape(chars: &[char], at: &mut usize) -> Result<u32, String> {
    // At the backslash.
    *at += 1;
    let c = *chars.get(*at).ok_or("escape at end of input")?;
    *at += 1;
    Ok(match c {
        'n' => 10,
        't' => 9,
        'r' => 13,
        '0' => 0,
        '\\' => 92,
        '\'' => 39,
        '"' => 34,
        'x' => {
            let hex = chars.get(*at..*at + 2).ok_or("truncated \\x escape")?;
            *at += 2;
            u32::from_str_radix(&hex.iter().collect::<String>(), 16).map_err(|e| e.to_string())?
        }
        'u' => {
            // \u{...}
            if chars.get(*at) != Some(&'{') {
                return Err("\\u without a `{`".into());
            }
            *at += 1;
            let start = *at;
            while *chars.get(*at).ok_or("unterminated \\u escape")? != '}' {
                *at += 1;
            }
            let hex: String = chars[start..*at]
                .iter()
                .collect::<String>()
                .replace('_', "");
            *at += 1;
            u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?
        }
        '\n' => {
            // A line continuation: skip the newline and the next line's leading whitespace.
            while *at < chars.len() && chars[*at].is_whitespace() {
                *at += 1;
            }
            return Ok(u32::MAX);
        }
        other => return Err(format!("unknown escape \\{other}")),
    })
}

fn string_like(chars: &[char], at: &mut usize) -> Result<Option<Tok>, String> {
    let start = *at;
    let mut i = *at;
    let byte = chars[i] == 'b' && matches!(chars.get(i + 1), Some('"') | Some('r') | Some('\''));
    if byte {
        i += 1;
    }
    let raw = chars.get(i) == Some(&'r') && matches!(chars.get(i + 1), Some('"') | Some('#'));
    if raw {
        i += 1;
        let mut hashes = 0;
        while chars.get(i) == Some(&'#') {
            hashes += 1;
            i += 1;
        }
        if chars.get(i) != Some(&'"') {
            // `r#ident` (a raw identifier) or `br` that is not a string.
            return Ok(None);
        }
        i += 1;
        let body_start = i;
        loop {
            if i >= chars.len() {
                return Err(format!(
                    "unterminated raw string (line {})",
                    line_of(chars, start)
                ));
            }
            if chars[i] == '"' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#')) {
                break;
            }
            i += 1;
        }
        let body: String = chars[body_start..i].iter().collect();
        *at = i + 1 + hashes;
        return Ok(Some(if byte {
            Tok::Lit(Lit::Bytes(body.into_bytes()))
        } else {
            Tok::Lit(Lit::Str(body))
        }));
    }
    if byte && chars.get(i) == Some(&'\'') {
        *at = i;
        return match quote(chars, at)? {
            Tok::Lit(Lit::Char(c)) => Ok(Some(Tok::Lit(Lit::Byte(c as u8)))),
            _ => Err("bad byte literal".into()),
        };
    }
    if chars.get(i) != Some(&'"') {
        return Ok(None);
    }
    i += 1;
    let mut text = String::new();
    let mut bytes = Vec::new();
    loop {
        let c = *chars
            .get(i)
            .ok_or_else(|| format!("unterminated string (line {})", line_of(chars, start)))?;
        if c == '"' {
            i += 1;
            break;
        }
        if c == '\\' {
            let v = escape(chars, &mut i)?;
            if v == u32::MAX {
                continue;
            }
            if byte {
                bytes.push(v as u8);
            } else {
                text.push(char::from_u32(v).ok_or("bad escape value")?);
            }
            continue;
        }
        if byte {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        } else {
            text.push(c);
        }
        i += 1;
    }
    *at = i;
    Ok(Some(if byte {
        Tok::Lit(Lit::Bytes(bytes))
    } else {
        Tok::Lit(Lit::Str(text))
    }))
}

/// A char literal or a lifetime, at the `'`.
fn quote(chars: &[char], at: &mut usize) -> Result<Tok, String> {
    let start = *at;
    let c1 = *chars.get(start + 1).ok_or("quote at end of input")?;
    if c1 == '\\' {
        let mut i = start + 1;
        let v = escape(chars, &mut i)?;
        if chars.get(i) != Some(&'\'') {
            return Err(format!("bad char literal (line {})", line_of(chars, start)));
        }
        *at = i + 1;
        return Ok(Tok::Lit(Lit::Char(char::from_u32(v).ok_or("bad char")?)));
    }
    if chars.get(start + 2) == Some(&'\'') {
        *at = start + 3;
        return Ok(Tok::Lit(Lit::Char(c1)));
    }
    let mut i = start + 1;
    while i < chars.len() && (chars[i] == '_' || chars[i].is_alphanumeric()) {
        i += 1;
    }
    *at = i;
    Ok(Tok::Lifetime(chars[start + 1..i].iter().collect()))
}

fn number(chars: &[char], at: &mut usize) -> Tok {
    let start = *at;
    let hex = chars[*at] == '0' && matches!(chars.get(*at + 1), Some('x') | Some('b') | Some('o'));
    while *at < chars.len() && (chars[*at] == '_' || chars[*at].is_alphanumeric()) {
        *at += 1;
    }
    let mut float = false;
    if !hex
        && chars.get(*at) == Some(&'.')
        && chars.get(*at + 1).is_some_and(|c| c.is_ascii_digit())
    {
        float = true;
        *at += 1;
        while *at < chars.len() && (chars[*at] == '_' || chars[*at].is_alphanumeric()) {
            *at += 1;
        }
    }
    // An exponent (`1e3`, `1.5e-3`) is the first character after the digits; `1usize`'s `e` is its suffix's.
    let exponent = (start..*at)
        .find(|&i| !chars[i].is_ascii_digit() && !matches!(chars[i], '_' | '.'))
        .filter(|&i| !hex && matches!(chars[i], 'e' | 'E'));
    if let Some(e) = exponent {
        float = true;
        if e + 1 == *at
            && matches!(chars.get(*at), Some('+' | '-'))
            && chars.get(*at + 1).is_some_and(char::is_ascii_digit)
        {
            *at += 1;
            while *at < chars.len() && (chars[*at] == '_' || chars[*at].is_alphanumeric()) {
                *at += 1;
            }
        }
    }
    let text: String = chars[start..*at].iter().collect();
    if !hex && (text.ends_with("f64") || text.ends_with("f32")) {
        float = true;
    }
    if float {
        Tok::Lit(Lit::Float(text))
    } else {
        Tok::Lit(Lit::Int(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_dropped_and_groups_nest() {
        let toks = lex(
            "/// doc\npub const A: u32 = 1 << 2; /* x /* y */ */ // z\nstruct S { a: [u8; 4] }",
        )
        .unwrap();
        assert_eq!(toks[0], Tok::Ident("pub".into()));
        assert!(toks.contains(&Tok::Punct("<<".into())));
        assert!(matches!(toks.last(), Some(Tok::Group('{', _))));
    }

    #[test]
    fn strings_lifetimes_and_chars() {
        let toks = lex(r##"r#"a "q" b"# b"x\0" 'a 'b' b'c' "\u{41}\n""##).unwrap();
        assert_eq!(toks[0], Tok::Lit(Lit::Str("a \"q\" b".into())));
        assert_eq!(toks[1], Tok::Lit(Lit::Bytes(vec![b'x', 0])));
        assert_eq!(toks[2], Tok::Lifetime("a".into()));
        assert_eq!(toks[3], Tok::Lit(Lit::Char('b')));
        assert_eq!(toks[4], Tok::Lit(Lit::Byte(b'c')));
        assert_eq!(toks[5], Tok::Lit(Lit::Str("A\n".into())));
    }

    #[test]
    fn fix1_a_truncated_escape_is_an_error_not_a_panic() {
        for src in ["\"\\x4", "\"\\x", "\"\\u{41", "\"\\u", "\"\\u41}\""] {
            assert!(lex(src).is_err(), "{src}");
        }
    }

    #[test]
    fn fix1_a_float_exponent_is_one_token() {
        for src in ["1e-3", "1.5e-3", "1E+3", "1e3"] {
            assert_eq!(lex(src).unwrap(), [Tok::Lit(Lit::Float(src.into()))]);
        }
        let int = |s: &str| Tok::Lit(Lit::Int(s.into()));
        let minus = Tok::Punct("-".into());
        assert_eq!(
            lex("1usize-3").unwrap(),
            [int("1usize"), minus.clone(), int("3")]
        );
        assert_eq!(lex("0x1e-3").unwrap(), [int("0x1e"), minus, int("3")]);
    }
}
