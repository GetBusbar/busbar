// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A JSON Schema `pattern` (ECMA-262, no flags) as a `regex` crate pattern with the same meaning.
//!
//! The regex crate matches in linear time (no backtracking, so no pattern is a ReDoS) and has no
//! lookaround or backreference; a pattern that needs one, or any construct whose meaning differs
//! between the two syntaxes and is not rewritten here, is refused, never approximated:
//!
//! - `\d` `\w` `\s` (and negations) are ECMA's sets: ASCII digits and word characters, ECMA's white
//!   space and line terminators (the regex crate's are Unicode-wide);
//! - `.` excludes ECMA's four line terminators (the regex crate's excludes `\n` alone);
//! - a `{` that does not open a quantifier, and a stray `}` or `]`, are literals, as Annex B reads them;
//! - inside a class, `[`, `&` and `~` are literals (the regex crate reads nesting and set operators);
//! - `\0` (not before a digit), `\cX`, `\xHH`, `\uHHHH`, `\t\n\v\f\r`, `[\b]` and escaped punctuation
//!   keep their ECMA meaning;
//! - refused: lookaround, `(?` other than `(?:` and a named group, backreferences (`\1`, `\k`), `\b`
//!   and `\B` outside a class, `\p`/`\P`, any other letter escape, `[]` and `[^]`, and `--` in a class.
//! - refused as ECMA refuses them: a quantifier with nothing to repeat, after an anchor, or after another
//!   quantifier (other than one lazy `?`); a range with a set escape at an end is Annex B's literal `-`.

/// ECMA-262 `\s`: WhiteSpace and LineTerminator.
const SPACE: &str = r"\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";
/// ECMA-262 `.`: any character but a LineTerminator.
const DOT: &str = r"[^\n\r\u{2028}\u{2029}]";

/// What precedes the next token outside a class: a quantifier needs something to repeat.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prev {
    /// The start of the pattern, a group or an alternative, or an anchor (`^`, `$`).
    Start,
    /// Something a quantifier may repeat.
    Atom,
    /// A quantifier (a lazy `?` may follow it once).
    Quant,
    /// A lazy quantifier: nothing may repeat it again.
    Lazy,
}

/// The pattern in the regex crate's syntax, or the fixed reason it is refused.
pub(super) fn translate(source: &str) -> Result<String, &'static str> {
    const REFUSED: &str = "a pattern uses a construct outside the supported ECMA-262 subset";
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len() + 16);
    let mut in_class = false;
    // Inside a class: the atom a `-` here would take as its left end (true: a set escape such as `\d`); none at
    // the start or after a complete range.
    let mut left: Option<bool> = None;
    // The last token was a `-` with a left end: the next atom completes that range and opens none.
    let mut closing = false;
    let mut prev = Prev::Start;
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        if c == '\\' {
            let next = *chars.get(at).ok_or(REFUSED)?;
            at += 1;
            at = escape(&chars, at, next, in_class, &mut out).ok_or(REFUSED)?;
            left = (!std::mem::take(&mut closing)).then(|| is_set(next));
            if !in_class {
                prev = Prev::Atom;
            }
            continue;
        }
        if in_class {
            match c {
                ']' => {
                    in_class = false;
                    prev = Prev::Atom;
                    out.push(']');
                }
                '-' if chars.get(at) == Some(&'-') => return Err(REFUSED),
                // Annex B: a range with a set escape at either end is the set, a literal `-` and the
                // other end. The regex crate would read the nested set as a range bound.
                '-' => {
                    let to_set = chars.get(at) == Some(&'\\')
                        && chars.get(at + 1).is_some_and(|c| is_set(*c));
                    let range = left == Some(false) && !to_set;
                    out.push_str(if range { "-" } else { r"\-" });
                    closing = left.take().is_some();
                }
                _ => {
                    if matches!(c, '[' | '&' | '~') {
                        out.push('\\');
                    }
                    out.push(c);
                    left = (!std::mem::take(&mut closing)).then_some(false);
                }
            }
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                (left, closing) = (None, false);
                out.push('[');
                if chars.get(at) == Some(&'^') {
                    out.push('^');
                    at += 1;
                }
                // ECMA's empty class `[]` and any-class `[^]`: the regex crate reads a `]` here as a literal.
                if chars.get(at) == Some(&']') {
                    return Err(REFUSED);
                }
            }
            '.' => {
                out.push_str(DOT);
                prev = Prev::Atom;
            }
            '(' => {
                out.push('(');
                prev = Prev::Start;
                if chars.get(at) == Some(&'?') {
                    match (chars.get(at + 1), chars.get(at + 2)) {
                        (Some(':'), _) => {
                            out.push_str("?:");
                            at += 2;
                        }
                        (Some('<'), Some(name)) if *name != '=' && *name != '!' => {
                            out.push_str("?<");
                            at += 2;
                        }
                        _ => return Err(REFUSED),
                    }
                }
            }
            ')' => {
                out.push(')');
                prev = Prev::Atom;
            }
            '|' | '^' | '$' => {
                out.push(c);
                prev = Prev::Start;
            }
            '*' | '+' | '?' => {
                prev = match (prev, c) {
                    (Prev::Atom, _) => Prev::Quant,
                    (Prev::Quant, '?') => Prev::Lazy,
                    // Nothing to repeat, a repeated quantifier or a quantified anchor: ECMA's SyntaxError.
                    _ => return Err(REFUSED),
                };
                out.push(c);
            }
            '{' => match quantifier(&chars, at) {
                Some(end) => {
                    if prev != Prev::Atom {
                        return Err(REFUSED);
                    }
                    prev = Prev::Quant;
                    out.push('{');
                    out.extend(&chars[at..end]);
                    at = end;
                }
                None => {
                    out.push_str(r"\{");
                    prev = Prev::Atom;
                }
            },
            '}' => {
                out.push_str(r"\}");
                prev = Prev::Atom;
            }
            ']' => {
                out.push_str(r"\]");
                prev = Prev::Atom;
            }
            _ => {
                out.push(c);
                prev = Prev::Atom;
            }
        }
    }
    if in_class {
        return Err(REFUSED);
    }
    Ok(out)
}

/// The set escapes: `\d \D \w \W \s \S`.
fn is_set(c: char) -> bool {
    matches!(c, 'd' | 'D' | 'w' | 'W' | 's' | 'S')
}

/// The end (past `}`) of a quantifier body `n}`, `n,}` or `n,m}` starting at `at`, if one is there.
fn quantifier(chars: &[char], at: usize) -> Option<usize> {
    let mut i = at;
    let digits = |i: &mut usize| {
        let start = *i;
        while chars.get(*i).is_some_and(char::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };
    if !digits(&mut i) {
        return None;
    }
    if chars.get(i) == Some(&',') {
        i += 1;
        digits(&mut i);
    }
    (chars.get(i) == Some(&'}')).then_some(i + 1)
}

/// The escape `\next`, its body (if any) read from `at`; the position after it, or `None` refused.
fn escape(
    chars: &[char],
    at: usize,
    next: char,
    in_class: bool,
    out: &mut String,
) -> Option<usize> {
    let set = |out: &mut String, negated: bool, members: &str| {
        out.push('[');
        if negated {
            out.push('^');
        }
        out.push_str(members);
        out.push(']');
    };
    match next {
        'd' => set(out, false, "0-9"),
        'D' => set(out, true, "0-9"),
        'w' => set(out, false, "0-9A-Za-z_"),
        'W' => set(out, true, "0-9A-Za-z_"),
        's' => set(out, false, SPACE),
        'S' => set(out, true, SPACE),
        't' | 'n' | 'v' | 'f' | 'r' => {
            out.push('\\');
            out.push(next);
        }
        '0' if !chars.get(at).is_some_and(char::is_ascii_digit) => out.push_str(r"\x00"),
        'b' if in_class => out.push_str(r"\x08"),
        'x' => match hex(chars, at, 2) {
            Some(digits) => {
                out.push_str(r"\x");
                out.extend(digits);
                return Some(at + 2);
            }
            None => out.push('x'),
        },
        'u' => match hex(chars, at, 4) {
            Some(digits) => {
                out.push_str(r"\u");
                out.extend(digits);
                return Some(at + 4);
            }
            None => out.push('u'),
        },
        'c' => {
            let letter = chars.get(at).filter(|c| c.is_ascii_alphabetic())?;
            let code = u32::from(*letter) % 32;
            out.push_str(&format!(r"\x{code:02X}"));
            return Some(at + 1);
        }
        '<' | '>' => out.push(next),
        // Escaped punctuation is itself; the regex crate accepts the escape for every ASCII
        // character that is not a letter, a digit, `<` or `>`.
        c if c.is_ascii_punctuation() || c == ' ' => {
            out.push('\\');
            out.push(c);
        }
        // An escaped non-ASCII character is itself (ECMA's identity escape).
        c if !c.is_ascii() => out.push(c),
        // Backreferences, `\b`/`\B`, `\p`, `\k` and every other letter or digit escape.
        _ => return None,
    }
    Some(at)
}

/// `len` hex digits at `from`, if they are there.
fn hex(chars: &[char], from: usize, len: usize) -> Option<&[char]> {
    let digits = chars.get(from..from + len)?;
    digits.iter().all(char::is_ascii_hexdigit).then_some(digits)
}

#[cfg(test)]
mod fix1_class_range_tests {
    use super::super::EcmaPattern;

    /// Whether the pattern matches each one-character text exactly when it is in `members`.
    fn judge(pattern: &str, members: &str) {
        let compiled = EcmaPattern::new(pattern).expect(pattern);
        for c in "059-abmqyz&".chars() {
            assert_eq!(
                compiled.is_match(&c.to_string()),
                members.contains(c),
                "{pattern} against {c:?}"
            );
        }
    }

    /// Annex B: the atom after a set escape's `-` ended that range, so it opens no range of its own.
    #[test]
    fn fix1_a_dash_after_a_set_range_is_a_literal() {
        judge(r"^[\d-a-z]$", "059-az");
        judge(r"^[\d-a-m-z]$", "059-amqyz");
        // Controls: an ordinary range, a trailing dash, and a range opened after a complete one.
        judge("^[a-z]$", "abmqyz");
        judge(r"^[\d-]$", "059-");
        judge(r"^[\d-ab-q]$", "059-abmq");
    }
}
