// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codec for the generic describe item `D_LEDGER_SUM`: named aggregates over declared `D_LEDGER` classes.
//! Body format: length-prefixed UTF-8 strings: sum name (`[a-z][a-z0-9_]{0,31}`), then 1..=64 distinct class names.

use crate::records::ledger;

/// The most sums one image may declare.
pub const MAX_SUMS: usize = ledger::SUMS_MAX;

/// The most classes one sum may add: every class an image may declare.
pub const MAX_CLASSES: usize = ledger::THINGS_MAX;

/// Why a `D_LEDGER_SUM` item refuses its plugin at load.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SumFault {
    /// A text's length byte runs past the body.
    Body,
    /// The name is missing, not text, or not `[a-z][a-z0-9_]{0,31}`.
    Name,
    /// No class is named, or more than [`MAX_CLASSES`].
    Classes,
    /// A class is empty, not text, or not one of the plane's declared usage classes.
    Undeclared,
    /// A class is named twice.
    Repeated,
}

/// The texts of a body, in the order the plane wrote them.
#[derive(Clone, Copy, Debug)]
pub struct Texts<'a>(&'a [u8]);

impl<'a> Iterator for Texts<'a> {
    type Item = Result<&'a str, SumFault>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&len, rest) = self.0.split_first()?;
        let Some((text, rest)) = rest.split_at_checked(usize::from(len)) else {
            self.0 = &[];
            return Some(Err(SumFault::Body));
        };
        self.0 = rest;
        Some(core::str::from_utf8(text).map_err(|_| SumFault::Undeclared))
    }
}

/// One declared sum, read and judged.
#[derive(Clone, Copy, Debug)]
pub struct Sum<'a> {
    /// The sum's name.
    pub name: &'a str,
    /// Its class names, each judged already: iterate and unwrap, or collect.
    pub classes: Texts<'a>,
}

/// The name grammar: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The load rules of one `D_LEDGER_SUM` body. `declared` answers whether a class is one of the
/// image's usage classes.
pub fn read<'a>(body: &'a [u8], declared: &dyn Fn(&str) -> bool) -> Result<Sum<'a>, SumFault> {
    let mut texts = Texts(body);
    let name = match texts.next() {
        Some(Ok(name)) if name_ok(name) => name,
        Some(Err(SumFault::Body)) => return Err(SumFault::Body),
        _ => return Err(SumFault::Name),
    };
    let classes = texts;
    let mut count = 0usize;
    for (at, class) in classes.enumerate() {
        let class = class?;
        if class.is_empty() || !declared(class) {
            return Err(SumFault::Undeclared);
        }
        if classes.take(at).any(|earlier| earlier == Ok(class)) {
            return Err(SumFault::Repeated);
        }
        count = at + 1;
    }
    if count == 0 || count > MAX_CLASSES {
        return Err(SumFault::Classes);
    }
    Ok(Sum { name, classes })
}

/// The body of one `D_LEDGER_SUM` item. `None`: a text is longer than a length byte can state.
#[must_use]
pub fn body(name: &str, classes: &[&str]) -> Option<Vec<u8>> {
    let mut body =
        Vec::with_capacity(1 + name.len() + classes.iter().map(|c| 1 + c.len()).sum::<usize>());
    for text in core::iter::once(&name).chain(classes) {
        body.push(u8::try_from(text.len()).ok()?);
        body.extend_from_slice(text.as_bytes());
    }
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The classes the tests' plane declares: made-up names, none core knows.
    fn declared(class: &str) -> bool {
        matches!(class, "widgets" | "gadgets" | "per_request")
    }

    #[test]
    fn a_sum_names_itself_and_only_declared_classes_once() {
        let written = body("widget_points", &["widgets", "gadgets"]).unwrap();
        let sum = read(&written, &declared).unwrap();
        assert_eq!(sum.name, "widget_points");
        assert_eq!(
            sum.classes.collect::<Result<Vec<_>, _>>(),
            Ok(vec!["widgets", "gadgets"])
        );
    }

    #[test]
    fn each_broken_rule_refuses_with_its_own_fault() {
        let fault = |written: &[u8]| read(written, &declared).unwrap_err();
        assert_eq!(fault(&[]), SumFault::Name);
        assert_eq!(fault(&[9, b'w']), SumFault::Body);
        let long = "w".repeat(33);
        for name in ["", "Widget", "9widgets", "widget-points", long.as_str()] {
            assert_eq!(
                fault(&body(name, &["widgets"]).unwrap()),
                SumFault::Name,
                "{name}"
            );
        }
        assert_eq!(
            fault(&body("widget_points", &[]).unwrap()),
            SumFault::Classes
        );
        assert_eq!(
            fault(&body("widget_points", &["sprockets"]).unwrap()),
            SumFault::Undeclared
        );
        assert_eq!(
            fault(&body("widget_points", &["widgets", ""]).unwrap()),
            SumFault::Undeclared
        );
        assert_eq!(
            fault(&body("widget_points", &["widgets", "widgets"]).unwrap()),
            SumFault::Repeated
        );
        // A length byte that runs past the body.
        let mut cut = body("widget_points", &["widgets"]).unwrap();
        cut.truncate(cut.len() - 2);
        assert_eq!(fault(&cut), SumFault::Body);
    }
}
