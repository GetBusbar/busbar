// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The line a generation's build refuses with when one configured instance did not open (rc1's
//! `config::open_refusal`): one writer and one reader, so a boot's line and an admin write's reading of it never drift.

/// The words that open the line.
const MARK: &str = "instance open refused: ";

/// The refusal line of the instance `name` of kind `kind` (its kind word), which did not open: `text` is the open's
/// own words.
#[must_use]
pub fn line(kind: &str, name: &str, text: impl core::fmt::Display) -> String {
    format!("{MARK}{kind} `{name}`: {text}")
}

/// The open's own words, when `refusal` holds the line of the instance `name` of kind `kind`.
#[must_use]
pub fn own<'a>(refusal: &'a str, kind: &str, name: &str) -> Option<&'a str> {
    let head = format!("{MARK}{kind} `{name}`: ");
    let at = refusal.find(&head)? + head.len();
    let rest = &refusal[at..];
    Some(rest.split('\n').next().unwrap_or(rest))
}

/// The first refusal line `refusal` holds, without its opening words (`<kind> `<name>`: <why>`).
#[must_use]
pub fn first(refusal: &str) -> Option<&str> {
    let at = refusal.find(MARK)? + MARK.len();
    let rest = &refusal[at..];
    Some(rest.split('\n').next().unwrap_or(rest))
}
