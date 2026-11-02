// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared formatter and parser for instance-open refusal lines across boot and admin writes.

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
