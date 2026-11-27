// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The line a candidate generation's build refuses with when one configured instance did not open
//! (DES-NATIVE-HOOKS-PARITY r3 B.2(2)).
//!
//! A candidate build answers its refusal as text. The root writes an instance's failed open as one
//! line naming the instance ([`line`]), and an admin write reads that line back to tell the edited
//! instance's own refused open (`hook_no_ack`) from another instance's (`config_candidate_refused`,
//! cause `instance_open_failed`) ([`own`], [`first`]). One module writes and reads the line, so the
//! two never drift.

/// The words that open the line.
const MARK: &str = "instance open refused: ";

/// The refusal line of the instance `name` of kind `kind` (its kind word), which did not open:
/// `text` is the open's own words.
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

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests {
    use super::*;

    #[test]
    fn the_line_names_its_instance_and_reads_back() {
        let refusal = format!(
            "native candidate failed:\n{}\nmore",
            line(
                "hook",
                "cell",
                "config 5: settings.url must be an http:// URL"
            )
        );
        assert_eq!(
            own(&refusal, "hook", "cell"),
            Some("config 5: settings.url must be an http:// URL")
        );
        assert_eq!(own(&refusal, "hook", "other"), None);
        assert_eq!(own(&refusal, "auth", "cell"), None);
        assert_eq!(
            first(&refusal),
            Some("hook `cell`: config 5: settings.url must be an http:// URL")
        );
        assert_eq!(first("config errors: x"), None);
    }
}
