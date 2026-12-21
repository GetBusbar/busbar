// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-side `Fail` error type, refusal/failure/fact codes, and host-side `CallError`.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use crate::host::CryptoErr;
use crate::need::need::NeedErr;
use crate::records::{Full, RecErr};
use crate::types::Status;

/// Error returned by kind methods and `Open` (`REFUSED` for domain verdicts, `FAILED` for backend errors).
///
/// The shim truncates detail text only to `FAIL_TEXT_WIRE_MAX` so core can scrub the full string
/// before truncating for display. `FAILED` errors may attach up to two `FAIL_FACT_KEYS` facts;
/// either status may attach a display-only declared error number from `D_ERRORS`.
#[derive(Debug, Clone)]
pub struct Fail {
    status: Status,
    code: u32,
    text: Cow<'static, str>,
    facts: [Option<u64>; 2],
    error: u16,
}
impl Fail {
    const fn of(status: Status, code: u32, text: Cow<'static, str>) -> Self {
        Fail {
            status,
            code,
            text,
            facts: [None; 2],
            error: 0,
        }
    }
    pub const fn refused(code: u32) -> Self {
        Self::of(Status::REFUSED, code, Cow::Borrowed(""))
    }
    pub fn refused_because(code: u32, text: impl Into<Cow<'static, str>>) -> Self {
        Self::of(Status::REFUSED, code, text.into())
    }
    /// Formats a refusal diagnostic directly into a `String` (panics on `fmt::Error` like `format!`).
    pub fn refused_format(code: u32, args: fmt::Arguments<'_>) -> Self {
        let mut text = String::new();
        text.write_fmt(args)
            .expect("a formatting trait implementation returned an error");
        Self::refused_because(code, text)
    }
    pub const fn failed(code: u32) -> Self {
        Self::of(Status::FAILED, code, Cow::Borrowed(""))
    }
    pub fn failed_because(code: u32, text: impl Into<Cow<'static, str>>) -> Self {
        Self::of(Status::FAILED, code, text.into())
    }
    /// Returns `REFUSED` with `R_UNSUPPORTED`.
    pub const fn unsupported() -> Self {
        Self::refused(refused::R_UNSUPPORTED)
    }
    /// Attaches a `FAIL_FACT_KEYS` fact to a `FAILED` error (ignored for `REFUSED` or unknown keys).
    pub fn with_fact(mut self, key: u32, value: u64) -> Self {
        if self.status == Status::FAILED
            && let Some(slot) = FAIL_FACT_KEYS.iter().position(|&known| known == key)
        {
            self.facts[slot] = Some(value);
        }
        self
    }
    /// Iterates attached facts in `FAIL_FACT_KEYS` order.
    pub fn facts(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        FAIL_FACT_KEYS
            .into_iter()
            .zip(self.facts)
            .filter_map(|(key, value)| value.map(|value| (key, value)))
    }
    /// Sets a display-only declared plugin error number (`0` clears).
    pub fn with_error(mut self, number: u16) -> Self {
        self.error = number;
        self
    }
    pub fn error(&self) -> u16 {
        self.error
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn code(&self) -> u32 {
        self.code
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}
/// Fact keys allowed after a `FAILED` `FAIL` record, in wire order.
pub const FAIL_FACT_KEYS: [u32; 2] = [fact::FACT_RETRY_AFTER_S, fact::FACT_BACKEND_STATUS];
impl From<Full> for Fail {
    fn from(_: Full) -> Self {
        Fail::failed(failed::F_LIMIT)
    }
}
impl From<RecErr> for Fail {
    fn from(_: RecErr) -> Self {
        Fail::refused(refused::R_INVALID)
    }
}
impl From<NeedErr> for Fail {
    fn from(e: NeedErr) -> Self {
        let (status, code, text) = match e {
            NeedErr::Denied => (Status::REFUSED, refused::R_DENIED, "core refused the step"),
            NeedErr::Absent => (
                Status::REFUSED,
                refused::R_NOT_FOUND,
                "the step found nothing",
            ),
            NeedErr::Taken => (
                Status::REFUSED,
                refused::R_CONFLICT,
                "the step lost to another holder",
            ),
            NeedErr::Unavailable => (
                Status::FAILED,
                failed::F_UNAVAILABLE,
                "the destination is unavailable",
            ),
            NeedErr::Closed => (
                Status::FAILED,
                failed::F_UNAVAILABLE,
                "the connection is closed",
            ),
            NeedErr::Tls => (
                Status::FAILED,
                failed::F_UNAVAILABLE,
                "the TLS handshake failed",
            ),
            NeedErr::Timeout => (Status::FAILED, failed::F_TIMEOUT, "the step timed out"),
            NeedErr::Limit => (Status::FAILED, failed::F_LIMIT, "the step passed a limit"),
            NeedErr::Skipped => (Status::FAILED, failed::F_INTERNAL, "the step was skipped"),
            NeedErr::Invalid => (Status::FAILED, failed::F_INTERNAL, "the step was malformed"),
        };
        Self::of(status, code, Cow::Borrowed(text))
    }
}
impl From<CryptoErr> for Fail {
    fn from(e: CryptoErr) -> Self {
        // Inside `check`, crypto errors reflect module failures rather than credential verdicts.
        if IN_CHECK.get() {
            return match e {
                CryptoErr::Limit => Fail::failed(failed::F_LIMIT),
                CryptoErr::Bad | CryptoErr::Unavailable | CryptoErr::Invalid | CryptoErr::Rng => {
                    Fail::failed(failed::F_UNAVAILABLE)
                }
            };
        }
        match e {
            CryptoErr::Bad => Fail::refused(refused::R_DENIED),
            CryptoErr::Unavailable => Fail::refused(refused::R_UNSUPPORTED),
            CryptoErr::Invalid => Fail::refused(refused::R_INVALID),
            CryptoErr::Limit => Fail::failed(failed::F_LIMIT),
            CryptoErr::Rng => Fail::failed(failed::F_UNAVAILABLE),
        }
    }
}

std::thread_local! {
    /// True while running `check` on this thread (`const` `Cell<bool>` has no TLS destructor).
    static IN_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` with `IN_CHECK` set, restoring it on unwind.
pub(crate) fn in_check<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            IN_CHECK.set(self.0);
        }
    }
    let _restore = Restore(IN_CHECK.replace(true));
    f()
}

/// Maximum `FAIL` detail bytes written on the wire (core scrubs first, then truncates to `FAIL_TEXT_SHOWN`).
pub const FAIL_TEXT_WIRE_MAX: usize = 3_072;

/// Strips trailing parser position/snippet context and serde-quoted input values from a settings error
/// so mistyped credentials are never echoed into refusals or logs.
#[must_use]
pub fn settings_words(text: &str, line: usize, column: usize) -> Cow<'_, str> {
    let words = settings_position_cut(text, line, column);
    match settings_value_free(words) {
        Some(rendered) => Cow::Owned(rendered),
        None => Cow::Borrowed(words),
    }
}

/// `text` cut at the parser's exact position (see [`settings_words`]).
fn settings_position_cut(text: &str, line: usize, column: usize) -> &str {
    const AT_LINE: &str = " at line ";
    const COLUMN: &str = " column ";
    const FRAGMENT: &str = "\n\n\t";
    /// `text` after the decimal spelling of `n` (as `{n}` formats it), or `None` when it does not start so.
    fn after_number(text: &str, n: usize) -> Option<&str> {
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        let (number, rest) = text.split_at(digits);
        let canonical = number == "0" || !number.starts_with('0');
        (canonical && number.parse::<usize>().ok() == Some(n)).then_some(rest)
    }
    if line == 0 {
        return text;
    }
    for (at, _) in text.match_indices(AT_LINE) {
        let tail = after_number(&text[at + AT_LINE.len()..], line)
            .and_then(|rest| rest.strip_prefix(COLUMN))
            .and_then(|rest| after_number(rest, column));
        if tail.is_some_and(|rest| rest.is_empty() || rest.starts_with(FRAGMENT)) {
            return &text[..at];
        }
    }
    text
}

/// serde's `Unexpected` renderings that carry no value: kept verbatim.
const VALUE_FREE_UNEXPECTED: &[&str] = &[
    "sequence",
    "map",
    "unit value",
    "null",
    "Option value",
    "newtype struct",
    "enum",
    "unit variant",
    "newtype variant",
    "tuple variant",
    "struct variant",
    "byte array",
];

/// serde's `Unexpected` renderings that carry a value after their kind word: only the kind word is kept.
const VALUE_KINDS: &[&str] = &[
    "string",
    "integer",
    "floating point",
    "boolean",
    "character",
];

/// `message` with the value of its first value-bearing form dropped, or `None` when it has none. A form is
/// recognised at the head or behind an authored `": "`; the leftmost wins, so a value spelling a form is
/// inside the one already rendered.
fn settings_value_free(message: &str) -> Option<String> {
    std::iter::once(0)
        .chain(message.match_indices(": ").map(|(i, _)| i + 2))
        .find_map(|start| {
            settings_value_form(&message[start..])
                .map(|rendered| format!("{}{rendered}", &message[..start]))
        })
}

/// One value-bearing form at the head of `segment`, rendered without its value; `None` when it is not one.
/// The split is the last `, expected ` (the expected words are the plugin's own), so a value spelling one is
/// dropped with the rest of the value.
fn settings_value_form(segment: &str) -> Option<String> {
    for marker in ["invalid type", "invalid value"] {
        let Some(rest) = segment
            .strip_prefix(marker)
            .and_then(|rest| rest.strip_prefix(": "))
        else {
            continue;
        };
        let Some(split) = rest.rfind(", expected ") else {
            return Some(marker.to_string());
        };
        let (unexpected, tail) = rest.split_at(split);
        if VALUE_FREE_UNEXPECTED.contains(&unexpected) {
            return None;
        }
        let kind = VALUE_KINDS.iter().find(|kind| {
            unexpected
                .strip_prefix(**kind)
                .is_some_and(|rest| rest.starts_with(' '))
        });
        return Some(match kind {
            Some(kind) => format!("{marker}: {kind}{tail}"),
            None => format!("{marker}{tail}"),
        });
    }
    let rest = segment.strip_prefix("unknown variant `")?;
    let split = [
        rest.rfind("`, expected "),
        rest.rfind("`, there are no variants"),
    ]
    .into_iter()
    .flatten()
    .max();
    Some(match split {
        Some(split) => format!("unknown variant{}", &rest[split + 1..]),
        None => "unknown variant".to_string(),
    })
}

/// Generic `REFUSED` codes (`1..=0xFF`; kind-specific codes start at `0x100`).
pub mod refused {
    pub const R_UNSUPPORTED: u32 = 1;
    pub const R_INVALID: u32 = 2;
    pub const R_NOT_FOUND: u32 = 3;
    pub const R_DENIED: u32 = 4;
    pub const R_CONFIG: u32 = 5;
    pub const R_CONFLICT: u32 = 6;
    pub const R_AUTH_REQUIRED: u32 = 7;
    pub const R_BAD_CREDENTIAL: u32 = 8;
    pub const R_EXPIRED: u32 = 9;
    pub const R_RATE_LIMITED: u32 = 10;
    pub const R_BUDGET: u32 = 11;
    pub const R_NO_ROUTE: u32 = 12;
    pub const R_POLICY: u32 = 13;
    pub const R_CONNECT_REQUIRED: u32 = 14;
    pub const R_REPLAYED: u32 = 15;
    pub const R_NOT_TRUSTED: u32 = 16;
    /// Unsupported data or settings version during `open`/`check`.
    pub const R_VERSION: u32 = 17;
}
/// Generic `FAILED` codes (factual backend failures; core decides retry/reroute policy).
pub mod failed {
    pub const F_UNAVAILABLE: u32 = 1;
    pub const F_TIMEOUT: u32 = 2;
    pub const F_PROTOCOL: u32 = 3;
    pub const F_INTERNAL: u32 = 4;
    pub const F_LIMIT: u32 = 5;
    pub const F_BUSY: u32 = 6;
    pub const F_UPSTREAM: u32 = 7;
}
/// Generic fact keys (`1..=0xFF`; kind-specific keys start at `0x100` and stay within their kind).
pub mod fact {
    /// Backend-reported retry delay in seconds.
    pub const FACT_RETRY_AFTER_S: u32 = 1;
    /// Backend status number (HTTP status, SQLSTATE class, etc.).
    pub const FACT_BACKEND_STATUS: u32 = 2;
    /// Core-written in upstream `P_HEAD`: `1` when peer matched configured SPKI pin.
    pub const FACT_TLS_PIN: u32 = 3;
    /// Core-written in upstream `P_HEAD`: `1` when core presented mTLS client identity.
    pub const FACT_TLS_CLIENT_ID: u32 = 4;
    /// Core-written in `P_EXHAUSTED` when no attempt sent bytes (`super::unsent` value).
    pub const FACT_UNSENT: u32 = 5;
    /// Request projection (`RQ_PROJECT`): requested member name (`FACT_TEXT`).
    pub const PJ_MEMBER: u32 = 0x10;
    /// Request projection: total screenable text chars.
    pub const PJ_TOTAL_CHARS: u32 = 0x11;
    /// Request projection: `1` if client requested a chunked reply.
    pub const PJ_STREAM: u32 = 0x15;
    /// Permanently retired projection keys; never reused or forwarded by core.
    pub const RETIRED_VALUES: &[(&str, u32)] = &[
        ("PJ_MAX_TOKENS", 0x16),
        ("PJ_MESSAGE_COUNT", 0x12),
        ("PJ_TOOL_COUNT", 0x13),
        ("PJ_SYSTEM_CHARS", 0x14),
    ];
    /// Request projection: protocol-defined end user (`FACT_TEXT`).
    pub const PJ_END_USER: u32 = 0x17;
    /// `1` when lent content/conversation represents the complete request content; `0` otherwise.
    pub const PJ_TEXT_COMPLETE: u32 = 0x18;
}

/// Values of [`fact::FACT_UNSENT`] explaining why no attempt sent bytes (append-only wire codes).
pub mod unsent {
    pub const UN_NO_ATTEMPT: u32 = 46;
    pub const UN_NO_ROUTE: u32 = 47;
    pub const UN_NEED_UNBOUND: u32 = 48;
    pub const UN_TARGET_NOT_PATH: u32 = 49;
    pub const UN_FIELD_NAME: u32 = 50;
    pub const UN_UNRECORDED: u32 = 51;
    pub const UN_AUTH_FAILED: u32 = 52;
    pub const UN_OPEN_REFUSED: u32 = 53;
}

/// Host-side invocation error (`REFUSED` and `FAILED` are normal answers, not `CallError`s).
#[cfg(feature = "host")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    Fault(FaultReason),
    Deadline,
    Cancelled,
    Quarantined,
    Steps,
    NotDeclared,
}
#[cfg(feature = "host")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultReason {
    Panic,
    BadStatus(u32),
    BadRecords(RecErr),
    UnknownTag(u16),
    MissingFail,
    MissingToken,
    NeedOutsideAsync,
    AwaitedForeign,
    NeedNotAllowed(u32),
    StaleHandle,
    BadInstance,
    /// Token from the wrong space (chain vs session, bit 63) or stale generation.
    BadToken,
    /// Host-detected session once-rule violation (e.g. duplicate/late `FORWARD`).
    OnceRule,
}

#[cfg(test)]
#[path = "settings_words_tests.rs"]
mod settings_words_tests;
