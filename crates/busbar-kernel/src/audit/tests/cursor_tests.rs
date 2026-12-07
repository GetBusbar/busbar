// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The audit cursor's published bounds: the longest key ([`KEY_MAX`]), the refusal audit window
//! ([`REFUSAL_WINDOW_SECS`]) and the refusal sweep's period ([`REFUSAL_SWEEP`]).

use super::*;
use base64::Engine as _;

/// The rows a test gate wrote: (action, resource, outcome, principal).
static ROWS: std::sync::Mutex<Vec<(String, String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn capture(action: &str, resource: &str, outcome: &'static str, principal: &str) {
    ROWS.lock().unwrap_or_else(|e| e.into_inner()).push((
        action.to_owned(),
        resource.to_owned(),
        outcome.to_owned(),
        principal.to_owned(),
    ));
}

fn rows_of(principal: &str) -> usize {
    ROWS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|row| row.0 == REFUSED_ACTION && row.3 == principal)
        .count()
}

#[test]
fn key_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(KEY_MAX, 11_264);
    let keys = CursorKeys::new();
    let scope = "audit.0123456789abcdef";

    // Reading: a key of 11,263 characters (`v1:` and 11,260) is read and judged by its tag; one of
    // 11,265 (`v1:` and 11,262, the next valid base64url length) is refused unread.
    let within = "A".repeat(11_260);
    let past = "A".repeat(11_262);
    assert!(
        keys.bad_signature(&within, scope),
        "a key within 11,264 characters is read: its tag is judged (and fails)"
    );
    assert!(
        !keys.bad_signature(&past, scope),
        "a key past 11,264 characters is refused before it is read"
    );
    assert_eq!(keys.decode(&past, scope), None);

    // Minting: the longest key minted is within 11,264 characters and the next byte would pass it.
    let none = CursorEvidence::default();
    let mut longest = None;
    for len in 8_000..9_000 {
        match keys.encode(&"b".repeat(len), &none, scope) {
            Some(text) => longest = Some(text),
            None => break,
        }
    }
    let longest = longest.expect("a key is minted under the bound");
    let key_len = 3 + longest.len();
    assert!(
        (11_262..=11_264).contains(&key_len),
        "the longest minted key is at the bound: {key_len}"
    );
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&longest)
        .expect("a minted key decodes");
    assert!(
        3 + ((bytes.len() + 1) * 4).div_ceil(3) > 11_264,
        "one byte more would pass 11,264 characters, and is not minted"
    );
    assert!(
        keys.decode(&longest, scope).is_some(),
        "the longest minted key reads back"
    );
}

#[test]
fn refusal_window_secs_holds_at_its_boundary() {
    assert_eq!(REFUSAL_WINDOW_SECS, 60);
    let gate = std::sync::Mutex::new(crate::auth::login_limits::node::AuditGate::default());
    let principal = "key:refusal-window-boundary";
    // A window start: windows are whole minutes.
    let t0 = 60 * 50_000;
    refuse_into(&gate, capture, principal, t0);
    assert_eq!(rows_of(principal), 1, "the first refusal is one row");
    refuse_into(&gate, capture, principal, t0 + 60 - 1);
    assert_eq!(
        rows_of(principal),
        1,
        "59 seconds on, the same window: counted, no second row"
    );
    refuse_into(&gate, capture, principal, t0 + 60);
    assert_eq!(
        rows_of(principal),
        2,
        "at exactly 60 seconds a new window: a second row"
    );
}

#[test]
fn refusal_sweep_is_exactly_its_published_value() {
    use crate::refresh::Refreshable as _;
    assert_eq!(REFUSAL_SWEEP, std::time::Duration::from_secs(60));
    let now = std::time::Instant::now();
    let next = RefusalSweep.refresh(now);
    assert_eq!(
        next.duration_since(now),
        std::time::Duration::from_secs(60),
        "the sweep is next due exactly 60 seconds on"
    );
}
