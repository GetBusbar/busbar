// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Limits whose values live only in source, stated in the page an operator or client reads: each pin
//! finds the limit's own sentence (its anchor phrase) and requires the value inside it, so a page that
//! drops the limit or names another value fails here.

const ADMIN_API_MD: &str = include_str!("../../../../docs/admin-api.md");
const CONFIGURATION_MD: &str = include_str!("../../../../docs/configuration.md");
const OBSERVABILITY_MD: &str = include_str!("../../../../docs/observability.md");
const OUTBOUND_GUARD_MD: &str =
    include_str!("../../../../docs/design/outbound-guard-and-trust-store.md");

/// How far past its anchor phrase a limit's value may sit (characters, whitespace folded).
const WINDOW: usize = 600;

/// `page` with every run of whitespace folded to one space.
fn folded(page: &str) -> String {
    page.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The text from `anchor` on, at most [`WINDOW`] characters; panics naming `page` when the anchor is
/// absent.
fn sentence(page: &str, name: &str, anchor: &str) -> String {
    let text = folded(page);
    let at = text
        .find(anchor)
        .unwrap_or_else(|| panic!("{name} must carry the sentence starting `{anchor}`"));
    text[at..].chars().take(WINDOW).collect()
}

fn assert_states(page: &str, name: &str, anchor: &str, values: &[&str]) {
    let sentence = sentence(page, name, anchor);
    for value in values {
        assert!(
            sentence.contains(value),
            "{name}: the sentence starting `{anchor}` must state `{value}`\n{sentence}"
        );
    }
}

/// busbar-core-admin `MAX_SETTINGS_BYTES` (64 * 1024) and its refusal text.
#[test]
fn admin_api_states_the_64_kib_settings_limit() {
    assert_states(
        ADMIN_API_MD,
        "docs/admin-api.md",
        "A settings bag is limited to",
        &[
            "64 KiB (65536 bytes)",
            "65536 bytes is accepted, one byte more is `400 invalid_request`",
            "settings too large (<N> bytes, max 65536)",
        ],
    );
}

/// busbar-core-admin `PLANE_ADMIN_BODY_MAX` (1 << 20).
#[test]
fn admin_api_states_the_1_mib_plane_admin_body_limit() {
    assert_states(
        ADMIN_API_MD,
        "docs/admin-api.md",
        "A request to a plane's own admin route",
        &[
            "at most 1 MiB (1,048,576 bytes) of body",
            "`400 invalid_request` (`the request body is over the plane admin limit`)",
        ],
    );
}

/// busbar-core-admin `PLANE_RETRY_AFTER_MAX_S` (300).
#[test]
fn admin_api_states_the_300_second_plane_retry_after_bound() {
    assert_states(
        ADMIN_API_MD,
        "docs/admin-api.md",
        "the only header core takes from it is `Retry-After`",
        &[
            "a whole number of seconds from 1 to 300",
            "(over 300, `0`, an HTTP date) is dropped",
        ],
    );
}

/// busbar-core-oauth2 `MAX_DOCUMENT_BYTES` (5 * 1024).
#[test]
fn configuration_states_the_5_kib_client_metadata_document_limit() {
    assert_states(
        CONFIGURATION_MD,
        "docs/configuration.md",
        "When the issuer fetches a client ID metadata document",
        &[
            "at most 5 KiB (5,120 bytes)",
            "a document of exactly 5,120 bytes is read",
        ],
    );
}

/// busbar-core-connector `need::unix` `MAX_PATH` (107).
#[test]
fn outbound_guard_states_the_107_byte_unix_path_limit() {
    assert_states(
        OUTBOUND_GUARD_MD,
        "docs/design/outbound-guard-and-trust-store.md",
        "A `unix:` destination names an absolute socket path",
        &[
            "at most 107 bytes",
            "a 107-byte path passes this check, a 108-byte path",
        ],
    );
}

/// busbar-kernel `store::vocab` `PROBE_RETRY_FLOOR_MS` (250), beside the at-capacity floor.
#[test]
fn observability_states_the_250_ms_probe_in_flight_hint() {
    assert_states(
        OBSERVABILITY_MD,
        "docs/observability.md",
        "For `probe_in_flight`",
        &["it is `250`", "the 2000ms at-capacity floor"],
    );
}

/// busbar-kernel `snapshot::GAUGE_IDLE_TIMEOUT` (24 hours).
#[test]
fn observability_states_the_24_hour_gauge_idle_removal() {
    assert_states(
        OBSERVABILITY_MD,
        "docs/observability.md",
        "A gauge series that no write has touched",
        &["for more than 24 hours", "no longer appears in `/metrics`"],
    );
}
