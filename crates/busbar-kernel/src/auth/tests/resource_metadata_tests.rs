// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE-SERVE-PRM: where core publishes a seat's protected-resource metadata, the challenge naming
//! it, and the document itself (RFC 9728).

use super::{challenge, declare, document, path, well_known};

/// The issuer crate declares its well-known name at the composition root; a unit test declares it
/// the same way (idempotent, so parallel tests agree).
fn declared() {
    assert!(declare("oauth-protected-resource"));
}

const PUBLIC_URL: &str = "https://gw.example";

/// The document of a resource under the public URL sits at the well-known string followed by the
/// resource's path below that URL; the resource that is the public URL itself has the bare string.
#[test]
fn a_resource_under_the_public_url_is_published_below_the_well_known_string() {
    declared();
    for public_url in [PUBLIC_URL, "https://gw.example/"] {
        assert_eq!(
            path("https://gw.example/plane-a", public_url).as_deref(),
            Some("/.well-known/oauth-protected-resource/plane-a"),
            "{public_url}"
        );
        assert_eq!(
            path("https://gw.example/svc/agents/x", public_url).as_deref(),
            Some("/.well-known/oauth-protected-resource/svc/agents/x")
        );
        assert_eq!(
            path("https://gw.example", public_url).as_deref(),
            well_known()
        );
        assert_eq!(
            path("https://gw.example/", public_url).as_deref(),
            well_known()
        );
    }
}

/// Core publishes nothing for a resource that is not under the seat's public URL (another origin,
/// a host that merely starts with the same text), or one no well-known path and challenge can carry.
#[test]
fn a_resource_core_does_not_answer_for_has_no_document() {
    declared();
    for audience in [
        "https://tools.example/plane-b",
        "https://gw.example.evil/plane-a",
        "https://gw.exampleX",
        "http://gw.example/plane-a",
        "https://gw.example/plane-a?tenant=a",
        "https://gw.example/plane-a#frag",
        "https://gw.example/a\"plane-a",
        "https://gw.example/a plane-a",
    ] {
        assert_eq!(path(audience, PUBLIC_URL), None, "{audience}");
        assert_eq!(
            challenge(Some(PUBLIC_URL), Some(audience)),
            None,
            "{audience}"
        );
    }
    for public_url in ["", "gw.example", "https://", "ftp://gw.example"] {
        assert_eq!(
            path("https://gw.example/plane-a", public_url),
            None,
            "{public_url:?}"
        );
    }
}

/// The challenge names the absolute URL of exactly the document core serves; with no public URL or
/// no audience there is nothing to name.
#[test]
fn the_challenge_names_the_document_core_serves() {
    declared();
    for public_url in [PUBLIC_URL, "https://gw.example/"] {
        assert_eq!(
            challenge(Some(public_url), Some("https://gw.example/plane-a")).as_deref(),
            Some("Bearer resource_metadata=\"https://gw.example/.well-known/oauth-protected-resource/plane-a\"")
        );
    }
    assert_eq!(challenge(None, Some("https://gw.example/plane-a")), None);
    assert_eq!(challenge(Some(PUBLIC_URL), None), None);
}

/// RFC 9728 section 2: `resource` always, `authorization_servers` only when one is known (OPTIONAL),
/// and the one bearer method core reads.
#[test]
fn the_document_states_the_resource_its_issuers_and_the_header_bearer_method() {
    declared();
    assert_eq!(
        document("https://gw.example/plane-a", &[]).as_deref(),
        Some(
            &br#"{"resource":"https://gw.example/plane-a","bearer_methods_supported":["header"]}"#
                [..]
        )
    );
    assert_eq!(
        document("https://gw.example/plane-a", &["https://gw.example"]).as_deref(),
        Some(
            &br#"{"resource":"https://gw.example/plane-a","authorization_servers":["https://gw.example"],"bearer_methods_supported":["header"]}"#[..]
        )
    );
}
