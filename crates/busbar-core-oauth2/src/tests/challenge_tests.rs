// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The challenge core renders for a route whose chain admits core-issued credentials: the
//! resource's own protected resource metadata URL (RFC 9728 sections 3.1 and 5.1).

use crate::challenge::{metadata_url, seam_challenge};

#[test]
fn the_metadata_url_is_the_well_known_string_between_host_and_path() {
    for (resource, url) in [
        (
            "https://gw.example.com/mcp",
            "https://gw.example.com/.well-known/oauth-protected-resource/mcp",
        ),
        (
            "https://gw.example.com/a2a/agents/x",
            "https://gw.example.com/.well-known/oauth-protected-resource/a2a/agents/x",
        ),
        (
            "http://127.0.0.1:8080/mcp",
            "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp",
        ),
        // A terminating slash after the host is removed first (section 3.1).
        (
            "https://gw.example.com/",
            "https://gw.example.com/.well-known/oauth-protected-resource",
        ),
        (
            "https://gw.example.com",
            "https://gw.example.com/.well-known/oauth-protected-resource",
        ),
        (
            "https://gw.example.com/?tenant=a",
            "https://gw.example.com/.well-known/oauth-protected-resource?tenant=a",
        ),
        (
            "https://gw.example.com/mcp?tenant=a",
            "https://gw.example.com/.well-known/oauth-protected-resource/mcp?tenant=a",
        ),
    ] {
        assert_eq!(metadata_url(resource).as_deref(), Some(url), "{resource}");
    }
}

#[test]
fn no_metadata_url_is_built_from_what_is_not_a_resource_indicator() {
    for resource in [
        "",
        "gw.example.com/mcp",
        "urn:busbar:mcp",
        "ftp://gw.example.com/mcp",
        "https:///mcp",
        "https://gw.example.com/mcp#frag",
        "https://gw.example.com/m\"cp",
        "https://gw.example.com/m\\cp",
        "https://gw.example.com/m cp",
    ] {
        assert_eq!(metadata_url(resource), None, "{resource:?}");
        assert_eq!(seam_challenge(resource), None, "{resource:?}");
    }
}

#[test]
fn the_challenge_names_the_resources_metadata() {
    assert_eq!(
        seam_challenge("https://gw.example.com/mcp").as_deref(),
        Some(
            "Bearer resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource/mcp\""
        )
    );
}
