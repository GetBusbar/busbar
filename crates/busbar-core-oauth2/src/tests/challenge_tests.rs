// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The challenge core renders for a route whose chain admits core-issued credentials: the
//! resource's own protected resource metadata URL (RFC 9728 sections 3.1 and 5.1).

use crate::challenge::{metadata_url, seam_challenge};

#[test]
fn the_metadata_url_is_the_well_known_string_between_host_and_path() {
    for (resource, url) in [
        (
            "https://gw.example.com/res",
            "https://gw.example.com/.well-known/oauth-protected-resource/res",
        ),
        (
            "https://gw.example.com/svc/agents/x",
            "https://gw.example.com/.well-known/oauth-protected-resource/svc/agents/x",
        ),
        (
            "http://127.0.0.1:8080/res",
            "http://127.0.0.1:8080/.well-known/oauth-protected-resource/res",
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
            "https://gw.example.com/res?tenant=a",
            "https://gw.example.com/.well-known/oauth-protected-resource/res?tenant=a",
        ),
    ] {
        assert_eq!(metadata_url(resource).as_deref(), Some(url), "{resource}");
    }
}

#[test]
fn no_metadata_url_is_built_from_what_is_not_a_resource_indicator() {
    for resource in [
        "",
        "gw.example.com/res",
        "urn:busbar:res",
        "ftp://gw.example.com/res",
        "https:///res",
        "https://gw.example.com/res#frag",
        "https://gw.example.com/r\"es",
        "https://gw.example.com/r\\es",
        "https://gw.example.com/r es",
    ] {
        assert_eq!(metadata_url(resource), None, "{resource:?}");
        assert_eq!(seam_challenge(resource), None, "{resource:?}");
    }
}

#[test]
fn the_challenge_names_the_resources_metadata() {
    assert_eq!(
        seam_challenge("https://gw.example.com/res").as_deref(),
        Some(
            "Bearer resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource/res\""
        )
    );
}
