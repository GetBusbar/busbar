// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-STYLE-VOCAB (ABI-MIN3-INTERFACE §14): The outbound style vocabulary (§12.18). The auth arms run in their
//! repos.
//!
//! Core's arm pins the vocabulary those arms are written against: `CORE_UPSTREAM_STYLES` is the fixed table from
//! an `upstreams.<name>.auth` core-vocabulary form to a style word, every word is one of the four an auth plugin
//! declares as a D_OUTBOUND_STYLE item for those forms, a form has exactly one word, and the words are the
//! documented ones (a rename here fails this case in core, and the auth plugin's copy of it in its own CI). A
//! plane's stated protocol binding (D_PROTOCOL_AUTH) names its style itself: core keeps no table for it.

use busbar_contract::config::outbound_styles::{
    upstream_style, UpstreamForm, API_KEY, BEARER, CONNECTION, CORE_UPSTREAM_STYLES, TOKEN_EXCHANGE,
};

#[test]
fn style_vocabulary_core_arm() {
    assert_eq!(
        [BEARER, API_KEY, TOKEN_EXCHANGE, CONNECTION],
        [
            "bearer",
            "api-key",
            "oauth-token-exchange",
            "oauth-connection"
        ]
    );
    assert_eq!(upstream_style(UpstreamForm::Bearer), "bearer");
    assert_eq!(upstream_style(UpstreamForm::ApiKey), "api-key");
    assert_eq!(
        upstream_style(UpstreamForm::TokenExchange),
        "oauth-token-exchange"
    );
    assert_eq!(upstream_style(UpstreamForm::Connection), "oauth-connection");

    let known = [BEARER, API_KEY, TOKEN_EXCHANGE, CONNECTION];
    for (n, (form, word)) in CORE_UPSTREAM_STYLES.iter().enumerate() {
        assert!(known.contains(word), "{form:?} -> {word}");
        assert!(
            CORE_UPSTREAM_STYLES
                .iter()
                .skip(n + 1)
                .all(|(f, _)| f != form),
            "{form:?} listed twice"
        );
    }
}
