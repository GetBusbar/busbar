// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E08 (core validates only core): core validation reads no plugin-owned format. Each plane's root block
//! is judged by the plane's own check on the root's validate path (root cli `validate_judged`), never here.

/// KA-F34 (core knows only kinds): core validation reads no auth credential's contents and no auth
/// style's settings. The format of a credential and the endpoints a style dials belong to the auth
/// image that declares the style; that image states every endpoint it dials in `check`, and core
/// judges each stated endpoint when the instance opens (plaintext BUSBAR-3160, cloud metadata
/// BUSBAR-3132) and at every FETCH. So core's validation names no field of any one credential format,
/// no style setting and no vendor's token endpoint.
#[test]
fn core_validation_parses_no_auth_credential_format() {
    const CORE: &str = include_str!("../mod.rs");
    for word in [
        "client_email",
        "private_key",
        "token_uri",
        "token_url",
        "oauth2.googleapis.com",
    ] {
        assert!(
            !CORE.contains(word),
            "config_validate names `{word}`, a field of one auth credential format or style; it is the \
             declaring auth image's to read"
        );
    }
}
