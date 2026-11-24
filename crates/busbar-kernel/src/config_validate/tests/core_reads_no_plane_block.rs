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

/// E08 (core validates only core): one `context_max` per model across pools is a plane's check over its own block
/// (a plane's `exchange/settings.rs`, `pools_block::the_plane_refuses_what_core_refused`, BUSBAR-busbar-plane-models-3102),
/// run on the root's validate path. `context_max` is a key of one plane's member entry; core's group
/// grammar names no such key, so the refusal is never stated twice.
#[test]
fn core_group_grammar_judges_no_member_context_max() {
    const GROUPS: &str = include_str!("../member_sets.rs");
    assert!(
        !GROUPS.contains("context_max"),
        "config_validate/member_sets.rs judges `context_max`; that check is a plane's"
    );
}

/// KR-I28 (E08): the bootstrap selection proof takes no provider destinations. No implementation read
/// them since every plugin is a MIN-3 image, and core hands no provider URL list to admission.
#[test]
fn admission_bootstrap_probe_takes_no_destinations() {
    const ADMISSION: &str = include_str!("../../admission.rs");
    let probe = ADMISSION
        .split("fn bootstrap_probe_selected(")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .expect("admission.rs declares bootstrap_probe_selected");
    assert!(
        !probe.contains("destinations"),
        "bootstrap_probe_selected still takes a destinations list: {probe}"
    );
}
