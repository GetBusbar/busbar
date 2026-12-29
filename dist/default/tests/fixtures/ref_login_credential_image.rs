// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The reference credential login (`ref_login.rs`, [`ref_login::RefLoginCredential`]) as a dropped-in cdylib
//! (`BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB`, built by `busbar-ci-checks test-libs`): the neutral M_LOGIN +
//! FB_LOGIN_CREDENTIAL image the engine's hosted-login end-to-end tests sign in through. Never a row of
//! dist/default; never in a release build.

#![forbid(unsafe_code)]

pub mod ref_login;

busbar_plugin_sdk::plugin!(Auth, ref_login::RefLoginCredential, former_names: "ref-login-credential", name: "reference-login-credential");
busbar_plugin_sdk::export!(PLUGIN);
