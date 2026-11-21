// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A LINKED auth image is present: it is compiled in and admitted at process start, so an `auth.chain` or
//! `identity-providers` module it answers needs no plugin subsystem (`plugins.enabled: false` boots it). A module no
//! linked auth image answers stays a plugin reference, refused with plugins off (BUSBAR-9007) and required in the
//! plugins directory with plugins on: a linked image of another kind never answers for an auth one.

use super::{
    is_real_auth_plugin_ref, is_real_identity_provider_plugin_ref, publish_root_rows, LinkedImage,
    RootInstall,
};
use busbar_contract::kinds::codes::{AUTH, STORE};

const NOTHING_IN_PROCESS: fn(&str) -> bool = |_| false;

fn linked(identity: &str, alias: &str, kind: &'static str, former: &[&str]) -> LinkedImage {
    LinkedImage {
        identity: identity.into(),
        alias: alias.into(),
        kind,
        former_names: former.iter().map(|name| (*name).to_owned()).collect(),
    }
}

fn publish(images: Vec<LinkedImage>) {
    publish_root_rows(RootInstall {
        linked_images: Vec::leak(images),
        ..Default::default()
    });
}

fn assert_present(module: &str) {
    assert!(
        !is_real_auth_plugin_ref(module, NOTHING_IN_PROCESS),
        "auth.chain module '{module}' is a linked auth image: present, not a plugin reference"
    );
    assert!(
        !is_real_identity_provider_plugin_ref(module, NOTHING_IN_PROCESS),
        "identity-providers module '{module}' is a linked auth image: present, not a plugin reference"
    );
}

#[test]
fn a_linked_auth_image_is_present_with_plugins_disabled() {
    publish(vec![linked("busbar-auth-sigv4", "sigv4", AUTH, &[])]);
    for module in ["sigv4", "busbar-auth-sigv4"] {
        assert_present(module);
    }
}

/// The shipped shape: the default distribution links `busbar-auth-sigv4` under its package name, and configuration
/// names it by the former name its header states (`sigv4`), the word 1.5.5 configuration used.
#[test]
fn a_linked_auth_image_is_present_under_its_former_name() {
    publish(vec![linked(
        "busbar-auth-sigv4",
        "busbar-auth-sigv4",
        AUTH,
        &["sigv4"],
    )]);
    for module in ["sigv4", "busbar-auth-sigv4"] {
        assert_present(module);
    }
}

#[test]
fn a_module_no_linked_auth_image_answers_stays_a_plugin_reference() {
    publish(vec![
        linked("busbar-auth-sigv4", "busbar-auth-sigv4", AUTH, &["sigv4"]),
        linked("busbar-store-memory", "oidc", STORE, &["corp-sso"]),
    ]);
    for module in [
        "oidc",
        "corp-sso",
        "busbar-auth-oidc",
        "sigv4x",
        "busbar-store-memory",
    ] {
        assert!(
            is_real_auth_plugin_ref(module, NOTHING_IN_PROCESS),
            "auth.chain module '{module}' is answered by no linked auth image: it must stay a plugin reference"
        );
        assert!(
            is_real_identity_provider_plugin_ref(module, NOTHING_IN_PROCESS),
            "identity-providers module '{module}' is answered by no linked auth image: it must stay a plugin reference"
        );
    }
}
