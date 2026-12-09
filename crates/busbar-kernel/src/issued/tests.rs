// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[tokio::test]
async fn issued_lookup_requires_exact_instance_kind_grant_and_current_live_credential() {
    use busbar_contract::{redacted::Secret, services::CredentialRead};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    struct Source {
        live: AtomicBool,
        reads: AtomicUsize,
    }
    impl CredentialRead for Source {
        fn installed(&self) -> bool {
            true
        }
        fn read(&self, kind: &str, id: &str) -> (Secret<String>, bool) {
            self.reads.fetch_add(1, Ordering::SeqCst);
            (
                Secret::new("credential-canary".into()),
                kind == "sigv4" && id == "known" && self.live.load(Ordering::SeqCst),
            )
        }
    }
    let source = Arc::new(Source {
        live: AtomicBool::new(true),
        reads: AtomicUsize::new(0),
    });
    let issued = CredentialIssued::new(
        source.clone(),
        BTreeMap::from([(
            41,
            std::collections::BTreeSet::from([Box::<str>::from("sigv4")]),
        )]),
    );
    assert_eq!(
        &*issued.lookup(41, "sigv4", "known").await,
        b"credential-canary"
    );
    assert!(issued.lookup(42, "sigv4", "known").await.is_empty());
    assert!(issued.lookup(41, "other", "known").await.is_empty());
    assert!(issued.lookup(41, "sigv4", "unknown").await.is_empty());
    source.live.store(false, Ordering::SeqCst);
    assert!(
        issued.lookup(41, "sigv4", "known").await.is_empty(),
        "revocation is immediate, never cached"
    );
    assert_eq!(
        source.reads.load(Ordering::SeqCst),
        5,
        "unknown and ungranted use the same reader path"
    );
}

fn example_shape() -> IssuedShape {
    IssuedShape {
        id_prefix: "AKIA".into(),
        id_len: 20,
        id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
        secret_len: 40,
        secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".into(),
    }
}

/// Guards the issuing lookup: the declared kind's shape is minted, an undeclared kind refuses with core text.
#[test]
fn a_declared_kind_answers_its_shape_and_an_undeclared_one_refuses_with_core_text() {
    let shapes = IssuedShapes::new(vec![("sigv4", example_shape())]);
    assert_eq!(shapes.get("sigv4"), Some(&example_shape()));
    assert_eq!(shapes.for_issuing("sigv4"), Ok(&example_shape()));
    assert_eq!(
        IssuedShapes::new(Vec::new()).for_issuing("sigv4"),
        Err("no admitted auth plugin uses issued credentials of kind `sigv4`".to_owned())
    );
}

/// Guards the carrier order and the bearer reading of `authorization` (C-KEY-CARRIERS' core arm),
/// over the carriers a migrated 1.5.5 deployment configures on its `keys` instance.
#[test]
fn a_key_is_read_from_the_first_carrier_in_order() {
    let carriers =
        KeyCarriers::configured(&["authorization", "x-api-key", "x-goog-api-key"]).unwrap();
    let only =
        |name: &'static str, value: &'static str| move |h: &str| (h == name).then_some(value);
    assert_eq!(
        carriers.carried_key(only("authorization", "Bearer k")),
        Some((0, "k"))
    );
    assert_eq!(
        carriers.carried_key(only("authorization", "bearer  k ")),
        Some((0, "k"))
    );
    assert_eq!(carriers.carried_key(only("x-api-key", "k")), Some((1, "k")));
    assert_eq!(
        carriers.carried_key(only("x-goog-api-key", "k")),
        Some((2, "k"))
    );
    assert_eq!(carriers.carried_key(only("authorization", "Basic k")), None);
    assert_eq!(carriers.carried_key(only("x-api-key", "")), None);
    assert_eq!(carriers.carried_key(only("x-other", "k")), None);
    let both = |h: &str| match h {
        "authorization" => Some("Basic zz"),
        "x-api-key" => Some("k"),
        _ => None,
    };
    assert_eq!(carriers.carried_key(both), Some((1, "k")));
}

/// With no `carriers` setting the `keys` reader reads `authorization: Bearer` and nothing else:
/// core keeps no list of client header names.
#[test]
fn the_default_key_carrier_is_authorization_alone() {
    let carriers = KeyCarriers::default();
    assert_eq!(carriers.names().collect::<Vec<_>>(), ["authorization"]);
    let only =
        |name: &'static str, value: &'static str| move |h: &str| (h == name).then_some(value);
    assert_eq!(
        carriers.carried_key(only("authorization", "Bearer k")),
        Some((0, "k"))
    );
    assert_eq!(carriers.carried_key(only("x-api-key", "k")), None);
    assert!(carriers.reads("Authorization"));
    assert!(!carriers.reads("x-api-key"));
}

/// An operator's carrier list is refused when it is empty, too long, names a field twice or names
/// something that is not a lowercase field name.
#[test]
fn a_configured_carrier_list_is_judged_whole() {
    assert!(KeyCarriers::configured::<&str>(&[]).is_err());
    assert!(KeyCarriers::configured(&["authorization", "authorization"]).is_err());
    assert!(KeyCarriers::configured(&["Authorization"]).is_err());
    assert!(KeyCarriers::configured(&["x api key"]).is_err());
    assert!(KeyCarriers::configured(&[""]).is_err());
    let long = "a".repeat(129);
    assert!(KeyCarriers::configured(&[long.as_str()]).is_err());
    let many: Vec<String> = (0..=MAX_KEY_CARRIERS).map(|i| format!("k{i}")).collect();
    assert!(KeyCarriers::configured(&many).is_err());
    assert!(KeyCarriers::configured(&many[..MAX_KEY_CARRIERS]).is_ok());
    assert_eq!(
        KeyCarriers::configured(&["x-key", "authorization"])
            .unwrap()
            .names()
            .collect::<Vec<_>>(),
        ["x-key", "authorization"]
    );
}

#[test]
fn max_carrier_field_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_CARRIER_FIELD, 128);
    let at_limit = "a".repeat(128);
    assert!(
        KeyCarriers::configured(&[at_limit.as_str()]).is_ok(),
        "a 128-byte carrier name is admitted"
    );
    let over = "a".repeat(129);
    let refused = KeyCarriers::configured(&[over.as_str()]).unwrap_err();
    assert!(
        refused.contains("1 to 128 bytes"),
        "a 129-byte carrier name is refused with the published bound: {refused}"
    );
}

// ---- PD-LIM2TA: MAX_CARRIER_FIELD at and over its boundary, against the real constant ----------

#[test]
fn lim_max_carrier_field_at_limit_accepted() {
    let at_limit = "a".repeat(MAX_CARRIER_FIELD);
    let carriers = KeyCarriers::configured(&[at_limit.as_str()])
        .expect("a carrier name of MAX_CARRIER_FIELD bytes is admitted");
    assert_eq!(carriers.names().collect::<Vec<_>>(), [at_limit.as_str()]);
}

#[test]
fn lim_max_carrier_field_over_limit_refused() {
    let over = "a".repeat(MAX_CARRIER_FIELD + 1);
    let refused = KeyCarriers::configured(&[over.as_str()])
        .expect_err("a carrier name one byte over MAX_CARRIER_FIELD is refused");
    assert!(
        refused.contains(&format!("1 to {MAX_CARRIER_FIELD} bytes")),
        "the refusal states the bound: {refused}"
    );
}
