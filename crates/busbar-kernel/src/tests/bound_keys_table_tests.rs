// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The role-binding key table itself ([`super::BoundKeys`]): its bound and its lookup.
//!
//! - The bound (condition 5): a generation remembers at most [`CAPACITY`] principals. Past that,
//!   a principal's key is synthesized per request, as before the table existed: never refused,
//!   never another principal's entry, and the table never grows past the bound, however the
//!   principals' hashes fall.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use busbar_contract::records::VirtualKey;

use super::{BoundKeys, CAPACITY};
use crate::config::RoleBindingCfg;

/// The root term these tests' grants are named under (`allowed_bkcap`). No other test declares it.
const TERM: &str = "bkcap";
const KIND: &str = "bkcap_a";
const PROVIDER: &str = "provider-cap";

fn binding(group: &str, name: &str) -> RoleBindingCfg {
    RoleBindingCfg {
        group: Some(group.into()),
        admin_scope: None,
        verbs: None,
        plane_grants: BTreeMap::from([(format!("allowed_{TERM}"), vec![String::from(name)])]),
    }
}

fn bindings() -> crate::config::RoleBindings {
    crate::plane_grants::grant::declare_root_term(TERM, [KIND]);
    BTreeMap::from([(
        PROVIDER.into(),
        BTreeMap::from([
            ("reader".into(), binding("readers", "chat")),
            ("writer".into(), binding("writers", "embed")),
        ]),
    )])
}

/// What `synthesize_bound_key` writes for the principal, the table's reference.
fn synthesized(
    bindings: &crate::config::RoleBindings,
    module: &str,
    id: &str,
    roles: &[&str],
) -> Option<Arc<VirtualKey>> {
    let principal = crate::auth::Principal {
        id: id.into(),
        name: None,
        roles: roles.iter().map(|role| String::from(*role)).collect(),
        ttl_secs: None,
    };
    crate::governance::synthesize_bound_key(module, &principal, bindings)
}

fn get(
    keys: &BoundKeys,
    bindings: &crate::config::RoleBindings,
    module: &str,
    id: &str,
    roles: &[&str],
) -> Option<Arc<VirtualKey>> {
    keys.get(module, id, &|| roles.iter().copied(), bindings)
}

/// The principals the table holds now, counted entry by entry (and the table's own count agrees).
fn entries(keys: &BoundKeys) -> usize {
    let table = keys.table.read().unwrap_or_else(PoisonError::into_inner);
    let counted: usize = table.buckets.values().map(Vec::len).sum();
    assert_eq!(table.entries, counted, "the table miscounts its principals");
    counted
}

/// The key is the principal's own: its id, its marker, byte for byte what synthesis writes.
fn assert_own(key: &VirtualKey, bindings: &crate::config::RoleBindings, id: &str, roles: &[&str]) {
    assert_eq!(key.id, id, "another principal's key");
    let marker = format!(r#""id":"{id}""#);
    assert!(
        key.generation_hash.contains(&marker),
        "{id}: the bound marker names another principal: {}",
        key.generation_hash
    );
    let direct = synthesized(bindings, PROVIDER, id, roles).expect("the binding grants the role");
    assert!(*key == *direct, "{id}: not the key synthesis writes");
}

/// Condition 5: 4,097 principals, one past the bound, each admitted under its own key; the
/// 4,097th, asked again, is still its own key (synthesized per request), and the table holds no
/// more than the bound.
#[test]
fn the_4097th_principal_gets_its_own_key_and_the_table_stays_bounded() {
    assert_eq!(CAPACITY, 4096, "the bound the design states");
    let bindings = bindings();
    let keys = BoundKeys::default();
    let principals = CAPACITY + 1;
    for n in 0..principals {
        let id = format!("p{n}");
        let key = get(&keys, &bindings, PROVIDER, &id, &["reader"]).unwrap_or_else(|| {
            panic!("principal {n} refused: past the bound a key is synthesized, never refused")
        });
        assert_own(&key, &bindings, &id, &["reader"]);
    }
    assert!(
        entries(&keys) <= CAPACITY,
        "the table grew past its bound: {} entries",
        entries(&keys)
    );
    let last = format!("p{CAPACITY}");
    for _ in 0..3 {
        let key = get(&keys, &bindings, PROVIDER, &last, &["reader"])
            .expect("the 4,097th principal, asked again, is admitted");
        assert_own(&key, &bindings, &last, &["reader"]);
    }
    // Every principal, remembered or not, still gets its own key, under each of its roles.
    for n in 0..principals {
        let id = format!("p{n}");
        let key = get(&keys, &bindings, PROVIDER, &id, &["reader"]).expect("admitted again");
        assert_own(&key, &bindings, &id, &["reader"]);
    }
    let writer = get(&keys, &bindings, PROVIDER, &last, &["writer"]).expect("admitted as writer");
    assert_own(&writer, &bindings, &last, &["writer"]);
    assert_eq!(writer.group.as_deref(), Some("writers"));
    assert!(entries(&keys) <= CAPACITY);
}

/// Condition 5: a full table never grows, even for a principal whose hash lands in a bucket
/// already held (a bucket holds every principal sharing a hash).
#[test]
fn a_full_table_never_grows_through_an_occupied_bucket() {
    let bindings = bindings();
    let keys = BoundKeys::default();
    let epoch = crate::plane_grants::grant::described_epoch();
    for n in 0..CAPACITY {
        let id = format!("p{n}");
        let key = keys
            .bind(
                n as u64,
                epoch,
                PROVIDER,
                &id,
                ["reader"].into_iter(),
                &bindings,
            )
            .expect("bound");
        assert_own(&key, &bindings, &id, &["reader"]);
    }
    assert_eq!(entries(&keys), CAPACITY);
    for extra in 0..8 {
        let id = format!("q{extra}");
        let key = keys
            .bind(0, epoch, PROVIDER, &id, ["reader"].into_iter(), &bindings)
            .expect("past the bound a key is synthesized, never refused");
        assert_own(&key, &bindings, &id, &["reader"]);
        assert_eq!(
            entries(&keys),
            CAPACITY,
            "a full table grew through an occupied bucket"
        );
    }
}
