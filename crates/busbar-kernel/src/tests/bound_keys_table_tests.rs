// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The role-binding key table itself ([`super::BoundKeys`]): its bound and its lookup.
//!
//! - The bound (condition 5): a generation remembers at most [`CAPACITY`] principals. Past that,
//!   a principal's key is synthesized per request, as before the table existed: never refused,
//!   never another principal's entry, and the table never grows past the bound, however the
//!   principals' hashes fall.
//! - The lookup (condition 6): the hash only picks the bucket. Principals whose hashes collide are
//!   told apart by a full compare of module, id and every role in order, so none is ever served
//!   another's key.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::records::VirtualKey;

use super::{BoundKeys, CAPACITY};
use crate::config::RoleBindingCfg;

/// The root term these tests' grants are named under (`allowed_bkcap`). No other test declares it.
const TERM: &str = "bkcap";
const KIND: &str = "bkcap_a";
const PROVIDER: &str = "provider-cap";
const OTHER_PROVIDER: &str = "provider-cap-other";

fn binding(group: &str, name: &str) -> RoleBindingCfg {
    RoleBindingCfg {
        group: Some(group.into()),
        admin_scope: None,
        verbs: None,
        plane_grants: BTreeMap::from([(format!("allowed_{TERM}"), vec![String::from(name)])]),
        caller_credential_sets: Vec::new(),
    }
}

fn bindings() -> crate::config::RoleBindings {
    crate::plane_grants::grant::declare_root_term(TERM, [KIND]);
    BTreeMap::from([
        (
            PROVIDER.into(),
            BTreeMap::from([
                ("reader".into(), binding("readers", "chat")),
                ("writer".into(), binding("writers", "embed")),
            ]),
        ),
        (
            OTHER_PROVIDER.into(),
            BTreeMap::from([("reader".into(), binding("other-readers", "chat"))]),
        ),
    ])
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

/// The hashes of the principals the table holds now, entry by entry, each shard checked sorted and
/// holding only its own hashes.
fn held(keys: &BoundKeys) -> Vec<u64> {
    let mut hashes = Vec::new();
    for (at, shard) in keys.shards.iter().enumerate() {
        let shard = shard.load_full();
        let shard = shard.as_deref().map_or(&[][..], Vec::as_slice);
        assert!(
            shard.windows(2).all(|pair| pair[0].hash <= pair[1].hash),
            "shard {at} is not sorted by hash"
        );
        for bound in shard {
            assert!(
                std::ptr::eq(keys.shard(bound.hash), &keys.shards[at]),
                "an entry in another hash's shard"
            );
            hashes.push(bound.hash);
        }
    }
    hashes
}

/// The principals the table holds now, counted entry by entry (and the table's own count agrees).
fn entries(keys: &BoundKeys) -> usize {
    let counted = held(keys).len();
    assert_eq!(
        keys.entries.load(std::sync::atomic::Ordering::Acquire),
        counted,
        "the table miscounts its principals"
    );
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

/// Condition 6: principals forced into ONE bucket (the same hash), chosen to defeat any partial
/// compare: the same id under other roles, the same roles in another order, a role list that is a
/// prefix of another, another module, a near-prefix id, and a principal the bindings grant
/// nothing. Each is served its own key (or its own refusal), on first sight and on every hit after.
#[test]
fn principals_whose_hashes_collide_are_told_apart_by_a_full_compare() {
    const HASH: u64 = 7;
    let bindings = bindings();
    let keys = BoundKeys::default();
    let principals: [(&str, &str, &[&str]); 8] = [
        (PROVIDER, "alice", &["reader"]),
        (PROVIDER, "alice", &["reader", "writer"]),
        (PROVIDER, "alice", &["writer", "reader"]),
        (PROVIDER, "alice", &["writer"]),
        (PROVIDER, "bob", &["reader"]),
        (OTHER_PROVIDER, "alice", &["reader"]),
        (PROVIDER, "alic", &["reader"]),
        (PROVIDER, "alice", &[]),
    ];
    let lookup = |module: &str, id: &str, roles: &[&str]| {
        keys.get_hashed(HASH, module, id, &|| roles.iter().copied(), &bindings)
    };
    let first: Vec<_> = principals
        .iter()
        .map(|&(module, id, roles)| lookup(module, id, roles))
        .collect();
    assert!(
        held(&keys).iter().all(|&hash| hash == HASH),
        "every principal shares one hash"
    );
    assert_eq!(entries(&keys), principals.len(), "one entry per principal");
    for _ in 0..2 {
        for (&(module, id, roles), first) in principals.iter().zip(&first) {
            let served = lookup(module, id, roles);
            let direct = synthesized(&bindings, module, id, roles);
            assert!(
                served.as_deref() == direct.as_deref(),
                "{module}/{id}/{roles:?}: served another principal's key"
            );
            match (&served, first) {
                (Some(served), Some(first)) => assert!(
                    Arc::ptr_eq(served, first),
                    "{module}/{id}/{roles:?}: a hit serves the principal's own entry"
                ),
                (None, None) => {}
                _ => panic!("{module}/{id}/{roles:?}: a hit changed the outcome"),
            }
        }
    }
    // The outcomes really differ, so a shared entry could not have passed the checks above.
    let groups: Vec<_> = first
        .iter()
        .map(|key| key.as_ref().map(|key| (key.id.clone(), key.group.clone())))
        .collect();
    let held = |id: &str, group: &str| Some((String::from(id), Some(String::from(group))));
    assert_eq!(groups[0], held("alice", "readers"));
    assert_eq!(groups[3], held("alice", "writers"));
    assert_eq!(groups[4], held("bob", "readers"));
    assert_eq!(groups[5], held("alice", "other-readers"));
    assert_eq!(groups[6], held("alic", "readers"));
    assert_eq!(groups[7], None, "a roleless principal earns nothing here");
    assert_ne!(
        first[1].as_ref().unwrap().generation_hash,
        first[2].as_ref().unwrap().generation_hash,
        "the same roles in another order are another principal"
    );
}

/// First sightings that race on one shard: every thread binds the same principals (all in one
/// shard, half of them sharing one hash), so the compare-and-swap publications conflict. None is
/// lost, none is held twice, the count agrees, and every principal is served its own key.
#[test]
fn racing_first_sightings_lose_no_insert_and_double_none() {
    let bindings = bindings();
    let keys = BoundKeys::default();
    let epoch = crate::plane_grants::grant::described_epoch();
    let principals: Vec<(u64, String)> = (0..64u64)
        .map(|n| {
            let hash = if n.is_multiple_of(2) {
                0
            } else {
                n * super::SHARDS as u64
            };
            (hash, format!("r{n}"))
        })
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for (hash, id) in &principals {
                    let key = keys
                        .bind(
                            *hash,
                            epoch,
                            PROVIDER,
                            id,
                            ["reader"].into_iter(),
                            &bindings,
                        )
                        .expect("bound");
                    assert_own(&key, &bindings, id, &["reader"]);
                }
            });
        }
    });
    assert_eq!(
        entries(&keys),
        principals.len(),
        "an insert was lost or doubled"
    );
    for (hash, id) in &principals {
        let served = keys
            .get_hashed(*hash, PROVIDER, id, &|| ["reader"].into_iter(), &bindings)
            .expect("held");
        assert_own(&served, &bindings, id, &["reader"]);
    }
    assert_eq!(entries(&keys), principals.len(), "a hit inserted");
}

/// The table is 64 published shards: a principal sits in the shard its hash picks (`hash % 64`), and enough
/// principals reach every one of the 64 and no other.
#[test]
fn the_table_publishes_exactly_64_shards_and_each_principal_sits_in_its_hashs_shard() {
    assert_eq!(super::SHARDS, 64);
    let bindings = bindings();
    let keys = BoundKeys::default();
    assert_eq!(keys.shards.len(), 64);
    for n in 0..2048 {
        let id = format!("p{n}");
        get(&keys, &bindings, PROVIDER, &id, &["reader"]).expect("a principal is admitted");
    }
    assert_eq!(entries(&keys), 2048);
    let mut populated = 0;
    for (at, shard) in keys.shards.iter().enumerate() {
        let shard = shard.load_full();
        let shard = shard.as_deref().map_or(&[][..], Vec::as_slice);
        populated += usize::from(!shard.is_empty());
        for bound in shard {
            assert_eq!(
                (bound.hash as usize) % 64,
                at,
                "an entry outside its hash's shard"
            );
        }
    }
    assert_eq!(populated, 64, "2,048 principals reach all 64 shards");
}
