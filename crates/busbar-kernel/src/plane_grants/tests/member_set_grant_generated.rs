// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GENERIC-MEMBERS (SECURITY, red first): the grant of a plane's member sets is the one generated grant
//! field of that plane, `allowed_<root term>`, judged under the kinds it declares, exactly as every other
//! plane grant is. Core names no member set grant of its own: the witness plane (root term `fleet`, member
//! sets `/convoys/*`, members `/trucks/*`, kind `convoy`) is core's member set table in this process, and a
//! key granted `allowed_fleet: [north]` reaches north and not south. A list stated empty stays deny-all, and
//! a binding that states no list stays unscoped.

use busbar_contract::member_set::MemberSetWords;
use busbar_contract::records::{ScopeRef, VirtualKey};

use crate::config::RoleBindingCfg;
use crate::test_hooks::member_sets::{bind, Described};

/// The witness plane: the fallback plane of the process, so its member sets are core's own table.
const FLEET: Described = Described {
    key: "fleet",
    fallback: true,
    root_term: "fleet",
    words: MemberSetWords {
        set: "convoy",
        sets: "convoys",
        member: "truck",
        members: "trucks",
    },
    scope_kinds: &["convoy"],
    member_paths: &["/trucks/*"],
    member_set_paths: &["/convoys/*"],
};

fn binding(json: &str) -> RoleBindingCfg {
    busbar_contract::json::parse_str(json)
        .unwrap_or_else(|e| panic!("the binding parses: {e}: {json}"))
}

fn key(allowed_scopes: Option<Vec<ScopeRef>>) -> VirtualKey {
    VirtualKey {
        id: "vk_fleet".to_owned(),
        enabled: true,
        allowed_scopes,
        ..VirtualKey::default()
    }
}

/// (a) `allowed_fleet: [north]` is admitted on the convoy north of core's table and refused on south.
#[test]
fn a_key_granted_allowed_fleet_north_reaches_north_and_not_south() {
    bind(&[FLEET]);
    let granted = binding(r#"{"allowed_fleet":["north"]}"#);
    assert_eq!(
        granted.kind_grant("convoy"),
        Some(&["north".to_owned()][..]),
        "the grant is read under the plane's generated field"
    );
    let scopes = granted.scope_grant();
    assert_eq!(scopes, Some(vec![ScopeRef::of("convoy", "north")]));
    let key = key(scopes);
    assert!(
        crate::governance::set_allowed(&key, "north"),
        "core's member set table is the fallback plane's: its kind judges the grant"
    );
    assert!(!crate::governance::set_allowed(&key, "south"));
    assert_eq!(crate::endpoints::core_table_kind(), "convoy");
}

/// (c) A list stated empty stays scoped and reaches nothing; a binding stating no list stays unscoped, and
/// an unscoped key reaches nothing either (deny by default).
#[test]
fn an_empty_fleet_grant_is_deny_all_and_an_absent_one_stays_unscoped() {
    bind(&[FLEET]);
    let empty = binding(r#"{"allowed_fleet":[]}"#);
    assert_eq!(empty.kind_grant("convoy"), Some(&[][..]));
    assert_eq!(empty.scope_grant(), Some(Vec::new()), "`[]` stays scoped");
    let empty = key(empty.scope_grant());
    assert!(!crate::governance::set_allowed(&empty, "north"));
    assert!(!crate::governance::set_allowed(&empty, "*"));

    let absent = binding("{}");
    assert_eq!(absent.kind_grant("convoy"), None);
    assert_eq!(absent.scope_grant(), None, "no list stays unscoped");
    assert!(!crate::governance::set_allowed(&key(None), "north"));

    let every = key(binding(r#"{"allowed_fleet":["*"]}"#).scope_grant());
    assert!(crate::governance::set_allowed(&every, "north"));
    assert!(crate::governance::set_allowed(&every, "south"));
}

/// (b) With no plane declaring kind `pool`, `allowed_pools` names no loaded plane's grant: it grants no kind,
/// and nothing reads it as a grant of every member set.
#[test]
fn allowed_pools_names_nothing_when_no_plane_declares_it() {
    bind(&[FLEET]);
    assert_eq!(
        crate::plane_grants::grant::grant_kinds("allowed_pools"),
        None
    );
    assert_eq!(crate::plane_grants::grant::grant_field("pool"), None);
    assert!(!crate::governance::plane_declares_kind("pool"));
    assert_eq!(
        crate::plane_grants::grant::grant_field("convoy").as_deref(),
        Some("allowed_fleet")
    );
}

/// A process with no plane published names no member set kind: core's table grants nothing.
#[test]
fn with_no_plane_published_core_table_grants_nothing() {
    assert_eq!(crate::endpoints::core_table_kind(), "");
    let every = key(Some(vec![ScopeRef::of("pool", "*")]));
    assert!(!crate::governance::set_allowed(&every, "north"));
    assert_eq!(
        crate::plane_grants::grant::grant_kinds("allowed_pools"),
        None
    );
}
