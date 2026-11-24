// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE-PATH step 5, Route (ARCH-PLAN E10): every selector a plane forwards resolves on ONE walk over
//! the seat's registered members. A named member group (a section pool) and one member named on its
//! own (what a plane calls a direct model) are the same kind of walk: the same domain, the
//! same registration lanes, judged by the same grant rule on the name the plane forwarded. No walk
//! comes from a core model catalog.
use super::*;
use crate::governance::GovState;
use crate::plane_driver::{EndPost, PlaneMoney};

struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

fn forwarded(
    routes: &RequestRoutes,
    unit: u64,
    key: Arc<VirtualKey>,
    selector: &str,
) -> Result<RequestMemberSetReceipt, AdmissionError> {
    let (ctx, _lease) = context_with_key(unit, key);
    let walk = RequestWalk::new(&ctx).unwrap();
    allocation(ctx).forward(routes, &walk, Some(selector))
}

fn admitted(receipt: RequestMemberSetReceipt) -> AdmittedRequest {
    let store = futures::executor::block_on(crate::real_store::core());
    let gov =
        Arc::new(futures::executor::block_on(GovState::new_with_core(store, None, None)).unwrap());
    PlaneMoney::new(gov, Arc::new(Posted))
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            crate::plane_driver::money::FeeRefund::CallerStatus,
        )
        .unwrap()
}

/// A member group and a single member both route on the registration walk, as one kind of domain,
/// each priced under its own operator name.
#[test]
fn a_group_and_a_single_member_route_through_one_registration_walk() {
    let routes = section_routes("pool");
    let key = pool_scoped("both", &["q", "m1"]);
    let group = forwarded(&routes, 201, key.clone(), "q").expect("the group routes");
    let member = forwarded(&routes, 202, key, "m1").expect("the single member routes");
    assert_eq!(
        std::mem::discriminant(group.domain()),
        std::mem::discriminant(member.domain()),
        "a group and a member are one kind of walk"
    );
    assert_eq!(group.domain().name(), "q");
    assert_eq!(member.domain().name(), "m1");
    assert_eq!(group.member_set(), format!("seat{PLANE_LANE_SEP}q"));
    assert_eq!(member.member_set(), format!("seat{PLANE_LANE_SEP}m1"));
    let walked = |receipt: &RequestMemberSetReceipt| {
        receipt
            .walk_key()
            .and_then(|walk| receipt.member_grants().get(walk).cloned())
    };
    assert_eq!(walked(&group), Some(lanes(&["m1", "m2"])));
    assert_eq!(
        walked(&member),
        Some(lanes(&["m1"])),
        "a single member walks that member alone"
    );
}

/// The single member is judged on its own name in the seat's declared kind, as a group is on its
/// own: a grant of a group holding it, of another member, or of nothing named is no grant of it.
#[test]
fn a_single_member_walk_needs_the_members_own_grant() {
    let routes = section_routes("pool");
    for (unit, grant) in [(211, &["q"][..]), (212, &["m2"][..]), (213, &["p"][..])] {
        assert_eq!(
            forwarded(&routes, unit, pool_scoped("other", grant), "m1").err(),
            Some(AdmissionError::Scope),
            "{grant:?} is no grant of m1"
        );
    }
    assert_eq!(
        forwarded(&routes, 214, pool_scoped("server", &["m1"]), "m9").err(),
        Some(AdmissionError::Route),
        "a name no walk holds routes nowhere"
    );
    let commands = section_routes("server");
    assert_eq!(
        forwarded(&commands, 215, pool_scoped("pool-kind", &["m1"]), "m1").err(),
        Some(AdmissionError::Scope),
        "a grant of another kind is no grant of the member"
    );
    assert!(forwarded(&commands, 216, server_scoped("server-kind", &["m1"]), "m1").is_ok());
}

/// The current-key re-check applies the same rule to a single-member walk: the key still holding
/// the member keeps it, a key narrowed off it loses it, and no other member is reachable.
#[test]
fn a_narrowed_key_loses_a_single_member_walk_on_the_current_check() {
    let routes = section_routes("pool");
    let (ctx, _lease) = context_with_key(221, pool_scoped("member", &["m1"]));
    let request_walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx)
        .forward(&routes, &request_walk, Some("m1"))
        .unwrap();
    let walk = receipt.walk_key().unwrap().to_owned();
    let admitted = admitted(receipt);
    let m1 = format!("seat{PLANE_LANE_SEP}m1");
    let m2 = format!("seat{PLANE_LANE_SEP}m2");
    assert!(routes.allows_current_pair(&admitted, admitted.key(), &walk, &m1));
    assert!(
        !routes.allows_current_pair(&admitted, admitted.key(), &walk, &m2),
        "a single-member walk reaches no other member"
    );
    assert!(!routes.allows_current_pair(&admitted, &pool_scoped("narrowed", &["q"]), &walk, &m1));
    assert!(admitted.accepts_route(&routes, Some("m1")));
    assert!(
        !admitted.accepts_route(&routes, Some("q")),
        "a later FORWARD may not move the unit to another walk"
    );
}

fn block(text: &str) -> busbar_contract::yaml::Value {
    busbar_contract::yaml::from_str(text).unwrap()
}

fn group_members(groups: &BTreeMap<String, DeclaredGroup>) -> Vec<(&str, Vec<&str>)> {
    groups
        .iter()
        .map(|(name, group)| {
            let members = group
                .member_set
                .members
                .iter()
                .map(String::as_str)
                .collect();
            (name.as_str(), members)
        })
        .collect()
}

/// ONE-PATH step 5 for every plane: core reads a plane's member groups where the PLANE declares they
/// sit (D_GROUP_PATH), never at a key core names. A plane whose root block is itself its groups
/// (`/*`, registrations at `/models/*`) has each group read off the block's top level; the
/// registration map, core's reserved words and the plane's own settings are no group.
#[test]
fn groups_are_read_where_the_plane_declares_them() {
    let root_shaped = block(
        "models:\n  m1: {provider: a}\n  m2: {provider: b}\n\
         q:\n  members: [m1, {name: m2, tier: 1}]\n  on_exhausted: {fallback_set: r}\n\
         r:\n  members: [m2]\n  member_granted: true\n\
         hooks: [h]\n\
         rate_card: {m1: {units: {input: 1}}}\n\
         default_max_tokens: 4096\n\
         reasoning_effort_budgets: {low: 1024}\n",
    );
    let groups = declared_groups(&root_shaped, &["/*"], &["/models/*"]).expect("groups read");
    assert_eq!(
        group_members(&groups),
        [("q", vec!["m1", "m2"]), ("r", vec!["m2"])]
    );
    let q = &groups["q"];
    assert_eq!(q.member_set.fallback.as_deref(), Some("r"));
    assert!(!q.member_set.member_granted);
    assert_eq!(q.tiers, [0, 1], "a member writing no tier is at tier 0");
    assert!(groups["r"].member_set.member_granted);
    assert_eq!(groups["r"].tiers, [0], "no tier written: declared order");
}

/// A plane that declares no group path has no groups: core holds no set key of its own, so a `pools:`
/// word in its block is no group key. A plane that declares `/pools/*` has its groups read there, and
/// only there.
#[test]
fn a_plane_declaring_no_group_path_has_no_groups() {
    let section = block(
        "upstreams:\n  m1: {url: 'https://a.example'}\n\
         pools:\n  q:\n    members: [m1]\n\
         other:\n  members: [m1]\n",
    );
    let undeclared = declared_groups(&section, &[], &["/upstreams/*"]).expect("nothing to read");
    assert_eq!(
        undeclared,
        BTreeMap::new(),
        "a plane declaring no group path has no group"
    );
    let groups = declared_groups(&section, &["/pools/*"], &["/upstreams/*"]).expect("groups read");
    assert_eq!(group_members(&groups), [("q", vec!["m1"])]);
    let declared = declared_groups(&section, &["/other/*"], &["/upstreams/*"]);
    assert_eq!(
        declared.expect("an empty path holds no group"),
        BTreeMap::new(),
        "a declared path holding no member list holds no group"
    );
}

/// What is wrongly written at a group is refused, never skipped: a group whose walk would reach no
/// member it names, or a name two of the plane's group paths both hold.
#[test]
fn a_malformed_group_is_refused_naming_where_it_is() {
    for (text, why) in [
        ("q: {members: m1}\n", "members"),
        ("q: {members: [{weight: 1}]}\n", "names no entry"),
        ("q: {members: [{name: m1, tier: -1}]}\n", "tier"),
    ] {
        let refused = declared_groups(&block(text), &["/*"], &[]).expect_err(text);
        assert!(refused.contains("/q") && refused.contains(why), "{refused}");
    }
    let twice = block("a: {q: {members: [m1]}}\nb: {q: {members: [m2]}}\n");
    let refused = declared_groups(&twice, &["/a/*", "/b/*"], &[]).expect_err("held twice");
    assert!(refused.contains("`q`"), "{refused}");
    assert!(
        declared_groups(&twice, &["/a/x"], &[]).is_err(),
        "no `*`-final pointer"
    );
}

/// Whether a seat routes at all is read off the one walk, not off a model catalog: a seat whose walk
/// holds a registered member routes, one with no walk does not.
#[test]
fn a_seat_routes_when_its_one_walk_holds_a_member() {
    assert!(section_routes("pool").walks_any_member());
    let upstreams = table(&[definition("m1", false)]);
    let registration = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
    let registered = RequestRoutes::new("seat", None, None, Some(registration)).unwrap();
    assert!(registered.walks_any_member());
    assert!(!RequestRoutes::new("seat", None, None, None)
        .unwrap()
        .walks_any_member());
}
