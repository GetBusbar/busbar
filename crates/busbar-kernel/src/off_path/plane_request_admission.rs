// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::request_admission`'s off-path code: a seat's route lanes, built once per
//! generation as root composes the seat's routes (`busbar::root::plane_seats`,
//! [`RequestRoutes::new`] and [`RequestRoutes::with_section_member_sets`]), and the one reader of a
//! plane's member groups, run at config load and validation. None of it runs per request: the
//! request path only reads the lanes these built.
//!
//! [`RequestRoutes::new`]: crate::plane_driver::request_admission::RequestRoutes::new
//! [`RequestRoutes::with_section_member_sets`]: crate::plane_driver::request_admission::RequestRoutes::with_section_member_sets

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::kept::Text;
use busbar_contract::member_set::{
    MEMBER_NAME_KEY as NAME_KEY, MEMBER_TIER_KEY as TIER_KEY, SET_MEMBERS_KEY as MEMBERS_KEY,
    SET_MEMBER_GRANTED_KEY as GRANTED_KEY,
};
use busbar_contract::section::RESERVED_POOLS_KEY as RESERVED_SETS_KEY;

use crate::governance::PLANE_LANE_SEP;
use crate::plane_driver::port_egress::SeatMemberSet;
use crate::plane_driver::provider_catalog::CatalogPlan;
use crate::plane_driver::request_admission::{
    catalog_name, AdmissionError, DeclaredGroup, ListedName, RequestRoutes, SectionMemberSet,
    WalkLanes,
};

/// A seat's route lanes ([`route_lanes`]): the catalog's walks, the registration walk, each
/// registered member's own one-lane walk, and each registered member's index by its name.
pub(crate) struct RouteLanes {
    pub(crate) catalog_lanes: Vec<WalkLanes>,
    pub(crate) registration_lanes: Option<WalkLanes>,
    pub(crate) member_lanes: Vec<Arc<[Text]>>,
    pub(crate) member_at: BTreeMap<Text, usize>,
}

/// The name of the member set a seat registers its members in (its own set).
fn own_set(seat: &SeatMemberSet) -> &str {
    &seat.member_set
}

/// Whether the seat holds its own set among its member sets.
fn holds_own_set(seat: &SeatMemberSet) -> bool {
    seat.member_sets.contains_key(own_set(seat))
}

/// A configured name as shared text: made once, as the routes are built.
fn shared(name: &str) -> Text {
    Text::from(Arc::<str>::from(name))
}

/// `members` of `instance` by their qualified names, in order: made once, as the routes are built.
fn lanes_of<'m>(instance: &str, members: impl Iterator<Item = &'m str>) -> Arc<[Text]> {
    members
        .map(|member| shared(&format!("{instance}{PLANE_LANE_SEP}{member}")))
        .collect()
}

/// THE SEAT'S ROUTE LANES, checked and made once per generation for `RequestRoutes::new`: the
/// catalog's walks in `catalog.member_sets()` order, the registration walk, and each registered
/// member's own one-lane walk, each with its members' qualified names. An empty or control-bearing
/// instance, a catalog or registration of another instance, a registration member set its own member sets do
/// not hold, or a registration member set the catalog also selects refuses.
pub(crate) fn route_lanes(
    instance: &str,
    catalog: Option<&CatalogPlan>,
    registration: Option<&SeatMemberSet>,
) -> Result<RouteLanes, AdmissionError> {
    if instance.is_empty()
        || instance.chars().any(char::is_control)
        || catalog.is_some_and(|p| p.instance != instance)
        || registration.is_some_and(|r| own_set(r) != instance || !holds_own_set(r))
    {
        return Err(AdmissionError::Route);
    }
    if let (Some(catalog), Some(registration)) = (catalog, registration) {
        if catalog.select(own_set(registration)).is_some() {
            return Err(AdmissionError::Route);
        }
    }
    let catalog_lanes = catalog.map_or_else(Vec::new, |plan| {
        plan.member_sets()
            .iter()
            .map(|(walk, set)| {
                let members = set.config.members.iter().map(|member| member.name());
                (shared(walk), lanes_of(instance, members))
            })
            .collect()
    });
    let registration_lanes = registration.map(|seat| {
        let members = seat.members.iter().map(|member| &*member.upstream);
        (shared(own_set(seat)), lanes_of(instance, members))
    });
    let member_lanes = registration_lanes
        .as_ref()
        .map_or_else(Vec::new, |(_, lanes)| {
            lanes.iter().map(|lane| Arc::from([lane.clone()])).collect()
        });
    // The first member holding a name is the one a selector naming it walks.
    let mut member_at = BTreeMap::new();
    for (at, member) in registration
        .iter()
        .flat_map(|seat| seat.members.iter())
        .enumerate()
    {
        member_at.entry(shared(&member.upstream)).or_insert(at);
    }
    Ok(RouteLanes {
        catalog_lanes,
        registration_lanes,
        member_lanes,
        member_at,
    })
}

/// THE SEAT'S NAME INDEX, made with its lanes ([`RequestRoutes::new`] and
/// [`RequestRoutes::with_section_member_sets`]), so the request path reads answers and never sweeps the
/// routes: every operator name a member listing can show, sorted and once each, with the judgement
/// each is listed by (a catalog walk, the registration walk and a registered member by the key's
/// scope, a member group by its members' grants), and whether any walk holds a member.
pub(crate) fn index_names(routes: &mut RequestRoutes) {
    let mut names: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    if let Some(catalog) = routes.catalog.as_deref() {
        for set in catalog.member_sets().values() {
            names.entry(catalog_name(&set.kind)).or_default().0 = true;
        }
    }
    if let Some(registration) = routes.registration.as_deref() {
        names.entry(own_set(registration)).or_default().0 = true;
        for member in &registration.members {
            names.entry(&*member.upstream).or_default().0 = true;
        }
    }
    for name in routes.section_member_sets.keys() {
        names.entry(name.as_str()).or_default().1 = true;
    }
    let listed: Vec<ListedName> = names
        .into_iter()
        .map(|(name, (scoped, group))| ListedName {
            name: shared(name),
            scoped,
            group,
        })
        .collect();
    let held = |(_, lanes): &WalkLanes| !lanes.is_empty();
    let walks_member = routes.catalog_lanes.iter().any(held)
        || routes.registration_lanes.iter().any(held)
        || routes.section_lanes.iter().any(held);
    routes.listed = listed;
    routes.walks_member = walks_member;
}

impl RequestRoutes {
    /// Root lends the seat's section member sets before publishing its routes, once per generation. A
    /// name that aliases the registration member set or a catalog selector, an empty member set, a member that
    /// is not one of the seat's walked registrations, or a fallback outside the section refuses
    /// ([`section_lanes`]).
    pub fn with_section_member_sets(
        mut self,
        sets: BTreeMap<String, SectionMemberSet>,
    ) -> Result<Self, AdmissionError> {
        let section_lanes = section_lanes(
            &self.instance,
            self.registration.as_deref(),
            self.catalog.as_deref(),
            &sets,
        )?;
        // A consuming builder cannot preserve a seal that was previously minted from this object.
        self.identity = Arc::new(());
        self.section_lanes = section_lanes;
        self.section_member_sets = sets;
        index_names(&mut self);
        Ok(self)
    }
}

/// THE SEAT'S SECTION MEMBER SET LANES, checked and made once per generation for
/// [`RequestRoutes::with_section_member_sets`], member set for member set in `sets` order. A name that aliases the
/// instance, the registration member set or a catalog selector, an empty member set, a member that is not one
/// of the seat's walked registrations, or a fallback outside the section refuses.
fn section_lanes(
    instance: &str,
    registration: Option<&SeatMemberSet>,
    catalog: Option<&CatalogPlan>,
    sets: &BTreeMap<String, SectionMemberSet>,
) -> Result<Vec<WalkLanes>, AdmissionError> {
    for (name, set) in sets {
        if name.is_empty()
            || name.chars().any(char::is_control)
            || *name == instance
            || registration.is_some_and(|registration| own_set(registration) == *name)
            || catalog.is_some_and(|catalog| catalog.select(name).is_some())
            || set.members.is_empty()
            || set.members.iter().any(|member| {
                !registration.is_some_and(|registration| {
                    registration
                        .members
                        .iter()
                        .any(|walked| &*walked.upstream == member)
                })
            })
            || set
                .fallback
                .as_ref()
                .is_some_and(|fallback| fallback == name || !sets.contains_key(fallback))
        {
            return Err(AdmissionError::Route);
        }
    }
    Ok(sets
        .iter()
        .map(|(name, set)| {
            let members = set.members.iter().map(String::as_str);
            (shared(name), lanes_of(instance, members))
        })
        .collect())
}

/// A group's `on_exhausted:` setting and, inside it, the group it falls back to: core's group
/// settings (`docs/configuration.md` "Reserved settings Busbar owns").
const ON_EXHAUSTED_KEY: &str = "on_exhausted";
const FALLBACK_KEY: &str = "fallback_set";

/// THE ONE READER of a plane's member groups (ONE-PATH step 5, every plane alike; D_GROUP_PATH).
/// `block` is the plane's whole root block, `group_paths` its D_GROUP_PATH pointers and
/// `upstream_paths` its D_UPSTREAM_PATH pointers (RFC 6901, each ending in its only `*`). A plane
/// that declares no group path keeps its groups under the block's reserved member-set word
/// ([`RESERVED_SETS_KEY`]).
///
/// At each path, an entry that writes `members` is a group; any other entry is the plane's own
/// setting, as is the key leading to the plane's registrations and, at the block's top level, each
/// of core's reserved words. Core holds no key the plane chose: the plane said where its groups sit.
///
/// # Errors
/// A pointer that is not `*`-final, a name two group paths both hold, a `members` that is no list,
/// a member naming no entry, or a tier that is neither a word (a label) nor a `u32` (a rung): each refused naming where it is written
/// (skipping it would load a group whose walk reaches less than the operator wrote).
pub fn declared_groups(
    block: &busbar_contract::yaml::Value,
    group_paths: &[&str],
    upstream_paths: &[&str],
) -> Result<BTreeMap<String, DeclaredGroup>, String> {
    declared_groups_in(block, group_paths, upstream_paths, None)
}

/// [`declared_groups`] for a plane that states its own word for one member (`noun.member`): a
/// member mapping may name its entry by that word, beside `name`.
///
/// # Errors
/// As [`declared_groups`].
pub fn declared_groups_in(
    block: &busbar_contract::yaml::Value,
    group_paths: &[&str],
    upstream_paths: &[&str],
    member_noun: Option<&str>,
) -> Result<BTreeMap<String, DeclaredGroup>, String> {
    let mut groups = BTreeMap::new();
    for (name, at, entry) in group_entries(block, group_paths, upstream_paths)? {
        let group = declared_group(entry, member_noun).map_err(|why| format!("{at}: {why}"))?;
        groups.insert(name, group);
    }
    Ok(groups)
}

/// THE ONE LOCATOR of a plane's member groups: every group entry at the plane's D_GROUP_PATH
/// pointers (the block's reserved member-set word, [`RESERVED_SETS_KEY`], when it states none),
/// as `(name, where, entry)`, in written order. [`declared_groups`] reads each with the section
/// walk's reader; a plane whose members the provider catalog resolves has each read with core's
/// group grammar (ROOT-TERM-CUT G4). Which entries are groups is decided here once for both.
///
/// # Errors
/// A pointer that is not `*`-final, or a name two group paths both hold.
pub fn group_entries<'b>(
    block: &'b busbar_contract::yaml::Value,
    group_paths: &[&str],
    upstream_paths: &[&str],
) -> Result<Vec<(String, String, &'b busbar_contract::yaml::Value)>, String> {
    use busbar_contract::section::{
        PLANE_INSECURE_TRANSPORT_KEY, PLANE_ROUTES_KEY, RESERVED_SECTION_KEYS,
    };
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    // The words core holds at a block's top level: its section words and the ones it lifts off the
    // block. A group's own settings (`breaker`, `tier`, `work`, ...) are words inside a group, so a
    // group may take one as its name, as a 1.5.5 member set could.
    let core_word = |name: &str| {
        RESERVED_SECTION_KEYS.contains(&name)
            || crate::config::prepass::PLANE_RATE_CARD_KEYS.contains(&name)
            || [PLANE_ROUTES_KEY, PLANE_INSECURE_TRANSPORT_KEY].contains(&name)
    };
    let parents = if group_paths.is_empty() {
        vec![vec![RESERVED_SETS_KEY.to_owned()]]
    } else {
        group_paths
            .iter()
            .map(|pointer| {
                pointer_parent(pointer).ok_or_else(|| {
                    format!("group path `{pointer}` is no RFC 6901 pointer ending in its only `*`")
                })
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let registrations: Vec<Vec<String>> = upstream_paths
        .iter()
        .filter_map(|pointer| pointer_parent(pointer))
        .collect();
    let mut groups: Vec<(String, String, &'b Value)> = Vec::new();
    for parent in &parents {
        let Some(entries) = parent
            .iter()
            .try_fold(block, |node, token| {
                node.as_mapping()?.get_key(token.as_str())
            })
            .and_then(Value::as_mapping)
        else {
            continue;
        };
        // The key below this path that leads to the plane's registrations is no group.
        let leads_to_registrations = |name: &str| {
            registrations.iter().any(|registration| {
                registration.len() > parent.len()
                    && registration.starts_with(parent)
                    && registration[parent.len()] == name
            })
        };
        for (name, entry) in entries {
            let Some(name) = name.as_str() else {
                continue;
            };
            if (parent.is_empty() && core_word(name))
                || leads_to_registrations(name)
                || entry.get(MEMBERS_KEY).is_none()
            {
                continue;
            }
            let at = format!("{}/{}", pointer_text(parent), escaped(name));
            if groups.iter().any(|(held, _, _)| held == name) {
                return Err(format!(
                    "{at}: group `{name}` is held by two of the plane's group paths"
                ));
            }
            groups.push((name.to_owned(), at, entry));
        }
    }
    Ok(groups)
}

/// Every member entry at a plane's member paths (its D_UPSTREAM_PATH pointers, each ending in its
/// only `*`) in its block, as `(name, where, entry)` in written order: the provider-backed members
/// of a plane that states wire formats (ROOT-TERM-CUT G4). A path the block does not hold has none.
///
/// # Errors
/// A pointer that is not `*`-final, a parent that is not a mapping, an entry that is not a mapping,
/// or a name two paths both hold.
pub fn member_entries<'b>(
    block: &'b busbar_contract::yaml::Value,
    member_paths: &[&str],
) -> Result<Vec<(String, String, &'b busbar_contract::yaml::Value)>, String> {
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    let mut members: Vec<(String, String, &'b Value)> = Vec::new();
    for pointer in member_paths {
        let parent = pointer_parent(pointer).ok_or_else(|| {
            format!("member path `{pointer}` is no RFC 6901 pointer ending in its only `*`")
        })?;
        let Some(node) = parent.iter().try_fold(block, |node, token| {
            node.as_mapping()?.get_key(token.as_str())
        }) else {
            continue;
        };
        if node.is_null() {
            continue;
        }
        let entries = node
            .as_mapping()
            .ok_or_else(|| format!("{}: is no mapping of member names", pointer_text(&parent)))?;
        for (name, entry) in entries {
            let Some(name) = name.as_str() else {
                return Err(format!(
                    "{}: a member name is not text",
                    pointer_text(&parent)
                ));
            };
            let at = format!("{}/{}", pointer_text(&parent), escaped(name));
            if !entry.is_mapping() {
                return Err(format!("{at}: a member must be a mapping"));
            }
            if members.iter().any(|(held, _, _)| held == name) {
                return Err(format!(
                    "{at}: member `{name}` is held by two of the plane's member paths"
                ));
            }
            members.push((name.to_owned(), at, entry));
        }
    }
    Ok(members)
}

/// One group's members (a name, `{name, tier}`, or a mapping keyed by the plane's own word for
/// one member, `noun.member`), its fallback, whether it is member-granted and its members' tiers.
fn declared_group(
    entry: &busbar_contract::yaml::Value,
    member_noun: Option<&str>,
) -> Result<DeclaredGroup, String> {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let list = entry
        .get(MEMBERS_KEY)
        .and_then(Value::as_sequence)
        .ok_or_else(|| format!("`{MEMBERS_KEY}:` is no list of member names"))?;
    let mut members = Vec::with_capacity(list.len());
    let mut written = Vec::with_capacity(list.len());
    for (at, member) in list.iter().enumerate() {
        if let Some(name) = member.as_str() {
            members.push(name.to_owned());
            written.push(None);
            continue;
        }
        let name = member
            .get(NAME_KEY)
            .or_else(|| member_noun.and_then(|noun| member.get(noun)))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("member {at} names no entry (expected `{NAME_KEY}`)"))?;
        let tier = match member.get(TIER_KEY) {
            None => None,
            // A word is the member's label for hooks (docs/configuration.md, `tier`: the 1.5.5
            // meaning), never a rung of the walk and never a refusal (ROOT-TERM-CUT G5).
            Some(tier) if tier.is_string() => None,
            Some(tier) => Some(
                tier.as_u64()
                    .and_then(|tier| u32::try_from(tier).ok())
                    .ok_or_else(|| {
                        format!(
                            "member `{name}` has `{TIER_KEY}: {tier:?}`, which is no \
                             unsigned integer that fits u32"
                        )
                    })?,
            ),
        };
        members.push(name.to_owned());
        written.push(tier);
    }
    // As written when any member writes a tier (one that writes none is at tier 0), else the
    // written order: a group that states no tier is walked first member first.
    let tiers = if written.iter().any(Option::is_some) {
        written.into_iter().map(|tier| tier.unwrap_or(0)).collect()
    } else {
        (0..).zip(&written).map(|(at, _)| at).collect()
    };
    let fallback = entry
        .get(ON_EXHAUSTED_KEY)
        .and_then(|on| on.get(FALLBACK_KEY))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let member_granted = entry
        .get(GRANTED_KEY)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(DeclaredGroup {
        member_set: SectionMemberSet {
            members,
            fallback,
            member_granted,
        },
        tiers,
    })
}

/// The decoded tokens above a pointer's final `*` (RFC 6901: `~0` is `~`, `~1` is `/`), or `None`
/// when it is no pointer ending in its only `*`.
fn pointer_parent(pointer: &str) -> Option<Vec<String>> {
    let mut tokens = pointer
        .strip_prefix('/')?
        .split('/')
        .map(|token| {
            let mut decoded = String::with_capacity(token.len());
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                decoded.push(match c {
                    '~' => match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    },
                    c => c,
                });
            }
            Some(decoded)
        })
        .collect::<Option<Vec<_>>>()?;
    (tokens.pop()? == "*" && !tokens.iter().any(|token| token == "*")).then_some(tokens)
}

fn escaped(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn pointer_text(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|token| format!("/{}", escaped(token)))
        .collect()
}
