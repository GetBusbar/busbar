// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::request_section_pools` cold code (LINT-BANS): refusal text and first-sight paths its request-path modules call
//! out of line. Every fn is `#[cold]` or `#[inline(never)]`; none holds a while/loop or sweeps a
//! parameter (BP17).

/// `plane_driver::request_section_pools::declared_groups`: a group's refusal, named where it is
/// written.
#[cold]
pub(crate) fn group_refused_at(at: &str, why: &str) -> String {
    format!("{at}: {why}")
}

/// `plane_driver::request_section_pools::group_entries`: a group path that is no pointer ending in
/// its only `*`.
#[cold]
pub(crate) fn group_path_refused(pointer: &str) -> String {
    format!("group path `{pointer}` is no RFC 6901 pointer ending in its only `*`")
}

/// `plane_driver::request_section_pools::group_entries`: a group name two group paths both hold.
#[cold]
pub(crate) fn group_held_twice(at: &str, name: &str) -> String {
    format!("{at}: group `{name}` is held by two of the plane's group paths")
}

/// `plane_driver::request_section_pools::member_entries`: a member path that is no pointer ending
/// in its only `*`.
#[cold]
pub(crate) fn member_path_refused(pointer: &str) -> String {
    format!("member path `{pointer}` is no RFC 6901 pointer ending in its only `*`")
}

/// `plane_driver::request_section_pools::member_entries`: a member path whose parent is no mapping.
#[cold]
pub(crate) fn member_parent_no_mapping(parent: &str) -> String {
    format!("{parent}: is no mapping of member names")
}

/// `plane_driver::request_section_pools::member_entries`: a member name that is not text.
#[cold]
pub(crate) fn member_name_not_text(parent: &str) -> String {
    format!("{parent}: a member name is not text")
}

/// `plane_driver::request_section_pools::member_entries`: a member that is no mapping.
#[cold]
pub(crate) fn member_not_mapping(at: &str) -> String {
    format!("{at}: a member must be a mapping")
}

/// `plane_driver::request_section_pools::member_entries`: a member name two member paths both hold.
#[cold]
pub(crate) fn member_held_twice(at: &str, name: &str) -> String {
    format!("{at}: member `{name}` is held by two of the plane's member paths")
}

/// `plane_driver::request_section_pools::declared_group`: a group whose `members` is no list.
#[cold]
pub(crate) fn members_not_list() -> String {
    use busbar_contract::section::POOL_MEMBERS_KEY;
    format!("`{POOL_MEMBERS_KEY}:` is no list of member names")
}

/// `plane_driver::request_section_pools::declared_group`: a member (by position) naming no entry.
#[cold]
pub(crate) fn member_names_no_entry(at: usize) -> String {
    use busbar_contract::section::POOL_MEMBER_NAME_KEY;
    format!("member {at} names no entry (expected `{POOL_MEMBER_NAME_KEY}`)")
}

/// `plane_driver::request_section_pools::declared_group`: a member tier that is neither a word nor
/// a `u32`.
#[cold]
pub(crate) fn member_tier_refused(name: &str, tier: &busbar_contract::yaml::Value) -> String {
    use busbar_contract::section::POOL_MEMBER_TIER_KEY;
    format!(
        "member `{name}` has `{POOL_MEMBER_TIER_KEY}: {tier:?}`, which is no \
         unsigned integer that fits u32"
    )
}
