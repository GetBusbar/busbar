// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `busbar.audit.billing_link.v1` GRAMMAR (`docs/audit-billing-link-v1.md`, "What the billing fields hold"):
//! what a published V9 line must spell before its fingerprint is recomputed. The fingerprint binds
//! the fields as published; these rules refuse a line the node could never have sealed, so a
//! verified line is also one the money owner can read. Any failure refuses the whole line.

use super::{decimal, text, Result};
use busbar_contract::json::{JsonContainerTrait, JsonValueTrait, Value};
use busbar_kernel_audit::{LABEL_SLOTS, LINK_RECIPE_V2};
use std::collections::BTreeSet;

/// Bytes in one identity text (a member group, lane, instance, provider, resource, user, label,
/// reason).
const ID_BYTES: usize = 4096;
/// Attempt partitions, plus one session partition.
const ATTEMPTS: u64 = 256;
/// Classes in one partition, and in the distinct union of every partition's classes.
const CLASSES: usize = 64;
/// Bytes in the canonical billing extension, counted as the journal frames it.
const BILLING_BYTES: usize = 4 * 1024 * 1024;

fn member<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    value
        .get(name)
        .ok_or("a billing_link.v1 billing field is absent")
}

fn num(value: &Value, name: &str) -> Result<u64> {
    decimal(member(value, name)?)
}

fn flag(value: &Value, name: &str) -> Result<bool> {
    match num(value, name)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("a billing_link.v1 presence or boolean field is not 0 or 1"),
    }
}

fn one_of<'a>(value: &'a Value, name: &str, allowed: &[&str]) -> Result<&'a str> {
    let got = text(value, name)?;
    if allowed.contains(&got) {
        Ok(got)
    } else {
        Err("a billing_link.v1 billing field is not one of its frozen spellings")
    }
}

/// A nonempty identity within its bound.
fn identity(raw: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > ID_BYTES {
        return Err("a billing_link.v1 identity is empty or exceeds its bound");
    }
    Ok(())
}

/// `<name>_present` and `<name>`: absent is `0` with the empty text, present `1` with an identity.
fn optional<'a>(value: &'a Value, present: &str, name: &str) -> Result<Option<&'a str>> {
    let raw = text(value, name)?;
    if flag(value, present)? {
        identity(raw)?;
        Ok(Some(raw))
    } else if raw.is_empty() {
        Ok(None)
    } else {
        Err("an absent billing_link.v1 field carries text")
    }
}

/// A canonical nonnegative exact decimal count.
fn count(raw: &str) -> Result<()> {
    let parsed = busbar_contract::count::read_count(raw)
        .map_err(|_| "invalid billing_link.v1 billing count")?;
    if parsed.is_negative() || parsed.to_decimal_string() != raw {
        return Err("a billing_link.v1 billing count is negative or noncanonical");
    }
    Ok(())
}

/// `<name>_present` and `<name>_count`: absent is `0` with the empty text.
fn optional_count(value: &Value, slot: &str) -> Result<bool> {
    let raw = text(value, &format!("{slot}_count"))?;
    if flag(value, &format!("{slot}_present"))? {
        count(raw)?;
        Ok(true)
    } else if raw.is_empty() {
        Ok(false)
    } else {
        Err("an absent billing_link.v1 count carries text")
    }
}

/// An era: its date, then a 24-lowercase-hex entry identity or an explicit absence.
fn era(value: &Value, at: &str, present: &str, entry: &str) -> Result<()> {
    num(value, at)?;
    let raw = text(value, entry)?;
    let valid = if flag(value, present)? {
        raw.len() == 24
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    } else {
        raw.is_empty()
    };
    if !valid {
        return Err("a billing_link.v1 era identity is not 24 lowercase hex or explicitly absent");
    }
    Ok(())
}

fn valid_class(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':'))
}

/// `lane` is `instance`, U+001F, then a subject with no further separator.
fn lane(instance: &str, lane: &str) -> Result<()> {
    identity(instance)?;
    identity(lane)?;
    match lane.split_once('\u{1f}') {
        Some((head, subject)) if head == instance && !subject.contains('\u{1f}') => Ok(()),
        _ => Err("a billing_link.v1 lane does not qualify its instance"),
    }
}

/// The name of the page's field right after `anchor`: a frozen spelling the embedded table
/// carries (`docs/audit-billing-link-v1.md`), not one restated here.
fn field_after<'a>(
    layout: &[(&'a str, super::Kind, Option<&str>)],
    anchor: &str,
) -> Result<&'a str> {
    layout
        .iter()
        .position(|(name, _, _)| *name == anchor)
        .and_then(|at| layout.get(at + 1))
        .map(|(name, _, _)| *name)
        .ok_or("the embedded billing_link.v1 field table lacks a billing field")
}

/// A partition row's optional member-set pair (`<name>_present`, `<name>`), read from the page's
/// table: the two fields between the row's provider and its resource.
fn member_set_pair<'a>(
    layout: &[(&'a str, super::Kind, Option<&str>)],
) -> Result<(&'a str, &'a str)> {
    const ROW: &str = "billing_partitions[].";
    let present = field_after(layout, "billing_partitions[].provider")?;
    let name = field_after(layout, present)?;
    match (present.strip_prefix(ROW), name.strip_prefix(ROW)) {
        (Some(present), Some(name)) if present.strip_suffix("_present") == Some(name) => {
            Ok((present, name))
        }
        _ => Err("the embedded billing_link.v1 field table has no partition member-set pair"),
    }
}

/// The page's frozen target-kind spellings (its sentence `Target kinds are ...`).
fn target_kinds() -> Result<Vec<&'static str>> {
    let list = super::recipe(LINK_RECIPE_V2)?
        .split_once("Target kinds are ")
        .and_then(|(_, rest)| rest.split_once('.'))
        .map(|(list, _)| list)
        .ok_or("the embedded billing_link.v1 page lacks its target kinds")?;
    let kinds: Vec<_> = list.split('`').skip(1).step_by(2).collect();
    if !kinds.contains(&"session") {
        return Err("the embedded billing_link.v1 target kinds lack the session origin");
    }
    Ok(kinds)
}

fn array<'a>(value: &'a Value, name: &str) -> Result<Vec<&'a Value>> {
    Ok(member(value, name)?
        .as_array()
        .ok_or("a billing_link.v1 table is not an array")?
        .iter()
        .collect())
}

/// One class row's slots: a selected or billed quantity names a source whose raw slot holds it.
fn class_row(row: &Value) -> Result<()> {
    let reported = optional_count(row, "reported")?;
    let floor = optional_count(row, "floor")?;
    let estimated = optional_count(row, "estimated")?;
    count(text(row, "rate_high_water")?)?;
    for (slot, billed) in [("selected", false), ("billed", true)] {
        let present = optional_count(row, slot)?;
        let source = text(row, &format!("{slot}_source"))?;
        if !present {
            if !source.is_empty() {
                return Err("an absent billing_link.v1 quantity names a source");
            }
            continue;
        }
        let (held, raw) = match source {
            "reported" => (reported, "reported_count"),
            "floor" => (floor, "floor_count"),
            "estimated" if !billed => (estimated, "estimated_count"),
            "estimated" => return Err("a billing_link.v1 estimate is billed"),
            _ => return Err("a billing_link.v1 quantity source is not a frozen spelling"),
        };
        if !held || text(row, raw)? != text(row, &format!("{slot}_count"))? {
            return Err("a billing_link.v1 quantity differs from its source slot");
        }
    }
    Ok(())
}

/// The canonical extension's size as the journal frames it: four bytes before each text, eight
/// for each number.
fn extension_bytes(record: &Value, layout: &[(&str, super::Kind, Option<&str>)]) -> Result<usize> {
    let size = |value: &Value, kind: super::Kind| -> Result<usize> {
        Ok(match kind {
            super::Kind::Number => 8,
            _ => {
                4 + value
                    .as_str()
                    .ok_or("a billing_link.v1 text is not a string")?
                    .len()
            }
        })
    };
    let mut total = 0usize;
    for &(name, kind, _) in layout.iter().filter(|(n, _, _)| n.starts_with("billing_")) {
        total = total.saturating_add(match name.split_once("[]") {
            None => size(member(record, name)?, kind)?,
            Some((group, rest)) => {
                let key = rest
                    .strip_prefix('.')
                    .ok_or("invalid embedded group field")?;
                let mut sum = 0usize;
                for row in array(record, group)? {
                    sum = sum.saturating_add(size(member(row, key)?, kind)?);
                }
                sum
            }
        });
    }
    Ok(total)
}

/// Every rule a published V9 line's own fields must meet. `layout` is the embedded page's.
pub(super) fn check(record: &Value, layout: &[(&str, super::Kind, Option<&str>)]) -> Result<()> {
    if text(record, "link_recipe")? != LINK_RECIPE_V2 {
        return Err("a billing_link.v1 line does not frame its own recipe");
    }
    if num(record, "lines_count")? != 0 || !array(record, "lines")?.is_empty() {
        return Err("a billing_link.v1 line carries legacy usage lines");
    }

    // The mandatory records fields.
    let user = text(record, "user")?;
    if flag(record, "user_present")? {
        if user.len() > ID_BYTES {
            return Err("a billing_link.v1 user exceeds its bound");
        }
    } else if !user.is_empty() {
        return Err("an absent billing_link.v1 user carries text");
    }
    let labels = array(record, "labels")?;
    if labels.len() > LABEL_SLOTS {
        return Err("a billing_link.v1 line keeps more labels than the slots");
    }
    for label in labels {
        if text(label, "name")?.len() > ID_BYTES || text(label, "value")?.len() > ID_BYTES {
            return Err("a billing_link.v1 label exceeds its bound");
        }
    }

    // The common billing fields.
    if num(record, "billing_version")? != 1 {
        return Err("unsupported billing_link.v1 billing version");
    }
    num(record, "billing_revision")?;
    identity(text(record, field_after(layout, "billing_revision")?)?)?;
    num(record, "billing_routing_generation")?;
    era(
        record,
        "billing_era_at",
        "billing_era_entry_present",
        "billing_era_entry",
    )?;
    let kinds = target_kinds()?;
    let (member_set_present, member_set) = member_set_pair(layout)?;
    let session_instance = text(record, "billing_session_instance")?;
    let session_lane = text(record, "billing_session_lane")?;
    lane(session_instance, session_lane)?;
    if !session_lane.ends_with('\u{1f}')
        || optional(
            record,
            "billing_session_provider_present",
            "billing_session_provider",
        )?
        .is_some()
    {
        return Err("a billing_link.v1 session origin is not the native host lane");
    }
    let metered = flag(record, "billing_metered")?;
    let request = one_of(
        record,
        "billing_logical_request",
        &["none", "host_origin", "delivered_preparation"],
    )?;
    let delivered = num(record, "billing_logical_preparation")?;
    if metered != (request != "none") || (delivered != 0) != (request == "delivered_preparation") {
        return Err("a billing_link.v1 logical request contradicts its ordinal");
    }
    let fee = one_of(
        record,
        "billing_fee_state",
        &["not_owner", "charged", "refunded", "unknown"],
    )?;
    if num(record, "fee_count")? != u64::from(fee == "charged") {
        return Err("a billing_link.v1 fee count differs from its fee state");
    }
    optional(record, "billing_fee_lane_present", "billing_fee_lane")?;
    era(
        record,
        "billing_fee_era_at",
        "billing_fee_era_entry_present",
        "billing_fee_era_entry",
    )?;
    let disposition = one_of(
        record,
        "billing_disposition",
        &["end", "failed", "cancel", "recovered_running"],
    )?;
    let reason = text(record, "billing_reason")?;
    if disposition == "cancel" {
        identity(reason)?;
    } else if !reason.is_empty() {
        return Err("only a cancelled billing_link.v1 disposition carries a reason");
    }
    flag(record, "billing_far_end_answered")?;
    flag(record, "billing_caller_bytes_committed")?;
    let final_target = if flag(record, "billing_final_target_present")? {
        Some(num(record, "billing_final_target")?)
    } else if num(record, "billing_final_target")? == 0 {
        None
    } else {
        return Err("an absent billing_link.v1 final target carries an ordinal");
    };
    match (request, final_target) {
        ("host_origin", Some(_)) => return Err("a host-origin request names a final target"),
        ("delivered_preparation", target) if target != Some(delivered) => {
            return Err("a delivered preparation is not the final target")
        }
        _ => {}
    }

    // The partitions: an optional session first, then preparations in ascending order.
    let partitions = array(record, "billing_partitions")?;
    if partitions.len() as u64 > ATTEMPTS + 1 {
        return Err("a billing_link.v1 line keeps more partitions than its bound");
    }
    let mut expected = Vec::with_capacity(partitions.len());
    let mut previous = 0u64;
    let mut dispatched = 0u64;
    let mut found_target = false;
    for (index, row) in partitions.iter().enumerate() {
        let scope = one_of(row, "scope", &["session", "attempt"])?;
        let preparation = num(row, "preparation")?;
        let dispatch = if flag(row, "dispatch_present")? {
            Some(num(row, "dispatch")?)
        } else if num(row, "dispatch")? == 0 {
            None
        } else {
            return Err("an absent billing_link.v1 dispatch carries an ordinal");
        };
        let kind = one_of(row, "kind", &kinds)?;
        let instance = text(row, "instance")?;
        let row_lane = text(row, "lane")?;
        lane(instance, row_lane)?;
        let provider = optional(row, "provider_present", "provider")?;
        let member_group = optional(row, member_set_present, member_set)?;
        let resource = optional(row, "resource_present", "resource")?;
        let transport = one_of(row, "transport", &["", "prepared", "committed", "no_send"])?;
        one_of(row, "finality", &["complete", "partial", "unknown"])?;
        let classes = num(row, "classes_count")?;
        if classes > CLASSES as u64 {
            return Err("a billing_link.v1 partition keeps more classes than its bound");
        }
        if scope == "session" {
            if index != 0
                || kind != "session"
                || preparation != 0
                || dispatch.is_some()
                || !transport.is_empty()
                || member_group.is_some()
                || resource.is_some()
                || provider.is_some()
                || instance != session_instance
                || row_lane != session_lane
            {
                return Err("a billing_link.v1 session partition is not the session origin");
            }
        } else {
            if preparation <= previous
                || kind == "session"
                || member_group.is_none()
                || transport.is_empty()
            {
                return Err("a billing_link.v1 attempt partition is out of order or incomplete");
            }
            previous = preparation;
            if transport == "committed" {
                dispatched += 1;
                if dispatch != Some(dispatched) {
                    return Err("billing_link.v1 committed dispatch ordinals are not consecutive");
                }
                found_target |= final_target == Some(preparation);
            } else if dispatch.is_some() {
                return Err("an uncommitted billing_link.v1 preparation names a dispatch");
            }
        }
        // Only a committed attempt may bill; the session's own classes are billed by the host.
        expected.push((
            classes,
            scope == "session",
            scope == "session" || transport == "committed",
        ));
    }
    if final_target.is_some() && !found_target {
        return Err("the billing_link.v1 final target is no committed preparation");
    }

    // The classes: each partition's in ascending class order, counted as the partitions declare.
    let rows = array(record, "billing_classes")?;
    if num(record, "billing_classes_count")? != rows.len() as u64
        || expected.iter().map(|(n, _, _)| *n).sum::<u64>() != rows.len() as u64
    {
        return Err("billing_link.v1 class rows differ from the partitions' class counts");
    }
    let mut rows = rows.iter();
    let mut session = BTreeSet::new();
    let mut attempt = BTreeSet::new();
    for (index, &(classes, is_session, may_bill)) in expected.iter().enumerate() {
        let mut last: Option<&str> = None;
        for _ in 0..classes {
            let row = rows.next().ok_or("billing_link.v1 class rows are short")?;
            if num(row, "partition")? != index as u64 {
                return Err("a billing_link.v1 class row names another partition");
            }
            let class = text(row, "class")?;
            if !valid_class(class) || last.is_some_and(|prior| prior >= class) {
                return Err("a billing_link.v1 class name is invalid or out of order");
            }
            last = Some(class);
            class_row(row)?;
            if !may_bill && flag(row, "billed_present")? {
                return Err("an uncommitted billing_link.v1 partition bills a class");
            }
            if is_session {
                session.insert(class);
            } else {
                attempt.insert(class);
            }
        }
    }
    if !session.is_disjoint(&attempt) || session.len() + attempt.len() > CLASSES {
        return Err("billing_link.v1 classes overlap across scopes or exceed their union bound");
    }
    if extension_bytes(record, layout)? > BILLING_BYTES {
        return Err("the billing_link.v1 billing extension exceeds its bound");
    }
    Ok(())
}

#[cfg(test)]
mod limit_bounds {
    use super::super::link_v2_tests::line;
    use super::super::{tailed_layout, Kind, LINK_V2};
    use super::*;
    use busbar_contract::json;

    /// One published V9 line of `attempts` committed attempts (a session partition first), keeping `user`.
    fn published(attempts: u32, user: Option<&str>) -> Value {
        let mut record = line(1, attempts);
        record.unit.records.user = user.map(Into::into);
        record.seq = 1;
        record.chained_ms = 1_700_000_000_001;
        record.prev_hash = String::new();
        record.hash = busbar_kernel_audit::digest_record(&record);
        let body: Value =
            json::parse_value(busbar_kernel_audit::expose::range_body(&[record], 1, 1).as_bytes())
                .expect("a range body");
        body["records"].as_array().expect("records")[0].clone()
    }

    fn layout() -> Vec<(&'static str, Kind, Option<&'static str>)> {
        tailed_layout(LINK_V2).expect("the embedded page's table")
    }

    #[test]
    fn id_bytes_link_v2_admits_n_and_refuses_n_plus_one() {
        assert_eq!(ID_BYTES, 4096);
        assert_eq!(identity(&"i".repeat(ID_BYTES)), Ok(()));
        assert_eq!(
            identity(&"i".repeat(ID_BYTES + 1)),
            Err("a billing_link.v1 identity is empty or exceeds its bound")
        );
        let layout = layout();
        let mut at_limit = published(1, Some("u_alice"));
        at_limit["user"] = json::json!("u".repeat(ID_BYTES));
        assert_eq!(check(&at_limit, &layout), Ok(()));
        let mut over = at_limit.clone();
        over["user"] = json::json!("u".repeat(ID_BYTES + 1));
        assert_eq!(
            check(&over, &layout),
            Err("a billing_link.v1 user exceeds its bound")
        );
    }

    #[test]
    fn attempts_link_v2_admits_n_and_refuses_n_plus_one() {
        assert_eq!(ATTEMPTS, 256);
        let layout = layout();
        // 256 attempts and the session partition: 257 partitions, the most a line keeps.
        let at_limit = published(256, None);
        let rows = at_limit["billing_partitions"]
            .as_array()
            .expect("partitions")
            .to_vec();
        assert_eq!(rows.len() as u64, ATTEMPTS + 1);
        assert_eq!(check(&at_limit, &layout), Ok(()));
        let mut over = at_limit.clone();
        let mut more = rows;
        more.push(more.last().expect("a row").clone());
        over["billing_partitions"] = json::json!(more);
        assert_eq!(
            check(&over, &layout),
            Err("a billing_link.v1 line keeps more partitions than its bound")
        );
    }

    /// `record` grown by exactly `n` bytes of billing text: each attempt row's resource, provider, member
    /// group and lane filled in turn up to ID_BYTES (every other rule still holds).
    fn grow(record: &mut Value, layout: &[(&str, Kind, Option<&str>)], mut n: usize) {
        let (_, set) = member_set_pair(layout).expect("the member-set pair");
        let rows = record["billing_partitions"]
            .as_array()
            .expect("partitions")
            .len();
        for row in 1..rows {
            for key in ["resource", "provider", set, "lane"] {
                let now = record["billing_partitions"][row][key]
                    .as_str()
                    .expect("a text")
                    .to_owned();
                let take = n.min(ID_BYTES - now.len());
                record["billing_partitions"][row][key] =
                    json::json!(format!("{now}{}", "x".repeat(take)));
                n -= take;
                if n == 0 {
                    return;
                }
            }
        }
        assert_eq!(n, 0, "room for the growth");
    }

    #[test]
    fn billing_bytes_link_v2_admits_n_and_refuses_n_plus_one() {
        assert_eq!(BILLING_BYTES, 4 * 1024 * 1024);
        let layout = layout();
        let mut at_limit = published(256, None);
        let base = extension_bytes(&at_limit, &layout).expect("measured");
        assert!(base < BILLING_BYTES);
        grow(&mut at_limit, &layout, BILLING_BYTES - base);
        assert_eq!(extension_bytes(&at_limit, &layout), Ok(BILLING_BYTES));
        assert_eq!(
            check(&at_limit, &layout),
            Ok(()),
            "an extension of exactly 4 MiB"
        );
        let mut over = at_limit.clone();
        grow(&mut over, &layout, 1);
        assert_eq!(extension_bytes(&over, &layout), Ok(BILLING_BYTES + 1));
        assert_eq!(
            check(&over, &layout),
            Err("the billing_link.v1 billing extension exceeds its bound")
        );
    }
}
