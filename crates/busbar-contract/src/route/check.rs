// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRANSPORT KIND'S ANSWER VALIDATORS, which live beside the shapes they judge: one pure `check_<op>` per answer, built from the shared helpers in

use super::{AuthPoints, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};
use super::{FIELD_PRESENT, METHOD_ANY, PATH_CONTAINS, PATH_EXACT};
use crate::abi::mechanism::check::{bits, code, fault, Fault, Rule};

/// The auth points a transport offers, read from its Statement's `extensions`
pub fn check_offered_points(extensions: &[u8]) -> Result<AuthPoints, Fault> {
    let Some(value) = crate::abi::mechanism::extensions::get(
        extensions,
        crate::abi::transport::EXT_OFFERED_POINTS,
    ) else {
        return Ok(AuthPoints(POINT_HEAD | POINT_HEAD_BODY));
    };
    let bits = <[u8; 4]>::try_from(value)
        .map(u32::from_le_bytes)
        .map_err(|_| fault(Rule::Foreign, "offered_points.len"))?;
    if bits & !(POINT_PEER | POINT_HEAD | POINT_HEAD_BODY) != 0 {
        return Err(fault(Rule::UnknownCode, "offered_points.unknown_flags"));
    }
    Ok(AuthPoints(bits))
}

/// A route's CONTENT, read: a method set inside the vocabulary and not empty, a known path form, a
pub fn check_route_view(r: &super::RouteView<'_>) -> Result<(), Fault> {
    use super::{pattern_segments, FIELD_VALUE_PREFIX, PATH_PATTERN, PATH_PREFIX};
    if r.methods == 0 {
        return Err(fault(Rule::Missing, "route.methods"));
    }
    bits(u64::from(r.methods), u64::from(METHOD_ANY), "route.methods")?;
    code(
        u64::from(r.path_form),
        u64::from(PATH_EXACT),
        u64::from(PATH_CONTAINS),
        "route.path_form",
    )?;
    if r.path.is_empty() {
        return Err(fault(Rule::Missing, "route.path"));
    }
    if matches!(r.path_form, PATH_EXACT | PATH_PATTERN | PATH_PREFIX) && !r.path.starts_with('/') {
        return Err(fault(Rule::UnknownCode, "route.path"));
    }
    if r.path_form == PATH_PATTERN && pattern_segments(r.path).is_none() {
        return Err(fault(Rule::UnknownCode, "route.path.pattern"));
    }
    for (op, name, value) in &r.fields {
        code(
            u64::from(*op),
            u64::from(FIELD_PRESENT),
            u64::from(FIELD_VALUE_PREFIX),
            "route.field.op",
        )?;
        let token = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
        if !token {
            return Err(fault(Rule::UnknownCode, "route.field.name"));
        }
        if (*op == FIELD_PRESENT) != value.is_empty() {
            return Err(fault(Rule::Contradiction, "route.field.value"));
        }
    }
    Ok(())
}
