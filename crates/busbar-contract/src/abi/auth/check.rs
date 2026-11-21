// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUTH ANSWER VALIDATORS, defined beside their output shapes. Each is

use super::outbound::TargetOut;
use super::points::{AuthPoints, POINT_FRAME, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};
use super::SPAN_ABSENT;
use crate::abi::mechanism::call::Outcome;
use crate::abi::mechanism::check::{fault, Fault, Rule};

/// A point set read off the ABI: only [`POINT_PEER`] | [`POINT_HEAD`] | [`POINT_HEAD_BODY`] bits
pub const fn check_points(bits: u32, required: bool) -> Result<AuthPoints, Fault> {
    if bits & !(POINT_PEER | POINT_HEAD | POINT_HEAD_BODY | POINT_FRAME) != 0 {
        return Err(fault(Rule::UnknownCode, "points.unknown_flags"));
    }
    if bits & POINT_FRAME != 0 {
        return Err(fault(Rule::UnknownCode, "points.reserved_point"));
    }
    if bits & POINT_HEAD != 0 && bits & POINT_HEAD_BODY != 0 {
        return Err(fault(Rule::Contradiction, "points.points_overlap"));
    }
    if required && bits == 0 {
        return Err(fault(Rule::Missing, "points.missing"));
    }
    Ok(AuthPoints(bits))
}

/// `target`'s answer. `buf_cap` is the capacity of the buffer the host handed in. On READY the
pub fn check_target(outcome: Outcome, out: &TargetOut, buf_cap: usize) -> Result<(), Fault> {
    let t = out.target;
    match outcome {
        Outcome::Fault | Outcome::Pending => Ok(()),
        Outcome::Ready if t.offset == SPAN_ABSENT => match t.len {
            0 => Ok(()),
            _ => Err(fault(Rule::SpanNotAbsent, "target.target.absent_with_len")),
        },
        Outcome::Ready if t.len == 0 => Err(fault(Rule::Missing, "target.target.empty")),
        Outcome::Ready if u64::from(t.offset) + u64::from(t.len) > buf_cap as u64 => {
            Err(fault(Rule::SpanOutOfBounds, "target.target.out_of_bounds"))
        }
        Outcome::Ready => Ok(()),
        _ if t.offset == SPAN_ABSENT && t.len == 0 => Ok(()),
        _ => Err(fault(Rule::Contradiction, "target.target.unexpected")),
    }
}
