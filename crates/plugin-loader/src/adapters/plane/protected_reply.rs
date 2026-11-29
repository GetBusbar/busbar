// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Whole-answer classification for protected native channel staging. This parser performs no
//! host effects and grants no exchange authority; the live session must check its held lease.

use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::codec::plane::walk::{single_native_reply, SingleReply};
#[cfg(test)]
use busbar_plugin_sdk::plane::{self as p, tag, ExMsg};
use busbar_plugin_sdk::records::Records;
use busbar_ports::codec::fallback_usage::Declaration;

use super::{decode_answer, fault, Call};

pub enum Classification<'a> {
    Empty,
    Reply {
        exchange: u32,
        flags: u32,
        payload: &'a [u8],
    },
    /// Valid native output, but it needs whole-answer general admission before any effect.
    General,
}

/// Apply the existing complete native callback validator before classifying any output. No
/// partially valid prefix can escape; the second bounded read reuses the shared record codec.
pub fn classify(
    from: u32,
    has_demux: bool,
    answer: &[u8],
    max_message: usize,
) -> Result<Classification<'_>, FaultReason> {
    classify_declared(from, has_demux, Declaration::legacy(), answer, max_message)
}

/// The same classifier under an actual instance's frozen declaration. General output keeps all existing resource
/// rules, without a second call.
pub fn classify_declared<'a>(
    from: u32,
    has_demux: bool,
    declaration: Declaration<'_>,
    answer: &'a [u8],
    max_message: usize,
) -> Result<Classification<'a>, FaultReason> {
    decode_answer(
        Call::Piece(from),
        has_demux,
        declaration,
        Records::new(answer),
        &mut |_| {},
    )?;
    Ok(
        match single_native_reply(answer, max_message).map_err(fault)? {
            SingleReply::Empty => Classification::Empty,
            SingleReply::Reply {
                exchange,
                flags,
                payload,
            } => Classification::Reply {
                exchange,
                flags,
                payload,
            },
            SingleReply::General => Classification::General,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer};

    fn message(out: &mut Reply, flags: u32) {
        out.put_pod_tail(
            tag::EX_MSG,
            &ExMsg {
                exchange: 1,
                flags,
                stream: 0,
            },
            b"reply",
        )
        .unwrap();
    }

    #[test]
    fn a_complete_single_nonask_reply_is_eligible() {
        let mut out = Reply::new();
        message(&mut out, p::MSG_TEXT);
        match classify(p::FROM_CORE, true, out.as_bytes(), 4096).unwrap() {
            Classification::Reply {
                exchange, payload, ..
            } => {
                assert_eq!(exchange, 1);
                assert_eq!(payload, b"reply");
            }
            _ => panic!("one native reply"),
        }
    }

    #[test]
    fn ask_compound_and_malformed_suffix_cannot_spend_reply_reserve() {
        let mut out = Reply::new();
        message(&mut out, p::MSG_ASK);
        assert!(matches!(
            classify(p::FROM_CORE, true, out.as_bytes(), 4096).unwrap(),
            Classification::General
        ));
        out = Reply::new();
        message(&mut out, p::MSG_TEXT);
        message(&mut out, p::MSG_TEXT);
        assert!(matches!(
            classify(p::FROM_CORE, true, out.as_bytes(), 4096).unwrap(),
            Classification::General
        ));
        let mut truncated = out.as_bytes().to_vec();
        truncated.push(0);
        assert!(classify(p::FROM_CORE, true, &truncated, 4096).is_err());
    }
}
