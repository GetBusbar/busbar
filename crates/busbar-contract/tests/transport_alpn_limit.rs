// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Envelope, OutHead, Outcome, RawOutcome};
use busbar_contract::abi::transport::check::{check_alpn, check_locate, Fault, Rule};
use busbar_contract::abi::transport::LocateOut;

#[test]
fn complete_protocol_offers_respect_the_tls_length_limit() {
    let max = usize::from(u16::MAX);
    let over_max = Err(Fault {
        rule: Rule::OverMax,
        field: "locate.alpn",
    });

    for (len, expected) in [(max, Ok(())), (max + 1, over_max)] {
        let mut offer = vec![b'p'; len];
        for id in offer.chunks_mut(usize::from(u8::MAX) + 1) {
            id[0] = u8::try_from(id.len() - 1).unwrap();
        }
        let out = LocateOut {
            head: OutHead {
                size: std::mem::size_of::<LocateOut>() as u32,
                outcome: RawOutcome::of(Outcome::Ready),
                _reserved: [0; 3],
                wake_at_ns: 0,
                lease: 0,
                error: AbiStr::ZERO,
                envelope: Envelope::ZERO,
                extensions: Blob::ABSENT,
            },
            authority_written: 0,
            authority_needed: 0,
            name_written: 0,
            name_needed: 0,
            secure: 1,
            has_name: 0,
            alpn_written: len as u64,
            alpn_needed: 0,
            defaults_written: 0,
            defaults_needed: 0,
            states_length: 0,
            _reserved: [0; 7],
        };

        assert_eq!(check_alpn(&offer), expected);
        assert_eq!(
            check_locate(Outcome::Ready, &out, 0, 0, (max + 1) as u64, &offer, 0),
            expected
        );
        if len > max {
            assert_eq!(
                check_locate(Outcome::Ready, &out, 0, 0, len as u64, &[], 0),
                over_max
            );
        }
    }
}
