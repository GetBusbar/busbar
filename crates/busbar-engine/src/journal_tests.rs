// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The journal's frame and row layouts, pinned to rc1's (busbar-kernel-wal and persistence/journal.rs).

use super::*;

#[test]
fn a_frame_is_rc1s_header_and_body() {
    let frame = Frame::link(Class::Transaction, 7, 1, 2, b"body".to_vec(), [0; 32]);
    let bytes = frame.encode().expect("encodes");
    assert_eq!(bytes.len(), 164);
    assert_eq!(&bytes[..4], b"BJRN");
    assert_eq!(bytes[4..6], 1u16.to_le_bytes());
    assert_eq!(bytes[6], 1, "Transaction is class 1");
    assert_eq!(bytes[8..16], 7u64.to_le_bytes());
    assert_eq!(bytes[16..24], 1u64.to_le_bytes());
    assert_eq!(bytes[40..48], 2u64.to_le_bytes());
    assert_eq!(bytes[56..60], 4u32.to_le_bytes());
    assert_eq!(bytes[64..96], busbar_crypto::sha256(b"body"));
    assert_eq!(bytes[128..160], busbar_crypto::sha256(&bytes[..128]));
    assert_eq!(Frame::decode(&bytes), Some(frame.clone()));
    assert!(frame.verified());
    let mut edited = bytes.clone();
    edited[160] ^= 1;
    assert!(!Frame::decode(&edited).expect("still a frame").verified());
    let mut reserved = bytes;
    reserved[7] = 1;
    assert_eq!(
        Frame::decode(&reserved),
        None,
        "a reserved byte is not zero"
    );
}

#[test]
fn a_body_reads_back_its_little_endian_fields() {
    let mut body = Body::default();
    body.bytes(&[1, 2]).text("k").num(9);
    let bytes = body.finish();
    assert_eq!(bytes[..8], 2u64.to_le_bytes());
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.bytes(), Some(&[1u8, 2][..]));
    assert_eq!(reader.text(), Some("k"));
    assert_eq!(reader.num(), Some(9));
    assert_eq!(reader.num(), None);
}

#[test]
fn the_head_row_is_rc1s() {
    let head = Head {
        count: 2,
        sequence: 3,
        hash: [9; 32],
    };
    let bytes = head.encode();
    assert_eq!(bytes.len(), 56);
    assert_eq!(&bytes[..8], b"BBJHEAD1");
    assert_eq!(bytes[8..16], 2u64.to_le_bytes());
    assert_eq!(Head::decode(&bytes), Some(head));
}

#[test]
fn the_base_row_is_rc1s_and_keeps_only_this_nodes_originals_below_it() {
    let bootstrap = Frame::link(Class::Bootstrap, 7, 1, 2, b"keys".to_vec(), [0; 32])
        .encode()
        .expect("encodes");
    let base = Base {
        head: Head {
            count: 3,
            sequence: 3,
            hash: [9; 32],
        },
        tail: Tail {
            chain_seq: 2,
            node_seq: 3,
            fp: [8; 32],
        },
        kept: vec![bootstrap.clone()],
    };
    let bytes = base.encode();
    assert_eq!(&bytes[..8], b"BBJBASE1");
    assert_eq!(bytes[8..16], 3u64.to_le_bytes());
    assert_eq!(bytes[24..56], [9; 32]);
    assert_eq!(bytes[56..88], [0; 32], "no original-byte seal yet");
    assert_eq!(bytes[88..96], 2u64.to_le_bytes());
    assert_eq!(bytes[104..136], [8; 32]);
    assert_eq!(bytes[136..140], 1u32.to_le_bytes());
    assert_eq!(bytes[140..144], 164u32.to_le_bytes());
    assert_eq!(bytes.len(), 144 + bootstrap.len());
    assert_eq!(Base::decode(7, &bytes), Some(base.clone()));
    assert_eq!(Base::decode(8, &bytes), None, "another node's original");
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(Base::decode(7, &longer), None, "a trailing byte");
    let above = Base {
        head: Head {
            count: 1,
            sequence: 1,
            hash: [9; 32],
        },
        tail: Tail::default(),
        ..base
    };
    let late = Frame::link(Class::Bootstrap, 7, 2, 2, b"keys".to_vec(), [0; 32])
        .encode()
        .expect("encodes");
    assert_eq!(
        Base::decode(
            7,
            &Base {
                kept: vec![late],
                ..above
            }
            .encode()
        ),
        None,
        "a kept original above the base"
    );
}
