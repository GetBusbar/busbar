// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the COMMIT Need's decoder.

use zerocopy::IntoBytes;

use super::*;
use crate::records::{Reply, Writer};

#[test]
fn every_op_of_a_commit_need_states_a_key() {
    let judge = |tag: u16, head: &[u8], key: &[u8]| {
        let mut w = Reply::new();
        w.put_parts(tag, &[head, key]).expect("fits");
        commit_records(w.as_bytes()).is_ok()
    };
    for key in [&b"k"[..], b""] {
        let key_len = u32::from(!key.is_empty());
        let pred = RecPredRec {
            flags: commit::PRED_ABSENT,
            key_len,
        };
        let put = RecPutRec {
            flags: 0,
            key_len,
            ttl_s: 0,
        };
        let del = RecDelRec { flags: 0, _r: 0 };
        for (tag, head) in [
            (tag::REC_PRED, pred.as_bytes()),
            (tag::REC_PUT, put.as_bytes()),
            (tag::REC_DEL, del.as_bytes()),
        ] {
            assert_eq!(judge(tag, head, key), !key.is_empty(), "{tag:#06x}");
        }
    }
}
