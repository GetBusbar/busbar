// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the open-stream table of a multiplexed session.

use super::*;

#[test]
fn streams_opened_and_ended_in_any_order_are_each_found() {
    let mut wire = Wire::new();
    let ids: Vec<u64> = (0..257u64).map(|n| 2 * (n * 101 % 257) + 1).collect();
    for &id in &ids {
        wire.note_head(id);
        wire.note_head(id);
        wire.asked(id, E_HEAD | E_BODY | E_END, id, &[]);
    }
    assert_eq!(wire.open_streams(), ids.len(), "each opened once");
    assert!(wire.open.is_sorted_by_key(|s| s.id));
    for &id in ids.iter().rev() {
        let body = vec![0; usize::try_from(id).expect("small")];
        assert!(wire.check_part(id, true, &body).is_ok());
        assert_eq!(
            wire.check_end(id, END_FLUSH, 0),
            Ok(Part::End {
                stream: id,
                how: END_FLUSH,
                arg: 0,
                payload: id
            })
        );
        assert_eq!(
            wire.check_part(id, true, &body).err().map(|b| b.rule),
            Some(Rule::L2)
        );
    }
    assert_eq!(wire.open_streams(), 0);
    wire.adopt(1);
    wire.forget(3);
    assert_eq!(wire.open_streams(), 1);
    wire.forget(1);
    assert_eq!(wire.open_streams(), 0);
}
