// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-INTERFACE M3 (D_FORMATS): the loader accepts one well-formed item on any kind's describe and keeps it;
//! two items, a current below its oldest, an unknown flag bit or a nonzero `_r` are DescribeInvalid; CONFIG and
//! CORE_CFG records in a check answer are refused from an image that does not state `FMT_CHECK_SETTLES`.

use crate::chains::decode_described;
use crate::instance::{refuse_unstated_settles, Described};
use crate::refusal::RefusalCode;
use busbar_plugin_abi::kinds::hook::hook;
use busbar_plugin_abi::records::{
    tag, FormatsRec, MaskRec, Records, Reply, Writer, FMT_CHECK_SETTLES,
};
use busbar_plugin_abi::types::KindCode;

const fn formats(settings: u32, settings_oldest: u32, flags: u32, r: u32) -> FormatsRec {
    FormatsRec {
        settings,
        settings_oldest,
        data: 0,
        data_oldest: 0,
        flags,
        _r: r,
    }
}

fn describe(items: &[FormatsRec]) -> Result<Described, (RefusalCode, &'static str)> {
    let mut r = Reply::new();
    r.put_pod(
        tag::D_METHODS,
        &MaskRec {
            mask: hook::REQUIRED,
        },
    )
    .unwrap();
    for item in items {
        r.put_pod(tag::D_FORMATS, item).unwrap();
    }
    decode_described(KindCode::Hook, Records::new(r.as_bytes())).map_err(|e| (e.code, e.field))
}

#[test]
fn one_formats_item_is_kept_as_written() {
    let d = describe(&[formats(4, 2, FMT_CHECK_SETTLES, 0)]).expect("loads");
    let f = d.formats().expect("kept");
    assert_eq!(
        (f.settings, f.settings_oldest, f.flags),
        (4, 2, FMT_CHECK_SETTLES)
    );
    assert!(describe(&[]).expect("loads").formats().is_none());
}

#[test]
fn two_formats_items_are_describe_invalid() {
    let err = describe(&[formats(1, 0, 0, 0), formats(1, 0, 0, 0)])
        .err()
        .expect("refused");
    assert_eq!(err.0, RefusalCode::DescribeInvalid);
}

#[test]
fn a_current_below_its_oldest_is_describe_invalid() {
    let err = describe(&[formats(1, 2, 0, 0)]).err().expect("refused");
    assert_eq!(err.0, RefusalCode::DescribeInvalid);
}

#[test]
fn an_unknown_flag_bit_or_a_nonzero_reserved_word_is_describe_invalid() {
    for bad in [
        formats(1, 0, 1 << 5, 0),
        formats(1, 0, 1, 0),
        formats(1, 0, 0, 7),
    ] {
        let err = describe(&[bad]).err().expect("refused");
        assert_eq!(err.0, RefusalCode::DescribeInvalid);
    }
}

#[test]
fn settled_records_in_a_check_answer_need_the_flag() {
    let mut with_config = Reply::new();
    with_config.put_text(tag::CONFIG, "{}").unwrap();
    assert!(refuse_unstated_settles(with_config.as_bytes(), "hook.x").is_err());
    let mut with_core = Reply::new();
    with_core.put(tag::CORE_CFG, &[0u8; 8]).unwrap();
    assert!(refuse_unstated_settles(with_core.as_bytes(), "hook.x").is_err());
    assert!(refuse_unstated_settles(Reply::new().as_bytes(), "hook.x").is_ok());
}
