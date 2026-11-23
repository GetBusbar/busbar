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

/// D295: `FMT_NARRATES` is a known D_FORMATS bit and is kept as written.
#[test]
fn the_narrates_bit_is_kept_as_written() {
    use busbar_plugin_abi::records::FMT_NARRATES;
    let d = describe(&[formats(1, 0, FMT_NARRATES, 0)]).expect("loads");
    assert_eq!(d.formats().expect("kept").flags, FMT_NARRATES);
}

/// D295: BOOT_LINE records in an answer are refused from an image that does not state `FMT_NARRATES`.
#[test]
fn boot_lines_need_the_narrates_bit() {
    use crate::instance::refuse_unstated_narration;
    use busbar_plugin_abi::records::{BootLineRec, BOOT_LINE_INFO};
    let mut with_line = Reply::new();
    with_line
        .put_parts(
            tag::BOOT_LINE,
            &[
                zerocopy::IntoBytes::as_bytes(&BootLineRec {
                    kind: BOOT_LINE_INFO,
                    _r: 0,
                }),
                b"pool=p",
            ],
        )
        .unwrap();
    assert!(refuse_unstated_narration(with_line.as_bytes(), "plane.x").is_err());
    assert!(refuse_unstated_narration(Reply::new().as_bytes(), "plane.x").is_ok());
}

fn boot_line(kind: u32, r: u32, text: &[u8]) -> Reply {
    use busbar_plugin_abi::records::BootLineRec;
    let mut reply = Reply::new();
    reply
        .put_parts(
            tag::BOOT_LINE,
            &[
                zerocopy::IntoBytes::as_bytes(&BootLineRec { kind, _r: r }),
                text,
            ],
        )
        .unwrap();
    reply
}

/// D295: a narrate answer decodes to its lines in answer order; any other record, an unknown kind, a nonzero
/// `_r` or a line that is not UTF-8 refuses CONFIG.
#[test]
fn a_narrate_answer_decodes_in_order_and_refuses_anything_else() {
    use crate::instance::{decode_boot_lines, BootLine, BootLineKind};
    use busbar_plugin_abi::records::{BOOT_LINE_INFO, BOOT_LINE_STDERR};
    let mut answer = Vec::new();
    answer.extend_from_slice(boot_line(BOOT_LINE_STDERR, 0, b"lane fast").as_bytes());
    answer.extend_from_slice(boot_line(BOOT_LINE_INFO, 0, b"pool=p on_exhausted=queue").as_bytes());
    assert_eq!(
        decode_boot_lines(&answer, "plane.x").expect("decodes"),
        [
            BootLine {
                kind: BootLineKind::Stderr,
                text: Box::from("lane fast"),
            },
            BootLine {
                kind: BootLineKind::Info,
                text: Box::from("pool=p on_exhausted=queue"),
            },
        ]
    );
    assert!(decode_boot_lines(&[], "plane.x").expect("empty").is_empty());
    let mut text = Reply::new();
    text.put_text(tag::TEXT, "stray").unwrap();
    for bad in [
        boot_line(3, 0, b"x"),
        boot_line(BOOT_LINE_INFO, 1, b"x"),
        boot_line(BOOT_LINE_INFO, 0, &[0xff, 0xfe]),
        text,
    ] {
        let err = decode_boot_lines(bad.as_bytes(), "plane.x")
            .err()
            .expect("refused");
        assert!(matches!(
            err,
            crate::instance::OpenError::Config {
                code: busbar_plugin_abi::fail::refused::R_CONFIG,
                ..
            }
        ));
    }
}

/// D295: core hands a plane each lane's base URL without its userinfo, as the pieces either side of it.
#[test]
fn a_lane_url_loses_its_userinfo_and_nothing_else() {
    use crate::instance::without_userinfo;
    let shown = |url| {
        let (a, b) = without_userinfo(url);
        format!("{a}{b}")
    };
    assert_eq!(
        shown("https://user:pw@a.test:8443/v1?k=1"),
        "https://a.test:8443/v1?k=1"
    );
    assert_eq!(shown("https://a.test/v1/x@y"), "https://a.test/v1/x@y");
    assert_eq!(shown("http://a@b@c.test"), "http://c.test");
    assert_eq!(shown("https://a.test"), "https://a.test");
    assert_eq!(shown("unix:/run/s.sock"), "unix:/run/s.sock");
}
