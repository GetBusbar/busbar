// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-3 (DESIGN-REFINE PROVIDERS recommendation 2): a provider entry's `protocol` names exactly one
//! plane, so a dialect word (`D_PROVIDER_PROTOCOL`) is declared by one admitted plane only. An image whose
//! word another admitted image already declares is refused, naming both images and the word. The
//! stub planes here state only what a describe states; the admission reads nothing else, so a
//! linked image and a dropped-in one meet the same refusal. Pure: no plane list is installed.

use busbar_plugin_loader::adapters::plane::{decode_describe, DescribeInvalid};
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};

use super::{DescribedPlane, ProtocolWords};

/// A stub plane image admitted as `instance`, declaring `dialects` and nothing else.
fn stub<'a>(instance: &'a str, protocols: &'a [&'a str]) -> DescribedPlane<'a> {
    DescribedPlane {
        instance,
        section: instance,
        kinds: &[],
        price_optional: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
        protocols,
    }
}

#[test]
fn a_second_plane_declaring_an_admitted_dialect_word_is_refused_naming_both_and_the_word() {
    let mut words = ProtocolWords::default();
    words
        .admit(&stub("stub-a", &["x", "a-only"]))
        .expect("the first plane declaring `x` is admitted");
    let refusal = words
        .admit(&stub("stub-b", &["b-only", "x"]))
        .expect_err("a second plane declaring `x` is refused");
    assert_eq!(
        refusal,
        "CONFIG: admitted planes `stub-a` and `stub-b` both declare the protocol `x`; a provider's \
         `protocol` names exactly one plane, so a protocol word may be declared by one admitted \
         plane only"
    );
    // The refused image recorded nothing: its own words stay free for a later image.
    words
        .admit(&stub("stub-c", &["b-only"]))
        .expect("a refused image's words were not recorded");
}

#[test]
fn planes_with_disjoint_dialect_words_are_all_admitted() {
    let mut words = ProtocolWords::default();
    words
        .admit(&stub("stub-a", &["x", "y"]))
        .expect("the first plane is admitted");
    words
        .admit(&stub("stub-b", &["z"]))
        .expect("a plane with disjoint words is admitted");
    words
        .admit(&stub("stub-c", &[]))
        .expect("a plane declaring no dialect is admitted");
}

#[test]
fn one_image_declaring_a_dialect_word_twice_stays_describe_invalid() {
    let describe = |words: &[&str]| {
        let mut r = Reply::new();
        for word in words {
            r.put_text(t::D_PROVIDER_PROTOCOL, word).unwrap();
        }
        decode_describe(Records::new(r.as_bytes()), p::ALL, 0).map(|d| d.protocols.len())
    };
    assert_eq!(describe(&["x"]), Ok(1));
    assert_eq!(
        describe(&["x", "x"]),
        Err(DescribeInvalid("describe.provider_protocol"))
    );
}
