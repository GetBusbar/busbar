// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E01-C4 (NEEDS ARCH-E01 385 b): an unqualified 1.5.5 lane belongs to the one plane that declares any
//! D_LEGACY_CLASS, so a second plane image declaring one is refused at registry add.

use super::*;
use crate::admit::Signer;

fn plane(legacy: bool) -> Described {
    let mut items = Vec::new();
    if legacy {
        items.push((busbar_plugin_abi::plane::tag::D_LEGACY_CLASS, Vec::new()));
    }
    Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items,
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

fn builder() -> ImagesBuilder {
    ImagesBuilder::new(
        &busbar_plugin_abi::host_side::host_vt::HOST,
        Arc::new(SlotTable::new()),
        Ceilings::DEFAULT,
    )
}

#[test]
fn a_second_plane_declaring_a_legacy_class_is_refused() {
    let mut images = builder();
    images
        .admit_described("models", &[0; 64], &[], Signer::Linked, plane(true))
        .expect("the first plane declaring D_LEGACY_CLASS admits");
    images
        .admit_described("tools", &[0; 64], &[], Signer::Linked, plane(false))
        .expect("a plane declaring none admits beside it");
    let refused = images
        .admit_described("other", &[0; 64], &[], Signer::Linked, plane(true))
        .expect_err("a second plane declaring D_LEGACY_CLASS is refused");
    assert_eq!(
        (refused.code, refused.field),
        (RefusalCode::DescribeInvalid, "describe.legacy_class")
    );
    assert!(refused.have.contains("`models`"), "{}", refused.have);
    let images = images.finish();
    assert_eq!(images.identities().count(), 2);
}
