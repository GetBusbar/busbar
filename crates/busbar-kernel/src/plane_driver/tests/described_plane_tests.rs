// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R19: an admitted plane image's describe is its row in the plane list, built from what the image
//! stated and nothing core spells. Pure: no row is installed, so no other test's plane list moves.

use super::{described_plane, DescribedPlane, PER_REQUEST, PER_SESSION};

#[test]
fn a_described_plane_s_row_is_built_from_its_describe_alone() {
    let decl = described_plane(&DescribedPlane {
        instance: "probe-instance",
        section: "widgets",
        kinds: &["widget_server", "widget"],
        classes: &["calls", "bytes", PER_REQUEST],
        legacy: false,
    });
    assert_eq!(decl.key, "probe-instance");
    assert_eq!(decl.config_section, "widgets");
    assert_eq!(decl.scope_kinds, ["widget_server", "widget"]);
    assert_eq!(
        (decl.subject_noun, decl.admin_noun, decl.audit_kind),
        ("widget_server", "widget_server", "widget_server"),
        "one registration is named by the plane's first declared kind"
    );
    assert_eq!(decl.fee_units, [PER_REQUEST]);
    assert!(
        decl.billable_classes.is_empty(),
        "the declared money is judged from the describe once, not again from the row"
    );
    assert!(!decl.fallback);
    assert!(decl.door.is_none());
    assert!(
        (decl.claims)(&()).is_empty(),
        "a described row mounts nothing"
    );
    assert!((decl.admission)(&()).is_none());
}

#[test]
fn the_plane_declaring_legacy_names_is_the_fallback_and_a_kindless_one_is_named_by_its_section() {
    let decl = described_plane(&DescribedPlane {
        instance: "probe-legacy",
        section: "probe-legacy",
        kinds: &[],
        classes: &[PER_SESSION, PER_REQUEST],
        legacy: true,
    });
    assert!(decl.fallback);
    assert_eq!(decl.subject_noun, "probe-legacy");
    assert_eq!(decl.fee_units, [PER_REQUEST, PER_SESSION]);
}
