// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R19: an admitted plane image's describe is its row in the plane list, built from what the image
//! stated and nothing core spells. Pure: no row is installed, so no other test's plane list moves.

use super::{described_plane, BillableClass, DescribedPlane, PER_REQUEST, PER_SESSION};
use busbar_contract::plane::AttributeSource::{Named, Served};
use busbar_contract::plane::RecordAttribute;

#[test]
fn a_described_plane_s_row_is_built_from_its_describe_alone() {
    let decl = described_plane(&DescribedPlane {
        instance: "probe-instance",
        section: "widgets",
        kinds: &["widget_server", "widget"],
        classes: &[
            ("calls", "count"),
            ("bytes", "byte"),
            (PER_REQUEST, "count"),
        ],
        legacy: false,
        required_sections: &["providers"],
        record_attributes: &[("member", Served), ("group", Named)],
        dialects: &[],
        metric_labels: &[],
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
    assert_eq!(
        decl.billable_classes,
        [
            BillableClass {
                class: "calls",
                family: "count"
            },
            BillableClass {
                class: "bytes",
                family: "byte"
            },
            BillableClass {
                class: PER_REQUEST,
                family: "count"
            },
        ],
        "every declared usage class is billable, in declared order, with its unit family"
    );
    assert_eq!(
        decl.required_config_sections,
        ["providers"],
        "the sections it requires (D_REQUIRES_SECTION) are its row's required sections"
    );
    assert_eq!(
        decl.record_attributes,
        [
            RecordAttribute {
                name: "member",
                source: Served
            },
            RecordAttribute {
                name: "group",
                source: Named
            },
        ],
        "the record attributes are the declared ones, by their names, in declared order"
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
        classes: &[(PER_SESSION, "count"), (PER_REQUEST, "count")],
        legacy: true,
        required_sections: &[],
        record_attributes: &[],
        dialects: &[],
        metric_labels: &[],
    });
    assert!(decl.fallback);
    assert!(decl.required_config_sections.is_empty());
    assert_eq!(decl.subject_noun, "probe-legacy");
    assert_eq!(decl.fee_units, [PER_REQUEST, PER_SESSION]);
}

/// D287: the metric words an image states on core's series (`D_METRIC_LABEL`) are its row's, as
/// stated, so core reads them off the plane and spells none itself.
#[test]
fn a_described_plane_keeps_the_metric_words_it_states() {
    use busbar_contract::plane::metric_labels::{MEMBER_SET_LABEL, PRODUCER_DRIVE};
    let decl = described_plane(&DescribedPlane {
        instance: "probe-words",
        section: "probe-words",
        kinds: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        dialects: &[],
        metric_labels: &[(MEMBER_SET_LABEL, "set"), (PRODUCER_DRIVE, "WidgetDrive")],
    });
    assert_eq!(
        decl.metric_labels,
        [(MEMBER_SET_LABEL, "set"), (PRODUCER_DRIVE, "WidgetDrive")]
    );
}
