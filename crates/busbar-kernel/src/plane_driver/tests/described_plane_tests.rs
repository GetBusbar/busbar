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
        price_optional: &[],
        classes: &[
            ("calls", "count"),
            ("bytes", "byte"),
            (PER_REQUEST, "count"),
        ],
        legacy: false,
        required_sections: &["providers"],
        record_attributes: &[("member", Served), ("group", Named)],
        protocols: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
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
        price_optional: &[],
        classes: &[(PER_SESSION, "count"), (PER_REQUEST, "count")],
        legacy: true,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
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
        price_optional: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[(MEMBER_SET_LABEL, "set"), (PRODUCER_DRIVE, "WidgetDrive")],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
    });
    assert_eq!(
        decl.metric_labels,
        [(MEMBER_SET_LABEL, "set"), (PRODUCER_DRIVE, "WidgetDrive")]
    );
}

/// The member-set facts an image states (`D_UPSTREAM_PATH`, `D_GROUP_PATH`, `D_WANT_KEY`, the
/// `noun.*` metric slots) are its row's; a plane that states a label word but no noun is read by
/// that word, and one that states neither by core's own words.
#[test]
fn a_described_plane_keeps_its_member_set_facts_and_words() {
    use busbar_contract::member_set::MemberSetWords;
    use busbar_contract::plane::metric_labels::{
        MEMBER_LABEL, MEMBER_SET_LABEL, NOUN_MEMBER_SET, NOUN_MEMBER_SETS,
    };
    let decl = described_plane(&DescribedPlane {
        instance: "probe-convoys",
        section: "fleet",
        kinds: &["convoy"],
        price_optional: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[
            (MEMBER_SET_LABEL, "convoy_label"),
            (MEMBER_LABEL, "truck"),
            (NOUN_MEMBER_SET, "convoy"),
            (NOUN_MEMBER_SETS, "convoys"),
        ],
        member_paths: &["/trucks/*"],
        set_paths: &["/convoys/*"],
        want_keys: &["payload_max"],
    });
    assert_eq!(decl.member_paths, ["/trucks/*"]);
    assert_eq!(decl.member_set_paths, ["/convoys/*"]);
    assert_eq!(decl.want_keys, ["payload_max"]);
    assert_eq!(
        decl.words,
        MemberSetWords {
            set: "convoy",
            sets: "convoys",
            member: "truck",
            members: "trucks",
        },
        "a noun slot wins over the label word; a label word's plural takes an `s`"
    );
    let plain = described_plane(&DescribedPlane {
        instance: "probe-plain",
        section: "probe-plain",
        kinds: &[],
        price_optional: &[],
        classes: &[],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
    });
    assert_eq!(plain.words, MemberSetWords::CORE);
    assert!(plain.member_paths.is_empty() && plain.member_set_paths.is_empty());
}

/// FC-r4: a plane's billable class is a unit name, and a limit or budget key resolves to a declared
/// class by its text (`governance::units::unit_name`), so a class outside the unit grammar
/// (`off_path::governance::units::is_unit_name`) would reach the fleet cap ledger's keys beside
/// its reserved entries (`#count`, `#requests`, `#spend`, each starting with `#`). The fold of the
/// plane list refuses one whatever registered the plane (an image's describe, `install_planes`,
/// `publish_planes`): at registration, never per request.
#[test]
#[should_panic(expected = "outside the unit grammar")]
fn a_plane_class_outside_the_unit_grammar_is_refused_where_the_plane_list_is_folded() {
    let decl = described_plane(&DescribedPlane {
        instance: "probe-hash-class",
        section: "probe_hash_class",
        kinds: &[],
        price_optional: &[],
        classes: &[("calls", "count"), ("#requests", "count")],
        legacy: false,
        required_sections: &[],
        record_attributes: &[],
        protocols: &[],
        metric_labels: &[],
        member_paths: &[],
        set_paths: &[],
        want_keys: &[],
    });
    // The fold returning at all is the red: the test then fails as `did not panic`.
    let _admitted = super::merged_boot_plane_decls(&[], &[], &[decl]);
}
