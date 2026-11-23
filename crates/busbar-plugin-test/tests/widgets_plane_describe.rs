// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The widgets plane (`fixtures/widgets_plane.rs`, GENERIC-UNITS f), admitted through the loader exactly as a
//! dropped-in plane is: it describes its two made-up count classes, its one money route charging both, and no
//! legacy name; it states the sum `widget_points` over both (D_UNIT_SUM), which installs, as the start stage installs
//! it, under the fixture's instance name; and none of the fixture's names holds a word of any plugin's vocabulary
//! (plugins.yaml).
//!
//! Its own binary: the image's one exported symbol (`busbar_plugin`) is this binary's own, as C-RENDEZVOUS's is.
#![forbid(unsafe_code)]

#[path = "fixtures/widgets_plane.rs"]
mod widgets_plane;

use busbar_kernel::governance::units::{
    declared_sums, install_unit_sums, is_sum, unit_name, UnitSum,
};
use busbar_plugin_abi::plane as p;
use busbar_plugin_loader::adapters::plane::UnitSumInfo;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use widgets_plane::{
    COUNT_HEADER, GADGETS, GROUP, INSTANCE, PATH, ROOT_TERM, ROUTE, WIDGETS, WIDGETS_EXPECTED,
    WIDGET_POINTS,
};

/// Every word of every `vocabulary:` list in the workspace's plugins.yaml.
fn vocabulary() -> Vec<String> {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins.yaml"))
            .expect("the workspace's plugins.yaml");
    manifest
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("vocabulary:"))
        .flat_map(|list| {
            list.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
                .map(|word| word.trim().trim_matches('"').to_owned())
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn the_widgets_plane_describes_its_two_classes() {
    let h = Harness::admit(widgets_plane::PLUGIN.plugin(), FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the widgets plane is admitted: {refusal:?}"));
    assert_eq!(
        INSTANCE, ROOT_TERM,
        "a booted node names the instance by its root term"
    );
    let port = h
        .open_plane(INSTANCE, b"{}")
        .unwrap_or_else(|error| panic!("the widgets plane opens: {error:?}"));

    // Its two classes, both counts: widgets expected once per request, gadgets settle-only.
    let classes: Vec<(&str, u32, Option<f64>)> = port
        .usage_classes()
        .iter()
        .map(|class| (&*class.class, class.unit, class.expected_units))
        .collect();
    assert_eq!(
        classes,
        [
            (WIDGETS, p::UNIT_COUNT, Some(WIDGETS_EXPECTED)),
            (GADGETS, p::UNIT_COUNT, None),
        ],
        "the widgets plane ledgers exactly its two count classes"
    );

    // Its one route, which moves money and charges both classes.
    let routes: Vec<(u32, &str)> = port
        .routes()
        .iter()
        .map(|route| (route.route, &*route.pattern))
        .collect();
    assert_eq!(routes, [(ROUTE, PATH)], "one route");
    let charged: Option<Vec<&str>> = port
        .route_charges(ROUTE)
        .map(|names| names.iter().map(|name| &**name).collect());
    assert_eq!(
        charged,
        Some(vec![WIDGETS, GADGETS]),
        "the route charges both classes"
    );

    // The sum the image states (D_UNIT_SUM), as the loader decoded it: one, over both classes.
    let describe = h
        .registry()
        .described(h.identity())
        .and_then(|described| described.plane_describe())
        .expect("the widgets plane's describe decodes under the plane rules");
    assert_eq!(
        describe.unit_sums,
        [UnitSumInfo {
            name: WIDGET_POINTS.into(),
            classes: [WIDGETS, GADGETS].map(Box::<str>::from).into(),
        }],
        "the widgets plane states exactly the sum widget_points = widgets + gadgets"
    );
    // Installed as the start stage installs a described sum (`publish_planes`): under the instance name, owning
    // the unqualified lanes only for a plane that states earlier names (this one states none).
    install_unit_sums(
        describe
            .unit_sums
            .iter()
            .map(|sum| UnitSum {
                name: sum.name.clone(),
                plane: INSTANCE.into(),
                fallback: !describe.legacy_classes.is_empty(),
                classes: sum.classes.iter().cloned().collect(),
            })
            .collect(),
    )
    .expect("widget_points is a legal sum");
    assert_eq!(unit_name(WIDGET_POINTS), Some(WIDGET_POINTS));
    assert!(is_sum(WIDGET_POINTS));
    assert!(
        declared_sums().iter().any(|sum| *sum.name == *WIDGET_POINTS
            && *sum.plane == *INSTANCE
            && !sum.fallback
            && sum.adds(WIDGETS)
            && sum.adds(GADGETS)),
        "widget_points adds both classes of the widgetry instance"
    );

    // No name of the fixture holds a plugin's vocabulary word.
    let words = vocabulary();
    assert!(!words.is_empty(), "plugins.yaml states vocabulary");
    for name in [
        ROOT_TERM,
        GROUP,
        PATH,
        COUNT_HEADER,
        WIDGETS,
        GADGETS,
        WIDGET_POINTS,
    ] {
        for word in &words {
            assert!(
                !name.contains(word.as_str()),
                "fixture name {name:?} holds the vocabulary word {word:?}"
            );
        }
    }
}
