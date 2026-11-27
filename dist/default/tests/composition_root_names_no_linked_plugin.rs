// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::Path;

mod generator {
    include!("../../../crates/busbar/src/linked_gen.rs");
}
use generator::linked_source;

#[test]
fn linked_min3_images_use_checked_admission_without_legacy_store_rows() {
    let manifest = r#"
[dependencies]
neutral-store = "1"
[features]
optional-image = []
[package.metadata.busbar.linked]
store = "neutral-store"
optional-image = "optional-plugin"
[package.metadata.busbar.linked-axes]
store = "min3-images"
optional-image = "min3-images"
"#;
    let (source, _) = linked_source(manifest, &|_| false);
    assert!(
        source.contains("admit_linked(&neutral_store::PLUGIN)"),
        "{source}"
    );
    assert!(!source.contains("optional_plugin"), "{source}");
    assert!(!source.contains("neutral_store::linked"), "{source}");
    assert!(!source.contains("neutral_store::STORE"), "{source}");
    assert!(!source.contains("neutral_store::door"), "{source}");
    let (enabled, _) = linked_source(manifest, &|_| true);
    assert!(
        enabled.contains("admit_linked(&optional_plugin::PLUGIN)"),
        "{enabled}"
    );
}

const CARRIER_MANIFEST: &str = r#"
[dependencies]
busbar-wire-a = "1"
busbar-wire-b = "1"
busbar-plain = "1"
[features]
wire-c = []
[package.metadata.busbar.linked]
wire-a = "busbar-wire-a"
wire-b = "busbar-wire-b"
wire-c = "busbar-wire-c"
plain = "busbar-plain"
[package.metadata.busbar.linked-axes]
wire-a = "min3-images"
wire-b = "min3-images"
wire-c = "min3-images"
plain = "egress"
[package.metadata.busbar.linked-entry]
wire-b = "busbar_wire_b::image"
[package.metadata.busbar.carriers]
http = "wire-a"
rtc = "wire-b"
framed-duplex = "wire-c"
"#;

fn carrier_row(constant: &str, entry: &str) -> String {
    format!(
        "    crate::root::min3_framers::LinkedCarrier {{ carrier: {constant}, \
         admit: || ::busbar_plugin_loader::admit::admit_linked(&{entry}::PLUGIN) }},\n"
    )
}

#[test]
fn the_generator_emits_one_carrier_pair_per_assigned_enabled_row() {
    assert_eq!(
        generator::carrier_rows(CARRIER_MANIFEST),
        vec![
            (
                "http".to_string(),
                "::busbar_ports::plane::core_carrier::HTTP",
                "wire-a".to_string()
            ),
            (
                "rtc".to_string(),
                "::busbar_plugin_sdk::plane::CARRIER_DATAGRAM",
                "wire-b".to_string()
            ),
            (
                "framed-duplex".to_string(),
                "::busbar_ports::plane::core_carrier::FRAMED_DUPLEX",
                "wire-c".to_string()
            ),
        ]
    );
    let (off, _) = linked_source(CARRIER_MANIFEST, &|_| false);
    let table = "static LINKED_CARRIERS: &[crate::root::min3_framers::LinkedCarrier] = &[\n";
    let at = off
        .find(table)
        .unwrap_or_else(|| panic!("no carrier table: {off}"));
    let rows = &off[at + table.len()..];
    let rows = &rows[..rows.find("];\n").expect("the table closes")];
    assert_eq!(
        rows,
        carrier_row("::busbar_ports::plane::core_carrier::HTTP", "busbar_wire_a")
            + &carrier_row(
                "::busbar_plugin_sdk::plane::CARRIER_DATAGRAM",
                "busbar_wire_b::image"
            ),
        "a disabled row assigns nothing; an entry override names the header's module"
    );
    let (on, _) = linked_source(CARRIER_MANIFEST, &|_| true);
    assert!(
        on.contains(&carrier_row(
            "::busbar_ports::plane::core_carrier::FRAMED_DUPLEX",
            "busbar_wire_c"
        )),
        "{on}"
    );

    let unstated = CARRIER_MANIFEST
        .split("[package.metadata.busbar.carriers]")
        .next()
        .expect("the manifest head");
    assert!(generator::carrier_rows(unstated).is_empty());
    let (none, _) = linked_source(unstated, &|_| true);
    assert!(none.contains(&format!("{table}];\n")), "{none}");
}

/// A carrier may name its row by package (`busbar-...`), the spelling a build that excludes the plugin drops with its
/// other rows (the FIPS repository's `ci/exclude-plugins.sh`); the generator reads it as the row it names.
#[test]
fn a_carrier_may_name_its_row_by_package_and_the_two_spellings_are_one_row() {
    let by_package = CARRIER_MANIFEST
        .replace("http = \"wire-a\"", "http = \"busbar-wire-a\"")
        .replace("rtc = \"wire-b\"", "rtc = \"busbar-wire-b\"");
    assert_eq!(
        generator::carrier_rows(&by_package),
        generator::carrier_rows(CARRIER_MANIFEST),
        "a package names the same rows as their keys"
    );
    let (by_key, _) = linked_source(CARRIER_MANIFEST, &|_| true);
    let (by_name, _) = linked_source(&by_package, &|_| true);
    assert_eq!(
        by_name, by_key,
        "the generated source does not depend on the spelling"
    );
    let twice = CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "rtc = \"busbar-wire-a\"");
    assert!(
        std::panic::catch_unwind(|| generator::carrier_rows(&twice)).is_err(),
        "one row under two carriers is refused whichever spelling names it"
    );
}

#[test]
fn the_generator_refuses_a_bad_carrier_table() {
    for (why, broken) in [
        (
            "an unknown carrier key",
            CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "stdio = \"wire-b\""),
        ),
        (
            "a carrier stated twice",
            CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "rtc = \"wire-b\"\nhttp = \"wire-b\""),
        ),
        (
            "a row that is not a MIN-3 image",
            CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "rtc = \"plain\""),
        ),
        (
            "a row that is not linked",
            CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "rtc = \"nowhere\""),
        ),
        (
            "one row under two carriers",
            CARRIER_MANIFEST.replace("rtc = \"wire-b\"", "rtc = \"wire-a\""),
        ),
        (
            "a stated table with no row",
            CARRIER_MANIFEST.replace(
                "http = \"wire-a\"\nrtc = \"wire-b\"\nframed-duplex = \"wire-c\"\n",
                "",
            ),
        ),
    ] {
        let refused = std::panic::catch_unwind(|| linked_source(&broken, &|_| true));
        assert!(refused.is_err(), "{why} must be refused:\n{broken}");
    }
}

#[test]
fn the_manifest_carrier_table_names_only_linked_images() {
    let manifest = read("Cargo.toml");
    let rows = generator::carrier_rows(&manifest);
    let (all, _) = linked_source(&manifest, &|_: &str| true);
    assert!(
        all.contains("static LINKED_CARRIERS: &[crate::root::min3_framers::LinkedCarrier] = &["),
        "{all}"
    );
    assert_eq!(
        all.matches("crate::root::min3_framers::LinkedCarrier { carrier:")
            .count(),
        rows.len(),
        "every assigned row is linked in the build with every feature on"
    );
    assert!(
        !manifest.contains("connector-door"),
        "the retired axis word selects nothing and is refused"
    );
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn the_generator_emits_the_enabled_rows_in_manifest_order() {
    let manifest = r#"
[features]
one = []
two = []
three = []
four = []
unit-a = []
unit-b = []

[package.metadata.busbar.linked]
one = "busbar-first"
two = "busbar-second"
three = "busbar-third"
four = "busbar-fourth"

[package.metadata.busbar.linked-axes]
one = "min3-images"
two = "min3-images egress"
three = "min3-images egress"
four = "min3-images"

[package.metadata.busbar.linked-entry]
busbar-third = "crate::root::third_half"

[package.metadata.busbar.root-units]
unit-a = "alpha"
unit-b = "beta"
"#;
    let enabled = |f: &str| matches!(f, "one" | "three" | "four" | "unit-b");
    let (out, cfgs) = linked_source(manifest, &enabled);
    let admit = |entry: &str| format!("admit_linked(&{entry}::PLUGIN)");
    let first = out
        .find(&admit("busbar_first"))
        .expect("the first row is in the image table");
    let third = out
        .find(&admit("crate::root::third_half"))
        .expect("the third row is in the image table, under its entry override");
    let fourth = out
        .find(&admit("busbar_fourth"))
        .expect("the fourth row is in the image table");
    assert!(first < third && third < fourth, "manifest order: {out}");
    assert!(
        !out.contains("busbar_second"),
        "a disabled row is emitted: {out}"
    );
    assert_eq!(
        out.matches("crate::root::linked::LinkedImage {").count(),
        3,
        "one image row per enabled row: {out}"
    );
    assert!(
        !out.contains("protocols:") && !out.contains("::PROTOCOLS"),
        "executable codec declarations must not enter the shipping linked table: {out}"
    );
    assert!(
        !out.contains("plane_doors") && !out.contains("hot_planes"),
        "no door or HOT plane lane remains in the linked table: {out}"
    );
    assert!(out.contains("    &crate::root::beta::ROOT_UNIT,\n];"));
    assert!(
        !out.contains("alpha"),
        "a disabled root unit is emitted: {out}"
    );
    assert_eq!(
        cfgs,
        vec!["linked_egress"],
        "only the seam an ENABLED entry drives"
    );

    for broken in [
        manifest.replace("three = []\n", ""),
        manifest.replace("three = \"min3-images egress\"\n", ""),
        manifest.replace("min3-images egress\"\nfour", "min3-images teleport\"\nfour"),
        manifest.replace("four = \"min3-images\"", "four = \"hot-plane\""),
    ] {
        let refused = std::panic::catch_unwind(|| linked_source(&broken, &enabled));
        assert!(refused.is_err(), "must be refused:\n{broken}");
    }
}

#[test]
fn the_generator_refuses_the_retired_body_arrival_axis() {
    let manifest = r#"
[features]
plane = []
[package.metadata.busbar.linked]
plane = "busbar-example"
[package.metadata.busbar.linked-axes]
plane = "plane-door body-ingress"
"#;
    let refused = std::panic::catch_unwind(|| linked_source(manifest, &|_| true));
    assert!(
        refused.is_err(),
        "a body-arrival callback bypasses the plane door"
    );
}

#[test]
fn the_generator_refuses_every_retired_axis() {
    assert!(
        !generator::RETIRED_AXES.contains(&"min3-images"),
        "the one live axis is never retired"
    );
    for axis in generator::RETIRED_AXES {
        let manifest = format!(
            "[features]\nrow = []\n[package.metadata.busbar.linked]\nrow = \"busbar-example\"\n\
             [package.metadata.busbar.linked-axes]\nrow = \"min3-images {axis}\"\n"
        );
        let refused = std::panic::catch_unwind(|| linked_source(&manifest, &|_| true)).expect_err(
            &format!("a row on the retired `{axis}` axis must be refused"),
        );
        let message = refused
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| refused.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default();
        assert!(
            message.contains("`row`") && message.contains(&format!("`{axis}`")),
            "the refusal names the row and the axis `{axis}`: {message}"
        );
    }
}

/// Every plane the manifest links is a MIN-3 image: its row is on `min3-images` and its entry is in the generated
/// image table. The source states no plane-door table.
#[test]
fn the_manifest_links_a_plane_through_its_door() {
    let manifest = read("Cargo.toml");
    let declared = manifest
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .find(|l| l.contains("plane_doors") || l.contains("plane-doors"));
    assert!(
        declared.is_none(),
        "the manifest still declares a plane-door table: {declared:?}"
    );
    let (all, _) = linked_source(&manifest, &|_: &str| true);
    assert!(
        !all.contains("plane_doors"),
        "the generated source carries a plane-door table:\n{all}"
    );
    let sections = generator::metadata_map(&manifest, "package.metadata.busbar.linked-section");
    assert!(!sections.is_empty(), "no linked plane declares a section");
    for (row, section) in sections {
        let admit = linked_admit(&manifest, &row);
        assert!(
            all.contains(&admit),
            "the plane `{row}` (section `{section}`) is not in the generated image table (wanted `{admit}`):\n{all}"
        );
    }
}

/// The generated image-table admission of one linked row.
fn linked_admit(manifest: &str, row: &str) -> String {
    let plugins = generator::metadata_map(manifest, "package.metadata.busbar.linked");
    let axes = generator::metadata_map(manifest, "package.metadata.busbar.linked-axes");
    let entries = generator::metadata_map(manifest, "package.metadata.busbar.linked-entry");
    let krate = plugins
        .iter()
        .find(|(feature, _)| feature == row)
        .map(|(_, krate)| krate.clone())
        .unwrap_or_else(|| panic!("`{row}` has no linked row"));
    assert!(
        axes.iter().any(|(feature, list)| feature == row
            && list.split_whitespace().any(|axis| axis == "min3-images")),
        "`{row}` is not a `min3-images` row"
    );
    let entry = entries
        .iter()
        .find(|(key, _)| key == row)
        .or_else(|| entries.iter().find(|(key, _)| *key == krate))
        .map_or_else(|| generator::ident(&krate), |(_, path)| path.clone());
    format!("admit_linked(&{entry}::PLUGIN)")
}

#[test]
fn no_fold_switch_remains_and_the_default_build_links_every_plane() {
    let manifest = read("Cargo.toml");
    // A manifest with no `default = [` line states the empty default set: the build links its required
    // dependencies' rows only.
    let default: Vec<String> = manifest
        .lines()
        .find_map(|l| l.trim().strip_prefix("default = ["))
        .map(|list| {
            list.split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let switches: Vec<String> = manifest
        .lines()
        .filter_map(|l| l.trim().split_once(" = ["))
        .map(|(name, _)| name.trim().to_string())
        .filter(|name| name.ends_with("-on-driver"))
        .collect();
    assert!(
        switches.is_empty(),
        "a development-only fold switch is still stated: {switches:?}"
    );

    let rows: Vec<(String, Vec<String>)> = manifest
        .split("\n[features]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("the manifest states a `[features]` table")
        .lines()
        .filter_map(|l| l.split_once(" = ["))
        .map(|(name, list)| {
            let on = list
                .split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_string)
                .collect();
            (name.trim().to_string(), on)
        })
        .collect();
    let mut resolved = default;
    let mut at = 0;
    while at < resolved.len() {
        let implied: Vec<String> = rows
            .iter()
            .filter(|(name, _)| *name == resolved[at])
            .flat_map(|(_, on)| on.iter().cloned())
            .filter(|f| !f.contains(':') && !f.contains('/') && !resolved.contains(f))
            .collect();
        resolved.extend(implied);
        at += 1;
    }
    let (shipped, _) = linked_source(&manifest, &|f: &str| resolved.iter().any(|d| d == f));
    let sections = generator::metadata_map(&manifest, "package.metadata.busbar.linked-section");
    assert!(!sections.is_empty(), "no linked plane declares a section");
    let missing: Vec<&String> = sections
        .iter()
        .map(|(row, _)| row)
        .filter(|row| !shipped.contains(&linked_admit(&manifest, row)))
        .collect();
    assert!(
        missing.is_empty(),
        "the default build does not link these planes: {missing:?}"
    );
}

#[test]
fn every_declared_build_cfg_is_set_by_some_feature_set() {
    // Every cfg rule only ever turns on as features are added, so the build with every feature
    // on is the union of every feature set: a declared cfg it leaves off is off in every build,
    // and the code it gates runs nowhere.
    let manifest = read("Cargo.toml");
    let never: Vec<String> = generator::build_cfgs(&manifest, &|_| true)
        .into_iter()
        .filter(|(_, on)| !on)
        .map(|(cfg, _)| cfg)
        .collect();
    assert!(
        never.is_empty(),
        "declared cfgs that no feature set of this distribution sets (the code they gate runs \
         in no build): {never:?}"
    );
}

#[test]
fn a_build_cfg_follows_the_rows_that_drive_it() {
    let manifest = r#"
[features]
one = []
two = []

[package.metadata.busbar.linked]
one = "busbar-first"
two = "busbar-second"

[package.metadata.busbar.linked-axes]
one = "min3-images egress"
two = "min3-images"

[package.metadata.busbar.linked-section]
one = "pools"
two = "tools"
"#;
    let on = |enabled: &dyn Fn(&str) -> bool, name: &str| {
        generator::build_cfgs(manifest, enabled)
            .into_iter()
            .find(|(cfg, _)| cfg == name)
            .map(|(_, on)| on)
    };
    assert_eq!(on(&|f| f == "one", "linked_axis_min3_images"), Some(true));
    assert_eq!(on(&|_| false, "linked_axis_min3_images"), Some(false));
    assert_eq!(on(&|f| f == "one", "linked_section_pools"), Some(true));
    assert_eq!(on(&|f| f == "one", "linked_section_tools"), Some(false));
    assert_eq!(on(&|_| true, "linked_section_tools"), Some(true));
    assert_eq!(on(&|f| f == "one", "linked_egress"), Some(true));
    let unseamed = manifest.replace("min3-images egress", "min3-images");
    assert!(
        !generator::build_cfgs(&unseamed, &|_| true)
            .iter()
            .any(|(cfg, _)| cfg == "linked_egress"),
        "a seam no row drives is not declared"
    );
}

#[test]
fn required_min3_row_has_its_axis_and_section_without_a_cargo_feature() {
    let manifest = "[dependencies]\nimage = { path = 'image' }\n[package.metadata.busbar.linked]\nseat = \"image\"\n[package.metadata.busbar.linked-axes]\nseat = \"min3-images\"\n[package.metadata.busbar.linked-section]\nseat = \"pools\"";
    let cfgs = generator::build_cfgs(manifest, &|_| false);
    for cfg in ["linked_axis_min3_images", "linked_section_pools"] {
        assert!(cfgs.contains(&(cfg.to_owned(), true)));
    }
}

const SCHEME_PORT_MANIFEST: &str = r#"
[package.metadata.busbar.scheme-ports]
neutral-a = "alpha:1 beta+x.y-z:65535"
neutral-b = "gamma2:2"
"#;

/// DEFAULT-PORTS (2A-move 22:38): the scheme ports are each plugin's distribution entry data, read into the one
/// `SCHEME_PORTS` table the root hands the upgrade, in manifest order.
#[test]
fn the_generator_reads_each_plugin_entrys_scheme_ports() {
    assert_eq!(
        generator::scheme_port_rows(SCHEME_PORT_MANIFEST),
        vec![
            ("neutral-a".to_owned(), "alpha".to_owned(), 1),
            ("neutral-a".to_owned(), "beta+x.y-z".to_owned(), 65535),
            ("neutral-b".to_owned(), "gamma2".to_owned(), 2),
        ]
    );
    let (source, _) = linked_source(SCHEME_PORT_MANIFEST, &|_| false);
    assert!(
        source.contains(
            "static SCHEME_PORTS: &[(&str, u16)] = &[\n    (\"alpha\", 1),\n    (\"beta+x.y-z\", 65535),\n    \
             (\"gamma2\", 2),\n];\n"
        ),
        "{source}"
    );
    let (none, _) = linked_source("", &|_| false);
    assert!(
        none.contains("static SCHEME_PORTS: &[(&str, u16)] = &[\n];\n"),
        "no table: no scheme has a port, {none}"
    );
}

#[test]
fn the_generator_refuses_a_bad_scheme_port_row() {
    for (why, broken) in [
        (
            "no port",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "gamma2"),
        ),
        (
            "port 0",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "gamma2:0"),
        ),
        (
            "a port past 65535",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "gamma2:65536"),
        ),
        (
            "a port that is not digits",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "gamma2:+2"),
        ),
        (
            "an upper-case scheme",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "Gamma2:2"),
        ),
        (
            "a scheme that does not start with a letter",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "2gamma:2"),
        ),
        (
            "a scheme stated twice",
            SCHEME_PORT_MANIFEST.replace("gamma2:2", "alpha:2"),
        ),
        (
            "a row stating no pair",
            SCHEME_PORT_MANIFEST.replace("\"gamma2:2\"", "\"\""),
        ),
    ] {
        let refused = std::panic::catch_unwind(|| generator::scheme_port_rows(&broken));
        assert!(refused.is_err(), "{why} must be refused:\n{broken}");
    }
}

/// DEFAULT-PORTS d2 (2A-sec+2A-move 23:01): "an absent table means zero rows, allowed (URLs left as written +
/// report), never refused." No `[package.metadata.busbar.scheme-ports]`, the header alone, or the header over
/// comments alone is zero rows and an empty `SCHEME_PORTS`, never a refused build.
#[test]
fn an_absent_or_empty_scheme_port_table_is_zero_rows_never_refused() {
    for (why, manifest) in [
        ("no table", ""),
        ("the header alone", "[package.metadata.busbar.scheme-ports]\n"),
        (
            "the header over comments alone",
            "[package.metadata.busbar.scheme-ports]\n# no row\n\n[package.metadata.busbar.after]\nk = \"v\"\n",
        ),
    ] {
        let rows = std::panic::catch_unwind(|| generator::scheme_port_rows(manifest));
        assert!(rows.is_ok(), "{why}: zero rows, never refused");
        assert_eq!(rows.ok(), Some(Vec::new()), "{why}: zero rows");
        let source = std::panic::catch_unwind(|| linked_source(manifest, &|_| true).0);
        assert!(source.is_ok(), "{why}: the build is never refused");
        assert!(
            source
                .unwrap_or_default()
                .contains("static SCHEME_PORTS: &[(&str, u16)] = &[\n];\n"),
            "{why}: an empty SCHEME_PORTS"
        );
    }
}

/// DEFAULT-PORTS d2 (2A-sec+2A-move 23:01): "it is upgrade data for any 1.5.5 config, so an exclude list (FIPS)
/// never filters it". The rows are read from the table alone: the same whatever features the build enables, and
/// whether or not the plugin a row is keyed by is linked at all (its dependency, feature and linked rows gone, as
/// a build that excludes it has them).
#[test]
fn the_scheme_port_rows_are_the_same_whatever_the_build_links_or_excludes() {
    let linked = format!(
        "[features]\nneutral-a = []\n[package.metadata.busbar.linked]\nneutral-a = \"neutral-a\"\n\
         [package.metadata.busbar.linked-axes]\n\
         neutral-a = \"min3-images\"\n{SCHEME_PORT_MANIFEST}"
    );
    let rows = generator::scheme_port_rows(SCHEME_PORT_MANIFEST);
    assert_eq!(rows.len(), 3);
    assert_eq!(
        generator::scheme_port_rows(&linked),
        rows,
        "the plugin linked or not: the same rows"
    );
    let table = |source: &str| {
        let start = source
            .find("static SCHEME_PORTS")
            .expect("SCHEME_PORTS is generated");
        let end = start + source[start..].find("];\n").expect("SCHEME_PORTS ends");
        source[start..end].to_owned()
    };
    let enabled = table(&linked_source(&linked, &|_| true).0);
    assert_eq!(
        table(&linked_source(&linked, &|_| false).0),
        enabled,
        "the plugin's feature off: the same SCHEME_PORTS"
    );
    assert_eq!(
        table(&linked_source(SCHEME_PORT_MANIFEST, &|_| false).0),
        enabled,
        "the plugin excluded (no dependency, feature or linked row): the same SCHEME_PORTS"
    );
}
