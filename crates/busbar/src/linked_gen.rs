// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// THE LINKED-TABLE GENERATOR, shared VERBATIM between `build.rs` (which `include!`s this file and
// writes `$OUT_DIR/linked.rs` with it) and tests/composition_root_names_no_linked_plugin.rs (which
// includes it to read the same tables and to assert what it decides). Plain and dependency-free,
// because a build script has no dependencies to lean on.
//
// The composition root names no plugin. Which plugins a build links is DATA in `Cargo.toml`:
//
//   [package.metadata.busbar.linked]        <cargo feature> = "<plugin crate>"   (registration order;
//                                            a row whose crate is a NON-OPTIONAL dependency is linked
//                                            in every build and its key only names the row)
//   [package.metadata.busbar.linked-axes]   <row key> = "<axis> <axis> …"        (what it registers)
//   [package.metadata.busbar.linked-entry]  "<plugin crate>" or <row key> = "<entry module>" (when
//                                            the entry is not `<crate>::linked`: its kernel-typed
//                                            half lives in the root, or one crate carries several
//                                            rows)
//   [package.metadata.busbar.root-units]    <cargo feature> = "<root module>"    (`ROOT_UNIT` of
//                                            `crate::root::<module>`, in order; the row keyed
//                                            `node` is the node's own unit, in every build)
//   [package.metadata.busbar.linked-name]   <row key> = "<registry key>"         (the key an `auths`
//                                            row answers on the auth axis, and every surface prints;
//                                            for a `hooks` row, the name the admin surface prints)
//   [package.metadata.busbar.linked-canonical] <row key> = "<manifest name>"     (an `auths` row's
//                                            CANONICAL name, when it is not its key: the manifest
//                                            name its signed tarball states, plugins.yaml
//                                            `manifest_name`; config may name the row by either)
//   [package.metadata.busbar.carriers]      <carrier> = "<row key>"              (which linked MIN-3
//                                            image carries each outbound carrier, one key per
//                                            row of [`CARRIER_KEYS`]; see [`carrier_rows`])
//   [package.metadata.busbar.installed-carriers] <carrier> = "<image identity>"  (a carrier supplied
//                                            by a separately installed transport image, when it is
//                                            installed; see [`installed_carrier_rows`])
//   [package.metadata.busbar.client-credentials] fields = "<field> <field> …"  (the request head fields
//                                            beyond core's own a client presents a credential in;
//                                            `STATED_CLIENT_CREDENTIALS`, every build)
//   [package.metadata.busbar.operator-auth] retired_header = "<header>"         (the header the operator
//                                            credential was presented in before 1.6.0: refused naming
//                                            Bearer, never a carrier; `OPERATOR_RETIRED_HEADER`)
//
// and this turns the rows whose feature is ENABLED into `extern crate <crate> as _;` lines, one table
// per registration axis over each entry module's item for that axis (the `LINKED` value), the cfgs
// of the root-bound seams some enabled entry drives, and the `ROOT_UNITS` table. The composition root
// is the one crate that generates a linked table: no cleanliness crate has a build script that names
// a plugin, and their tests link the kernel's kind-neutral doubles instead.

pub const NODE_UNIT: &str = "node";

pub const AXES: &[(&str, &str, &str)] = &[
    ("protocols", "protocols", "PROTOCOLS"),
    ("protocol-seams", "protocol_seams", "install_protocol_seams"),
    ("on-host", "on_host", "on_host"),
    ("compose", "compose", "compose"),
];

const CLAIMS_AXIS: &str = "claims";

const MIN3_AXIS: &str = "min3-images";

/// The axes of the old plugin interface (each linked a crate's memory-ABI `door`), retired with it: a
/// row still on one is a manifest that predates the cut, refused rather than silently dropped. Every
/// plugin links as a MIN-3 image on `min3-images`. The generator axes no manifest row uses (`protocols`,
/// `protocol-seams`, `diagnostics`, `on-host`, `compose`, `plane`, `claims`) are retired the same way: one arrival
/// interface (ONE-PATH.md).
pub const RETIRED_AXES: &[&str] = &[
    "stores",
    "transport",
    "transport-door",
    "plane-door",
    "export-doors",
    "auths",
    "protocols",
    "protocol-seams",
    "diagnostics",
    "on-host",
    "compose",
    "plane",
    "claims",
];

/// The manifest table that assigns the outbound carriers.
pub const CARRIERS_TABLE: &str = "package.metadata.busbar.carriers";

/// Each key of [`CARRIERS_TABLE`] and the path of the carrier constant it names (a `core_carrier` constant, or the
/// datagram carrier constant of the plane ABI). A key is core's own word for the carrier, by its framing, as
/// `root::min3_framers` `CARRIERS` names it, never a transport's protocol: which image carries it is the manifest's
/// data, and what that image frames is its own declaration. The child-process carrier is core's own and has no key.
#[rustfmt::skip]
pub const CARRIER_KEYS: &[(&str, &str)] = &[
    ("http", "::busbar_ports::plane::core_carrier::HTTP"),
    ("framed-messages", "::busbar_ports::plane::core_carrier::FRAMED_MESSAGES"),
    ("framed-duplex", "::busbar_ports::plane::core_carrier::FRAMED_DUPLEX"),
    ("rtc", "::busbar_plugin_sdk::plane::CARRIER_DATAGRAM"),
];

/// The carrier constant [`CARRIER_KEYS`] names for `key` of `table`. Refused: a key that is no carrier (the
/// message lists the carriers [`CARRIER_KEYS`] holds).
fn carrier_constant(table: &str, key: &str) -> &'static str {
    CARRIER_KEYS
        .iter()
        .find(|(word, _)| *word == key)
        .map(|(_, constant)| *constant)
        .unwrap_or_else(|| {
            let known: Vec<String> = CARRIER_KEYS
                .iter()
                .map(|(word, _)| format!("`{word}`"))
                .collect();
            panic!(
                "Cargo.toml: `[{table}]` names an unknown carrier `{key}` (the carriers are {})",
                known.join(", ")
            )
        })
}

/// THE CARRIER TABLE: `(key, carrier constant, row key)` for each row of [`CARRIERS_TABLE`], in manifest order. The
/// build's assignment of the one image that carries each outbound carrier, stated in packaging (as
/// `operator-auth` states the operator credential's row) so the root's source names no transport. Refused: an
/// unknown key, a key stated twice, a value that is not a `linked` row on the `min3-images` axis (only an admitted
/// image has a header to admit), and one row under two keys (one image frames one carrier). No table: no carrier
/// is assigned.
///
/// A value names the row by its key or by its package (`<carrier> = "busbar-<package>"`); the package spelling is
/// the one a build that excludes the plugin finds and drops with the plugin's other rows (the FIPS repository's
/// `ci/exclude-plugins.sh` deletes a row naming `busbar-<package>`). The returned row is always the key.
pub fn carrier_rows(manifest: &str) -> Vec<(String, &'static str, String)> {
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let axes = metadata_map(manifest, "package.metadata.busbar.linked-axes");
    let mut out: Vec<(String, &'static str, String)> = Vec::new();
    for (key, named) in metadata_map(manifest, CARRIERS_TABLE) {
        let row = plugins
            .iter()
            .find(|(feature, krate)| *feature == named || *krate == named)
            .map_or(named, |(feature, _)| feature.clone());
        let constant = carrier_constant(CARRIERS_TABLE, &key);
        assert!(
            !out.iter().any(|(k, _, _)| *k == key),
            "Cargo.toml: `[{CARRIERS_TABLE}]` states the carrier `{key}` twice"
        );
        let on_min3 = plugins.iter().any(|(feature, _)| *feature == row)
            && axes.iter().any(|(feature, list)| {
                *feature == row && list.split_whitespace().any(|axis| axis == MIN3_AXIS)
            });
        assert!(
            on_min3,
            "Cargo.toml: carrier `{key}` names `{row}`, which is not a linked row on the `{MIN3_AXIS}` axis"
        );
        if let Some((other, _, _)) = out.iter().find(|(_, _, r)| *r == row) {
            panic!(
                "Cargo.toml: `{row}` is named for two carriers, `{other}` and `{key}`: one image frames one carrier"
            );
        }
        out.push((key, constant, row));
    }
    out
}

/// The manifest table that assigns an outbound carrier to a SEPARATELY INSTALLED transport image (owner ruling:
/// former built-in transports are separate plugins this distribution does not link).
pub const INSTALLED_CARRIERS_TABLE: &str = "package.metadata.busbar.installed-carriers";

/// THE INSTALLED CARRIER TABLE: `(key, carrier constant, image identity)` for each row of
/// [`INSTALLED_CARRIERS_TABLE`], in manifest order. The value is the identity (the stamp name, its package name)
/// of a transport image the deployment installs beside the binary, never a linked row: the carrier is supplied
/// exactly when an admitted image of that identity is installed, and has no supplier otherwise. Refused: an
/// unknown key, a key stated twice, an empty identity, a value that names a linked row (a linked image is
/// assigned in [`CARRIERS_TABLE`]), a carrier [`CARRIERS_TABLE`] also assigns, and one identity under two keys
/// (one image frames one carrier).
pub fn installed_carrier_rows(manifest: &str) -> Vec<(String, &'static str, String)> {
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let linked = carrier_rows(manifest);
    let mut out: Vec<(String, &'static str, String)> = Vec::new();
    for (key, identity) in metadata_map(manifest, INSTALLED_CARRIERS_TABLE) {
        let constant = carrier_constant(INSTALLED_CARRIERS_TABLE, &key);
        assert!(
            !out.iter().any(|(k, _, _)| *k == key),
            "Cargo.toml: `[{INSTALLED_CARRIERS_TABLE}]` states the carrier `{key}` twice"
        );
        assert!(
            !identity.is_empty(),
            "Cargo.toml: `[{INSTALLED_CARRIERS_TABLE}]` carrier `{key}` names no image"
        );
        assert!(
            !plugins
                .iter()
                .any(|(feature, krate)| *feature == identity || *krate == identity),
            "Cargo.toml: installed carrier `{key}` names `{identity}`, a linked row: assign it in `[{CARRIERS_TABLE}]`"
        );
        assert!(
            !linked.iter().any(|(k, _, _)| *k == key),
            "Cargo.toml: carrier `{key}` is assigned in both `[{CARRIERS_TABLE}]` and `[{INSTALLED_CARRIERS_TABLE}]`"
        );
        if let Some((other, _, _)) = out.iter().find(|(_, _, named)| *named == identity) {
            panic!(
                "Cargo.toml: `{identity}` is named for two carriers, `{other}` and `{key}`: one image frames one carrier"
            );
        }
        out.push((key, constant, identity));
    }
    out
}

/// The manifest table that names the exporters 1.5.5 linked in that this distribution ships as SEPARATELY
/// INSTALLED plugins (owner ruling: former built-ins are separate plugins; UD-36, UD-64).
pub const INSTALLED_EXPORTERS_TABLE: &str = "package.metadata.busbar.installed-exporters";

/// THE INSTALLED EXPORTER TABLE: `(identity, the 1.5.5 module words)` for each row of
/// [`INSTALLED_EXPORTERS_TABLE`], in manifest order. A row is `<identity> = "<word> <word> ..."`: the export
/// image's identity (its manifest name), which the deployment installs beside the binary, and the `module:`
/// words a 1.5.5 config named it by. The 1.6.0 upgrade carries a 1.5.5 instance naming one of the words as
/// `uninstalled` and names the identity to install. Refused: an empty identity or word list, a row that names a
/// linked row (a linked exporter is no separately installed one), and one word under two rows.
pub fn installed_exporter_rows(manifest: &str) -> Vec<(String, Vec<String>)> {
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (identity, spelled) in metadata_map(manifest, INSTALLED_EXPORTERS_TABLE) {
        assert!(
            !identity.is_empty(),
            "Cargo.toml: `[{INSTALLED_EXPORTERS_TABLE}]` has a row with no identity"
        );
        let words: Vec<String> = spelled.split_whitespace().map(str::to_string).collect();
        assert!(
            !words.is_empty(),
            "Cargo.toml: `[{INSTALLED_EXPORTERS_TABLE}]` exporter `{identity}` names no 1.5.5 word"
        );
        assert!(
            !plugins
                .iter()
                .any(|(feature, krate)| *feature == identity || *krate == identity),
            "Cargo.toml: installed exporter `{identity}` is a linked row: a linked exporter is not separately installed"
        );
        for word in &words {
            assert!(
                !out.iter().any(|(_, known)| known.contains(word)),
                "Cargo.toml: `{word}` is a word of two installed exporters"
            );
        }
        out.push((identity, words));
    }
    out
}

/// The manifest table that names, by its 1.5.5 telemetry role, the installed exporter a 1.x marker names.
pub const INSTALLED_EXPORTER_ROLES_TABLE: &str = "package.metadata.busbar.installed-exporter-roles";

/// The 1.5.5 telemetry roles [`INSTALLED_EXPORTER_ROLES_TABLE`] may state (`busbar_migrate::ExporterRoles`).
pub const EXPORTER_ROLES: [&str; 2] = ["metrics", "traces"];

/// THE INSTALLED EXPORTER ROLE TABLE: `(role, the 1.5.5 module word)` for each row of
/// [`INSTALLED_EXPORTER_ROLES_TABLE`], in manifest order. A row is `<role> = "<word>"`: one of [`EXPORTER_ROLES`]
/// and the `module:` word of the installed exporter that served it in 1.5.5, which the 1.x markers name.
/// Refused: a role not in [`EXPORTER_ROLES`], a role stated twice, and a word no installed exporter row names.
pub fn installed_exporter_role_rows(manifest: &str) -> Vec<(String, String)> {
    let installed = installed_exporter_rows(manifest);
    let mut out: Vec<(String, String)> = Vec::new();
    for (role, word) in metadata_map(manifest, INSTALLED_EXPORTER_ROLES_TABLE) {
        assert!(
            EXPORTER_ROLES.contains(&role.as_str()),
            "Cargo.toml: `[{INSTALLED_EXPORTER_ROLES_TABLE}]` states `{role}`, not one of {EXPORTER_ROLES:?}"
        );
        assert!(
            !out.iter().any(|(known, _)| *known == role),
            "Cargo.toml: `[{INSTALLED_EXPORTER_ROLES_TABLE}]` states `{role}` twice"
        );
        assert!(
            installed.iter().any(|(_, words)| words.contains(&word)),
            "Cargo.toml: `[{INSTALLED_EXPORTER_ROLES_TABLE}]` role `{role}` names `{word}`, no installed exporter's word"
        );
        out.push((role, word));
    }
    out
}

/// The manifest table where each plugin's distribution entry states the default port of its URL schemes as
/// migration data (DEFAULT-PORTS, 2A-move 22:38): what the upgrade writes into a portless URL of the scheme.
pub const SCHEME_PORTS_TABLE: &str = "package.metadata.busbar.scheme-ports";

/// THE SCHEME PORT TABLE: `(identity, scheme, port)` for each `<scheme>:<port>` of each row of
/// [`SCHEME_PORTS_TABLE`], in manifest order. A row is `<identity> = "<scheme>:<port> ..."`: the plugin's identity
/// and, for each URL scheme its entry states, the port its 1.5.5 module dialled when a URL of that scheme stated
/// none. Refused: an empty identity or pair list, a pair that is not `<scheme>:<port>` (a scheme as RFC 3986
/// spells one, in lower case; a port 1-65535 in decimal digits), and one scheme stated twice. No table, or one with no
/// row, is zero rows (2A-sec+2A-move 23:01): allowed, never refused; the upgrade then leaves a portless URL of
/// each scheme as written and names it in the report. The rows are read whatever the build links or enables: they
/// are upgrade data for any 1.5.5 config.
pub fn scheme_port_rows(manifest: &str) -> Vec<(String, String, u16)> {
    let mut out: Vec<(String, String, u16)> = Vec::new();
    // Upgrade data for any 1.5.5 config (DEFAULT-PORTS d2): read from its table alone, never filtered by what this
    // build links or enables, and an absent or empty table is zero rows, never refused.
    for (identity, stated) in metadata_rows(manifest, SCHEME_PORTS_TABLE).1 {
        assert!(
            !identity.is_empty(),
            "Cargo.toml: `[{SCHEME_PORTS_TABLE}]` has a row with no identity"
        );
        let pairs: Vec<&str> = stated.split_whitespace().collect();
        assert!(
            !pairs.is_empty(),
            "Cargo.toml: `[{SCHEME_PORTS_TABLE}]` plugin `{identity}` states no scheme port"
        );
        for pair in pairs {
            let (scheme, port) = pair.split_once(':').unwrap_or_else(|| {
                panic!("Cargo.toml: `[{SCHEME_PORTS_TABLE}]` plugin `{identity}` states `{pair}`, not `<scheme>:<port>`")
            });
            let spelled = scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
                && scheme.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
                });
            assert!(
                spelled,
                "Cargo.toml: `[{SCHEME_PORTS_TABLE}]` plugin `{identity}` states `{scheme}`, not a lower-case URL scheme"
            );
            let port = Some(port)
                .filter(|port| !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .unwrap_or_else(|| {
                    panic!("Cargo.toml: `[{SCHEME_PORTS_TABLE}]` plugin `{identity}` states `{pair}`, its port not 1-65535")
                });
            assert!(
                !out.iter().any(|(_, known, _)| known == scheme),
                "Cargo.toml: `[{SCHEME_PORTS_TABLE}]` states the scheme `{scheme}` twice"
            );
            out.push((identity.clone(), scheme.to_string(), port));
        }
    }
    out
}

/// The manifest table that names the plugins this distribution RETIRED (decision 16): what they did is now the
/// engine's own, so a deployment that still names one is told so and is otherwise unaffected.
pub const RETIRED_TABLE: &str = "package.metadata.busbar.retired-plugins";

/// The manifest table that says, for each row of [`RETIRED_TABLE`], what serves instead (the notice's words).
pub const RETIRED_NOTICE_TABLE: &str = "package.metadata.busbar.retired-plugins-notice";

/// THE RETIRED TABLE: `(identity, every other spelling, what serves instead)` for each row of [`RETIRED_TABLE`], in
/// manifest order. Retirement is a fact the distribution states in packaging, as it states which image carries
/// each carrier: the root's source names no plugin. A row is `<identity> = "<spelling> <spelling> ..."`, its
/// notice `<identity> = "<what serves instead>"` in [`RETIRED_NOTICE_TABLE`]. Refused: a row with no notice, a
/// notice with no row, an empty notice, one spelling under two rows, and a retired name this build also links (a
/// linked row's key or package: a living plugin is never retired).
pub fn retired_rows(manifest: &str) -> Vec<(String, Vec<String>, String)> {
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let notices = metadata_map(manifest, RETIRED_NOTICE_TABLE);
    let mut out: Vec<(String, Vec<String>, String)> = Vec::new();
    for (identity, spelled) in metadata_map(manifest, RETIRED_TABLE) {
        let serves = notices
            .iter()
            .find(|(named, _)| *named == identity)
            .map(|(_, serves)| serves.clone())
            .unwrap_or_else(|| {
                panic!(
                    "Cargo.toml: retired plugin `{identity}` has no `[{RETIRED_NOTICE_TABLE}]` row"
                )
            });
        assert!(
            !serves.is_empty(),
            "Cargo.toml: retired plugin `{identity}` has an empty notice"
        );
        let names: Vec<String> = spelled.split_whitespace().map(str::to_string).collect();
        for name in std::iter::once(&identity).chain(&names) {
            assert!(
                !out.iter()
                    .any(|(other, spellings, _)| other == name || spellings.contains(name)),
                "Cargo.toml: `{name}` is a spelling of two retired plugins"
            );
            assert!(
                !plugins
                    .iter()
                    .any(|(feature, krate)| feature == name || krate == name),
                "Cargo.toml: `{name}` is retired in `[{RETIRED_TABLE}]` and linked by this build"
            );
        }
        out.push((identity, names, serves));
    }
    for (identity, _) in &notices {
        assert!(
            out.iter().any(|(retired, _, _)| retired == identity),
            "Cargo.toml: `[{RETIRED_NOTICE_TABLE}]` names `{identity}`, which `[{RETIRED_TABLE}]` does not retire"
        );
    }
    out
}

pub const SEAMS: &[(&str, &str)] = &[("egress", "linked_egress")];

include!("manifest_rows.rs");

pub fn declared_features(manifest: &str) -> Vec<String> {
    let mut in_table = false;
    let mut out = Vec::new();
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            in_table = code == "[features]";
            continue;
        }
        if in_table {
            if let Some((key, _)) = code.split_once('=') {
                out.push(key.trim().to_string());
            }
        }
    }
    out
}

pub fn required_deps(manifest: &str) -> Vec<String> {
    let mut in_table = false;
    let mut out = Vec::new();
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            in_table = code == "[dependencies]";
            continue;
        }
        if let (true, Some((krate, spec))) = (in_table, code.split_once('=')) {
            if !spec.replace(' ', "").contains("optional=true") {
                out.push(krate.trim().to_string());
            }
        }
    }
    out
}

pub fn ident(krate: &str) -> String {
    krate.replace('-', "_")
}

/// The axes whose `linked_axis_<axis>` cfg a build declares (the composition root's sources gate
/// on them) and sets when an enabled row names the axis.
pub const CFG_AXES: &[&str] = &[MIN3_AXIS];

/// THE BUILD'S CFGS: every manifest-driven cfg build.rs declares, each with whether this feature
/// set sets it. build.rs declares every name and sets the ones that are on, from this one table, so
/// a test can hold that every declared name is set by some feature set: a cfg that no build ever
/// sets gates code that runs nowhere. A seam's cfg is declared only when some row drives the seam.
pub fn build_cfgs(manifest: &str, enabled: &dyn Fn(&str) -> bool) -> Vec<(String, bool)> {
    let features = declared_features(manifest);
    let required = required_deps(manifest);
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let axes = metadata_map(manifest, "package.metadata.busbar.linked-axes");
    let row_enabled = |key: &str| {
        enabled(key)
            || !features.iter().any(|f| f == key)
                && plugins
                    .iter()
                    .any(|(k, krate)| k == key && required.contains(krate))
    };
    let named = |axis: &str| -> Vec<&String> {
        axes.iter()
            .filter(|(_, list)| list.split_whitespace().any(|a| a == axis))
            .map(|(row, _)| row)
            .collect()
    };
    let mut out = vec![(
        "distribution_root".to_string(),
        metadata_value(manifest, "package.metadata.busbar.core", "dir").is_some(),
    )];
    for (axis, cfg) in SEAMS {
        let rows = named(axis);
        if !rows.is_empty() {
            let on = rows.iter().any(|row| row_enabled(row));
            out.push((cfg.to_string(), on));
        }
    }
    for axis in CFG_AXES {
        let on = named(axis).iter().any(|row| row_enabled(row));
        out.push((format!("linked_axis_{}", axis.replace('-', "_")), on));
    }
    for (feature, section) in metadata_map(manifest, "package.metadata.busbar.linked-section") {
        let cfg = format!("linked_section_{}", section.replace('-', "_"));
        out.push((cfg, row_enabled(&feature)));
    }
    out.push((
        "linked_operator_auth".to_string(),
        metadata_value(manifest, "package.metadata.busbar.operator-auth", "row")
            .is_some_and(|row| row_enabled(&row)),
    ));
    out
}

pub fn linked_source(
    manifest: &str,
    enabled: &dyn Fn(&str) -> bool,
) -> (String, Vec<&'static str>) {
    let features = declared_features(manifest);
    let required = required_deps(manifest);
    let plugins = metadata_map(manifest, "package.metadata.busbar.linked");
    let axes = metadata_map(manifest, "package.metadata.busbar.linked-axes");
    let entries = metadata_map(manifest, "package.metadata.busbar.linked-entry");
    let units = metadata_map(manifest, "package.metadata.busbar.root-units");

    let always = |key: &str, krate: &str| {
        !features.iter().any(|f| f == key) && required.iter().any(|d| d == krate)
    };
    for (feature, krate) in &plugins {
        assert!(
            features.contains(feature) || always(feature, krate),
            "Cargo.toml: linked feature `{feature}` is not declared under [features] and \
             `{krate}` is not a required dependency"
        );
    }
    for (feature, _) in &units {
        assert!(
            features.contains(feature) || feature == NODE_UNIT,
            "Cargo.toml: linked feature `{feature}` is not declared under [features]"
        );
    }
    for (feature, _) in &axes {
        assert!(
            plugins.iter().any(|(f, _)| f == feature),
            "Cargo.toml: `{feature}` has a linked-axes row but no linked row"
        );
    }
    for (key, _) in &entries {
        assert!(
            plugins.iter().any(|(f, k)| k == key || f == key),
            "Cargo.toml: `{key}` has a linked-entry row but no linked row"
        );
    }
    let axes_of = |feature: &str, krate: &str| -> Vec<String> {
        let row = axes.iter().find(|(f, _)| f == feature).unwrap_or_else(|| {
            panic!("Cargo.toml: linked feature `{feature}` ({krate}) has no linked-axes row")
        });
        let list: Vec<String> = row.1.split_whitespace().map(str::to_string).collect();
        for axis in &list {
            assert!(
                !RETIRED_AXES.contains(&axis.as_str()),
                "linked row `{feature}` ({krate}) is on the retired `{axis}` axis: the old plugin \
                 interface is gone; link it as a MIN-3 image on `{MIN3_AXIS}`"
            );
            assert!(
                axis == "plane"
                    || axis == CLAIMS_AXIS
                    || axis == MIN3_AXIS
                    || AXES.iter().any(|(a, _, _)| a == axis)
                    || SEAMS.iter().any(|(a, _)| a == axis),
                "Cargo.toml: `{krate}` names an unknown linked axis `{axis}`"
            );
        }
        assert!(
            !list.iter().any(|a| a == CLAIMS_AXIS) || list.iter().any(|a| a == "plane"),
            "Cargo.toml: `{krate}` declares claims only beside `plane`"
        );
        list
    };

    let on: Vec<&(String, String)> = plugins
        .iter()
        .filter(|(f, k)| enabled(f) || always(f, k))
        .collect();
    let mut out =
        String::from("// @generated by build.rs from Cargo.toml metadata (src/linked_gen.rs).\n");
    let mut externs: Vec<String> = Vec::new();
    for (_, krate) in &on {
        let line = format!("extern crate {} as _;\n", ident(krate));
        if !externs.contains(&line) {
            out.push_str(&line);
            externs.push(line);
        }
    }

    let linked: Vec<(String, Vec<String>)> = on
        .iter()
        .map(|(feature, krate)| {
            let entry = entries
                .iter()
                .find(|(k, _)| k == feature)
                .or_else(|| entries.iter().find(|(k, _)| k == krate))
                .map(|(_, path)| path.clone())
                .unwrap_or_else(|| format!("{}::linked", ident(krate)));
            (entry, axes_of(feature, krate))
        })
        .collect();

    let on_axis = |axis: &str| -> Vec<&String> {
        linked
            .iter()
            .filter(|(_, a)| a.iter().any(|x| x == axis))
            .map(|(e, _)| e)
            .collect()
    };

    out.push_str(
        "/// Every linked plugin's entry items, one table per registration axis, in manifest order.\n\
         static LINKED: crate::root::linked::Linked = crate::root::linked::Linked {\n",
    );
    out.push_str("    images: &[\n");
    for ((_, axes), (feature, krate)) in linked.iter().zip(&on) {
        if !axes.iter().any(|axis| axis == MIN3_AXIS) {
            continue;
        }
        let entry = entries
            .iter()
            .find(|(key, _)| key == feature)
            .or_else(|| entries.iter().find(|(key, _)| key == krate))
            .map(|(_, path)| path.clone())
            .unwrap_or_else(|| ident(krate));
        let alias = metadata_value(manifest, "package.metadata.busbar.linked-name", feature)
            .unwrap_or_default();
        out.push_str(&format!(
            "        crate::root::linked::LinkedImage {{ alias: {alias:?}, admit: || \
             ::busbar_plugin_loader::admit::admit_linked(&{entry}::PLUGIN) }},\n"
        ));
    }
    out.push_str("    ],\n");
    out.push_str("    claims: &[");
    for e in on_axis(CLAIMS_AXIS) {
        out.push_str(&format!(
            "crate::root::linked::LinkedClaims {{ plane: || ::std::sync::Arc::new({e}::PLANE), \
             claims: {e}::CLAIMS }}, "
        ));
    }
    out.push_str("],\n");
    for (axis, field, item) in AXES {
        if matches!(*field, "protocols") {
            continue;
        }

        out.push_str(&format!("    {field}: &["));
        for (e, axes) in &linked {
            if axes.iter().any(|x| x == axis) {
                out.push_str(&format!("{e}::{item}, "));
            }
        }
        out.push_str("],\n");
    }
    out.push_str("};\n");

    // THE CARRIER TABLE: (carrier, the row's own header) for each assigned row this build links. A row whose
    // feature is off assigns nothing in this build: its carrier has no supplier.
    out.push_str(
        "/// The outbound carriers this build assigns (`[package.metadata.busbar.carriers]`): each carrier and the\n\
         /// admission of its linked image's header.\n\
         static LINKED_CARRIERS: &[crate::root::min3_framers::LinkedCarrier] = &[\n",
    );
    for (_, constant, row) in carrier_rows(manifest) {
        let Some((feature, krate)) = on.iter().find(|(feature, _)| *feature == row) else {
            continue;
        };
        let entry = entries
            .iter()
            .find(|(key, _)| key == feature)
            .or_else(|| entries.iter().find(|(key, _)| key == krate))
            .map(|(_, path)| path.clone())
            .unwrap_or_else(|| ident(krate));
        out.push_str(&format!(
            "    crate::root::min3_framers::LinkedCarrier {{ carrier: {constant}, \
             admit: || ::busbar_plugin_loader::admit::admit_linked(&{entry}::PLUGIN) }},\n"
        ));
    }
    out.push_str("];\n");

    // THE INSTALLED CARRIER TABLE: (carrier, the identity of the separately installed image that carries it). In
    // every build: whether the carrier has a supplier is the deployment's (the image installed or not).
    out.push_str(
        "/// The outbound carriers this build assigns to separately installed images\n\
         /// (`[package.metadata.busbar.installed-carriers]`): each carrier and its image's identity.\n\
         static INSTALLED_CARRIERS: &[crate::root::min3_framers::InstalledCarrier] = &[\n",
    );
    for (_, constant, identity) in installed_carrier_rows(manifest) {
        out.push_str(&format!(
            "    crate::root::min3_framers::InstalledCarrier {{ carrier: {constant}, \
             identity: {identity:?} }},\n"
        ));
    }
    out.push_str("];\n");

    // THE INSTALLED EXPORTER TABLE: in every build (a 1.5.5 config may name a former built-in exporter whatever
    // this build links).
    out.push_str(
        "/// The exporters 1.5.5 linked in that this distribution ships as separately installed plugins\n\
         /// (`[package.metadata.busbar.installed-exporters]`): each one's identity and its 1.5.5 words.\n\
         static INSTALLED_EXPORTERS: &[crate::root::migrate::InstalledExporter] = &[\n",
    );
    for (identity, words) in installed_exporter_rows(manifest) {
        out.push_str(&format!(
            "    crate::root::migrate::InstalledExporter {{ identity: {identity:?}, words: &{words:?} }},\n"
        ));
    }
    out.push_str("];\n");

    // THE INSTALLED EXPORTER ROLE TABLE: in every build, beside the installed exporter table it names words of.
    out.push_str(
        "/// The installed exporters the 1.x markers name, by 1.5.5 telemetry role\n\
         /// (`[package.metadata.busbar.installed-exporter-roles]`): each role and its exporter's 1.5.5 word.\n\
         static INSTALLED_EXPORTER_ROLES: &[(&str, &str)] = &[\n",
    );
    for (role, word) in installed_exporter_role_rows(manifest) {
        out.push_str(&format!("    ({role:?}, {word:?}),\n"));
    }
    out.push_str("];\n");

    // THE SCHEME PORT TABLE: in every build (a 1.5.5 config may write a portless URL of a scheme whatever this
    // build links): the default port each plugin's distribution entry states for its URL schemes.
    out.push_str(
        "/// The default port each plugin's distribution entry states for its URL schemes\n\
         /// (`[package.metadata.busbar.scheme-ports]`): each scheme and the port the upgrade writes.\n\
         static SCHEME_PORTS: &[(&str, u16)] = &[\n",
    );
    for (_, scheme, port) in scheme_port_rows(manifest) {
        out.push_str(&format!("    ({scheme:?}, {port}),\n"));
    }
    out.push_str("];\n");

    // THE RETIRED TABLE: in every build, since every release platform loads plugin images (a deployment may name a
    // retired plugin whatever this build links); `root::retired_carriers` is its only reader.
    out.push_str(
        "/// The plugins this distribution retired (`[package.metadata.busbar.retired-plugins]`): each one's\n\
         /// identity, its other spellings and what serves instead. Read only by `root::retired_carriers`.\n\
         static RETIRED_PLUGINS: &[crate::root::retired_carriers::RetiredPlugin] = &[\n",
    );
    for (identity, names, serves) in retired_rows(manifest) {
        out.push_str(&format!(
            "    crate::root::retired_carriers::RetiredPlugin {{ identity: {identity:?}, names: &{names:?}, \
             serves: {serves:?} }},\n"
        ));
    }
    out.push_str("];\n");

    // THE CLIENT CREDENTIAL FIELDS AND THE OPERATOR CREDENTIAL'S RETIRED HEADER: packaging data, in EVERY build
    // whatever it links (designer 2A-sec-A 16:22 B1). Empty and `None` when the manifest states none: the root
    // then refuses to start (`root::min3_auth::state_client_credentials`), never withholding an empty set.
    let stated: Vec<String> = metadata_value(
        manifest,
        "package.metadata.busbar.client-credentials",
        "fields",
    )
    .unwrap_or_default()
    .split_whitespace()
    .map(str::to_owned)
    .collect();
    let retired_header = metadata_value(
        manifest,
        "package.metadata.busbar.operator-auth",
        "retired_header",
    );
    out.push_str(&format!(
        "/// The request head fields beyond core's own a client presents a credential in\n\
         /// (`[package.metadata.busbar.client-credentials] fields`): stated by the root before any\n\
         /// configuration is read, withheld from every plane, kept by no keep list, never a record label.\n\
         static STATED_CLIENT_CREDENTIALS: &[&str] = &{stated:?};\n\
         /// The header the operator credential was presented in before 1.6.0 retired it\n\
         /// (`[package.metadata.busbar.operator-auth] retired_header`): never a carrier of the operator\n\
         /// credential, refused naming Bearer, and stated a client credential field by the root.\n\
         static OPERATOR_RETIRED_HEADER: ::std::option::Option<&str> = {retired_header:?};\n"
    ));

    out.push_str(
        "/// Known non-FIPS plugin identities and aliases (`[package.metadata.busbar.known-non-fips]`)\n\
         /// mapped to their operator-facing reason.\n\
         static KNOWN_NON_FIPS: &[(&str, &str)] = &[\n",
    );
    for (identity, reason) in metadata_rows(manifest, "package.metadata.busbar.known-non-fips").1 {
        out.push_str(&format!("    ({identity:?}, {reason:?}),\n"));
    }
    out.push_str("];\n");

    out.push_str(
        "/// Every enabled root unit, in manifest order.\n\
         static ROOT_UNITS: &[&crate::root::linked::RootUnit] = &[\n",
    );
    for (_, module) in units.iter().filter(|(f, _)| f == NODE_UNIT || enabled(f)) {
        out.push_str(&format!("    &crate::root::{module}::ROOT_UNIT,\n"));
    }
    out.push_str("];\n");

    let cfgs = SEAMS
        .iter()
        .filter(|(axis, _)| !on_axis(axis).is_empty())
        .map(|(_, cfg)| *cfg)
        .collect();
    (out, cfgs)
}
