// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! G04 (boundary plan; designer 2A-sec-A 16:22 B1 and B2): core names no vendor credential field. The client
//! credential fields beyond core's generic three are the DISTRIBUTION's packaging data
//! (`[package.metadata.busbar.client-credentials] fields`, and the header the operator credential was retired
//! from, `[package.metadata.busbar.operator-auth] retired_header`), stated in every build made from it, whatever
//! planes it links: no plane image is admitted in this process, as in a build that links no LLM plane, and each
//! stated field is still withheld at the forward, the hand-over, the keep rule and the record-label judge (B1).
//! The label judge reads nothing an image declares, so `--validate` (which opens no image), boot and apply,
//! which all run the one typed parse, answer a configuration alike (B2).

use busbar_contract::conn::codes::{keeps_response_field_of, KEEP_ALL_EXCEPT_DENIED, KEEP_NAMED};
use busbar_kernel::plane_driver::port::{is_client_credential, HttpHead, HttpIn};

/// The manifest this build was made from: the distribution's packaging.
const MANIFEST: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));

/// `key`'s value in the manifest's `[table]`, its quotes taken off.
fn packaging(table: &str, key: &str) -> Option<String> {
    packaging_in(MANIFEST, table, key)
}

/// `key`'s value in `manifest`'s `[table]`, its quotes taken off.
fn packaging_in(manifest: &str, table: &str, key: &str) -> Option<String> {
    let header = format!("[{table}]");
    let mut inside = false;
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            inside = code == header;
            continue;
        }
        if let (true, Some((name, value))) = (inside, code.split_once('=')) {
            if name.trim() == key {
                return Some(value.trim().trim_matches('"').to_owned());
            }
        }
    }
    None
}

/// The client credential fields the distribution states: its `client-credentials` fields and the header
/// the operator credential was retired from, stated by the root as `main` states them at assembly.
fn stated() -> Vec<String> {
    crate::root::min3_auth::state_client_credentials()
        .expect("the distribution states its client credential fields");
    let mut stated: Vec<String> = packaging("package.metadata.busbar.client-credentials", "fields")
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    stated.extend(packaging(
        "package.metadata.busbar.operator-auth",
        "retired_header",
    ));
    stated
}

/// The answer the typed parse gives a deployment whose `records.labels` names `label`: the one judge
/// `--validate`, boot and apply all run.
fn label_answer(label: &str) -> Result<(), String> {
    busbar_kernel::config::deploy_from_yaml_str(
        &format!("providers: {{}}\nrecords:\n  labels: [{label}]\n"),
        &busbar_kernel::config::Grammar::empty(),
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// The default distribution states every field core once named by literal (port.rs
/// `CLIENT_CREDENTIAL_FIELDS`, the contract's `NEVER_KEPT`, admin_mount's retired header): the withheld
/// set of the default build is unchanged by the move out of core.
#[test]
fn the_default_distribution_states_every_client_credential_field_core_once_named() {
    let stated = stated();
    for name in [
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "x-amz-security-token",
        "x-admin-token",
    ] {
        assert!(
            stated.iter().any(|field| field == name),
            "`{name}` is stated in the distribution's packaging: {stated:?}"
        );
    }
}

/// B1: with no plane image admitted (a build that links no LLM plane declares no upstream carrier), every
/// stated field is withheld from every plane, never handed to an adopting transport, never kept by a keep
/// list and never accepted as a record label, in any case.
#[test]
fn with_no_plane_image_admitted_every_stated_field_is_withheld_everywhere() {
    let stated = stated();
    assert!(
        !stated.is_empty(),
        "the distribution states its client credential fields"
    );
    let denied: [&str; 0] = [];
    for field in &stated {
        for name in [field.clone(), field.to_ascii_uppercase()] {
            // The forward: a plane builds every upstream request from the fields it is lent.
            let http = HttpIn::new(
                HttpHead::Text {
                    method: "POST".into(),
                    path: "/v1/any".into(),
                    query: String::new(),
                    headers: vec![
                        (name.clone(), b"client-secret".to_vec()),
                        ("x-trace".to_owned(), b"1".to_vec()),
                    ],
                },
                bytes::Bytes::new(),
                1,
            );
            let mut lent = Vec::new();
            http.each_header(|lent_name, _| lent.push(lent_name.to_ascii_lowercase()));
            assert_eq!(lent, ["x-trace"], "`{name}` is never lent to a plane");
            // The hand-over to an adopting transport filters by the same judge, whatever the chain read.
            assert!(
                is_client_credential(&name),
                "`{name}` is never handed to an adopting transport"
            );
            assert!(
                label_answer(&name).is_err_and(|refused| refused.contains("records.labels")),
                "`{name}` is never sealed into a record"
            );
        }
        assert!(
            !keeps_response_field_of(
                KEEP_NAMED,
                &[field.as_str()],
                &denied,
                field,
                std::iter::empty()
            ),
            "`{field}`: no keep list keeps it"
        );
        assert!(
            !keeps_response_field_of(
                KEEP_ALL_EXCEPT_DENIED,
                &denied,
                &denied,
                field,
                std::iter::empty()
            ),
            "`{field}`: KEEP_ALL_EXCEPT_DENIED never keeps it (busbar#481)"
        );
    }
}

/// B2: the record-label judge reads nothing an image declares, so the configuration `--validate` judges
/// (no image opened) gets the answer boot and apply give it once the generation's images declared their
/// carriers: every stated field refused, an ordinary field accepted, before and after a declaration alike.
#[test]
fn every_door_answers_a_label_alike_whatever_the_images_declare() {
    let stated = stated();
    assert!(
        !stated.is_empty(),
        "the distribution states its client credential fields"
    );
    let labels: Vec<&str> = stated
        .iter()
        .map(String::as_str)
        .chain(["authorization", "cookie", "x-team"])
        .collect();
    let answers = || {
        labels
            .iter()
            .map(|label| label_answer(label))
            .collect::<Vec<_>>()
    };
    let validated = answers();
    // What a generation's admission adds: a carrier an admitted image declares.
    busbar_kernel::plane_driver::port::declare_carriers(["x-g04-declared-at-admission"]);
    assert_eq!(
        answers(),
        validated,
        "boot and apply answer as --validate did"
    );
    for (label, answer) in labels.iter().zip(&validated) {
        assert_eq!(answer.is_ok(), *label == "x-team", "{label}: {answer:?}");
    }
}

/// The header the operator credential was retired from is the one the distribution states: a request
/// presenting only it is answered as the retired header, in any case; one carrying a Bearer beside it is
/// judged on Authorization.
#[test]
fn the_retired_operator_header_is_the_one_the_distribution_states() {
    use crate::root::units_admin::{presents_retired_header_only, retired_header_message};
    let header = packaging("package.metadata.busbar.operator-auth", "retired_header")
        .expect("the distribution states the header the operator credential was retired from");
    assert!(
        retired_header_message().starts_with(&format!("the {header} header ")),
        "{}",
        retired_header_message()
    );
    let upper = header.to_ascii_uppercase();
    assert!(presents_retired_header_only([(
        header.as_str(),
        &b"secret"[..]
    )]));
    assert!(presents_retired_header_only([(
        upper.as_str(),
        &b"secret"[..]
    )]));
    assert!(!presents_retired_header_only([
        (header.as_str(), &b"secret"[..]),
        ("authorization", &b"Bearer tok"[..])
    ]));
}

/// What the root states is what the packaging names: the generated statics (`src/linked_gen.rs`) carry the
/// manifest's fields and retired header, and the process holds exactly those once stated.
#[test]
fn the_root_states_what_the_packaging_names() {
    let fields = packaging("package.metadata.busbar.client-credentials", "fields")
        .expect("the distribution states its client credential fields");
    assert_eq!(
        crate::STATED_CLIENT_CREDENTIALS.to_vec(),
        fields.split_whitespace().collect::<Vec<_>>()
    );
    assert_eq!(
        crate::OPERATOR_RETIRED_HEADER,
        packaging("package.metadata.busbar.operator-auth", "retired_header").as_deref()
    );
    let stated = stated();
    let held: Vec<&str> = busbar_contract::conn::codes::stated_credential_fields()
        .iter()
        .map(|field| &**field)
        .collect();
    assert_eq!(held, stated);
}

/// B1 "no list = no start": a build whose packaging states no client credential field, or no retired
/// operator header, is refused before anything is stated (`main` dies with the refusal), never served with
/// an empty set.
#[test]
fn a_build_whose_packaging_states_no_list_does_not_start() {
    use crate::root::min3_auth::state_client_credentials_from;
    assert!(
        state_client_credentials_from(&[], Some("x-old-operator-carrier"))
            .is_err_and(|refused| refused.contains("client-credentials")),
        "no fields stated"
    );
    assert!(
        state_client_credentials_from(&["x-g04-some-field"], None)
            .is_err_and(|refused| refused.contains("retired_header")),
        "no retired header stated"
    );
}

/// n1 (2A-sec, 23:03): the core-only download is shipped (designs/TWO-DOWNLOADS), built from the core
/// manifest `crates/busbar/Cargo.toml`, and a plane dropped into it reaches the same client credentials. So
/// the core manifest states both tables, the same lists the distribution states, and the core-only binary
/// starts on them (never refused for want of a list) with every field withheld from a dropped-in plane.
#[test]
fn the_core_only_download_states_the_distributions_lists_and_withholds_them_from_a_dropped_in_plane(
) {
    let core = std::fs::read_to_string(concat!(env!("BUSBAR_CORE_DIR"), "/Cargo.toml"))
        .expect("the core-only download's manifest is readable");
    let fields_of = |manifest: &str| -> Vec<String> {
        packaging_in(
            manifest,
            "package.metadata.busbar.client-credentials",
            "fields",
        )
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
    };
    let retired_of = |manifest: &str| {
        packaging_in(
            manifest,
            "package.metadata.busbar.operator-auth",
            "retired_header",
        )
    };
    let (core_fields, core_retired) = (fields_of(&core), retired_of(&core));
    assert_eq!(
        core_fields,
        fields_of(MANIFEST),
        "the core manifest states the distribution's `[package.metadata.busbar.client-credentials] fields`"
    );
    assert_eq!(
        core_retired,
        retired_of(MANIFEST),
        "the core manifest states the distribution's `[package.metadata.busbar.operator-auth] retired_header`"
    );
    // The core-only binary states them at assembly as `main` does: it starts, and holds them.
    let fields: Vec<&str> = core_fields.iter().map(String::as_str).collect();
    crate::root::min3_auth::state_client_credentials_from(&fields, core_retired.as_deref())
        .expect("the core-only download starts on the lists its manifest states");
    for field in core_fields.iter().chain(core_retired.iter()) {
        for name in [field.clone(), field.to_ascii_uppercase()] {
            let http = HttpIn::new(
                HttpHead::Text {
                    method: "POST".into(),
                    path: "/v1/any".into(),
                    query: String::new(),
                    headers: vec![
                        (name.clone(), b"client-secret".to_vec()),
                        ("x-trace".to_owned(), b"1".to_vec()),
                    ],
                },
                bytes::Bytes::new(),
                1,
            );
            let mut lent = Vec::new();
            http.each_header(|lent_name, _| lent.push(lent_name.to_ascii_lowercase()));
            assert_eq!(
                lent,
                ["x-trace"],
                "`{name}` is never lent to a dropped-in plane"
            );
            assert!(
                is_client_credential(&name),
                "`{name}` is never handed to an adopting transport"
            );
        }
    }
}
