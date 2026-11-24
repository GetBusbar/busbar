// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::plane::{PinMechanismDecl, TrustKeyDecl, TrustRole};

use super::PlaneDefinition;
use crate::config::plane_sections::{
    refuse_registration_forwarding_caller_credential, validate_plane_entry,
};

const MECHANISMS: &[PinMechanismDecl] = &[
    PinMechanismDecl {
        token: "sealed_key",
        root: true,
        peer_key: false,
    },
    PinMechanismDecl {
        token: "open",
        root: false,
        peer_key: false,
    },
];

const KEYS: &[TrustKeyDecl] = &[
    TrustKeyDecl {
        key: "anchor",
        role: TrustRole::Pin,
        fingerprint: false,
        default: None,
        mechanisms: MECHANISMS,
    },
    TrustKeyDecl {
        key: "recheck_after",
        role: TrustRole::ReverifyTtl,
        fingerprint: false,
        default: Some("5s"),
        mechanisms: &[],
    },
];

static BAYS: PlaneDefinition<'static> = PlaneDefinition {
    section: "bays",
    trust_keys: KEYS,
    caller_credential_refusal: None,
    sections: &["bays", "identity-providers", "export", "tools", "agents"],
};

const PIN_REFUSAL: &str = "`bays.dock`: `anchor.mechanism: sealed_key` needs `anchor.key:` — the \
     out-of-band material this registration is verified against. A pin with nothing to verify with \
     is not a pin.";
const NO_ROOT_KEY_REFUSAL: &str = "`bays.dock`: `anchor.mechanism: open` must not carry \
     `anchor.key:`. `open` means there is no authenticity root; key material that is never \
     verified against reads to an operator as protection that does not exist. Name the real \
     mechanism, or drop the key.";
const CADENCE_REFUSAL: &str =
    "`bays.dock`: `recheck_after:` invalid duration 'soon': expected <number><s|m|h|d>";
const CROSS_PLANE_REFUSAL: &str = "`bays.dock`: `hooks:` may only name hooks from the top-level \
     `hooks:` map, by bare name. `export.siem` reaches onto the `export:` plane, and no entry on one \
     plane may reference an entry on another. Did you mean the hook `siem`?";

/// One registration, judged as the admin write path judges it (`PlaneDefinition::validate`): the
/// entry itself, then its own `upstream_credentials` against the plane's stated refusal. A
/// section's default is core's word, judged at resolve (`one_root_term.rs`).
fn judge_registration(
    section: &str,
    name: &str,
    entry: &str,
    trust_keys: &[TrustKeyDecl],
    refusal: Option<&str>,
    sections: &[&'static str],
) -> Result<(), String> {
    let entry: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(entry).map_err(|e| e.to_string())?;
    validate_plane_entry(section, name, &entry, trust_keys, sections)?;
    refuse_registration_forwarding_caller_credential(
        &format!("`{section}.{name}`"),
        &entry,
        refusal,
    )
}

fn judge_dock(entry: &str) -> Result<(), String> {
    judge_registration("bays", "dock", entry, KEYS, None, BAYS.sections)
}

fn assert_refused(got: Result<(), String>, sentence: &str) {
    let got = got.expect_err("the kernel must refuse this section");
    assert!(
        got.contains(sentence),
        "the refusal must carry the exact sentence\n  want: {sentence}\n  got:  {got}"
    );
}

#[test]
fn registration_policy_refuses_a_cross_plane_reference() {
    judge_dock("hooks: [siem]\n").expect("a bare hook name is the legal form");
    assert_refused(judge_dock("hooks: [export.siem]\n"), CROSS_PLANE_REFUSAL);
}

#[test]
fn registration_policy_refuses_a_bad_pin() {
    judge_dock("anchor: { mechanism: sealed_key, key: K }\n")
        .expect("a rooted pin with material is legal");
    assert_refused(
        judge_dock("anchor: { mechanism: sealed_key }\n"),
        PIN_REFUSAL,
    );
}

#[test]
fn registration_policy_refuses_a_bad_cadence() {
    judge_dock("recheck_after: 30s\n").expect("a duration is legal");
    assert_refused(judge_dock("recheck_after: soon\n"), CADENCE_REFUSAL);
}

#[test]
fn registration_policy_and_the_admin_write_path_judge_an_entrys_timeout() {
    judge_dock("timeout: 10s\n").expect("a duration is legal");
    assert_refused(
        judge_dock("timeout: soon\n"),
        "`bays.dock`: `timeout:` invalid duration 'soon': expected <number><s|m|h|d>",
    );
    assert_refused(
        judge_dock("timeout: 0s\n"),
        "`bays.dock`: `timeout: 0s` is zero, which would refuse every call to this entry before \
         it was sent.",
    );
    assert_refused(
        judge_dock("timeout: 10\n"),
        "`bays.dock`: `timeout:` must be a duration `<n><s|m|h|d>`, e.g. `30s`",
    );
    let entry: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("timeout: 0m").expect("yaml");
    let refused = validate_plane_entry("bays", "dock", &entry, KEYS, &["bays"]).unwrap_err();
    assert!(
        refused.starts_with("`bays.dock`: `timeout: 0m` is zero"),
        "{refused}"
    );

    let refused = judge_registration(
        "bays",
        "models",
        "m1: { timeout: never }\n",
        KEYS,
        None,
        &["bays"],
    )
    .unwrap_err();
    assert!(
        refused.starts_with("`bays.models.m1`: `timeout:`"),
        "{refused}"
    );
}

#[test]
fn the_admin_write_path_refuses_what_the_section_refuses() {
    let section = &BAYS;
    for (def, sentence) in [
        (
            serde_json::json!({ "hooks": ["export.siem"] }),
            CROSS_PLANE_REFUSAL,
        ),
        (
            serde_json::json!({ "anchor": { "mechanism": "sealed_key" } }),
            PIN_REFUSAL,
        ),
        (
            serde_json::json!({ "anchor": { "mechanism": "open", "key": "k" } }),
            NO_ROOT_KEY_REFUSAL,
        ),
        (
            serde_json::json!({ "recheck_after": "soon" }),
            CADENCE_REFUSAL,
        ),
    ] {
        let err = match section.validate("dock", &def, || Ok(())) {
            Err(error) => error,
            Ok(_) => panic!("the write path must refuse it"),
        };
        assert_eq!(err, sentence);
    }
    section
        .validate(
            "dock",
            &serde_json::json!({ "anchor": { "mechanism": "open" }, "hooks": ["siem"] }),
            || Ok(()),
        )
        .expect("a well-formed definition is accepted");
}

#[test]
fn the_admin_write_path_refuses_a_pin_token_the_declaration_does_not_spell() {
    let section = &BAYS;
    let err = match section.validate(
        "dock",
        &serde_json::json!({ "anchor": { "mechanism": "sealed-key" } }),
        || Ok(()),
    ) {
        Err(error) => error,
        Ok(_) => panic!("a drifted token must be refused on the write path"),
    };
    assert_eq!(
        err,
        "`bays.dock`: `anchor.mechanism: sealed-key` is not one of `sealed_key`, `open`"
    );
}

#[test]
fn a_registrations_trust_keys_are_judged_before_its_hook_list() {
    let sections = ["bays", "export"];
    assert_eq!(
        judge_registration(
            "bays",
            "dock",
            "recheck_after: soon\nhooks: [export.siem]\n",
            KEYS,
            None,
            &sections,
        )
        .unwrap_err(),
        CADENCE_REFUSAL,
        "the trust keys are judged before the hook list"
    );
    let entry: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("hooks: [\"a.b\"]").unwrap();
    assert_eq!(
        validate_plane_entry("bays", "dock", &entry, &[], &sections).unwrap_err(),
        "`bays.dock`: `hooks:` may only name hooks from the top-level `hooks:` map, by bare name. \
         `a.b` is not a bare name."
    );
}

const FORWARD_REFUSAL: &str = "the moorings plane never forwards a caller's credential";

static MOORINGS: PlaneDefinition<'static> = PlaneDefinition {
    section: "moorings",
    trust_keys: &[],
    caller_credential_refusal: Some(FORWARD_REFUSAL),
    sections: &[
        "bays",
        "moorings",
        "identity-providers",
        "export",
        "tools",
        "agents",
    ],
};

#[test]
fn a_registrations_own_passthrough_is_refused_in_the_planes_own_words() {
    let moorings = |entry: &str| {
        judge_registration(
            "moorings",
            "berth",
            entry,
            &[],
            Some(FORWARD_REFUSAL),
            MOORINGS.sections,
        )
    };
    let refused = moorings("upstream_credentials: passthrough\n")
        .expect_err("a registration's own passthrough is refused");
    assert!(
        refused.contains("`moorings.berth`") && refused.contains(FORWARD_REFUSAL),
        "the refusal names the registration, in the plane's words: {refused}"
    );
    moorings("upstream_credentials: own\n")
        .expect("a registration's own credential is not refused");

    let refused = match MOORINGS.validate(
        "berth",
        &serde_json::json!({ "upstream_credentials": "passthrough" }),
        || Ok(()),
    ) {
        Err(error) => error,
        Ok(_) => panic!("the admin write path refuses what boot refuses"),
    };
    assert!(
        refused.starts_with("`moorings.berth`") && refused.contains(FORWARD_REFUSAL),
        "{refused}"
    );

    judge_dock("upstream_credentials: passthrough\n")
        .expect("a plane that states no refusal accepts a registration's own passthrough");
}

/// Aikido 1074606979 (#106): an `upstream_credentials` word that names no mode (a typo such as
/// `conection`) must refuse on a registration and on the admin write path. Accepted, it silently
/// drops `connection`'s per-caller requirement and signs with the deployment's own credential. The
/// section default is judged at resolve (`section_upstream_credentials_default_is_judged_at_resolve`).
#[test]
fn an_unknown_upstream_credentials_mode_is_refused() {
    let berth =
        |entry: &str| judge_registration("moorings", "berth", entry, &[], None, MOORINGS.sections);
    let refused = berth("upstream_credentials: conection\n")
        .expect_err("an unknown registration mode is refused");
    assert!(
        refused.contains("`moorings.berth.upstream_credentials`"),
        "{refused}"
    );
    let entry: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("upstream_credentials: conection").expect("yaml");
    let refused = validate_plane_entry("moorings", "berth", &entry, &[], MOORINGS.sections)
        .expect_err("the admin write path refuses it too");
    assert!(
        refused.contains("`moorings.berth.upstream_credentials`"),
        "{refused}"
    );
    for mode in ["own", "passthrough", "connection"] {
        berth(&format!("upstream_credentials: {mode}\n"))
            .expect("a known registration mode is accepted");
    }
    berth("upstream_credentials: null\n")
        .expect("an explicit null inherits the section default, as an absent key does");
}
