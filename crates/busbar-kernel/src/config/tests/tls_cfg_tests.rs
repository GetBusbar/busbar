// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// The `outbound:` block (the trust store's home; 1.6 development builds read it under `advanced`).
fn advanced(yaml: &str) -> Result<crate::config::OutboundCfg, String> {
    busbar_contract::yaml::from_str(yaml).map_err(|e| e.to_string())
}

#[test]
fn an_omitted_tls_block_is_the_bundled_roots_alone() {
    let a = advanced("{}\n").expect("parses");
    assert!(a.tls.is_default());
    assert_eq!(a.tls.roots, TlsRoots::Bundled);
}

#[test]
fn the_whole_grammar_parses_under_advanced_tls() {
    let a = advanced(
        "tls:\n  roots: system\n  trust_anchors:\n    - { file: /etc/busbar/ca/corp.pem }\n    - { env: CORP_CA }\n    - \"-----BEGIN CERTIFICATE-----\\nAA==\\n-----END CERTIFICATE-----\\n\"\n  destinations:\n    - match: api.example.com\n      trust_anchors: [ { file: /etc/busbar/ca/svc.pem } ]\n      include_roots: true\n      pin_spki_sha256: sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n      client_identity: { cert: { file: /c.pem }, key: { env: KEY } }\n",
    )
    .expect("the advanced.tls grammar parses");
    assert_eq!(a.tls.roots, TlsRoots::System);
    assert_eq!(
        a.tls.trust_anchors[..2],
        [
            TlsSource::File("/etc/busbar/ca/corp.pem".into()),
            TlsSource::Env("CORP_CA".into())
        ]
    );
    assert!(matches!(a.tls.trust_anchors[2], TlsSource::Inline(_)));
    let d = &a.tls.destinations[0];
    assert_eq!(d.matches, "api.example.com");
    assert!(d.include_roots);
    assert_eq!(d.pin_spki_sha256.len(), 1, "one pin may be written bare");
    assert!(d.client_identity.is_some());
}

#[test]
fn a_secret_store_reference_never_feeds_the_trust_store() {
    let err = advanced("tls:\n  trust_anchors:\n    - { module: vault, settings: { path: ca } }\n")
        .expect_err("a secret-store reference is refused");
    assert!(err.contains("secret-store reference"), "{err}");
}

#[test]
fn there_is_no_key_that_skips_verification() {
    for key in ["insecure", "skip_verify", "danger_accept_invalid_certs"] {
        let err =
            advanced(&format!("tls:\n  {key}: true\n")).expect_err("no key disables verification");
        assert!(err.contains("unknown field"), "{key}: {err}");
        let err = advanced(&format!(
            "tls:\n  destinations:\n    - {{ match: a.example, {key}: true }}\n"
        ))
        .expect_err("no destination key disables verification");
        assert!(err.contains("unknown field"), "{key}: {err}");
    }
}

#[test]
fn an_unknown_roots_value_is_refused() {
    let err = advanced("tls:\n  roots: insecure\n").expect_err("roots is bundled, system or none");
    assert!(err.contains("unknown variant"), "{err}");
}

#[test]
fn the_resolved_config_carries_the_store_as_written() {
    let mut deploy = crate::config::tests::base_deploy();
    deploy.outbound = advanced(
        "tls:\n  roots: none\n  destinations:\n    - { match: db.internal, pin_spki_sha256: sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, verify: pin }\n",
    )
    .expect("parses");
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolve");
    assert_eq!(cfg.outbound_tls.roots, TlsRoots::None);
    assert_eq!(
        cfg.outbound_tls.destinations[0].verify,
        Some(TlsVerify::Pin)
    );
}

#[test]
fn verify_pin_parses_with_a_pin_and_is_refused_without_one() {
    let a = advanced(
        "tls:\n  destinations:\n    - { match: api.example.com, verify: pin, pin_spki_sha256: sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= }\n",
    )
    .expect("verify: pin with a pin parses");
    assert_eq!(a.tls.destinations[0].verify, Some(TlsVerify::Pin));
    let err = advanced("tls:\n  destinations:\n    - { match: api.example.com, verify: pin }\n")
        .expect_err("verify: pin without a pin is refused");
    assert!(err.contains("pin_spki_sha256"), "{err}");
}

#[test]
fn verify_takes_only_pin() {
    let err = advanced("tls:\n  destinations:\n    - { match: a.example, verify: none }\n")
        .expect_err("only `pin` is a verify value");
    assert!(err.contains("unknown variant"), "{err}");
}

#[test]
fn a_plaintext_destination_entry_is_refused_at_parse() {
    let err = advanced("tls:\n  destinations:\n    - { match: 10.0.0.5, plaintext: true }\n")
        .expect_err("plaintext: true is refused");
    assert!(err.contains("insecure_transport"), "{err}");
    advanced("tls:\n  destinations:\n    - { match: 10.0.0.5, plaintext: false }\n")
        .expect("plaintext: false still parses");
}

/// SECRETS-AUDIT SA-2/SA-3: a client identity written with its private key inline.
const INLINE_KEY_MARKER: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7sa2inlinekey";

fn inline_key_cfg() -> crate::config::OutboundCfg {
    advanced(&format!(
        "tls:\n  destinations:\n    - match: ccp.corp.example\n      client_identity:\n        cert: {{ file: /etc/busbar/client.pem }}\n        key: \"-----BEGIN PRIVATE KEY-----\\n{INLINE_KEY_MARKER}\\n-----END PRIVATE KEY-----\\n\"\n"
    ))
    .expect("an inline client key parses")
}

#[test]
fn an_inline_client_key_never_shows_in_debug() {
    let cfg = inline_key_cfg();
    let id = cfg.tls.destinations[0]
        .client_identity
        .as_ref()
        .expect("the identity");
    assert!(matches!(id.key, TlsSource::Inline(_)));
    for shown in [
        format!("{cfg:?}"),
        format!("{cfg:#?}"),
        format!("{:?}", id.key),
    ] {
        assert!(
            !shown.contains(INLINE_KEY_MARKER) && !shown.contains("PRIVATE KEY"),
            "Debug prints the inline key: {shown}"
        );
        assert!(shown.contains("<redacted>"), "{shown}");
    }
    assert!(format!("{:?}", id.cert).contains("/etc/busbar/client.pem"));
}

#[test]
fn an_inline_client_key_is_never_serialized_back_out() {
    let cfg = inline_key_cfg();
    let json = busbar_contract::json::to_string(&cfg).expect("the outbound block serializes");
    assert!(
        !json.contains(INLINE_KEY_MARKER) && !json.contains("PRIVATE KEY"),
        "the inline key is serialized: {json}"
    );
    assert!(json.contains("/etc/busbar/client.pem"), "{json}");
    let yaml = busbar_contract::yaml::to_string(&cfg).expect("the outbound block serializes");
    assert!(
        !yaml.contains(INLINE_KEY_MARKER) && !yaml.contains("PRIVATE KEY"),
        "the inline key is serialized: {yaml}"
    );
}

/// An inline source and every clone of it wipe the text when they drop. Linux only (A23); the
/// kernel test binary runs on jemalloc with freed pages kept mapped (lib.rs, `.cargo/config.toml`).
#[test]
fn an_inline_source_leaves_no_copy_once_dropped() {
    let proof = busbar_contract::canary_scan::WipeProof::text();
    {
        let text = proof.text_payload();
        let source = TlsSource::Inline(text.as_str().to_owned().into());
        let copy = source.clone();
        assert_eq!(source, copy);
        assert_eq!(source.describe(), "inline");
    }
    proof.assert_absent("an inline TLS source and its clone");
}

/// SECRETS-AUDIT SA-2 (designer review 15:27, i): serializing the outbound block redacts the client
/// identity's private key ONLY. An inline CA and an inline certificate chain are public material and
/// are written as they were read, so two different inline CAs never serialize the same.
#[test]
fn only_the_inline_client_key_is_redacted_when_serialized() {
    const CA_MARKER: &str = "MIIBinlineCAcertificatebodyAAAA";
    const CHAIN_MARKER: &str = "MIIBinlineleafcertificatebodyAA";
    let cfg = advanced(&format!(
        "tls:\n  trust_anchors:\n    - \"-----BEGIN CERTIFICATE-----\\n{CA_MARKER}\\n-----END CERTIFICATE-----\\n\"\n  destinations:\n    - match: ccp.corp.example\n      client_identity:\n        cert: \"-----BEGIN CERTIFICATE-----\\n{CHAIN_MARKER}\\n-----END CERTIFICATE-----\\n\"\n        key: \"-----BEGIN PRIVATE KEY-----\\n{INLINE_KEY_MARKER}\\n-----END PRIVATE KEY-----\\n\"\n"
    ))
    .expect("an inline CA, chain and key parse");
    let json = busbar_contract::json::to_string(&cfg).expect("the outbound block serializes");
    let yaml = busbar_contract::yaml::to_string(&cfg).expect("the outbound block serializes");
    for written in [&json, &yaml] {
        assert!(
            written.contains(CA_MARKER),
            "an inline CA is written as read: {written}"
        );
        assert!(
            written.contains(CHAIN_MARKER),
            "an inline certificate chain is written as read: {written}"
        );
        assert!(
            !written.contains(INLINE_KEY_MARKER) && !written.contains("PRIVATE KEY"),
            "the inline key is serialized: {written}"
        );
        assert!(written.contains("<redacted>"), "{written}");
    }
}

/// SECRETS-AUDIT SA-2 (designer review 15:27, ii): nothing detects a change by serializing the
/// outbound block; the restart comparison (`config::restart`, `/outbound/tls`) compares the typed
/// block, which reads an inline key itself. A rotated inline key serializes the same and still
/// reads as changed.
#[test]
fn a_rotated_inline_key_reads_as_changed_though_it_serializes_the_same() {
    let key = |marker: &str| {
        advanced(&format!(
            "tls:\n  destinations:\n    - match: ccp.corp.example\n      client_identity:\n        cert: {{ file: /etc/busbar/client.pem }}\n        key: \"-----BEGIN PRIVATE KEY-----\\n{marker}\\n-----END PRIVATE KEY-----\\n\"\n"
        ))
        .expect("an inline client key parses")
    };
    let (before, after) = (key(INLINE_KEY_MARKER), key("MIIEvQIBADANrotatedkeybody"));
    assert_eq!(
        busbar_contract::json::to_string(&before).expect("serializes"),
        busbar_contract::json::to_string(&after).expect("serializes"),
        "the key is redacted in both"
    );
    assert_ne!(before, after, "the comparison reads the key itself");
    assert_ne!(before.tls, after.tls);
    assert_eq!(before, key(INLINE_KEY_MARKER));
}

/// SECRETS-AUDIT SA-3: private-key material written inline in ANY source (a certificate file pasted
/// with its key, a key misplaced among the trust anchors) is never shown by `Debug` and never
/// serialized; the public material around it is not the point.
#[test]
fn key_material_in_any_inline_source_is_never_shown_or_serialized() {
    let bundle = format!(
        "-----BEGIN CERTIFICATE-----\\nMIIBleafcertificatebodyAAAA\\n-----END CERTIFICATE-----\\n-----BEGIN PRIVATE KEY-----\\n{INLINE_KEY_MARKER}\\n-----END PRIVATE KEY-----\\n"
    );
    let cfg = advanced(&format!(
        "tls:\n  trust_anchors:\n    - \"-----BEGIN EC PRIVATE KEY-----\\n{INLINE_KEY_MARKER}\\n-----END EC PRIVATE KEY-----\\n\"\n  destinations:\n    - match: ccp.corp.example\n      client_identity:\n        cert: \"{bundle}\"\n        key: {{ file: /etc/busbar/client.key }}\n"
    ))
    .expect("parses");
    let json = busbar_contract::json::to_string(&cfg).expect("the outbound block serializes");
    let yaml = busbar_contract::yaml::to_string(&cfg).expect("the outbound block serializes");
    for shown in [json, yaml, format!("{cfg:?}"), format!("{cfg:#?}")] {
        assert!(
            !shown.contains(INLINE_KEY_MARKER) && !shown.contains("PRIVATE KEY"),
            "inline key material is shown or serialized: {shown}"
        );
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(shown.contains("/etc/busbar/client.key"), "{shown}");
    }
}

/// SECRETS-AUDIT SA-3: `Debug` redacts key material only. An inline CA (public material) is shown as
/// written; a client identity's key is redacted whatever it holds, PEM or not.
#[test]
fn debug_shows_an_inline_ca_and_redacts_the_key_whatever_it_holds() {
    const CA_MARKER: &str = "MIIBinlineCAcertificatebodyBBBB";
    const NOT_PEM: &str = "rawkeymaterialwrittenwithoutarmor";
    let cfg = advanced(&format!(
        "tls:\n  trust_anchors:\n    - \"-----BEGIN CERTIFICATE-----\\n{CA_MARKER}\\n-----END CERTIFICATE-----\\n\"\n  destinations:\n    - match: ccp.corp.example\n      client_identity:\n        cert: {{ file: /etc/busbar/client.pem }}\n        key: \"{NOT_PEM}\"\n"
    ))
    .expect("parses");
    let shown = format!("{cfg:?}");
    assert!(
        shown.contains(CA_MARKER),
        "an inline CA is shown as written: {shown}"
    );
    assert!(!shown.contains(NOT_PEM), "the key is shown: {shown}");
    let id = cfg.tls.destinations[0]
        .client_identity
        .as_ref()
        .expect("the identity");
    assert!(!format!("{id:?}").contains(NOT_PEM));
    let json = busbar_contract::json::to_string(&cfg).expect("serializes");
    assert!(!json.contains(NOT_PEM), "the key is serialized: {json}");
}
