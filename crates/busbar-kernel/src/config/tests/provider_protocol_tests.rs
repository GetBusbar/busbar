// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The protocols a provider may name come from what the planes this read admitted declare
//! (DELETE-OLD-INTERFACE v2, step E7): a new-interface plane states them in `describe`
//! (D_PROVIDER_PROTOCOL), and core keeps no list of its own. Judged where the configuration is resolved
//! with those planes: the boot's typed configuration carries no prepared read, so a judgement
//! made later from the configuration alone saw no plane and refused every provider
//! ("unknown protocol '<dialect>' (supported: )").

use crate::config::{self, providers};
use crate::plane_driver::provider_catalog::ProviderPlane;

/// The one admitted provider plane (`models`), stating `dialects` in its description.
fn plane_declaring(protocols: &[&str]) -> ProviderPlane {
    ProviderPlane {
        instance: "models".into(),
        image: "busbar-plane-models".into(),
        protocols: protocols.iter().map(|d| (*d).to_owned()).collect(),
        schema: r#"{"type":"object","additionalProperties":false}"#.into(),
        member_paths: vec!["/models/*".into()],
        group_paths: vec!["/*".into()],
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        want_keys: vec!["context_max".into()],
        settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
        caller_carriers: Vec::new(),
    }
}

/// Resolve one provider `mock` naming `protocol`, reached by one model, under `planes`.
fn resolve(protocol: &str, planes: &[ProviderPlane]) -> Result<(), Vec<String>> {
    resolve_with_destination(protocol, "base_url: https://upstream.example", planes)
}

fn resolve_with_destination(
    protocol: &str,
    destination: &str,
    planes: &[ProviderPlane],
) -> Result<(), Vec<String>> {
    let grammar = crate::tests::pools_grammar(crate::tests::LLM);
    let catalog = providers::catalog_from_str(
        &format!("mock:\n  protocol: {protocol}\n  {destination}\n"),
        &grammar,
    )
    .expect("the catalog parses");
    let deploy = config::deploy_from_yaml_str(
        "providers:\n  mock: {api_key: none}\npools:\n  models:\n    m: {provider: mock}\n",
        &grammar,
    )
    .expect("the deployment parses");
    config::resolve_with_provider_planes(&deploy, &catalog, planes).map(|_| ())
}

/// A provider whose `protocol` an admitted plane declares resolves.
#[test]
fn a_protocol_an_admitted_plane_declares_resolves() {
    let planes = [plane_declaring(&["beta", "gamma", "alpha"])];
    for protocol in ["alpha", "beta", "gamma"] {
        if let Err(errors) = resolve(protocol, &planes) {
            panic!("a provider naming '{protocol}' resolves: {errors:?}");
        }
    }
}

#[test]
fn command_only_provider_resolves_without_a_base_url() {
    let planes = [plane_declaring(&["alpha"])];
    let result = resolve_with_destination("alpha", "command: /opt/tools/server", &planes);
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn provider_without_an_effective_destination_is_refused() {
    let planes = [plane_declaring(&["alpha"])];
    let errors = resolve_with_destination("alpha", "base_url: ''", &planes)
        .expect_err("an empty base URL with no command has no destination");
    assert!(
        errors
            .iter()
            .any(|error| error == "providers.mock.base_url: required core field is absent"),
        "{errors:?}"
    );
}

/// A protocol no admitted plane declares is refused at resolve, naming the supported ones.
#[test]
fn a_protocol_no_admitted_plane_declares_is_refused_naming_the_supported_ones() {
    // docs/errors/1.6/BUSBAR-3126.md states the line: the words sorted.
    let planes = [plane_declaring(&["alpha", "beta"])];
    let errors = resolve("nope", &planes).expect_err("an undeclared protocol is refused");
    assert!(
        errors.iter().any(|e| e
            .contains("provider 'mock' has unknown protocol 'nope': must be one of: alpha, beta")),
        "{errors:?}"
    );
}

/// The supported set is every admitted plane's declared dialects, each once.
#[test]
fn the_supported_set_is_what_the_admitted_planes_declare() {
    let mut second = plane_declaring(&["alpha", "delta"]);
    second.instance = "models-2".into();
    let planes = [plane_declaring(&["beta", "alpha"]), second];
    let supported = super::supported_provider_protocols(&planes);
    assert_eq!(supported, ["alpha", "beta", "delta"]);
    assert_eq!(
        super::provider_protocol_refusal(&supported, "mock", "alpha"),
        None
    );
}

/// With no admitted plane declaring any protocol, the refusal says why instead of listing nothing.
#[test]
fn with_no_declaring_plane_the_refusal_says_none_is_supported() {
    let supported = super::supported_provider_protocols(&[]);
    let refusal = super::provider_protocol_refusal(&supported, "mock", "alpha")
        .expect("no plane declares 'alpha'");
    assert!(
        refusal.contains("supported: none; no admitted plane declares a provider protocol"),
        "{refusal}"
    );
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;
