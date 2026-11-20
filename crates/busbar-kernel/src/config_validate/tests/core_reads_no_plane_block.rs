// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E08 (core validates only core): a plane's root block reaches core validation untouched and is
//! judged by the plane's own check. Core reads nothing inside it, so a dangling member reference in
//! the block is refused in the plane's words, never in core's.

use busbar_contract::yaml::{Value, ValueExt as _};

use super::validate;

/// The stub plane's refusal: core must report exactly this line.
const STUB_REFUSAL: &str =
    "stub plane: group 'chat' names member 'ghost', which its block does not define";

/// The term the stub plane declared. Core never spells it: the test hands it in.
const TERM: &str = "pools";

const BLOCK: &str = "\
models:
  real: { provider: somewhere }
chat:
  members:
    - model: real
    - model: ghost
";

static SEEN: std::sync::Mutex<Vec<(String, Value)>> = std::sync::Mutex::new(Vec::new());

/// The stub plane's check: it records what it was handed and refuses a member its block does not
/// define. It reads its own block; core never does.
fn stub_plane_check(term: &str, block: &Value) -> Result<(), Vec<String>> {
    SEEN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((term.to_owned(), block.clone()));
    if term != TERM {
        return Ok(());
    }
    let defined: Vec<&str> = block
        .get("models")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(name, _)| name.as_str())
        .collect();
    let mut refusals = Vec::new();
    for (group, body) in block.as_mapping().into_iter().flatten() {
        let Some(group) = group.as_str().filter(|g| *g != "models") else {
            continue;
        };
        let members = body.get("members").and_then(Value::as_sequence);
        for member in members.into_iter().flatten() {
            let Some(name) = member.get("model").and_then(Value::as_str) else {
                continue;
            };
            if !defined.contains(&name) {
                refusals.push(format!(
                    "stub plane: group '{group}' names member '{name}', which its block does not define"
                ));
            }
        }
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

#[test]
fn a_plane_block_reaches_the_plane_check_whole_and_its_refusal_is_the_planes() {
    let block: Value = busbar_contract::yaml::from_str(BLOCK).expect("the block parses");
    let deploy = crate::config::deploy_from_yaml_str(
        "config_version: 1\nlisten: 127.0.0.1:8080\n",
        &crate::config::Grammar::empty(),
    )
    .expect("a minimal document parses");
    let mut cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("resolve the config");
    // The block as the recognizer carries a plane's section: raw, by its term.
    let raw: std::sync::Arc<dyn std::any::Any + Send + Sync> =
        std::sync::Arc::new((TERM, block.clone()));
    cfg.endpoint_resources.insert(TERM, raw);

    super::install_plane_block_check(stub_plane_check);
    let errors = validate(&cfg).expect_err("the plane refuses its dangling member");

    assert!(
        errors.iter().any(|line| line == STUB_REFUSAL),
        "the refusal is the plane's own line, reported as the plane wrote it: {errors:?}"
    );
    assert!(
        !errors
            .iter()
            .any(|line| line.contains("ghost") && line != STUB_REFUSAL),
        "core says nothing of its own about the plane's block: {errors:?}"
    );
    let seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        seen.iter().any(|(term, got)| term == TERM && got == &block),
        "the plane is handed its whole block, unchanged: {seen:?}"
    );
}

/// KA-F34 (core knows only kinds): core validation reads no auth credential's contents and no auth
/// style's settings. The format of a credential and the endpoints a style dials belong to the auth
/// image that declares the style; that image states every endpoint it dials in `check`, and core
/// judges each stated endpoint when the instance opens (plaintext BUSBAR-3160, cloud metadata
/// BUSBAR-3132) and at every FETCH. So core's validation names no field of any one credential format,
/// no style setting and no vendor's token endpoint.
#[test]
fn core_validation_parses_no_auth_credential_format() {
    const CORE: &str = include_str!("../mod.rs");
    for word in [
        "client_email",
        "private_key",
        "token_uri",
        "token_url",
        "oauth2.googleapis.com",
    ] {
        assert!(
            !CORE.contains(word),
            "config_validate names `{word}`, a field of one auth credential format or style; it is the \
             declaring auth image's to read"
        );
    }
}
