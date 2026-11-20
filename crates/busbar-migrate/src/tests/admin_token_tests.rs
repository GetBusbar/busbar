// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-TOKEN-MIGRATE: a 1.5.5 operator credential's `token:` is migrated, never refused. The first
//! boot writes `settings: {sha256: <digest>}` in its place, the written file holds no reference and
//! no token, `config.yaml.1.5.5` keeps the original, and the restarted (stamped) boot reads it.

use busbar_contract::yaml::{Value as Yaml, ValueExt as _};

use super::*;
use crate::scratch::{accept, facts, Scratch};
use crate::{backup_path, plan, read_version, write, Facts, Inputs, Written, CONFIG_FORMAT};

/// The admin token the 1.5.5 fixture's process holds (dist/default/tests/common/chat_spend.rs
/// `ADMIN_TOKEN`), and the variable its reference names.
const TOKEN: &str = "chat-spend-admin";
const VARIABLE: &str = "BUSBAR_ADMIN_TOKEN";

/// The 1.5.5 shape dist/default/tests/common/chat_spend.rs `serve` writes (:96): the operator
/// credential as a reference on its definition, and the admin chain naming it.
const FIXTURE: &str = "\
listen: \"127.0.0.1:18080\"
admin_listen: \"127.0.0.1:18081\"
identity-providers: {admin-tokens: {module: admin-tokens, token: {env: BUSBAR_ADMIN_TOKEN}}}
auth: {chain: [keys], signing_key: {file: /run/busbar/signing.key}, admin_auth: [admin-tokens]}
store:
  module: sqlite
";

/// The same credential written in block style, with the operator's comments.
const BLOCK: &str = "\
listen: \"127.0.0.1:18080\"
admin_listen: \"127.0.0.1:18081\"
# the operator credential
identity-providers:
  admin-tokens:
    module: admin-tokens
    token:
      env: BUSBAR_ADMIN_TOKEN   # set by the launcher
auth:
  chain: [keys]
  admin_auth: [admin-tokens]
store:
  module: sqlite
";

/// The fixture's module word: the operator row this test's core admitted.
fn names_the_operator(module: &str) -> bool {
    module == "admin-tokens"
}

/// Core's resolution as the boot makes it with [`VARIABLE`] set to [`TOKEN`]: that reference
/// resolves to the token's digest; any other is refused naming its source only.
fn resolves(token: &Yaml) -> Result<String, String> {
    match token.get("env").and_then(Yaml::as_str) {
        Some(VARIABLE) => Ok(busbar_contract::redacted::sha256_hex(TOKEN.as_bytes())),
        _ => Err("secret module 'env' refused it: the variable is not set".to_owned()),
    }
}

/// The boot's facts with an admitted operator row and a resolvable reference.
fn admitted() -> Facts {
    Facts {
        operator: Operator {
            names: names_the_operator,
            digest: resolves,
        },
        ..facts()
    }
}

/// The 1.6.0 strict read of the operator credential, as the restarted boot judges it (config
/// validation's operator rule, BUSBAR-3115): a `token:` on a definition is refused.
fn as_1_6_reads(text: &str, _: Option<&str>) -> Result<(), String> {
    let doc: Yaml = busbar_contract::yaml::from_str(text).map_err(|error| error.to_string())?;
    let Some(Yaml::Map(defs)) = doc.get("identity-providers") else {
        return Ok(());
    };
    for (name, def) in defs {
        if def.get("token").is_some() {
            return Err(format!(
                "identity-providers.{}: a `token:` is refused; give the operator credential \
                 `settings: {{sha256: \"<digest>\"}}`",
                name.as_str().unwrap_or_default()
            ));
        }
    }
    Ok(())
}

/// The operator definition of a written document.
fn operator_def(doc: &Yaml) -> &Yaml {
    doc.get("identity-providers")
        .and_then(|defs| defs.get("admin-tokens"))
        .expect("the operator definition is kept")
}

/// The red of R34 (NEEDS 864): the 1.5.5 fixture is planned, written and stamped with the digest in
/// place of the reference, and the restarted boot reads the stamped file (nothing to upgrade, the
/// strict read accepts it), so it boots and the token its clients present still matches. The
/// reference resolves only at the write (the converting boot has opened its secret instances by
/// then), and the write's strict read is the one that refuses a `token:`.
#[test]
fn admin_token_of_the_1_5_5_fixture_becomes_its_digest_and_the_restart_reads_it() {
    let scratch = Scratch::new();
    let path = scratch.deployment(FIXTURE);
    let facts = admitted();
    let digest = busbar_contract::redacted::sha256_hex(TOKEN.as_bytes());

    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .expect("a 1.5.5 operator token is migrated, never refused");
    assert!(
        planned
            .report()
            .iter()
            .any(|line| line.starts_with("identity-providers.admin-tokens: ")),
        "the upgrade reports the definition it changed: {:?}",
        planned.report()
    );
    for line in planned.report().iter().chain(planned.warnings()) {
        assert!(
            !line.contains(TOKEN) && !line.contains(&digest),
            "no report line carries the token or its digest"
        );
    }

    assert_eq!(write(&planned, &as_1_6_reads), Ok(Written::Stamped));
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(read_version(&written), Ok(CONFIG_FORMAT));
    let doc: Yaml = busbar_contract::yaml::from_str(&written).unwrap();
    let def = operator_def(&doc);
    assert_eq!(
        def.get("module").and_then(Yaml::as_str),
        Some("admin-tokens")
    );
    assert!(
        def.get("token").is_none(),
        "the 1.5.5 reference is removed from the written file"
    );
    let settings = def
        .get("settings")
        .and_then(Yaml::as_mapping)
        .expect("the operator credential's settings are written");
    assert_eq!(settings.len(), 1, "the settings hold the digest alone");
    assert_eq!(
        def.get("settings")
            .and_then(|s| s.get("sha256"))
            .and_then(Yaml::as_str),
        Some(digest.as_str()),
        "the digest is the SHA-256 of the token the clients present"
    );
    assert!(!written.contains(VARIABLE) && !written.contains(TOKEN));
    assert_eq!(
        doc.get("auth")
            .and_then(|auth| auth.get("admin_auth"))
            .and_then(|chain| chain.get(0))
            .and_then(Yaml::as_str),
        Some("admin-tokens"),
        "the admin chain still names the operator credential"
    );
    assert_eq!(
        std::fs::read_to_string(backup_path(&path)).unwrap(),
        FIXTURE,
        "the backup keeps the original reference"
    );
    for name in scratch.names() {
        let text = std::fs::read_to_string(scratch.dir().join(&name)).unwrap_or_default();
        assert!(!text.contains(TOKEN), "{name} carries the token");
    }

    // The restart: the stamped file has nothing to upgrade, and its strict read accepts it.
    assert_eq!(as_1_6_reads(&written, None), Ok(()));
    let again = plan(&Inputs::new(&path, &facts, &as_1_6_reads)).unwrap_err();
    assert_eq!(again.word(), "CONFIG", "{again}");
    assert!(again.to_string().contains("nothing to upgrade"), "{again}");
}

/// A block-style definition is rewritten in place: the operator's comment stays, the reference goes.
#[test]
fn admin_token_in_block_style_is_rewritten_in_place() {
    let scratch = Scratch::new();
    let path = scratch.deployment(BLOCK);
    let facts = admitted();
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .expect("a 1.5.5 operator token is migrated, never refused");
    assert_eq!(write(&planned, &as_1_6_reads), Ok(Written::Stamped));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# the operator credential"), "{text}");
    assert!(
        !text.contains(VARIABLE) && !text.contains("launcher"),
        "{text}"
    );
    let doc: Yaml = busbar_contract::yaml::from_str(&text).unwrap();
    assert_eq!(
        operator_def(&doc)
            .get("settings")
            .and_then(|s| s.get("sha256"))
            .and_then(Yaml::as_str),
        Some(busbar_contract::redacted::sha256_hex(TOKEN.as_bytes()).as_str())
    );
    assert!(operator_def(&doc).get("token").is_none());
}

/// A reference core cannot resolve refuses CONFIG naming the definition, with the remedy; nothing is
/// written and the refusal carries no value.
#[test]
fn admin_token_an_unresolvable_reference_refuses_and_writes_nothing() {
    let scratch = Scratch::new();
    let path = scratch.deployment(&FIXTURE.replace(VARIABLE, "UNSET_ADMIN_TOKEN"));
    let facts = admitted();
    let planned = plan(&Inputs::new(&path, &facts, &accept)).unwrap();
    let refused = write(&planned, &accept).unwrap_err();
    assert_eq!(refused.word(), "CONFIG", "{refused}");
    let text = refused.to_string();
    assert!(
        text.contains("identity-providers.admin-tokens.token"),
        "{text}"
    );
    assert!(text.contains("settings: {sha256:"), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        FIXTURE.replace(VARIABLE, "UNSET_ADMIN_TOKEN"),
        "config.yaml is unchanged"
    );
    assert!(!backup_path(&path).exists(), "nothing was written");
}

/// A definition carrying both a `token:` and a `settings` digest is ambiguous: refused, not chosen.
#[test]
fn admin_token_beside_written_settings_is_refused() {
    let scratch = Scratch::new();
    let other = "0".repeat(64);
    let path = scratch.deployment(&FIXTURE.replace(
        "token: {env: BUSBAR_ADMIN_TOKEN}",
        &format!("token: {{env: BUSBAR_ADMIN_TOKEN}}, settings: {{sha256: \"{other}\"}}"),
    ));
    let refused = plan(&Inputs::new(&path, &admitted(), &accept)).unwrap_err();
    assert_eq!(refused.word(), "CONFIG", "{refused}");
    let text = refused.to_string();
    assert!(text.contains("identity-providers.admin-tokens"), "{text}");
    assert!(!text.contains(&other), "{text}");
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
}

/// A `token:` on a definition core does not bind as the operator is not the operator credential's:
/// the upgrade leaves it to the strict read, which refuses it in its own words.
#[test]
fn admin_token_on_a_definition_that_is_not_the_operator_is_left_as_written() {
    let scratch = Scratch::new();
    let path = scratch.deployment(FIXTURE);
    let facts = Facts {
        operator: Operator {
            names: |_| false,
            digest: resolves,
        },
        ..facts()
    };
    let planned = plan(&Inputs::new(&path, &facts, &accept)).unwrap();
    assert!(
        planned
            .planned()
            .contains("token: {env: BUSBAR_ADMIN_TOKEN}"),
        "{}",
        planned.planned()
    );
    assert!(as_1_6_reads(planned.planned(), None).is_err());
}

/// Core's own resolver refuses what no admitted source reads, and never echoes a value.
#[test]
fn admin_token_the_process_resolver_refuses_without_echo() {
    let literal: Yaml = busbar_contract::yaml::from_str("\"s3cret-inline-token\"").unwrap();
    let refused = (Operator::of_process().digest)(&literal).unwrap_err();
    assert_eq!(refused, NOT_A_REFERENCE);
    let unset: Yaml = busbar_contract::yaml::from_str(
        "{module: env, settings: {key: BUSBAR_MIGRATE_TEST_UNSET_ADMIN_TOKEN}}",
    )
    .unwrap();
    assert!((Operator::of_process().digest)(&unset).is_err());
}

/// The digest's text is the 64 lower-case hex characters the operator row reads.
#[test]
fn admin_token_digest_is_lower_case_hex() {
    let digest = busbar_contract::crypto::sha256(TOKEN.as_bytes());
    assert_eq!(
        lower_hex(&digest),
        busbar_contract::redacted::sha256_hex(TOKEN.as_bytes())
    );
    assert_eq!(lower_hex(&digest).len(), 64);
}
