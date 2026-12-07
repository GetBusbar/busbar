// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-09 as the owner ruled it (RULES D12, G: "config is literal, no store named = no store"):
//! a config that names no `store:` has no store, and core runs without one (ONE-PATH: core runs
//! alone with zero plugins; a missing kind is never an error unless the config references it).
//! What it may not do is quietly lose what an operator expects to persist: every feature that keeps
//! durable records is refused at validate, one refusal per feature, naming the feature's own key
//! and `store:` as the remedy. Never an in-memory store nobody asked for.

use super::validate;

fn storeless(rest: &str) -> Result<(), Vec<String>> {
    let yaml = format!("config_version: 1\nlisten: 127.0.0.1:8080\nproviders: {{}}\n{rest}");
    let deploy = crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty())
        .expect("a store-less stamped document parses");
    assert!(deploy.store.is_none(), "the document names no store");
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("resolve the config");
    validate(&cfg)
}

fn store_refusals(errors: &[String]) -> Vec<&String> {
    errors
        .iter()
        .filter(|line| line.contains("store"))
        .collect()
}

#[test]
fn a_config_that_names_no_store_is_not_refused_for_its_absence() {
    let errors = storeless("auth:\n  chain: [anonymous]\n")
        .err()
        .unwrap_or_default();
    assert!(
        !errors.iter().any(|line| line.starts_with("BUSBAR-3120: ")),
        "no store named is no store, never a refusal: {errors:?}"
    );
    assert!(
        store_refusals(&errors).is_empty(),
        "a config whose features keep no durable records needs no store: {errors:?}"
    );
}

#[test]
fn keys_in_the_auth_chain_without_a_store_are_refused_by_name() {
    let errors = storeless("auth:\n  chain: [keys]\n").expect_err("admin-minted keys need a store");
    assert!(
        errors
            .iter()
            .any(|line| line.contains("auth.chain") && line.contains("store:")),
        "the refusal names auth.chain and store: {errors:?}"
    );
}

#[test]
fn a_budgeted_group_without_a_store_is_refused_by_name() {
    let errors = storeless(
        "auth:\n  chain: [anonymous]\ngroups:\n  acme:\n    limits:\n      - { budget: 1000000, per: month }\n",
    )
    .expect_err("a group's spend ledger needs a store");
    assert!(
        errors
            .iter()
            .any(|line| line.contains("groups.acme") && line.contains("store:")),
        "the refusal names groups.acme and store: {errors:?}"
    );
}

#[test]
fn each_feature_that_keeps_durable_records_is_refused_once_under_its_own_key() {
    let errors = storeless(
        "auth:\n  chain: [keys]\ngroups:\n  acme:\n    limits:\n      - { budget: 1000000, per: month }\n  team:\n    child_default: { limits: [ { budget: 500, per: month } ] }\n",
    )
    .expect_err("three durable features need a store");
    let remedies: Vec<&String> = errors
        .iter()
        .filter(|line| line.contains("this config names no `store:`"))
        .collect();
    assert_eq!(
        remedies.len(),
        3,
        "one refusal per feature, never one lumped refusal: {errors:?}"
    );
    for feature in [
        "auth.chain names `keys`",
        "groups.acme sets limits",
        "groups.team.child_default provisions groups",
    ] {
        assert_eq!(
            remedies
                .iter()
                .filter(|line| line.contains(feature))
                .count(),
            1,
            "the refusal names {feature}: {errors:?}"
        );
    }
}
