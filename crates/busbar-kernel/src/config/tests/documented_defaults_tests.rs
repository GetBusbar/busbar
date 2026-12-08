// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every default and "may be omitted" the configuration reference (`docs/configuration.md`) states,
//! asserted as the literal the page prints. Each test names the page rows it holds up.

use busbar_contract::member_set::MemberSetWords;
use busbar_contract::yaml::{from_str, Value};

use super::{ProviderDef, ProviderDeploy, ResolvedProvider};
use crate::config::member_sets::{read_sets_folded, MemberRef, MemberSetDecl};

/// `@set.breaker.*` (base 15, max 120, trip.mode error_rate, window 30, threshold 0.5, min_requests 5,
/// consecutive_n 3), `@set.failover.*` (timeout 120, max_hops 3, no exclusions) and `@set.affinity.mode`
/// (session) when the pool writes nothing.
#[test]
fn an_unwritten_pool_policy_takes_the_documented_defaults() {
    use crate::config::sets::{
        AffinityCfg, AffinityMode, BreakerCfg, BreakerTripConfig, BreakerTripMode, FailoverCfg,
    };
    let breaker: BreakerCfg = from_str("{}").expect("an empty breaker parses");
    assert_eq!(breaker.base_cooldown_secs, 15);
    assert_eq!(breaker.max_cooldown_secs, 120);
    let whole = BreakerCfg::default();
    assert_eq!(
        (whole.base_cooldown_secs, whole.max_cooldown_secs),
        (15, 120)
    );

    let trip: BreakerTripConfig = from_str("{}").expect("an empty trip parses");
    assert_eq!(trip.mode, BreakerTripMode::ErrorRate);
    assert_eq!(trip.window_secs, 30);
    assert!(
        (trip.threshold - 0.5).abs() < f64::EPSILON,
        "{}",
        trip.threshold
    );
    assert_eq!(trip.min_requests, 5);
    assert_eq!(trip.consecutive_n, 3);

    let failover: FailoverCfg = from_str("{}").expect("an empty failover parses");
    assert_eq!(failover.timeout_secs, 120);
    assert_eq!(failover.max_hops, 3);
    assert!(
        failover.exclusions.is_none(),
        "no exclusions unless written"
    );

    let affinity: AffinityCfg = from_str("{}").expect("an empty affinity parses");
    assert_eq!(affinity.mode, AffinityMode::Session);
    assert!(affinity.header_name.is_none());
}

const SETS: MemberSetDecl<'static> = MemberSetDecl {
    instance: "defaults",
    root_term: "fleet",
    member_paths: &["/trucks/*"],
    set_paths: &["/convoys/*"],
    scope_kinds: &["convoy"],
    words: MemberSetWords {
        set: "convoy",
        sets: "convoys",
        member: "truck",
        members: "trucks",
    },
    want_keys: &[],
};

/// `@set.members[]`: an unwritten weight is 1, and tier, tags, attempt_timeout_ms, context_max and
/// reasoning are all absent (so the model's value stands); a set that writes no policy carries none.
#[test]
fn an_unwritten_pool_member_takes_the_documented_defaults() {
    let block: Value =
        from_str("convoys:\n  north:\n    members:\n      - m1\n      - { name: m2 }\n")
            .expect("the block is YAML");
    let sets = read_sets_folded(&block, &SETS, &|key: &str| {
        key == "reasoning" || key == "context_max"
    })
    .expect("the set reads");
    let north = &sets["north"];
    for (member, name) in north.members.iter().zip(["m1", "m2"]) {
        assert_eq!(member, &MemberRef::named(name));
        assert_eq!(member.weight, 1);
        assert!(member.tier.is_none());
        assert!(member.tags.is_empty());
        assert!(member.attempt_timeout_ms.is_none());
        assert!(
            !member.attrs.contains_key("reasoning") && !member.attrs.contains_key("context_max"),
            "no member override unless written: {:?}",
            member.attrs
        );
    }
    assert!(north.breaker.is_none() && north.failover.is_none() && north.affinity.is_none());
    assert!(north.weights.is_empty() && north.tier.is_none() && north.attempt_timeout_ms.is_none());
}

/// `auth.key_ttl` (90d), `auth.one_time_tokens.max_unused_per_key` (256) and `max_unused_per_node`
/// (4096), `auth.signing_key` (none), `auth.chain` (empty here; the load refuses it), `auth.role_bindings`
/// ({}), `auth.require_if_match` (unset, so false) when `auth:` writes none of them.
#[test]
fn an_unwritten_auth_block_takes_the_documented_defaults() {
    let auth: crate::config::auth::AuthDeployCfg =
        busbar_contract::json::parse_str("{}").expect("an empty auth block parses");
    assert!(auth.key_ttl.is_none());
    assert_eq!(
        crate::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
        7_776_000
    );
    assert_eq!(
        crate::config::parse::parse_duration_secs("90d").unwrap(),
        7_776_000,
        "90d is 90 days of seconds"
    );
    assert_eq!(auth.one_time_tokens.max_unused_per_key, 256);
    assert_eq!(auth.one_time_tokens.max_unused_per_node, 4096);
    assert!(auth.signing_key.is_none());
    assert!(auth.chain.is_empty());
    assert!(auth.role_bindings.is_empty());
    assert!(auth.require_if_match.is_none());
}

/// `auth.policy.delegated_mint.*`: disabled, nobody may delegate, no ttl or ceiling bound, depth 1,
/// ceiling not required, rate {max: 10, window: 1m}, no host-op instance.
#[test]
fn an_unwritten_delegated_mint_block_takes_the_documented_defaults() {
    let policy: crate::config::auth::AuthPolicyCfg =
        from_str("{}").expect("an empty policy parses");
    let d = &policy.delegated_mint;
    assert!(!d.enabled);
    assert!(d.principals.is_empty());
    assert!(d.max_ttl.is_none());
    assert_eq!(d.max_depth, 1);
    assert!(!d.require_ceiling);
    assert!(d.max_ceiling_micros.is_none());
    assert_eq!(d.rate.max, 10);
    assert_eq!(d.rate.window, "1m");
    assert!(d.instances.is_empty());
}

/// `plugins.*`: the scan is off, the directory is `plugins`, no fetch, floor, publisher or breaker is
/// written and nothing unsigned is allowed.
#[test]
fn an_unwritten_plugins_block_takes_the_documented_defaults() {
    let plugins: super::PluginsCfg = from_str("{}").expect("an empty plugins block parses");
    assert!(!plugins.enabled);
    assert_eq!(plugins.dir, "plugins");
    assert!(plugins.fetch.is_empty());
    assert!(plugins.min_versions.is_empty());
    assert!(plugins.trust.publishers.is_empty());
    assert!(!plugins.trust.allow_untrusted);
    assert!(plugins.breakers.is_empty());
}

/// `hooks.<name>.*`: kind gate, timeout_ms 1, on_empty reject, output_window_bytes 4194304,
/// expose_message false, priority 0, when only `module` is written.
#[test]
fn an_unwritten_hook_definition_takes_the_documented_defaults() {
    use crate::config::hooks::{HookDefCfg, HookKind};
    let def: HookDefCfg = from_str("module: image\n").expect("a hook with only a module parses");
    assert!(def.kind.is_none() && def.timeout_ms.is_none() && def.on_empty.is_none());
    assert!(!def.expose_message);
    assert!(def.output_window_bytes.is_none());
    let hook = super::hook_cfg_from_def(&def).expect("the definition resolves");
    assert!(matches!(hook.kind, HookKind::Gate));
    assert_eq!(hook.timeout_ms, 1);
    assert_eq!(hook.output_window(), 4_194_304);
    assert!(
        hook.on_empty.is_none(),
        "reject is the gate's reading of an unwritten on_empty"
    );
    assert!(!hook.expose_message);
    assert_eq!(hook.priority, 0);
    assert!(hook.groups.is_empty(), "every caller");
}

/// `security.blocked_metadata_hosts` ([]) and `identity-providers.<name>.*` (no ceiling written,
/// no token, no browser login, settings {}).
#[test]
fn an_unwritten_security_and_identity_provider_block_take_the_documented_defaults() {
    let security: crate::config::sections::SecurityCfg =
        from_str("{}").expect("an empty security block parses");
    assert!(security.blocked_metadata_hosts.is_empty());
    assert!(security.allow_metadata_hosts.is_empty());

    let idp: crate::config::auth::IdentityProviderCfg =
        from_str("module: keys\n").expect("a provider with only a module parses");
    assert!(
        idp.max_admin_scope.is_none(),
        "read-only is the reading of an unwritten ceiling"
    );
    assert!(idp.token.is_none());
    assert!(idp.browser_login.is_none());
    assert_eq!(idp.settings, Default::default());
    assert!(idp.insecure_transport.is_none());
}

/// `provider catalog.<name>.*`: only protocol and base_url are required; error_map {}, health, path,
/// path_base, token_url, scope, subject and auth are all absent when unwritten.
#[test]
fn an_unwritten_provider_catalog_entry_takes_the_documented_defaults() {
    let catalog = crate::config::providers::catalog_from_str(
        "p: {protocol: x, base_url: https://a.example}\n",
        &crate::config::Grammar::empty(),
    )
    .expect("a catalog entry with protocol and base_url parses");
    let def = &catalog["p"];
    assert!(def.error_map.is_empty());
    assert!(def.health.is_none());
    assert!(def.path.is_none());
    assert!(def.path_base.is_none());
    assert!(def.token_url.is_none());
    assert!(def.scope.is_none());
    assert!(def.subject.is_none());
    assert!(def.auth.is_none());
    assert!(def.allow_metadata_hosts.is_empty());

    let Err(no_base) = crate::config::providers::catalog_from_str(
        "p: {protocol: x}\n",
        &crate::config::Grammar::empty(),
    ) else {
        panic!("a catalog entry with no base_url (and no command) is refused");
    };
    assert!(no_base.to_string().contains("base_url"), "{no_base}");
}

/// `providers.<name>.*`: a deployment that writes only its `api_key` writes none of the rest, and the
/// resolved provider takes each of those values from the catalog entry.
#[test]
fn an_unwritten_provider_deployment_inherits_the_catalog_entry() {
    let def: ProviderDef = from_str(
        "protocol: proto-a\nbase_url: https://api.example.com\nerror_map: {a: x}\n\
         health: {mode: dead, interval_secs: 9}\npath: /v1/p\npath_base: /v1/base\n\
         token_url: https://login.example.com/t\nscope: s1\nsubject: sub@example\n\
         auth: jwt-bearer\n",
    )
    .expect("a catalog entry");
    let dep: ProviderDeploy =
        from_str("api_key: { module: fixture-source, settings: { slot: K } }\n")
            .expect("a deployment");
    assert!(dep.protocol.is_none() && dep.base_url.is_none() && dep.error_map.is_none());
    assert!(dep.path.is_none() && dep.path_base.is_none() && dep.health.is_none());
    assert!(dep.token_url.is_none() && dep.scope.is_none() && dep.subject.is_none());
    assert!(dep.auth.is_none() && dep.insecure_transport.is_none());
    assert!(dep.allow_metadata_hosts.is_none() && dep.options.is_empty());

    let p = ResolvedProvider::merge(&def, &dep);
    assert_eq!(p.base_url, "https://api.example.com");
    assert_eq!(p.path.as_deref(), Some("/v1/p"));
    assert_eq!(p.path_base.as_deref(), Some("/v1/base"));
    assert_eq!(p.token_url.as_deref(), Some("https://login.example.com/t"));
    assert_eq!(p.scope.as_deref(), Some("s1"));
    assert_eq!(p.subject.as_deref(), Some("sub@example"));
    assert_eq!(p.auth.as_ref().map(|a| a.as_str()), Some("jwt-bearer"));
    assert_eq!(p.health.as_ref().and_then(|h| h.interval_secs), Some(9));
    assert_eq!(
        p.table.get("protocol").and_then(|v| v.as_str()),
        Some("proto-a")
    );
    assert_eq!(
        p.table.get("error_map").map(ToString::to_string).as_deref(),
        Some(r#"{"a":"x"}"#),
        "the catalog's error_map stands under an unwritten one"
    );
    assert!(p.allow_metadata_hosts.is_empty());
}
