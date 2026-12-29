// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The caller's own upstream key (BYOK): reading it from its one carrier, and the words of its absence.

use crate::byok::{absent, presented};
use crate::snapshot::{Caller, Member, Route, Set};
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer as _};
fn head(pairs: &[(&str, &str)]) -> Reply {
    let mut head = Reply::new();
    for (name, value) in pairs {
        head.put_pair(tag::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    head
}

#[test]
fn the_callers_key_is_read_from_its_one_carrier_only() {
    let bearer = Caller {
        field: "authorization".into(),
        bearer: true,
        ..Caller::default()
    };
    let sent = head(&[
        ("Authorization", "Bearer  sk-own"),
        ("x-api-key", "sk-other"),
    ]);
    assert_eq!(
        presented(&bearer, Records::new(sent.as_bytes())),
        Some("sk-own")
    );
    let basic = head(&[("authorization", "Basic sk-own")]);
    assert_eq!(presented(&bearer, Records::new(basic.as_bytes())), None);
    let empty = head(&[("authorization", "Bearer ")]);
    assert_eq!(presented(&bearer, Records::new(empty.as_bytes())), None);
    assert_eq!(presented(&bearer, Records::new(head(&[]).as_bytes())), None);
    let header = Caller {
        field: "x-api-key".into(),
        bearer: false,
        ..Caller::default()
    };
    assert_eq!(
        presented(&header, Records::new(sent.as_bytes())),
        Some("sk-other")
    );
    let said = absent(&bearer);
    assert_eq!(
        said,
        "authentication required: present your own upstream key on `authorization` (BUSBAR-4074)"
    );
}

#[test]
fn a_key_is_read_past_any_case_of_bearer_and_never_with_a_line_break() {
    let bearer = Caller {
        field: "authorization".into(),
        bearer: true,
        ..Caller::default()
    };
    let header = Caller {
        field: "x-api-key".into(),
        bearer: false,
        ..Caller::default()
    };
    let lower = head(&[("authorization", "bearer sk-own")]);
    assert_eq!(
        presented(&bearer, Records::new(lower.as_bytes())),
        Some("sk-own")
    );
    let split = head(&[
        ("authorization", "Bearer sk\r\nx-admin: 1"),
        ("x-api-key", "sk\nx"),
    ]);
    for caller in [&bearer, &header, &Caller::default()] {
        assert_eq!(presented(caller, Records::new(split.as_bytes())), None);
    }
}

const POOLS: &str = "pools:\n  models:\n    m: {provider: a}\n    n: {provider: b}\n  \
    byok: {members: [m], upstream_credentials: passthrough}\n  own: {members: [m]}\n";

fn plane() -> busbar_config::Plane {
    busbar_config::Plane {
        term: "pools".into(),
        members: vec!["/models/*".into()],
        catalog: true,
        ..Default::default()
    }
}

fn settled(auth: &str, pools: &str) -> busbar_config::Settled {
    let text = format!("config_version: 1\nauth: {{{auth}}}\n{pools}");
    busbar_config::load::read(&text).expect("settles")
}

fn set(name: &str, members: &[usize], fallback: Option<&str>) -> Set {
    Set {
        name: name.into(),
        members: members.to_vec(),
        weights: vec![1; members.len()],
        capacities: Vec::new(),
        labels: Vec::new(),
        strategy: None,
        fallback: fallback.map(str::to_owned),
        explicit_weights: false,
        breaker: busbar_config::BREAKER,
        failover: busbar_config::FAILOVER,
        caller: None,
        hedge: None,
        hooks: Vec::new(),
    }
}

/// Assembles `sets` over the members `m` (provider `a`) and `n` (provider `b`), each on `protocol`.
fn assembled(
    settled: &busbar_config::Settled,
    (sets, protocol): (Vec<Set>, &str),
    gated: &[&str],
    carriers: &[(&str, Option<&str>)],
) -> Result<(Vec<Set>, Vec<Member>), u16> {
    let member = |name: &str, provider: &str| Member {
        name: name.into(),
        provider: provider.into(),
        protocol: protocol.into(),
        ..Member::default()
    };
    let route = Route {
        auth_instances: gated.iter().map(|name| (*name).to_owned()).collect(),
        ..Route::default()
    };
    let carriers: Vec<_> = carriers
        .iter()
        .map(|(field, scheme)| {
            let scheme = scheme.map(str::to_owned);
            (
                "openai".to_owned(),
                busbar_plugin_sdk::auth::CF_HEADER,
                (*field).to_owned(),
                scheme,
            )
        })
        .collect();
    let mut members = vec![member("m", "a"), member("n", "b")];
    crate::byok::assemble(settled, &plane(), &[route], sets, &mut members, &carriers)
        .map(|sets| (sets, members))
        .map_err(|refusal| refusal.code)
}

const BEARER: (&str, Option<&str>) = ("authorization", Some("Bearer"));

#[test]
fn a_passthrough_set_binds_only_to_a_carrier_nothing_before_it_reads() {
    let open = settled("chain: [anonymous]", POOLS);
    let byok = |members: &[usize]| vec![set("byok", members, None)];
    let bound = assembled(&open, (byok(&[0]), "openai"), &[], &[BEARER]);
    let (sets, members) = bound.expect("binds");
    let caller = sets[0].caller.as_ref().expect("a carrier");
    assert_eq!(
        (caller.field.as_str(), caller.bearer),
        ("authorization", true)
    );
    assert_eq!(members[0].caller, None, "the member itself is Busbar's key");

    let refused = |settled, of, gated: &[&str], carriers: &[(&str, Option<&str>)]| {
        assembled(settled, of, gated, carriers).expect_err("refused")
    };
    let keys = settled("chain: [keys]", POOLS);
    let corp = settled(
        "chain: [corp]",
        &format!("identity-providers: {{corp: {{module: oidc}}}}\n{POOLS}"),
    );
    let signed = settled("chain: [anonymous], signing_key: {env: K}", POOLS);
    let one = || (byok(&[0]), "openai");
    assert_eq!(refused(&open, (byok(&[0]), "other"), &[], &[BEARER]), 3413);
    assert_eq!(refused(&keys, one(), &[], &[BEARER]), 3414);
    assert_eq!(refused(&corp, one(), &[], &[BEARER]), 3414);
    assert_eq!(
        refused(&open, one(), &["keys"], &[BEARER]),
        3414,
        "a route's own chain"
    );
    assert_eq!(
        refused(&signed, one(), &[], &[BEARER]),
        3414,
        "core's ticket verifier"
    );
    assert_eq!(
        refused(&open, (byok(&[0, 1]), "openai"), &[], &[BEARER]),
        3415
    );
    for field in [
        "cookie",
        "Proxy-Authorization",
        "x-forwarded-for",
        "x-admin-token",
        "dpop",
    ] {
        assert_eq!(
            refused(&open, one(), &[], &[(field, None)]),
            3186,
            "{field}"
        );
    }
    let crossing = vec![set("byok", &[0], Some("own")), set("own", &[0], None)];
    assert_eq!(refused(&open, (crossing, "openai"), &[], &[BEARER]), 3184);
}

#[test]
fn a_member_called_by_name_takes_the_passthrough_its_section_or_entry_states() {
    let default =
        "pools:\n  upstream_credentials: passthrough\n  models:\n    m: {provider: a}\n    \
                   n: {provider: b, upstream_credentials: own}\n";
    let open = settled("chain: [anonymous]", default);
    let named = |protocol| {
        assembled(&open, (Vec::new(), protocol), &[], &[BEARER])
            .expect("binds")
            .1
    };
    let members = named("openai");
    assert_eq!(
        members[0].caller.as_ref().map(|c| c.field.as_str()),
        Some("authorization")
    );
    assert_eq!(members[1].caller, None);
    // No carrier to take the key on: the call is refused, never sent on Busbar's own key.
    assert_eq!(named("other")[0].caller, Some(Caller::default()));

    let stated = default.replace(
        "m: {provider: a}",
        "m: {provider: a, upstream_credentials: passthrough}",
    );
    let stated = settled("chain: [anonymous]", &stated);
    let refused = assembled(&stated, (Vec::new(), "other"), &[], &[BEARER]);
    assert_eq!(refused.expect_err("its own word"), 3413);
}

#[test]
fn a_caller_grant_names_a_passthrough_target_of_any_plane() {
    let grant = |name: &str| {
        let bound = format!(
            "chain: [anonymous], role_bindings: {{anonymous: {{\"*\": {{allow_caller_credential: [{name}]}}}}}}"
        );
        let agents = "decisions:\n  models: {d: {provider: a}}\n  mine: {members: [d], upstream_credentials: passthrough}\n";
        let decisions = busbar_config::Plane {
            term: "decisions".into(),
            ..plane()
        };
        let settled = settled(&bound, &format!("{POOLS}{agents}"));
        crate::byok::judge_grants(&settled, &[plane(), decisions])
    };
    assert!(grant("byok").is_empty() && grant("mine").is_empty() && grant("\"*\"").is_empty());
    let refused = grant("own");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("BUSBAR-3416"), "{refused:?}");
}

#[test]
fn generalized_caller_carriers_support_custom_schemes_query_and_cookie() {
    use busbar_plugin_sdk::auth::{CF_COOKIE, CF_HEADER, CF_QUERY};

    let token = Caller {
        place: CF_HEADER,
        field: "authorization".into(),
        bearer: false,
        scheme: Some("Token".into()),
    };
    let sent = head(&[("Authorization", "token sk-custom-123")]);
    assert_eq!(
        presented(&token, Records::new(sent.as_bytes())),
        Some("sk-custom-123")
    );
    assert_eq!(crate::byok::challenge(&token), b"Token");

    let query = Caller {
        place: CF_QUERY,
        field: "api_key".into(),
        bearer: false,
        scheme: None,
    };
    let mut qhead = Reply::new();
    qhead
        .put_text(tag::H_PATH, "/v1/data?foo=1&api_key=qk-456&bar=2")
        .expect("fits");
    assert_eq!(
        presented(&query, Records::new(qhead.as_bytes())),
        Some("qk-456")
    );

    let cookie = Caller {
        place: CF_COOKIE,
        field: "upstream_tok".into(),
        bearer: false,
        scheme: None,
    };
    let chead = head(&[("cookie", "sid=abc; upstream_tok=ck-789; theme=dark")]);
    assert_eq!(
        presented(&cookie, Records::new(chead.as_bytes())),
        Some("ck-789")
    );
}
