// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLANE-SERVICES: what the MIN-3 boot installs into each plane seat's intents. The plane itself is an ffi handle,
//! so the request path runs in the image suite (W2-SW-PLANE e2e); these are the seams the boot builds.

use std::time::{Duration, Instant};

use busbar_kernel::plane_grants::{TicketAdmitted, TicketDenied, TicketMint};
use busbar_plugin_sdk::plane::DEST_INTERNAL;

use super::*;

#[test]
fn a_refused_compiled_image_refuses_boot_instead_of_falling_back() {
    use busbar_plugin_loader::refusal::{Refusal, RefusalCode};
    let rows = [super::super::linked::LinkedImage {
        alias: "fixture",
        admit: || {
            Err(Refusal::new(
                RefusalCode::Layout,
                "layout",
                "old",
                "current",
            ))
        },
    }];
    let refusal = admit_linked_images(&rows).expect_err("boot must refuse");
    assert!(refusal.contains("layout"), "{refusal}");
    assert!(refusal.contains("old"), "{refusal}");
    assert!(refusal.contains("current"), "{refusal}");
}

struct Open;

impl Tickets for Open {
    fn mint<'a>(
        &'a self,
        _: &'a LoaderCaller<'_>,
        _: TicketMint<'a>,
    ) -> BoxFut<'a, Result<(Box<str>, u64), RecordsDenied>> {
        Box::pin(core::future::ready(Ok(("bbt1.minted".into(), 99))))
    }

    fn is_ticket(&self, credential: &str) -> bool {
        credential.starts_with("bbt1.")
    }

    fn admit<'a>(
        &'a self,
        _: &'a LoaderCaller<'_>,
        _: &'a str,
        _: &'a str,
        _: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        Box::pin(core::future::ready(Err(TicketDenied::Invalid)))
    }
}

#[test]
fn every_seat_is_given_the_services_the_boot_can_build_and_no_more() {
    let services = plane_services(Arc::new(Open), None, None, None, None);
    assert!(
        services.judge.is_some(),
        "JUDGE answers, fail closed without a judge"
    );
    assert!(
        services.tickets.is_some(),
        "I_ISSUE_FOR_RESOURCE has the ticket store the seat was built with"
    );
    // Not built at boot: each answers its fail-closed value until its owner installs it.
    assert!(services.entitlements.is_none());
    assert!(services.connections.is_none());
    // SIGHT/TRUST: the serving kernel's trust book when one is given; none given here, so unknown.
    assert!(services.trust.is_none());
    assert!(services.media.is_none());
}

#[tokio::test]
async fn a_process_with_no_destination_judge_answers_internal_for_every_destination() {
    let judge = plane_services(Arc::new(ClosedTickets), None, None, None, None)
        .judge
        .unwrap();
    let verdict = judge
        .judge("example.com", 0, 0, Instant::now() + Duration::from_secs(1))
        .await;
    assert_eq!(verdict, DEST_INTERNAL);
}

#[test]
fn tickets_are_shut_without_a_signing_key_and_open_with_one() {
    let records = BootstrapRecords;
    let issuers = Issuers::new();
    let standing = || -> Option<Standing> {
        Some(Arc::new(
            |key: &Arc<busbar_contract::records::VirtualKey>, _now: u64| Some(Arc::clone(key)),
        ))
    };
    let shut = ticket_store(&records, None, &issuers, standing());
    assert!(
        !shut.tickets.is_ticket("bbt1.abc"),
        "no host key: nothing is a ticket"
    );
    assert!(
        shut.door.is_none(),
        "no host key: no desk, so no ticket route is mounted"
    );
    let signing = SecureVec::from(&[7u8; 32][..]);
    let keyed = ticket_store(&records, Some(&signing), &issuers, standing());
    assert!(
        !keyed.tickets.is_ticket("Bearer-token"),
        "a credential that is not a ticket is never one"
    );
    // One bound store behind the issuing path and the native door: what one seals the other opens.
    let door = keyed
        .door
        .expect("a signing key opens the native ticket door");
    assert!(!door.is_ticket("Bearer-token"));
    // A ticket must die with its issuer key: with no standing re-check the store stays shut.
    let unchecked = ticket_store(&records, Some(&signing), &issuers, None);
    assert!(unchecked.door.is_none());
    assert!(!unchecked.tickets.is_ticket("bbt1.abc"));
    let services = plane_services(Arc::new(Open), None, None, None, None);
    let tickets = services.tickets.unwrap();
    assert!(tickets.is_ticket("bbt1.abc"));
    assert!(!tickets.is_ticket("Bearer-token"));
}

#[tokio::test]
async fn a_mint_with_no_ticket_store_is_unavailable_not_a_made_up_ticket() {
    let tickets = ClosedTickets;
    let who = busbar_kernel::plane_driver::port_intents::Namespace {
        plugin: "plane-x".into(),
        name: "x".into(),
        instance: 1,
        slot: 0,
    };
    let minted = tickets
        .mint(
            &who.caller(),
            TicketMint {
                subject: "alice",
                scope: "s",
                audience: "a",
                ttl_s: 60,
                once: false,
                prefix: "",
                record: &[],
            },
        )
        .await;
    assert!(matches!(minted, Err(RecordsDenied::Unavailable)));
    let admitted = tickets.admit(&who.caller(), "a", "bbt1.x", 1).await;
    assert!(matches!(admitted, Err(TicketDenied::Unavailable)));
}

#[test]
fn work_is_opened_only_for_a_target_on_the_instances_recovery_routes() {
    let matches = recovery_matcher(vec!["/v1/jobs/{id}".into(), "/v1/batches/{id}/poll".into()]);
    assert!(matches("/v1/jobs/42"));
    assert!(matches("/v1/jobs/42?cursor=7"));
    assert!(matches("/v1/batches/b1/poll"));
    assert!(!matches("/v1/jobs"));
    assert!(!matches("/v1/jobs/42/extra"));
    assert!(!matches("/v1/other"));
    assert!(!matches(""));
    assert!(!recovery_matcher(Vec::new())("/v1/jobs/42"));
}

fn plane(identity: &str, alias: &str) -> PlaneImage {
    PlaneImage {
        identity: identity.to_owned(),
        alias: alias.to_owned(),
    }
}

/// W2-SW-PLANE: every admitted MIN-3 plane image whose section the document writes is one configured plane instance
/// (the operator serves a plane by serving it, IF §12.23 rule 1; LAW 7), named by its manifest alias (today's plane
/// name, IF §12.10), configured with the document's section of that name (its 1.5.x bag, which the plane's own
/// `migrate` converts), an empty section as `{}`.
#[test]
fn each_admitted_plane_image_is_one_instance_named_by_its_alias_with_its_section() {
    let mut sections = std::collections::BTreeMap::new();
    sections.insert(
        "mcp",
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(
            "canonical_uri: https://tools.example\n",
        )
        .unwrap(),
    );
    sections.insert(
        "busbar-plane-x",
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>("{}\n").unwrap(),
    );
    let planes = plane_instances(
        &[
            plane("busbar-plane-mcp", "mcp"),
            plane("busbar-plane-x", ""),
        ],
        &sections,
        &Default::default(),
        &busbar_kernel::config::Grammar::empty(),
    )
    .unwrap();
    assert_eq!(planes.len(), 2);
    assert!(planes.iter().all(|p| matches!(p.kind, KindCode::Plane)));
    assert_eq!(
        (planes[0].identity.as_str(), planes[0].name.as_str()),
        ("busbar-plane-mcp", "mcp")
    );
    assert_eq!(
        planes[0].config.as_slice(),
        br#"{"canonical_uri":"https://tools.example"}"#,
        "the plane owns its whole block: the section reaches it unchanged, canonical_uri included"
    );
    assert_eq!(
        (planes[1].identity.as_str(), planes[1].name.as_str()),
        ("busbar-plane-x", "busbar-plane-x"),
        "an image with no alias is named by its identity"
    );
    assert_eq!(planes[1].config.as_slice(), b"{}");
}

/// One plane's settled answer: instance index 0, its block's settled bag `settings`.
fn settled_plane(settings: &str) -> busbar_migrate::Settled {
    busbar_migrate::Settled {
        index: 0,
        path: vec!["tools".to_owned()],
        settings: Some(busbar_contract::secure::SecureString::from(settings)),
        core_cfg: Vec::new(),
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
        placement: busbar_migrate::BagPlacement::Block,
    }
}

/// CC-53: the audience is core's only as D6 `routes.<id>.audience`. A plane's own audience word
/// (a plane's `canonical_uri`) is the plane's to settle onto its routes: core reads the routes of the
/// plane's settled block, by instance name, so the boot that first reads a block still stating the
/// word serves the seat bound (the write-back lands for the next boot), and never reads the word.
#[test]
fn the_seat_is_bound_by_the_settled_route_audiences_never_by_a_plane_word() {
    let plane_a = |index: u32| (index == 0).then_some("plane-a");
    let bound = settled_route_audiences(
        &[settled_plane(
            r#"{"routes":{"2":{"audience":"https://tools.example/api"},"3":{"audience":"https://tools.example/api"}},"resource":{}}"#,
        )],
        plane_a,
    )
    .expect("the settled routes bind");
    assert_eq!(
        bound,
        busbar_kernel::config::min3::RouteAudiences::from([
            (
                (Box::from("plane-a"), 2),
                Box::from("https://tools.example/api")
            ),
            (
                (Box::from("plane-a"), 3),
                Box::from("https://tools.example/api")
            ),
        ])
    );
    assert_eq!(
        with_route_audiences(Default::default(), &bound)
            .expect("one audience")
            .get("plane-a")
            .map(String::as_str),
        Some("https://tools.example/api"),
        "the plane's seat is bound to the audience its settled routes carry"
    );
    assert!(
        settled_route_audiences(
            &[settled_plane(
                r#"{"canonical_uri":"https://tools.example/api"}"#
            )],
            plane_a
        )
        .expect("no routes")
        .is_empty(),
        "core never reads a plane's own audience word"
    );
    assert!(
        settled_route_audiences(
            &[settled_plane(
                r#"{"routes":{"2":{"audience":"https://tools.example/api"}}}"#
            )],
            |_| None
        )
        .expect("not a plane")
        .is_empty(),
        "only a plane instance's settled block binds a seat"
    );
}

/// RFC 8707 §2: a settled route audience that no token could name refuses the boot; the plane is
/// never served silently unbound.
#[test]
fn a_settled_route_audience_that_is_not_an_absolute_http_uri_without_fragment_is_refused() {
    for written in [
        r#""""#,
        r#""tools.example/api""#,
        r#""https:///api""#,
        r#""https://tools.example/api#frag""#,
        r#"["a","b"]"#,
    ] {
        let refused = settled_route_audiences(
            &[settled_plane(&format!(
                r#"{{"routes":{{"2":{{"audience":{written}}}}}}}"#
            ))],
            |_| Some("plane-a"),
        )
        .expect_err(written);
        assert!(refused.contains("plane-a.routes.2.audience"), "{refused}");
    }
    let refused = settled_route_audiences(
        &[settled_plane(
            r#"{"routes":{"two":{"audience":"https://tools.example/api"}}}"#,
        )],
        |_| Some("plane-a"),
    )
    .expect_err("not a route number");
    assert!(refused.contains("plane-a.routes.two"), "{refused}");
}

/// D6 `routes.<id>.audience` binds the seat: a migrated block that states its audience on routes only
/// is bound to it, an equal written section audience is a restatement, and two different resources
/// for one instance refuse the boot.
#[test]
fn route_audiences_bind_the_seat_and_one_instance_keeps_one_audience() {
    let routes = |pairs: &[(u32, &str)]| -> busbar_kernel::config::min3::RouteAudiences {
        pairs
            .iter()
            .map(|(route, audience)| ((Box::from("plane-a"), *route), Box::from(*audience)))
            .collect()
    };
    let bound = with_route_audiences(
        Default::default(),
        &routes(&[
            (2, "https://tools.example/api"),
            (3, "https://tools.example/api"),
        ]),
    )
    .expect("one audience on every route");
    assert_eq!(
        bound.get("plane-a").map(String::as_str),
        Some("https://tools.example/api")
    );
    let written = std::collections::BTreeMap::from([(
        "plane-a".to_owned(),
        "https://tools.example/api".to_owned(),
    )]);
    assert_eq!(
        with_route_audiences(
            written.clone(),
            &routes(&[(2, "https://tools.example/api")])
        ),
        Ok(written.clone())
    );
    for clash in [
        routes(&[
            (2, "https://tools.example/api"),
            (3, "https://other.example/api"),
        ]),
        routes(&[(2, "https://other.example/api")]),
    ] {
        let refused = with_route_audiences(written.clone(), &clash).expect_err("two audiences");
        assert!(refused.contains("one audience"), "{refused}");
    }
}

#[test]
fn two_plane_images_answering_one_instance_name_are_refused() {
    let refusal = plane_instances(
        &[
            plane("busbar-plane-a", "dup"),
            plane("busbar-plane-b", "dup"),
        ],
        &std::collections::BTreeMap::new(),
        &Default::default(),
        &busbar_kernel::config::Grammar::empty(),
    )
    .err()
    .expect("one instance name, two images");
    assert!(refusal.contains("`dup`"), "{refusal}");
}

/// P095-44 F:151 (cut-root/TESTS.tsv:420), LAW 7 (DESIGN-REFINE 16): of the five planes a default
/// build links, only the one whose section the document writes is opened; a native plane image
/// whose section is absent stays admitted and unopened, at no default and with no `{}` bag.
#[test]
fn a_door_plane_whose_section_is_absent_stays_unopened() {
    let mut sections = std::collections::BTreeMap::new();
    sections.insert(
        "llm",
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(
            "models: { m: { provider: p } }\n",
        )
        .unwrap(),
    );
    let linked = [
        plane("busbar-plane-llm", "llm"),
        plane("busbar-plane-mcp", "mcp"),
        plane("busbar-plane-a2a", "a2a"),
        plane("busbar-plane-decisions", "decisions"),
        plane("busbar-plane-streaming", "streaming"),
    ];
    let planes = plane_instances(
        &linked,
        &sections,
        &Default::default(),
        &busbar_kernel::config::Grammar::empty(),
    )
    .unwrap();
    assert_eq!(
        planes.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        ["llm"],
        "a plane whose section is absent is not opened"
    );
}

/// #297, TRANSPORT-SECURITY-POLICY §4 (AGREED 2026-11-16 ~19:05Z): a plane instance's acceptance is its own
/// section's `insecure_transport`, keyed (instance, instance); a plane whose section states none is verified TLS
/// only. The key is core's, so the bag the plane is bound from never carries it.
#[test]
fn a_plane_instance_s_accept_is_its_own_section_s_insecure_transport() {
    use busbar_plugin_sdk::host_side::caller::Accept;
    let mut sections = std::collections::BTreeMap::new();
    sections.insert(
        "mcp",
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(
            "docs: { url: \"http://127.0.0.1:9000/mcp\" }\n",
        )
        .unwrap(),
    );
    sections.insert(
        "a2a",
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>("{}\n").unwrap(),
    );
    let mut accepted = busbar_kernel::config::min3::InsecureTransportMap::new();
    accepted.insert(
        (Box::from("mcp"), Box::from("mcp")),
        busbar_kernel::config::min3::InsecureTransport {
            accept: Accept(Accept::PLAINTEXT),
            reason: "loopback test upstream".into(),
        },
    );
    let planes = plane_instances(
        &[
            plane("busbar-plane-mcp", "mcp"),
            plane("busbar-plane-a2a", "a2a"),
        ],
        &sections,
        &accepted,
        &busbar_kernel::config::Grammar::empty(),
    )
    .unwrap();
    assert_eq!(planes[0].limits.accept, Accept(Accept::PLAINTEXT));
    assert_eq!(
        planes[1].limits.accept,
        Accept::default(),
        "no insecure_transport in its section: verified TLS only"
    );
    assert!(
        !String::from_utf8_lossy(&planes[0].config).contains("insecure_transport"),
        "the plane's bag never carries core's key"
    );
}

/// K7: the boot's one upstream table is the config's `upstreams:` section, each entry typed with its binding
/// (IF §12.1), so every plane seat's walk and carrier compose over what the operator configured.
#[test]
fn the_boot_types_only_the_declared_registration_table() {
    use busbar_kernel::upstreams::Upstreams;
    let split = busbar_kernel::upstreams::declared(
        "plane",
        &busbar_contract::secure::SecureJson::from_value(&busbar_contract::json::json!({
            "servers": {
                "docs": {"url": "https://docs.example/api", "auth": "corp-outbound"},
                "local": {"command": {"argv": ["/opt/example/server"]}},
            },
            "unselected": {
                "ignored": {"url": "https://example.invalid/api"},
            },
        }))
        .unwrap(),
        &["/servers/*"],
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("declared registrations parse");
    let table = split.definitions;
    assert_eq!(table.names().collect::<Vec<_>>(), ["docs", "local"]);
    let docs = table.get("docs").expect("docs is configured");
    assert_eq!(docs.url.as_deref(), Some("https://docs.example/api"));
    assert_eq!(
        docs.auth.as_ref().map(|auth| &*auth.instance),
        Some("corp-outbound")
    );
    assert!(table
        .get("local")
        .expect("local is configured")
        .command
        .is_some());
}

#[test]
fn a_plane_receives_only_its_own_resolved_credential_facts() {
    use busbar_contract::json::json;
    use busbar_kernel::auth_bindings::OperatorAuth;
    use busbar_plugin_sdk::auth::{STYLE_CALLER, STYLE_SCOPE};
    use busbar_plugin_sdk::plane::{tag::D_CALLER_UPSTREAMS_PATH, FB_UPSTREAM_BINDING_FACTS};

    let operator = [
        OperatorAuth {
            name: "exchange",
            module: "auth",
            style: Some("token-exchange"),
            settings_keys: Vec::new(),
        },
        OperatorAuth {
            name: "member",
            module: "auth",
            style: Some("caller-connection"),
            settings_keys: Vec::new(),
        },
        OperatorAuth {
            name: "service",
            module: "auth",
            style: Some("bearer"),
            settings_keys: Vec::new(),
        },
    ];
    let mut declarations = std::collections::BTreeMap::new();
    let mut instances = Vec::new();
    for (name, binding, mode) in [
        ("first", "member", "connection"),
        ("second", "service", "own"),
        ("third", "exchange", "own"),
    ] {
        let authored = json!({ "servers": {
            "shared": { "url": "https://shared.example/", "auth": binding, "upstream_credentials": mode }
        }});
        let mut split = busbar_kernel::upstreams::declared(
            name,
            &busbar_contract::secure::SecureJson::from_value(&authored).unwrap(),
            &["/servers/*"],
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .unwrap();
        split
            .resolve_bindings(
                &[(
                    "auth",
                    vec!["caller-connection", "bearer", "token-exchange"],
                )],
                &operator,
                &|_, style| match style {
                    "caller-connection" => STYLE_CALLER,
                    "token-exchange" => STYLE_SCOPE,
                    _ => 0,
                },
            )
            .unwrap();
        instances.push(Configured {
            kind: KindCode::Plane,
            identity: "plane".to_owned(),
            name: name.to_owned(),
            config: split.visible_bag.to_secure_vec().unwrap(),
            limits: Default::default(),
            private_reach: Box::default(),
        });
        declarations.insert(name.to_owned(), split);
    }
    let facts = PlaneConfigFacts {
        registrations: registration_facts(&declarations),
        ..Default::default()
    };
    let mut description = busbar_plugin_loader::instance::Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: FB_UPSTREAM_BINDING_FACTS,
        items: vec![(D_CALLER_UPSTREAMS_PATH, b"/callers".to_vec())],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let specs = specifications(&instances, None, &facts, false);
    for ((_, spec), (callers, exchanges)) in specs.iter().zip([
        (json!(["shared"]), json!([])),
        (json!([]), json!([])),
        (json!([]), json!(["shared"])),
    ]) {
        let object =
            json!({"caller_upstreams":callers.clone(), "token_exchange_upstreams":exchanges});
        for (bits, expected) in [(FB_UPSTREAM_BINDING_FACTS, &object), (0, &callers)] {
            description.facts = bits;
            let mut bag = busbar_contract::secure::SecureJson::parse(spec.config_json).unwrap();
            assert!(bag
                .pointer("/servers/shared")
                .is_some_and(|shared| shared.same_value(&json!({}))));
            description
                .write_core_values(
                    &mut bag,
                    spec.public_url,
                    spec.caller_upstreams,
                    spec.token_exchange_upstreams,
                    spec.route_auth,
                    spec.name,
                )
                .unwrap();
            assert!(bag
                .pointer("/callers")
                .is_some_and(|callers| callers.same_value(expected)));
        }
        // A host writing the legacy array refuses an authored structured slot even with
        // matching callers. An operator cannot pass it off as the newer capability.
        let mut bag =
            busbar_contract::secure::SecureJson::from_value(&json!({"callers": object})).unwrap();
        assert!(description
            .write_core_values(
                &mut bag,
                spec.public_url,
                spec.caller_upstreams,
                spec.token_exchange_upstreams,
                spec.route_auth,
                spec.name
            )
            .is_err());
    }
}

/// PV-1-WIRE: a plane registration naming a `providers:` entry (`provider: <name>`) resolves against the load's
/// providers library, never an empty one. The MCP plane as it is pinned (D_UPSTREAM_PATH `/servers/*`, D_PROVIDER_PROTOCOL
/// `mcp`, no provider schema) walks its servers as registrations; a server naming the operator's
/// `microsoft-learn-mcp` (the catalog's `mcp` entry, `api_key: none`) dials the entry's url, and the plane's bag
/// keeps neither the reference nor the url. Refused as the library refuses: a name the operator's document does
/// not state, an entry another plane speaks (its protocol and both blocks named), and an entry carrying a
/// credential a registration does not present.
#[test]
fn a_registration_naming_a_providers_entry_takes_its_connection_from_the_library() {
    use busbar_kernel::upstreams::Upstreams as _;
    use busbar_plugin_sdk::plane::tag::{D_PROVIDER_PROTOCOL, D_PROVIDER_SCHEMA, D_UPSTREAM_PATH};
    let described = |items: &[(u16, &str)]| busbar_plugin_loader::instance::Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items: items
            .iter()
            .map(|(tag, body)| (*tag, body.as_bytes().to_vec()))
            .collect(),
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let mcp = described(&[
        (D_UPSTREAM_PATH, "/servers/*"),
        (D_PROVIDER_PROTOCOL, "mcp"),
    ]);
    let llm = described(&[
        (D_UPSTREAM_PATH, "/models/*"),
        (D_PROVIDER_PROTOCOL, "anthropic"),
        (D_PROVIDER_SCHEMA, "{}"),
    ]);
    let pointers: Vec<&str> = mcp.registration_paths().collect();
    assert_eq!(
        pointers,
        ["/servers/*"],
        "a plane stating dialects without a provider schema walks its servers as registrations"
    );
    assert_eq!(llm.registration_paths().count(), 0);

    // The load's resolved providers: the catalog file's entries merged with the operator's `providers:`, as
    // `config::resolve` merges them. `cloudflare-docs-mcp` is in the catalog only.
    let catalog = busbar_kernel::config::providers::catalog_from_str(
        "microsoft-learn-mcp: {protocol: mcp, url: 'https://learn.microsoft.com/api/mcp'}\n\
         cloudflare-docs-mcp: {protocol: mcp, url: 'https://docs.mcp.cloudflare.com/mcp'}\n\
         github-mcp: {protocol: mcp, url: 'https://api.githubcopilot.com/mcp/', auth: bearer}\n\
         anthropic: {protocol: anthropic, base_url: 'https://api.anthropic.com'}\n",
        &busbar_kernel::config::Grammar::empty(),
    )
    .expect("the catalog reads");
    let deployed: std::collections::HashMap<
        String,
        busbar_kernel::config::providers::ProviderDeploy,
    > = busbar_contract::yaml::from_str(
        "microsoft-learn-mcp: {api_key: none}\n\
             anthropic: {api_key: none}\n\
             github-mcp: {api_key: {module: fixture-source, settings: {slot: GITHUB}}}\n",
    )
    .expect("the operator's providers read");
    let providers: busbar_kernel::config::ResolvedProviders = deployed
        .iter()
        .map(|(name, deploy)| {
            (
                name.clone(),
                busbar_kernel::config::merge_provider_fallback(&catalog[name], deploy),
            )
        })
        .collect();
    let planes = vec![
        ("mcp".to_owned(), vec!["mcp".to_owned()]),
        ("llm".to_owned(), vec!["anthropic".to_owned()]),
    ];
    let library = RegistrationLibrary::new(&providers, planes).expect("the library reads");
    let declared = |servers: busbar_contract::json::Value| {
        let mut block = busbar_contract::json::Map::new();
        block.insert(&"servers", servers);
        library.declared(
            "mcp",
            "mcp",
            &busbar_contract::secure::SecureJson::from_value(&busbar_contract::json::Value::from(
                block,
            ))
            .unwrap(),
            &pointers,
        )
    };

    let split = declared(busbar_contract::json::json!({
        "learn": {"provider": "microsoft-learn-mcp"},
    }))
    .expect("a server naming the operator's catalog entry is served");
    let learn = split.definitions.get("learn").expect("learn is configured");
    assert_eq!(
        learn.url.as_deref(),
        Some("https://learn.microsoft.com/api/mcp")
    );
    let visible = split
        .visible_bag
        .pointer("/servers/learn")
        .expect("learn is visible");
    assert!(
        visible.get("provider").is_none()
            && visible.get("url").is_none()
            && visible.get("protocol").is_none(),
        "the existing plane's settings schema receives only its own keys"
    );
    assert_eq!(
        split.definitions.registration("learn").unwrap().1,
        Some("mcp")
    );

    let refused = |servers, needle: &str| {
        let errors = declared(servers).err().expect("refused");
        assert!(
            errors.iter().any(|error| error.contains(needle)),
            "{needle}: {errors:?}"
        );
        assert!(
            !errors.iter().any(|error| error.contains("GITHUB")),
            "no reference is echoed: {errors:?}"
        );
    };
    refused(
        busbar_contract::json::json!({"s": {"provider": "cloudflare-docs-mcp"}}),
        "is not configured",
    );
    refused(
        busbar_contract::json::json!({"s": {"provider": "anthropic"}}),
        "speaks protocol `anthropic`, which the plane of `llm` declares",
    );
    refused(
        busbar_contract::json::json!({"s": {"provider": "github-mcp"}}),
        "carries `api_key`",
    );
}

/// (sl3) on the MIN-3 path the recoverable gate knows the at-rest key while the store opens: the walk publishes
/// what `credentials.at_rest` resolved to through the open secret instances (2a) before the store's open (2b),
/// so a 1.5.5 store holding SigV4 credentials is admitted when a key is configured. With no block the gate
/// answers TEXT_ADD_KEY; a key that does not resolve answers the resolution's own text. One test: the verdict is
/// the process's.
#[tokio::test]
async fn the_recoverable_gate_sees_the_walks_at_rest_key_while_the_store_opens() {
    // The gate's answer over the verdict the walk published (what the deleted
    // migrate::admit_for_host answered; the store open passes the same verdict to admit_answer).
    let admit_for_host = |n: u64| {
        crate::root::migrate::admit_answer(
            n,
            busbar_kernel::appbuild::bootstrap_at_rest(),
            &std::env::current_dir().expect("the test's directory"),
        )
    };
    let configured = SecretRef::None;
    let hex = "ab".repeat(32);
    let verdict = publish_at_rest(Some(&configured), |_, _| {
        let hex = hex.clone();
        async move { Ok(SecureVec::from(hex.into_bytes())) }
    })
    .await;
    assert_eq!(verdict, Ok(true));
    assert_eq!(
        admit_for_host(3),
        Ok(()),
        "a configured key admits the store's recoverable rows"
    );

    let verdict =
        publish_at_rest(None, |_, _| async { Err("nothing is resolved".to_owned()) }).await;
    assert_eq!(verdict, Ok(false));
    let no_key = admit_for_host(3).unwrap_err();
    assert!(no_key.contains("Set `auth.signing_key`"), "{no_key}");

    let verdict = publish_at_rest(Some(&configured), |what, _| async move {
        Err(format!("{what} could not be resolved (Denied)"))
    })
    .await;
    assert_eq!(
        verdict,
        Err("the signing key could not be resolved (Denied)".to_owned())
    );
    assert_eq!(
        admit_for_host(3),
        Err("CONFIG: the signing key could not be resolved (Denied)".to_owned())
    );
    assert_eq!(admit_for_host(0), Ok(()), "no recoverable row asks nothing");
}

#[test]
fn configured_secret_instances_use_bound_image_and_implicit_empty_settings() {
    use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
    use busbar_kernel::config::grammar::SecretSource;
    use std::collections::BTreeMap;
    let mut sugars = busbar_contract::secret_ref::Sugars::default();
    sugars
        .declare(
            "fixture-secret",
            &[(REWRITE_SUGAR, "probe".into(), "key".into())],
        )
        .unwrap();
    let source = SecretSource {
        identity: "fixture-secret".into(),
        ref_schema: r#"{"type":"object"}"#.into(),
    };
    let grammar = busbar_kernel::config::Grammar::new(sugars, BTreeMap::new(), Vec::new())
        .with_secret_sources(BTreeMap::from([("fixture-secret".into(), source)]));
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(
        grammar.bind_secret_instances(&cfg.secrets).unwrap(),
    );
    let implicit = configured(&cfg, &[]).unwrap();
    let secret = implicit
        .iter()
        .find(|item| item.kind == KindCode::Secret)
        .unwrap();
    assert_eq!(secret.name, "probe");
    assert_eq!(secret.identity, "fixture-secret");
    assert_eq!(secret.config.as_slice(), b"{}");
    assert_eq!(
        crate::root::min3_candidate_secrets::reference_schemas(cfg.grammar().unwrap())[0]
            .0
            .as_ref(),
        "probe"
    );
}

#[test]
fn configured_hooks_join_the_typed_plan_with_their_exact_settings() {
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(grammar);
    cfg.hooks.insert(
        "guard".into(),
        busbar_contract::json::parse_str(
            r#"{"kind":"gate","module":"fixture-hook","settings":{"mode":"strict"}}"#,
        )
        .unwrap(),
    );
    let instances = configured(&cfg, &[]).unwrap();
    let hook = instances
        .iter()
        .find(|one| one.kind == KindCode::Hook)
        .expect("configured hook participates in the same typed boot plan");
    assert_eq!(hook.name, "guard");
    assert_eq!(hook.identity, "fixture-hook");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&hook.config).unwrap(),
        serde_json::json!({"mode":"strict"})
    );
}

#[test]
fn configured_auth_uses_the_named_instance_and_only_its_plugin_settings() {
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(grammar);
    cfg.identity_providers.insert(
        "employees".into(),
        busbar_contract::json::parse_str(
            r#"{"module":"fixture-auth","settings":{"audience":"staff"},"max_admin_scope":"read-only"}"#,
        ).unwrap(),
    );
    let instances = configured(&cfg, &[]).unwrap();
    let auth = instances
        .iter()
        .find(|one| one.kind == KindCode::Auth)
        .expect("the real configured auth participates in the same typed boot plan");
    assert_eq!(auth.name, "employees");
    assert_eq!(auth.identity, "fixture-auth");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&auth.config).unwrap(),
        serde_json::json!({"audience":"staff"})
    );
}

/// E5: the operator credential's row is an ordinary native auth instance, opened with its own
/// settings before the admin chain installs. A definition that carries settings enters the boot
/// plan; a bare operator definition has nothing to judge and stays out, as the built-in `keys`
/// does.
#[test]
fn the_operator_row_with_settings_enters_the_boot_plan_as_a_native_auth_instance() {
    busbar_kernel_identity::operator::install_test_words(
        busbar_kernel_identity::operator::OperatorWords {
            provider: "admin-tokens",
            principal_id: "admin",
            canonical: "busbar-auth-admin-tokens",
            first_party: true,
        },
    );
    assert_eq!(busbar_kernel::config::operator_provider(), "admin-tokens");
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(grammar);
    let digest = busbar_contract::redacted::sha256_hex(b"e5-operator-token");
    cfg.identity_providers.insert(
        "admin-tokens".into(),
        busbar_contract::json::parse_str(&format!(
            r#"{{"module":"admin-tokens","settings":{{"sha256":"{digest}"}}}}"#
        ))
        .unwrap(),
    );
    cfg.identity_providers.insert(
        "bare-operator".into(),
        busbar_contract::json::parse_str(r#"{"module":"admin-tokens"}"#).unwrap(),
    );
    cfg.identity_providers.insert(
        "signed-keys".into(),
        busbar_contract::json::parse_str(r#"{"module":"keys"}"#).unwrap(),
    );
    let instances = configured(&cfg, &[]).unwrap();
    let auth: Vec<_> = instances
        .iter()
        .filter(|one| one.kind == KindCode::Auth)
        .collect();
    assert_eq!(
        auth.len(),
        1,
        "only the operator row with settings is opened: {:?}",
        auth.iter().map(|one| &one.name).collect::<Vec<_>>()
    );
    assert_eq!(auth[0].name, "admin-tokens");
    assert_eq!(auth[0].identity, "admin-tokens");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&auth[0].config).unwrap(),
        serde_json::json!({ "sha256": digest })
    );
}

#[test]
fn every_named_export_enters_the_reserved_instance_plan_with_authoring_settings() {
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(grammar);
    for name in ["first", "second"] {
        cfg.export_defs.insert(
            name.into(),
            busbar_contract::yaml::from_str(
                "module: fixture-export\nsettings: {path: /var/log/busbar/export.jsonl}\n",
            )
            .unwrap(),
        );
    }
    let instances = configured(&cfg, &[]).unwrap();
    let exports: Vec<_> = instances
        .iter()
        .filter(|one| one.kind == KindCode::Export)
        .collect();
    assert_eq!(
        exports
            .iter()
            .map(|one| one.name.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    for export in exports {
        assert_eq!(export.identity, "fixture-export");
        assert_eq!(
            busbar_contract::json::parse_value(&export.config).unwrap(),
            busbar_contract::json::json!({"path": "/var/log/busbar/export.jsonl"})
        );
    }
}

#[test]
fn actual_plane_settlement_has_its_core_owned_block_and_described_lift_authority() {
    let instance = Configured {
        kind: KindCode::Plane,
        identity: "image".to_owned(),
        name: "plane".to_owned(),
        config: b"{}".to_vec().into(),
        limits: Default::default(),
        private_reach: Box::default(),
    };
    let described = busbar_plugin_loader::instance::Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items: vec![(
            busbar_plugin_sdk::records::tag::D_SECRET_PATH,
            b"/token".to_vec(),
        )],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let raw = busbar_plugin_loader::instance::Settled {
        config_json: SecureVec::from(&br#"{"token":"literal","display":"public"}"#[..]),
        core_cfg: Vec::new(),
        answered: true,
    };
    let answer = settlement::answer(7, &instance, &described, raw).unwrap();
    assert_eq!(answer.index, 7);
    assert_eq!(answer.path, ["plane"]);
    assert_eq!(answer.placement, busbar_migrate::BagPlacement::Block);
    assert_eq!(
        answer.allowed_lifts.into_iter().collect::<Vec<_>>(),
        ["/token"]
    );
    assert!(answer.settings.unwrap().as_str().contains("literal"));
}

#[test]
fn plugin_secret_paths_cannot_authorize_consumed_core_nonsecret_fields() {
    let instance = Configured {
        kind: KindCode::Plane,
        identity: "image".to_owned(),
        name: "plane".to_owned(),
        config: b"{}".to_vec().into(),
        limits: Default::default(),
        private_reach: Box::default(),
    };
    let described = busbar_plugin_loader::instance::Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items: vec![
            (
                busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH,
                b"/members/*".to_vec(),
            ),
            (
                busbar_plugin_sdk::records::tag::D_SECRET_PATH,
                b"/members/x/url".to_vec(),
            ),
            (
                busbar_plugin_sdk::records::tag::D_SECRET_PATH,
                b"/members/x/opaque".to_vec(),
            ),
        ],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let raw = busbar_plugin_loader::instance::Settled {
        config_json: SecureVec::from(&br#"{"members":{"x":{"url":"https://public","opaque":"plugin-secret","auth":{"bearer":"core-secret"}}}}"#[..]),
        core_cfg: Vec::new(),
        answered: true,
    };
    let answer = settlement::answer(7, &instance, &described, raw).unwrap();
    assert_eq!(
        answer.allowed_lifts.into_iter().collect::<Vec<_>>(),
        ["/members/x/auth/bearer", "/members/x/opaque"]
    );
}

/// LEGACY-KEYFILE-MARKER r2 §6: an auth instance's settled answer is filed at the path core authors,
/// never chosen by the plugin: `identity-providers.<name>`'s `settings`, the only place the 1.6
/// reader takes an authored auth instance from (`auth:` is the inbound chain and refuses any other
/// key, `AuthDeployCfg` `deny_unknown_fields`).
#[test]
fn an_auth_settlement_files_the_bindings_config_object() {
    let instance = Configured {
        kind: KindCode::Auth,
        identity: "busbar-auth-oauth".to_owned(),
        name: "p-outbound".to_owned(),
        config: br#"{"style":"jwt-bearer","credential":{"env":"SA"},"settings":{}}"#
            .to_vec()
            .into(),
        limits: Default::default(),
        private_reach: Box::default(),
    };
    let described = busbar_plugin_loader::instance::Described {
        kind: KindCode::Auth,
        methods: 0,
        facts: 0,
        items: vec![(
            busbar_plugin_sdk::records::tag::D_SECRET_PATH,
            b"/credential".to_vec(),
        )],
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let raw = busbar_plugin_loader::instance::Settled {
        config_json: SecureVec::from(
            &br#"{"style":"jwt-bearer","credential":{"file":"sa.json"},"settings":{}}"#[..],
        ),
        core_cfg: Vec::new(),
        answered: true,
    };
    let answer = settlement::answer(3, &instance, &described, raw).expect("auth settles");
    assert_eq!(answer.path, ["identity-providers", "p-outbound"]);
    assert_eq!(answer.placement, busbar_migrate::BagPlacement::Settings);
}

/// The step-5 writer files a Config placement under the binding's `config:` key, beside its
/// `module:`, and writes no `settings:` at the instance level.
#[test]
fn a_config_placement_writes_the_bindings_config_key() {
    let text = "config_version: 2\nauth:\n  p-outbound:\n    module: auth-oauth\n    config:\n      style: jwt-bearer\n      credential: {env: SA}\n";
    let settled = [busbar_migrate::Settled {
        index: 0,
        path: vec!["auth".into(), "p-outbound".into()],
        settings: Some(busbar_contract::secure::SecureString::from(
            r#"{"style":"jwt-bearer","credential":{"file":"sa.json"},"settings":{}}"#,
        )),
        core_cfg: Vec::new(),
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
        placement: busbar_migrate::BagPlacement::Config,
    }];
    let applied = busbar_migrate::apply_settled(
        text,
        std::path::Path::new("config.yaml"),
        &settled,
        false,
        |_| None,
    )
    .expect("the binding's config is filed");
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(applied.text()).unwrap();
    let binding = busbar_contract::secure::SecureJson::from_value(
        &busbar_contract::json::to_value(&doc).unwrap(),
    )
    .unwrap();
    assert_eq!(
        settlement::at(binding.view(), "/auth/p-outbound/config/credential/file")
            .and_then(|v| v.as_text())
            .map(|v| v.expose()),
        Some("sa.json")
    );
    assert!(settlement::at(binding.view(), "/auth/p-outbound/settings").is_none());
    assert_eq!(
        settlement::at(binding.view(), "/auth/p-outbound/module")
            .and_then(|v| v.as_text())
            .map(|v| v.expose()),
        Some("auth-oauth")
    );
}

fn keyfile_bound() -> busbar_contract::json::Value {
    busbar_contract::json::json!({
        "style": "jwt-bearer",
        "credential": {"env": "SA_KEY"},
        "settings": {"scope": "s", "client_secret": {"env": "CS"}}
    })
}

fn keyfile_guard(
    settled: &busbar_contract::json::Value,
    original: Option<&str>,
) -> Result<(), String> {
    let marked = ["/credential".to_owned()];
    let bound = busbar_contract::secure::SecureJson::from_value(&keyfile_bound()).unwrap();
    let settled = busbar_contract::secure::SecureJson::from_value(settled).unwrap();
    settlement::guard_marked(
        "auth.p-outbound",
        bound.view(),
        settled.view(),
        &["/credential", "/settings/client_secret"],
        &marked,
        &|pointer| {
            (pointer == "/credential")
                .then(|| original.map(busbar_contract::secure::SecureString::from))
                .flatten()
        },
        &|file| std::fs::metadata(file).is_ok_and(|meta| meta.is_file()),
    )
}

/// LEGACY-KEYFILE-MARKER r2 §5 with A-L3 and A-M2: a marked slot settles unchanged, or to
/// `{file: F}` naming the existing regular file its original reference resolved to. Anything else
/// is refused naming the instance and pointer, never a value.
#[test]
fn a_marked_credential_settles_only_to_its_own_existing_key_file() {
    use busbar_contract::json::json;
    let dir = crate::root::test_plugins::scratch("keyfile-marker-guard");
    let key = dir.join("sa.json");
    std::fs::write(&key, b"{}").unwrap();
    let other = dir.join("other.json");
    std::fs::write(&other, b"{}").unwrap();
    let key = key.to_str().unwrap();
    let other = other.to_str().unwrap();
    let with = |credential: busbar_contract::json::Value| {
        let mut bag = keyfile_bound();
        if let Some(object) = busbar_contract::json::JsonValueMutTrait::as_object_mut(&mut bag) {
            object.insert("credential", credential);
        }
        bag
    };
    assert_eq!(
        keyfile_guard(&keyfile_bound(), Some(key)),
        Ok(()),
        "unchanged"
    );
    assert_eq!(
        keyfile_guard(&with(json!({"file": key})), Some(key)),
        Ok(())
    );
    let dir_text = dir.to_str().unwrap();
    for (settled, original) in [
        (with(json!({"file": other})), Some(key)),
        (with(json!({"file": key})), None),
        (
            with(json!({"file": format!("{key}.missing")})),
            Some(&*format!("{key}.missing")),
        ),
        (with(json!({"file": dir_text})), Some(dir_text)),
        (with(json!({"file": "a\u{7}b"})), Some("a\u{7}b")),
        (with(json!({"file": key, "extra": 1})), Some(key)),
        (with(json!("-----BEGIN PRIVATE KEY-----")), Some(key)),
    ] {
        let refused = keyfile_guard(&settled, original).expect_err("refused");
        assert!(
            refused.contains("`auth.p-outbound`")
                && refused.contains("`/credential` was not converted to an existing key file"),
            "{refused}"
        );
        assert!(
            !refused.contains(key) && !refused.contains("BEGIN"),
            "{refused}"
        );
    }
}

/// §5 (B-B3) and B-S2: on a marked instance, an unmarked secret slot and every non-marked field
/// settle unchanged.
#[test]
fn a_marked_instance_changes_nothing_outside_its_marked_slots() {
    use busbar_contract::json::json;
    let mut secret = keyfile_bound();
    let mut field = keyfile_bound();
    let mut extra = keyfile_bound();
    if let Some(object) = busbar_contract::json::JsonValueMutTrait::as_object_mut(&mut secret) {
        object.insert(
            "settings",
            json!({"scope": "s", "client_secret": {"file": "/etc/hosts"}}),
        );
    }
    if let Some(object) = busbar_contract::json::JsonValueMutTrait::as_object_mut(&mut field) {
        object.insert(
            "settings",
            json!({"scope": "other", "client_secret": {"env": "CS"}}),
        );
    }
    if let Some(object) = busbar_contract::json::JsonValueMutTrait::as_object_mut(&mut extra) {
        object.insert("token_url", json!("https://elsewhere"));
    }
    for settled in [secret, field, extra] {
        let refused = keyfile_guard(&settled, None).expect_err("refused");
        assert!(refused.contains("`auth.p-outbound`"), "{refused}");
        assert!(
            !refused.contains("elsewhere") && !refused.contains("/etc/hosts"),
            "{refused}"
        );
    }
}

/// P095 (cut-root/TESTS.tsv:90): a root unit's book step runs only when the unit opens the book; a
/// unit that opens none and still carries a step would make a second boot-time read of what the
/// serving path already reads. The node unit is always linked and carries one, so the walk is not
/// empty.
#[test]
fn only_a_unit_that_opens_the_book_has_a_book_step() {
    assert!(
        crate::ROOT_UNITS.iter().any(|unit| unit.on_book.is_some()),
        "the node unit's book step is linked"
    );
    for unit in crate::ROOT_UNITS {
        assert!(
            unit.on_book.is_none() || unit.opens_book,
            "a root unit that opens no book carries a book step"
        );
    }
}

/// P095 (cut-root/TESTS.tsv:371): a plane's inbound need binds at the `listen` of the settings block
/// its `target_from` names inside the plane's section; an outbound need binds nothing; a plane whose
/// section is absent binds nothing; a bad or unset `listen` refuses naming the setting.
#[test]
fn a_planes_inbound_need_binds_at_the_listen_its_block_states() {
    use crate::root::loader::boot::{select, BindOwner, Candidate, Origin, Uses};
    use busbar_contract::conn::codes::{DIRECTION_INBOUND, DIRECTION_OUTBOUND};
    use busbar_contract::kinds::codes::KindCode as LoaderKind;
    use busbar_contract::rendering::{ReadBlob, ReadNeed};
    fn need(direction: u32, transport: &str, target_from: &str) -> ReadNeed {
        ReadNeed {
            direction,
            egress_class: 0,
            transport: transport.into(),
            auth: String::new(),
            target_from: target_from.into(),
            trust_from: String::new(),
            details: ReadBlob {
                fmt: 0,
                flags: 0,
                bytes: Vec::new(),
            },
            timeout_ms: 0,
            keep_mode: busbar_contract::conn::codes::KEEP_NAMED,
            keep_response_headers: Vec::new(),
            deny_response_headers: Vec::new(),
        }
    }
    fn plane_with(needs: Vec<ReadNeed>) -> Vec<Candidate> {
        vec![Candidate {
            kind: LoaderKind::Plane,
            name: "inst".into(),
            version: "1.0.0".into(),
            aliases: Vec::new(),
            sugar: Vec::new(),
            verbs: vec!["a-section".into()],
            selecting: Vec::new(),
            schemes: Vec::new(),
            needs,
            stated: Vec::new(),
            origin: Origin::Dropped {
                file: "inst.tar.gz".into(),
                bytes: Arc::new(Vec::new()),
            },
            disk: false,
            orders: true,
        }]
    }
    fn plan(
        doc: &serde_json::Value,
        candidates: &[Candidate],
    ) -> Result<crate::root::boot::ListenerNeeds, String> {
        let selected = select(&Uses::of(doc), candidates);
        crate::root::boot::listener_needs(doc, candidates, &selected, Vec::new())
    }
    let needs = vec![
        need(DIRECTION_OUTBOUND, "out-t", "far"),
        need(DIRECTION_INBOUND, "in-t", "media"),
    ];
    let doc = serde_json::json!({"a-section": {
        "far": {"listen": "127.0.0.1:7000"},
        "media": {"listen": "127.0.0.1:7001"},
        "quiet": {},
    }});
    let bound = plan(&doc, &plane_with(needs.clone())).expect("binds");
    assert_eq!(
        bound.binds.len(),
        1,
        "only the inbound need binds: {:?}",
        bound.binds
    );
    let bind = &bound.binds[0];
    assert_eq!(bind.transport, "in-t");
    assert_eq!(bind.at, "a-section.media");
    assert_eq!(bind.listen, "127.0.0.1:7001".parse().unwrap());
    assert!(
        matches!(&bind.owner, BindOwner::Need { instance, kind: LoaderKind::Plane, need: 1 } if instance == "inst"),
        "{:?}",
        bind.owner
    );
    assert_eq!(bound.needs.len(), 1);
    assert_eq!(
        (bound.needs[0].at.as_str(), bound.needs[0].need),
        ("a-section.media", 1)
    );

    let absent = plan(&serde_json::json!({}), &plane_with(needs.clone())).expect("no section");
    assert!(
        absent.binds.is_empty() && absent.needs.is_empty(),
        "a plane whose section is absent binds nothing: {absent:?}"
    );

    assert_eq!(
        plan(
            &serde_json::json!({"a-section": {"media": {"listen": "nowhere"}}}),
            &plane_with(needs.clone()),
        )
        .unwrap_err(),
        "a-section.media.listen: not an ip:port address"
    );
    let mut incomplete = needs.clone();
    incomplete.push(need(DIRECTION_INBOUND, "quiet-t", "quiet"));
    assert_eq!(
        plan(&doc, &plane_with(incomplete)).unwrap_err(),
        "a-section.quiet.listen: not set"
    );
    assert_eq!(
        plan(
            &doc,
            &plane_with(vec![need(DIRECTION_INBOUND, "lone-t", "elsewhere")])
        )
        .unwrap_err(),
        "a-section.elsewhere: not set; an inbound listener needs `listen`"
    );
    let undeclared = plan(
        &doc,
        &plane_with(vec![need(DIRECTION_INBOUND, "bare-t", "")]),
    )
    .unwrap_err();
    assert!(
        undeclared.starts_with("a-section.") && undeclared.contains("names no settings block"),
        "{undeclared}"
    );
}

/// P095 (cut-root/TESTS.tsv:630, docs/plugins.md "Plane sections ... are process-lifetime"): a plane
/// image dropped into `plugins.dir` after process start was not loaded by this process, so a read
/// that writes its first section is refused whole with the restart refusal (the refusal comes before
/// the typed parse, so nothing is changed); at the next start the same image is registered, its
/// section counts, and the plane is one served instance configured with that section.
#[test]
fn a_first_section_of_an_unloaded_plane_is_refused_whole_and_served_after_a_restart() {
    use crate::root::test_plugins;
    use busbar_kernel::config::grammar::{ItemKind, Standing};
    const FILE: &str = "unloaded-plane.tar.gz";
    const MODULE: &str = "unloaded-plane-module";
    let release = test_plugins::key(0x5b);
    let policy = test_plugins::release_policy(&release);
    let dir = test_plugins::scratch("unloaded-plane-first-section");
    let first_start = test_plugins::boot_with(&dir, &policy);
    assert!(
        first_start.loadable().is_empty(),
        "nothing to load at start"
    );
    let running = crate::root::boot::Registered {
        planes: Vec::new(),
        start: Some(&first_start),
    };
    // A first-party artifact is admitted only under a release seal (a bare manifest signature
    // is refused), so the dropped-in image carries a real release chain rooted at `release`.
    let lib: &[u8] = b"the dropped-in image";
    std::fs::write(
        dir.join(FILE),
        test_plugins::package(
            &busbar_plugin_loader::sign::seal_test_artifact(
                &release,
                test_plugins::manifest("plane", MODULE, "busbar"),
                lib,
            ),
            lib,
        ),
    )
    .unwrap();
    let read = test_plugins::boot_with(&dir, &policy);
    assert_eq!(
        read.loadable().len(),
        1,
        "the dropped-in plane is admitted: {:?}",
        read.skipped()
            .iter()
            .map(|s| (&s.file, &s.reason))
            .collect::<Vec<_>>()
    );
    let section = |items: &[busbar_kernel::config::grammar::Item]| {
        items
            .iter()
            .find(|item| item.kind == ItemKind::Section && item.name == MODULE)
            .cloned()
            .expect("the plane's section is judged")
    };
    let items = crate::root::boot::classify_against(&running, &read, None);
    assert_eq!(section(&items).standing, Standing::Unregistered);
    let refusal = busbar_kernel::config::Grammar::empty()
        .with_items(items)
        .item_refusal(ItemKind::Section, MODULE)
        .expect("a first section of a plane this process did not load is refused");
    assert_eq!(
        refusal,
        format!(
            "`{MODULE}:` is the section of `{MODULE}`, which this process did not load at start; \
             a first `{MODULE}:` cannot take effect on a running process, so the change was \
             refused and nothing was changed: write it in the config file and restart."
        )
    );

    let restarted = crate::root::boot::Registered {
        planes: vec![(MODULE.to_owned(), Some(FILE.to_owned()))],
        start: Some(&read),
    };
    let items = crate::root::boot::classify_against(&restarted, &read, None);
    assert_eq!(section(&items).standing, Standing::Counts);
    assert_eq!(
        busbar_kernel::config::Grammar::empty()
            .with_items(items)
            .item_refusal(ItemKind::Section, MODULE),
        None,
        "after the restart its section counts"
    );
    let mut sections = std::collections::BTreeMap::new();
    sections.insert(
        MODULE,
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>("entry: {}\n").unwrap(),
    );
    let planes = plane_instances(
        &[plane(MODULE, "")],
        &sections,
        &Default::default(),
        &busbar_kernel::config::Grammar::empty(),
    )
    .unwrap();
    assert_eq!(planes.len(), 1);
    assert_eq!(
        (planes[0].name.as_str(), planes[0].config.as_slice()),
        (MODULE, &br#"{"entry":{}}"#[..]),
        "served after the restart, configured with the section"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A route's RFC 9728 challenge declares the protected resource its plane is bound to:
/// `{public_url}/.well-known/oauth-protected-resource<path>` is the resource `<public_url><path>`
/// (RFC 9728 §3.1, §3.3), whatever the plane is called.
#[test]
fn a_challenge_naming_protected_resource_metadata_declares_the_resource() {
    // The issuer crate declares its well-known name at the composition root; a unit test declares
    // it the same way (idempotent, so parallel tests agree).
    assert!(busbar_kernel::auth::resource_metadata::declare(
        "oauth-protected-resource"
    ));
    let challenge =
        "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/plane-b\"";
    for public_url in ["https://gw.example", "https://gw.example/"] {
        assert_eq!(
            challenge_resource(challenge, Some(public_url)).unwrap(),
            Some("https://gw.example/plane-b".to_owned()),
            "{public_url}"
        );
    }
    // No public URL configured: nothing to bind (the route is not mounted where a credential is read).
    assert_eq!(challenge_resource(challenge, None).unwrap(), None);
    // A written metadata URL: its origin and the path after the well-known segment.
    assert_eq!(
        challenge_resource(
            "Bearer realm=\"x\", resource_metadata=\"https://gw.example/.well-known/oauth-protected-resource/api\"",
            None
        )
        .unwrap(),
        Some("https://gw.example/api".to_owned())
    );
    // A challenge naming no metadata declares nothing.
    assert_eq!(
        challenge_resource("Bearer", Some("https://gw.example")).unwrap(),
        None
    );
    assert_eq!(
        challenge_resource(
            "Bearer x_resource_metadata=\"{public_url}/other\"",
            Some("https://gw.example")
        )
        .unwrap(),
        None
    );
    // Metadata no resource can be read from refuses the plane: it is never served unbound.
    for unreadable in [
        "Bearer resource_metadata=\"{public_url}/metadata\"",
        "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resourcex\"",
        "Bearer resource_metadata=\"https://gw.example/metadata\"",
        "Bearer resource_metadata=\"\"",
    ] {
        assert!(
            challenge_resource(unreadable, Some("https://gw.example")).is_err(),
            "{unreadable}"
        );
    }
}

/// F:154 at a keyed section (CRED-HANDLE-SECTION): the config read records a `${VAR}` fill at its
/// document path, under the section's top-level key (`pools:` for the llm plane, `tools:` for mcp),
/// not the instance name. A credential filled in such a section reaches its plane as a handle on
/// the admitted fill source, never as the interpolated value. The distribution links the secret
/// image that declares the fill role.
#[cfg(distribution_root)]
#[test]
fn a_credential_filled_in_a_keyed_section_reaches_its_plane_as_a_handle_never_its_value() {
    use busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_FILL;
    const VAR: &str = "BUSBAR_CRED_HANDLE_SECTION_SECRET";
    const PLAIN: &str = "sk-cred-handle-section-0001";
    crate::dist_root_install::install();
    let sugars = crate::root::native_secrets::linked_for_tests().sugars();
    let handle = serde_json::to_value(
        sugars
            .reference_for_role(SUGAR_ROLE_FILL, VAR)
            .expect("the admitted source declares the fill role")
            .authoring(&busbar_kernel::seal::acquire()),
    )
    .expect("the handle encodes");
    std::env::set_var(VAR, PLAIN);
    let text = busbar_kernel::config::interpolate_env_with(
        "pools:\n  models:\n    m:\n      provider: p\n      api_key: \"${BUSBAR_CRED_HANDLE_SECTION_SECRET}\"\n\
         tools:\n  docs:\n    url: https://tools.example/mcp\n    token: \"${BUSBAR_CRED_HANDLE_SECTION_SECRET}\"\n",
        busbar_kernel::config::EnvSubst::Strict,
        &mut Vec::new(),
    )
    .expect("the document interpolates");
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(&text).expect("the document parses");
    let section = |key: &str| {
        busbar_contract::yaml::ValueExt::get(&doc, key)
            .cloned()
            .expect("the section is written")
    };
    let sections =
        std::collections::BTreeMap::from([("llm", section("pools")), ("mcp", section("tools"))]);
    let planes = plane_instances(
        &[
            plane("busbar-plane-llm", "llm"),
            plane("busbar-plane-mcp", "mcp"),
        ],
        &sections,
        &Default::default(),
        &busbar_kernel::config::Grammar::empty().with_section_keys([
            ("pools".to_owned(), "llm".to_owned()),
            ("tools".to_owned(), "mcp".to_owned()),
        ]),
    )
    .expect("the plane instances");
    let handed = |name: &str| -> serde_json::Value {
        let plane = planes
            .iter()
            .find(|plane| plane.name == name)
            .expect("the instance");
        assert!(
            !String::from_utf8_lossy(&plane.config).contains(PLAIN),
            "`{name}` was handed the credential's value"
        );
        serde_json::from_slice(&plane.config).expect("the section is JSON")
    };
    assert_eq!(handed("llm")["models"]["m"]["api_key"], handle);
    assert_eq!(handed("llm")["models"]["m"]["provider"], "p");
    assert_eq!(handed("mcp")["docs"]["token"], handle);
    assert_eq!(handed("mcp")["docs"]["url"], "https://tools.example/mcp");
}

/// C-DEPLOYMENT-ID (ABI-MIN3-INTERFACE §14 round 28) (a), over the boot's own bootstrap stage
/// (`prepare_bootstrap`: the configured linked store opened by the registry walk, its id kept through
/// `deployment_read`): before the walk no id is published, so a 2a or 2b open reads None; after it the id
/// every 2c instance reads (`Host::deployment`) is the `busbar.deployment.v1`/`id` row the store keeps, and a
/// second keep over that store answers the same row. The order half (2a/2b see None, the re-check and 2c see
/// the read id) is the walk's, busbar-plugin-test c_deployment_id.rs `the_2a_and_2b_recheck_sees_the_id_before_any_2c_open`.
/// The published id is process-wide and keep-once, so the arm runs in a fresh process of this binary.
#[tokio::test(flavor = "multi_thread")]
async fn step_2b_reads_none_and_2c_reads_the_stored_id() {
    use busbar_plugin_sdk::host_side::host_vt::vt;
    const CHILD: &str = "BUSBAR_C_DEPLOYMENT_ID_A_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::step_2b_reads_none_and_2c_reads_the_stored_id");
    let witness = format!("deployment id arm entered: {test}");
    if std::env::var(CHILD).ok().as_deref() != Some(test.as_str()) {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture", "--test-threads=1"])
            .env(CHILD, &test)
            .kill_on_drop(true)
            .output()
            .await
            .expect("the arm's own process starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(&witness),
            "{stdout}\n{stderr}"
        );
        return;
    }
    println!("{witness}");

    let module = crate::root::test_plugins::linked_store_module();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {}, "auth": {"chain": []},
            "store": {"module": module},
            "advanced": {}
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the store-only document parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the store-only document resolves");
    let process = fixture::resources().expect("the test process resources");
    let images = super::super::boot::images::fixture(process, &PluginsCfg::default())
        .expect("the linked images");
    assert_eq!(vt::deployment().0, [0; 16], "no id before the walk");
    let (_ready, startup) = prepare_bootstrap(
        tokio::runtime::Handle::current(),
        process,
        images,
        &cfg,
        Guard::from_config(&cfg.destinations()).expect("the guard"),
        None,
    )
    .await
    .expect("the bootstrap stage walks")
    .expect("the configured store is a MIN-3 image");
    let published = vt::deployment().0;
    assert_ne!(
        published, [0; 16],
        "the walk publishes the id before any 2c open"
    );
    let core = startup
        .store()
        .expect("the walk admitted the configured store");
    let kept = BootIdentity::new(core)
        .expect("the boot identity over the admitted store")
        .keep_deployment_id()
        .await
        .expect("the store keeps the id");
    assert_eq!(
        deployment_bytes(&kept),
        Ok(published),
        "a 2c instance reads exactly the id the store keeps"
    );
}

/// S-C9 (work half): one generation's WORK custody, built as [`finish_with_store`] builds it: the `models`
/// section's `work:` bounds read by [`work_bounds`] when the generation is admitted, held by that generation's
/// [`Shared`] owners over the process's one store. A section the read refuses refuses the generation.
async fn work_generation(
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    section: &str,
) -> Result<Shared, String> {
    let section = busbar_contract::yaml::from_str(section).expect("the section is YAML");
    let sections = std::collections::BTreeMap::from([("models", section)]);
    let bounds = work_bounds(&sections, |instance| instance)?;
    let binder: Arc<WorkBinder> = Arc::new(|subject: &str, _now_s: u64| {
        Ok(busbar_kernel::host_work::RecoveryBinding {
            principal: subject.to_owned(),
            generation: "g1".into(),
            created_at: 1,
            expires_at: None,
        })
    });
    let shared = Shared::new(
        Arc::new(StoreRecords::new(Arc::clone(core))),
        Arc::new(StorePushQueue::new(
            Arc::clone(core),
            Arc::new(RetryPolicyImpl::default()),
        )),
        Arc::clone(core),
        binder,
        bounds,
        busbar_kernel::auth::native_ticket::TicketCaps::default(),
    );
    shared.work.set_recovery_ready(true);
    Ok(shared)
}

/// How many WORK_OPENs of one principal the `models` instance admits on `generation` before it answers
/// `R_RATE_LIMITED` (at most `tries`): the `max_live` that generation applies.
async fn admitted_opens(generation: &Shared, tries: usize) -> usize {
    use busbar_plugin_sdk::records::Writer as _;
    let who = Namespace {
        plugin: "plane-models".into(),
        name: "models".into(),
        instance: 1,
        slot: 0,
    };
    let mut identity = busbar_plugin_sdk::records::Reply::new();
    identity
        .put_text(busbar_plugin_sdk::records::tag::ID_SUBJECT, "alice")
        .expect("a subject fits");
    for opened in 0..tries {
        let target = format!("/jobs/{opened}");
        let open = generation
            .work
            .open(&who.caller(), identity.as_bytes(), &target)
            .await;
        if let Err(code) = open {
            assert_eq!(
                code,
                busbar_plugin_sdk::fail::refused::R_RATE_LIMITED,
                "only the instance's live bound refuses an open"
            );
            return opened;
        }
    }
    tries
}

const LIVE_WORK: &str = "work: { max_live: 1, retain_s: 60 }\n";
const RELOADED_WORK: &str = "work: { max_live: 3, retain_s: 60 }\n";

#[tokio::test]
async fn a_dropped_reload_keeps_the_live_work_bounds() {
    let core = crate::root::real_store::core().await;
    let live = work_generation(&core, LIVE_WORK).await.expect("admitted");
    let candidate = work_generation(&core, RELOADED_WORK)
        .await
        .expect("admitted");
    // The reload is dropped before it serves: its custody goes with it.
    drop(candidate);
    assert_eq!(
        admitted_opens(&live, 4).await,
        1,
        "the live generation keeps its own `work.max_live`"
    );
    assert_eq!(
        live.work.bounds_of("models").retain_ms,
        60_000,
        "and its own `work.retain_s`"
    );
}

#[tokio::test]
async fn a_rejected_reload_keeps_the_live_work_bounds() {
    let core = crate::root::real_store::core().await;
    let live = work_generation(&core, LIVE_WORK).await.expect("admitted");
    let refused = work_generation(&core, "work: { max_live: 0 }\n")
        .await
        .err()
        .expect("a `work.max_live` of zero refuses the generation");
    assert!(refused.contains("`models.work`.max_live"), "{refused}");
    let refused = work_generation(&core, "work: { max_live: 3, burst: 2 }\n")
        .await
        .err()
        .expect("a key that is no work bound refuses the generation");
    assert!(refused.contains("`burst` is not a work bound"), "{refused}");
    assert_eq!(
        admitted_opens(&live, 4).await,
        1,
        "the live generation keeps its own `work.max_live`"
    );
}

#[tokio::test]
async fn a_reload_refused_at_commit_keeps_the_live_work_bounds() {
    let core = crate::root::real_store::core().await;
    let live = work_generation(&core, LIVE_WORK).await.expect("admitted");
    // The candidate is admitted whole (its custody ready, its bounds read) and its publication refused.
    let candidate = work_generation(&core, RELOADED_WORK)
        .await
        .expect("admitted");
    assert_eq!(candidate.work.bounds_of("models").max_live, 3);
    assert_eq!(
        admitted_opens(&live, 4).await,
        1,
        "a candidate refused at commit never changes the live `work.max_live`"
    );
    drop(candidate);
    assert_eq!(live.work.bounds_of("models").max_live, 1);
}

#[tokio::test]
async fn a_committed_reload_applies_the_new_work_max_live() {
    let core = crate::root::real_store::core().await;
    let live = work_generation(&core, LIVE_WORK).await.expect("admitted");
    assert_eq!(admitted_opens(&live, 4).await, 1);
    let committed = work_generation(&core, RELOADED_WORK)
        .await
        .expect("admitted");
    // The committed generation serves; the one it replaced retires.
    drop(live);
    assert_eq!(
        admitted_opens(&committed, 5).await,
        3,
        "the committed generation applies its section's `work.max_live`"
    );
    let unbounded = work_generation(&core, "{}\n").await.expect("admitted");
    assert_eq!(
        unbounded.work.bounds_of("models"),
        WorkBounds::DEFAULT,
        "a section that writes no `work:` keeps the default bounds"
    );
}

/// BUSBAR-3412: the join of the admitted planes into the library (which boot, a runtime candidate such as a
/// reload, and `--validate` all go through, `RegistrationLibrary::of`) refuses a dialect word two plane images
/// declare, naming the word and both planes, even though no entry uses it.
#[test]
fn a_dialect_word_two_plane_images_declare_is_refused_at_the_library_join() {
    let words = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    let planes = [
        (
            "llm-image",
            ("models".to_owned(), words(&["openai", "gemini"])),
        ),
        (
            "streams-image",
            ("streams".to_owned(), words(&["openai", "openai_realtime"])),
        ),
    ];
    let refused = refuse_shared_protocol_words(&planes).expect_err("a shared word is refused");
    assert!(refused.starts_with("BUSBAR-3412: "), "{refused}");
    assert!(refused.contains("`openai`"), "{refused}");
    assert!(
        refused.contains("`models`") && refused.contains("`streams`"),
        "{refused}"
    );
    assert!(
        !refused.contains("`gemini`") && !refused.contains("openai_realtime"),
        "{refused}"
    );
}

/// One plane image run as two instances declares its words once: it does not share them with itself.
#[test]
fn one_plane_image_run_twice_does_not_share_its_words() {
    let words = vec!["openai".to_owned()];
    let planes = [
        ("llm-image", ("models".to_owned(), words.clone())),
        ("llm-image", ("models-two".to_owned(), words)),
        (
            "streams-image",
            ("streams".to_owned(), vec!["openai_realtime".to_owned()]),
        ),
    ];
    refuse_shared_protocol_words(&planes).expect("one image's words are its own");
}

/// D-MEDIA-GENERIC-PATH (seam r-boot): a seat composed without a datagram carrier (no datagram transport, no
/// datagram TLS, no declared route or no `routes.<id>.media.listen`) holds no RENDEZVOUS service, and its
/// RV_ACCEPT answers `Unavailable`: never a made-up answer, never a session.
#[tokio::test]
async fn a_seat_without_a_datagram_carrier_answers_rendezvous_unavailable() {
    use busbar_kernel::plane_driver::port_intents::IntentHost as _;
    let media = super::super::min3_media::MediaBoot::of(
        None,
        || Err("no datagram TLS"),
        Guard::default(),
        &std::collections::BTreeMap::new(),
    )
    .and_then(|boot| boot.rendezvous("calls", |_| true));
    assert!(media.is_none());
    let core = crate::root::real_store::core().await;
    let binder: Arc<WorkBinder> = Arc::new(|subject: &str, _now_s: u64| {
        Ok(busbar_kernel::host_work::RecoveryBinding {
            principal: subject.to_owned(),
            generation: "g1".into(),
            created_at: 1,
            expires_at: None,
        })
    });
    let shared = Shared::new(
        Arc::new(StoreRecords::new(Arc::clone(&core))),
        Arc::new(StorePushQueue::new(
            Arc::clone(&core),
            Arc::new(RetryPolicyImpl::default()),
        )),
        Arc::clone(&core),
        binder,
        Vec::new(),
        busbar_kernel::auth::native_ticket::TicketCaps::default(),
    );
    let services = Services {
        media,
        ..plane_services(Arc::new(Open), None, None, None, None)
    };
    assert!(services.media.is_none());
    let intents = KernelIntents::new(
        Arc::new(shared.records.clone()),
        shared.push.clone(),
        Arc::clone(&shared.signals) as Arc<dyn SessionSignals>,
        Namespace {
            plugin: "plane-calls".into(),
            name: "calls".into(),
            instance: 1,
            slot: 0,
        },
    )
    .with_services(services);
    let answered = intents.rendezvous_accept(2, "v=0").await;
    assert!(
        matches!(answered, Err(RecordsDenied::Unavailable)),
        "RV_ACCEPT without a datagram carrier is unavailable"
    );
}

/// PLUGIN-FAULT-POLICY N3 point 3 (charter rule 8: dropped-in and compiled-in are the same to core): ONE
/// enumerator of configured plugin instances, the walk's own ([`configured`] and one transport per admitted
/// transport image, named by its identity), judges every `plugins.breakers.<instance>` name, at boot, on every
/// apply and at `--validate` ([`plugin_breakers`]). A transport has no config section, so the resolve step alone
/// cannot know a dropped-in one: it leaves the names to that enumerator. A block naming a dropped-in transport
/// is accepted and its cell takes it (merged over the transport default); a name the walk does not open is
/// refused under BUSBAR-3110, naming the instances it does open.
#[test]
fn a_breaker_block_naming_a_dropped_in_transport_is_judged_by_the_walks_enumerator() {
    use busbar_contract::plugin::Kind;
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let read = |breakers: &str| {
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            &format!(
                "store: {{module: fixture-store, settings: {{}}}}\nproviders: {{}}\nplugins:\n  \
                 breakers:\n{breakers}"
            ),
            &grammar,
        )
        .expect("the document parses");
        busbar_kernel::config::resolve(&deploy, &Default::default()).map(|mut cfg| {
            cfg.grammar = busbar_kernel::config::grammar::GrammarField::bound(grammar.clone());
            cfg
        })
    };
    // The identity of a transport image dropped into the plugin folder: no linked row names it.
    let transports = ["fixture-dropped-framer".to_owned()];
    let defaults = busbar_kernel::config::PluginBreakers::default();

    let accepted = read(
        "    fixture-dropped-framer: { base_cooldown_secs: 4 }\n    store: { max_cooldown_secs: 60 }\n",
    );
    assert!(
        accepted.is_ok(),
        "the resolve step leaves a block's instance name to the walk's enumerator: {:?}",
        accepted.as_ref().err()
    );
    let cfg = accepted.expect("accepted above");
    let breakers = plugin_breakers(&cfg, &[], &transports)
        .expect("each block names an instance the walk opens");
    let framer = breakers.cell_cfg(Kind::Transport, "fixture-dropped-framer");
    assert_eq!(
        framer.base_cooldown_secs, 4,
        "the dropped-in transport's cell takes its block"
    );
    assert_eq!(
        framer.max_cooldown_secs,
        defaults
            .cell_cfg(Kind::Transport, "fixture-dropped-framer")
            .max_cooldown_secs,
        "a key the block omits is the transport kind's default"
    );
    assert_eq!(
        breakers.cell_cfg(Kind::Store, "store").max_cooldown_secs,
        60
    );

    // A transport block is judged merged over the transport default, in the member-set words.
    let out_of_range = read("    fixture-dropped-framer: { base_cooldown_secs: 200 }\n");
    assert!(out_of_range.is_ok(), "{:?}", out_of_range.as_ref().err());
    let refused = plugin_breakers(&out_of_range.expect("accepted above"), &[], &transports)
        .expect_err("a block out of range is refused");
    assert!(
        refused.iter().all(|error| error.contains("BUSBAR-3110")
            && error.contains("transport plugin 'fixture-dropped-framer' breaker ")),
        "{refused:?}"
    );

    // A name the walk does not open is refused under the code, naming the instances it opens.
    let unknown = read("    nosuch: { base_cooldown_secs: 4 }\n");
    assert!(unknown.is_ok(), "{:?}", unknown.as_ref().err());
    let refused = plugin_breakers(&unknown.expect("accepted above"), &[], &transports)
        .expect_err("an unknown instance name is refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    for word in [
        "BUSBAR-3110",
        "plugins.breakers.nosuch",
        "`fixture-dropped-framer`",
        "`store`",
    ] {
        assert!(refused[0].contains(word), "{word}: {refused:?}");
    }
}

/// LIM-RECOVERY_POLL (`RECOVERY_POLL` = 30 s): each recovery scan and each recovery poll
/// [`recover_ports`] makes runs under [`within_recovery_poll`]: a step that answers 1 ms inside
/// 30 s is answered, and a step that never answers is abandoned at exactly 30 s. Paused clock.
#[tokio::test(start_paused = true)]
async fn a_recovery_step_is_abandoned_at_thirty_seconds_and_not_before() {
    let thirty = Duration::from_secs(30);
    let tick = Duration::from_millis(1);
    let started = tokio::time::Instant::now();
    let answered = within_recovery_poll(async {
        tokio::time::sleep(thirty - tick).await;
        "answered"
    })
    .await;
    assert_eq!(
        answered,
        Some("answered"),
        "a step answering inside 30 s is answered"
    );
    assert_eq!(started.elapsed(), thirty - tick);
    let started = tokio::time::Instant::now();
    let abandoned = within_recovery_poll(std::future::pending::<()>()).await;
    assert_eq!(abandoned, None, "a step that never answers is abandoned");
    assert_eq!(
        started.elapsed(),
        thirty,
        "a step that never answers is abandoned at exactly 30 s"
    );
}
