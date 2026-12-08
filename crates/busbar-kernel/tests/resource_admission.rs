// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #408: a selected resource label cannot authorize another actual effect.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use busbar_contract::caps::KernelSeal;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::records::{ScopeRef, VirtualKey};
use busbar_contract::services::Caller;
use busbar_kernel::plane_driver::port_egress::{MemberTarget, Targets};
use busbar_kernel::plane_driver::port_session::UpExchange;
use busbar_kernel::resource_admission::{
    ForwardFact, FrozenRequest, ResourceError, ResourceFact, ResourceInventory,
};
use busbar_kernel::state::InvocationId;
use busbar_kernel::upstreams::{ConfiguredUpstreams, UpstreamDef, UpstreamTls, Upstreams};
use busbar_plugin_sdk::plane::OUTBOUND_DEFAULT;
use busbar_ports::plane::{core_carrier, route_who};

fn caller() -> Caller {
    Caller::issue(
        &KernelSeal::acquire_for_kernel(),
        Arc::from("plane/test"),
        KindCode::Plane,
    )
}

fn upstream() -> Arc<UpstreamDef> {
    Arc::new(UpstreamDef {
        resource: None,
        name: "shared".into(),
        allow_private: false,
        insecure_transport: None,
        url: Some("https://example.invalid/".into()),
        command: None,
        tls: UpstreamTls {
            pin_spki: vec![],
            client_identity: None,
            trust: None,
        },
        auth: None,
    })
}

fn fact(value: &str, descriptor: u32) -> ResourceFact {
    ResourceFact {
        scope: ScopeRef {
            kind: "pool".into(),
            value: value.into(),
        },
        forwards: vec![ForwardFact {
            descriptor,
            member_set: value.into(),
            member: "plane/test\u{1f}shared".into(),
            upstream: "shared".into(),
            wire_format: "".into(),
            wire_name: "".into(),
            method: "POST".into(),
            target: "/generate".into(),
        }],
    }
}

fn build(
    owner: &Caller,
    facts: Vec<ResourceFact>,
) -> Result<Arc<ResourceInventory>, ResourceError> {
    let upstreams: Arc<dyn Upstreams> = Arc::new(ConfiguredUpstreams::from_definitions(
        BTreeMap::from([("shared".into(), upstream())]),
    ));
    let targets: Targets = Arc::new(|pool, member| {
        if !matches!(pool, "chat" | "secret") || member != "plane/test\u{1f}shared" {
            return None;
        }
        let mut target = MemberTarget::bare();
        target.registered_upstream = Some("shared".into());
        Some(target)
    });

    ResourceInventory::build(
        owner,
        7,
        vec!["pool".into()],
        facts,
        upstreams,
        targets,
        1 << 20,
    )
}

fn select(
    inventory: &Arc<ResourceInventory>,
    request: FrozenRequest,
    scopes: &[ScopeRef],
) -> Result<busbar_kernel::resource_admission::SelectedResources, ResourceError> {
    let mounted = busbar_kernel::plane_driver::port_routes::Mounted {
        record: busbar_kernel::auth::route_record::RouteRecord::stated(
            busbar_kernel::auth::route_record::RouteClass::Data,
            busbar_kernel::auth::route_record::Who::PRINCIPAL,
            busbar_kernel::auth::route_record::Scope::selected(&["pool"]),
            busbar_kernel::auth::route_record::Money::Unit,
        ),
        route: 3,
        methods: 4,
        flags: 0,
        auth: route_who::PRINCIPAL,
        effective: route_who::PRINCIPAL,
        pattern: "/requests".into(),
        catalog: false,
        resource_kinds: vec![Box::<str>::from("pool")].into(),
    };
    let mut out = busbar_plugin_sdk::records::Reply::new();
    let scopes: Vec<_> = scopes
        .iter()
        .map(|s| busbar_plugin_sdk::resource_admission::Scope {
            kind: &s.kind,
            value: &s.value,
        })
        .collect();
    busbar_plugin_sdk::resource_admission::write_selection(&mut out, &scopes).unwrap();
    inventory.select_wire(request, &mounted, out.as_bytes())
}

fn request(n: u64) -> FrozenRequest {
    FrozenRequest::new(
        InvocationId::from_request_id(NonZeroU64::new(n).unwrap()),
        3,
        "POST".into(),
        "/requests".into(),
        "".into(),
        vec![],
        b"request".to_vec(),
    )
}

fn echo(
    bound: &busbar_kernel::resource_admission::BoundForward,
) -> busbar_kernel::resource_admission::ForwardEcho {
    let mut out = busbar_plugin_sdk::records::Reply::new();
    bound.write_admission(&mut out).unwrap();
    bound
        .resolve_echo(busbar_plugin_sdk::resource_admission::decode_echo(out.as_bytes()).unwrap())
        .unwrap()
}

fn exchange() -> UpExchange {
    UpExchange {
        carrier: core_carrier::HTTP,
        outbound: OUTBOUND_DEFAULT,
        method: Some("POST".into()),
        path: Some("/generate".into()),
        ..UpExchange::default()
    }
}

#[test]
fn wire_echo_cannot_rebind_instance_route_generation_or_invocation() {
    let inventory = build(&caller(), vec![fact("chat", 1)]).unwrap();
    let selected = select(&inventory, request(1), &[ScopeRef::of("pool", "chat")]).unwrap();
    let bound = selected.forward(1).unwrap();
    let mut out = busbar_plugin_sdk::records::Reply::new();
    bound.write_admission(&mut out).unwrap();
    let good = busbar_plugin_sdk::resource_admission::decode_echo(out.as_bytes()).unwrap();
    assert!(bound.resolve_echo(good).is_ok());
    for bad in [
        busbar_plugin_sdk::resource_admission::DescriptorEcho {
            invocation: 2,
            ..good
        },
        busbar_plugin_sdk::resource_admission::DescriptorEcho {
            generation: 8,
            ..good
        },
        busbar_plugin_sdk::resource_admission::DescriptorEcho { route: 4, ..good },
        busbar_plugin_sdk::resource_admission::DescriptorEcho {
            descriptor: 2,
            ..good
        },
        busbar_plugin_sdk::resource_admission::DescriptorEcho {
            instance: "plane/other",
            ..good
        },
    ] {
        assert!(matches!(
            bound.resolve_echo(bad),
            Err(ResourceError::Binding)
        ));
    }
}

#[test]
fn selection_is_bound_to_actual_mounted_route_kinds_and_frozen_body() {
    use busbar_kernel::plane_driver::port_routes::Mounted;
    use busbar_plugin_sdk::resource_admission::{write_selection, Scope};
    let inventory = build(&caller(), vec![fact("chat", 1)]).unwrap();
    let mut out = busbar_plugin_sdk::records::Reply::new();
    write_selection(
        &mut out,
        &[Scope {
            kind: "pool",
            value: "chat",
        }],
    )
    .unwrap();
    let mut mounted = Mounted {
        record: busbar_kernel::auth::route_record::RouteRecord::stated(
            busbar_kernel::auth::route_record::RouteClass::Data,
            busbar_kernel::auth::route_record::Who::PRINCIPAL,
            busbar_kernel::auth::route_record::Scope::selected(&["agent"]),
            busbar_kernel::auth::route_record::Money::Unit,
        ),
        route: 3,
        methods: 4,
        flags: 0,
        auth: 1,
        effective: 1,
        pattern: "/requests".into(),
        catalog: false,
        resource_kinds: vec![Box::<str>::from("agent")].into(),
    };
    assert!(inventory
        .select_wire(request(1), &mounted, out.as_bytes())
        .is_err());
    mounted.resource_kinds = vec![Box::<str>::from("pool")].into();
    mounted.route = 4;
    assert!(inventory
        .select_wire(request(1), &mounted, out.as_bytes())
        .is_err());
    mounted.route = 3;
    let selected = inventory
        .select_wire(request(1), &mounted, out.as_bytes())
        .unwrap();
    selected
        .request()
        .with_selection_input(&[], |input, body| {
            assert_eq!(input.route, 3);
            assert_eq!(input.request_id, 1);
            assert_eq!(input.auth, 0);
            assert!(input.identity.is_empty());
            assert_eq!(input.path, "/requests");
            assert_eq!(body, b"request");
        })
        .unwrap();
}

#[test]
fn valid_chat_reference_cannot_authorize_secret_at_the_same_endpoint() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1), fact("secret", 2)]).unwrap();
    let selected = select(&inventory, request(1), &[ScopeRef::of("pool", "chat")]).unwrap();
    let chat = selected.forward(1).unwrap();
    assert!(matches!(
        selected.forward(2),
        Err(ResourceError::NotSelected)
    ));
    let secret = inventory.descriptor(2).unwrap();
    let candidate = secret.candidate();
    assert!(matches!(
        chat.validate(
            echo(&chat),
            &candidate,
            secret.wire_format(),
            secret.wire_name(),
            secret.upstream(),
            exchange(),
        ),
        Err(ResourceError::Operands)
    ));
}

#[test]
fn permitted_descriptor_moves_exact_exchange_into_validated_custody() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1)]).unwrap();
    let selected = select(&inventory, request(2), &[ScopeRef::of("pool", "chat")]).unwrap();
    let forward = selected.forward(1).unwrap();
    let descriptor = forward.descriptor();
    let candidate = descriptor.candidate();
    let validated = forward
        .validate(
            echo(&forward),
            &candidate,
            descriptor.wire_format(),
            descriptor.wire_name(),
            descriptor.upstream(),
            exchange(),
        )
        .unwrap();
    assert_eq!(validated.exchange().path.as_deref(), Some("/generate"));
    assert_eq!(
        validated.descriptor().scope(),
        &ScopeRef::of("pool", "chat")
    );
}

#[test]
fn echo_is_bound_to_invocation_and_inventory_not_just_numeric_descriptor() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1)]).unwrap();
    let first = select(&inventory, request(3), &[ScopeRef::of("pool", "chat")]).unwrap();
    let other = select(&inventory, request(4), &[ScopeRef::of("pool", "chat")]).unwrap();
    let forward = first.forward(1).unwrap();
    let descriptor = forward.descriptor();
    assert!(matches!(
        forward.validate(
            echo(&other.forward(1).unwrap()),
            &descriptor.candidate(),
            descriptor.wire_format(),
            descriptor.wire_name(),
            descriptor.upstream(),
            exchange(),
        ),
        Err(ResourceError::Binding)
    ));
}

#[test]
fn actual_method_path_upstream_or_secondary_exchange_cannot_override_descriptor() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1)]).unwrap();
    let selected = select(&inventory, request(5), &[ScopeRef::of("pool", "chat")]).unwrap();
    let forward = selected.forward(1).unwrap();
    let descriptor = forward.descriptor();
    for changed in [
        UpExchange {
            method: Some("DELETE".into()),
            ..exchange()
        },
        UpExchange {
            path: Some("/private".into()),
            ..exchange()
        },
        UpExchange {
            id: 1,
            ..exchange()
        },
        UpExchange {
            scope: Some("other-credential".into()),
            ..exchange()
        },
    ] {
        assert!(matches!(
            forward.validate(
                echo(&forward),
                &descriptor.candidate(),
                descriptor.wire_format(),
                descriptor.wire_name(),
                descriptor.upstream(),
                changed,
            ),
            Err(ResourceError::Operands)
        ));
    }
    assert!(
        matches!(
            forward.validate(
                echo(&forward),
                &descriptor.candidate(),
                descriptor.wire_format(),
                descriptor.wire_name(),
                &upstream(),
                exchange(),
            ),
            Err(ResourceError::Binding)
        ),
        "equal endpoint text is not the retained upstream object"
    );
}

#[test]
fn exact_all_of_scopes_keep_empty_grants_and_kind_collisions_closed() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1), fact("secret", 2)]).unwrap();
    let selected = select(
        &inventory,
        request(6),
        &[ScopeRef::of("pool", "chat"), ScopeRef::of("pool", "secret")],
    )
    .unwrap();
    let mut key = VirtualKey {
        allowed_scopes: Some(vec![ScopeRef::of("pool", "chat")]),
        ..VirtualKey::default()
    };
    assert!(!selected.scope_allowed(&key));
    key.allowed_scopes = Some(vec![ScopeRef {
        kind: "agent".into(),
        value: "chat".into(),
    }]);
    assert!(!selected.scope_allowed(&key));
    key.allowed_scopes = Some(vec![]);
    assert!(!selected.scope_allowed(&key));
    // KEY ACCESS = DENY BY DEFAULT (D8): a key stating no list at all reaches nothing.
    key.allowed_scopes = None;
    assert!(!selected.scope_allowed(&key));
    // Exactly every selected scope, or the whole kind, is what opens the selection.
    key.allowed_scopes = Some(vec![
        ScopeRef::of("pool", "chat"),
        ScopeRef::of("pool", "secret"),
    ]);
    assert!(selected.scope_allowed(&key));
    key.allowed_scopes = Some(vec![ScopeRef::of("pool", "*")]);
    assert!(selected.scope_allowed(&key));
    assert!(matches!(
        select(&inventory, request(7), &[]),
        Err(ResourceError::Selection)
    ));
}

#[test]
fn unknown_upstreams_duplicate_descriptors_and_undeclared_kinds_refuse_inventory() {
    let owner = caller();
    assert!(matches!(
        build(&owner, vec![fact("chat", 1), fact("secret", 1)]),
        Err(ResourceError::Duplicate)
    ));
    let mut unknown = fact("chat", 1);
    unknown.forwards[0].upstream = "missing".into();
    assert!(matches!(
        build(&owner, vec![unknown]),
        Err(ResourceError::Upstream)
    ));
    let mut wrong_kind = fact("chat", 1);
    wrong_kind.scope.kind = "agent".into();
    assert!(matches!(
        build(&owner, vec![wrong_kind]),
        Err(ResourceError::Kind)
    ));
}

#[test]
fn exact_pool_member_projection_refuses_unknown_or_model_like_resource_facts() {
    let owner = caller();
    let mut wrong_pool = fact("chat", 1);
    wrong_pool.forwards[0].member_set = "unconfigured".into();
    assert!(matches!(
        build(&owner, vec![wrong_pool]),
        Err(ResourceError::Upstream)
    ));
    let mut wrong_member = fact("chat", 1);
    wrong_member.forwards[0].member = "shared".into();
    assert!(matches!(
        build(&owner, vec![wrong_member]),
        Err(ResourceError::Upstream)
    ));
    let targets: Targets = Arc::new(|_, _| {
        let mut target = MemberTarget::bare();
        target.identity = busbar_kernel::plane_driver::port_upstream::TargetIdentity::Catalog {
            wire_format: "fixture".into(),
            wire_name: "invented".into(),
        };
        Some(target)
    });
    let upstreams: Arc<dyn Upstreams> = Arc::new(ConfiguredUpstreams::from_definitions(
        BTreeMap::from([("shared".into(), upstream())]),
    ));
    assert!(matches!(
        ResourceInventory::build(
            &owner,
            7,
            vec!["pool".into()],
            vec![fact("chat", 1)],
            upstreams,
            targets,
            1 << 20
        ),
        Err(ResourceError::Unsupported)
    ));
}

#[test]
fn a_registration_descriptor_must_match_the_configured_backend_protocol() {
    use busbar_kernel::plane_driver::port_upstream::TargetIdentity;

    let upstreams: Arc<dyn Upstreams> = Arc::new(ConfiguredUpstreams::from_definitions(
        BTreeMap::from([("shared".into(), upstream())]),
    ));
    let targets: Targets = Arc::new(|_, _| {
        Some(MemberTarget {
            identity: TargetIdentity::RegistrationProtocol("ag-ui".into()),
            registered_upstream: Some("shared".into()),
            ..MemberTarget::bare()
        })
    });
    let inventory = |protocol: &str| {
        let mut registration = fact("chat", 1);
        registration.forwards[0].wire_format = protocol.into();
        ResourceInventory::build(
            &caller(),
            7,
            vec!["pool".into()],
            vec![registration],
            Arc::clone(&upstreams),
            Arc::clone(&targets),
            1 << 20,
        )
    };
    assert!(matches!(inventory("alpha"), Err(ResourceError::Upstream)));
    let admitted = inventory("ag-ui").expect("matching backend");
    admitted
        .descriptor(1)
        .unwrap()
        .candidate()
        .with_target(1, "alpha", "agent", |target| {
            assert_eq!(target.protocol, "ag-ui");
            assert_eq!(target.member, "agent");
        });
}

#[test]
fn actual_target_resolves_one_selected_descriptor_and_never_guesses_an_ambiguous_path() {
    let owner = caller();
    let inventory = build(&owner, vec![fact("chat", 1)]).unwrap();
    let selected = select(&inventory, request(9), &[ScopeRef::of("pool", "chat")]).unwrap();
    let candidate = inventory.descriptor(1).unwrap().candidate();
    assert_eq!(
        selected
            .forward_for_target(&candidate, "", "")
            .unwrap()
            .descriptor()
            .id(),
        1
    );
    let mut ambiguous = fact("chat", 1);
    let mut second = ambiguous.forwards[0].clone();
    second.descriptor = 2;
    second.target = "/different".into();
    ambiguous.forwards.push(second);
    let inventory = build(&owner, vec![ambiguous]).unwrap();
    let selected = select(&inventory, request(10), &[ScopeRef::of("pool", "chat")]).unwrap();
    assert!(matches!(
        selected.forward_for_target(&candidate, "", ""),
        Err(ResourceError::Selection)
    ));
    let secret = build(&owner, vec![fact("secret", 3)])
        .unwrap()
        .descriptor(3)
        .unwrap()
        .candidate();
    assert!(matches!(
        selected.forward_for_target(&secret, "", ""),
        Err(ResourceError::NotSelected)
    ));
}

/// MAX_VALUE is 256: a resource scope value of exactly 256 bytes is admitted into the inventory,
/// and the same otherwise valid fact whose value is 257 bytes is refused as a bad value.
#[test]
fn a_scope_value_of_max_value_bytes_is_admitted_and_one_byte_more_is_refused() {
    use busbar_kernel::resource_admission::MAX_VALUE;
    assert_eq!(MAX_VALUE, 256);
    let owner = caller();
    let mut at = fact("chat", 1);
    at.scope.value = "v".repeat(MAX_VALUE);
    let inventory = build(&owner, vec![at]).expect("a 256-byte scope value is admitted");
    assert!(inventory.descriptor(1).is_some());
    let mut over = fact("chat", 1);
    over.scope.value = "v".repeat(MAX_VALUE + 1);
    assert!(matches!(
        build(&owner, vec![over]),
        Err(ResourceError::Value)
    ));
}
