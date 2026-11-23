// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::root::boot::ListenerNeed;
use crate::root::min3_boot::transports::tests::initial;
use busbar_contract::kinds::codes::KindCode;

fn bind(slot: &str, port: u16) -> InboundBind {
    InboundBind {
        owner: BindOwner::Root,
        transport: String::new(),
        at: slot.into(),
        listen: ([127, 0, 0, 1], port).into(),
        tls: None,
        max_conns: 20,
    }
}

#[test]
fn native_plan_retains_exact_suppliers_and_configured_binds() {
    let supplier = initial("opaque-http-instance", &["listen", "admin_listen"]);
    let port = supplier.port.clone();
    let needs = ListenerNeeds {
        root_required: true,
        binds: vec![
            bind("listen", 8080),
            bind("listen", 8082),
            bind("admin_listen", 8081),
        ],
        needs: vec![],
    };
    let expected = needs.binds.clone();
    let plan = NativeListenerPlan::new(needs, &NativeFramers::new(vec![supplier])).unwrap();
    assert_eq!(plan.binds(), expected);
    assert!(Arc::ptr_eq(&plan.supplier("listen").unwrap().port, &port));
    assert!(Arc::ptr_eq(
        &plan.supplier("admin_listen").unwrap().port,
        &port
    ));
    assert!(plan.supplier("LISTEN").is_none());
    assert!(plan.supplier("http").is_none());
}

#[test]
fn native_plan_refuses_missing_or_ambiguous_declared_slot() {
    let needs = ListenerNeeds {
        binds: vec![bind("admin_listen", 8081)],
        ..Default::default()
    };
    let wrong = NativeFramers::new(vec![initial("only-data", &["listen"])]);
    assert!(NativeListenerPlan::new(needs.clone(), &wrong).is_err());
    let duplicate = NativeFramers::new(vec![
        initial("first", &["admin_listen"]),
        initial("second", &["admin_listen"]),
    ]);
    assert!(NativeListenerPlan::new(needs, &duplicate).is_err());
}

#[test]
fn native_plan_refuses_need_routes_unknown_slots_and_duplicate_addresses() {
    let framers = NativeFramers::new(vec![initial(
        "server",
        &["listen", "admin_listen", "other"],
    )]);
    let needs = ListenerNeeds {
        binds: vec![bind("listen", 8080)],
        needs: vec![ListenerNeed {
            instance: "export/one".into(),
            module: "export/one".into(),
            kind: KindCode::Export,
            need: 0,
            transport: "http".into(),
            auth: String::new(),
            at: "listen".into(),
        }],
        ..Default::default()
    };
    assert!(NativeListenerPlan::new(needs, &framers).is_err());
    for binds in [
        vec![bind("other", 8080)],
        vec![bind("listen", 8080), bind("admin_listen", 8080)],
        vec![InboundBind {
            owner: BindOwner::Need {
                instance: "export/one".into(),
                kind: KindCode::Export,
                need: 0,
            },
            ..bind("listen", 8080)
        }],
    ] {
        assert!(NativeListenerPlan::new(
            ListenerNeeds {
                binds,
                ..Default::default()
            },
            &framers
        )
        .is_err());
    }
}

#[test]
fn a_plane_with_upgrade_routes_is_assembled_while_no_instance_could_be_handed_one() {
    // E9a: the blanket "native plane upgrades have no complete physical producer" is gone. With
    // no admitted message-transport instance every authorized upgrade request is answered 501.
    assert_eq!(upgrades_honoured(true, None), Ok(()));
    assert_eq!(upgrades_honoured(false, None), Ok(()));
    let websocket = ServedTransport {
        instance: Arc::from("transport-ws"),
        port: crate::root::min3_boot::transports::tests::framer(&["websocket"]),
    };
    assert_eq!(upgrades_honoured(false, Some(&websocket)), Ok(()));
    // With one, the request is handed over to it (owner decision 18: the hand-over is linked).
    assert_eq!(upgrades_honoured(true, Some(&websocket)), Ok(()));
}

#[test]
fn native_plan_records_the_admitted_websocket_upgrade_target() {
    let needs = ListenerNeeds {
        binds: vec![bind("listen", 8080)],
        ..Default::default()
    };
    let none = NativeListenerPlan::new(
        needs.clone(),
        &NativeFramers::new(vec![initial("http", &["listen"])]),
    )
    .unwrap();
    assert!(none.upgrade_target.is_none());
    // The carrier is the instance that DECLARES an upgrade word (D_UPGRADE_WORD), whatever word it is: no
    // protocol name core knows picks it.
    let carrier = ServedTransport {
        instance: Arc::from("transport-x"),
        port: crate::root::min3_boot::transports::tests::upgrader(&["x-proto"]),
    };
    let port = Arc::clone(&carrier.port);
    let some = NativeListenerPlan::new(
        needs.clone(),
        &NativeFramers::new(vec![initial("http", &["listen"]), carrier]),
    )
    .unwrap();
    assert!(Arc::ptr_eq(&some.upgrade_target.unwrap().port, &port));
    // An instance that only names a protocol (D_PROTOCOL) takes no connection over.
    let named = ServedTransport {
        instance: Arc::from("transport-named"),
        port: crate::root::min3_boot::transports::tests::framer(&["WebSocket"]),
    };
    let unnamed = NativeListenerPlan::new(
        needs,
        &NativeFramers::new(vec![initial("http", &["listen"]), named]),
    )
    .unwrap();
    assert!(unnamed.upgrade_target.is_none());
}

#[test]
fn an_explicit_root_bind_cannot_disappear_from_native_plan() {
    assert!(NativeListenerPlan::new(
        ListenerNeeds {
            root_required: true,
            ..Default::default()
        },
        &NativeFramers::new(vec![]),
    )
    .is_err());
}

/// §12.11 "Route credential header" as the engine owner ruled it: an unread credential header leaves
/// its route unmounted (never a boot refusal); the operator's explicit `routes.<id>.auth_instances` is
/// the only refusal, and only for a name that is not an opened instance or does not read the header.
mod route_credential_header {
    use super::*;
    use busbar_kernel::config::min3::RouteAuthInstances;
    use busbar_kernel::plane_driver::port_routes::Mounted;

    const TWILIO: &str = "x-twilio-signature";

    fn route(id: u32, cred_header: Option<&str>) -> Mounted {
        Mounted {
            record: {
                let mut record = busbar_kernel::auth::route_record::RouteRecord::stated(
                    busbar_kernel::auth::route_record::RouteClass::Data,
                    busbar_kernel::auth::route_record::Who::PRINCIPAL,
                    busbar_kernel::auth::route_record::Scope::walk("pool"),
                    busbar_kernel::auth::route_record::Money::Unit,
                );
                record.cred_header = cred_header.map(Box::from);
                record
            },
            route: id,
            methods: 1,
            flags: 0,
            auth: busbar_plugin_abi::plane::AUTH_PRINCIPAL,
            effective: busbar_plugin_abi::plane::AUTH_PRINCIPAL,
            pattern: format!("/r{id}").into(),
            cred_header: cred_header.map(Box::from),
            resource_kinds: Default::default(),
            catalog: false,
        }
    }

    fn explicit(names: &[&str]) -> RouteAuthInstances {
        RouteAuthInstances::from([(
            (Box::from("streaming"), 5),
            names.iter().map(|name| Box::from(*name)).collect(),
        )])
    }

    #[test]
    fn a_header_no_opened_instance_reads_leaves_the_route_unmounted() {
        let twilio = route(5, Some(TWILIO));
        let plain = route(1, None);
        let bearer: [Box<str>; 1] = [Box::from("authorization")];
        let readers = [Reader {
            name: "keys",
            cred_headers: &bearer,
        }];
        let names = plan_route_names(
            [("streaming", &twilio), ("streaming", &plain)],
            &readers,
            &RouteAuthInstances::new(),
        )
        .expect("the default configuration is never refused");
        assert_eq!(names["streaming"][&5], None, "not served");
        assert!(
            !names["streaming"].contains_key(&1),
            "a route without a header keeps the data chain"
        );
        assert_eq!(
            unserved_line("streaming", 5, TWILIO),
            "route 'streaming/5' is not served: no configured auth instance reads 'x-twilio-signature'"
        );
    }

    #[test]
    fn a_configured_instance_that_reads_the_header_mounts_the_route() {
        let twilio = route(5, Some(TWILIO));
        let headers: [Box<str>; 1] = [Box::from(TWILIO)];
        let readers = [
            Reader {
                name: "keys",
                cred_headers: &[],
            },
            Reader {
                name: "twilio",
                cred_headers: &headers,
            },
        ];
        let names = plan_route_names(
            [("streaming", &twilio)],
            &readers,
            &RouteAuthInstances::new(),
        )
        .unwrap();
        assert_eq!(names["streaming"][&5], Some(vec!["twilio".to_owned()]));
        // Named explicitly, it mounts the same way.
        let names =
            plan_route_names([("streaming", &twilio)], &readers, &explicit(&["twilio"])).unwrap();
        assert_eq!(names["streaming"][&5], Some(vec!["twilio".to_owned()]));
    }

    /// Plane and auth know nothing of each other: a signed-ingress webhook route names no header,
    /// and only the operator's `routes.<id>.auth_instances` gives it a chain of its own. Unbound,
    /// it has none, so `signed_admits` finds no verifier and the route is not mounted.
    #[test]
    fn a_signed_ingress_route_naming_no_header_is_bound_only_by_core_config() {
        let webhook = route(5, None);
        let readers = [
            Reader {
                name: "keys",
                cred_headers: &[],
            },
            Reader {
                name: "example-webhooks",
                cred_headers: &[],
            },
        ];
        let unbound = plan_route_names(
            [("streaming", &webhook)],
            &readers,
            &RouteAuthInstances::new(),
        )
        .unwrap();
        assert!(
            !unbound
                .get("streaming")
                .is_some_and(|routes| routes.contains_key(&5)),
            "no chain of its own without the operator's binding"
        );
        let bound = plan_route_names(
            [("streaming", &webhook)],
            &readers,
            &explicit(&["example-webhooks"]),
        )
        .unwrap();
        assert_eq!(
            bound["streaming"][&5],
            Some(vec!["example-webhooks".to_owned()])
        );
    }

    #[test]
    fn an_explicit_wrong_name_refuses_naming_the_route() {
        let twilio = route(5, Some(TWILIO));
        let headers: [Box<str>; 1] = [Box::from(TWILIO)];
        let readers = [
            Reader {
                name: "keys",
                cred_headers: &[],
            },
            Reader {
                name: "twilio",
                cred_headers: &headers,
            },
        ];
        let missing =
            plan_route_names([("streaming", &twilio)], &readers, &explicit(&["nope"])).unwrap_err();
        assert!(
            missing.contains("streaming.routes.5.auth_instances")
                && missing.contains("'nope'")
                && missing.contains("not a configured auth instance"),
            "{missing}"
        );
        let deaf =
            plan_route_names([("streaming", &twilio)], &readers, &explicit(&["keys"])).unwrap_err();
        assert!(
            deaf.contains("streaming.routes.5.auth_instances")
                && deaf.contains("'keys'")
                && deaf.contains(TWILIO),
            "{deaf}"
        );
        let stray = plan_route_names(
            [("streaming", &twilio)],
            &readers,
            &RouteAuthInstances::from([((Box::from("streaming"), 9), vec![Box::from("twilio")])]),
        )
        .unwrap_err();
        assert!(stray.contains("streaming.routes.9"), "{stray}");
    }

    /// SECURITY: an instance opened only for the admin chain (`auth.admin_auth`) is never a data or
    /// plane route's chain, even when it reads the route's credential header: an operator's admin
    /// token must never be verified on a data route. With nothing else reading the header, the route
    /// is unmounted. In the data chain, or named by the route's `auth_instances`, it is chosen.
    #[test]
    fn an_instance_opened_only_for_the_admin_chain_never_judges_a_plane_route() {
        let seven = route(7, Some("authorization"));
        let bearer: [Box<str>; 1] = [Box::from("authorization")];
        let admin = vec!["admin-tokens".to_owned()];
        let opened = || [("admin-tokens", &bearer[..])];
        let llm = |names: &[&str]| {
            RouteAuthInstances::from([(
                (Box::from("llm"), 7),
                names.iter().map(|name| Box::from(*name)).collect(),
            )])
        };

        let readers = route_readers(opened(), &[], &admin, &RouteAuthInstances::new());
        let names =
            plan_route_names([("llm", &seven)], &readers, &RouteAuthInstances::new()).unwrap();
        assert_eq!(
            names["llm"][&7], None,
            "an admin-only instance does not judge llm/7: it is unmounted"
        );

        let data = vec!["admin-tokens".to_owned()];
        let readers = route_readers(opened(), &data, &admin, &RouteAuthInstances::new());
        let names =
            plan_route_names([("llm", &seven)], &readers, &RouteAuthInstances::new()).unwrap();
        assert_eq!(
            names["llm"][&7],
            Some(vec!["admin-tokens".to_owned()]),
            "also in the data chain, it is a data instance"
        );

        let named = llm(&["admin-tokens"]);
        let readers = route_readers(opened(), &[], &admin, &named);
        let names = plan_route_names([("llm", &seven)], &readers, &named).unwrap();
        assert_eq!(
            names["llm"][&7],
            Some(vec!["admin-tokens".to_owned()]),
            "named by the route's auth_instances, it is the operator's explicit choice"
        );
    }
}

/// E01 security row (D6): the loader hands a CALLER_SIGNED route the principal mask, so core alone keeps it
/// unserved until `<term>.routes.<id>.auth_instances` binds it. Unbound, or bound to an empty list, it is
/// never mounted; bound, it is planned like any route; any other caller class is untouched by this rule.
mod signed_route_needs_binding {
    use super::*;
    use busbar_kernel::config::min3::RouteAuthInstances;
    use busbar_plugin_abi::plane::{CALLER_ANYONE, CALLER_HOLDER, CALLER_SIGNED};

    fn bound(names: &[&str]) -> RouteAuthInstances {
        RouteAuthInstances::from([(
            (Box::from("voice"), 5),
            names.iter().map(|name| Box::from(*name)).collect(),
        )])
    }

    #[test]
    fn a_signed_route_no_config_binds_is_never_served() {
        let none = RouteAuthInstances::new();
        assert!(signed_unbound(Some(CALLER_SIGNED), "voice", 5, &none));
        assert!(signed_unbound(Some(CALLER_SIGNED), "voice", 5, &bound(&[])));
        // A binding of another route or another plane instance binds nothing here.
        assert!(signed_unbound(
            Some(CALLER_SIGNED),
            "voice",
            6,
            &bound(&["signer"])
        ));
        assert!(signed_unbound(
            Some(CALLER_SIGNED),
            "other",
            5,
            &bound(&["signer"])
        ));
        let line = signed_unbound_line("voice", 5, "/twilio/{call}");
        assert!(line.contains("is not served"));
        // The operator's reason, in the words the admission table states it with.
        assert!(
            line.contains("no signature verifier is configured for this route"),
            "{line}"
        );
    }

    #[test]
    fn a_bound_signed_route_and_every_other_class_are_planned_as_before() {
        assert!(!signed_unbound(
            Some(CALLER_SIGNED),
            "voice",
            5,
            &bound(&["signer"])
        ));
        let none = RouteAuthInstances::new();
        for caller in [None, Some(CALLER_HOLDER), Some(CALLER_ANYONE)] {
            assert!(!signed_unbound(caller, "voice", 5, &none), "{caller:?}");
        }
    }
}

/// DESIGN-REFINE R11: a bound signed route that bills is served only when every auth instance it is bound
/// to binds a role with a `group` (the verdict principal's budget); a signed route that bills nothing, or
/// any other caller class, is untouched by this rule.
mod signed_route_billing_needs_a_group {
    use super::*;
    use busbar_kernel::config::{RoleBindingCfg, RoleBindings};
    use busbar_plugin_abi::plane::{CALLER_HOLDER, CALLER_SIGNED};

    fn bindings(instance: &str, group: Option<&str>) -> RoleBindings {
        RoleBindings::from([(
            instance.to_owned(),
            std::collections::BTreeMap::from([(
                "sender".to_owned(),
                RoleBindingCfg {
                    group: group.map(str::to_owned),
                    ..RoleBindingCfg::default()
                },
            )]),
        )])
    }

    #[test]
    fn a_billed_signed_route_whose_verifier_binds_no_group_is_not_served() {
        let bound: [Box<str>; 1] = [Box::from("signer")];
        let caller = Some(CALLER_SIGNED);
        assert!(signed_billed_ungrouped(
            caller,
            true,
            &bound,
            &RoleBindings::new()
        ));
        assert!(signed_billed_ungrouped(
            caller,
            true,
            &bound,
            &bindings("signer", None)
        ));
        assert!(signed_billed_ungrouped(
            caller,
            true,
            &bound,
            &bindings("other", Some("voice"))
        ));
        assert!(signed_ungrouped_line("voice", 5, "/twilio/{call}").contains("is not served"));
    }

    #[test]
    fn a_grouped_or_unbilled_signed_route_and_other_classes_are_served_as_planned() {
        let bound: [Box<str>; 1] = [Box::from("signer")];
        let grouped = bindings("signer", Some("voice"));
        assert!(!signed_billed_ungrouped(
            Some(CALLER_SIGNED),
            true,
            &bound,
            &grouped
        ));
        assert!(!signed_billed_ungrouped(
            Some(CALLER_SIGNED),
            false,
            &bound,
            &RoleBindings::new()
        ));
        assert!(!signed_billed_ungrouped(
            Some(CALLER_HOLDER),
            true,
            &bound,
            &RoleBindings::new()
        ));
        assert!(!signed_billed_ungrouped(
            None,
            true,
            &bound,
            &RoleBindings::new()
        ));
    }
}
