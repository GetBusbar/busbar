// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a registered push target stands on.

use super::*;

#[test]
fn a_keys_target_is_stopped_by_a_hold_on_the_identity_behind_it() {
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let holds = Arc::new(crate::directory::HoldSet::default());
    let node = crate::Node::default()
        .signing(signer)
        .holding(Some(Arc::clone(&holds)));
    let until = crate::authn::now_s() + 600;
    let (key, _) = node
        .keys()
        .issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), until)
        .expect("issued");
    let stands = owner_check(&node, None, &key.id);
    assert!(stands());
    holds.hold("okta", "alice");
    assert!(!stands(), "the identity behind the key is held");
}

/// A transport nothing is dialled over.
mod idle_transport {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::transport::ConnInfo;
    use busbar_plugin_sdk::Transport;

    pub struct Idle;

    impl Open for Idle {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    impl Transport for Idle {
        type Session = Idle;

        fn begin(&self, _h: &Host, _conn: &ConnInfo<'_>, _out: &mut Out<'_>) -> Result<Idle, Fail> {
            Ok(Idle)
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Idle, name: "engine-push-idle-transport");
}

fn hub() -> PushHub {
    let linked = busbar_host::Linked {
        alias: "engine-push-idle-transport",
        plugin: &idle_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the transport is admitted");
    let transport = Transport::open(&image, "push-idle").expect("it opens");
    PushHub::new(Arc::new(transport), Arc::default())
}

/// What a plane states of a push: `POST` to `url`, then `rest`.
fn stated(url: &str, rest: impl FnOnce(&mut Reply)) -> Reply {
    let mut push = Reply::new();
    push.put_text(busbar_plugin_sdk::records::tag::H_METHOD, "POST")
        .expect("fits");
    push.put_text(p::tag::PUSH_URL, url).expect("fits");
    rest(&mut push);
    push
}

/// A host the operator added to the metadata list is refused wherever a plane's address is judged, by name or address.
#[test]
fn an_operators_blocked_hosts_bind_a_push_and_a_judged_destination() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let judged = |url: &str| {
        let looked_up = rt.block_on(judge_destination(url, 0));
        (judge_public_https(url), looked_up)
    };
    let urls = ["https://metadata.corp.example/x", "https://8.8.4.4/x"];
    for url in urls {
        assert_eq!(judged(url), (Ok(()), p::DEST_ALLOWED), "{url}");
    }
    let listed = ["metadata.corp.example", "8.8.4.4"].map(str::to_owned);
    busbar_host::needs::with_candidate_blocked_hosts(listed.to_vec(), || {
        let shut = (Err(refused::R_DENIED), p::DEST_METADATA);
        for url in urls {
            assert_eq!(judged(url), shut, "{url} is blocked");
        }
    });
}

/// BUSBAR-7120: a plane pushes to an address of its own choosing only for a caller somebody verified.
#[test]
fn a_push_with_its_own_address_needs_a_caller() {
    let hub = hub();
    let ask = |subject: Option<&str>| {
        // A name no push reaches, so the admitted one goes nowhere.
        let raw = stated("https://localhost/a", |_| {}).as_bytes().into();
        let mut asks = vec![PushAsk::Addressed { ttl_s: 60, raw }];
        hub.answer_asks("plane", (subject, None, None), &mut asks)
    };
    for nobody in [None, Some("")] {
        let why = ask(nobody).expect_err("refused");
        assert!(why.contains("BUSBAR-7120"), "{why}");
    }
    assert_eq!(ask(Some("caller")), Ok(None));
}

#[test]
fn a_push_address_is_no_longer_than_a_judged_one() {
    let of = |n: usize| judge_public_https(&format!("https://hooks.example/{}", "a".repeat(n)));
    assert_eq!(of(2_000), Ok(()));
    assert_eq!(of(9_000), Err(refused::R_INVALID));
}

/// A target that names an operator CA nobody gave is not registered: its deliveries would go out under another trust.
#[test]
fn a_target_with_an_unknown_ca_is_refused() {
    let (hub, node) = (hub(), crate::Node::default());
    let register = |ca: Option<u32>| {
        let set = stated("https://hooks.example/a", |push| {
            if let Some(value) = ca {
                let named = busbar_plugin_sdk::records::U32Rec { value, _r: 0 };
                push.put_pod(p::tag::PUSH_TRUST, &named).expect("fits");
            }
            push.put_text(p::tag::PUSH_REF, "task").expect("fits");
        });
        let caller = (Some("caller"), None, Some(&node));
        hub.set_target("plane", caller, 60, set.as_bytes())
    };
    assert!(register(None).is_ok(), "the usual trust");
    assert_eq!(register(Some(2)), Err(refused::R_DENIED));
}

/// A push that names an operator CA goes out under that CA and no other root.
#[test]
fn a_named_ca_is_the_only_trust_its_push_goes_out_under() {
    let named = Trust {
        roots: busbar_host::tls::Roots::None,
        anchors: vec!["the operator's CA".to_owned()],
        ..Trust::default()
    };
    let held = std::collections::HashMap::from([(1, named.clone())]);
    let hub = hub().trusting(Arc::new(held));
    let under = hub.outbound_for(1).expect("held");
    assert_eq!(under.base, named);
    assert!(under.destinations.is_empty(), "nothing overrides it");
    assert_eq!(hub.outbound_for(0).expect("usual"), hub.outbound);
    assert_eq!(hub.outbound_for(2), Err(refused::R_DENIED));
}
