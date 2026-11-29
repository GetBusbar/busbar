// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-REPLAY (ABI-MIN3-INTERFACE §14): A byte-identical replay of a REPLAY-answered request is refused R_REPLAYED
//! and never served from the verdict cache.
//!
//! W1-K10's arms: the replay claim (`ReplayGuard`, one atomic put-if-absent in core's namespace) admits the first
//! sighting only, on every replica: a byte-identical replay on a second replica loses. A signed route's
//! delivery is replay-checked the same way, through its bound auth instance's REPLAY answer (core holds no
//! signed-ingress verifier, D6). The verdict-cache half runs a linked auth image answering REPLAY through the
//! real adapter (`Harness::open_auth`) into the kernel's chain walk with its verdict cache wired in.

use std::sync::Arc;

use busbar_kernel::ingress::replay::StoreReplay;
use busbar_kernel::plane_grants::ReplayGuard as _;
use busbar_kernel::plugin_records::StoreRecords;
use busbar_plugin_sdk::host_side::caller::Caller;

use crate::k10_rig::{plane, runtime, store};

#[test]
fn a_replay_claim_is_won_once_on_every_replica() {
    let rt = runtime();
    let shared = rt.block_on(store());
    let first = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let second = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let who = plane();
    let key = b"alpha/example-key/20261116T000000Z/9f2c";
    assert_eq!(rt.block_on(first.claim(&who, key, 300)), Ok(true));
    assert_eq!(
        rt.block_on(second.claim(&who, key, 300)),
        Ok(false),
        "a byte-identical replay on another replica is refused"
    );
    assert_eq!(rt.block_on(first.claim(&who, key, 300)), Ok(false));
    assert_eq!(
        rt.block_on(second.claim(&who, b"alpha/example-key/20261116T000000Z/9f2d", 300)),
        Ok(true),
        "another request is a first sighting"
    );
    let other = Caller {
        name: "other",
        ..plane()
    };
    assert_eq!(
        rt.block_on(second.claim(&other, key, 300)),
        Ok(true),
        "claims are per instance"
    );
}

/// An auth image whose `verify` answers an identity with a REPLAY claim keyed by the `webhook-id` header (the
/// shape busbar-auth-webhook-signature answers), and counts its calls. It declares its credential carriers (D_CARRIER) and no
/// FB_NEEDS_BODY, so the instance is verdict-cache eligible: only the REPLAY record keeps its answer out.
mod replay_auth {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use busbar_plugin_sdk::auth::{self, AuthReq, ReplayRec};
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag, Out, Writer};

    pub const SUBJECT: &str = "hook";
    pub const TTL_S: u64 = 300;
    pub static VERIFIES: AtomicUsize = AtomicUsize::new(0);

    pub struct ReplayAuth;
    impl Open for ReplayAuth {
        async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(auth::M_VERIFY);
            for field in ["webhook-signature", "webhook-id"] {
                d.item_pod_nested(
                    auth::tag::D_CARRIER,
                    &auth::CarrierRec {
                        place: auth::CF_HEADER,
                        flags: 0,
                    },
                    |nested| nested.put_text(auth::tag::DC_FIELD, field),
                );
            }
        }
    }
    impl busbar_plugin_sdk::Auth for ReplayAuth {
        fn verify(&self, _: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            VERIFIES.fetch_add(1, Ordering::SeqCst);
            let id = req
                .headers
                .get()
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case("webhook-id"))
                .map(|pair| pair.value.get())
                .ok_or_else(|| Fail::refused(auth::NOT_MINE))?;
            let mut key = b"standard-webhooks/".to_vec();
            key.extend_from_slice(id);
            let full = |_| Fail::refused(R_CONFIG);
            out.put_text(tag::ID_SUBJECT, SUBJECT).map_err(full)?;
            out.put_pod_tail(auth::tag::REPLAY, &ReplayRec { ttl_s: TTL_S }, &key)
                .map_err(full)
        }
    }
    busbar_plugin_sdk::plugin!(Auth, ReplayAuth, name: "fixture-c-replay-auth");
}

/// Host policy that admits every identity and holds no issued credentials: the arm judges replay alone.
struct AdmitAll;
impl busbar_kernel::auth::chain_run::IdentityPolicy for AdmitAll {
    fn epoch(&self) -> u64 {
        1
    }
    fn authorize(
        &self,
        _: u64,
        _: &busbar_ports::auth::Identity,
        _: &busbar_ports::auth::AuthIn<'_>,
    ) -> Result<(), u32> {
        Ok(())
    }
}
impl busbar_kernel::issued::IssuedCredentials for AdmitAll {
    fn lookup<'a>(
        &'a self,
        _: u64,
        _: &'a str,
        _: &'a str,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, busbar_contract::secure::SecureVec> {
        Box::pin(async { busbar_contract::secure::SecureVec::new() })
    }
}

#[test]
fn a_replay_answer_is_never_served_from_the_verdict_cache() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use busbar_kernel::auth::chain_run::{verify_cached, AuthServices, ChainInstance, Verdict};
    use busbar_kernel::auth::verdicts::{VerdictPolicy, Verdicts};
    use busbar_kernel::plane_grants::KeyRefresh;
    use busbar_plugin_sdk::fail::refused::R_REPLAYED;
    use busbar_plugin_sdk::host_side::caller::CallStack;
    use busbar_plugin_sdk::types::{Bytes, KindCode, Pair, Str};
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::FakeNeeds;
    use busbar_ports::auth::AuthIn;
    use busbar_ports::CallCx;

    const INSTANCE: u64 = 9;
    let h = Harness::admit(replay_auth::PLUGIN.plugin(), FakeNeeds::new())
        .unwrap_or_else(|r| panic!("admit: {r:?}"));
    let port = h
        .open_auth("signed", b"{}")
        .unwrap_or_else(|e| panic!("open: {e:?}"));
    let rt = runtime();
    let shared = rt.block_on(store());
    let replica_a = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let replica_b = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let caller = Caller {
        plugin: "fixture-c-replay-auth",
        kind: KindCode::Auth,
        name: "signed",
        ..plane()
    };
    let keys = KeyRefresh::new(Duration::from_secs(30));
    let instance = ChainInstance {
        id: INSTANCE,
        port: &*port,
        caller: &caller,
        keys: &keys,
        holds: &[],
    };
    let services_a = AuthServices {
        issued: &AdmitAll,
        replay: &replica_a,
        policy: &AdmitAll,
    };
    let services_b = AuthServices {
        issued: &AdmitAll,
        replay: &replica_b,
        policy: &AdmitAll,
    };
    let cache_a = Verdicts::new(VerdictPolicy::default());
    let cache_b = Verdicts::new(VerdictPolicy::default());
    let pair = |name: &'static str, value: &'static str| Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    };
    let headers = [
        pair("webhook-id", "msg_2f9c"),
        pair(
            "webhook-signature",
            "v1,K5oZfzN95Z9UVu1EsfQmfVNQhnkZ2pj9o9NDN/H/pI4=",
        ),
    ];
    let req = AuthIn {
        method: "POST",
        path: "/hooks/billing",
        query: "",
        authority: "gateway.example",
        headers: &headers,
        peer: "203.0.113.7",
        tls_peer_cert: &[],
        body: b"{\"type\":\"invoice.paid\"}",
        now_s: 1_800_000_000,
    };
    let cx = || CallCx {
        deadline: Instant::now() + Duration::from_secs(5),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let before = replay_auth::VERIFIES.load(Ordering::SeqCst);

    let first = rt.block_on(verify_cached(&services_a, &cache_a, instance, cx(), &req));
    assert!(
        matches!(&first, Ok(Verdict::Identity(id)) if id.subject() == replay_auth::SUBJECT),
        "the first sighting is admitted: {first:?}"
    );
    assert_eq!(
        cache_a.keys(INSTANCE),
        0,
        "an answer carrying REPLAY never fills the verdict cache"
    );

    let replay = rt.block_on(verify_cached(&services_a, &cache_a, instance, cx(), &req));
    assert!(
        matches!(&replay, Ok(Verdict::Rejected { code, .. }) if *code == R_REPLAYED),
        "a byte-identical replay is refused R_REPLAYED: {replay:?}"
    );
    let elsewhere = rt.block_on(verify_cached(&services_b, &cache_b, instance, cx(), &req));
    assert!(
        matches!(&elsewhere, Ok(Verdict::Rejected { code, .. }) if *code == R_REPLAYED),
        "the same replay on a second replica is refused R_REPLAYED: {elsewhere:?}"
    );
    assert_eq!(
        replay_auth::VERIFIES.load(Ordering::SeqCst) - before,
        3,
        "every presentation reached the plugin: none was served from the verdict cache"
    );
    assert_eq!(cache_a.keys(INSTANCE), 0);
    assert_eq!(cache_b.keys(INSTANCE), 0);
}
