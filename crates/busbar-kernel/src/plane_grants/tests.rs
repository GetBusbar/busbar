// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W1-K10: entitlements, tickets and replay claims (IF §12.11). Core holds no signed-ingress
//! verifier (D6): a signed route is verified by its bound auth instance.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::types::KindCode;

use super::*;
use crate::ingress::replay::StoreReplay;
use crate::plugin_records::{PluginRecords, StoreRecords};

const NOW: u64 = 1_800_000_000;

fn clock() -> u64 {
    NOW
}

fn caller<'a>(plugin: &'a str, name: &'a str) -> Caller<'a> {
    Caller {
        plugin,
        kind: KindCode::Plane,
        name,
        instance: 7,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now(),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

async fn records() -> StoreRecords {
    StoreRecords::with_clock(crate::real_store::core().await, clock)
}

async fn tickets() -> SealedTickets<StoreRecords> {
    SealedTickets::new(records().await, &[7u8; 32], clock).expect("a 32-byte key")
}

fn mint<'a>(audience: &'a str, once: bool, record: &'a [u8]) -> TicketMint<'a> {
    TicketMint {
        subject: "alice",
        scope: "read",
        audience,
        ttl_s: 60,
        once,
        prefix: "ek_",
        record,
    }
}

// ---- ENTITLE ----

struct Counting(Arc<AtomicUsize>);
impl GrantResolver for Counting {
    fn grants(&self, _identity: &[u8], sink: &mut dyn FnMut(&str)) {
        self.0.fetch_add(1, Ordering::SeqCst);
        sink("chat");
        sink("embed");
    }
}

#[test]
fn entitle_resolves_once_per_identity_and_checks_by_lookup() {
    let calls = Arc::new(AtomicUsize::new(0));
    let grants = RequestGrants::new(Counting(Arc::clone(&calls)));
    let who = caller("plane-x", "p");
    assert!(grants.check(&who, b"id-1", "chat"));
    assert!(grants.check(&who, b"id-1", "embed"));
    assert!(!grants.check(&who, b"id-1", "admin"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(grants.check(&who, b"id-2", "chat"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// ---- REPLAY ----

#[tokio::test]
async fn replay_claim_is_first_sighting_only_per_namespace() {
    let guard = StoreReplay::new(records().await);
    let a = caller("plane-x", "a");
    let b = caller("plane-x", "b");
    assert_eq!(guard.claim(&a, b"k", 0).await, Ok(true));
    assert_eq!(guard.claim(&a, b"k", 10).await, Ok(false));
    assert_eq!(guard.claim(&b, b"k", 10).await, Ok(true));
}

#[tokio::test]
async fn replay_namespace_is_not_the_plugins_own_records() {
    let store = crate::real_store::core().await;
    let records = StoreRecords::with_clock(Arc::clone(&store), clock);
    let who = caller("plane-x", "a");
    let own = crate::plugin_records::Scope::default();
    let guard = StoreReplay::new(StoreRecords::with_clock(store, clock));
    assert_eq!(guard.claim(&who, b"k", 10).await, Ok(true));
    let mut seen = false;
    let found = records.get(&who, own, b"k", &mut |_| seen = true).await;
    assert_eq!(found, Ok(false));
    assert!(!seen);
}

// ---- TICKETS ----

#[tokio::test]
async fn tickets_are_classified_by_marker_without_opening() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let (cred, expires) = t.mint(&who, mint("aud", false, b"")).await.unwrap();
    assert_eq!(expires, NOW + 60);
    assert!(cred.starts_with("ek_bbt1."));
    assert!(t.is_ticket(&cred));
    assert!(t.is_ticket("bbt1.x"));
    assert!(!t.is_ticket("sk-live-123"));
    assert!(!t.is_ticket("a-prefix-that-is-far-too-long-bbt1.x"));
    assert!(!t.is_ticket("bad prefix!bbt1.x"));
}

#[tokio::test]
async fn mint_refuses_bad_prefix_zero_ttl_and_oversize_record() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let mut m = mint("aud", false, b"");
    m.prefix = "bad prefix";
    assert_eq!(t.mint(&who, m).await.unwrap_err(), RecordsDenied::Invalid);
    let mut m = mint("aud", false, b"");
    m.ttl_s = 0;
    assert_eq!(t.mint(&who, m).await.unwrap_err(), RecordsDenied::Invalid);
    let big = vec![0u8; 65_537];
    assert_eq!(
        t.mint(&who, mint("aud", false, &big)).await.unwrap_err(),
        RecordsDenied::TooLarge
    );
}

#[tokio::test]
async fn admit_checks_plugin_name_audience_expiry_and_seal() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let (cred, _) = t.mint(&who, mint("aud", false, b"")).await.unwrap();
    assert!(t.admit(&who, "aud", &cred, NOW + 1).await.is_ok());
    // Stateless ticket: admitted again.
    assert!(t.admit(&who, "aud", &cred, NOW + 2).await.is_ok());
    let denied = |r: Result<TicketAdmitted, TicketDenied>| r.err();
    assert_eq!(
        denied(t.admit(&who, "other", &cred, NOW + 1).await),
        Some(TicketDenied::Invalid)
    );
    assert_eq!(
        denied(
            t.admit(&caller("plane-x", "q"), "aud", &cred, NOW + 1)
                .await
        ),
        Some(TicketDenied::Invalid)
    );
    assert_eq!(
        denied(
            t.admit(&caller("plane-y", "p"), "aud", &cred, NOW + 1)
                .await
        ),
        Some(TicketDenied::Invalid)
    );
    assert_eq!(
        denied(t.admit(&who, "aud", &cred, NOW + 60).await),
        Some(TicketDenied::Expired)
    );
    let mut tampered = cred.to_string();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        denied(t.admit(&who, "aud", &tampered, NOW + 1).await),
        Some(TicketDenied::Invalid)
    );
    assert_eq!(
        denied(t.admit(&who, "aud", "bbt1.not-a-seal", NOW + 1).await),
        Some(TicketDenied::Invalid)
    );
}

#[tokio::test]
async fn a_ticket_under_another_host_key_does_not_open() {
    let a = tickets().await;
    let b = SealedTickets::new(records().await, &[8u8; 32], clock).unwrap();
    let who = caller("plane-x", "p");
    let (cred, _) = a.mint(&who, mint("aud", false, b"")).await.unwrap();
    assert_eq!(
        b.admit(&who, "aud", &cred, NOW + 1).await.err(),
        Some(TicketDenied::Invalid)
    );
}

#[tokio::test]
async fn a_once_ticket_admits_exactly_one_request() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let (cred, _) = t.mint(&who, mint("aud", true, b"")).await.unwrap();
    assert!(t.admit(&who, "aud", &cred, NOW + 1).await.is_ok());
    assert_eq!(
        t.admit(&who, "aud", &cred, NOW + 2).await.err(),
        Some(TicketDenied::Replayed)
    );
}

#[tokio::test]
async fn a_ticket_record_is_read_not_taken_unless_once() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let (cred, _) = t.mint(&who, mint("aud", false, b"payload")).await.unwrap();
    for _ in 0..2 {
        let got = t.admit(&who, "aud", &cred, NOW + 1).await.unwrap();
        assert_eq!(
            got.record.as_ref().map(SecureVec::as_slice),
            Some(&b"payload"[..])
        );
    }
    let (once, _) = t.mint(&who, mint("aud", true, b"secret")).await.unwrap();
    let got = t.admit(&who, "aud", &once, NOW + 1).await.unwrap();
    assert_eq!(
        got.record.as_ref().map(SecureVec::as_slice),
        Some(&b"secret"[..])
    );
    assert_eq!(
        t.admit(&who, "aud", &once, NOW + 1).await.err(),
        Some(TicketDenied::Replayed)
    );
}

// ---- published bounds (F3-SOURCES signoff bindings) ----

#[tokio::test]
async fn mint_admits_a_prefix_of_sixteen_bytes_and_refuses_seventeen() {
    let t = tickets().await;
    let who = caller("plane-x", "p");
    let mut m = mint("aud", false, b"");
    m.prefix = "abcdefghijklmnop";
    assert_eq!(m.prefix.len(), 16);
    let (credential, _) = t
        .mint(&who, m)
        .await
        .expect("a prefix of 16 bytes is admitted");
    assert!(credential.starts_with("abcdefghijklmnop"));
    assert!(t.is_ticket(&credential), "a 16-byte prefix is read back");

    let mut m = mint("aud", false, b"");
    m.prefix = "abcdefghijklmnopq";
    assert_eq!(m.prefix.len(), 17);
    assert_eq!(t.mint(&who, m).await.unwrap_err(), RecordsDenied::Invalid);
    assert!(
        !t.is_ticket("abcdefghijklmnopqbbt1.x"),
        "a 17-byte prefix is not read back"
    );
}

/// KEYS_STALE refresh: a round starts at most once per interval, and an interval below 5 s is raised to 5 s.
mod refresh_interval {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use busbar_plugin_sdk::fail::CallError;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_ports::auth::{
        AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn,
        Verify,
    };
    use busbar_ports::{CallCx, PortError};

    use crate::plane_grants::KeyRefresh;

    /// An auth port that counts its `refresh` rounds.
    struct Counting {
        refreshes: AtomicUsize,
    }

    fn not_declared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
        Box::pin(async { Err(PortError::Call(CallError::NotDeclared)) })
    }

    impl AuthPort for Counting {
        fn facts(&self) -> u64 {
            0
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &[]
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
            Verify::Done(Err(PortError::Call(CallError::NotDeclared)))
        }
        fn login<'a>(
            &'a self,
            _: CallCx,
            _: LoginIn<'a>,
        ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
            not_declared()
        }
        fn outbound<'a>(
            &'a self,
            _: CallCx,
            _: &'a UpstreamIn<'a>,
        ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
            not_declared()
        }
        fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(None) })
        }
        fn serve<'a>(
            &'a self,
            _: CallCx,
            _: &'a ServeIn<'a>,
        ) -> BoxFut<'a, Result<ServeOut, PortError>> {
            not_declared()
        }
    }

    fn cx() -> CallCx {
        CallCx {
            deadline: std::time::Instant::now() + Duration::from_secs(60),
            request_id: 0,
            stack: Default::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_refresh_interval_is_raised_to_five_seconds_and_the_next_round_starts_at_exactly_five(
    ) {
        assert_eq!(
            crate::plane_grants::refresh::MIN_INTERVAL,
            Duration::from_secs(5)
        );
        let port = Counting {
            refreshes: AtomicUsize::new(0),
        };
        // One second asked; five kept.
        let keys = KeyRefresh::new(Duration::from_secs(1));
        keys.refresh(&port, cx())
            .expect("the first round runs")
            .await
            .unwrap();
        assert_eq!(port.refreshes.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert!(
            keys.refresh(&port, cx()).is_none(),
            "4,999 ms after the round began, the next is declined"
        );
        assert_eq!(port.refreshes.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_millis(1)).await;
        keys.refresh(&port, cx())
            .expect("5 s after the round began, the next runs")
            .await
            .unwrap();
        assert_eq!(port.refreshes.load(Ordering::SeqCst), 2);
    }
}
