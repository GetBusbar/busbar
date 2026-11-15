// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Metadata-document clients (held in memory, fetched once at a time, bounded), rows sealed under an earlier at-rest
//! key, and the sweep's runtime.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use busbar_engine::atrest::Sealer;
use busbar_engine::pipeline::Door as _;
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::scope::ScopeSet;
use oauth_as::store::Storage as _;

use super::cimd::{refusal, resolve, Documents, Found};
use super::made_in_time;
use super::shared::{Kept, Ring};
use super::shared_tests::{
    bare_request, field, fixture, held_token, issuer_over, parts, request_with, runtime,
};
use super::throttle::{Registrations, Source};

const DOCUMENT: &str = "https://client.example/meta.json";

fn document_client() -> Arc<Client> {
    Arc::new(Client {
        client_id: ClientId::new(DOCUMENT),
        auth: ClientAuth::Public,
        grant_types: Vec::new(),
        redirect_uris: vec!["https://client.example/cb".to_owned()],
        allowed_scopes: ScopeSet::empty(),
        default_scopes: ScopeSet::empty(),
        name: None,
        registration: None,
    })
}

#[test]
fn a_client_named_by_its_document_is_known_and_never_stored() {
    let (issuer, held) = issuer_over("unit-document-memory", false);
    let store = issuer.server.store();
    store.documents.hold(DOCUMENT, document_client());
    runtime().block_on(async {
        let known = store.get_client(&ClientId::new(DOCUMENT)).await;
        assert_eq!(known.expect("read").as_deref(), Some(&*document_client()));
        assert_eq!(issuer.find_client(DOCUMENT, None).await, Found::Known);
    });
    assert!(fixture::rows_snapshot(&held).is_empty());
}

#[test]
fn requests_for_one_document_share_one_fetch() {
    let documents = Arc::new(Documents::default());
    let fetches = Arc::new(AtomicUsize::new(0));
    let ask = || {
        let (documents, fetches) = (Arc::clone(&documents), Arc::clone(&fetches));
        async move {
            let fetch = async {
                fetches.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                Found::Unknown
            };
            documents.once(DOCUMENT, fetch).await
        }
    };
    runtime().block_on(async {
        let asked = [
            tokio::spawn(ask()),
            tokio::spawn(ask()),
            tokio::spawn(ask()),
        ];
        for answer in asked {
            assert_eq!(answer.await.expect("answered"), Found::Unknown);
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        // A failure is shared by those who waited for it and asked again by the next.
        assert_eq!(ask().await, Found::Unknown);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn a_reached_limit_is_busy_and_never_an_unknown_client() {
    let documents = Documents::default();
    let ceiling = ScopeSet::empty();
    let egress = (parts::transport(), Arc::default());
    runtime().block_on(async {
        let slots = [
            documents.fly("client.example"),
            documents.fly("client.example"),
        ];
        let full = resolve(
            &documents,
            Some(&egress),
            &ceiling,
            DOCUMENT,
            || true,
            false,
        );
        assert_eq!(full.await, Found::Busy);
        drop(slots);
        let over = resolve(
            &documents,
            Some(&egress),
            &ceiling,
            DOCUMENT,
            || false,
            false,
        );
        assert_eq!(over.await, Found::Busy);
        let closed = resolve(&documents, None, &ceiling, DOCUMENT, || true, false);
        assert_eq!(closed.await, Found::Unknown);
    });
}

#[test]
fn a_busy_document_is_answered_503_with_when_to_retry() {
    let (mut issuer, _held) = issuer_over("unit-document-busy", false);
    issuer.egress = Some((parts::transport(), Arc::default()));
    let documents = &issuer.server.store().documents;
    let _slots = [
        documents.fly("client.example"),
        documents.fly("client.example"),
    ];
    runtime().block_on(async {
        let body = format!("grant_type=refresh_token&client_id={DOCUMENT}");
        let form = [("content-type", "application/x-www-form-urlencoded")];
        let request = request_with(&form, body.into_bytes());
        let answer = issuer.answer("POST", "/token", &request);
        let busy = answer.expect("the token path").await;
        assert_eq!(busy.status, 503, "{}", busy.body);
        assert!(busy.body.contains("temporarily_unavailable"));
        assert!(field(&busy, "retry-after").is_some());
        let target = format!("/authorize?client_id={DOCUMENT}");
        let page = issuer.authorize("GET", &target, &bare_request()).await;
        assert_eq!(page.status, 503, "{}", page.body);
    });
}

#[test]
fn new_documents_are_counted_against_their_source_as_registrations_are() {
    let registrations = Registrations::default();
    let source = |last: u8| Source::of(Some(IpAddr::from([203, 0, 113, last])), false);
    let admitted = (0..20).filter(|_| registrations.charge(source(1))).count();
    assert_eq!(admitted, 10);
    assert!(registrations.charge(source(2)));
}

#[test]
fn a_document_writes_no_control_character_to_the_console() {
    let line = refusal("client_id `\u{1b}[2J\u{202e}x`\nERROR busbar: forged");
    assert!(!line.chars().any(char::is_control), "{line}");
    assert!(!line.contains('\u{202e}'), "{line}");
    assert!(line.contains("ERROR busbar: forged"));
}

#[test]
fn a_row_sealed_under_an_earlier_key_is_read_and_sealed_again() {
    let (store, _held) = fixture::store("unit-reseal");
    let sealer = |byte: u8| Sealer::of_material(&[byte; 32]).expect("sealer");
    let open = |ring: Ring| Kept::sealed(Arc::clone(&store), ring).expect("kept");
    runtime().block_on(async {
        let before = open(sealer(1).into());
        let written = before.put_token(held_token("at-1", None)).await;
        assert!(written.expect("put").is_applied());

        let rotated = open(Ring::new(sealer(2), vec![sealer(1)]));
        let read = rotated.get_token("at-1").await.expect("read");
        assert!(read.is_some());
        let current = open(sealer(2).into());
        assert!(current.get_token("at-1").await.is_err(), "not yet");
        let now = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT);
        rotated.sweep_expired(now).await.expect("swept");
        let read = current.get_token("at-1").await.expect("read");
        assert!(read.is_some());
        assert!(before.get_token("at-1").await.is_err());
    });
}

#[test]
fn the_sweep_asks_again_for_a_runtime_until_it_has_one_or_is_not_needed() {
    let refused = || std::io::Error::other("no file descriptor");
    let mut failures = 3;
    let made = made_in_time(
        || {
            if failures == 0 {
                return Ok(7);
            }
            failures -= 1;
            Err(refused())
        },
        || true,
    );
    assert_eq!(made, Some(7));
    let mut ticks = 0;
    let stopped: Option<u8> = made_in_time(
        || Err(refused()),
        || {
            ticks += 1;
            ticks < 3
        },
    );
    assert_eq!(stopped, None);
    assert_eq!(ticks, 3);
}
