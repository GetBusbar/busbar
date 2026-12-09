// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use oauth_as::client::{ClientAuth, ClientId};
use oauth_as::scope::ScopeSet;
use oauth_as::store::Storage as _;

use super::{
    document_need, is_cimd_client_id, materialize, site_of, CimdFetch, CimdStore, DOCUMENT_NEED,
    FETCH_TIMEOUT, MAX_DOCUMENT_BYTES,
};

const URL: &str = "https://client.example/oauth-client";

fn ceiling() -> ScopeSet {
    ScopeSet::from_tokens(["read"]).expect("scope")
}

fn document() -> serde_json::Value {
    serde_json::json!({
        "client_id": URL,
        "redirect_uris": ["http://127.0.0.1:9999/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "a client",
        "scope": "read",
    })
}

fn materialized(doc: &serde_json::Value) -> Result<oauth_as::client::Client, String> {
    materialize(
        URL,
        &serde_json::to_vec(doc).expect("serialises"),
        &ceiling(),
    )
}

#[test]
fn a_well_formed_document_materialises_a_public_client_under_the_ceiling() {
    let client = materialized(&document()).expect("a well-formed document materialises");
    assert_eq!(client.client_id.as_str(), URL);
    assert!(matches!(client.auth, ClientAuth::Public));
    assert_eq!(client.allowed_scopes, ceiling());
    assert_eq!(
        client.redirect_uris,
        vec!["http://127.0.0.1:9999/cb".to_string()]
    );
    assert!(
        client.registration.is_none(),
        "a document client is not a stored dynamic registration; there is nothing to manage"
    );
}

#[test]
fn a_document_claiming_a_different_client_id_is_refused() {
    let mut doc = document();
    doc["client_id"] = serde_json::json!("https://other.example/victim");
    materialized(&doc).expect_err("a document may only describe the URL it lives at");

    let mut doc = document();
    doc.as_object_mut().expect("object").remove("client_id");
    materialized(&doc).expect_err("a document with no client_id describes nobody");
}

#[test]
fn a_document_asking_past_the_default_grant_is_refused() {
    let mut doc = document();
    doc["scope"] = serde_json::json!("read write admin");
    materialized(&doc).expect_err("a self-identified client cannot widen its own grant");
}

#[test]
fn a_document_asking_for_a_secret_bearing_auth_method_is_refused() {
    let mut doc = document();
    doc["token_endpoint_auth_method"] = serde_json::json!("client_secret_basic");
    materialized(&doc).expect_err("a metadata-document client cannot hold a secret");
}

#[test]
fn a_document_asking_for_client_credentials_is_refused() {
    let mut doc = document();
    doc["grant_types"] = serde_json::json!(["authorization_code", "client_credentials"]);
    materialized(&doc).expect_err("a self-identified client cannot mint unconsented tokens");
}

#[test]
fn a_document_impersonating_the_deployment_is_refused() {
    let mut doc = document();
    doc["client_name"] = serde_json::json!("Busbar Gateway");
    materialized(&doc).expect_err("a client naming itself after the deployment is phishing");
}

#[test]
fn a_document_without_usable_redirect_uris_is_refused() {
    let mut doc = document();
    doc.as_object_mut().expect("object").remove("redirect_uris");
    materialized(&doc).expect_err("no redirect_uris means nowhere a code may be sent");

    let mut doc = document();
    doc["redirect_uris"] = serde_json::json!([]);
    materialized(&doc).expect_err("an empty redirect_uris list is the same absence");

    let mut doc = document();
    doc["redirect_uris"] = serde_json::json!(["http://127.0.0.1:9999/cb#frag"]);
    materialized(&doc).expect_err("RFC 6749 §3.1.2: a redirection endpoint carries no fragment");
}

#[test]
fn redirects_require_network_security_or_a_private_reverse_domain_scheme() {
    for uri in [
        "https://client.example/cb",
        "http://127.0.0.1:9999/cb",
        "http://[::1]:9999/cb",
        "com.example.app:/oauth/cb",
    ] {
        let mut doc = document();
        doc["redirect_uris"] = serde_json::json!([uri]);
        materialized(&doc).unwrap_or_else(|e| panic!("{uri}: {e}"));
    }
    for uri in [
        "javascript:alert(1)",
        "data:text/html,hello",
        "vbscript:msgbox(1)",
        "file:///private/cb",
        "about:blank",
        "blob:https://client.example/id",
        "http://client.example/cb",
        "http://127.0.0.1.evil.example/cb",
        "custom:/cb",
        "com..example:/cb",
    ] {
        let mut doc = document();
        doc["redirect_uris"] = serde_json::json!([uri]);
        materialized(&doc).expect_err(uri);
    }
}

#[test]
fn a_redirect_uri_with_a_backslash_or_a_userinfo_is_refused() {
    for uri in [
        "https://evil.example\\@trusted.example/cb",
        "https://trusted.example@evil.example/cb",
        "https://u:p@trusted.example/cb",
    ] {
        let mut doc = document();
        doc["redirect_uris"] = serde_json::json!([uri]);
        materialized(&doc).expect_err(uri);
    }
    let mut doc = document();
    doc["redirect_uris"] = serde_json::json!(["http://127.0.0.1:9999/cb/@me"]);
    materialized(&doc).expect("a `@` in the path is not a userinfo");
}

#[test]
fn only_a_fragment_free_https_url_names_a_document() {
    assert!(is_cimd_client_id(URL));
    assert!(!is_cimd_client_id("flow-test-client"), "an opaque id");
    assert!(
        !is_cimd_client_id("http://client.example/oauth-client"),
        "plaintext cannot bind a document to its owner"
    );
    assert!(!is_cimd_client_id("https://client.example/doc#frag"));
    assert!(!is_cimd_client_id("https://"), "no host");
}

#[test]
fn an_identifier_the_draft_forbids_names_no_document() {
    for id in [
        "https://client.example",
        "https://client.example?x=1",
        "https://client.example/a/../b",
        "https://client.example/./b",
        "https://client.example/doc?v=1",
        "https://good.example\\.evil.com/doc",
        "https://127.0.0.1%2e/doc",
        "https://2130706433/doc",
        "https://0x7f000001/doc",
        "https://client.example/doc with space",
    ] {
        assert!(!is_cimd_client_id(id), "{id} names no metadata document");
    }
    let long = format!("https://client.example/{}", "a".repeat(2048));
    assert!(
        !is_cimd_client_id(&long),
        "an identifier over the URL bound"
    );
    assert!(
        is_cimd_client_id("https://client.example/"),
        "the path `/` is a path"
    );
    assert!(is_cimd_client_id("https://client.example:8443/v1.2/doc"));
}

#[test]
fn a_document_the_draft_forbids_is_refused() {
    for (member, value) in [
        ("client_secret", serde_json::json!("s3cret")),
        ("client_secret_expires_at", serde_json::json!(0)),
        ("jwks", serde_json::json!({"keys": []})),
        ("jwks_uri", serde_json::json!("https://client.example/jwks")),
    ] {
        let mut doc = document();
        doc[member] = value;
        materialized(&doc).expect_err(member);
    }
    for uri in ["/cb", "cb", "127.0.0.1:9999/cb", "//client.example/cb"] {
        let mut doc = document();
        doc["redirect_uris"] = serde_json::json!([uri]);
        materialized(&doc).expect_err(uri);
    }
    let mut doc = document();
    doc["redirect_uris"] = serde_json::json!((0..17)
        .map(|i| format!("http://127.0.0.1:9999/cb{i}"))
        .collect::<Vec<_>>());
    materialized(&doc).expect_err("more redirect_uris than a registration may hold");
}

struct Recording {
    called: AtomicBool,
    answer: Result<Vec<u8>, String>,
}

impl Recording {
    fn refusing() -> Arc<Self> {
        Arc::new(Self {
            called: AtomicBool::new(false),
            answer: Err("refused".to_string()),
        })
    }
}

impl CimdFetch for Recording {
    fn fetch<'a>(
        &'a self,
        _url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        self.called.store(true, Ordering::SeqCst);
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

#[tokio::test]
async fn the_store_wins_and_every_cimd_failure_reads_as_an_unknown_client() {
    let fetch = Recording::refusing();
    let handle: Arc<Recording> = Arc::clone(&fetch);
    let store = CimdStore::new(ceiling(), handle, Vec::new()).await;

    let missed = store
        .get_client(&ClientId::new("flow-test-client"))
        .await
        .expect("a miss is not an error");
    assert!(missed.is_none());
    assert!(
        !fetch.called.load(Ordering::SeqCst),
        "an opaque id is not a document URL and must never reach the fetch"
    );

    let stored = materialized(&document()).expect("valid");
    store.put_client(stored).await.expect("put");
    let found = store
        .get_client(&ClientId::new(URL))
        .await
        .expect("a hit is not an error")
        .expect("the stored client is found");
    assert_eq!(found.client_id.as_str(), URL);
    assert!(
        !fetch.called.load(Ordering::SeqCst),
        "a stored client answers without a fetch"
    );

    let unknown = store
        .get_client(&ClientId::new("https://elsewhere.example/client"))
        .await
        .expect("a refused fetch is not a storage error");
    assert!(unknown.is_none());
    assert!(fetch.called.load(Ordering::SeqCst));
}

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_OPEN_WEB};
use busbar_contract::conn::{DeclaredConns as _, InstanceId};
use busbar_core_connector::Connector;

const OWNER: InstanceId = InstanceId(0);

/// Long enough for a dial already under way to reach the counting listener.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(200);

/// A loopback far end that counts every connection it accepts: its port and the count.
fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = l.local_addr().expect("its address").port();
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            if s.is_ok() {
                counting.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (port, seen)
}

#[test]
fn the_document_need_is_outbound_https_in_the_open_web_class() {
    let need = document_need();
    assert_eq!(need.direction, DIRECTION_OUTBOUND);
    assert_eq!(need.transport, "https");
    assert_eq!(
        need.egress_class, EGRESS_OPEN_WEB,
        "a CIMD `client_id` is a stranger's URL: its dial is judged as request data, public HTTPS \
         only"
    );
    assert!(
        need.target_from.is_empty(),
        "a configured target is judged as operator infrastructure, where private addresses pass"
    );
    assert!(need.auth.is_empty() && need.trust_from.is_empty());
    assert_eq!(MAX_DOCUMENT_BYTES, 5 * 1024);
    assert_eq!(FETCH_TIMEOUT, std::time::Duration::from_secs(10));
}

/// THE FETCH FAILS CLOSED ON THE REAL CONNECTOR: the document need is declared on the table's
/// connector under its owner, a connector no https transport was handed over to opens nothing (the
/// fetch fails in the connector's words and nothing is dialled), and with no table installed there
/// is no fetch at all. The exchange with a far end (the request on the wire, the destination
/// guard's refusals, redirects, failures, the document ceiling and a far end that never answers) is
/// proved over the default distribution's linked http image (`dist/default/tests/cimd_fetch.rs`).
#[tokio::test]
async fn no_carried_need_and_no_table_both_fail_closed() {
    let table = crate::Table {
        owner: OWNER,
        connector: Arc::new(Connector::new()),
    };
    let (port, seen) = counting_listener();
    let url = format!("https://127.0.0.1:{port}/oauth-client");
    let why = super::fetch_document(&table, &url)
        .await
        .expect_err("no transport carries the document need");
    assert!(
        why.starts_with(&format!("fetching `{url}` failed: ")),
        "the connector's refusal is the fetch's: {why}"
    );
    assert_eq!(
        table.connector.declared(OWNER, DOCUMENT_NEED),
        Some(Ok(())),
        "the document need is declared on the table's connector under its owner"
    );
    // Yield the runtime for the settle, so a dial the fetch had left running could reach the far end.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(seen.load(Ordering::SeqCst), 0, "nothing was dialled");

    let why = super::unconnected()
        .fetch(URL)
        .await
        .expect_err("no table, no fetch");
    assert!(why.contains("no connection table"), "{why}");
}

struct Counting {
    fetches: std::sync::atomic::AtomicUsize,
    held: bool,
}

impl CimdFetch for Counting {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let mut doc = document();
        doc["client_id"] = serde_json::json!(url);
        let body = serde_json::to_vec(&doc).expect("serialises");
        let held = self.held;
        Box::pin(async move {
            if held {
                std::future::pending::<()>().await;
            }
            Ok(body)
        })
    }
}

#[tokio::test]
async fn a_validated_document_is_fetched_once_for_the_requests_naming_it() {
    let fetch = Arc::new(Counting {
        fetches: std::sync::atomic::AtomicUsize::new(0),
        held: false,
    });
    let handle: Arc<Counting> = Arc::clone(&fetch);
    let store = CimdStore::new(ceiling(), handle, Vec::new()).await;
    for _ in 0..2 {
        let found = store
            .get_client(&ClientId::new(URL))
            .await
            .expect("not an error");
        assert!(found.is_some(), "the document's client");
    }
    assert_eq!(
        fetch.fetches.load(Ordering::SeqCst),
        1,
        "one fetch for both requests"
    );
}

#[tokio::test]
async fn document_fetches_in_flight_are_bounded() {
    const IN_FLIGHT: usize = 16;
    let fetch = Arc::new(Counting {
        fetches: std::sync::atomic::AtomicUsize::new(0),
        held: true,
    });
    let handle: Arc<Counting> = Arc::clone(&fetch);
    let store = Arc::new(CimdStore::new(ceiling(), handle, Vec::new()).await);
    for i in 0..IN_FLIGHT {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = store
                .get_client(&ClientId::new(format!("https://client{i}.example/doc")))
                .await;
        });
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while fetch.fetches.load(Ordering::SeqCst) < IN_FLIGHT {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first fetches start");
    let past = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        store.get_client(&ClientId::new("https://one-more.example/doc")),
    )
    .await
    .expect("past the bound the answer is at once");
    assert!(matches!(past, Ok(None)), "an unknown client past the bound");
    assert_eq!(
        fetch.fetches.load(Ordering::SeqCst),
        IN_FLIGHT,
        "no fetch past the bound"
    );
}

struct OneSlowSite {
    fetches: std::sync::atomic::AtomicUsize,
}

impl CimdFetch for OneSlowSite {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let mut doc = document();
        doc["client_id"] = serde_json::json!(url);
        let body = serde_json::to_vec(&doc).expect("serialises");
        let slow = url.contains(".slow.example/");
        Box::pin(async move {
            if slow {
                std::future::pending::<()>().await;
            }
            Ok(body)
        })
    }
}

#[tokio::test]
async fn one_slow_site_cannot_hold_every_document_fetch() {
    let fetch = Arc::new(OneSlowSite {
        fetches: std::sync::atomic::AtomicUsize::new(0),
    });
    let handle: Arc<OneSlowSite> = Arc::clone(&fetch);
    let store = Arc::new(CimdStore::new(ceiling(), handle, Vec::new()).await);
    for i in 0..16 {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = store
                .get_client(&ClientId::new(format!("https://h{i}.slow.example/doc")))
                .await;
        });
    }

    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    let found = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.get_client(&ClientId::new(URL)),
    )
    .await
    .expect("answered");
    assert!(
        matches!(found, Ok(Some(_))),
        "a client on another site read as unknown while one slow site's fetches were held \
         ({} fetches started)",
        fetch.fetches.load(Ordering::SeqCst)
    );
}

#[test]
fn a_site_is_what_one_owner_holds() {
    let site = |host: &str| site_of(&format!("https://{host}/doc"));
    assert_eq!(
        site("[2001:db8:1:2::1]"),
        site("[2001:db8:1:2:ffff:ffff:ffff:ffff]"),
        "two addresses of one /64 are two sites"
    );
    assert_ne!(
        site("[2001:db8:1:2::1]"),
        site("[2001:db8:1:3::1]"),
        "two /64s are one site"
    );
    for (a, b) in [("alice.gitlab.io", "bob.gitlab.io"), ("a.co.uk", "b.co.uk")] {
        assert_ne!(site(a), site(b), "`{a}` and `{b}` share one site");
    }
    assert_eq!(site("alice.gitlab.io"), "alice.gitlab.io");
    assert_eq!(site("A.B.Attacker.Example"), site("c.attacker.example"));
    assert_eq!(site("deep.a.co.uk"), "a.co.uk");
    assert_eq!(
        site("gitlab.io"),
        "gitlab.io",
        "a public suffix is its own site"
    );
    assert_eq!(site("192.0.2.7"), "192.0.2.7");
    assert_ne!(site("192.0.2.7"), site("192.0.2.8"));
}

struct OneSlowBlock {
    fetches: std::sync::atomic::AtomicUsize,
}

impl CimdFetch for OneSlowBlock {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let mut doc = document();
        doc["client_id"] = serde_json::json!(url);
        let body = serde_json::to_vec(&doc).expect("serialises");
        let slow = url.starts_with("https://[2001:db8:1:2:");
        Box::pin(async move {
            if slow {
                std::future::pending::<()>().await;
            }
            Ok(body)
        })
    }
}

#[tokio::test]
async fn one_slow_ipv6_block_cannot_hold_every_document_fetch() {
    let fetch = Arc::new(OneSlowBlock {
        fetches: std::sync::atomic::AtomicUsize::new(0),
    });
    let handle: Arc<OneSlowBlock> = Arc::clone(&fetch);
    let store = Arc::new(CimdStore::new(ceiling(), handle, Vec::new()).await);
    for i in 1..=16 {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = store
                .get_client(&ClientId::new(format!("https://[2001:db8:1:2::{i:x}]/doc")))
                .await;
        });
    }
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    let found = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.get_client(&ClientId::new(URL)),
    )
    .await
    .expect("answered");
    assert!(
        matches!(found, Ok(Some(_))),
        "a client on another site read as unknown while one /64's fetches were held ({} fetches \
         started)",
        fetch.fetches.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn an_abandoned_fetch_leaves_no_flight_behind() {
    let fetch = Arc::new(Counting {
        fetches: std::sync::atomic::AtomicUsize::new(0),
        held: true,
    });
    let handle: Arc<Counting> = Arc::clone(&fetch);
    let store = CimdStore::new(ceiling(), handle, Vec::new()).await;
    for i in 0..3 {
        let abandoned = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            store.get_client(&ClientId::new(format!("https://gone{i}.example/doc"))),
        )
        .await;
        assert!(abandoned.is_err(), "the held fetch never answers");
    }
    assert_eq!(
        fetch.fetches.load(Ordering::SeqCst),
        3,
        "each request fetched"
    );
    let left = store
        .documents
        .flights
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(left, 0, "{left} abandoned flights are still held");
}

struct AddressesNeverAnswer {
    fetches: std::sync::atomic::AtomicUsize,
}

impl CimdFetch for AddressesNeverAnswer {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let mut doc = document();
        doc["client_id"] = serde_json::json!(url);
        let body = serde_json::to_vec(&doc).expect("serialises");
        let host = busbar_contract::net::parse_url(url)
            .map(|p| p.host)
            .unwrap_or_default();
        let literal = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok();
        Box::pin(async move {
            if literal {
                std::future::pending::<()>().await;
            }
            Ok(body)
        })
    }
}

#[tokio::test]
async fn documents_at_addresses_cannot_hold_every_document_fetch() {
    let fetch = Arc::new(AddressesNeverAnswer {
        fetches: std::sync::atomic::AtomicUsize::new(0),
    });
    let handle: Arc<AddressesNeverAnswer> = Arc::clone(&fetch);
    let store = Arc::new(CimdStore::new(ceiling(), handle, Vec::new()).await);
    let mut hosts: Vec<String> = (1..=4).map(|i| format!("198.51.100.{i}")).collect();
    hosts.extend((1..=4).map(|i| format!("[2001:db8:{i:x}::1]")));
    for host in &hosts {
        for doc in ["a", "b"] {
            let store = Arc::clone(&store);
            let url = format!("https://{host}/{doc}");
            tokio::spawn(async move {
                let _ = store.get_client(&ClientId::new(url)).await;
            });
        }
    }
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    let found = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.get_client(&ClientId::new(URL)),
    )
    .await
    .expect("answered");
    assert!(
        matches!(found, Ok(Some(_))),
        "a client at a name read as unknown while documents at addresses held the fetches ({} \
         fetches started)",
        fetch.fetches.load(Ordering::SeqCst)
    );
}

struct AnswersAll;

impl CimdFetch for AnswersAll {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        let mut doc = document();
        doc["client_id"] = serde_json::json!(url);
        let body = serde_json::to_vec(&doc).expect("serialises");
        Box::pin(async move { Ok(body) })
    }
}

#[tokio::test]
async fn a_document_at_an_address_is_still_fetched() {
    let store = CimdStore::new(ceiling(), Arc::new(AnswersAll), Vec::new()).await;
    for url in ["https://198.51.100.9/doc", "https://[2001:db8:9::1]/doc"] {
        let found = store
            .get_client(&ClientId::new(url))
            .await
            .expect("not an error");
        assert!(found.is_some(), "the document at `{url}` is known");
    }
}

/// A `client_id` of exactly 2048 bytes still names a document; one byte more names none.
#[test]
fn max_client_id_url_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_CLIENT_ID_URL_BYTES, 2048);
    let prefix = "https://client.example/";
    let at = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    assert_eq!(at.len(), 2048);
    assert!(
        is_cimd_client_id(&at),
        "a 2048-byte identifier is inside the bound"
    );
    let over = format!("{at}a");
    assert_eq!(over.len(), 2049);
    assert!(
        !is_cimd_client_id(&over),
        "a 2049-byte identifier is over the bound"
    );
}

/// One site holds at most 2 document fetches at once: the third is refused while the two are held,
/// another site still gets its own, and a share released is a share free again.
#[test]
fn max_fetches_per_site_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_FETCHES_PER_SITE, 2);
    let documents = super::Documents::default();
    let first = documents.site_share("https://a.attacker.example/doc");
    let second = documents.site_share("https://b.attacker.example/doc");
    assert!(first.is_some(), "the site's first fetch");
    assert!(second.is_some(), "the site's second fetch");
    assert!(
        documents
            .site_share("https://c.attacker.example/doc")
            .is_none(),
        "a third fetch of one site while two are held"
    );
    assert!(
        documents.site_share("https://other.example/doc").is_some(),
        "another site has its own two"
    );
    drop(first);
    assert!(
        documents
            .site_share("https://c.attacker.example/doc")
            .is_some(),
        "a released share is free again"
    );
    drop(second);
}

fn held_until(documents: &super::Documents, url: &str) -> std::time::Instant {
    documents
        .held
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(url)
        .expect("the document is held")
        .1
}

/// 1024 held documents are all kept; the 1025th lets the oldest go and the count stays 1024.
#[test]
fn max_cached_documents_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_CACHED_DOCUMENTS, 1024);
    let documents = super::Documents::default();
    let client = Arc::new(materialized(&document()).expect("valid"));
    let url = |i: usize| format!("https://client{i}.example/doc");
    for i in 0..1024 {
        documents.hold(&url(i), Some(&client));
    }
    for i in 0..1024 {
        assert!(
            documents.held(&url(i)).is_some(),
            "document {i} of 1024 is held"
        );
    }
    {
        // The first document, unambiguously the oldest.
        let mut held = documents.held.lock().unwrap_or_else(|p| p.into_inner());
        let entry = held.get_mut(&url(0)).expect("held");
        entry.1 = entry
            .1
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("an instant a second back");
    }
    documents.hold(&url(1024), Some(&client));
    let count = documents
        .held
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(count, 1024, "the 1025th document keeps the count at 1024");
    assert!(documents.held(&url(1024)).is_some(), "the newest is held");
    assert!(
        documents.held(&url(0)).is_none(),
        "the oldest was let go for it"
    );
    for i in 1..1024 {
        assert!(documents.held(&url(i)).is_some(), "document {i} is kept");
    }
}

/// A held document answers for 300 s from when it was held: 299 s on it is still served without a
/// fetch, at 300 s it is not.
#[test]
fn document_ttl_fires_at_its_published_value() {
    assert_eq!(super::DOCUMENT_TTL, std::time::Duration::from_secs(300));
    let ttl = std::time::Duration::from_secs(300);
    let documents = super::Documents::default();
    let client = Arc::new(materialized(&document()).expect("valid"));
    let before = std::time::Instant::now();
    documents.hold(URL, Some(&client));
    let after = std::time::Instant::now();
    let until = held_until(&documents, URL);
    assert!(
        until >= before + ttl && until <= after + ttl,
        "a document is held until 300 s after it was held"
    );
    // As if it had been held `secs` ago.
    let held_ago = |secs: u64| {
        let now = std::time::Instant::now();
        let mut held = documents.held.lock().unwrap_or_else(|p| p.into_inner());
        held.get_mut(URL).expect("held").1 = (now + ttl)
            .checked_sub(std::time::Duration::from_secs(secs))
            .expect("an instant in range");
    };
    held_ago(299);
    assert!(
        documents.held(URL).is_some(),
        "299 s after it was held the document still answers"
    );
    held_ago(300);
    assert!(
        documents.held(URL).is_none(),
        "300 s after it was held the document has lapsed"
    );
}

/// With every fetch permit held, a fetch waits for one for exactly 1 s: still waiting at 999 ms,
/// and at 1000 ms it gives up and the client is unknown, never fetched.
#[tokio::test(start_paused = true)]
async fn permit_wait_is_exactly_its_published_value() {
    assert_eq!(super::PERMIT_WAIT, std::time::Duration::from_secs(1));
    let fetch = Arc::new(Counting {
        fetches: std::sync::atomic::AtomicUsize::new(0),
        held: false,
    });
    let handle: Arc<Counting> = Arc::clone(&fetch);
    let store = CimdStore::new(ceiling(), handle, Vec::new()).await;
    let every = u32::try_from(super::MAX_CONCURRENT_FETCHES).expect("a small bound");
    let all = store
        .documents
        .permits
        .acquire_many(every)
        .await
        .expect("the permits are open");
    let waiting = store.fetch_document(URL);
    tokio::pin!(waiting);
    assert!(
        futures::poll!(&mut waiting).is_pending(),
        "the fetch waits for a permit"
    );
    tokio::time::advance(std::time::Duration::from_millis(999)).await;
    assert!(
        futures::poll!(&mut waiting).is_pending(),
        "999 ms in, the fetch still waits for a permit"
    );
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    match futures::poll!(&mut waiting) {
        std::task::Poll::Ready(found) => {
            assert!(found.is_none(), "at the wait's end the client is unknown")
        }
        std::task::Poll::Pending => panic!("at 1000 ms the fetch still waited for a permit"),
    }
    assert_eq!(
        fetch.fetches.load(Ordering::SeqCst),
        0,
        "nothing was fetched without a permit"
    );
    drop(all);
}

/// FETCH_TIMEOUT is 10 s: the document need and every open of a document state a 10000 ms timeout
/// to the connector (the fetch's own read deadline is the same 10 s).
#[test]
fn fetch_timeout_fires_at_its_published_value() {
    assert_eq!(FETCH_TIMEOUT, std::time::Duration::from_secs(10));
    assert_eq!(document_need().timeout_ms, 10_000);
}

/// LIM-MAX_CLIENT_ID_URL_BYTES: a `client_id` of exactly MAX_CLIENT_ID_URL_BYTES bytes still names a
/// document.
#[test]
fn lim_max_client_id_url_bytes_at_limit_accepted() {
    let prefix = "https://client.example/";
    let at = format!(
        "{prefix}{}",
        "a".repeat(super::MAX_CLIENT_ID_URL_BYTES - prefix.len())
    );
    assert_eq!(at.len(), super::MAX_CLIENT_ID_URL_BYTES);
    assert!(
        is_cimd_client_id(&at),
        "an identifier of exactly the bound is inside it"
    );
}

/// LIM-MAX_CLIENT_ID_URL_BYTES: one byte past MAX_CLIENT_ID_URL_BYTES names no document.
#[test]
fn lim_max_client_id_url_bytes_over_limit_refused() {
    let prefix = "https://client.example/";
    let over = format!(
        "{prefix}{}",
        "a".repeat(super::MAX_CLIENT_ID_URL_BYTES + 1 - prefix.len())
    );
    assert_eq!(over.len(), super::MAX_CLIENT_ID_URL_BYTES + 1);
    assert!(
        !is_cimd_client_id(&over),
        "an identifier one byte over the bound is refused"
    );
}

/// LIM-MAX_FETCHES_PER_SITE: one site gets MAX_FETCHES_PER_SITE concurrent document fetches.
#[test]
fn lim_max_fetches_per_site_at_limit_accepted() {
    let documents = super::Documents::default();
    let mut shares = Vec::new();
    for i in 0..super::MAX_FETCHES_PER_SITE {
        let share = documents.site_share(&format!("https://h{i}.attacker.example/doc"));
        assert!(share.is_some(), "fetch {i} of the site is within the bound");
        shares.push(share);
    }
    drop(shares);
}

/// LIM-MAX_FETCHES_PER_SITE: with MAX_FETCHES_PER_SITE fetches of one site held, one more is refused.
#[test]
fn lim_max_fetches_per_site_over_limit_refused() {
    let documents = super::Documents::default();
    let mut shares = Vec::new();
    for i in 0..super::MAX_FETCHES_PER_SITE {
        let share = documents.site_share(&format!("https://h{i}.attacker.example/doc"));
        assert!(share.is_some(), "fetch {i} of the site is within the bound");
        shares.push(share);
    }
    assert!(
        documents
            .site_share("https://over.attacker.example/doc")
            .is_none(),
        "one fetch past the bound is refused while the others are held"
    );
    drop(shares);
}

/// LIM-MAX_CACHED_DOCUMENTS: MAX_CACHED_DOCUMENTS held documents are all kept.
#[test]
fn lim_max_cached_documents_at_limit_accepted() {
    let documents = super::Documents::default();
    let client = Arc::new(materialized(&document()).expect("valid"));
    let url = |i: usize| format!("https://client{i}.example/doc");
    for i in 0..super::MAX_CACHED_DOCUMENTS {
        documents.hold(&url(i), Some(&client));
    }
    let count = documents
        .held
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(count, super::MAX_CACHED_DOCUMENTS, "every document is held");
    for i in 0..super::MAX_CACHED_DOCUMENTS {
        assert!(documents.held(&url(i)).is_some(), "document {i} is held");
    }
}

/// LIM-MAX_CACHED_DOCUMENTS: holding one more than MAX_CACHED_DOCUMENTS lets the oldest go, so the
/// count never exceeds the bound.
#[test]
fn lim_max_cached_documents_over_limit_refused() {
    let documents = super::Documents::default();
    let client = Arc::new(materialized(&document()).expect("valid"));
    let url = |i: usize| format!("https://client{i}.example/doc");
    for i in 0..super::MAX_CACHED_DOCUMENTS {
        documents.hold(&url(i), Some(&client));
    }
    {
        // The first document, unambiguously the oldest.
        let mut held = documents.held.lock().unwrap_or_else(|p| p.into_inner());
        let entry = held.get_mut(&url(0)).expect("held");
        entry.1 = entry
            .1
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("an instant a second back");
    }
    documents.hold(&url(super::MAX_CACHED_DOCUMENTS), Some(&client));
    let count = documents
        .held
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(
        count,
        super::MAX_CACHED_DOCUMENTS,
        "one past the bound keeps the count at the bound"
    );
    assert!(
        documents.held(&url(super::MAX_CACHED_DOCUMENTS)).is_some(),
        "the newest is held"
    );
    assert!(
        documents.held(&url(0)).is_none(),
        "the oldest was let go for it"
    );
}
