// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CONNECT-URL (E01 D7 second half, NEEDS 424): core mints `RF_CONNECT_URL`, and only the subject it was minted
//! for, verified at the visit, begins the upstream login, once.

use std::borrow::Cow;

use busbar_plugin_sdk::fail::refused::{R_CONNECT_REQUIRED, R_POLICY};
use busbar_plugin_sdk::plane::{tag, RefusalRec};
use busbar_plugin_sdk::records::{Records, Reply};

use super::*;
use crate::auth::native_chain::ANONYMOUS;
use crate::connections::ConnStatus;
use crate::refusal::ClientRefusal;

const PREFIX: &str = "https://busbar.example/auth/connect?id=";

fn query(url: &str) -> &str {
    url.split_once('?').map_or("", |(_, q)| q)
}

fn begun(rig: &Rig) -> bool {
    rig.seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .state_key
        .is_some()
}

#[tokio::test]
async fn a_connect_url_is_on_public_url_and_names_nothing_of_the_caller() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    let url = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("a URL for a named subject and a connectable upstream");
    assert!(url.starts_with(PREFIX), "{url}");
    assert!(url.len() <= CONNECT_URL_MAX);
    assert!(!url.contains("alice") && !url.contains("upstream-x") && !url.contains("plane-a"));
    let other = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("a second URL");
    assert_ne!(url, other, "every refusal mints its own id");
    assert!(!begun(&rig), "minting a URL begins no login");
}

#[tokio::test]
async fn the_subject_it_was_minted_for_is_sent_to_the_upstream_login() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    let who = plane();
    let url = conns
        .connect_url(&who, "alice", "upstream-x")
        .await
        .expect("URL");
    let VisitAnswer::Redirect { location } = conns.visit(query(&url), "alice").await else {
        panic!("the subject itself is redirected to the upstream login");
    };
    assert!(
        location.starts_with("https://as.example/authorize?"),
        "{location}"
    );
    assert_eq!(
        rig.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .connect
            .as_deref(),
        Some("upstream-x")
    );
    let state_key = rig.state_key();
    let answer = conns
        .callback(CALLBACK, &format!("code=abc&state={state_key}"))
        .await;
    assert!(
        matches!(answer, CallbackAnswer::Connected { .. }),
        "{answer:?}"
    );
    assert_eq!(
        conns.status(&who, "alice", "upstream-x").await,
        ConnStatus::Ready
    );
}

#[tokio::test]
async fn another_subject_cannot_redeem_it_and_spends_it() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    let url = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    assert_eq!(
        conns.visit(query(&url), "mallory").await,
        VisitAnswer::SecurityCheck
    );
    assert!(!begun(&rig), "no login is begun for another subject");
    assert_eq!(
        conns.visit(query(&url), "alice").await,
        VisitAnswer::SecurityCheck,
        "a link opened by anyone else is spent"
    );
    assert!(!begun(&rig));
}

#[tokio::test]
async fn the_anonymous_visitor_is_refused() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    let url = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    assert_eq!(
        conns.visit(query(&url), ANONYMOUS).await,
        VisitAnswer::SecurityCheck
    );
    assert_eq!(
        conns.visit(query(&url), "").await,
        VisitAnswer::SecurityCheck
    );
    assert!(!begun(&rig));
}

#[tokio::test]
async fn it_is_redeemed_once_on_any_replica() {
    let rig = Rig::new().await;
    let minted_on = rig.replica();
    let visited_on = rig.replica();
    let url = minted_on
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    assert!(matches!(
        visited_on.visit(query(&url), "alice").await,
        VisitAnswer::Redirect { .. }
    ));
    assert_eq!(
        minted_on.visit(query(&url), "alice").await,
        VisitAnswer::SecurityCheck,
        "spent on every replica"
    );
}

#[tokio::test]
async fn an_unknown_or_missing_id_is_the_security_check() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    assert_eq!(conns.visit("", "alice").await, VisitAnswer::SecurityCheck);
    assert_eq!(
        conns
            .visit("id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "alice")
            .await,
        VisitAnswer::SecurityCheck
    );
    assert!(!begun(&rig));
}

#[tokio::test]
async fn no_url_for_the_anonymous_or_an_upstream_without_a_caller_connection() {
    let rig = Rig::new().await;
    let conns = rig.replica();
    let who = plane();
    for (subject, upstream) in [
        (ANONYMOUS, "upstream-x"),
        ("", "upstream-x"),
        ("alice", "plain"),
        ("alice", "noredirect"),
        ("alice", "open"),
        ("alice", "unknown"),
    ] {
        assert_eq!(
            conns.connect_url(&who, subject, upstream).await,
            Err(RecordsDenied::Invalid),
            "{subject}/{upstream}"
        );
    }
}

#[tokio::test]
async fn no_url_without_public_url() {
    let rig = Rig::new().await;
    let conns = StoreConnections::new(
        crate::plugin_records::StoreRecords::new(Arc::clone(&rig.store)),
        &AT_REST,
        Arc::clone(&rig.upstreams),
        Arc::clone(&rig.logins),
        "",
    )
    .expect("a 32-byte at-rest key");
    assert_eq!(
        conns.connect_url(&plane(), "alice", "upstream-x").await,
        Err(RecordsDenied::Invalid)
    );
}

/// Seats for plane instances `tools` (of `plane-a`, the instance `plane()` names) and `agents`.
fn seats(rig: &Rig, tools_plugin: &str) -> ConnectSeats<StoreRecords> {
    let mut seats = ConnectSeats::default();
    seats.insert("plane-b", "agents", Arc::new(rig.replica()));
    seats.insert(tools_plugin, "tools", Arc::new(rig.replica()));
    seats
}

#[tokio::test]
async fn the_seats_begin_and_complete_through_the_instance_the_url_names() {
    let rig = Rig::new().await;
    let seats = seats(&rig, "plane-a");
    let conns = rig.replica();
    let who = plane();
    let url = conns
        .connect_url(&who, "alice", "upstream-x")
        .await
        .expect("URL");
    assert_eq!(
        seats.visit(query(&url), "mallory").await,
        VisitAnswer::SecurityCheck
    );
    assert!(!begun(&rig));
    let url = conns
        .connect_url(&who, "alice", "upstream-x")
        .await
        .expect("URL");
    assert!(matches!(
        seats.visit(query(&url), "alice").await,
        VisitAnswer::Redirect { .. }
    ));
    let state_key = rig.state_key();
    let answer = seats
        .callback(CALLBACK, &format!("code=abc&state={state_key}"))
        .await;
    assert!(
        matches!(answer, CallbackAnswer::Connected { .. }),
        "{answer:?}"
    );
    assert_eq!(
        conns.status(&who, "alice", "upstream-x").await,
        ConnStatus::Ready
    );
    assert_eq!(
        seats
            .callback(CALLBACK, &format!("code=abc&state={state_key}"))
            .await,
        CallbackAnswer::SecurityCheck,
        "a login state is redeemed once"
    );
}

#[tokio::test]
async fn a_row_of_an_instance_now_of_another_plugin_is_not_begun() {
    let rig = Rig::new().await;
    let seats = seats(&rig, "plane-other");
    let url = rig
        .replica()
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    assert_eq!(seats.visit(query(&url), "alice").await, VisitAnswer::Failed);
    assert!(!begun(&rig));
    assert_eq!(
        ConnectSeats::<StoreRecords>::default()
            .visit(query(&url), "alice")
            .await,
        VisitAnswer::SecurityCheck,
        "no seat at all answers nothing"
    );
}

fn refusal(code: u32) -> ClientRefusal {
    ClientRefusal {
        status: 403,
        code,
        text: Cow::Borrowed("a connection to the upstream is required"),
    }
}

#[test]
fn the_refusal_is_followed_by_the_url() {
    let url = format!("{PREFIX}abc");
    let mut out = Reply::new();
    connect_required(&mut out, &refusal(R_CONNECT_REQUIRED), &url).expect("fits");
    let recs: Vec<_> = Records::new(out.as_bytes())
        .collect::<Result<_, _>>()
        .expect("well-formed reply");
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].tag, tag::REFUSAL);
    let (head, _) = recs[0].pod_tail::<RefusalRec>().expect("REFUSAL");
    assert_eq!((head.status, head.code), (403, R_CONNECT_REQUIRED));
    assert_eq!(recs[1].tag, tag::RF_CONNECT_URL);
    assert_eq!(recs[1].text().expect("TEXT"), url);
}

#[test]
fn only_connect_required_carries_a_url_and_never_an_oversized_one() {
    let mut other = Reply::new();
    connect_required(&mut other, &refusal(R_POLICY), &format!("{PREFIX}abc")).expect("fits");
    let mut long = Reply::new();
    let oversized = format!("{PREFIX}{}", "a".repeat(CONNECT_URL_MAX));
    connect_required(&mut long, &refusal(R_CONNECT_REQUIRED), &oversized).expect("fits");
    for out in [other, long] {
        let tags: Vec<u16> = Records::new(out.as_bytes())
            .map(|r| r.expect("well-formed reply").tag)
            .collect();
        assert_eq!(tags, vec![tag::REFUSAL]);
    }
}

#[test]
fn connect_url_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(CONNECT_URL_MAX, 2048);
    let tags_of = |url: &str| {
        let mut out = Reply::new();
        connect_required(&mut out, &refusal(R_CONNECT_REQUIRED), url).expect("fits");
        Records::new(out.as_bytes())
            .map(|r| r.expect("well-formed reply").tag)
            .collect::<Vec<u16>>()
    };
    // A URL of exactly 2048 bytes is carried beside the refusal.
    let at_limit = format!("{PREFIX}{}", "a".repeat(CONNECT_URL_MAX - PREFIX.len()));
    assert_eq!(at_limit.len(), 2048);
    assert_eq!(tags_of(&at_limit), vec![tag::REFUSAL, tag::RF_CONNECT_URL]);
    // 2049 bytes: the refusal goes alone.
    let over = format!("{at_limit}a");
    assert_eq!(over.len(), 2049);
    assert_eq!(tags_of(&over), vec![tag::REFUSAL]);
}

/// LIM-STATE_BYTES: a minted connect id is 24 random bytes (32 base64url characters, no padding).
#[tokio::test]
async fn state_bytes_admits_n_and_refuses_n_plus_one() {
    use base64::Engine as _;
    assert_eq!(crate::connections::pkce::STATE_BYTES, 24);
    let rig = Rig::new().await;
    let conns = rig.replica();
    let url = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("a URL");
    let id = url
        .strip_prefix(PREFIX)
        .expect("the connect URL names its id");
    assert_eq!(id.len(), 32, "24 bytes spell 32 base64url characters");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id)
        .expect("the id is base64url");
    assert_eq!(bytes.len(), 24, "the id is exactly 24 random bytes");
    assert_eq!(
        crate::connections::pkce::random_b64url(24).map(|s| s.len()),
        Some(32)
    );
    assert_eq!(
        crate::connections::pkce::random_b64url(25).map(|s| s.len()),
        Some(34),
        "a 25th byte would lengthen it"
    );
}

/// The stated clock of the login-life test (UNIX seconds).
static LIFE_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn life_clock() -> u64 {
    LIFE_NOW.load(std::sync::atomic::Ordering::SeqCst)
}

/// LIM-LOGIN_TTL_S: a minted connect link lives exactly 600 seconds: visited 599 seconds after it
/// was minted it begins the login; one minted at the same instant and visited at 600 seconds has
/// expired.
#[tokio::test]
async fn login_ttl_s_fires_at_its_published_value() {
    assert_eq!(crate::connections::LOGIN_TTL_S, 600);
    let base = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    LIFE_NOW.store(base, std::sync::atomic::Ordering::SeqCst);
    let rig = Rig::new().await;
    let conns = StoreConnections::new(
        StoreRecords::with_clock(Arc::clone(&rig.store), life_clock),
        &AT_REST,
        Arc::clone(&rig.upstreams),
        Arc::clone(&rig.logins),
        PUBLIC,
    )
    .expect("a 32-byte at-rest key");
    let early = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    let late = conns
        .connect_url(&plane(), "alice", "upstream-x")
        .await
        .expect("URL");
    LIFE_NOW.store(base + 600 - 1, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(
            conns.visit(query(&early), "alice").await,
            VisitAnswer::Redirect { .. }
        ),
        "599 seconds on, the link still begins the login"
    );
    LIFE_NOW.store(base + 600, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        conns.visit(query(&late), "alice").await,
        VisitAnswer::SecurityCheck,
        "at 600 seconds the link has expired"
    );
}

/// LIM-VERIFIER_BYTES (connections/pkce.rs, RFC 7636 §4.1): a PKCE verifier minted from
/// VERIFIER_BYTES random bytes is 43 base64url characters, the RFC's shortest verifier, and its S256
/// challenge is 43 characters too; one byte fewer would mint a 42-character verifier, below the
/// RFC's minimum.
#[test]
fn verifier_bytes_admits_n_and_refuses_n_minus_one() {
    use crate::connections::pkce::{code_challenge_s256, random_b64url, VERIFIER_BYTES};
    assert_eq!(VERIFIER_BYTES, 32);
    let verifier = random_b64url(VERIFIER_BYTES).expect("OS randomness");
    assert_eq!(
        verifier.len(),
        43,
        "32 bytes spell the RFC's 43-character minimum"
    );
    assert!(verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!(code_challenge_s256(&verifier).len(), 43);
    assert_eq!(
        random_b64url(VERIFIER_BYTES - 1).map(|s| s.len()),
        Some(42),
        "31 bytes would fall below RFC 7636's 43 characters"
    );
}
