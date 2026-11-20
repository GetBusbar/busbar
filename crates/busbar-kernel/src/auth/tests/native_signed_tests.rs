// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native signed-ingress verifier: what is read before a signature is judged, what a
//! signature admits, and what a sender is told when it admits nothing. The verifier is the
//! production one: the route's chain ([`ChainSignature`]) over a charged snapshot of the request,
//! its one auth instance answering at the auth port, and the replay book the chain claims in. The
//! instance's signature check is core's Standard Webhooks check
//! (`ingress::signed_ingress::check`: HMAC-SHA256 over `id.timestamp.body` in its parts,
//! constant-time, five minutes either way), so a wrong signature, a stale timestamp and a changed
//! body are refused by real arithmetic.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use busbar_contract::crypto;
use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::fail::refused::{R_AUTH_REQUIRED, R_BAD_CREDENTIAL};
use busbar_plugin_abi::host_side::caller::Caller as AbiCaller;
use busbar_plugin_abi::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_abi::records::{tag, Records, Reply, U64Rec, Writer};
use busbar_ports::auth::{
    decode_verify_ok, AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut,
    UpstreamIn, Verify, VerifyAnswer, VerifyOk,
};
use busbar_ports::PortError;

use super::*;
use crate::auth::admission_table::{decide, Authority, Decision, Refusal, Step, Target};
use crate::auth::native_chain::{AuthInstance, AuthOwners, OpenedAuth};
use crate::auth::reference_plane;
use crate::auth::verdicts::{VerdictPolicy, Verdicts};
use crate::inbound::request_snapshot::SnapshotInput;
use crate::ingress::signed_ingress::{check, TOLERANCE_S};
use crate::issued::IssuedCredentials;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission, RequestLease};
use crate::plane_driver::port_intents::Namespace;
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use crate::plugin_records::RecordsDenied;

const NOW: u64 = 1_800_000_000;
const SECRET: &[u8] = b"a-signing-secret-of-thirty-two-b";
const BOUND: u64 = 4096;
const BODY: &[u8] = br#"{"type":"response.completed","data":{"id":"resp_1"}}"#;

/// One received webhook, before the listener charges its snapshot ([`Fixture::request`]).
struct Webhook {
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    now_s: u64,
}

fn signature(id: &str, timestamp: u64, body: &[u8]) -> String {
    let timestamp = timestamp.to_string();
    let mac = crypto::HmacSha256Key::new(SECRET)
        .expect("a usable key")
        .sign_parts(&[id.as_bytes(), b".", timestamp.as_bytes(), b".", body]);
    format!("v1,{}", STANDARD.encode(mac))
}

/// A webhook its sender signed at `timestamp`, received at `NOW`.
fn webhook(id: &str, timestamp: u64, body: &[u8]) -> Webhook {
    Webhook {
        headers: vec![
            ("webhook-id".into(), id.as_bytes().to_vec()),
            (
                "webhook-timestamp".into(),
                timestamp.to_string().into_bytes(),
            ),
            (
                "webhook-signature".into(),
                signature(id, timestamp, body).into_bytes(),
            ),
            ("content-type".into(), b"application/json".to_vec()),
        ],
        body: body.to_vec(),
        now_s: NOW,
    }
}

const SUBJECT: &str = "webhook-signature:standard-webhooks";
const SIGNATURE_HEADER: &str = "webhook-signature";

/// The replay book (and the issued-credential owner) of the route's chain.
struct Book {
    seen: Mutex<HashSet<Vec<u8>>>,
    /// The replay store cannot answer.
    down: AtomicBool,
}

impl IssuedCredentials for Book {
    fn lookup<'a>(&'a self, _: u64, _: &'a str, _: &'a str) -> BoxFut<'a, SecureVec> {
        panic!("a signature verifier looks up no issued credential");
    }
}

impl ReplayGuard for Book {
    fn claim_until<'a>(
        &'a self,
        _: &'a AbiCaller<'_>,
        key: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        let answer = if self.down.load(Ordering::SeqCst) {
            Err(RecordsDenied::Unavailable)
        } else {
            Ok(self.seen.lock().unwrap().insert(key.to_vec()))
        };
        Box::pin(async move { answer })
    }
    fn claim<'a>(
        &'a self,
        who: &'a AbiCaller<'_>,
        key: &'a [u8],
        ttl_s: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        self.claim_until(who, key, ttl_s)
    }
}

/// The route's one auth instance, at the auth port: it reads `webhook-signature`, covers the body
/// up to [`BOUND`], checks the signature with core's Standard Webhooks check at the request's own
/// clock reading, and binds each verified signature to a replay claim (unless `unbound`).
struct Sender {
    calls: AtomicUsize,
    /// The instance cannot answer.
    down: AtomicBool,
    /// An instance that accepts a signature and states no replay claim for it.
    unbound: bool,
}

impl Sender {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            down: AtomicBool::new(false),
            unbound: false,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_abi::fail::CallError::NotDeclared,
        ))
    })
}

impl AuthPort for Sender {
    fn facts(&self) -> u64 {
        FB_NEEDS_BODY
    }
    fn cred_headers(&self) -> &[Box<str>] {
        static HEADERS: std::sync::OnceLock<[Box<str>; 1]> = std::sync::OnceLock::new();
        HEADERS.get_or_init(|| [SIGNATURE_HEADER.into()])
    }
    fn body_max(&self) -> Option<u64> {
        Some(BOUND)
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, req: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Verify::Done(Err(PortError::Call(
                busbar_plugin_abi::fail::CallError::NotDeclared,
            )));
        }
        if !req
            .headers
            .iter()
            .any(|line| line.name.get().eq_ignore_ascii_case(SIGNATURE_HEADER))
        {
            return Verify::Done(Ok(VerifyAnswer::NotMine));
        }
        let Some(verified) = check(SECRET, req.headers, req.body, req.now_s) else {
            return Verify::Done(Ok(VerifyAnswer::Refused {
                code: busbar_plugin_abi::auth::BAD_CREDENTIAL,
                text: "signature".into(),
            }));
        };
        let mut records = Reply::new();
        records.put_text(tag::ID_SUBJECT, SUBJECT).unwrap();
        if !self.unbound {
            let key = format!("standard-webhooks/{}/{}", verified.timestamp, verified.id);
            records
                .put_pod_tail(
                    busbar_plugin_abi::auth::tag::REPLAY,
                    &U64Rec {
                        value: TOLERANCE_S + 1,
                    },
                    key.as_bytes(),
                )
                .unwrap();
        }
        let VerifyOk::Identity(identity) =
            decode_verify_ok(Records::new(records.as_bytes())).unwrap()
        else {
            panic!("identity")
        };
        Verify::Done(Ok(VerifyAnswer::Identity(identity)))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        unsupported()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        unsupported()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        unsupported()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        unsupported()
    }
}

/// The production ingress of one signed route over [`Sender`], with its replay book and the
/// listener's request budget.
struct Fixture {
    ingress: NativeSignedIngress,
    sender: Arc<Sender>,
    book: Arc<Book>,
    budget: Arc<ProcessAdmission>,
    /// Every admitted request stays live for the whole test, as a listener's would.
    leases: Mutex<Vec<RequestLease>>,
}

impl Fixture {
    fn of(sender: Sender) -> Self {
        let sender = Arc::new(sender);
        let book = Arc::new(Book {
            seen: Mutex::new(HashSet::new()),
            down: AtomicBool::new(false),
        });
        let instance = Arc::new(AuthInstance {
            opened: OpenedAuth {
                who: Namespace {
                    plugin: "busbar-auth-webhook-signature".into(),
                    name: "webhooks".into(),
                    instance: 42,
                    slot: 4,
                },
                port: sender.clone(),
                methods: busbar_plugin_abi::auth::M_VERIFY,
                out_of_process: false,
                limits: InstanceLimits::default(),
            },
            keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
            holds: Box::default(),
        });
        let owners = Arc::new(AuthOwners {
            issued: book.clone(),
            replay: book.clone(),
            cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
        });
        let chain = Arc::new(NativeChain::data(7, vec![instance], owners).unwrap());
        Self {
            ingress: NativeSignedIngress::new(
                ChainSignature::bind(chain).expect("a chain of one verifier"),
                BOUND,
            ),
            sender,
            book,
            budget: ProcessAdmission::with_limits(8, 1 << 20, 1 << 18),
            leases: Mutex::new(Vec::new()),
        }
    }

    /// `webhook` as the listener hands it to the verifier: its charged snapshot, received at the
    /// webhook's own clock reading.
    fn request(&self, webhook: &Webhook) -> ChainRequest {
        let lease = self.budget.try_enter(AdmissionClass::Data).unwrap();
        let snapshot = ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: "POST",
                path: "/hooks/provider",
                query: "",
                query_present: false,
                authority: "example",
                headers: webhook
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_slice())),
                peer: "peer",
                tls_peer_cert: &[],
                body: &webhook.body,
                now_s: webhook.now_s,
            },
            &lease,
        )
        .unwrap();
        self.leases.lock().unwrap().push(lease);
        ChainRequest {
            cx: CallCx {
                deadline: Instant::now() + Duration::from_secs(10),
                request_id: 1,
                stack: Default::default(),
                mono_ns: 0,
            },
            snapshot,
        }
    }

    async fn admits(&self, webhook: &Webhook) -> bool {
        let request = self.request(webhook);
        self.ingress.admit(&request).await.is_ok()
    }
}

fn ingress() -> Fixture {
    Fixture::of(Sender::new())
}

fn signed_route() -> crate::auth::route_record::RouteRecord {
    reference_plane::route_of(Admission::SignedIngress)
        .expect("the reference plane has a signed route")
        .record
}

/// The one answer to a sender that is not verified, as the table gives it.
fn the_one_401(refused: SignedRefused) {
    let record = signed_route();
    let Decision::Refuse { refusal, verified } = decide(Target::Route(&record), &refused.facts())
    else {
        panic!("{refused:?} is refused by the table")
    };
    assert!(
        matches!(refusal, Refusal::Unverified { .. }),
        "{refused:?}: {refusal:?}"
    );
    assert!(
        !verified,
        "the sender was not verified: core writes the answer"
    );
    // The bytes of the answer are one row's, whatever was wrong: only the recorded code says
    // whether a signature was presented at all.
    let row = refusal.row(false);
    let one = Refusal::Unverified { presented: false }.row(false);
    assert_eq!(
        (
            row.status,
            row.text,
            row.challenge,
            row.by,
            row.retry_after_s
        ),
        (401, one.text, one.challenge, one.by, one.retry_after_s)
    );
    assert_eq!(
        row.code,
        if refused == SignedRefused::NotSigned {
            R_AUTH_REQUIRED
        } else {
            R_BAD_CREDENTIAL
        }
    );
}

async fn refused(fixture: &Fixture, webhook: &Webhook) -> SignedRefused {
    let request = fixture.request(webhook);
    fixture
        .ingress
        .admit(&request)
        .await
        .expect_err("the request is refused")
}

#[tokio::test]
async fn a_valid_webhook_is_admitted_and_its_body_is_parsed_only_after_verification() {
    let ingress = ingress();
    let received = ingress.request(&webhook("msg_1", NOW - 5, BODY));
    let parsed = AtomicUsize::new(0);
    let parse = |body: &[u8]| -> busbar_contract::json::Value {
        parsed.fetch_add(1, Ordering::SeqCst);
        busbar_contract::json::parse_value(body).expect("the sender's JSON")
    };

    let verified = ingress
        .ingress
        .admit(&received)
        .await
        .expect("a signed webhook");
    assert_eq!(
        parsed.load(Ordering::SeqCst),
        0,
        "nothing parsed the body while it was being verified"
    );
    assert!(
        std::ptr::eq(verified.body(), received.raw_body()),
        "the body handed on is the bytes that were verified, where they lie"
    );
    assert_eq!(parse(verified.body())["type"], "response.completed");
    assert_eq!(parsed.load(Ordering::SeqCst), 1);
    assert_eq!(verified.subject(), "webhook-signature:standard-webhooks");

    let record = signed_route();
    assert_eq!(
        decide(Target::Route(&record), &verified.facts()),
        Decision::Serve(Authority::Unbilled),
        "a verified sender is served with no key and no unit"
    );
    assert!(!format!("{verified:?}").contains("response.completed"));
}

#[tokio::test]
async fn a_wrong_signature_is_the_one_401() {
    let ingress = ingress();
    let mut received = webhook("msg_1", NOW, BODY);
    received.headers[2].1 = signature("msg_1", NOW, b"another body").into_bytes();
    let why = refused(&ingress, &received).await;
    assert_eq!(why, SignedRefused::BadSignature);
    the_one_401(why);

    // Signed with another key.
    let other = crypto::HmacSha256Key::new(b"some-other-secret-of-the-sender!")
        .expect("a usable key")
        .sign_parts(&[
            b"msg_1".as_slice(),
            b".",
            NOW.to_string().as_bytes(),
            b".",
            BODY,
        ]);
    received.headers[2].1 = format!("v1,{}", STANDARD.encode(other)).into_bytes();
    assert_eq!(
        refused(&ingress, &received).await,
        SignedRefused::BadSignature
    );

    // No signature at all.
    received.headers.remove(2);
    let why = refused(&ingress, &received).await;
    assert_eq!(why, SignedRefused::NotSigned);
    the_one_401(why);
}

#[tokio::test]
async fn a_stale_timestamp_is_the_one_401() {
    let ingress = ingress();
    for timestamp in [NOW - TOLERANCE_S - 1, NOW + TOLERANCE_S + 1] {
        // Correctly signed by the sender, at a time outside the tolerance.
        let why = refused(&ingress, &webhook("msg_1", timestamp, BODY)).await;
        assert_eq!(why, SignedRefused::BadSignature, "{timestamp}");
        the_one_401(why);
    }
    for timestamp in [NOW - TOLERANCE_S, NOW + TOLERANCE_S] {
        assert!(
            ingress
                .admit(&webhook(&format!("msg_{timestamp}"), timestamp, BODY))
                .await
                .is_ok(),
            "the edge of the tolerance is inside it"
        );
    }
}

#[tokio::test]
async fn a_replay_is_the_one_401() {
    let ingress = ingress();
    let received = webhook("msg_1", NOW, BODY);
    assert!(ingress.admit(&received).await.is_ok());
    let why = refused(&ingress, &received).await;
    assert_eq!(why, SignedRefused::Replayed);
    the_one_401(why);
    // Another message of the same second is not a replay.
    assert!(ingress.admit(&webhook("msg_2", NOW, BODY)).await.is_ok());
}

#[tokio::test]
async fn a_modified_body_is_the_one_401_and_is_never_handed_on() {
    let ingress = ingress();
    let mut received = webhook("msg_1", NOW, BODY);
    // One byte changed after the sender signed.
    let at = received.body.len() - 3;
    received.body[at] ^= 1;
    let why = refused(&ingress, &received).await;
    assert_eq!(why, SignedRefused::BadSignature);
    the_one_401(why);
    // The refused request claimed nothing: the sender's true message is still admitted.
    assert!(ingress.admit(&webhook("msg_1", NOW, BODY)).await.is_ok());
}

#[tokio::test]
async fn a_body_over_the_bound_is_refused_before_any_verifier_runs() {
    let ingress = ingress();
    let big = vec![b'a'; usize::try_from(BOUND).unwrap() + 1];
    let why = refused(&ingress, &webhook("msg_1", NOW, &big)).await;
    assert_eq!(why, SignedRefused::TooLarge);
    assert_eq!(
        ingress.verifier.calls(),
        0,
        "no verifier is handed more than its signature covers"
    );
    let record = signed_route();
    assert_eq!(
        decide(Target::Route(&record), &why.facts()),
        Decision::Refuse {
            refusal: Refusal::BodyTooLarge,
            verified: false
        }
    );
    // Exactly the bound is read and judged.
    let full = vec![b'a'; usize::try_from(BOUND).unwrap()];
    assert!(ingress.admit(&webhook("msg_2", NOW, &full)).await.is_ok());
}

#[tokio::test]
async fn a_verifier_or_replay_store_that_cannot_answer_is_503_never_401() {
    let record = signed_route();
    let unavailable = |why: SignedRefused| {
        assert_eq!(why, SignedRefused::Unavailable);
        let Decision::Refuse { refusal, .. } = decide(Target::Route(&record), &why.facts()) else {
            panic!("a verifier that cannot answer is refused by the table")
        };
        assert_eq!(refusal, Refusal::VerifierUnavailable);
        assert_eq!(refusal.row(false).status, 503);
    };

    let ingress = ingress();
    ingress.verifier.down.store(true, Ordering::SeqCst);
    unavailable(refused(&ingress, &webhook("msg_1", NOW, BODY)).await);

    ingress.verifier.down.store(false, Ordering::SeqCst);
    ingress.verifier.replay_down.store(true, Ordering::SeqCst);
    unavailable(refused(&ingress, &webhook("msg_1", NOW, BODY)).await);

    // Nothing was claimed while the store was down: the message is admitted once it is back.
    ingress.verifier.replay_down.store(false, Ordering::SeqCst);
    assert!(ingress.admit(&webhook("msg_1", NOW, BODY)).await.is_ok());
}

#[tokio::test]
async fn a_signature_bound_to_no_replay_claim_is_refused() {
    let mut sender = Sender::new();
    sender.unbound = true;
    let ingress = NativeSignedIngress::new(sender, BOUND);
    let why = refused(&ingress, &webhook("msg_1", NOW, BODY)).await;
    assert_eq!(why, SignedRefused::NoReplayBound);
    the_one_401(why);
}

#[test]
fn every_denial_is_the_same_fact_and_says_why_only_to_the_log() {
    let denials = [
        SignedRefused::NotSigned,
        SignedRefused::BadSignature,
        SignedRefused::NoReplayBound,
        SignedRefused::Replayed,
    ];
    for refused in denials {
        let facts = refused.facts();
        assert_eq!(
            facts.verified,
            Some(Verified::Denied),
            "{}",
            refused.reason()
        );
        assert_eq!(facts.body, Some(BodyRead::Taken));
        the_one_401(refused);
    }
    assert_eq!(
        SignedRefused::Unavailable.facts().verified,
        Some(Verified::Unavailable)
    );
    assert_eq!(SignedRefused::TooLarge.facts().verified, None);
}

#[test]
fn the_table_asks_for_the_bounded_body_before_the_signature() {
    let record = signed_route();
    let arrived = Facts::arrived(false, false);
    assert_eq!(
        decide(Target::Route(&record), &arrived),
        Decision::Run(Step::Body)
    );
    let mut taken = arrived;
    taken.body = Some(BodyRead::Taken);
    assert_eq!(
        decide(Target::Route(&record), &taken),
        Decision::Run(Step::Verify)
    );
}

#[test]
fn a_signed_route_is_verified_only_by_instances_that_cover_and_bound_the_body() {
    let covers = FB_NEEDS_BODY;
    assert_eq!(coverage([], 1 << 20), Err(NotCovered::NoVerifier));
    assert_eq!(
        coverage([(0, Some(4096))], 1 << 20),
        Err(NotCovered::HeadOnly)
    );
    assert_eq!(
        coverage([(covers, None)], 1 << 20),
        Err(NotCovered::Unbounded)
    );
    assert_eq!(
        coverage([(covers, Some(0))], 1 << 20),
        Err(NotCovered::Empty)
    );
    assert_eq!(
        coverage([(covers, Some(4096)), (0, Some(4096))], 1 << 20),
        Err(NotCovered::HeadOnly),
        "one head-only instance among them and the route is not verified"
    );
    assert_eq!(
        coverage([(covers, Some(65_536)), (covers, Some(4096))], 1 << 20),
        Ok(4096),
        "the least bound of the instances"
    );
    assert_eq!(
        coverage([(covers, Some(1 << 30))], 1 << 20),
        Ok(1 << 20),
        "never over the listener's own cap"
    );
    for refused in [
        NotCovered::NoVerifier,
        NotCovered::HeadOnly,
        NotCovered::Unbounded,
        NotCovered::Empty,
    ] {
        assert!(!refused.reason().is_empty());
    }
}

#[test]
fn the_table_selects_this_verifier_for_a_signed_route_only() {
    use crate::auth::admission_table::plan;
    use crate::auth::route_record::Money;
    for admission in [
        Admission::Walk,
        Admission::Selected,
        Admission::PrincipalOnly,
        Admission::Catalog,
        Admission::Public,
        Admission::Optional,
        Admission::Ticket,
        Admission::SignedIngress,
        Admission::Upgrade,
        Admission::Operator,
    ] {
        let sequence = plan(admission, Money::None).expect("a listener admission has a sequence");
        assert_eq!(
            selected_by(sequence.verify),
            NativeSignedIngress::<Sender>::serves(admission),
            "{admission:?}"
        );
    }
}
