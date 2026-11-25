// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL, PHASE B (the far end): a Caller-source member is lent exactly the value of the carrier
//! assembly fixed, read from the unit's admitted head at the one resolution point (`NativeBinding::credential`),
//! once per attempt; nothing else on the request path asks "is this passthrough". Rules 5-8 at use, the breaker
//! table's owner column (rule 6), the 401 naming the carrier (rule 7), the refusal counted always and audited
//! rate-limited (rule 8), every declared caller carrier withheld from the plane (INTERFACE-MOVE row 15 (b)).
//!
//! Elsewhere: a caller without `allow_caller_credential` is refused at admission, before any head is read
//! (`caller_source_tests::rule3_*`, and the walk kind `request_admission::caller_grant_kinds`); probes are not assembled for a Caller-source member
//! (`busbar/src/root/tests/plane_seats.rs`, `a_caller_source_member_is_not_assembled_into_the_probe_set`).

use super::*;
use crate::auth_bindings::caller_source::AdmittedHead;
use crate::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
};
use crate::auth_bindings::native_tests::NativePort;
use crate::custody::{CredCache, CredPolicy};
use crate::plane_driver::far_end::AttemptCredential;
use crate::plane_driver::FarEnd;
use crate::refusal::RefusalMap;
use busbar_kernel_breaker::classify::CredentialOwner;

/// The Busbar key the gate consumed (on `authorization`) and the caller's own provider key (on the declared
/// carrier `x-api-key`).
const BUSBAR_KEY: &str = "bbk_busbar-virtual-key";
const PROVIDER_KEY: &str = "sk-provider-own-key";

/// The unit carries its admitted head's caller-carrier lines to the far end.
fn with_admitted_head(route: UnitRoute, head: &http::HeaderMap) -> UnitRoute {
    UnitRoute {
        admitted: Some(AdmittedHead::new(head.clone())),
        ..route
    }
}

fn admitted() -> http::HeaderMap {
    let mut head = http::HeaderMap::new();
    head.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {BUSBAR_KEY}")).unwrap(),
    );
    head.insert(
        http::HeaderName::from_static("x-api-key"),
        http::HeaderValue::from_static(PROVIDER_KEY),
    );
    head
}

/// A Caller source on `x-api-key`, as assembly fixes it under a `keys` chain reading `authorization`.
pub(crate) fn caller_source() -> crate::auth_bindings::caller_source::UpstreamCredentialSource {
    crate::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
        crate::auth_bindings::caller_source::choose_carrier(
            &[
                busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "authorization".into(),
                    scheme: Some("Bearer".into()),
                    proof: false,
                },
                busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "x-api-key".into(),
                    scheme: None,
                    proof: false,
                },
            ],
            &["authorization"],
        )
        .unwrap(),
    )
}

/// The Caller-source native binding of member `m<index>` of pool `p` at destination `index + 1`, over its own
/// port (a per-request style declaring FB_PASSTHROUGH, as `bind_caller`'s keyless instance is).
pub(crate) fn caller_binding(index: usize) -> (AuthBinding, Arc<NativePort>) {
    caller_binding_in(POOL, index)
}

/// [`caller_binding`] in member set `set`.
fn caller_binding_in(set: &str, index: usize) -> (AuthBinding, Arc<NativePort>) {
    let cache = Arc::new(CredCache::new(
        CredPolicy::DEFAULT,
        |_, _| crate::retry::Retry::Stop,
        |_, _| {},
    ));
    let port = Arc::new(NativePort::caller_lending());
    let destination = DestinationId::new(index as u64 + 1);
    let name = format!("m{index}");
    let binding = Arc::new(
        NativeBinding::new(
            NativeBindingSpec {
                key: SelectedRouteKey {
                    plane: "plane".into(),
                    member_set: set.into(),
                    member: name.clone().into(),
                },
                destination,
                upstream: "provider".into(),
                auth_instance: 31,
                credential_namespace: index as u64 + 1,
                style_flags: busbar_plugin_abi::auth::STYLE_PER_REQUEST,
                source: caller_source(),
                cache_max_s: None,
            },
            port.clone(),
            cache,
        )
        .unwrap(),
    );
    let rows = NativeRouteBindings::new([(
        set.into(),
        name.into(),
        destination,
        SelectedCredential::Required(binding),
    )])
    .unwrap();
    (AuthBinding::Native(rows), port)
}

/// The admitted head a Caller-source unit carries (the caller's provider key on `x-api-key`).
pub(crate) fn admitted_route(route: UnitRoute) -> UnitRoute {
    with_admitted_head(route, &admitted())
}

/// `rig`'s destinations bound to Caller-source native bindings (one port each), as the seat assembles a
/// Caller-source member set: nothing on the member says "passthrough"; the seat captures `x-api-key`.
fn caller_rig(answers: &[(&'static str, Script)]) -> (Rig, Vec<Arc<NativePort>>) {
    let mut rig = rig(answers, OnExhausted::Status503, None);
    rig.table.secured.store(true, Ordering::SeqCst);
    let source = caller_source();
    rig.egress.caller_fields = crate::plane_driver::CallerRoutes::of([(POOL, &source)]);
    let mut ports = Vec::new();
    for index in 0..answers.len() {
        let (binding, port) = caller_binding(index);
        rig.egress
            .routes
            .get_mut(&DestinationId::new(index as u64 + 1))
            .unwrap()
            .auth = Some(binding);
        ports.push(port);
    }
    (rig, ports)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// Rule 5, and the owed "Busbar key in Authorization + provider key on the declared carrier: served, Busbar
/// key never upstream": the Caller-source attempt is sent, lent exactly the fixed carrier's value; the plane is
/// told the attempt is caller-owned; no byte of the Busbar key reaches the far end.
#[tokio::test]
async fn phase_b_a_caller_source_member_is_sent_with_the_fixed_carrier_value_only() {
    let (rig, ports) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &admitted()));
    let Pick::Member { caller_owned, .. } = far.member(&t, 1).await else {
        panic!("a member")
    };
    assert!(caller_owned, "TGT_CALLER_OWNED is read from the source");
    assert!(
        far.send(&t, request()).await,
        "the Caller-source attempt is sent"
    );
    let _ = drain(&far, &t).await;
    assert_eq!(
        *ports[0].lent.lock().unwrap(),
        vec![vec![PROVIDER_KEY.as_bytes().to_vec()]]
    );
    let opened = rig.table.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1, "dialled once");
    let (target, head, body, _) = &opened[0];
    assert!(!target.contains(BUSBAR_KEY));
    assert!(!contains(body, BUSBAR_KEY));
    for (name, value) in head {
        assert!(
            !contains(value, BUSBAR_KEY),
            "the Busbar key reached the far end in `{name}`"
        );
    }
}

/// Rule 4 at use and CORE-SIZE C11 T4: failover inside a one-provider Caller set reads and lends the key once
/// per attempt, to the same provider; the credential form is resolved once per attempt (one port call per
/// attempt, its result used for the dial); nothing is cached across attempts.
#[tokio::test]
async fn phase_b_failover_inside_a_one_provider_caller_set_lends_the_key_once_per_attempt() {
    let (rig, ports) = caller_rig(&[
        ("a.test", Script::Answer(503, None, vec![b"down"])),
        ("b.test", Script::Answer(200, None, vec![b"ok"])),
    ]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &admitted()));
    for attempt in 1..=2 {
        assert!(matches!(far.member(&t, attempt).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        let _ = drain(&far, &t).await;
    }
    for port in ports {
        assert_eq!(
            *port.lent.lock().unwrap(),
            vec![vec![PROVIDER_KEY.as_bytes().to_vec()]]
        );
        assert_eq!(
            port.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one resolution per attempt"
        );
    }
    assert_eq!(rig.table.opened.lock().unwrap().len(), 2, "one dial each");
}

/// Rule 7: no key on the carrier (absent, empty, only on the gate's carrier, or no admitted head at all): the
/// attempt has no credential, nothing is called or dialled, the walk names the carrier for its 401, states no
/// Retry-After and charges nothing to the member; the refusal is counted.
#[tokio::test]
async fn phase_b_no_key_on_the_carrier_is_refused_401_naming_the_carrier() {
    let mut only_gate = http::HeaderMap::new();
    only_gate.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer sk-on-the-gate-carrier"),
    );
    let mut empty = http::HeaderMap::new();
    empty.insert(
        http::HeaderName::from_static("x-api-key"),
        http::HeaderValue::from_static(""),
    );
    for (case, head) in [
        ("absent", Some(http::HeaderMap::new())),
        ("empty", Some(empty)),
        ("only on the gate's carrier", Some(only_gate)),
        ("no admitted head", None),
    ] {
        let (rig, ports) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
        let t = token();
        let unit = match &head {
            Some(head) => with_admitted_head(route(), head),
            None => route(),
        };
        let far = rig.egress.unit(unit);
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(!far.send(&t, request()).await, "{case}: nothing is sent");
        assert_eq!(
            far.caller_carrier(&t).as_deref(),
            Some("x-api-key"),
            "{case}: the walk names the carrier"
        );
        assert!(
            far.credential_refused(&t),
            "{case}: no Retry-After is stated for it"
        );
        assert_eq!(ports[0].calls.load(Ordering::SeqCst), 0, "{case}");
        assert!(rig.table.opened.lock().unwrap().is_empty(), "{case}");
        assert!(
            rig.book.observed.lock().unwrap().is_empty(),
            "{case}: nothing is charged to the member"
        );
    }
    let text = crate::cold::far_end::caller_key_refusal_text("x-api-key");
    assert!(
        text.contains("`x-api-key`") && text.contains("BUSBAR-4074"),
        "{text}"
    );
    assert_eq!(
        crate::refusal::CoreRefusals::default()
            .for_core(0, busbar_plugin_abi::fail::refused::R_AUTH_REQUIRED)
            .status,
        401
    );
}

/// Rule 8: every refusal is counted; the seat's atomic latch lets one audit row (and its WARN line) through
/// per minute, naming the repeats it counted since; a new minute writes the next.
#[test]
fn phase_b_a_caller_refusal_is_counted_always_and_audited_once_a_minute_with_its_repeats() {
    // The recorder and the WARN capture of the deleted passthrough_lock_tests, kept here.
    const MINUTE: u64 = 60_000_000_000;
    let counted = MetricCount::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let lines = LogLines::default();
    let writer = lines.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    let refusals = crate::plane_driver::CallerRefusals::default();
    let refuse = |at: u64| {
        crate::cold::far_end::caller_credential_refused(
            &refusals,
            "byok-rule8-set",
            "byok-rule8-provider",
            "x-api-key",
            false,
            "anonymous",
            at,
        );
    };
    for at in [5, 6, 7] {
        refuse(at);
    }
    assert_eq!(
        counted.get("busbar_caller_credential_refused_total{cause=absent}"),
        3,
        "every refusal is counted"
    );
    assert_eq!(
        lines.carrying("egress.caller_credential_refused"),
        1,
        "one row in the minute"
    );
    refuse(MINUTE + 5);
    assert_eq!(
        counted.get("busbar_caller_credential_refused_total{cause=absent}"),
        4
    );
    assert_eq!(
        lines.carrying("egress.caller_credential_refused"),
        2,
        "the next minute's row"
    );
    assert_eq!(lines.carrying("repeats=2"), 1, "the row counts the repeats");
    assert_eq!(
        lines.carrying(PROVIDER_KEY) + lines.carrying(BUSBAR_KEY),
        0,
        "no row or line carries a key"
    );
}

/// Rule 6 with rule 7 (designer 2A-sec ruling ~02:35): the upstream refusing the caller's own key (401) is the
/// caller's fault by the breaker table's owner column, and its answer is never passed through: one upstream call,
/// then core's own 401 (BUSBAR-4073) naming the carrier; the upstream's body never appears, no second member is
/// dialled, nothing is recorded against the member. The control: the same answer on the member's own configured
/// credential is a hard-down.
#[tokio::test]
async fn phase_b_an_upstream_401_to_the_callers_key_is_cores_401_never_a_member_fault() {
    let (rig, ports) = caller_rig(&[
        ("a.test", Script::Answer(401, None, vec![b"your key"])),
        ("b.test", Script::Answer(200, None, vec![b"ok"])),
    ]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &admitted()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(
        pieces.iter().all(|p| !contains(&p.bytes, "your key")),
        "the upstream's answer is never passed through: {pieces:?}"
    );
    assert!(
        pieces.iter().all(|p| p.status.is_none()),
        "no upstream status is relayed: {pieces:?}"
    );
    assert!(
        matches!(far.member(&t, 2).await, Pick::Exhausted { .. }),
        "the refused caller key ends the walk: no second member"
    );
    assert!(far.caller_key_refused(&t), "the cause is the refused key");
    assert_eq!(
        far.caller_carrier(&t).as_deref(),
        Some("x-api-key"),
        "the walk names the carrier"
    );
    assert!(
        far.credential_refused(&t),
        "no Retry-After is stated for it"
    );
    drop(far);
    assert_eq!(
        rig.table.opened.lock().unwrap().len(),
        1,
        "one upstream call"
    );
    assert_eq!(
        ports[0].calls.load(Ordering::SeqCst),
        1,
        "the key lent once"
    );
    assert_eq!(
        ports[1].calls.load(Ordering::SeqCst),
        0,
        "the second member is never lent the key"
    );
    let observed = rig.book.observed.lock().unwrap().clone();
    assert_eq!(
        observed,
        vec![(DestinationId::new(1), Outcome::RecordNothing)],
        "the caller's own rejected key records nothing against the member (T6 pin: one reading, member 1)"
    );
    // Core's own 401 for that cause (the answer `port_serve` gives a walk ended so): its published code and the
    // one sentence naming the carrier, never the upstream's body.
    let text = crate::cold::far_end::caller_key_refused_text("x-api-key");
    assert!(
        text.contains("`x-api-key`") && text.contains("BUSBAR-4073") && !text.contains("your key"),
        "{text}"
    );
    assert_eq!(
        crate::refusal::CoreRefusals::default()
            .for_core(0, busbar_plugin_abi::fail::refused::R_BAD_CREDENTIAL)
            .status,
        401
    );

    let control = rig_control_401().await;
    assert!(
        control
            .iter()
            .any(|(_, outcome)| *outcome == Outcome::HardDown),
        "control: the member's own refused credential is a hard-down: {control:?}"
    );
}

async fn rig_control_401() -> Vec<(DestinationId, Outcome)> {
    let r = rig(
        &[("a.test", Script::Answer(401, None, vec![b"no"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = far.next(&t).await;
    far.judged(&t, FAULT_HARD);
    drop(far);
    let observed = r.book.observed.lock().unwrap().clone();
    drop(r);
    observed
}

/// The breaker table's row itself: (Caller, 401/403 hard) and (Caller, 429 rate limit, P3) read as the caller's fault; every
/// other row as stated.
#[test]
fn phase_b_the_breaker_table_owner_column() {
    use busbar_kernel_breaker::classify::{owned_fault, CredentialOwner};
    assert_eq!(
        owned_fault(Some(WireFault::Hard), CredentialOwner::Caller),
        Some(WireFault::Caller)
    );
    assert_eq!(
        owned_fault(Some(WireFault::Hard), CredentialOwner::Operator),
        Some(WireFault::Hard)
    );
    assert_eq!(
        owned_fault(Some(WireFault::RateLimit), CredentialOwner::Caller),
        Some(WireFault::Caller),
        "P3: a 429 to the caller's own key is the caller's, never the shared member's"
    );
    assert_eq!(
        owned_fault(Some(WireFault::RateLimit), CredentialOwner::Operator),
        Some(WireFault::RateLimit)
    );
    for fault in [
        None,
        Some(WireFault::Transient),
        Some(WireFault::Caller),
        Some(WireFault::Healthy),
    ] {
        assert_eq!(owned_fault(fault, CredentialOwner::Caller), fault);
    }
}

/// INTERFACE-MOVE row 15 (b): EVERY caller carrier a plane declares, chosen or not, is withheld from the head
/// the plane is lent (so from every upstream request the plane builds); the admitted head the one resolution
/// point reads holds the chosen carrier's first line only (P1).
#[test]
fn phase_b_every_declared_caller_carrier_is_withheld_from_the_plane() {
    use crate::plane_driver::port::{HttpHead, HttpIn};
    crate::plane_driver::port::declare_carriers(["x-byok-chosen", "x-byok-unchosen"]);
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("x-byok-chosen", "sk-chosen"),
        ("X-BYOK-UNCHOSEN", "sk-unchosen"),
        ("x-byok-chosen", "sk-duplicate"),
        ("content-type", "application/json"),
    ] {
        headers.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_static(value),
        );
    }
    let http = HttpIn::new(
        HttpHead::Parts {
            method: "POST",
            uri: http::Uri::from_static("/v1/chat"),
            headers,
        },
        bytes::Bytes::new(),
        1,
    );
    let mut lent = Vec::new();
    http.each_header(|name, value| lent.push((name.to_owned(), value.to_vec())));
    assert_eq!(
        lent,
        vec![("content-type".to_owned(), b"application/json".to_vec())],
        "no declared caller carrier is lent to the plane"
    );
    let captured = http.caller_head(
        &[Box::from("x-byok-chosen")],
        crate::auth_bindings::caller_source::CallerUnit::default(),
    );
    let carrier = |field: &str| {
        crate::auth_bindings::caller_source::choose_carrier(
            &[busbar_ports::auth::DeclaredCarrier {
                place: busbar_ports::auth::CarrierPlace::Header,
                field: field.into(),
                scheme: None,
                proof: false,
            }],
            &[],
        )
        .unwrap()
    };
    assert_eq!(
        captured.presented(&carrier("x-byok-chosen")),
        Some(&b"sk-chosen"[..]),
        "the chosen carrier's first line, the one the gate's grammar reads (P1: a later line is never held)"
    );
    assert_eq!(captured.presented(&carrier("x-byok-unchosen")), None);
    assert_eq!(captured.presented(&carrier("content-type")), None);
}

/// Owed: doubled spaces and duplicate carrier lines have one defined reading (the gate's grammar): the first
/// line of the carrier, its value whole on a non-`authorization` field, the bearer token on `authorization`
/// past any run of spaces; a second line is never forwarded by accident.
#[tokio::test]
async fn phase_b_duplicate_lines_and_doubled_spaces_have_one_reading() {
    let mut head = http::HeaderMap::new();
    head.append(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer  {BUSBAR_KEY}")).unwrap(),
    );
    head.append(
        http::HeaderName::from_static("x-api-key"),
        http::HeaderValue::from_static("sk-first"),
    );
    head.append(
        http::HeaderName::from_static("x-api-key"),
        http::HeaderValue::from_static("sk-second"),
    );
    let (rig, ports) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
    let t = token();
    let far = rig.egress.unit(with_admitted_head(route(), &head));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    assert_eq!(
        *ports[0].lent.lock().unwrap(),
        vec![vec![b"sk-first".to_vec()]],
        "the first line, never the second, never the doubled-space Busbar key"
    );
}

/// The unit's admitted head never prints: its `Debug` states presence only.
#[test]
fn phase_b_the_admitted_head_never_prints() {
    let route = with_admitted_head(route(), &admitted());
    let printed = format!("{route:?}");
    assert!(
        !printed.contains(PROVIDER_KEY) && !printed.contains(BUSBAR_KEY),
        "{printed}"
    );
}

/// The attempt's owner is read from its source: a Caller-source native row and a caller-mode binding are the
/// caller's; a configured binding and an Operator row are the operator's.
#[test]
fn phase_b_the_attempt_owner_is_read_from_its_source() {
    let (binding, _) = caller_binding(0);
    let member = Member::new(DestinationId::new(1), "m0", 1);
    let credential = AttemptCredential::of(Some(&binding), POOL, &member);
    assert_eq!(credential.owner(Some(&binding)), CredentialOwner::Caller);
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let configured = r.egress.routes[&DestinationId::new(1)].auth.clone();
    let credential = AttemptCredential::of(configured.as_ref(), POOL, &member);
    assert_eq!(
        credential.owner(configured.as_ref()),
        CredentialOwner::Operator
    );
}

/// A recorder counting every counter series it is handed, keyed `name{label=value,..}`.
#[derive(Default)]
struct MetricCount(Mutex<std::collections::BTreeMap<String, Arc<AtomicU64>>>);

impl MetricCount {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for MetricCount {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// The WARN lines written while it is the thread's subscriber.
#[derive(Clone, Default)]
struct LogLines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogLines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogLines {
    /// How many written lines carry `needle`.
    fn carrying(&self, needle: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter(|line| line.contains(needle))
            .count()
    }
}

/// Designer 2A-sec T7, made able to fail (designer 2A-sec-B TC4): the dialled head of a Caller-source member never
/// holds the lane key. Beside the Caller set's member stands an Operator member of another set with its configured
/// credential (the rig's `Bearer`, `sk-test`), and the control proves that key is reachable in this rig (the
/// Operator unit is sent with it); the Caller unit never asks for it and no line it dials carries it, nor the
/// Busbar key the gate consumed.
#[tokio::test]
async fn t7_the_dialled_head_of_a_caller_member_never_holds_the_lane_key() {
    const LANE_KEY: &str = "sk-test";
    const LANE: &str = "lane";
    let mut rig = rig(
        &[
            ("a.test", Script::Answer(200, None, vec![b"ok"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    rig.table.secured.store(true, Ordering::SeqCst);
    let source = caller_source();
    rig.egress.caller_fields = crate::plane_driver::CallerRoutes::of([(POOL, &source)]);
    rig.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(caller_binding(0).0);
    let failover = || Failover {
        timeout_secs: 30,
        max_hops: 3,
        exclusions: Vec::new(),
    };
    let mut caller_set = MemberSet::new(POOL, vec![Member::new(DestinationId::new(1), "m0", 1)]);
    caller_set.set_failover(failover());
    let mut lane = MemberSet::new(LANE, vec![Member::new(DestinationId::new(2), "m1", 1)]);
    lane.set_failover(failover());
    rig.egress.member_sets.insert(POOL.into(), caller_set);
    rig.egress.member_sets.insert(LANE.into(), lane);
    let t = token();
    // The control: the Operator member beside the Caller one is sent with the lane key.
    let operator = rig.egress.unit(UnitRoute {
        member_set: LANE.into(),
        ..UnitRoute::default()
    });
    assert!(matches!(operator.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        operator.send(&t, request()).await,
        "the Operator attempt is sent"
    );
    let _ = drain(&operator, &t).await;
    {
        let opened = rig.table.opened.lock().unwrap();
        assert_eq!(opened.len(), 1, "the Operator member dialled once");
        assert!(
            opened[0]
                .1
                .iter()
                .any(|(_, value)| contains(value, LANE_KEY)),
            "control: the lane key is reachable in this rig"
        );
    }
    let asked = rig.auth.calls.load(Ordering::SeqCst);
    assert!(
        asked > 0,
        "control: the Operator attempt asked its credential"
    );
    // The Caller unit.
    let far = rig.egress.unit(admitted_route(route()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "the Caller attempt is sent");
    let _ = drain(&far, &t).await;
    assert_eq!(
        rig.auth.calls.load(Ordering::SeqCst),
        asked,
        "the lane's configured credential is never asked for a Caller attempt"
    );
    let opened = rig.table.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 2, "the Caller member dialled once");
    let (target, head, body, _) = &opened[1];
    assert!(target.contains("a.test"), "the Caller member's own dial");
    assert!(!target.contains(LANE_KEY) && !contains(body, LANE_KEY));
    for (name, value) in head {
        assert!(
            !contains(value, LANE_KEY) && !contains(value, BUSBAR_KEY),
            "the lane key or the Busbar key reached the far end in `{name}`"
        );
    }
}

/// BYOK-MODEL rule 9 (designer 2A-sec T5), by the work counter (`caller_source::caller_work`): a request on a
/// seat with no Caller-source member captures nothing of its head, whatever the head holds; the control, a seat
/// with one, captures once per request.
#[test]
fn t5_a_seat_with_no_caller_member_executes_nothing_of_this() {
    use crate::auth_bindings::caller_source::caller_work;
    use crate::plane_driver::port::{HttpHead, HttpIn};
    // What a walk of the seat's set `POOL` captures, as the seat's route making reads it (`PortEgress`: the route's
    // carriers fixed at assembly, `CallerRoutes::fields`, captured by `HttpIn::caller_head`).
    let captured = |egress: &Egress, http: &HttpIn| {
        egress
            .caller_fields
            .as_deref()
            .and_then(|routes| routes.fields(POOL))
            .map(|fields| {
                http.caller_head(
                    fields,
                    crate::auth_bindings::caller_source::CallerUnit::default(),
                )
            })
    };
    let http = || {
        HttpIn::new(
            HttpHead::Parts {
                method: "POST",
                uri: http::Uri::from_static("/v1/chat"),
                headers: admitted(),
            },
            bytes::Bytes::new(),
            1,
        )
    };
    let operator = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    assert!(
        operator.egress.caller_fields.is_none(),
        "assembly fixed no carrier"
    );
    let before = caller_work();
    for _ in 0..3 {
        assert!(
            captured(&operator.egress, &http()).is_none(),
            "nothing is captured"
        );
    }
    assert_eq!(
        caller_work() - before,
        0,
        "a seat with no Caller member does none of this"
    );
    let (caller, _) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
    let before = caller_work();
    assert!(captured(&caller.egress, &http()).is_some());
    assert_eq!(
        caller_work() - before,
        1,
        "control: a Caller seat captures once per request"
    );
}

/// Designer 2A-sec Q2/Q3 (byok audit, through the door): a Caller-source unit resolved by the far end writes
/// EXACTLY ONE `egress.caller_credential_used` row, under the unit's verified principal, naming the member set it
/// served, never the key; a second attempt of the same unit writes none; an Operator unit writes none.
#[tokio::test]
async fn q2_a_caller_unit_writes_one_audit_row_under_its_principal_naming_its_set() {
    use crate::auth_bindings::caller_source::{take_caller_audit_rows, CallerUnit};
    let _ = take_caller_audit_rows();
    let (caller, _) = caller_rig(&[
        ("a.test", Script::Answer(200, None, vec![b"ok"])),
        ("b.test", Script::Answer(200, None, vec![b"ok"])),
    ]);
    let base = route();
    let unit = CallerUnit {
        unit: base.unit.get(),
        principal: "alice".into(),
        set: POOL.into(),
    };
    let token = token();
    let far = caller.egress.unit(UnitRoute {
        subject: Some(Arc::from("alice")),
        admitted: Some(AdmittedHead::for_unit(admitted(), unit)),
        ..base
    });
    for attempt in 1..=2 {
        assert!(matches!(
            far.member(&token, attempt).await,
            Pick::Member { .. }
        ));
        assert!(far.send(&token, request()).await);
        let _ = drain(&far, &token).await;
    }
    drop(far);
    let rows = take_caller_audit_rows();
    assert_eq!(
        rows.len(),
        1,
        "one row per unit, a second attempt says nothing: {rows:?}"
    );
    assert_eq!(rows[0].1, "alice", "under the unit's verified principal");
    assert!(
        rows[0].0.contains("source=caller") && rows[0].0.contains(&format!("set={POOL}")),
        "the row names its source and its member set: {rows:?}"
    );
    assert!(!rows[0].0.contains(PROVIDER_KEY), "never the key: {rows:?}");

    let operator = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let far = operator.egress.unit(admitted_route(route()));
    assert!(matches!(far.member(&token, 1).await, Pick::Member { .. }));
    assert!(far.send(&token, request()).await);
    let _ = drain(&far, &token).await;
    drop(far);
    assert!(
        take_caller_audit_rows().is_empty(),
        "an Operator unit writes no caller row"
    );
}

/// Designer 2A-sec Q2: two callers' different keys are told apart by their rows' fingerprints (one generation).
#[tokio::test]
async fn q2_two_callers_keys_are_told_apart_by_their_fingerprints() {
    use crate::auth_bindings::caller_source::{
        bind_fingerprint_key, take_caller_audit_rows, CallerUnit, FingerprintKey,
    };
    bind_fingerprint_key(FingerprintKey::new(
        busbar_contract::redacted::Secret::new([9u8; 32]),
        "g-test",
    ));
    let _ = take_caller_audit_rows();
    let mut prints = Vec::new();
    for key in ["sk-caller-one-0123456789", "sk-caller-two-9876543210"] {
        let (caller, _) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
        let mut head = http::HeaderMap::new();
        head.insert(
            http::HeaderName::from_static("x-api-key"),
            http::HeaderValue::from_static(key),
        );
        let base = route();
        let unit = CallerUnit {
            unit: base.unit.get(),
            principal: "anonymous".into(),
            set: POOL.into(),
        };
        let token = token();
        let far = caller.egress.unit(UnitRoute {
            admitted: Some(AdmittedHead::for_unit(head, unit)),
            ..base
        });
        assert!(matches!(far.member(&token, 1).await, Pick::Member { .. }));
        assert!(far.send(&token, request()).await);
        let _ = drain(&far, &token).await;
        drop(far);
        let rows = take_caller_audit_rows();
        assert_eq!(rows.len(), 1, "{rows:?}");
        let print = rows[0]
            .0
            .split(' ')
            .find(|word| word.starts_with("fp="))
            .unwrap_or_else(|| panic!("a bound key fingerprints: {rows:?}"))
            .to_owned();
        assert!(!rows[0].0.contains(key), "never the key: {rows:?}");
        prints.push(print);
    }
    assert_ne!(prints[0], prints[1], "two keys, two fingerprints");
}

/// Designer 2A-sec-B RB2 and its ruling (16:32): the upstream refusing the caller's own key (401/403) ENDS the
/// walk: the same key at the next member of the same provider is the same refusal, so one upstream call, never N.
/// And the refusal is not silent: it is counted (cause `refused`) and takes the set's windowed audit row, as an
/// absent key does.
#[tokio::test]
async fn rb2_a_refused_caller_key_ends_the_walk_after_one_upstream_call_counted_and_audited() {
    let counted = MetricCount::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let lines = LogLines::default();
    let writer = lines.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    let (caller, _) = caller_rig(&[
        ("a.test", Script::Headed(401, Some(WireFault::Hard), b"")),
        ("b.test", Script::Headed(401, Some(WireFault::Hard), b"")),
    ]);
    let t = token();
    let far = caller.egress.unit(with_admitted_head(route(), &admitted()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    assert!(
        matches!(far.member(&t, 2).await, Pick::Exhausted { .. }),
        "a refused caller key ends the walk"
    );
    drop(far);
    assert_eq!(
        caller.table.opened.lock().unwrap().len(),
        1,
        "one upstream call, never one per member"
    );
    assert_eq!(
        counted.get("busbar_caller_credential_refused_total{cause=refused}"),
        1,
        "the refused key is counted"
    );
    assert_eq!(
        lines.carrying("egress.caller_credential_refused"),
        1,
        "and takes the set's windowed row"
    );
}

/// RC2 (designer 2A-sec-B 16:32): the refusal latch of a Caller-source set is found by assembly, never by a
/// process-wide fallback: an egress whose Caller-source binding's set has no route of its own (no carriers, no
/// latch) is refused when it is assembled, naming the set; with the route it is accepted.
#[test]
fn rc2_an_egress_with_a_caller_set_it_holds_no_route_for_is_refused_at_assembly() {
    let (mut rig, _) = caller_rig(&[("a.test", Script::Answer(200, None, vec![b"ok"]))]);
    assert_eq!(rig.egress.caller_routes_cover(), Ok(()), "control: routed");
    rig.egress.caller_fields = None;
    let refused = rig.egress.caller_routes_cover();
    assert!(refused.is_err(), "a Caller set with no route is refused");
    let refused = refused.unwrap_err();
    assert!(refused.contains(&format!("`{POOL}`")), "{refused}");
    let source = caller_source();
    rig.egress.caller_fields = crate::plane_driver::CallerRoutes::of([("another-set", &source)]);
    assert!(
        rig.egress.caller_routes_cover().is_err(),
        "a route of another set does not cover it"
    );
}

/// RC4 (designer 2A-sec-B 16:32), the (Caller, 429) row on a Connection-source member, proven intended: its credential
/// is the verified caller's own stored grant (`upstream_credentials: connection`), so a 429 throttles that caller's
/// grant, never the member every other caller shares; the breaker reads it as the caller's (no member fault), as it
/// reads a Caller source's. The control: the same 429 on an Operator source is the member's transient fault.
#[test]
fn rc4_a_connection_source_429_is_its_callers_never_a_member_fault() {
    use busbar_kernel_breaker::classify::{classify, owned_fault, Disposition, Reading};
    // A native binding never holds a Connection source (`NativeBinding::new` refuses it: grant provenance is a
    // separately held activation; the caller-mode route binding serves it), so the owner column is read from the
    // source itself, as every binding of a source reads it (`NativeBinding::owner`).
    let source = crate::auth_bindings::caller_source::UpstreamCredentialSource::Connection;
    assert_eq!(source.owner(), CredentialOwner::Caller);
    assert_eq!(
        classify(Reading::Answered(owned_fault(
            Some(WireFault::RateLimit),
            source.owner()
        ))),
        Disposition::ClientFault,
        "a Connection-source 429 is its caller's grant's throttle"
    );
    assert_eq!(
        classify(Reading::Answered(owned_fault(
            Some(WireFault::RateLimit),
            CredentialOwner::Operator
        ))),
        Disposition::TransientUpstream,
        "control: on the operator's own key it is the member's"
    );
}

/// RC1 (designer 2A-sec-B 16:32), the debug-independent guard: a walk keeps the head its first set captured when it
/// spills, so a spill target must never receive it. Assembly refuses a Caller set falling back to an Operator set
/// (B1, 3184); here the rig builds that spill anyway, and the Operator member it reaches is lent nothing of the
/// capture: it presents its own configured key, and no line it is sent carries the caller's provider key or the
/// Busbar key.
#[tokio::test]
async fn rc1_a_spill_target_never_receives_the_walks_capture() {
    let mut r = fallback_rig(
        &[
            ("a.test", Script::Refused),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        "fb",
    );
    r.table.secured.store(true, Ordering::SeqCst);
    let source = caller_source();
    r.egress.caller_fields = crate::plane_driver::CallerRoutes::of([(POOL, &source)]);
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(caller_binding(0).0);
    let t = token();
    let far = r.egress.unit(admitted_route(route()));
    assert!(
        !attempt(&far, &t, 1).await,
        "m0, the Caller member, refuses its dial"
    );
    assert!(
        attempt(&far, &t, 2).await,
        "m1, the fallback's Operator member, is sent"
    );
    drop(far);
    let opened = r.table.opened.lock().unwrap().clone();
    let (_, head, body, _) = opened
        .iter()
        .find(|(target, ..)| target.contains("b.test"))
        .expect("the spill target was dialled");
    assert!(!contains(body, PROVIDER_KEY) && !contains(body, BUSBAR_KEY));
    for (name, value) in head {
        assert!(
            !contains(value, PROVIDER_KEY) && !contains(value, BUSBAR_KEY),
            "the walk's capture reached the spill target in `{name}`"
        );
    }
    assert!(
        head.iter().any(|(_, value)| contains(value, "sk-test")),
        "the spill target presents its own configured key"
    );
}

/// m1 (designer 2A-sec 21:33): dev's `a_fallback_members_passthrough_refusal_names_the_member_set_it_came_from`
/// (aa8135b663, the old passthrough-flag shape) restated on the Caller-source shape: a Caller member reached by
/// `on_exhausted: fallback` and refused (no key on its carrier) is counted, and audited under ITS set's latch: the
/// fallback set's latch takes the row and the WARN line names that set; the request's own set's latch is untouched.
/// It is refused before its dial: only the request's own member was dialled.
#[tokio::test]
async fn m1_a_fallback_caller_members_refusal_is_counted_and_audited_under_its_own_sets_latch() {
    const FALLBACK: &str = "byok-m1-fallback-set";
    let counted = MetricCount::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let lines = WarnLines::default();
    let _logging = lines.subscribe();
    let mut r = fallback_rig(
        &[("a.test", Script::Refused), ("b.test", Script::Refused)],
        FALLBACK,
    );
    r.table.secured.store(true, Ordering::SeqCst);
    let source = caller_source();
    // Both sets are Caller routes, each with its own latch, so a row under the wrong set's latch would show.
    r.egress.caller_fields =
        crate::plane_driver::CallerRoutes::of([(POOL, &source), (FALLBACK, &source)]);
    r.egress
        .routes
        .get_mut(&DestinationId::new(2))
        .unwrap()
        .auth = Some(caller_binding_in(FALLBACK, 1).0);
    // The caller presented the Busbar key only: no key on the Caller member's carrier.
    let mut head = http::HeaderMap::new();
    head.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {BUSBAR_KEY}")).unwrap(),
    );
    let t = token();
    let far = r.egress.unit(with_admitted_head(route(), &head));
    assert!(
        !attempt(&far, &t, 1).await,
        "m0, the request's own, refuses its dial"
    );
    assert!(
        !attempt(&far, &t, 2).await,
        "m1, the fallback's Caller member, is refused before the dial"
    );
    assert_eq!(
        far.caller_carrier(&t).as_deref(),
        Some("x-api-key"),
        "the refusal names the Caller member's carrier"
    );
    drop(far);
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "only m0 was dialled"
    );
    assert_eq!(
        counted.get("busbar_caller_credential_refused_total{cause=absent}"),
        1,
        "the fallback member's refusal is counted"
    );
    let routes = r
        .egress
        .caller_fields
        .as_deref()
        .expect("the Caller routes");
    let minute = |set: &str| {
        routes
            .refusals(set)
            .expect("a Caller route")
            .minute
            .load(Ordering::Relaxed)
    };
    assert_ne!(
        minute(FALLBACK),
        0,
        "the fallback set's own latch took the row"
    );
    assert_eq!(
        minute(POOL),
        0,
        "the request's own set's latch is untouched"
    );
    assert_eq!(
        lines
            .carrying(&["egress.caller_credential_refused", FALLBACK])
            .len(),
        1,
        "the refusal's line names the fallback member set: {:?}",
        lines.carrying(&["egress.caller_credential_refused"])
    );
}

/// RC7 (designer 2A-sec-B 16:32), the upstream-refusal path through a real walk: an upstream answering 403 to the
/// caller's own key (read hard) ends the walk after ONE upstream call; the walk names the carrier and states the
/// cause the 401 carries as BUSBAR-4073 (`caller_key_refused`), states no Retry-After (`credential_refused`),
/// counts the refusal (cause `refused`) and charges the member no hard-down.
#[tokio::test]
async fn rc7_an_upstream_403_to_the_callers_key_ends_the_walk_naming_the_carrier() {
    let counted = MetricCount::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let (caller, _) = caller_rig(&[
        ("a.test", Script::Headed(403, Some(WireFault::Hard), b"")),
        ("b.test", Script::Headed(403, Some(WireFault::Hard), b"")),
    ]);
    let t = token();
    let far = caller.egress.unit(with_admitted_head(route(), &admitted()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let _ = drain(&far, &t).await;
    assert!(
        matches!(far.member(&t, 2).await, Pick::Exhausted { .. }),
        "a refused caller key ends the walk"
    );
    assert!(far.caller_key_refused(&t), "the cause is the refused key");
    assert_eq!(far.caller_carrier(&t).as_deref(), Some("x-api-key"));
    assert!(
        far.credential_refused(&t),
        "no Retry-After is stated for it"
    );
    drop(far);
    assert_eq!(
        caller.table.opened.lock().unwrap().len(),
        1,
        "one upstream call"
    );
    assert_eq!(
        counted.get("busbar_caller_credential_refused_total{cause=refused}"),
        1
    );
    assert!(
        caller
            .book
            .observed
            .lock()
            .unwrap()
            .iter()
            .all(|(_, outcome)| *outcome != Outcome::HardDown),
        "the caller's refused key charges the member no hard-down"
    );
}
