// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE MEMBER CREDENTIAL'S CUSTODY AT THE FAR END (LEDGER S-R15, S-R13; restored from the deleted root
//! `door_steps` tests on the native binding that replaced the per-hop one).
//!
//! S-R15: a member whose credential cannot be resolved refuses the unit before anything is dialled or presented.
//! What crosses toward the plane, which renders the caller's answer, is one fixed class (the unsent reason and
//! the credential-refused mark), identical whatever source failed and however it failed; none of the operator's
//! text (the source kind, the path, the environment name) has anywhere to ride. The operator's own report of
//! the failure names the member.
//!
//! S-R13: no line the binding can render carries the secret: the binding, its spec, the credential it mints and
//! the selection rows render no Debug line at all; the head the credential is appended to and the value's own
//! buffer render their sizes only; and every report the binding writes (a failure, a recovery) carries neither
//! the value nor its digest.

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::R_NOT_FOUND;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::auth::{
    AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify,
};
use busbar_ports::{CallCx, PortError};

use super::*;
use crate::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeCredential, NativeRouteBindings, SelectedCredential,
    SelectedRouteKey,
};
use crate::custody::{CredCache, CredPolicy};
use crate::refresh::Report;

/// The value the source holds when it answers.
const SECRET: &str = "SUPER-SECRET-VALUE-7d1f0c";

/// What the source answers each mint, in order; the last answer repeats.
#[derive(Clone, Copy)]
enum Source {
    /// The value.
    Value,
    /// An outage whose text is the operator's own words about where the value lives.
    Outage(&'static str),
    /// A definitive not-found whose text is the operator's own words about where the value lives.
    NotFound(&'static str),
}

/// A native auth port standing for the member's credential source.
struct SourcePort {
    script: Mutex<VecDeque<Source>>,
    last: Mutex<Source>,
    calls: AtomicUsize,
}

fn source(answers: &[Source]) -> Arc<SourcePort> {
    Arc::new(SourcePort {
        script: Mutex::new(answers.iter().copied().collect()),
        last: Mutex::new(answers[0]),
        calls: AtomicUsize::new(0),
    })
}

impl SourcePort {
    fn next(&self) -> Source {
        let mut last = self.last.lock().unwrap();
        if let Some(answer) = self.script.lock().unwrap().pop_front() {
            *last = answer;
        }
        *last
    }
}

fn not_declared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))
    })
}

impl AuthPort for SourcePort {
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
        Verify::Done(Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        )))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        not_declared()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        not_declared()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        not_declared()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.next() {
                Source::Value => Ok(OutboundAnswer {
                    headers: vec![(
                        "authorization".into(),
                        SecureVec::from(format!("Bearer {SECRET}").as_bytes()),
                    )],
                    query: Vec::new(),
                    cache_s: 600,
                    grant_update: None,
                    chain_seed: None,
                }),
                Source::Outage(text) => Err(PortError::Failed {
                    code: F_UNAVAILABLE,
                    text: text.into(),
                    retry_after_s: None,
                    backend_status: None,
                    error: None,
                }),
                Source::NotFound(text) => Err(PortError::Refused {
                    code: R_NOT_FOUND,
                    text: text.into(),
                    error: None,
                }),
            }
        })
    }
}

/// Every line and audit record a binding reported, as text.
#[derive(Default)]
struct Reported {
    lines: Mutex<Vec<String>>,
}

impl Reported {
    fn leak() -> &'static Reported {
        Box::leak(Box::default())
    }
    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

impl Report for Reported {
    fn diag(
        &self,
        diag: &'static crate::diagnostics::Diagnostic,
        level: tracing::Level,
        message: &str,
        fields: &[(&'static str, String)],
    ) {
        self.lines
            .lock()
            .unwrap()
            .push(format!("{} {level} {message} {fields:?}", diag.code));
    }
    fn info(&self, message: &str, fields: &[(&'static str, String)]) {
        self.lines
            .lock()
            .unwrap()
            .push(format!("info {message} {fields:?}"));
    }
    fn audit(&self, action: &str, resource: &str, outcome: &'static str) {
        self.lines
            .lock()
            .unwrap()
            .push(format!("audit {action} {resource} {outcome}"));
    }
}

/// The selected row of pool `p`, member `m0`, destination 1, on auth instance 21, reporting to `report`.
fn spec() -> NativeBindingSpec {
    NativeBindingSpec {
        key: SelectedRouteKey {
            plane: "plane".into(),
            member_set: "p".into(),
            member: "m0".into(),
        },
        destination: DestinationId::new(1),
        upstream: "provider".into(),
        auth_instance: 21,
        credential_namespace: 1,
        style_flags: 0,
        source: crate::auth_bindings::caller_source::UpstreamCredentialSource::Operator,
        cache_max_s: None,
    }
}

/// A cache that lets a failed mint be tried again at once and mints as often as asked.
fn cache() -> Arc<CredCache> {
    let mut policy = CredPolicy::DEFAULT;
    policy.min_mint_interval_s = 0;
    Arc::new(CredCache::new(
        policy,
        |_, _| crate::retry::Retry::After(Duration::ZERO),
        |_, _| {},
    ))
}

fn binding(port: Arc<SourcePort>, report: &'static Reported) -> Arc<NativeBinding> {
    Arc::new(NativeBinding::reporting(spec(), port, cache(), report).expect("the binding"))
}

/// What the plane is handed about a unit whose member's credential could not be presented: the attempt's
/// answer, the unit's unsent reason and its credential-refused mark.
type CallerView = (bool, Option<RefusalCode>, bool);

/// One unit on `p`/`m0` through a member whose credential comes from `port`: what the plane is handed, and
/// whether anything was dialled.
async fn one_unit(port: Arc<SourcePort>, report: &'static Reported) -> (CallerView, bool) {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.table.secured.store(true, Ordering::SeqCst);
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            "p".into(),
            "m0".into(),
            DestinationId::new(1),
            SelectedCredential::Required(binding(port, report)),
        )])
        .unwrap(),
    ));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let sent = far.send(&t, request()).await;
    let view = (sent, far.unsent(&t), far.credential_refused(&t));
    let dialled = !r.table.opened.lock().unwrap().is_empty();
    assert_eq!(
        r.auth.calls.load(Ordering::SeqCst),
        0,
        "no other credential path is asked"
    );
    (view, dialled)
}

/// The operator's words about where each source keeps the value: none may reach the caller.
const OPERATOR_TEXT: [&str; 2] = [
    "env EXAMPLE_API_KEY is not set in the process environment",
    "file /etc/busbar/secrets/provider.key does not exist",
];

// cut/TESTS.tsv:529 (LEDGER S-R15)
#[tokio::test]
async fn a_credential_that_cannot_be_presented_reaches_the_caller_as_a_fixed_class_refusal() {
    let mut views = Vec::new();
    for port in [
        source(&[Source::Outage(OPERATOR_TEXT[0])]),
        source(&[Source::NotFound(OPERATOR_TEXT[1])]),
        source(&[Source::NotFound(OPERATOR_TEXT[0])]),
        source(&[Source::Outage(OPERATOR_TEXT[1])]),
    ] {
        let (view, dialled) = one_unit(Arc::clone(&port), Reported::leak()).await;
        assert!(
            !dialled,
            "a member whose credential cannot be presented dials nothing"
        );
        assert_eq!(
            port.calls.load(Ordering::SeqCst),
            1,
            "its source was asked once"
        );
        views.push(view);
    }
    assert_eq!(
        views[0],
        (false, Some(RefusalCode::UnsentAuthFailed), true),
        "the unit is refused before any byte, as a credential refusal"
    );
    assert!(
        views.iter().all(|view| *view == views[0]),
        "the caller's refusal is one fixed class whatever source failed and however: {views:?}"
    );
    let rendered = format!("{views:?}");
    for text in OPERATOR_TEXT {
        for word in text.split(' ').filter(|word| word.len() > 3) {
            assert!(
                !rendered.contains(word),
                "the caller's refusal carries the operator's `{word}`: {rendered}"
            );
        }
    }
}

// cut-root/TESTS.tsv:303 (LEDGER S-R15)
#[tokio::test]
async fn an_unresolvable_credential_fails_closed_and_names_the_member() {
    let port = source(&[Source::Outage(OPERATOR_TEXT[0])]);
    let report = Reported::leak();
    let (view, dialled) = one_unit(Arc::clone(&port), report).await;
    assert_eq!(view, (false, Some(RefusalCode::UnsentAuthFailed), true));
    assert!(!dialled, "fails closed: nothing dialled, nothing presented");
    let lines = report.lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("(\"member\", \"m0\")")
                && line.contains("(\"member_set\", \"p\")")
                && line.contains("(\"plane\", \"plane\")")),
        "the operator's report names the member whose credential failed: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("audit ") && line.contains("member:plane/p/m0")),
        "and its audit record names it: {lines:?}"
    );
}

/// Whether `T` renders a Debug line: an inherent method on [`Renders`] exists only where `T: Debug`, and method
/// resolution falls back to [`RendersNothing`]'s otherwise.
struct Renders<T>(std::marker::PhantomData<T>);
trait RendersNothing {
    fn debug_line(&self) -> bool {
        false
    }
}
impl<T> RendersNothing for Renders<T> {}
impl<T: std::fmt::Debug> Renders<T> {
    fn debug_line(&self) -> bool {
        true
    }
}

// cut-root/TESTS.tsv:312 (LEDGER S-R13)
#[tokio::test(start_paused = true)]
async fn the_per_hop_binding_never_renders_the_secret_in_a_debug_line() {
    assert!(
        Renders::<SelectedRouteKey>(std::marker::PhantomData).debug_line(),
        "the probe's control: the selected row's key (names only) does render"
    );
    assert!(
        !Renders::<NativeBinding>(std::marker::PhantomData).debug_line(),
        "the binding renders no Debug line"
    );
    assert!(!Renders::<NativeBindingSpec>(std::marker::PhantomData).debug_line());
    assert!(!Renders::<NativeCredential>(std::marker::PhantomData).debug_line());
    assert!(!Renders::<OutboundAnswer>(std::marker::PhantomData).debug_line());
    assert!(!Renders::<SelectedCredential>(std::marker::PhantomData).debug_line());
    assert!(!Renders::<NativeRouteBindings>(std::marker::PhantomData).debug_line());

    let digest = busbar_contract::crypto::sha256(SECRET.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let leaks = |rendered: &str| {
        rendered.contains(SECRET)
            || rendered.contains(&hex)
            || rendered.contains(&format!("{:?}", &digest[..4]))
    };

    // A failure, then the value, then a recovery: every report the binding writes on the way.
    let report = Reported::leak();
    let port = source(&[Source::Outage(OPERATOR_TEXT[0]), Source::Value]);
    let binding = binding(Arc::clone(&port), report);
    let input = UpstreamIn {
        method: "POST",
        url: "https://a.test/chat",
        headers: busbar_ports::auth::Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    };
    let cx = || CallCx {
        deadline: std::time::Instant::now() + Duration::from_secs(10),
        request_id: 1,
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    assert!(
        binding.credential(cx(), &input, None).await.is_err(),
        "the outage"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let credential = binding
        .credential(cx(), &input, None)
        .await
        .expect("the value after the outage");
    assert_eq!(port.calls.load(Ordering::SeqCst), 2);
    let value = &credential.answer().headers[0].1;
    assert_eq!(
        value.as_ref(),
        format!("Bearer {SECRET}").as_bytes(),
        "the value is the source's"
    );
    let value_line = format!("{value:?}");
    assert!(
        !leaks(&value_line),
        "the value's buffer rendered it: {value_line}"
    );

    let mut head = busbar_contract::conn::OwnedHead::with_capacity(1);
    credential.append_to(&mut head);
    let head_line = format!("{head:?}");
    assert!(
        !leaks(&head_line),
        "the head it rides in rendered it: {head_line}"
    );
    assert!(
        head.view()
            .into_iter()
            .any(|(name, value)| name == "authorization"
                && value == format!("Bearer {SECRET}").as_bytes()),
        "the head carries the value (so the renderings above had it to leak)"
    );

    let lines = report.lines();
    assert!(
        lines.iter().any(|line| line.starts_with("info ")),
        "the recovery was reported: {lines:?}"
    );
    assert!(lines.len() >= 2, "the failure and the recovery: {lines:?}");
    for line in &lines {
        assert!(
            !leaks(line),
            "a report rendered the secret or its digest: {line}"
        );
    }
}

/// C9-T3 ONE-PRESENTATION: an attempt that is sent presents its member's credential once. The source is asked
/// once, no other credential path is asked, and the head that is dialled carries the credential once.
#[tokio::test]
async fn a_sent_attempt_presents_its_credential_once() {
    let port = source(&[Source::Value]);
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.table.secured.store(true, Ordering::SeqCst);
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            "p".into(),
            "m0".into(),
            DestinationId::new(1),
            SelectedCredential::Required(binding(Arc::clone(&port), Reported::leak())),
        )])
        .unwrap(),
    ));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "the attempt is sent");
    assert_eq!(
        port.calls.load(Ordering::SeqCst),
        1,
        "the member's credential is presented once for the attempt"
    );
    assert_eq!(
        r.auth.calls.load(Ordering::SeqCst),
        0,
        "no other credential path is asked"
    );
    let opened = r.table.opened.lock().unwrap();
    assert_eq!(opened.len(), 1, "one dial for one attempt");
    assert_eq!(
        opened[0]
            .1
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .count(),
        1,
        "the dialled head carries the credential once"
    );
}
