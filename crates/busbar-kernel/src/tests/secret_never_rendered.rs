// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A MEMBER'S SECRET IS NEVER RENDERED (PROOF-069, P1 W2 security; the four owed rows).
//!
//! 1. A secret an operator pastes where its REFERENCE belongs is refused at load, in every key of an upstream
//!    entry that takes a reference, and the refusal names the member and the key and never repeats the secret.
//! 2. The per-hop (native) binding, the credential it mints, the row that selects it and the route that carries
//!    it render no Debug line; the minted value's buffer renders without the secret, and no report the binding
//!    writes carries the value or its digest.
//! 3. A base URL's userinfo is never sent: an upstream URL carrying one is refused at load (so nothing dials it)
//!    naming the member and never the user or the password; a provider base URL is dialled with it stripped,
//!    and the lane that holds it renders no URL.
//! 4. A member whose upstream credential cannot be resolved fails closed: no credential is presented, no other
//!    member's credential is selected in its place, and the operator's report names the member.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::dest::DestinationId;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::R_NOT_FOUND;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::auth::{
    AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify,
};
use busbar_ports::{CallCx, PortError};

use crate::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeCredential, NativeRouteBindings, SelectedCredential,
    SelectedRouteKey,
};
use crate::custody::{CredCache, CredPolicy};
use crate::plane_driver::route_input::LaneInput;
use crate::plane_driver::{AuthBinding, MemberRoute};
use crate::refresh::Report;

/// The value the member's credential source holds.
const SECRET: &str = "sk-live-4f9QzX7pL2mV8rT1";

/// The operator's words about where the value lives (a failing source's text).
const OPERATOR_TEXT: &str = "env EXAMPLE_API_KEY is not set in the process environment";

/// Whether `T` renders a Debug line: the inherent method exists only where `T: Debug`; method resolution falls
/// back to [`RendersNothing`]'s otherwise.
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

/// The probe at a concrete type (inside a generic function `T: Debug` is unknown and the fallback always wins).
macro_rules! renders {
    ($t:ty) => {
        Renders::<$t>(std::marker::PhantomData).debug_line()
    };
}

/// What the member's credential source answers each mint, in order; the last answer repeats.
#[derive(Clone, Copy)]
enum Source {
    Value,
    Outage,
    NotFound,
}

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
                Source::Outage => Err(PortError::Failed {
                    code: F_UNAVAILABLE,
                    text: OPERATOR_TEXT.into(),
                    retry_after_s: None,
                    backend_status: None,
                    error: None,
                }),
                Source::NotFound => Err(PortError::Refused {
                    code: R_NOT_FOUND,
                    text: OPERATOR_TEXT.into(),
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

/// The selected row of plane `plane`, pool `p`, member `m0`, destination 1, on auth instance 21.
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

/// A cache that lets a failed mint be tried again at once.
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

fn cx() -> CallCx {
    CallCx {
        deadline: std::time::Instant::now() + Duration::from_secs(10),
        request_id: 1,
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn input() -> UpstreamIn<'static> {
    UpstreamIn {
        method: "POST",
        url: "https://a.test/chat",
        headers: busbar_ports::auth::Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    }
}

/// Whether `rendered` carries the secret, its SHA-256 (hex) or the digest's leading bytes.
fn leaks(rendered: &str) -> bool {
    let digest = busbar_contract::crypto::sha256(SECRET.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    rendered.contains(SECRET)
        || rendered.contains(&hex)
        || rendered.contains(&format!("{:?}", &digest[..4]))
}

/// `plane`'s registrations under `/servers/*`, as the operator wrote them in YAML: Err = every refusal.
fn declared(yaml: &str) -> Result<crate::upstreams::Declared, Vec<String>> {
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(yaml).expect("the operator's YAML parses");
    let authored = busbar_contract::secure::SecureJson::from_value(
        &busbar_contract::json::to_value(&doc).expect("as JSON"),
    )
    .expect("in custody");
    crate::upstreams::declared(
        "plane",
        &authored,
        &["/servers/*"],
        &crate::plugin_config::upstream_anchor,
    )
}

// Row 1.
#[test]
fn a_secret_pasted_as_its_reference_is_refused_and_never_rendered_in_the_refusal() {
    let pasted = [
        SECRET.to_string(),
        format!("'{SECRET}'"),
        format!("{{{SECRET}}}"),
        format!("{{{SECRET}: {{file: /x}}}}"),
        format!("{{env: {{{SECRET}: 1}}}}"),
        format!("{{file: [{SECRET}]}}"),
        format!("{{module: file, settings: {SECRET}}}"),
        format!("{{module: [{SECRET}]}}"),
        format!("{{template: {SECRET}}}"),
    ];
    for secret in &pasted {
        // Every key of an upstream entry that takes a reference: the auth forms, the client identity the TLS
        // handshake presents, and the environment a stdio upstream is spawned with.
        for (key, member) in [
            (
                "auth.bearer",
                format!("{{url: 'https://agent.vendor/planner', auth: {{bearer: {secret}}}}}"),
            ),
            (
                "auth.api_key.secret",
                format!(
                    "{{url: 'https://agent.vendor/planner', auth: {{api_key: {{header: x-example-key, secret: \
                     {secret}}}}}}}"
                ),
            ),
            (
                "auth.token_exchange.subject_token",
                format!(
                    "{{url: 'https://agent.vendor/planner', auth: {{token_exchange: {{token_url: \
                     'https://idp.vendor/token', resource: 'https://agent.vendor', subject_token: {secret}}}}}}}"
                ),
            ),
            (
                "tls.client_identity",
                format!(
                    "{{url: 'https://agent.vendor/planner', tls: {{client_identity: {secret}}}}}"
                ),
            ),
            (
                "command.env.API_KEY",
                format!("{{command: {{argv: [/opt/tool/server], env: {{API_KEY: {secret}}}}}}}"),
            ),
        ] {
            let yaml = format!("servers: {{planner: {member}}}");
            let refused = declared(&yaml)
                .err()
                .unwrap_or_else(|| panic!("`{key}: {secret}` is refused at load"));
            for line in &refused {
                assert!(
                    !leaks(line),
                    "the refusal for `{key}: {secret}` renders the secret: {line}"
                );
            }
            assert!(
                refused
                    .iter()
                    .any(|line| line.contains("plane/servers/planner") && line.contains(key)),
                "the refusal for `{key}: {secret}` names the member and the key: {refused:?}"
            );
        }
    }
}

// Row 2.
#[tokio::test(start_paused = true)]
async fn the_per_hop_binding_and_the_route_carrying_it_secret_never_rendered_in_debug() {
    assert!(
        renders!(SelectedRouteKey),
        "the probe's control: the selected row's key (names only) renders"
    );
    assert!(
        !renders!(NativeBinding),
        "the binding renders no Debug line"
    );
    assert!(!renders!(NativeBindingSpec));
    assert!(!renders!(NativeCredential));
    assert!(!renders!(SelectedCredential));
    assert!(!renders!(NativeRouteBindings));
    assert!(!renders!(OutboundAnswer));
    assert!(
        !renders!(AuthBinding),
        "the route's auth binding renders no Debug line"
    );
    assert!(
        !renders!(MemberRoute),
        "the member route that carries the binding renders no Debug line"
    );

    // An outage, then the value: every report the binding writes on the way, and the value's own buffer.
    let report = Reported::leak();
    let port = source(&[Source::Outage, Source::Value]);
    let binding = binding(Arc::clone(&port), report);
    assert!(
        binding.credential(cx(), &input(), None).await.is_err(),
        "the outage"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let credential = binding
        .credential(cx(), &input(), None)
        .await
        .expect("the value after the outage");
    let value = &credential.answer().headers[0].1;
    assert_eq!(
        value.as_ref(),
        format!("Bearer {SECRET}").as_bytes(),
        "the value is the source's"
    );
    for rendered in [format!("{value:?}"), format!("{value:#?}")] {
        assert!(
            !leaks(&rendered),
            "the value's buffer renders it: {rendered}"
        );
    }
    let lines = report.lines();
    assert!(!lines.is_empty(), "the binding reported the outage");
    for line in &lines {
        assert!(!leaks(line), "a report renders the value: {line}");
    }
}

// Row 3.
#[test]
fn a_base_url_userinfo_is_stripped_never_sent_and_its_secret_never_rendered() {
    const USER: &str = "svc-user-91c2";
    const PASS: &str = "pw-s3cr3t-b7e4";
    // Every scheme an upstream may name, with a user and a password, a user alone, and a password holding `@`.
    for scheme in ["http", "https", "ws", "wss"] {
        for userinfo in [
            format!("{USER}:{PASS}@"),
            format!("{USER}@"),
            format!("{USER}:{PASS}@x@"),
        ] {
            let url = format!("{scheme}://{userinfo}agent.vendor:8443/planner");
            let refused = declared(&format!("servers: {{planner: {{url: '{url}'}}}}"))
                .err()
                .unwrap_or_else(|| panic!("`url: {url}` is refused at load: nothing dials it"));
            for line in &refused {
                assert!(
                    !line.contains(USER) && !line.contains(PASS),
                    "the refusal for `{url}` renders its userinfo: {line}"
                );
            }
            assert!(
                refused.iter().any(|line| line.contains("plane/servers/planner")
                    && line.contains("userinfo")),
                "the refusal for `{url}` names the member and the reason: {refused:?}"
            );
        }
    }

    // A provider's base URL is dialled as the build's lane holds it: trailing slash trimmed, userinfo stripped
    // (`appbuild`), and the lane renders no URL at all.
    let written = format!("https://{USER}:{PASS}@api.vendor.test:8443/v1/");
    let dialled = busbar_kernel_egress::trust::net::strip_userinfo(written.trim_end_matches('/'))
        .into_owned();
    assert_eq!(dialled, "https://api.vendor.test:8443/v1");
    let lane = LaneInput {
        member: "m0".into(),
        provider: "provider".into(),
        base_url: dialled,
        max_concurrent: 1,
    };
    for rendered in [format!("{lane:?}"), format!("{lane:#?}")] {
        assert!(
            !rendered.contains(USER)
                && !rendered.contains(PASS)
                && !rendered.contains("api.vendor.test"),
            "the lane renders its URL: {rendered}"
        );
    }
}

// Row 4: the source is down.
#[tokio::test(start_paused = true)]
async fn an_unresolvable_upstream_credential_fails_closed_names_the_member_secret_never_rendered() {
    fails_closed_and_names_the_member(Source::Outage).await;
}

// Row 4: the source answers definitively that the value is not there (a missing file, an unset variable),
// and no value was ever held: the operator is told which member, exactly as for an outage.
#[tokio::test(start_paused = true)]
async fn a_never_resolved_not_found_credential_fails_closed_names_the_member_secret_never_rendered()
{
    fails_closed_and_names_the_member(Source::NotFound).await;
}

async fn fails_closed_and_names_the_member(answer: Source) {
    {
        let report = Reported::leak();
        let port = source(&[answer]);
        let failing = binding(Arc::clone(&port), report);

        // Fails closed: every attempt is refused, none presents a credential, however often it is asked.
        for _ in 0..2 {
            assert!(
                failing.credential(cx(), &input(), None).await.is_err(),
                "an unresolvable credential is never presented"
            );
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert!(
            port.calls.load(Ordering::SeqCst) >= 1,
            "the member's own source was asked"
        );

        // No other credential stands in: a resolvable member beside it is selected only under its own row,
        // and an unknown member or another destination is refused rather than served another row's value.
        let resolvable = source(&[Source::Value]);
        let mut other = spec();
        other.key.member = "m1".into();
        other.destination = DestinationId::new(2);
        other.credential_namespace = 2;
        let other = Arc::new(
            NativeBinding::reporting(other, resolvable, cache(), Reported::leak())
                .expect("the other member's binding"),
        );
        let rows = NativeRouteBindings::new([
            (
                "p".into(),
                "m0".into(),
                DestinationId::new(1),
                SelectedCredential::Required(Arc::clone(&failing)),
            ),
            (
                "p".into(),
                "m1".into(),
                DestinationId::new(2),
                SelectedCredential::Required(other),
            ),
        ])
        .expect("the rows");
        match rows.select("p", "m0", DestinationId::new(1)) {
            Ok(SelectedCredential::Required(selected)) => {
                assert_eq!(&*selected.key().member, "m0");
                assert!(
                    selected.credential(cx(), &input(), None).await.is_err(),
                    "the failing member's row presents nothing"
                );
            }
            Ok(SelectedCredential::None) => panic!("the failing member's row is not keyless"),
            Err(_) => panic!("the failing member's row is selected"),
        }
        assert!(
            rows.select("p", "m0", DestinationId::new(2)).is_err(),
            "the failing member never borrows another destination's credential"
        );
        assert!(
            rows.select("p", "m9", DestinationId::new(1)).is_err(),
            "an unknown member is refused, never served"
        );

        // The operator's report names the member whose credential failed, and renders no value.
        let lines = report.lines();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("(\"member\", \"m0\")")
                    && line.contains("(\"member_set\", \"p\")")
                    && line.contains("(\"plane\", \"plane\")")),
            "the operator's report names the member: {lines:?}"
        );
        for line in &lines {
            assert!(!leaks(line), "a report renders a value: {line}");
        }
    }
}
