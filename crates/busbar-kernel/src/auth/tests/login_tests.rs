// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::off_path::auth::login::missing_login_axis;

#[test]
fn the_lent_settings_are_wiped() {
    let mut lent = serde_json::json!({
        "client_secret": "REAL-SECRET-XYZ",
        "client_id": "client-abc",
        "nested": {"token": "inner-secret", "list": ["a-secret", 7]},
    });
    crate::config::secret::wipe_strings(&mut lent);
    assert_eq!(
        lent,
        serde_json::json!({
            "client_secret": "",
            "client_id": "",
            "nested": {"token": "", "list": ["", 7]},
        })
    );
}

#[test]
fn a_login_method_with_no_auth_axis_is_refused_in_1_5_5_words() {
    let refusal = missing_login_axis("idp", "idp-plugin");
    assert_eq!(
        refusal,
        "identity-providers.idp (module 'idp-plugin') could not be loaded as a `kind: auth` login \
         plugin: no `kind: auth` plugin answers to 'idp-plugin'"
    );
    assert!(
        !refusal.contains("no plugin named or aliased"),
        "the registry's words stay internal: {refusal}"
    );
}

#[tokio::test]
async fn without_a_registered_flow_the_kernel_has_no_hosted_login_response() {
    let response = unregistered_browser_response();
    assert_eq!(
        response.status().as_u16(),
        404,
        "no flow registered, no page"
    );
    let body = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        axum::body::to_bytes(response.into_body(), 64 * 1024),
    )
    .await
    .expect("the fallback response body is bounded")
    .unwrap();
    assert!(
        !String::from_utf8(body.to_vec()).unwrap().contains("<html"),
        "the kernel renders no login page"
    );
}

// ---- FINISH-g4-plugin-login (C, D): the native door over a fake auth port ----

use std::sync::Mutex;

use busbar_contract::redacted::Secret;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::auth::{FB_LOGIN_CREDENTIAL, FB_LOGIN_REDIRECT, M_LOGIN, SECURITY_CHECK};
use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::auth::{
    AuthIn, AuthPort, Identity, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut,
    UpstreamIn, Verify, VerifyAnswer,
};
use busbar_ports::{CallCx, PortError};

use crate::auth::login_limits::CredentialDoor as _;
use crate::auth::login_seal::{binding, LoginSeal};
use crate::auth::native_chain::OpenedAuth;

const METHOD: &str = "corp-sso";
const REDIRECT_URI: &str = "https://busbar.example/auth/token";
const PLUGIN_STATE: &[u8] = b"pkce-verifier=v3ry-s3cret\x00\xff";
/// The one origin the fake provider's settings declare.
const IDP_ORIGIN: &str = "https://idp.example";

/// One login step as the fake plugin received it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Begin {
        return_to: String,
        redirect_uri: String,
        state_key: String,
        nonce: String,
        connect: Option<String>,
        scope: Option<String>,
    },
    Complete {
        callback_query: String,
        state: Vec<u8>,
        redirect_uri: String,
        nonce: String,
        connect: Option<String>,
    },
    Credential {
        username: String,
        password: Vec<u8>,
    },
}

/// What the fake plugin answers its next step with.
#[derive(Clone)]
enum Script {
    Redirect,
    /// A Redirect to this URL (a faulty or compromised plugin's answer).
    RedirectTo(&'static str),
    Identity,
    Grant,
    Refused(u32),
    Failed(Option<u64>),
    Fault,
    Panic,
    /// Never answers (a wedged plugin: a directory bind or an IdP round-trip that hangs).
    Hang,
    /// Answers an identity only after this long (a slow directory bind or IdP round-trip).
    IdentityAfter(Duration),
}

/// A fake native auth image: it records every LoginIn it is handed and answers the script.
struct RecordingPort {
    facts: u64,
    seen: Mutex<Vec<Seen>>,
    script: Mutex<Script>,
}

impl RecordingPort {
    fn new(facts: u64) -> Arc<Self> {
        Arc::new(Self {
            facts,
            seen: Mutex::new(Vec::new()),
            script: Mutex::new(Script::Redirect),
        })
    }
    fn answer(&self, script: Script) {
        *self.script.lock().unwrap() = script;
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn not_declared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async { Err(PortError::Call(CallError::NotDeclared)) })
}

impl AuthPort for RecordingPort {
    fn facts(&self) -> u64 {
        self.facts
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        Verify::Done(Ok(VerifyAnswer::NotMine))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        step: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        let seen = match step {
            LoginIn::Begin {
                return_to,
                redirect_uri,
                state_key,
                nonce,
                connect,
                scope,
                ..
            } => Seen::Begin {
                return_to: return_to.into(),
                redirect_uri: redirect_uri.into(),
                state_key: state_key.into(),
                nonce: nonce.into(),
                connect: connect.map(String::from),
                scope: scope.map(String::from),
            },
            LoginIn::Complete {
                callback_query,
                state,
                redirect_uri,
                nonce,
                connect,
            } => Seen::Complete {
                callback_query: callback_query.into(),
                state: state.into(),
                redirect_uri: redirect_uri.into(),
                nonce: nonce.into(),
                connect: connect.map(String::from),
            },
            LoginIn::Credential { username, password } => Seen::Credential {
                username: username.into(),
                password: password.into(),
            },
        };
        self.seen.lock().unwrap().push(seen);
        let script = self.script.lock().unwrap().clone();
        Box::pin(async move {
            match script {
                Script::Redirect => Ok(LoginAnswer::Redirect {
                    url: "https://idp.example/authorize?client_id=c".into(),
                    state: SecureVec::from(PLUGIN_STATE),
                }),
                Script::RedirectTo(url) => Ok(LoginAnswer::Redirect {
                    url: url.into(),
                    state: SecureVec::from(PLUGIN_STATE),
                }),
                Script::Identity => Ok(LoginAnswer::Identity(Identity::from_ticket(
                    "alice", "openid",
                ))),
                Script::Grant => Ok(LoginAnswer::Grant(SecureVec::from(&b"grant"[..]))),
                Script::Refused(code) => Err(PortError::Refused {
                    code,
                    text: "declined".into(),
                    error: None,
                }),
                Script::Failed(retry_after_s) => Err(PortError::Failed {
                    code: 0,
                    text: "idp down".into(),
                    retry_after_s,
                    backend_status: None,
                    error: None,
                }),
                Script::Fault => Err(PortError::Call(CallError::Fault(FaultReason::Panic))),
                Script::Panic => panic!("the fake login plugin panicked"),
                Script::Hang => std::future::pending().await,
                Script::IdentityAfter(delay) => {
                    tokio::time::sleep(delay).await;
                    Ok(LoginAnswer::Identity(Identity::from_ticket(
                        "alice", "openid",
                    )))
                }
            }
        })
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        not_declared()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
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

/// A test app whose one hosted-login method `corp-sso` is bound to `port`.
fn bound_app(port: Arc<RecordingPort>) -> App {
    let app = unbound_app();
    bind_to(&app, port);
    app
}

/// A test app whose one hosted-login method `corp-sso` is configured but not bound yet.
fn unbound_app() -> App {
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.public_url = Some("https://busbar.example".into());
    let mut methods = LoginMethods::empty();
    // The provider's settings name its identity provider at https://idp.example.
    methods.methods.insert(
        METHOD.into(),
        LoginMethod {
            authorize_origins: Arc::from([Box::<str>::from(IDP_ORIGIN)]),
            ..LoginMethod::unbound()
        },
    );
    app.login_methods = Arc::new(methods);
    app
}

/// Bind `app`'s method `corp-sso` to `port`, as the composition root binds a generation's opened
/// instance (credential login offered, as the held LDAP pin bump offers it).
fn bind_to(app: &App, port: Arc<RecordingPort>) {
    let opened = OpenedAuth {
        who: crate::plane_driver::port_intents::Namespace {
            plugin: "fake".into(),
            name: METHOD.into(),
            instance: 9,
            slot: 1,
        },
        port,
        methods: M_LOGIN,
        out_of_process: false,
        limits: Default::default(),
    };
    bind_native_logins_offering_credential(app, std::iter::once((METHOD, &opened)))
        .expect("the fake port binds");
}

async fn begin(app: &App) -> Result<RedirectStart, LoginOutcome> {
    begin_redirect(app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1").await
}

async fn complete(
    app: &App,
    sealed: &str,
    state_key: &str,
) -> (LoginJudged, Option<busbar_contract::auth_calls::RejectHint>) {
    complete_redirect(
        app,
        METHOD,
        "code=the-code&state=state-key-1",
        sealed,
        state_key,
        "nonce-1",
        REDIRECT_URI,
    )
    .await
}

#[tokio::test]
async fn begin_hands_the_plugin_the_cores_state_key_and_nonce_and_seals_its_state() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    let start = begin(&app).await.expect("a redirect begins");
    assert_eq!(start.url, "https://idp.example/authorize?client_id=c");
    assert_eq!(
        port.seen(),
        vec![Seen::Begin {
            return_to: REDIRECT_URI.into(),
            redirect_uri: REDIRECT_URI.into(),
            state_key: "state-key-1".into(),
            nonce: "nonce-1".into(),
            connect: None,
            scope: None,
        }]
    );
    assert!(
        !start.sealed_state.contains("pkce-verifier"),
        "the plugin's STATE never leaves in clear"
    );
}

#[tokio::test]
async fn complete_hands_back_the_exact_state_the_raw_query_and_the_same_nonce() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    let start = begin(&app).await.expect("a redirect begins");
    port.answer(Script::Identity);
    let (judged, hint) = complete(&app, &start.sealed_state, "state-key-1").await;
    assert_eq!(
        judged,
        LoginJudged::Plugin(LoginOutcome::Identify(Principal {
            id: "alice".into(),
            name: None,
            roles: Vec::new(),
            ttl_secs: None,
        }))
    );
    assert_eq!(hint, None);
    assert_eq!(
        port.seen().last(),
        Some(&Seen::Complete {
            callback_query: "code=the-code&state=state-key-1".into(),
            state: PLUGIN_STATE.into(),
            redirect_uri: REDIRECT_URI.into(),
            nonce: "nonce-1".into(),
            connect: None,
        })
    );
}

#[tokio::test]
async fn a_state_that_does_not_open_fails_the_security_check_without_a_plugin_call() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    let start = begin(&app).await.expect("a redirect begins");
    port.answer(Script::Identity);
    let mut tampered = start.sealed_state.clone().into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    for (sealed, state_key, why) in [
        (tampered.as_str(), "state-key-1", "a tampered STATE"),
        (
            start.sealed_state.as_str(),
            "state-key-2",
            "another login's state key",
        ),
        ("", "state-key-1", "no STATE"),
        (
            "not base64 !",
            "state-key-1",
            "a STATE that is not base64url",
        ),
    ] {
        assert_eq!(
            complete(&app, sealed, state_key).await,
            (LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed), None),
            "{why}"
        );
    }
    assert_eq!(port.seen().len(), 1, "only the BEGIN reached the plugin");
}

#[tokio::test]
async fn the_plugins_refusals_and_failures_map_through_login_failure() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    let start = begin(&app).await.expect("a redirect begins");
    for (script, judged) in [
        (
            Script::Refused(SECURITY_CHECK),
            LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed),
        ),
        (
            Script::Refused(0x101),
            LoginJudged::Plugin(LoginOutcome::Reject),
        ),
        (
            Script::Failed(Some(7)),
            LoginJudged::Plugin(LoginOutcome::Outage {
                retry_after_secs: Some(7),
            }),
        ),
        (Script::Redirect, LoginJudged::Plugin(LoginOutcome::Reject)),
        (Script::Grant, LoginJudged::Plugin(LoginOutcome::Reject)),
        (Script::Fault, LoginJudged::Faulted),
        (Script::Panic, LoginJudged::Faulted),
    ] {
        port.answer(script);
        assert_eq!(
            complete(&app, &start.sealed_state, "state-key-1").await.0,
            judged
        );
    }
}

#[tokio::test]
async fn an_identity_or_a_grant_at_begin_is_rejected_and_a_panic_faults() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    for script in [Script::Identity, Script::Grant] {
        port.answer(script);
        assert_eq!(begin(&app).await.err(), Some(LoginOutcome::Reject));
    }
    port.answer(Script::Failed(Some(7)));
    assert_eq!(
        begin(&app).await.err(),
        Some(LoginOutcome::Outage {
            retry_after_secs: Some(7)
        })
    );
    port.answer(Script::Panic);
    assert_eq!(
        begin_redirect_judged(&app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1")
            .await
            .err(),
        Some(LoginJudged::Faulted)
    );
    assert_eq!(
        begin(&app).await.err(),
        Some(LoginOutcome::Outage {
            retry_after_secs: None
        })
    );
}

/// Review 2B point 2: a BEGIN the plugin never answered is an outage, never a decline: a plugin
/// that faulted or panicked, and a step core never ran (here no such bound method; a login permit
/// that does not come inside its wait is the same `NotRun`), each answer `Outage` with no stated
/// retry, as a plugin that misses core's deadline already does.
#[tokio::test]
async fn a_begin_that_never_ran_or_faulted_is_an_outage_not_a_decline() {
    let outage = Some(LoginOutcome::Outage {
        retry_after_secs: None,
    });
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    for script in [Script::Fault, Script::Panic] {
        port.answer(script);
        assert_eq!(begin(&app).await.err(), outage);
    }
    assert_eq!(
        begin_redirect(
            &app,
            "no-such-method",
            REDIRECT_URI,
            "state-key-1",
            "nonce-1"
        )
        .await
        .err(),
        outage,
        "a step core never ran is an outage"
    );
}

#[tokio::test]
async fn a_credential_method_offers_no_redirect_step_and_a_redirect_method_no_credential() {
    let credential = RecordingPort::new(FB_LOGIN_CREDENTIAL);
    let app = bound_app(credential.clone());
    assert_eq!(begin(&app).await.err(), Some(LoginOutcome::Reject));
    assert_eq!(
        complete(&app, "sealed", "state-key-1").await.0,
        LoginJudged::Plugin(LoginOutcome::Reject)
    );
    assert!(credential.seen().is_empty(), "no redirect step was sent");

    let redirect = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(redirect.clone());
    assert_eq!(declared_login_form(&app, METHOD).await, None);
    let (judged, _) = crate::auth::login_limits::AppDoor(&app)
        .complete(
            METHOD,
            "state".into(),
            vec![
                ("username".into(), Secret::new("alice".into())),
                ("password".into(), Secret::new("pw".into())),
            ],
        )
        .await;
    assert_eq!(judged, LoginJudged::NotRun);
    assert!(
        redirect.seen().is_empty(),
        "a redirect door is never handed a credential"
    );
}

#[tokio::test]
async fn the_credential_form_is_cores_and_only_its_two_fields_reach_the_plugin() {
    use busbar_contract::auth::FieldKind;
    let port = RecordingPort::new(FB_LOGIN_CREDENTIAL);
    let app = bound_app(port.clone());
    let form = declared_login_form(&app, METHOD)
        .await
        .expect("a credential method declares a form");
    let fields: Vec<(&str, FieldKind)> = form.fields.iter().map(|f| (&*f.name, f.kind)).collect();
    assert_eq!(
        fields,
        vec![
            ("username", FieldKind::Text),
            ("password", FieldKind::Password)
        ]
    );
    assert!(port.seen().is_empty(), "the form is core's: no plugin call");

    port.answer(Script::Identity);
    let (judged, _) = crate::auth::login_limits::AppDoor(&app)
        .complete(
            METHOD,
            "state".into(),
            vec![
                ("username".into(), Secret::new("alice".into())),
                ("password".into(), Secret::new("correct horse".into())),
            ],
        )
        .await;
    assert_eq!(
        judged,
        LoginJudged::Plugin(LoginOutcome::Identify(Principal {
            id: "alice".into(),
            name: None,
            roles: Vec::new(),
            ttl_secs: None,
        }))
    );
    assert_eq!(
        port.seen(),
        vec![Seen::Credential {
            username: "alice".into(),
            password: b"correct horse".to_vec(),
        }]
    );

    port.answer(Script::Failed(None));
    let (judged, _) = crate::auth::login_limits::AppDoor(&app)
        .complete(
            METHOD,
            "state".into(),
            vec![
                ("username".into(), Secret::new("alice".into())),
                ("password".into(), Secret::new("x".into())),
            ],
        )
        .await;
    assert_eq!(
        judged,
        LoginJudged::Plugin(LoginOutcome::Outage {
            retry_after_secs: None
        })
    );
    port.answer(Script::Panic);
    let (judged, _) = crate::auth::login_limits::AppDoor(&app)
        .complete(
            METHOD,
            "state".into(),
            vec![
                ("username".into(), Secret::new("alice".into())),
                ("password".into(), Secret::new("x".into())),
            ],
        )
        .await;
    assert_eq!(judged, LoginJudged::Faulted);

    let calls = port.seen().len();
    let (judged, _) = crate::auth::login_limits::AppDoor(&app)
        .complete(
            METHOD,
            "state".into(),
            vec![("username".into(), Secret::new("alice".into()))],
        )
        .await;
    assert_eq!(
        judged,
        LoginJudged::Plugin(LoginOutcome::Reject),
        "a submission without a password is declined by core"
    );
    assert_eq!(port.seen().len(), calls, "and never reaches the plugin");
}

// ---- the plugin-STATE seal ----

fn seal_under(material: u8) -> LoginSeal {
    LoginSeal::derive(&[material; 32]).expect("a seal key derives")
}

#[test]
fn a_sealed_state_opens_under_its_own_key_and_binding_only() {
    let seal = seal_under(7);
    let bound = binding("corp-sso", "state-key-1");
    let sealed = seal.seal(&bound, PLUGIN_STATE).expect("seals");
    assert_eq!(
        seal.open(&bound, &sealed).map(|p| p.as_slice().to_vec()),
        Some(PLUGIN_STATE.to_vec()),
        "round trip"
    );
    assert!(
        !sealed.contains("pkce-verifier"),
        "no plaintext in the sealed text"
    );

    let mut raw = sealed.clone().into_bytes();
    for i in 0..raw.len() {
        let was = raw[i];
        raw[i] = if was == b'A' { b'B' } else { b'A' };
        let flipped = String::from_utf8(raw.clone()).unwrap();
        assert!(
            seal.open(&bound, &flipped).is_none(),
            "byte {i} flipped opened"
        );
        raw[i] = was;
    }
    assert!(
        seal.open(&binding("other-sso", "state-key-1"), &sealed)
            .is_none(),
        "another method"
    );
    assert!(
        seal.open(&binding("corp-sso", "state-key-2"), &sealed)
            .is_none(),
        "another login's state"
    );
    assert!(
        seal.open(&binding("corp-ssos", "tate-key-1"), &sealed)
            .is_none(),
        "the binding is framed, not concatenated"
    );
    assert!(seal_under(8).open(&bound, &sealed).is_none(), "another key");
    assert!(seal.open(&bound, "").is_none(), "nothing");
    assert_ne!(
        seal.seal(&bound, PLUGIN_STATE).expect("seals"),
        sealed,
        "a fresh IV per seal"
    );
    assert_eq!(format!("{seal:?}"), "LoginSeal(..)", "no key in Debug");
}

#[tokio::test]
async fn a_redirect_uri_that_is_not_the_generations_own_never_reaches_the_plugin() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let app = bound_app(port.clone());
    let start = begin(&app).await.expect("a redirect begins");
    let other = "https://attacker.example/auth/token";
    assert_eq!(
        begin_redirect_judged(&app, METHOD, other, "state-key-1", "nonce-1")
            .await
            .err(),
        Some(LoginJudged::NotRun)
    );
    port.answer(Script::Identity);
    assert_eq!(
        complete_redirect(
            &app,
            METHOD,
            "code=the-code&state=state-key-1",
            &start.sealed_state,
            "state-key-1",
            "nonce-1",
            other,
        )
        .await,
        (LoginJudged::NotRun, None)
    );
    assert_eq!(
        port.seen().len(),
        1,
        "only the first BEGIN reached the plugin"
    );
}

/// Design-review condition (1): core sends the browser only to an origin the provider's own
/// settings declared. A plugin (faulty or compromised) that answers BEGIN with an authorization URL
/// on any other origin (another host, a look-alike host, another scheme or another port) is refused
/// as a failed security check, and nothing is sealed for the cookie. The declared origin itself is
/// accepted whatever the path, query, host case or spelled default port.
#[tokio::test]
async fn begin_refuses_an_authorize_url_off_the_origins_the_provider_declared() {
    for url in [
        "https://evil.example/authorize",
        "https://idp.example.evil.test/authorize",
        "https://evil.test/idp.example/authorize",
        "http://idp.example/authorize",
        "https://idp.example:8443/authorize",
    ] {
        let port = RecordingPort::new(FB_LOGIN_REDIRECT);
        port.answer(Script::RedirectTo(url));
        let app = bound_app(port.clone());
        assert_eq!(
            begin_redirect_judged(&app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1")
                .await
                .err(),
            Some(LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed)),
            "{url}: an undeclared origin is refused"
        );
        assert_eq!(
            port.seen().len(),
            1,
            "{url}: the plugin answered BEGIN once"
        );
        assert_eq!(
            begin(&app).await.err(),
            Some(LoginOutcome::SecurityCheckFailed),
            "{url}: the public BEGIN refuses it too"
        );
    }
    for url in [
        "https://idp.example/authorize?client_id=c",
        "https://IDP.example:443/oauth2/v1/authorize",
    ] {
        let port = RecordingPort::new(FB_LOGIN_REDIRECT);
        port.answer(Script::RedirectTo(url));
        let app = bound_app(port);
        let start = begin(&app)
            .await
            .unwrap_or_else(|outcome| panic!("{url}: the declared origin is refused: {outcome:?}"));
        assert_eq!(start.url, url, "the plugin's URL is sent as it answered it");
    }
}

/// 2B-features 19:02 J2: ONE ORIGIN FUNCTION decides the pin and the begin's `Location` check, so
/// what the pin refuses the `Location` refuses too: an authorization URL on the pinned origin that
/// carries user info is refused, as a declared endpoint carrying user info pins nothing. Spellings
/// the one parser reads as the pinned origin (four slashes, a %-encoded host, an upper-case scheme)
/// are that origin at both ends.
#[tokio::test]
async fn the_pin_and_the_location_check_are_one_origin_function() {
    for url in [
        "https://user@idp.example/authorize",
        "https://user:pass@idp.example/authorize",
        "https://:pass@idp.example/authorize",
    ] {
        let port = RecordingPort::new(FB_LOGIN_REDIRECT);
        port.answer(Script::RedirectTo(url));
        let app = bound_app(port);
        assert_eq!(
            begin_redirect_judged(&app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1")
                .await
                .err(),
            Some(LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed)),
            "{url}: user info on the pinned origin is refused, as the pin refuses it"
        );
    }
    for url in [
        "https:////idp.example/authorize",
        "https://idp%2Eexample/authorize",
        "HTTPS://idp.example/authorize",
    ] {
        let port = RecordingPort::new(FB_LOGIN_REDIRECT);
        port.answer(Script::RedirectTo(url));
        let app = bound_app(port);
        assert!(
            begin_redirect_judged(&app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1")
                .await
                .is_ok(),
            "{url}: the one parser reads it as the pinned origin"
        );
    }
}

// ---- FINISH-g4-plugin-login RE-REVIEW (designer B, condition 2) ----

/// A hosted sign-in's identity as a login plugin answers it: the provider's stable subject, its
/// groups, and an `email` and a `name` claim.
fn signed_in(subject: &str, groups: &[&str]) -> Identity {
    use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
    use busbar_ports::auth::{decode_verify_ok, VerifyOk};
    let mut records = Reply::new();
    records.put_text(tag::ID_SUBJECT, subject).unwrap();
    for group in groups {
        records.put_text(tag::ID_GROUP, group).unwrap();
    }
    records
        .put_pair(tag::ID_CLAIM, "email", b"sam@example.com")
        .unwrap();
    records.put_pair(tag::ID_CLAIM, "name", b"Sam Doe").unwrap();
    let VerifyOk::Identity(identity) = decode_verify_ok(Records::new(records.as_bytes())).unwrap()
    else {
        panic!("identity records");
    };
    identity
}

/// Condition 2: the principal a hosted sign-in names is the provider's stable subject (never the
/// email or the display name it also states), and an identity no role binding grants is refused a
/// key by default: no role table for the provider, or no role of the identity's in it.
#[test]
fn a_signed_in_identity_is_its_stable_subject_and_no_role_binding_mints_no_key() {
    let principal = |identity: Identity| match identified(Ok(Ok(LoginAnswer::Identity(identity)))) {
        LoginJudged::Plugin(LoginOutcome::Identify(principal)) => principal,
        other => panic!("an identity signs in: {other:?}"),
    };
    let sam = principal(signed_in("github|4242", &["eng"]));
    assert_eq!(
        sam.id, "github|4242",
        "the subject is the provider's stable id"
    );
    assert_eq!(
        sam.name, None,
        "no display name is carried as the principal"
    );
    assert_eq!(sam.roles, ["eng"]);

    let policy = crate::governance::mint_policy::MintPolicy::default();
    let binding = |role: &str| {
        crate::config::RoleBindings::from([(
            "idp".to_string(),
            std::collections::BTreeMap::from([(
                role.to_string(),
                crate::config::RoleBindingCfg {
                    group: Some("team".into()),
                    admin_scope: None,
                    verbs: None,
                    plane_grants: Default::default(),
                    caller_credential_sets: Vec::new(),
                },
            )]),
        )])
    };
    let admitted = admit_identified_self_mint("idp", &sam, &binding("eng"), &policy, 3600)
        .expect("a bound role admits the identity");
    assert_eq!(admitted.principal.id, "github|4242");
    assert_eq!(admitted.team, "team");

    for (what, bindings) in [
        (
            "no role table for the provider",
            crate::config::RoleBindings::new(),
        ),
        ("no role of the identity's bound", binding("admins")),
    ] {
        assert!(
            matches!(
                admit_identified_self_mint("idp", &sam, &bindings, &policy, 3600),
                Err(ExchangeError::Unbound)
            ),
            "{what}: an unbound identity is refused a key"
        );
    }
    let stranger = principal(signed_in("github|9999", &[]));
    assert!(
        matches!(
            admit_identified_self_mint("idp", &stranger, &binding("eng"), &policy, 3600),
            Err(ExchangeError::Unbound)
        ),
        "an identity with no role at all is refused a key"
    );
}

// ---- FINISH-g4-plugin-login point 12: a hung plugin cannot hold a login permit ----------------

/// A login plugin that never answers holds its offload permit only until core's step deadline
/// (`LOGIN_STEP_DEADLINE`): every one of the node's `LOGIN_OFFLOAD_MAX_INFLIGHT` permits held by a
/// wedged credential bind is released when the deadline passes, each wedged caller gets the fixed
/// outage refusal (`Outage` with no stated delay: 503, retryable; the limiter keeps the attempt,
/// since the bind may have been sent), and the next sign-in after the deadline gets a permit and
/// proceeds to its plugin.
#[test]
fn a_plugin_that_never_answers_releases_its_permit_at_the_deadline_and_the_next_login_proceeds() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(async {
            let credential = || {
                vec![
                    ("username".to_owned(), Secret::new("alice".to_owned())),
                    ("password".to_owned(), Secret::new("pw".to_owned())),
                ]
            };
            let wedged = RecordingPort::new(FB_LOGIN_CREDENTIAL);
            wedged.answer(Script::Hang);
            let wedged_app = Arc::new(bound_app(wedged.clone()));
            let hung: Vec<_> = (0..LOGIN_OFFLOAD_MAX_INFLIGHT)
                .map(|_| {
                    let app = Arc::clone(&wedged_app);
                    let submitted = credential();
                    tokio::spawn(
                        async move { complete_credential(&app, METHOD, &submitted).await.0 },
                    )
                })
                .collect();
            // Let every wedged call enter the plugin (and take its permit).
            while wedged.seen().len() < LOGIN_OFFLOAD_MAX_INFLIGHT {
                tokio::task::yield_now().await;
            }

            tokio::time::sleep(LOGIN_STEP_DEADLINE + Duration::from_secs(1)).await;

            let healthy = RecordingPort::new(FB_LOGIN_CREDENTIAL);
            healthy.answer(Script::Identity);
            let healthy_app = bound_app(healthy.clone());
            let (next, _) = complete_credential(&healthy_app, METHOD, &credential()).await;
            assert_eq!(
                healthy.seen().len(),
                1,
                "after the deadline the next sign-in gets a permit and reaches its plugin"
            );
            assert!(
                matches!(next, LoginJudged::Plugin(LoginOutcome::Identify(_))),
                "and signs in: {next:?}"
            );
            for call in hung {
                assert_eq!(
                    call.await.expect("a wedged call ends"),
                    LoginJudged::Plugin(LoginOutcome::Outage {
                        retry_after_secs: None
                    }),
                    "a wedged plugin's caller gets the fixed outage refusal at the deadline"
                );
            }
        });
}

// ---- FINISH-g4 round 3 (10, 12): the begin and step refusals carry their published codes ----

/// The warns `f` logs on this thread, captured by the login fault tests' layer.
fn warns_of<T>(f: impl FnOnce() -> T) -> (T, Vec<super::login_fault_tests::Fields>) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let events = super::login_fault_tests::Events::default();
    let subscriber = tracing_subscriber::registry().with(events.clone());
    let out = tracing::subscriber::with_default(subscriber, f);
    (out, events.warns())
}

/// BUSBAR-4064: a BEGIN whose plugin answered an authorization URL off the provider's declared
/// origins warns under its own code, naming the method and only the refused origin.
#[test]
fn an_off_origin_authorize_url_warns_busbar_4064_with_the_origin_only() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    port.answer(Script::RedirectTo(
        "https://evil.example/authorize?state=secret",
    ));
    let app = bound_app(port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (refused, warns) = warns_of(|| {
        runtime.block_on(begin_redirect_judged(
            &app,
            METHOD,
            REDIRECT_URI,
            "state-key-1",
            "nonce-1",
        ))
    });
    assert_eq!(
        refused.err(),
        Some(LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed))
    );
    assert_eq!(warns.len(), 1, "one warn for the refusal: {warns:?}");
    let warn = &warns[0];
    assert_eq!(warn.get("diag").map(String::as_str), Some("BUSBAR-4064"));
    assert_eq!(warn.get("method").map(String::as_str), Some(METHOD));
    assert_eq!(
        warn.get("origin").map(String::as_str),
        Some("https://evil.example")
    );
    assert!(
        !format!("{warn:?}").contains("secret"),
        "never the URL's query: {warn:?}"
    );
}

/// Designer 2B (14:50, smaller point 1): an OIDC `issuer` is not an authorization endpoint, so the
/// BUSBAR-4064 line names only the three settings core reads one from (`authorize_base`,
/// `authorization_endpoint`, `authorize_url`), never `issuer`.
#[test]
fn the_off_origin_warn_names_only_the_three_authorization_keys() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    port.answer(Script::RedirectTo("https://evil.example/authorize"));
    let app = bound_app(port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (_, warns) = warns_of(|| {
        runtime.block_on(begin_redirect_judged(
            &app,
            METHOD,
            REDIRECT_URI,
            "state-key-1",
            "nonce-1",
        ))
    });
    assert_eq!(warns.len(), 1, "one warn for the refusal: {warns:?}");
    let message = warns[0].get("message").cloned().unwrap_or_default();
    assert!(
        message.contains("authorize_base, authorization_endpoint or authorize_url"),
        "the line names the three authorization keys: {message}"
    );
    assert!(
        !message.contains("issuer"),
        "an issuer is not an authorization endpoint: {message}"
    );
}

/// BUSBAR-4069: a login step dropped at core's step deadline warns under its own code (not
/// BUSBAR-4002, which is a permit that could not be had), naming the method and the step.
#[test]
fn a_step_past_the_deadline_warns_busbar_4069_not_4002() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    port.answer(Script::Hang);
    let app = bound_app(port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let (refused, warns) = warns_of(|| {
        runtime.block_on(begin_redirect_judged(
            &app,
            METHOD,
            REDIRECT_URI,
            "state-key-1",
            "nonce-1",
        ))
    });
    assert_eq!(
        refused.err(),
        Some(LoginJudged::Plugin(LoginOutcome::Outage {
            retry_after_secs: None
        })),
        "the wedged step is dropped at the deadline"
    );
    let deadline: Vec<_> = warns
        .iter()
        .filter(|w| w.get("diag").map(String::as_str) == Some("BUSBAR-4069"))
        .collect();
    assert_eq!(
        deadline.len(),
        1,
        "one 4069 for the dropped step: {warns:?}"
    );
    assert_eq!(deadline[0].get("method").map(String::as_str), Some(METHOD));
    assert_eq!(
        deadline[0].get("op").map(String::as_str),
        Some("begin_login")
    );
    assert!(
        !warns
            .iter()
            .any(|w| w.get("diag").map(String::as_str) == Some("BUSBAR-4002")),
        "a deadline is not a saturated offload: {warns:?}"
    );
}

/// Review 2B point 4: `POST /auth/token` enters the hosted credential-form seam only when this
/// generation serves a credential (form) login: a bound method whose login kind is credential.
/// A credential login is bound only when the bind accepted its image
/// ([`CREDENTIAL_LOGIN_OFFERED`]); a generation with no hosted login, or only redirect logins,
/// enters it neither, and every POST goes straight to the headless exchange.
#[test]
fn the_credential_form_seam_is_entered_only_for_a_bound_credential_login() {
    let mut none = (*crate::inbound::native::tests::app()).clone();
    none.login_methods = Arc::new(LoginMethods::empty());
    assert!(!credential_form_served(&none), "no hosted login");
    assert!(
        !credential_form_served(&bound_app(RecordingPort::new(FB_LOGIN_REDIRECT))),
        "a redirect login only"
    );
    assert!(
        credential_form_served(&bound_app(RecordingPort::new(FB_LOGIN_CREDENTIAL))),
        "a bound credential login (offered)"
    );
}

/// Review 2B point 5: the bind refuses a hosted login whose `public_url` cannot carry its
/// redirect, so a bound method carries the public URL it checked: its view names it, and the
/// redirect address BEGIN and COMPLETE require is `<that URL>/auth/token`, read from the bound
/// method rather than from the generation's optional field with an empty default.
#[tokio::test]
async fn a_bound_method_carries_the_public_url_its_bind_checked() {
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    let mut app = bound_app(port.clone());
    assert_eq!(
        login_method(&app, METHOD).map(|view| view.public_url),
        Some(Arc::from("https://busbar.example")),
        "the view carries the checked public URL"
    );
    // The generation's field is not read again: the checked URL is the bound method's.
    app.public_url = None;
    let start = begin(&app)
        .await
        .unwrap_or_else(|outcome| panic!("the checked redirect address begins: {outcome:?}"));
    assert!(
        matches!(
            complete(&app, &start.sealed_state, "state-key-1").await.0,
            LoginJudged::Plugin(_)
        ),
        "the checked redirect address completes"
    );
    assert_eq!(
        begin_redirect_judged(&app, METHOD, "/auth/token", "state-key-1", "nonce-1")
            .await
            .err(),
        Some(LoginJudged::NotRun),
        "no empty-default redirect address is the generation's own"
    );
}

/// Review 2B point 6: ONE loopback rule for hosted login's plaintext `http`: a loopback IP
/// (127.0.0.0/8, `::1`) or `localhost`. `localhost` stays because 1.5.5 shipped it for a
/// `browser_login`'s `public_url` (v1.5.5 `config_validate::validate_public_url` admitted `http` on
/// `host_is_private_or_loopback`, which names `localhost`), and the corpus upgrade keeps that
/// `public_url`. The `public_url` check reads the same rule as the hosted login's `Location` check.
#[test]
fn one_loopback_rule_is_the_public_url_checks() {
    let accepted = ["127.0.0.1", "127.8.9.10", "[::1]", "localhost", "LocalHost"];
    let refused = [
        "10.0.0.1",
        "0.0.0.0",
        "[::]",
        "[::ffff:127.0.0.1]",
        "example.com",
        "localhost.example",
        "evil-localhost",
    ];
    for host in accepted {
        assert!(loopback_http_host(host), "{host} is a loopback host");
        let url = format!("http://{host}:8080");
        assert!(
            crate::off_path::auth::login::checked_public_url("corp-sso", Some(&url)).is_ok(),
            "{url}: the public_url check takes the one rule"
        );
    }
    for host in refused {
        assert!(!loopback_http_host(host), "{host} is not a loopback host");
        let url = format!("http://{host}:8080");
        assert!(
            crate::off_path::auth::login::checked_public_url("corp-sso", Some(&url)).is_err(),
            "{url}: the public_url check takes the one rule"
        );
    }
}

// ---- R5 (features doctor): `/auth/token` is assembled from the bound methods at router build ----

/// The header a router test tags its requests with: the kernel's tests share one installed seam
/// (a process-wide `OnceLock`), so each test reads only the entries its own requests made.
const ROUTE_TEST_TAG: &str = "x-login-route-test";

/// Which fake seam handler each tagged request entered: `(handler, tag)`.
static SEAM_SEEN: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());

fn route_tag(req: &axum::http::Request<axum::body::Body>) -> String {
    req.headers()
        .get(ROUTE_TEST_TAG)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn fake_browser(
    _: Arc<AppHandle>,
    req: axum::http::Request<axum::body::Body>,
) -> seam::Answer<axum::response::Response> {
    SEAM_SEEN.lock().unwrap().push(("browser", route_tag(&req)));
    Box::pin(async { axum::response::Response::new(axum::body::Body::from("hosted flow")) })
}

fn fake_no_login(
    _: Arc<AppHandle>,
    req: axum::http::Request<axum::body::Body>,
    page: Arc<str>,
) -> seam::Answer<axum::response::Response> {
    SEAM_SEEN
        .lock()
        .unwrap()
        .push(("no_login", route_tag(&req)));
    Box::pin(
        async move { axum::response::Response::new(axum::body::Body::from(String::from(&*page))) },
    )
}

fn fake_no_login_page(public_url: Option<&str>) -> String {
    format!("no login at {}", public_url.unwrap_or("-"))
}

fn fake_credential_form(
    _: Arc<AppHandle>,
    req: axum::http::Request<axum::body::Body>,
) -> seam::Answer<seam::FormAnswer> {
    SEAM_SEEN
        .lock()
        .unwrap()
        .push(("credential_form", route_tag(&req)));
    Box::pin(async move { Err(Box::new(req)) })
}

/// Install the recording seam (the kernel's tests install no other hosted-login flow).
fn install_fake_seam() {
    seam::install(seam::LoginSeam {
        browser: fake_browser,
        no_login: fake_no_login,
        no_login_page: fake_no_login_page,
        credential_form: fake_credential_form,
    });
}

/// The fake seam handlers the requests tagged `tag` entered, in order.
fn seam_entries(tag: &str) -> Vec<&'static str> {
    SEAM_SEEN
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, seen)| seen == tag)
        .map(|(handler, _)| *handler)
        .collect()
}

/// One `method` request to `/auth/token` through `router`, tagged `tag`: its status.
async fn through(router: &axum::Router, method: &str, tag: &str) -> u16 {
    use tower::ServiceExt as _;
    let request = axum::http::Request::builder()
        .method(method)
        .uri(crate::auth::exchange::AUTH_TOKEN_PATH)
        .header(ROUTE_TEST_TAG, tag)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", "__Host-busbar_login=not-a-real-cookie")
        .body(axum::body::Body::from("username=alice&password=hunter2"))
        .unwrap();
    router
        .clone()
        .oneshot(request)
        .await
        .expect("the router answers")
        .status()
        .as_u16()
}

/// R5-FINDINGS 1 (features doctor): which handler `POST /auth/token` mounts is decided once, when
/// the generation's router is assembled after its bind, never per request. A router assembled
/// with no bound credential login mounts the headless exchange alone: no POST enters the
/// credential-form seam, not even once a credential login is bound to that same generation after
/// its router was built (a per-request check would see it bound and enter the seam). A router
/// assembled with a bound credential login mounts the seam in front of the exchange.
#[tokio::test]
async fn post_auth_token_enters_the_credential_form_seam_only_as_assembled() {
    install_fake_seam();
    let app = Arc::new(unbound_app());
    let assembled_without = crate::router::build_router(Arc::clone(&app));
    bind_to(&app, RecordingPort::new(FB_LOGIN_CREDENTIAL));
    assert!(
        credential_form_served(&app),
        "the generation now has a bound credential login"
    );
    let _ = through(&assembled_without, "POST", "post-assembled-without").await;
    assert!(
        seam_entries("post-assembled-without").is_empty(),
        "a router assembled with no bound credential login never enters the credential-form \
         seam: {:?}",
        seam_entries("post-assembled-without")
    );

    let assembled_with = crate::router::build_router(Arc::clone(&app));
    let _ = through(&assembled_with, "POST", "post-assembled-with").await;
    assert_eq!(
        seam_entries("post-assembled-with"),
        ["credential_form"],
        "a router assembled with a bound credential login enters the seam first"
    );
}

/// R5-FINDINGS 2 / designer 2B (14:50): which handler `GET /auth/token` mounts is decided once, when
/// the generation's router is assembled after its bind. A router assembled with no bound method
/// never enters the hosted flow, not even once a method is bound to that same generation after its
/// router was built: it answers the no-login page it was assembled with. A router assembled with a
/// bound method serves the flow.
#[tokio::test]
async fn get_auth_token_is_the_hosted_flow_only_as_assembled() {
    install_fake_seam();
    let app = Arc::new(unbound_app());
    let assembled_without = crate::router::build_router(Arc::clone(&app));
    bind_to(&app, RecordingPort::new(FB_LOGIN_REDIRECT));
    assert!(
        login_methods(&app).any(|method| method.has_button),
        "the generation now has a bound method with a button"
    );
    let _ = through(&assembled_without, "GET", "get-assembled-without").await;
    assert!(
        !seam_entries("get-assembled-without").contains(&"browser"),
        "a router assembled with no bound method never enters the hosted flow: {:?}",
        seam_entries("get-assembled-without")
    );
    assert_eq!(
        seam_entries("get-assembled-without"),
        ["no_login"],
        "it answers the no-login page it was assembled with"
    );

    let assembled_with = crate::router::build_router(Arc::clone(&app));
    let _ = through(&assembled_with, "GET", "get-assembled-with").await;
    assert_eq!(
        seam_entries("get-assembled-with"),
        ["browser"],
        "a router assembled with a bound method serves the hosted flow"
    );
}

// ---- PD-LIM2TA: the login offload limits at and over their boundary ---------------------------

/// A paused current-thread runtime, as the hung-plugin test above builds it.
fn lim_paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
}

fn lim_credential() -> Vec<(String, Secret<String>)> {
    vec![
        ("username".to_owned(), Secret::new("alice".to_owned())),
        ("password".to_owned(), Secret::new("pw".to_owned())),
    ]
}

/// LOGIN_OFFLOAD_MAX_INFLIGHT: exactly that many sign-ins run in login plugins at once; every one
/// of them is entered and none is refused, however long they wait for a permit.
#[test]
fn lim_login_offload_max_inflight_at_limit_accepted() {
    lim_paused_runtime().block_on(async {
        let wedged = RecordingPort::new(FB_LOGIN_CREDENTIAL);
        wedged.answer(Script::Hang);
        let app = Arc::new(bound_app(wedged.clone()));
        let calls: Vec<_> = (0..LOGIN_OFFLOAD_MAX_INFLIGHT)
            .map(|_| {
                let app = Arc::clone(&app);
                let submitted = lim_credential();
                tokio::spawn(async move { complete_credential(&app, METHOD, &submitted).await.0 })
            })
            .collect();
        // Past the permit wait (but inside the step deadline): nobody was turned away.
        tokio::time::sleep(LOGIN_OFFLOAD_WAIT + Duration::from_secs(1)).await;
        assert_eq!(
            wedged.seen().len(),
            LOGIN_OFFLOAD_MAX_INFLIGHT,
            "every one of the limit's sign-ins entered its plugin"
        );
        for call in &calls {
            assert!(
                !call.is_finished(),
                "no sign-in at the limit was refused a permit"
            );
        }
    });
}

/// LOGIN_OFFLOAD_MAX_INFLIGHT + 1: with the limit's sign-ins in flight, one more is never entered:
/// it is refused (NotRun) once the permit wait passes.
#[test]
fn lim_login_offload_max_inflight_over_limit_refused() {
    lim_paused_runtime().block_on(async {
        let wedged = RecordingPort::new(FB_LOGIN_CREDENTIAL);
        wedged.answer(Script::Hang);
        let app = Arc::new(bound_app(wedged.clone()));
        let _held: Vec<_> = (0..LOGIN_OFFLOAD_MAX_INFLIGHT)
            .map(|_| {
                let app = Arc::clone(&app);
                let submitted = lim_credential();
                tokio::spawn(async move { complete_credential(&app, METHOD, &submitted).await.0 })
            })
            .collect();
        while wedged.seen().len() < LOGIN_OFFLOAD_MAX_INFLIGHT {
            tokio::task::yield_now().await;
        }
        let (extra, _) = complete_credential(&app, METHOD, &lim_credential()).await;
        assert_eq!(
            extra,
            LoginJudged::NotRun,
            "the sign-in over the limit is refused, never entered"
        );
        assert_eq!(
            wedged.seen().len(),
            LOGIN_OFFLOAD_MAX_INFLIGHT,
            "the plugin saw no sign-in over the limit"
        );
    });
}

/// LOGIN_OFFLOAD_WAIT: a sign-in queued behind a full node gets its permit when one frees just
/// inside the wait.
#[test]
fn lim_login_offload_wait_at_limit_accepted() {
    lim_paused_runtime().block_on(async {
        let all = u32::try_from(LOGIN_OFFLOAD_MAX_INFLIGHT).expect("small");
        let held = LOGIN_OFFLOAD_PERMITS
            .acquire_many(all)
            .await
            .expect("the node's permits");
        let release = tokio::spawn(async move {
            tokio::time::sleep(LOGIN_OFFLOAD_WAIT - Duration::from_millis(1)).await;
            drop(held);
        });
        assert!(
            login_permit(METHOD, "complete_login").await.is_some(),
            "a permit freed inside the wait is granted"
        );
        release.await.expect("released");
    });
}

/// LOGIN_OFFLOAD_WAIT: a sign-in whose permit would free only after the wait is refused at it.
#[test]
fn lim_login_offload_wait_over_limit_refused() {
    lim_paused_runtime().block_on(async {
        let all = u32::try_from(LOGIN_OFFLOAD_MAX_INFLIGHT).expect("small");
        let held = LOGIN_OFFLOAD_PERMITS
            .acquire_many(all)
            .await
            .expect("the node's permits");
        let release = tokio::spawn(async move {
            tokio::time::sleep(LOGIN_OFFLOAD_WAIT + Duration::from_millis(1)).await;
            drop(held);
        });
        let started = tokio::time::Instant::now();
        assert!(
            login_permit(METHOD, "complete_login").await.is_none(),
            "a permit not freed within the wait is refused"
        );
        assert!(
            started.elapsed() >= LOGIN_OFFLOAD_WAIT,
            "the refusal comes only once the wait has passed"
        );
        release.await.expect("released");
    });
}

/// LOGIN_STEP_DEADLINE: a plugin answering just inside core's step deadline signs the user in.
#[test]
fn lim_login_step_deadline_at_limit_accepted() {
    lim_paused_runtime().block_on(async {
        let port = RecordingPort::new(FB_LOGIN_CREDENTIAL);
        port.answer(Script::IdentityAfter(
            LOGIN_STEP_DEADLINE - Duration::from_millis(1),
        ));
        let app = bound_app(port.clone());
        let (judged, _) = complete_credential(&app, METHOD, &lim_credential()).await;
        assert!(
            matches!(judged, LoginJudged::Plugin(LoginOutcome::Identify(_))),
            "an answer inside the deadline signs in: {judged:?}"
        );
    });
}

/// LOGIN_STEP_DEADLINE: a plugin answering just after core's step deadline is dropped at it and
/// its caller gets the fixed outage refusal.
#[test]
fn lim_login_step_deadline_over_limit_refused() {
    lim_paused_runtime().block_on(async {
        let port = RecordingPort::new(FB_LOGIN_CREDENTIAL);
        port.answer(Script::IdentityAfter(
            LOGIN_STEP_DEADLINE + Duration::from_millis(1),
        ));
        let app = bound_app(port.clone());
        let started = tokio::time::Instant::now();
        let (judged, _) = complete_credential(&app, METHOD, &lim_credential()).await;
        assert_eq!(
            judged,
            LoginJudged::Plugin(LoginOutcome::Outage {
                retry_after_secs: None
            }),
            "an answer after the deadline is dropped: the caller gets the outage refusal"
        );
        assert!(
            started.elapsed() >= LOGIN_STEP_DEADLINE,
            "the plugin is dropped only once the deadline has passed"
        );
    });
}

// ---- F3 signoff: the login offload's published bounds ------------------------------------------

/// The tests that hold every login offload permit run one at a time.
static OFFLOAD_PERMITS_HELD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A paused current-thread runtime, once no other test holds a login offload permit.
fn paused_with_every_permit_free() -> tokio::runtime::Runtime {
    let since = std::time::Instant::now();
    while LOGIN_OFFLOAD_PERMITS.available_permits() < LOGIN_OFFLOAD_MAX_INFLIGHT
        && since.elapsed() < Duration::from_secs(30)
    {
        std::thread::sleep(Duration::from_millis(1));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
}

/// LIM-LOGIN_OFFLOAD_MAX_INFLIGHT: 16 login plugin calls hold an offload permit at once; the 17th
/// gets none and is refused (fail closed: the plugin is never entered).
#[test]
fn login_offload_max_inflight_admits_n_and_refuses_n_plus_one() {
    assert_eq!(LOGIN_OFFLOAD_MAX_INFLIGHT, 16);
    let _serial = OFFLOAD_PERMITS_HELD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    paused_with_every_permit_free().block_on(async {
        let mut held = Vec::new();
        for n in 0..16 {
            let permit = login_permit(METHOD, "begin_login").await;
            assert!(permit.is_some(), "login call {} of 16 gets a permit", n + 1);
            held.push(permit);
        }
        assert!(
            login_permit(METHOD, "begin_login").await.is_none(),
            "the 17th concurrent login call gets no permit"
        );
        drop(held);
        assert!(
            login_permit(METHOD, "begin_login").await.is_some(),
            "a freed permit admits the next one"
        );
    });
}

/// LIM-LOGIN_OFFLOAD_WAIT: with every permit held, a login call waits for one for exactly 5
/// seconds: at 4 seconds it is still waiting, at 5 it is refused.
#[test]
fn login_offload_wait_fires_at_its_published_value() {
    assert_eq!(LOGIN_OFFLOAD_WAIT, Duration::from_secs(5));
    let _serial = OFFLOAD_PERMITS_HELD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    paused_with_every_permit_free().block_on(async {
        let held = LOGIN_OFFLOAD_PERMITS
            .acquire_many(LOGIN_OFFLOAD_MAX_INFLIGHT as u32)
            .await
            .expect("every login offload permit");
        let waiting = tokio::spawn(login_permit(METHOD, "begin_login"));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(
            !waiting.is_finished(),
            "4 seconds on, the call still waits for a permit"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let got = waiting.await.expect("the waiting call ends");
        assert!(got.is_none(), "at 5 seconds it is refused without a permit");
        drop(held);
    });
}

/// LIM-LOGIN_STEP_DEADLINE: a login step the plugin never answers is dropped at exactly 30 seconds:
/// at 29 seconds it is still running, at 30 its caller gets the fixed outage refusal.
#[test]
fn login_step_deadline_fires_at_its_published_value() {
    assert_eq!(LOGIN_STEP_DEADLINE, Duration::from_secs(30));
    let port = RecordingPort::new(FB_LOGIN_REDIRECT);
    port.answer(Script::Hang);
    let app = Arc::new(bound_app(port.clone()));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(async {
            let step = {
                let app = Arc::clone(&app);
                tokio::spawn(async move {
                    begin_redirect_judged(&app, METHOD, REDIRECT_URI, "state-key-1", "nonce-1")
                        .await
                        .err()
                })
            };
            while port.seen().is_empty() {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_secs(29)).await;
            tokio::task::yield_now().await;
            assert!(
                !step.is_finished(),
                "29 seconds on, the step is still running"
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(
                step.await.expect("the step ends"),
                Some(LoginJudged::Plugin(LoginOutcome::Outage {
                    retry_after_secs: None
                })),
                "at 30 seconds the step is dropped: the fixed outage refusal"
            );
        });
}
