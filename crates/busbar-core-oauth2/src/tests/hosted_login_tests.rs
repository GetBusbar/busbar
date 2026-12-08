// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

const NOW: u64 = 1_800_000_000;

#[tokio::test]
async fn credential_form_distinguishes_read_failure_from_size_limit() {
    let read_error = Body::from_stream(futures::stream::iter([Err::<bytes::Bytes, _>(
        std::io::Error::other("form body could not be read"),
    )]));
    assert_eq!(
        credential_form_body(read_error).await,
        Err(StatusCode::BAD_REQUEST)
    );
    assert_eq!(
        credential_form_body(Body::from(vec![0; 64 * 1024 + 1])).await,
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    );
}

fn seal() -> CookieSeal {
    CookieSeal {
        key: Arc::new(StateKey::derive(&[7; 32])),
        now: NOW,
    }
}

#[test]
fn chooser_renders_declared_inert_presentation_and_generic_instance_names() {
    use busbar_contract::auth_calls::{LoginIcon, LoginIconPath, LoginPresentation};
    let presentation = LoginPresentation {
        label: "Example <identity>".into(),
        icon: Some(LoginIcon {
            view_box: [16, 16],
            paths: vec![LoginIconPath {
                data: "M0 0L8 8z".into(),
                fill: "#123456".into(),
            }],
        }),
    };
    presentation.validate().unwrap();
    let button = button_presentation("unrelated-name", Some(&presentation));
    assert_eq!(button.0, presentation.label);
    assert!(button
        .1
        .contains("<path d=\"M0 0L8 8z\" fill=\"#123456\"/>"));
    let body = render_chooser(
        &[("unrelated-name".into(), button)],
        Some("https://host.example"),
    );
    assert!(body.contains("Continue with Example &lt;identity&gt;"));
    assert!(!body.contains("<identity>"));
    assert_eq!(
        button_presentation("corp-sso", None),
        ("Corp Sso".into(), GENERIC_ICON.into())
    );
}

#[test]
fn the_same_origin_refresh_rule_against_1_5_5s() {
    for site in [Some("cross-site"), None, Some("none"), Some("same-site")] {
        assert!(!refresh_rotates_under(true, true, site), "{site:?}");
        assert!(refresh_rotates_under(false, true, site), "{site:?}");
    }
    assert!(refresh_rotates_under(true, true, Some("same-origin")));
    for needs in [true, false] {
        assert!(!refresh_rotates_under(needs, false, Some("same-origin")));
    }
}

/// AUTH-REFRESH: the hosted handler's rule as shipped rotates a key only on a same-origin
/// navigation. A cross-site, same-site, typed (`none`) or header-less `refresh=1` does not rotate.
#[test]
fn the_shipped_refresh_rule_rotates_only_on_a_same_origin_navigation() {
    for site in [Some("cross-site"), Some("same-site"), Some("none"), None] {
        assert!(!refresh_rotates(true, site), "{site:?}");
    }
    assert!(refresh_rotates(true, Some("same-origin")));
    assert!(!refresh_rotates(false, Some("same-origin")));
}

#[test]
fn begin_with_an_unrepresentable_authorize_url_fails_closed_not_panics() {
    for bad in [
        "https://idp.example.com/authorize\r\nX-Evil: 1",
        "https://idp.example.com/authorize\nX-Evil: 1",
        "https://idp.example.com/authorize?x=\u{0}",
        "https://idp.example.com/authorize?x=\u{7f}",
    ] {
        let resp = begin_outcome(
            &seal(),
            "provider",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            redirect_to(bad),
        );
        assert_eq!(
            resp.status().as_u16(),
            502,
            "an unrepresentable authorize URL must fail closed as a misbehaving module: {bad:?}"
        );
        assert!(
            resp.headers().get("location").is_none(),
            "no Location may be emitted for {bad:?}"
        );
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "no login cookie may be handed out for {bad:?}"
        );
    }
}

fn assert_branded_error_page(body: &str, heading: &str) {
    assert!(
        body.starts_with("<!doctype html>"),
        "a browser-flow failure must be a full styled HTML document, not plain text: {body}"
    );
    assert!(
        body.contains("class=\"wordmark\">Busbar"),
        "the error panel carries the Busbar brand lockup: {body}"
    );
    assert!(
        body.contains("class=\"erricon\""),
        "the error panel shows the alert glyph: {body}"
    );

    let heading_esc = heading.replace('\'', "&#39;");
    assert!(
        body.contains(&heading_esc),
        "the error panel heading is human-readable ({heading}): {body}"
    );
    assert!(
        body.contains("class=\"backlink\"") && body.contains("href=\"/auth/token\""),
        "the error panel links back to sign in: {body}"
    );
    assert!(
        body.contains("Back to sign in"),
        "the back link is labeled: {body}"
    );
}

#[test]
fn key_page_injects_base_url_verbatim() {
    let page = render_key_issued(
        "sam\x40acme.com",
        "user:sam",
        "bb_live_7Qm2",
        "https://busbar.example.com",
        "provider",
    );
    assert!(
        page.contains("https://busbar.example.com"),
        "base_url must be rendered verbatim"
    );
    assert!(
        !page.contains("https://busbar.example.com/v1"),
        "base_url must NOT carry a /v1 suffix (BYOK clients append their own)"
    );
    assert!(page.contains("bb_live_7Qm2"), "the key is shown");

    assert!(page.contains("Refresh key"));
    assert!(page.contains("/auth/token?method=provider"));
    assert!(!page.contains("won't see this key again"));
}

#[test]
fn key_page_has_copy_buttons_wired_to_clipboard() {
    let page = render_key_issued(
        "sam\x40acme.com",
        "user:sam",
        "bb_live_7Qm2",
        "https://busbar.example.com",
        "provider",
    );

    assert!(
        page.contains("function bbCopy(") && page.contains("navigator.clipboard"),
        "the self-contained copy JS is inlined"
    );
    assert!(
        page.contains("document.execCommand('copy')"),
        "a non-secure-context fallback is present"
    );

    assert!(
        page.contains("class=\"copy\"")
            && page.contains("aria-label=\"Copy your API key\"")
            && page.contains("onclick=\"bbCopy(this)\""),
        "the key has an accessible, wired Copy button: {page}"
    );
    assert!(
        page.contains("data-copy=\"bb_live_7Qm2\""),
        "the key Copy button carries the key value to copy: {page}"
    );

    assert!(
        page.contains("class=\"copymini\"")
            && page.contains("aria-label=\"Copy the base URL and API key\""),
        "the BYOK block has its own Copy button: {page}"
    );
    assert!(
        page.contains(
            "data-copy=\"base_url: https://busbar.example.com&#10;api_key: bb_live_7Qm2\""
        ),
        "the BYOK Copy button copies the base_url + api_key block: {page}"
    );

    assert!(
        page.contains("class=\"signout\"")
            && page.contains("href=\"/auth/token?logout=1\"")
            && page.contains("Sign out"),
        "the success page offers a Sign out control: {page}"
    );
}

#[test]
fn pkce_code_challenge_is_s256_of_verifier() {
    let verifier = pkce::random_b64url(pkce::VERIFIER_BYTES).expect("OS randomness");
    let challenge = pkce::code_challenge_s256(&verifier);
    let expected = B64.encode(busbar_contract::crypto::sha256(verifier.as_bytes()));
    assert_eq!(challenge, expected);

    assert!(!challenge.contains('+') && !challenge.contains('/') && !challenge.contains('='));
}

fn body_of(resp: Response) -> String {
    let bytes = futures::executor::block_on(async {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
    });
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn door_cookie() -> LoginCookie {
    LoginCookie {
        method: "idp".into(),
        code_verifier: String::new(),
        state: "st".into(),
        nonce: "the-core-nonce".into(),
        plugin_state: SEALED.into(),
        refresh: false,
        iat: NOW,
    }
}

/// The plugin STATE as the kernel sealed it (opaque here).
const SEALED: &str = "the-sealed-plugin-state";

/// The public URL the bind checked, and the redirect address it makes.
const PUBLIC_URL: &str = "https://busbar.example.com";
const REDIRECT_URI: &str = "https://busbar.example.com/auth/token";

/// A redirect begin whose plugin answered `url`, its STATE already sealed by the kernel.
fn redirect_to(url: &str) -> Begun {
    Begun::Redirect(RedirectStart {
        url: url.into(),
        sealed_state: SEALED.into(),
    })
}

/// One COMPLETE as the fake door received it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Completed {
    method: String,
    query: String,
    plugin_state: String,
    state: String,
    nonce: String,
    redirect_uri: String,
}

/// A scripted generation under the real [`AppDoor`] (`Generation::Scripted`): it stands in for
/// what the door reaches past core. It counts and records every COMPLETE (the only callback step
/// that reaches the plugin), every credential begin step, every claim (a store call) and every
/// credential attempt (the limiter's store calls, then the plugin); it answers the claim and the
/// completion it was given (a credential begin with the username and password form, an attempt
/// declined); and it keeps the audit rows the door's gate admitted. The door's throttle and its
/// audit gate run over a REAL login guard, `guard`, at the clock `now`, for the sender `source`
/// (`None`: unattributed, never throttled per source, gated as `unattributed`).
pub(super) struct Scripted {
    bound: bool,
    /// The public URL the bind checked for the bound method.
    public_url: &'static str,
    /// The bound method's login kind.
    kind: LoginKind,
    claim: StateClaim,
    answer: LoginJudged,
    guard: LoginGuard,
    source: Option<ClientSource>,
    now: std::sync::atomic::AtomicU64,
    seen: std::sync::Mutex<Vec<Completed>>,
    rows: std::sync::Mutex<Vec<LoginAudit>>,
    claims: std::sync::atomic::AtomicUsize,
    begins: std::sync::atomic::AtomicUsize,
    attempts: std::sync::atomic::AtomicUsize,
}

impl Scripted {
    /// A redirect method's generation whose COMPLETE answers `answer`, from an unattributed
    /// sender, over a fresh login guard at [`NOW`].
    fn answering(answer: LoginJudged) -> Self {
        Self {
            bound: true,
            public_url: PUBLIC_URL,
            kind: LoginKind::Redirect,
            claim: StateClaim::Fresh,
            answer,
            guard: LoginGuard::with_sink(drop_gate_rows),
            source: None,
            now: std::sync::atomic::AtomicU64::new(NOW),
            seen: std::sync::Mutex::default(),
            rows: std::sync::Mutex::default(),
            claims: std::sync::atomic::AtomicUsize::new(0),
            begins: std::sync::atomic::AtomicUsize::new(0),
            attempts: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    /// A credential method's generation over `guard`, from [`form_source`], at [`NOW`].
    fn over(guard: LoginGuard) -> Self {
        Self {
            kind: LoginKind::Credential,
            guard,
            source: Some(form_source()),
            ..Self::answering(LoginJudged::NotRun)
        }
    }
    /// The real door over this generation, from its sender.
    fn door(&self) -> AppDoor<'_> {
        AppDoor {
            generation: Generation::Scripted(self),
            source: self.source,
        }
    }
    fn seen(&self) -> Vec<Completed> {
        self.seen.lock().unwrap().clone()
    }
    fn completes(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn rows(&self) -> Vec<LoginAudit> {
        self.rows.lock().unwrap().clone()
    }
    fn claims(&self) -> usize {
        self.claims.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn begins(&self) -> usize {
        self.begins.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn attempts(&self) -> usize {
        self.attempts.load(std::sync::atomic::Ordering::SeqCst)
    }

    // What the door reads of this generation.

    pub(super) fn bound(&self) -> Option<Arc<str>> {
        self.bound.then(|| Arc::from(self.public_url))
    }
    pub(super) fn kind_of(&self) -> Option<(LoginKind, Arc<str>)> {
        self.bound.then(|| (self.kind, Arc::from(self.public_url)))
    }
    pub(super) fn claim(&self) -> StateClaim {
        self.claims
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.claim
    }
    pub(super) fn complete(
        &self,
        cookie: &LoginCookie,
        callback_query: &str,
        redirect_uri: &str,
    ) -> LoginJudged {
        self.seen.lock().unwrap().push(Completed {
            method: cookie.method.clone(),
            query: callback_query.into(),
            plugin_state: cookie.plugin_state.clone(),
            state: cookie.state.clone(),
            nonce: cookie.nonce.clone(),
            redirect_uri: redirect_uri.into(),
        });
        self.answer.clone()
    }
    pub(super) fn guard(&self) -> &LoginGuard {
        &self.guard
    }
    pub(super) fn now(&self) -> u64 {
        self.now.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub(super) fn begin(&self) -> LoginOutcome {
        self.begins
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        LoginOutcome::Prompt(username_password())
    }
    pub(super) fn attempt(&self) -> CredentialVerdict {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        CredentialVerdict::Declined
    }
    pub(super) fn record(&self, row: &LoginAudit) {
        self.rows.lock().unwrap().push(row.clone());
    }
}

/// The callback over `door`, with `query` as the browser sent it.
async fn run_callback(
    door: &Scripted,
    cookie: Option<String>,
    query: &str,
) -> Result<(LoginCookie, Principal), Box<Response>> {
    run_signed_in(door, cookie, query)
        .await
        .map(|signed_in| (signed_in.cookie, signed_in.principal))
}

/// [`run_callback`], with the public URL the sign-in completed under.
async fn run_signed_in(
    door: &Scripted,
    cookie: Option<String>,
    query: &str,
) -> Result<SignedIn, Box<Response>> {
    let state = parse_query(query)
        .into_iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v);
    redirect_callback(&door.door(), &seal(), cookie, query, state.as_deref()).await
}

#[test]
fn a_door_login_begins_with_the_plugins_authorize_url() {
    let resp = begin_outcome(
        &seal(),
        "idp",
        None,
        "https://busbar.example.com",
        "state".into(),
        "nonce".into(),
        false,
        redirect_to("https://idp.example.com/authorize?x=1"),
    );
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://idp.example.com/authorize?x=1"
    );
    assert!(resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").starts_with("__Host-busbar_login=")));
}

#[tokio::test]
async fn a_door_callback_hands_the_plugin_the_cookies_state_and_nonce() {
    let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    let cookie = door_cookie().encode(&seal());
    let (finished, principal) = run_callback(&door, Some(cookie), "code=the-code&state=st")
        .await
        .expect("an identified principal passes through");
    assert_eq!(principal.id, "alice");
    assert_eq!(finished.method, "idp");
    assert_eq!(
        door.seen(),
        vec![Completed {
            method: "idp".into(),
            query: "code=the-code&state=st".into(),
            plugin_state: SEALED.into(),
            state: "st".into(),
            nonce: "the-core-nonce".into(),
            redirect_uri: REDIRECT_URI.into(),
        }],
        "one COMPLETE, with the cookie's state, nonce and sealed plugin STATE"
    );
    assert!(
        door_cookie().code_verifier.is_empty(),
        "the core mints no PKCE verifier for a door plugin: the plugin keeps its own in STATE"
    );
    assert!(
        !format!("{:?}", door.seen()).contains("REAL-SECRET-XYZ"),
        "not in the complete the plugin is handed"
    );
}

#[test]
fn a_door_callback_renders_each_answer_on_its_page() {
    for (outcome, status, heading) in [
        (
            LoginOutcome::SecurityCheckFailed,
            400,
            "Sign-in couldn't be verified",
        ),
        (LoginOutcome::Reject, 401, "Sign-in was declined"),
    ] {
        let resp = callback_outcome("idp", outcome.clone()).unwrap_err();
        assert_eq!(resp.status().as_u16(), status, "{outcome:?}");
        assert_branded_error_page(&body_of(*resp), heading);
    }
    let principal = callback_outcome("idp", LoginOutcome::Identify(Principal::from_id("alice")))
        .expect("an identified principal passes through to the real self-key issuer");
    assert_eq!(principal.id, "alice");
    let unreachable = callback_outcome(
        "idp",
        LoginOutcome::Outage {
            retry_after_secs: None,
        },
    )
    .unwrap_err();
    let page = provider_unreachable(None);

    assert_eq!(unreachable.status().as_u16(), 503);
    assert_eq!(
        unreachable
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap()),
        Some(PROVIDER_RETRY_AFTER_SECS.to_string().as_str()),
        "retryable: the client is told when"
    );
    assert_eq!(unreachable.status(), page.status());
    assert_eq!(body_of(*unreachable), body_of(page));
}

#[test]
fn an_outage_sends_the_idps_retry_after_clamped() {
    for (stated, sent) in [
        (Some(120), 120),
        (Some(999_999), 3600),
        (Some(u64::MAX), 3600),
        (Some(3600), 3600),
        (Some(1), 1),
        (Some(0), 1),
        (None, 5),
    ] {
        let outcome = LoginOutcome::Outage {
            retry_after_secs: stated,
        };
        let retry_after = |resp: &Response| {
            resp.headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string())
        };
        let redirect = callback_outcome("idp", outcome.clone()).unwrap_err();
        assert_eq!(redirect.status().as_u16(), 503, "{stated:?}");
        assert_eq!(retry_after(&redirect), Some(sent.to_string()), "{stated:?}");
        assert_branded_error_page(&body_of(*redirect), "Couldn't reach your provider");

        let posted = credential_outcome("idp", outcome).unwrap_err();
        assert_eq!(posted.status().as_u16(), 503, "{stated:?}");
        assert_eq!(retry_after(&posted), Some(sent.to_string()), "{stated:?}");
        assert_branded_error_page(&body_of(*posted), "Couldn't reach your provider");
    }
}

#[test]
fn a_rejected_begin_callback_and_credential_keep_their_original_response_statuses() {
    let begun = begin_outcome(
        &seal(),
        "idp",
        None,
        "https://busbar.example.com",
        "state".into(),
        "nonce".into(),
        false,
        Begun::Refused(FailReason::Declined),
    );
    let called = callback_outcome("idp", LoginOutcome::Reject).unwrap_err();
    let submitted = credential_outcome("test-login-double", LoginOutcome::Reject).unwrap_err();
    assert_eq!(
        (
            begun.status().as_u16(),
            called.status().as_u16(),
            submitted.status().as_u16()
        ),
        (502, 401, 401),
        "a faulted step finalized as Reject retains begin/callback/credential response statuses",
    );
}

#[test]
fn a_login_cookie_in_a_later_field_matches_its_joined_form() {
    let cookie = door_cookie().encode(&seal());
    let mut split = Request::new(Body::empty());
    split
        .headers_mut()
        .append(header::COOKIE, "unrelated=first".parse().unwrap());
    split.headers_mut().append(
        header::COOKIE,
        format!("{LOGIN_COOKIE}={cookie}").parse().unwrap(),
    );
    let mut joined = Request::new(Body::empty());
    joined.headers_mut().insert(
        header::COOKIE,
        format!("unrelated=first; {LOGIN_COOKIE}={cookie}")
            .parse()
            .unwrap(),
    );
    let split_value = read_cookie(&split).expect("the login cookie is present");
    assert_eq!(Some(split_value.clone()), read_cookie(&joined));
    assert_eq!(
        LoginCookie::decode(&split_value, &seal()).unwrap().state,
        door_cookie().state
    );
}

#[test]
fn login_cookie_fields_keep_first_match_and_existing_pair_grammar() {
    for (fields, expected) in [
        (
            vec!["__Host-busbar_login=first", "__Host-busbar_login=second"],
            Some("first"),
        ),
        (
            vec![
                "other=x",
                "__Host-busbar_login=first; __Host-busbar_login=second",
            ],
            Some("first"),
        ),
        (
            vec!["__Host-busbar_login=", "__Host-busbar_login=second"],
            Some(""),
        ),
        (
            vec!["bad-pair", " __Host-busbar_login=value "],
            Some("value"),
        ),
        (vec!["__Host-busbar_login =wrong", "other=x"], None),
    ] {
        let mut req = Request::new(Body::empty());
        for field in fields {
            req.headers_mut()
                .append(header::COOKIE, field.parse().unwrap());
        }
        assert_eq!(read_cookie(&req).as_deref(), expected);
    }
    let mut req = Request::new(Body::empty());
    req.headers_mut().append(
        header::COOKIE,
        axum::http::HeaderValue::from_bytes(b"unreadable=\x80").unwrap(),
    );
    req.headers_mut()
        .append(header::COOKIE, "__Host-busbar_login=later".parse().unwrap());
    assert_eq!(read_cookie(&req), None);
}

#[test]
fn credential_prompt_uses_declared_label_and_keeps_private_form_transport() {
    use busbar_contract::auth::{FieldKind, LoginField, LoginForm};
    let presentation = busbar_contract::auth_calls::LoginPresentation {
        label: "Example <directory>".into(),
        icon: None,
    };
    let response = begin_outcome(
        &seal(),
        "unrelated-instance",
        Some(&presentation),
        "https://host.example",
        "state\"value".into(),
        String::new(),
        false,
        Begun::Prompt(LoginForm {
            fields: vec![LoginField {
                name: "password".into(),
                label: "Password".into(),
                kind: FieldKind::Password,
                required: true,
            }],
        }),
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"));
    let html = body_of(response);
    assert!(html.contains("Example &lt;directory&gt; credentials"));
    assert!(html.contains("method=\"post\" action=\"/auth/token\""));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("state&quot;value"));
}

#[test]
fn a_held_subject_sees_the_on_hold_page_with_its_coded_reason() {
    use busbar_kernel::governance::SelfMintRefusal;
    for (reason, says) in [
        (
            SelfMintRefusal::Disabled,
            "BUSBAR-4043: your self-serve key is on hold: an administrator disabled it; ask your \
             Busbar administrator to re-enable or delete it. See \
             https://getbusbar.com/docs/1.6/errors/BUSBAR-4043",
        ),
        (
            SelfMintRefusal::Revoked,
            "BUSBAR-4043: your self-serve key is on hold: an administrator revoked it, and a \
             revoked key is never re-enabled; ask your Busbar administrator to delete it so your \
             next sign-in issues a new key. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043",
        ),
        (
            SelfMintRefusal::OtherProvider,
            "BUSBAR-4043: your self-serve key is on hold: it was issued through a different \
             sign-in provider; sign in with that provider, or ask your Busbar administrator to \
             delete it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043",
        ),
        (
            SelfMintRefusal::Held,
            "BUSBAR-4043: your self-serve key is on hold: your account is on hold; ask your \
             Busbar administrator. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043",
        ),
    ] {
        let resp = issue_page(
            "https://busbar.example.com",
            "corp",
            SelfKeyIssue::Held(reason),
        );
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{reason:?}");
        let body = body_of(resp);
        assert_branded_error_page(&body, "Your key is on hold");
        assert!(
            body.contains(says),
            "{reason:?}: the page explains the hold with its code: {body}"
        );
        assert!(
            !body.contains("No access yet"),
            "{reason:?}: a hold is not merged with a missing grant: {body}"
        );
    }
}

#[test]
fn the_login_cookie_is_host_prefixed_with_path_root() {
    let response = begin_outcome(
        &seal(),
        "idp",
        None,
        "https://busbar.example.com",
        "state".into(),
        "nonce".into(),
        false,
        redirect_to("https://idp.example.com/authorize"),
    );
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-busbar_login="), "{cookie}");
    assert!(
        cookie.contains("; Path=/;") && cookie.contains("Secure"),
        "{cookie}"
    );
    assert!(!cookie.contains("Domain"), "{cookie}");
    assert!(clear_cookie().contains("Path=/;") && clear_cookie().contains("Max-Age=0"));
}

#[test]
fn a_forged_or_tampered_login_cookie_is_refused() {
    use base64::Engine as _;
    let honest = door_cookie().encode(&seal());
    assert!(LoginCookie::decode(&honest, &seal()).is_some());

    // 1.6 dev's attack: a hand-written, unsigned cookie naming the attacker's own state.
    let unsigned = B64.encode(json::to_vec(&door_cookie()).unwrap());
    assert!(LoginCookie::decode(&unsigned, &seal()).is_none());

    // A signed cookie whose payload was edited (here: `refresh` flipped on).
    let (payload, tag) = honest.split_once('.').unwrap();
    let mut edited: json::Value = json::parse_value(&B64.decode(payload).unwrap()).unwrap();
    edited["refresh"] = json::Value::from(true);
    let edited = format!("{}.{tag}", B64.encode(json::to_vec(&edited).unwrap()));
    assert!(LoginCookie::decode(&edited, &seal()).is_none());

    // Another deployment's key.
    let other = CookieSeal {
        key: Arc::new(StateKey::derive(&[8; 32])),
        now: NOW,
    };
    assert!(LoginCookie::decode(&honest, &other).is_none());
}

#[test]
fn a_login_cookie_expires_with_its_issue_time() {
    let honest = door_cookie().encode(&seal());
    let later = |secs: u64| CookieSeal {
        key: Arc::new(StateKey::derive(&[7; 32])),
        now: NOW + secs,
    };
    assert!(LoginCookie::decode(&honest, &later(600)).is_some());
    assert!(LoginCookie::decode(&honest, &later(601)).is_none());
    let early = CookieSeal {
        key: Arc::new(StateKey::derive(&[7; 32])),
        now: NOW - 3600,
    };
    assert!(
        LoginCookie::decode(&honest, &early).is_none(),
        "an issue time from the future is refused"
    );
}

#[test]
fn throttled_page_is_branded_and_identical_whichever_limiter_tripped() {
    let a = verdict_response(
        "corp-ad",
        CredentialVerdict::Throttled {
            retry_after_secs: 900,
        },
    )
    .unwrap_err();
    let b = verdict_response(
        "other",
        CredentialVerdict::Throttled {
            retry_after_secs: 900,
        },
    )
    .unwrap_err();
    assert_eq!(a.status().as_u16(), 429);
    assert_eq!(a.headers()[header::RETRY_AFTER], "900");
    assert_eq!(a.headers(), b.headers());
    let body = body_of(*a);
    assert_eq!(body, body_of(*b));
    assert_branded_error_page(&body, "Too many sign-in attempts");
    assert!(body.contains("Please wait a few minutes"));
    assert!(!body.to_lowercase().contains("locked"), "never says locked");
}

#[test]
fn the_limiter_verdicts_render_their_pages() {
    for (verdict, status, heading) in [
        (CredentialVerdict::Malformed, 400, "Sign-in didn't finish"),
        (CredentialVerdict::Declined, 401, "Sign-in was declined"),
        (
            CredentialVerdict::Unavailable {
                retry_after_secs: None,
            },
            503,
            "Couldn't reach your provider",
        ),
        (
            CredentialVerdict::Unavailable {
                retry_after_secs: Some(30),
            },
            503,
            "Couldn't reach your provider",
        ),
        (CredentialVerdict::Unfinished, 502, "Sign-in didn't finish"),
    ] {
        let response = verdict_response("idp", verdict.clone()).unwrap_err();
        assert_eq!(response.status().as_u16(), status, "{verdict:?}");
        assert!(
            response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap().contains("Max-Age=0")),
            "{verdict:?} clears the cookie"
        );
        assert_branded_error_page(&body_of(*response), heading);
    }
}

/// DEPENDENCY-LADDER C6 (form_urlencoded) pins the callback query reader before the hand decoder
/// goes: empty pieces skipped, a bare name kept with an empty value, `+` a space, `%XX` decoded,
/// a short escape kept, invalid UTF-8 replaced.
#[test]
fn the_callback_query_reads_as_a_form() {
    let pairs = parse_query("code=a%2Fb&&state=x+y%21&bare&bad=%zz%4&lossy=%FF&=v");
    let expected: Vec<(String, String)> = [
        ("code", "a/b"),
        ("state", "x y!"),
        ("bare", ""),
        ("bad", "%zz%4"),
        ("lossy", "\u{fffd}"),
        ("", "v"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    assert_eq!(pairs, expected);
}

/// #359 SEC-L8: the cookie-bound hosted login page refuses to render inside another origin's frame.
#[test]
fn credential_prompt_refuses_framing() {
    use busbar_contract::auth::{FieldKind, LoginField, LoginForm};
    let response = begin_outcome(
        &seal(),
        "unrelated-instance",
        None,
        "https://host.example",
        "state".into(),
        String::new(),
        false,
        Begun::Prompt(LoginForm {
            fields: vec![LoginField {
                name: "password".into(),
                label: "Password".into(),
                kind: FieldKind::Password,
                required: true,
            }],
        }),
    );
    assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(
        response.headers()[header::CONTENT_SECURITY_POLICY],
        "frame-ancestors 'none'"
    );
}

// ---- FINISH-g4-plugin-login (E): the hosted flow drives the native doors ----

fn login_cookie_set(resp: &Response) -> bool {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").starts_with("__Host-busbar_login="))
}

/// (a) P3: core sends the browser only to an absolute `https` URL, or `http` on a loopback host,
/// with no user info. Anything else a plugin answers is a 502 and no login cookie.
#[test]
fn a_plugin_authorize_url_must_be_https_or_loopback_http_without_userinfo() {
    for bad in [
        "javascript:alert(1)",
        "/relative",
        "http://idp.example.com/a",
        "https://u:p@idp.example.com/",
        "https://u@idp.example.com/",
        "//idp.example.com/a",
        "data:text/html,hi",
        "https:/\\idp.example.com/a",
        "https://idp.example.com/a b",
        "",
    ] {
        let resp = begin_outcome(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            redirect_to(bad),
        );
        assert_eq!(resp.status().as_u16(), 502, "{bad:?}");
        assert!(resp.headers().get(header::LOCATION).is_none(), "{bad:?}");
        assert!(!login_cookie_set(&resp), "no login cookie for {bad:?}");
        assert_branded_error_page(&body_of(resp), "Sign-in unavailable");
    }
    for good in [
        "https://idp.example.com/a",
        "HTTPS://idp.example.com/a",
        "http://127.0.0.1:9/a",
        "http://[::1]:9/a",
    ] {
        let resp = begin_outcome(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            redirect_to(good),
        );
        assert_eq!(resp.status().as_u16(), 302, "{good:?}");
        assert_eq!(resp.headers()[header::LOCATION], good);
        assert!(login_cookie_set(&resp), "{good:?}");
    }
}

/// (b) P7: the cookie written on the 302 carries the plugin's STATE as the kernel sealed it,
/// inside the cookie's MAC, and never the plaintext STATE.
#[test]
fn the_redirect_cookie_carries_the_sealed_plugin_state_never_the_plaintext() {
    use base64::Engine as _;
    use busbar_kernel::auth::login_seal::{binding, LoginSeal};
    const STATE: &[u8] = b"pkce-verifier=PLAINTEXT-PLUGIN-STATE";
    let key = LoginSeal::derive(&[9; 32]).expect("a seal key");
    let sealed = key
        .seal(&binding("idp", "core-state"), STATE)
        .expect("the STATE seals");
    let resp = begin_outcome(
        &seal(),
        "idp",
        None,
        "https://busbar.example.com",
        "core-state".into(),
        "core-nonce".into(),
        false,
        Begun::Redirect(RedirectStart {
            url: "https://idp.example.com/authorize".into(),
            sealed_state: sealed.clone(),
        }),
    );
    assert_eq!(resp.status().as_u16(), 302);
    let set = resp.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    let value = set
        .strip_prefix("__Host-busbar_login=")
        .and_then(|v| v.split(';').next())
        .expect("the login cookie value");
    let cookie = LoginCookie::decode(value, &seal()).expect("an honest cookie decodes");
    assert_eq!(
        cookie.plugin_state, sealed,
        "the sealed STATE rides the cookie"
    );
    assert_eq!(cookie.state, "core-state");
    assert_eq!(cookie.nonce, "core-nonce");
    assert!(
        cookie.code_verifier.is_empty(),
        "no core PKCE for a door method"
    );
    let (payload, _) = value.split_once('.').unwrap();
    let json = String::from_utf8(B64.decode(payload).unwrap()).unwrap();
    for text in [value, json.as_str(), set.as_str()] {
        assert!(!text.contains("PLAINTEXT-PLUGIN-STATE"), "{text}");
        assert!(!text.contains(&B64.encode(STATE)), "{text}");
    }
    assert_eq!(
        key.open(&binding("idp", "core-state"), &cookie.plugin_state)
            .expect("the cookie's STATE opens for its own method and state")
            .as_slice(),
        STATE
    );
}

/// An empty sealed STATE is no redirect start (fail closed: the callback could not complete it).
#[test]
fn a_redirect_without_a_sealed_state_is_refused() {
    let resp = begin_outcome(
        &seal(),
        "idp",
        None,
        "https://busbar.example.com",
        "state".into(),
        "nonce".into(),
        false,
        Begun::Redirect(RedirectStart {
            url: "https://idp.example.com/authorize".into(),
            sealed_state: String::new(),
        }),
    );
    assert_eq!(resp.status().as_u16(), 502);
    assert!(!login_cookie_set(&resp));
}

/// (c) P4: a callback whose query state is not the cookie's is refused before the plugin.
#[tokio::test]
async fn a_callback_with_a_foreign_state_is_refused_without_a_plugin_call() {
    let cookie = door_cookie().encode(&seal());
    // One generation per query: the real door's audit gate writes one row per subject a minute,
    // and the three refusals here share theirs (method, reason, unattributed sender).
    let (mut completes, mut rows) = (0, Vec::new());
    for query in [
        "code=the-code&state=other",
        "code=the-code",
        "code=the-code&state=",
    ] {
        let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
            Principal::from_id("alice"),
        )));
        let resp = run_callback(&door, Some(cookie.clone()), query)
            .await
            .err()
            .expect("refused");
        assert_eq!(resp.status().as_u16(), 400, "{query}");
        assert_branded_error_page(&body_of(*resp), "Sign-in couldn't be verified");
        completes += door.completes();
        rows.extend(door.rows());
    }
    assert_eq!(completes, 0, "the plugin is never called");
    assert_eq!(
        rows,
        vec![
            LoginAudit::Failed {
                method: "idp".into(),
                reason: FailReason::State,
            };
            3
        ]
    );
}

/// (d) P7/P8: a cookie with no sealed STATE, or whose STATE was edited, completes nothing.
#[tokio::test]
async fn a_cookie_with_an_empty_or_tampered_plugin_state_makes_no_plugin_call() {
    use base64::Engine as _;
    let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    let mut empty = door_cookie();
    empty.plugin_state = String::new();
    let resp = run_callback(&door, Some(empty.encode(&seal())), "code=c&state=st")
        .await
        .err()
        .expect("refused");
    assert_eq!(resp.status().as_u16(), 400);
    assert_branded_error_page(&body_of(*resp), "Sign-in couldn't be verified");
    assert_eq!(
        door.rows(),
        vec![LoginAudit::Failed {
            method: "idp".into(),
            reason: FailReason::SecurityCheck,
        }]
    );

    let honest = door_cookie().encode(&seal());
    let (payload, tag) = honest.split_once('.').unwrap();
    let mut edited: json::Value = json::parse_value(&B64.decode(payload).unwrap()).unwrap();
    edited["plugin_state"] = json::Value::from("another-logins-sealed-state");
    let tampered = format!("{}.{tag}", B64.encode(json::to_vec(&edited).unwrap()));
    let resp = run_callback(&door, Some(tampered), "code=c&state=st")
        .await
        .err()
        .expect("refused");
    assert_eq!(resp.status().as_u16(), 400);

    assert_eq!(door.completes(), 0, "the plugin is never called");
}

/// (e) The plugin parses its own callback: it gets the query exactly as the browser sent it.
#[tokio::test]
async fn the_callback_hands_the_door_the_raw_query_unchanged() {
    let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    let query = "code=a%2Fb+c&state=st&iss=https%3A%2F%2Fidp.example.com&session_state=x%3Dy&&bare";
    run_callback(&door, Some(door_cookie().encode(&seal())), query)
        .await
        .expect("signed in");
    let seen = door.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].query, query);
}

/// A replayed cookie and an unreachable claim store are refused before the plugin.
#[tokio::test]
async fn a_replayed_or_unclaimable_callback_makes_no_plugin_call() {
    for (claim, status, reason) in [
        (StateClaim::Replayed, 400, FailReason::Replayed),
        (StateClaim::Unavailable, 503, FailReason::Outage),
    ] {
        let mut door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
            Principal::from_id("alice"),
        )));
        door.claim = claim;
        let resp = run_callback(
            &door,
            Some(door_cookie().encode(&seal())),
            "code=c&state=st",
        )
        .await
        .err()
        .expect("refused");
        assert_eq!(resp.status().as_u16(), status, "{claim:?}");
        assert_eq!(door.completes(), 0, "{claim:?}");
        assert_eq!(
            door.rows(),
            vec![LoginAudit::Failed {
                method: "idp".into(),
                reason,
            }],
            "{claim:?}"
        );
    }
}

/// A method no longer bound after a reload completes nothing.
#[tokio::test]
async fn a_callback_for_an_unbound_method_makes_no_plugin_call() {
    let mut door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    door.bound = false;
    let resp = run_callback(
        &door,
        Some(door_cookie().encode(&seal())),
        "code=c&state=st",
    )
    .await
    .err()
    .expect("refused");
    assert_eq!(resp.status().as_u16(), 400);
    assert_branded_error_page(&body_of(*resp), "Sign-in method not found");
    assert_eq!(door.completes(), 0);
}

/// Every refusal from the state check on is audited: a callback whose method is no longer bound
/// (a reload removed or replaced it) writes one auth.login_failed row, reason `unbound`.
#[tokio::test]
async fn a_callback_for_an_unbound_method_is_audited() {
    let mut door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    door.bound = false;
    let cookie = door_cookie();
    let refused = run_callback(&door, Some(cookie.encode(&seal())), "code=c&state=st").await;
    assert!(refused.is_err(), "an unbound method is refused");
    assert_eq!(
        door.rows(),
        vec![LoginAudit::Failed {
            method: cookie.method.clone(),
            reason: FailReason::Unbound,
        }],
        "one audit row names the unbound method"
    );
    assert_eq!(
        audit_row(&door.rows()[0]).message,
        "sign-in failed: unbound"
    );
}

/// P10: a faulted plugin is declined; one never run is unavailable.
#[tokio::test]
async fn a_faulted_or_unrun_completion_renders_declined_or_unavailable() {
    for (judged, status, heading, reason) in [
        (
            LoginJudged::Faulted,
            401,
            "Sign-in was declined",
            FailReason::Declined,
        ),
        (
            LoginJudged::NotRun,
            503,
            "Couldn't reach your provider",
            FailReason::Outage,
        ),
        (
            LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed),
            400,
            "Sign-in couldn't be verified",
            FailReason::SecurityCheck,
        ),
        (
            LoginJudged::Plugin(LoginOutcome::Outage {
                retry_after_secs: Some(30),
            }),
            503,
            "Couldn't reach your provider",
            FailReason::Outage,
        ),
    ] {
        let door = Scripted::answering(judged.clone());
        let resp = run_callback(
            &door,
            Some(door_cookie().encode(&seal())),
            "code=c&state=st",
        )
        .await
        .err()
        .expect("refused");
        assert_eq!(resp.status().as_u16(), status, "{judged:?}");
        assert!(
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap().contains("Max-Age=0")),
            "{judged:?} clears the cookie"
        );
        assert_branded_error_page(&body_of(*resp), heading);
        assert_eq!(door.completes(), 1, "{judged:?}");
        assert_eq!(
            door.rows(),
            vec![LoginAudit::Failed {
                method: "idp".into(),
                reason,
            }],
            "{judged:?}"
        );
    }
}

/// (f) P11: one audit row per redirect completion, and none carries the code, the state, the
/// nonce or the plugin's STATE.
#[tokio::test]
async fn a_redirect_completion_writes_one_audit_row_without_secret_material() {
    use busbar_kernel::audit_ring::{OUTCOME_APPLIED, OUTCOME_REJECTED};
    let cookie = || {
        LoginCookie {
            state: "CORE-STATE-789".into(),
            nonce: "CORE-NONCE-456".into(),
            plugin_state: "SEALED-STATE-321".into(),
            ..door_cookie()
        }
        .encode(&seal())
    };
    let secrets = [
        "THE-CODE-123",
        "CORE-STATE-789",
        "CORE-NONCE-456",
        "SEALED-STATE-321",
    ];
    let query = "code=THE-CODE-123&state=CORE-STATE-789";

    let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    run_callback(&door, Some(cookie()), query)
        .await
        .expect("signed in");
    let rows = door.rows();
    assert_eq!(
        rows,
        vec![LoginAudit::Succeeded {
            method: "idp".into(),
            subject: "alice".into(),
        }]
    );
    let written = audit_row(&rows[0]);
    assert_eq!(written.action, "auth.login_succeeded");
    assert_eq!(written.resource, "login:idp");
    assert_eq!(written.outcome, OUTCOME_APPLIED);
    assert_eq!(written.principal, "alice");

    let door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Reject));
    run_callback(&door, Some(cookie()), query)
        .await
        .err()
        .expect("declined");
    let rows = door.rows();
    assert_eq!(
        rows,
        vec![LoginAudit::Failed {
            method: "idp".into(),
            reason: FailReason::Declined,
        }]
    );
    let refused = audit_row(&rows[0]);
    assert_eq!(refused.action, "auth.login_failed");
    assert_eq!(refused.resource, "login:idp");
    assert_eq!(refused.outcome, OUTCOME_REJECTED);
    assert_eq!(refused.principal, "anonymous");
    assert!(refused.message.contains("declined"), "{refused:?}");

    for row in [written, refused] {
        let text = format!("{row:?}");
        for secret in secrets {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    for reason in [
        FailReason::State,
        FailReason::Replayed,
        FailReason::SecurityCheck,
        FailReason::Declined,
        FailReason::Outage,
    ] {
        let row = audit_row(&LoginAudit::Failed {
            method: "idp".into(),
            reason,
        });
        assert_eq!(row.action, "auth.login_failed");
        assert_eq!(row.principal, "anonymous");
        assert!(row.message.contains(reason.as_str()), "{row:?}");
        assert!(
            ["state", "replayed", "security_check", "declined", "outage"]
                .contains(&reason.as_str())
        );
    }
}

// ---- FINISH-g4-plugin-login RE-REVIEW R1 and R2 (designer B, conditions 3 and 4) ----

/// The key a test sign-in is shown: unique, so any copy of it in a header, a URL, an audit row or a
/// log line is found.
const MINTED_KEY: &str = "bb_live_MINTED-KEY-8c1f";

fn issued() -> SelfKeyIssue {
    SelfKeyIssue::Issued {
        subject: "idp|4242".into(),
        group: "user:idp|4242".into(),
        secret: busbar_contract::redacted::Secret::new(MINTED_KEY.to_owned()),
    }
}

/// Every HTML answer of the hosted login, the key page first: each is no-store and names no
/// `Referer`, so the callback URL that renders the key (it carries the code and the state) never
/// leaves the page in a `Referer` header.
fn every_hosted_login_answer() -> Vec<(&'static str, Response)> {
    use busbar_contract::auth::{FieldKind, LoginField, LoginForm};
    use busbar_kernel::governance::SelfMintRefusal;
    let begun = |begun: Begun| {
        begin_outcome(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            begun,
        )
    };
    let issue = |issue: SelfKeyIssue| issue_page("https://busbar.example.com", "idp", issue);
    vec![
        ("the key page", issue(issued())),
        ("over the mint ceiling", issue(SelfKeyIssue::OverCeiling)),
        ("no grant", issue(SelfKeyIssue::NoGrant)),
        ("unbound", issue(SelfKeyIssue::Unbound)),
        ("no governance", issue(SelfKeyIssue::NoGovernance)),
        ("mint failed", issue(SelfKeyIssue::Failed)),
        (
            "on hold",
            issue(SelfKeyIssue::Held(SelfMintRefusal::Disabled)),
        ),
        (
            "the redirect begin",
            begun(redirect_to("https://idp.example.com/authorize")),
        ),
        (
            "the credential form",
            begun(Begun::Prompt(LoginForm {
                fields: vec![LoginField {
                    name: "password".into(),
                    label: "Password".into(),
                    kind: FieldKind::Password,
                    required: true,
                }],
            })),
        ),
        (
            "a refused begin",
            begun(Begun::Refused(FailReason::Declined)),
        ),
        ("the chooser shell", html_no_store(String::new())),
        ("signed out", signed_out()),
        ("session expired", session_expired()),
        ("security check failed", security_check_failed()),
        ("throttled", too_many_attempts(30)),
        ("provider unreachable", provider_unreachable(None)),
        (
            "declined",
            *callback_outcome("idp", LoginOutcome::Reject).unwrap_err(),
        ),
        (
            "not found",
            error_page(StatusCode::NOT_FOUND, "Sign-in method not found", "gone"),
        ),
    ]
}

/// R1: the key page (and every other hosted-login answer) sends `Referrer-Policy: no-referrer`
/// beside `Cache-Control: no-store`.
#[test]
fn every_hosted_login_answer_is_no_store_and_no_referrer() {
    for (what, resp) in every_hosted_login_answer() {
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .map(|v| v.to_str().unwrap()),
            Some("no-referrer"),
            "{what}: the callback URL (code and state) must not leave in a Referer"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "{what}"
        );
    }
}

/// R1: the key is shown in the page body only. No header carries it (no `Location`, no
/// `Set-Cookie`, no `Refresh`), and no URL on the page (a link, a form action, a source) does.
#[test]
fn the_minted_key_is_never_in_a_url_or_a_header() {
    let resp = issue_page("https://busbar.example.com", "idp", issued());
    assert_eq!(resp.status(), StatusCode::OK);
    for (name, value) in resp.headers() {
        assert!(
            !value.to_str().unwrap_or("").contains(MINTED_KEY),
            "the key is in the {name} header"
        );
    }
    assert!(resp.headers().get(header::LOCATION).is_none());
    assert!(resp.headers().get("refresh").is_none());
    let body = body_of(resp);
    assert!(body.contains(MINTED_KEY), "the key is shown on the page");
    for attribute in ["href=\"", "src=\"", "action=\"", "formaction=\""] {
        for url in body.split(attribute).skip(1) {
            let url = url.split('"').next().unwrap_or("");
            assert!(
                !url.contains(MINTED_KEY),
                "the key is in a URL ({attribute}{url}\")"
            );
        }
    }
    assert!(!body.contains("http-equiv"), "no meta refresh carries it");
}

/// R1: rendering the key page, writing its audit row and every log line on the way never carry
/// the key: the issue's `Debug` is redacted, and nothing logged at any level names it.
#[test]
fn the_minted_key_is_never_in_a_log_line_or_its_debug() {
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let issue = issued();
        assert!(!format!("{issue:?}").contains(MINTED_KEY), "{issue:?}");
        tracing::debug!(?issue, "the issue as a log line would show it");
        let row = key_issued_row("idp", false, &issue);
        assert!(!format!("{row:?}").contains(MINTED_KEY), "{row:?}");
        let page = body_of(issue_page("https://busbar.example.com", "idp", issue));
        assert!(page.contains(MINTED_KEY));
    });
    let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("the issue as a log line would show it"),
        "the capture works: {logged}"
    );
    assert!(!logged.contains(MINTED_KEY), "the key was logged: {logged}");
}

/// R1: a key the hosted login issues (or rotates) is audited `self_serve.mint` / applied under its
/// subject, never with the key; a refusal is audited by the kernel's self-serve mint, so no other
/// answer writes this row.
#[test]
fn a_minted_key_is_audited_without_the_key() {
    use busbar_kernel::audit_ring::OUTCOME_APPLIED;
    for (refresh, verb) in [(false, "issued"), (true, "rotated")] {
        let row =
            key_issued_row("idp", refresh, &issued()).expect("an issued key writes one audit row");
        assert_eq!(row.action, "self_serve.mint");
        assert_eq!(row.outcome, OUTCOME_APPLIED);
        assert_eq!(row.principal, "idp|4242");
        assert_eq!(row.resource, "subject:idp|4242");
        assert!(
            row.message.contains(verb) && row.message.contains("login:idp"),
            "{row:?}"
        );
        assert!(!format!("{row:?}").contains(MINTED_KEY), "{row:?}");
    }
    for refused in [
        SelfKeyIssue::OverCeiling,
        SelfKeyIssue::NoGrant,
        SelfKeyIssue::Unbound,
        SelfKeyIssue::NoGovernance,
        SelfKeyIssue::Failed,
    ] {
        assert!(
            key_issued_row("idp", false, &refused).is_none(),
            "{refused:?}"
        );
    }
}

/// R2: the login cookie on the redirect 302 and on the credential form is `__Host-`, `Secure`,
/// `HttpOnly`, `SameSite=Lax`, `Path=/`, with no `Domain`.
#[test]
fn the_login_cookie_is_host_prefixed_secure_http_only_and_lax() {
    use busbar_contract::auth::{FieldKind, LoginField, LoginForm};
    for begun in [
        redirect_to("https://idp.example.com/authorize"),
        Begun::Prompt(LoginForm {
            fields: vec![LoginField {
                name: "password".into(),
                label: "Password".into(),
                kind: FieldKind::Password,
                required: true,
            }],
        }),
    ] {
        let resp = begin_outcome(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            begun,
        );
        let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.starts_with("__Host-busbar_login="), "{cookie}");
        let attributes: Vec<&str> = cookie.split(';').skip(1).map(str::trim).collect();
        for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
            assert!(attributes.contains(&attribute), "{attribute}: {cookie}");
        }
        assert!(
            !attributes
                .iter()
                .any(|a| a.to_ascii_lowercase().starts_with("domain")),
            "{cookie}"
        );
    }
    let cleared = clear_cookie();
    assert!(cleared.starts_with("__Host-busbar_login=;"), "{cleared}");
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=0"] {
        assert!(cleared.contains(attribute), "{attribute}: {cleared}");
    }
}

/// R2: a sealed STATE that would push the login cookie past 4096 bytes is refused, never
/// truncated: 502, no `Location`, no `Set-Cookie`. One that fits is sent.
#[test]
fn a_sealed_state_over_the_cookie_cap_is_refused_with_no_cookie() {
    let begin = |sealed_state: String| {
        begin_outcome(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            Begun::Redirect(RedirectStart {
                url: "https://idp.example.com/authorize".into(),
                sealed_state,
            }),
        )
    };
    let fits = begin("s".repeat(1024));
    assert_eq!(fits.status().as_u16(), 302);
    assert!(fits.headers()[header::SET_COOKIE].len() <= LOGIN_COOKIE_MAX_BYTES);

    for size in [LOGIN_COOKIE_MAX_BYTES, 64 * 1024] {
        let resp = begin("s".repeat(size));
        assert_eq!(resp.status().as_u16(), 502, "a {size}-byte sealed STATE");
        assert!(resp.headers().get(header::LOCATION).is_none(), "{size}");
        assert!(
            resp.headers().get(header::SET_COOKIE).is_none(),
            "no cookie at all for a {size}-byte sealed STATE"
        );
        assert_branded_error_page(&body_of(resp), "Sign-in unavailable");
    }
}

/// Condition 4, rotated on completion: a completed sign-in (redirect callback or credential
/// submission) answers through `key_answer`, which clears the spent login cookie on the key page
/// and on every refusal page alike, and never puts the key in that cookie.
#[test]
fn a_completed_sign_in_clears_the_login_cookie() {
    for (what, issue) in [
        ("the key page", issued()),
        ("no grant", SelfKeyIssue::NoGrant),
        ("mint failed", SelfKeyIssue::Failed),
    ] {
        let resp = key_answer("https://busbar.example.com", "idp", issue);
        let set: Vec<&str> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            set,
            [clear_cookie().as_str()],
            "{what}: one clear, nothing else"
        );
        assert!(!set[0].contains(MINTED_KEY), "{what}");
        assert_eq!(
            resp.headers()[header::REFERRER_POLICY],
            "no-referrer",
            "{what}"
        );
    }
}

// ---- FINISH-g4-plugin-login point 6: login audit rows and callbacks are bounded ---------------

static GATE_SINK: std::sync::Mutex<Vec<(String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn capture_gate_sink(action: &str, resource: &str, _: &'static str, principal: &str) {
    GATE_SINK
        .lock()
        .unwrap()
        .push((action.into(), resource.into(), principal.into()));
}

/// One begin gives a MAC-valid cookie that lives 600 s. Replayed 1,000 times inside a minute from
/// one source (after its claim, so each replay is answered "session expired"): the callbacks stop
/// reaching the claim store once the source's per-source budget is spent (429 before the claim),
/// the plugin is never called, and the audit log holds a bounded number of rows whose counts,
/// with the login audit gate's suppressed-records summary, add up to the 1,000 callbacks.
#[tokio::test]
async fn a_replayed_login_cookie_writes_bounded_rows_and_stops_reaching_the_store() {
    const REPLAYS: usize = 1_000;
    let minute = NOW - NOW % 60;
    let policy = busbar_kernel::auth::login_limits::LoginLimitsPolicy::default();
    let budget = policy.source.submissions_per_minute as usize;
    let guard = busbar_kernel::auth::login_limits::LoginGuard::with_sink(capture_gate_sink);
    guard.configure(policy);
    let mut door = Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("alice"),
    )));
    door.claim = StateClaim::Replayed;
    door.guard = guard;
    door.source = Some(ClientSource::Known("203.0.113.66".parse().unwrap()));
    door.now = std::sync::atomic::AtomicU64::new(minute);
    let cookie = door_cookie().encode(&seal());
    let mut throttled = 0;
    for _ in 0..REPLAYS {
        let refused = run_callback(&door, Some(cookie.clone()), "code=c&state=st")
            .await
            .err()
            .expect("a replayed cookie never signs in");
        if refused.status() == StatusCode::TOO_MANY_REQUESTS {
            throttled += 1;
        }
    }
    assert_eq!(door.completes(), 0, "the plugin is never called");
    assert_eq!(
        door.claims(),
        budget,
        "the claim store is reached at most the per-source budget a minute"
    );
    assert_eq!(
        throttled,
        REPLAYS - budget,
        "the rest is refused before the claim"
    );
    let failed_rows = door.rows().len();
    let throttle_rows = || {
        GATE_SINK
            .lock()
            .unwrap()
            .iter()
            .filter(|(action, _, principal)| {
                action == "auth.login_throttled" && principal.contains("203.0.113.66")
            })
            .count()
    };
    assert_eq!(failed_rows, 1, "one auth.login_failed row for the replays");
    assert_eq!(
        throttle_rows(),
        1,
        "one auth.login_throttled row for the throttles"
    );

    // The next minute's first row writes the summary of what the gate held back.
    door.now
        .store(minute + 60, std::sync::atomic::Ordering::SeqCst);
    let _ = run_callback(&door, Some(cookie), "code=c&state=st").await;
    let suppressed: u64 = GATE_SINK
        .lock()
        .unwrap()
        .iter()
        .filter(|(action, _, _)| action == "auth.login_throttled.suppressed")
        .map(|(_, count, _)| count.parse::<u64>().unwrap())
        .sum();
    assert_eq!(
        failed_rows as u64 + 1 + suppressed,
        REPLAYS as u64,
        "the rows written and the suppressed count add up to every callback"
    );
}

/// A SUCCESS IS NEVER HIDDEN BY REJECTIONS: sixty distinct rejection and throttle rows in one
/// minute spend the node's login audit budget for them, and a successful redirect sign-in in the
/// same minute still writes its `auth.login_succeeded` row, under its subject.
#[tokio::test]
async fn a_sign_in_after_sixty_rejection_rows_in_its_minute_still_writes_its_success_row() {
    let minute = NOW - NOW % 60;
    let guard = busbar_kernel::auth::login_limits::LoginGuard::with_sink(drop_gate_rows);
    guard.configure(busbar_kernel::auth::login_limits::LoginLimitsPolicy::default());
    for i in 0..30u32 {
        let sender = ClientSource::Known(std::net::IpAddr::V4((0xcb00_7100 + i).into()));
        assert!(
            gate_admits(
                &guard,
                Some(sender),
                &LoginAudit::Failed {
                    method: "idp".into(),
                    reason: FailReason::Replayed,
                },
                minute + 1,
            ),
            "rejection row {i} is written"
        );
        assert!(
            guard.admit_audit(
                "auth.login_throttled",
                &format!("source:198.51.100.{i}"),
                minute + 1
            ),
            "throttle row {i} is written"
        );
    }
    let door = Scripted {
        guard,
        source: Some(ClientSource::Known("192.0.2.80".parse().unwrap())),
        now: std::sync::atomic::AtomicU64::new(minute + 2),
        ..Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
            Principal::from_id("alice"),
        )))
    };
    let (_, principal) = run_callback(
        &door,
        Some(door_cookie().encode(&seal())),
        "code=c&state=st",
    )
    .await
    .expect("alice signs in");
    assert_eq!(principal.id, "alice");
    assert_eq!(
        door.rows(),
        vec![LoginAudit::Succeeded {
            method: "idp".into(),
            subject: "alice".into(),
        }],
        "the success row is written, under its subject, whatever the rejections spent"
    );
}

// ---- FINISH-g4 round 3 (10): the begin and callback refusals carry their published codes ----

type WarnFields = std::collections::BTreeMap<String, String>;

/// Captures every warn on the thread it is the default subscriber of, its fields by name.
#[derive(Clone, Default)]
struct Warns(Arc<std::sync::Mutex<Vec<WarnFields>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warns {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        struct Values(WarnFields);
        impl tracing::field::Visit for Values {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().into(), value.into());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().into(), format!("{value:?}"));
            }
        }
        let mut values = Values(WarnFields::new());
        event.record(&mut values);
        self.0.lock().unwrap().push(values.0);
    }
}

impl Warns {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        use tracing_subscriber::layer::SubscriberExt as _;
        tracing_subscriber::registry().with(self.clone())
    }
    fn codes(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.get("diag").cloned().unwrap_or_default())
            .collect()
    }
    fn methods(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.get("method").cloned().unwrap_or_default())
            .collect()
    }
}

/// BUSBAR-4065 / 4066 / 4067: a BEGIN whose authorization URL a browser cannot be sent to, whose
/// plugin state was not sealed, or whose state does not fit the 4096-byte login cookie is a 502
/// that warns once under its own code, naming the method.
#[test]
fn each_refused_begin_warns_its_own_code() {
    for (begun, code) in [
        (redirect_to("javascript:alert(1)"), "BUSBAR-4065"),
        (
            Begun::Redirect(RedirectStart {
                url: "https://idp.example.com/authorize".into(),
                sealed_state: String::new(),
            }),
            "BUSBAR-4066",
        ),
        (
            Begun::Redirect(RedirectStart {
                url: "https://idp.example.com/authorize".into(),
                sealed_state: "s".repeat(LOGIN_COOKIE_MAX_BYTES),
            }),
            "BUSBAR-4067",
        ),
    ] {
        let warns = Warns::default();
        let resp = tracing::subscriber::with_default(warns.subscriber(), || {
            begin_outcome(
                &seal(),
                "idp",
                None,
                "https://busbar.example.com",
                "state".into(),
                "nonce".into(),
                false,
                begun,
            )
        });
        assert_eq!(resp.status().as_u16(), 502, "{code}");
        assert!(!login_cookie_set(&resp), "{code}: no login cookie");
        assert_eq!(warns.codes(), vec![code.to_owned()], "{code}");
        assert_eq!(warns.methods(), vec!["idp".to_owned()], "{code}");
    }
}

/// BUSBAR-4068: a callback whose login plugin was never entered is a 503 that warns once under
/// its own code, naming the method.
#[tokio::test]
async fn a_callback_whose_plugin_never_ran_warns_busbar_4068() {
    let warns = Warns::default();
    let _default = tracing::subscriber::set_default(warns.subscriber());
    let door = Scripted::answering(LoginJudged::NotRun);
    let resp = run_callback(
        &door,
        Some(door_cookie().encode(&seal())),
        "code=c&state=st",
    )
    .await
    .err()
    .expect("refused");
    assert_eq!(resp.status().as_u16(), 503);
    assert_eq!(warns.codes(), vec!["BUSBAR-4068".to_owned()]);
    assert_eq!(warns.methods(), vec!["idp".to_owned()]);
}

// ---- FINISH-g4 round 4 (6): every failure exit clears the login cookie ----------------------

/// A login guard sink that keeps nothing (so this walk never touches [`GATE_SINK`]).
fn drop_gate_rows(_: &str, _: &str, _: &'static str, _: &str) {}

/// The `Set-Cookie` values of `resp`.
fn set_cookies(resp: &Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// Every way a redirect callback or a credential form submission fails leaves the browser with no
/// login cookie: each answer carries exactly the clearing `Set-Cookie`. The walk covers the exits
/// that once kept it (no cookie, an undecodable or tampered one, the sender's spent budget, a form
/// body that could not be read) and every later refusal.
#[tokio::test]
async fn every_failure_exit_clears_the_login_cookie() {
    let cleared = |resp: &Response, what: &str| {
        assert_eq!(
            set_cookies(resp),
            [clear_cookie()],
            "{what}: the failure answer clears the login cookie"
        );
    };
    let identify = || LoginJudged::Plugin(LoginOutcome::Identify(Principal::from_id("alice")));
    let good = || Some(door_cookie().encode(&seal()));

    // The cookie itself: absent, undecodable, or not MACed by this deployment.
    let honest = door_cookie().encode(&seal());
    let (payload, _) = honest.split_once('.').unwrap();
    let forged = format!("{payload}.not-the-tag");
    for (what, raw) in [
        ("no cookie", None),
        (
            "an undecodable cookie",
            Some("not-a-login-cookie".to_owned()),
        ),
        ("a forged cookie", Some(forged)),
    ] {
        let door = Scripted::answering(identify());
        let resp = run_callback(&door, raw, "code=c&state=st")
            .await
            .err()
            .expect("refused");
        assert_eq!(resp.status().as_u16(), 400, "{what}");
        cleared(&resp, what);
    }

    // The sender's per-source budget spent: the 429 before the claim.
    let policy = busbar_kernel::auth::login_limits::LoginLimitsPolicy::default();
    let budget = policy.source.submissions_per_minute as usize;
    let guard = busbar_kernel::auth::login_limits::LoginGuard::with_sink(drop_gate_rows);
    guard.configure(policy);
    let mut door = Scripted::answering(identify());
    door.claim = StateClaim::Replayed;
    door.guard = guard;
    door.source = Some(ClientSource::Known("203.0.113.71".parse().unwrap()));
    door.now = std::sync::atomic::AtomicU64::new(NOW - NOW % 60);
    for _ in 0..budget {
        let _ = run_callback(&door, good(), "code=c&state=st").await;
    }
    let resp = run_callback(&door, good(), "code=c&state=st")
        .await
        .err()
        .expect("throttled");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    cleared(&resp, "a throttled callback");

    // Every refusal from the state check on.
    let mut empty = door_cookie();
    empty.plugin_state = String::new();
    let refusals: Vec<(&str, Scripted, Option<String>, &str)> = vec![
        (
            "a foreign state",
            Scripted::answering(identify()),
            good(),
            "code=c&state=other",
        ),
        (
            "an unbound method",
            Scripted {
                bound: false,
                ..Scripted::answering(identify())
            },
            good(),
            "code=c&state=st",
        ),
        (
            "a replayed cookie",
            Scripted {
                claim: StateClaim::Replayed,
                ..Scripted::answering(identify())
            },
            good(),
            "code=c&state=st",
        ),
        (
            "an unclaimable cookie",
            Scripted {
                claim: StateClaim::Unavailable,
                ..Scripted::answering(identify())
            },
            good(),
            "code=c&state=st",
        ),
        (
            "no sealed plugin state",
            Scripted::answering(identify()),
            Some(empty.encode(&seal())),
            "code=c&state=st",
        ),
        (
            "a plugin that never ran",
            Scripted::answering(LoginJudged::NotRun),
            good(),
            "code=c&state=st",
        ),
        (
            "a plugin that faulted",
            Scripted::answering(LoginJudged::Faulted),
            good(),
            "code=c&state=st",
        ),
        (
            "a declined sign-in",
            Scripted::answering(LoginJudged::Plugin(LoginOutcome::Reject)),
            good(),
            "code=c&state=st",
        ),
        (
            "a failed security check",
            Scripted::answering(LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed)),
            good(),
            "code=c&state=st",
        ),
        (
            "a provider outage",
            Scripted::answering(LoginJudged::Plugin(LoginOutcome::Outage {
                retry_after_secs: Some(9),
            })),
            good(),
            "code=c&state=st",
        ),
    ];
    for (what, door, raw, query) in refusals {
        let resp = run_callback(&door, raw, query)
            .await
            .err()
            .unwrap_or_else(|| panic!("{what}: refused"));
        cleared(&resp, what);
    }

    // The credential form whose body could not be read, or is over the cap.
    for status in [StatusCode::BAD_REQUEST, StatusCode::PAYLOAD_TOO_LARGE] {
        let resp = form_body_refused(status);
        assert_eq!(resp.status(), status);
        cleared(&resp, "an unreadable credential form body");
    }
}

// ---- FINISH-g4 round 4 (11): refused begins and early form refusals are audited, gated ------

/// Every BEGIN that sends the browser nowhere writes one `auth.login_failed` row through the
/// login audit gate (the same path as the callback's rows): an authorization URL core may not
/// send a browser to, a plugin state that was not sealed or does not fit the cookie, and a step
/// the plugin refused (an outage, a failed security check, a decline). A started sign-in writes
/// none.
#[test]
fn every_refused_begin_writes_one_audit_row_through_the_gate() {
    let start = |sealed_state: String| {
        Begun::Redirect(RedirectStart {
            url: "https://idp.example.com/authorize".into(),
            sealed_state,
        })
    };
    let cases = [
        (
            "an authorization URL core may not send a browser to",
            redirect_to("javascript:alert(1)"),
            Some(FailReason::SecurityCheck),
        ),
        (
            "an unsealed plugin state",
            start(String::new()),
            Some(FailReason::SecurityCheck),
        ),
        (
            "a plugin state over the cookie cap",
            start("s".repeat(LOGIN_COOKIE_MAX_BYTES)),
            Some(FailReason::SecurityCheck),
        ),
        (
            "an outage at begin",
            Begun::Outage {
                retry_after_secs: None,
            },
            Some(FailReason::Outage),
        ),
        (
            "a declined begin",
            Begun::Refused(FailReason::Declined),
            Some(FailReason::Declined),
        ),
        (
            "a started redirect",
            redirect_to("https://idp.example.com/authorize"),
            None,
        ),
    ];
    for (what, begun, reason) in cases {
        let rows = std::sync::Mutex::new(Vec::new());
        let resp = begin_answer(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            begun,
            &|row| rows.lock().unwrap().push(row.clone()),
        );
        let expected: Vec<LoginAudit> = reason
            .map(|reason| LoginAudit::Failed {
                method: "idp".into(),
                reason,
            })
            .into_iter()
            .collect();
        assert_eq!(rows.into_inner().unwrap(), expected, "{what}");
        match expected.as_slice() {
            [] => assert_eq!(resp.status(), StatusCode::FOUND, "{what}"),
            [LoginAudit::Failed {
                reason: FailReason::Outage,
                ..
            }] => assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}"),
            _ => assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{what}"),
        }
    }
}

/// Review 2B point 2: a BEGIN that never ran (no login permit inside its wait, a plugin fault or
/// panic, core's deadline) or whose plugin answered an outage is audited `outage` and answered as
/// the callback answers an outage: 503 "Couldn't reach your provider" with the stated Retry-After
/// (clamped; the default when none is stated), and no login cookie. Never a 502 decline.
#[test]
fn a_begin_that_never_ran_is_audited_and_answered_as_an_outage() {
    for (stated, sent) in [(None, PROVIDER_RETRY_AFTER_SECS), (Some(9), 9)] {
        let rows = std::sync::Mutex::new(Vec::new());
        let resp = begin_answer(
            &seal(),
            "idp",
            None,
            "https://busbar.example.com",
            "state".into(),
            "nonce".into(),
            false,
            Begun::Outage {
                retry_after_secs: stated,
            },
            &|row| rows.lock().unwrap().push(row.clone()),
        );
        assert_eq!(
            rows.into_inner().unwrap(),
            [LoginAudit::Failed {
                method: "idp".into(),
                reason: FailReason::Outage,
            }],
            "{stated:?}: audited as an outage, not declined"
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{stated:?}");
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some(sent.to_string().as_str()),
            "{stated:?}"
        );
        assert!(
            resp.headers().get(header::SET_COOKIE).is_none(),
            "{stated:?}"
        );
        assert_branded_error_page(&body_of(resp), "Couldn't reach your provider");
    }
    assert!(matches!(
        refused_begin(LoginOutcome::Outage {
            retry_after_secs: Some(9)
        }),
        Begun::Outage {
            retry_after_secs: Some(9)
        }
    ));
    assert!(matches!(
        refused_begin(LoginOutcome::SecurityCheckFailed),
        Begun::Refused(FailReason::SecurityCheck)
    ));
    assert!(matches!(
        refused_begin(LoginOutcome::Reject),
        Begun::Refused(FailReason::Declined)
    ));
}

/// Every early refusal of a credential form submission past its cookie writes one
/// `auth.login_failed` row through the login audit gate: a foreign state, a method no longer
/// bound, a method that is not a credential login. A cookie that does not decode names no method
/// and writes none (as on the redirect callback); a submission that passes writes none here.
#[test]
fn every_early_form_refusal_writes_one_audit_row_through_the_gate() {
    let mut credential = door_cookie();
    credential.plugin_state = String::new();
    let cookie = credential.encode(&seal());
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        Option<LoginKind>,
        Option<FailReason>,
    );
    let cases: [Case<'_>; 5] = [
        (
            "a foreign state",
            &cookie,
            "other",
            Some(LoginKind::Credential),
            Some(FailReason::State),
        ),
        (
            "a method no longer bound",
            &cookie,
            "st",
            None,
            Some(FailReason::Unbound),
        ),
        (
            "a redirect method's cookie",
            &cookie,
            "st",
            Some(LoginKind::Redirect),
            Some(FailReason::SecurityCheck),
        ),
        (
            "an undecodable cookie",
            "not-a-login-cookie",
            "st",
            Some(LoginKind::Credential),
            None,
        ),
        (
            "a submission that passes",
            &cookie,
            "st",
            Some(LoginKind::Credential),
            None,
        ),
    ];
    for (what, raw, state, kind, reason) in cases {
        let rows = std::sync::Mutex::new(Vec::new());
        let bound = |_: &str| kind.map(|kind| (kind, Arc::<str>::from(PUBLIC_URL)));
        let admit = |_: &str| Ok::<(), u64>(());
        let checked = credential_precheck(&seal(), raw, state, admit, bound, &|row| {
            rows.lock().unwrap().push(row.clone());
        });
        let expected: Vec<LoginAudit> = reason
            .map(|reason| LoginAudit::Failed {
                method: "idp".into(),
                reason,
            })
            .into_iter()
            .collect();
        assert_eq!(rows.into_inner().unwrap(), expected, "{what}");
        match (what, checked) {
            ("a submission that passes", Ok((cookie, public_url, ()))) => {
                assert_eq!(cookie.method, "idp");
                assert_eq!(
                    &*public_url, PUBLIC_URL,
                    "the checked public URL is carried"
                );
            }
            ("a submission that passes", Err(_)) => panic!("{what}: refused"),
            (_, Ok(_)) => panic!("{what}: passed"),
            (_, Err(resp)) => assert_eq!(set_cookies(&resp), [clear_cookie()], "{what}"),
        }
    }
}

/// Review 2B point 5: the bind already required `public_url`, so a hosted sign-in reads the
/// public URL it checked from the bound method, never the generation's optional field again with
/// an empty default. The redirect callback hands the plugin `<checked public_url>/auth/token` and
/// completes under that URL (the key page's `base_url`).
#[tokio::test]
async fn a_redirect_callback_completes_under_the_public_url_its_bind_checked() {
    let door = Scripted {
        public_url: "https://checked.example",
        ..Scripted::answering(LoginJudged::Plugin(LoginOutcome::Identify(
            Principal::from_id("alice"),
        )))
    };
    let signed_in = run_signed_in(
        &door,
        Some(door_cookie().encode(&seal())),
        "code=c&state=st",
    )
    .await
    .expect("an identified principal passes through");
    assert_eq!(&*signed_in.public_url, "https://checked.example");
    assert_eq!(
        door.seen()
            .into_iter()
            .map(|seen| seen.redirect_uri)
            .collect::<Vec<_>>(),
        ["https://checked.example/auth/token"],
        "the redirect address is the checked public URL's"
    );
}

/// Review 2B point 5: the chooser's footer names the public URL it is given (the one the bound
/// methods were checked under), and none when it is given none: no empty-string stand-in.
#[test]
fn the_chooser_names_only_a_checked_public_url() {
    let button = button_presentation("idp", None);
    let page = render_chooser(&[("idp".into(), button)], Some(PUBLIC_URL));
    assert!(page.contains(&format!(
        "Signing in at <span class=\"mono\">{PUBLIC_URL}</span>"
    )));
    let none = render_chooser(&[], None);
    assert!(!none.contains("Signing in at"), "{none}");
}

/// Review 2B point 6: the `Location` a hosted login sends a browser to takes the one loopback rule
/// the `public_url` check takes (`busbar_kernel::auth::login::loopback_http_host`): plaintext
/// `http` only on a loopback IP (127.0.0.0/8, `::1`) or `localhost`, which 1.5.5 shipped for a
/// hosted login's `public_url`; `https` on any host.
#[test]
fn the_location_check_takes_the_one_loopback_rule() {
    for host in ["127.0.0.1", "127.8.9.10", "[::1]", "localhost", "LocalHost"] {
        let url = format!("http://{host}:9000/authorize?state=s");
        assert!(
            busbar_kernel::auth::login::loopback_http_host(host),
            "{host}"
        );
        assert!(allowed_location(&url).is_some(), "{url} is allowed");
    }
    for host in [
        "10.0.0.1",
        "0.0.0.0",
        "[::]",
        "example.com",
        "localhost.example",
        "evil-localhost",
    ] {
        let url = format!("http://{host}:9000/authorize?state=s");
        assert!(
            !busbar_kernel::auth::login::loopback_http_host(host),
            "{host}"
        );
        assert!(allowed_location(&url).is_none(), "{url} is refused");
        let secure = format!("https://{host}:9000/authorize?state=s");
        assert!(allowed_location(&secure).is_some(), "{secure} is allowed");
    }
}

// ---- FINISH-g4 round 6 (2B-features 16:16): credential begins and submissions take node ceilings

/// The one sender of every credential flood here.
fn form_source() -> ClientSource {
    ClientSource::Known("203.0.113.77".parse().unwrap())
}

/// The form a credential method declares.
fn username_password() -> LoginForm {
    use busbar_contract::auth::{FieldKind, LoginField};
    LoginForm {
        fields: vec![
            LoginField {
                name: "username".into(),
                label: "Username".into(),
                kind: FieldKind::Text,
                required: true,
            },
            LoginField {
                name: "password".into(),
                label: "Password".into(),
                kind: FieldKind::Password,
                required: true,
            },
        ],
    }
}

/// The per-source limiter OFF, its budget 2 a minute: every node ceiling is 20 x 2 = 40.
fn per_source_off() -> busbar_kernel::auth::login_limits::LoginLimitsPolicy {
    let mut policy = busbar_kernel::auth::login_limits::LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    policy.source.enabled = false;
    assert_eq!(policy.begin_ceiling_per_minute(), 40);
    policy
}

/// A credential login's cookie, as its begin set it (no plugin STATE).
fn credential_cookie() -> String {
    let mut cookie = door_cookie();
    cookie.nonce = String::new();
    cookie.plugin_state = String::new();
    cookie.encode(&seal())
}

/// The credential form as the browser posts it: the cookie's state and a wrong password.
fn credential_form() -> Vec<(String, String)> {
    [
        ("__state", "st"),
        ("username", "alice"),
        ("password", "wrong"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

/// A credential login's BEGIN as core hands it to the begin step.
fn credential_begin() -> BeginLogin {
    BeginLogin {
        redirect_uri: REDIRECT_URI.into(),
        state: "st".into(),
        code_challenge: String::new(),
        nonce: None,
        scopes: Vec::new(),
    }
}

/// The `auth.login_throttled` rows about `method` of `rows`, each its principal.
fn throttle_principals(rows: &[(String, String, String)], method: &str) -> Vec<String> {
    rows.iter()
        .filter(|(action, resource, _)| action == "auth.login_throttled" && resource == method)
        .map(|(_, _, principal)| principal.clone())
        .collect()
}

static CREDENTIAL_SUBMIT_AUDITED: std::sync::Mutex<Vec<(String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn capture_credential_submit(action: &str, resource: &str, _: &'static str, principal: &str) {
    CREDENTIAL_SUBMIT_AUDITED.lock().unwrap().push((
        action.into(),
        resource.into(),
        principal.into(),
    ));
}

/// THE CREDENTIAL SUBMISSION NODE CEILING (2B-features 16:16): with the per-source limiter OFF, a
/// flood of credential form submissions (one valid cookie, posted again and again) reaches the
/// single-use claim (a core store call) and the limiter-and-plugin attempt at most the node's
/// ceiling a minute; every later one is answered 429 with the method's Retry-After and the
/// clearing cookie, before the claim, and the refusal is audited `auth.login_throttled` once,
/// under `source:node`, as the begin and callback ceilings' refusals are.
#[tokio::test]
async fn a_credential_submission_flood_past_the_node_ceiling_makes_no_claim_and_no_plugin_call() {
    const FLOOD: usize = 100;
    let policy = per_source_off();
    let ceiling = policy.begin_ceiling_per_minute() as usize;
    let retry = policy.retry_after_secs("idp").to_string();
    CREDENTIAL_SUBMIT_AUDITED.lock().unwrap().clear();
    let guard = LoginGuard::with_sink(capture_credential_submit);
    guard.configure(policy);
    let door = Scripted::over(guard);
    let cookie = credential_cookie();
    let mut throttled = 0;
    for _ in 0..FLOOD {
        let refused = credential_signed_in(
            &door.door(),
            &seal(),
            &cookie,
            credential_form(),
            form_source(),
        )
        .await
        .err()
        .expect("a declined credential never signs in");
        if refused.status() == StatusCode::TOO_MANY_REQUESTS {
            throttled += 1;
            assert_eq!(refused.headers()[header::RETRY_AFTER], retry.as_str());
            assert_eq!(set_cookies(&refused), [clear_cookie()]);
        }
    }
    assert_eq!(
        door.claims(),
        ceiling,
        "the claim store is reached at most the node's submission ceiling a minute"
    );
    assert_eq!(
        door.attempts(),
        ceiling,
        "the limiter's store calls and the plugin at most the ceiling a minute too"
    );
    assert_eq!(
        throttled,
        FLOOD - ceiling,
        "the rest is refused before the claim"
    );
    let rows = CREDENTIAL_SUBMIT_AUDITED.lock().unwrap().clone();
    assert_eq!(
        throttle_principals(&rows, "idp"),
        ["source:node"],
        "the refusal is audited once, under source node: {rows:?}"
    );
}

static CREDENTIAL_BEGIN_AUDITED: std::sync::Mutex<Vec<(String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn capture_credential_begin(action: &str, resource: &str, _: &'static str, principal: &str) {
    CREDENTIAL_BEGIN_AUDITED.lock().unwrap().push((
        action.into(),
        resource.into(),
        principal.into(),
    ));
}

/// THE CREDENTIAL BEGIN NODE CEILING (2B-features 16:16): with the per-source limiter OFF, a flood
/// of credential sign-in begins reaches the begin step at most the node's ceiling a minute; every
/// later one is answered 429 with the method's Retry-After and no login cookie, and the refusal is
/// audited `auth.login_throttled` once, under `source:node`.
#[tokio::test]
async fn a_credential_begin_flood_past_the_node_ceiling_makes_no_begin_step() {
    const FLOOD: usize = 100;
    let policy = per_source_off();
    let ceiling = policy.begin_ceiling_per_minute() as usize;
    let retry = policy.retry_after_secs("idp").to_string();
    CREDENTIAL_BEGIN_AUDITED.lock().unwrap().clear();
    let guard = LoginGuard::with_sink(capture_credential_begin);
    guard.configure(policy);
    let door = Scripted::over(guard);
    let mut throttled = 0;
    for _ in 0..FLOOD {
        // As `begin` answers it: a refused begin is 429 before any start.
        let response = match credential_begun(&door.door(), "idp", credential_begin(), NOW).await {
            Ok(begun) => begin_outcome(
                &seal(),
                "idp",
                None,
                PUBLIC_URL,
                "st".into(),
                String::new(),
                false,
                begun,
            ),
            Err(retry_after_secs) => too_many_attempts(retry_after_secs),
        };
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            throttled += 1;
            assert_eq!(response.headers()[header::RETRY_AFTER], retry.as_str());
            assert!(
                !login_cookie_set(&response),
                "a refused begin sets no cookie"
            );
        }
    }
    assert_eq!(
        door.begins(),
        ceiling,
        "the begin step is reached at most the node's credential begin ceiling a minute"
    );
    assert_eq!(throttled, FLOOD - ceiling, "the rest is refused before it");
    let rows = CREDENTIAL_BEGIN_AUDITED.lock().unwrap().clone();
    assert_eq!(
        throttle_principals(&rows, "idp"),
        ["source:node"],
        "the refusal is audited once, under source node: {rows:?}"
    );
}

/// THE CEILINGS ARE EACH THEIR OWN COUNT: a redirect begin flood and a callback flood that spent
/// their node ceilings spend none of the credential ones (the credential begins and then the
/// credential submissions each still reach exactly their own ceiling), and credential floods that
/// spent theirs refuse no redirect begin or callback. The per-source limiter is OFF.
#[tokio::test]
async fn the_credential_ceilings_are_counted_apart_from_the_redirect_ones() {
    let policy = per_source_off();
    let ceiling = policy.begin_ceiling_per_minute();
    let sso_retry = Some(policy.retry_after_secs("corp-sso"));
    let other = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0d00_0000 + i).into()));

    // Redirect floods first.
    let guard = LoginGuard::with_sink(drop_gate_rows);
    guard.configure(policy.clone());
    for i in 0..ceiling {
        assert_eq!(guard.begin_throttled("corp-sso", other(i), NOW), None);
        assert_eq!(guard.callback_throttled("corp-sso", other(i), NOW), None);
    }
    assert_eq!(
        guard.begin_throttled("corp-sso", other(ceiling), NOW),
        sso_retry
    );
    assert_eq!(
        guard.callback_throttled("corp-sso", other(ceiling), NOW),
        sso_retry
    );
    let door = Scripted::over(guard);
    let cookie = credential_cookie();
    let mut prompts = 0;
    for _ in 0..ceiling + 5 {
        if matches!(
            credential_begun(&door.door(), "idp", credential_begin(), NOW).await,
            Ok(Begun::Prompt(_))
        ) {
            prompts += 1;
        }
    }
    assert_eq!(
        (prompts, door.begins()),
        (ceiling, ceiling as usize),
        "the redirect floods spent none of the credential begin ceiling, which holds at its own"
    );
    for _ in 0..ceiling + 5 {
        let _ = credential_signed_in(
            &door.door(),
            &seal(),
            &cookie,
            credential_form(),
            form_source(),
        )
        .await;
    }
    assert_eq!(
        door.claims(),
        ceiling as usize,
        "nor did the credential begins spend the submission ceiling, which holds at its own"
    );

    // Credential floods first.
    let door = Scripted::over(LoginGuard::with_sink(drop_gate_rows));
    door.guard.configure(policy);
    for _ in 0..ceiling + 5 {
        let _ = credential_begun(&door.door(), "idp", credential_begin(), NOW).await;
        let _ = credential_signed_in(
            &door.door(),
            &seal(),
            &cookie,
            credential_form(),
            form_source(),
        )
        .await;
    }
    for i in 0..ceiling {
        assert_eq!(
            door.guard.begin_throttled("corp-sso", other(i), NOW),
            None,
            "begin {i}: a credential flood refuses no redirect begin"
        );
        assert_eq!(
            door.guard.callback_throttled("corp-sso", other(i), NOW),
            None,
            "callback {i}: a credential flood refuses no redirect callback"
        );
    }
}

// ---- FIX ROUND 6 (R5-FINDINGS 11; 2B-features 17:20 C1, C2): a credential submission takes the
// node ceiling's check, then the sender's per-source step, before the ceiling is spent, before the
// state and kind checks and before the single-use claim, as the redirect callback does

/// 2B-features 17:20 C1, the per-source limiter ON (the default): one source posting one valid
/// credential cookie again and again (601 times in a minute, as a replay would) reaches the claim
/// store at most its own per-source budget and never spends the node's submission ceiling, so an
/// honest submission from another source is still admitted to the claim and the attempt.
#[tokio::test]
async fn one_source_replaying_a_credential_cookie_never_locks_the_node_out_of_credential_sign_in() {
    const FLOOD: usize = 601;
    let policy = busbar_kernel::auth::login_limits::LoginLimitsPolicy::default();
    assert!(
        policy.source.enabled,
        "the per-source limiter is on by default"
    );
    let budget = policy.source.submissions_per_minute as usize;
    let guard = LoginGuard::with_sink(drop_gate_rows);
    guard.configure(policy);
    let door = Scripted::over(guard);
    let cookie = credential_cookie();
    for _ in 0..FLOOD {
        let _ = credential_signed_in(
            &door.door(),
            &seal(),
            &cookie,
            credential_form(),
            form_source(),
        )
        .await;
    }
    assert!(
        door.claims() <= budget,
        "one source reaches the claim store at most its per-source budget a minute: {} claims",
        door.claims()
    );
    let (claims, attempts) = (door.claims(), door.attempts());
    let honest = ClientSource::Known("198.51.100.20".parse().unwrap());
    let refused = credential_signed_in(&door.door(), &seal(), &cookie, credential_form(), honest)
        .await
        .err()
        .expect("the fake declines every credential");
    assert_ne!(
        refused.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "an honest submission from another source is not throttled"
    );
    assert_eq!(
        (door.claims(), door.attempts()),
        (claims + 1, attempts + 1),
        "the honest submission reaches the claim and the attempt"
    );
}

/// 2B-features 17:20 C2, one order for every door: a submission past the node ceiling is refused
/// 429 before its state is checked (as a callback past its ceiling is), so a flood of foreign
/// states past the ceiling is answered as throttled, not as a failed state check. The per-source
/// limiter is OFF (ceiling 40).
#[tokio::test]
async fn a_credential_submission_past_the_node_ceiling_is_refused_before_its_state_check() {
    const FLOOD: usize = 100;
    let policy = per_source_off();
    let ceiling = policy.begin_ceiling_per_minute() as usize;
    let guard = LoginGuard::with_sink(drop_gate_rows);
    guard.configure(policy);
    let door = Scripted::over(guard);
    let cookie = credential_cookie();
    let foreign: Vec<(String, String)> = credential_form()
        .into_iter()
        .map(|(k, v)| {
            if k == "__state" {
                (k, "foreign".to_owned())
            } else {
                (k, v)
            }
        })
        .collect();
    let mut throttled = 0;
    for _ in 0..FLOOD {
        let refused = credential_signed_in(
            &door.door(),
            &seal(),
            &cookie,
            foreign.clone(),
            form_source(),
        )
        .await
        .err()
        .expect("a foreign state never signs in");
        if refused.status() == StatusCode::TOO_MANY_REQUESTS {
            throttled += 1;
        }
    }
    assert_eq!(
        throttled,
        FLOOD - ceiling,
        "every submission past the ceiling is throttled before its state check"
    );
    assert_eq!(door.claims(), 0, "a foreign state never reaches the claim");
}

/// A login cookie's `iat` may run 60 s ahead of this node's clock (another node's clock): 60 s
/// ahead it is taken, 61 s ahead it is refused.
#[test]
fn login_cookie_skew_secs_fires_at_its_published_value() {
    assert_eq!(LOGIN_COOKIE_SKEW_SECS, 60);
    let honest = door_cookie().encode(&seal());
    let at = |now: u64| CookieSeal {
        key: Arc::new(StateKey::derive(&[7; 32])),
        now,
    };
    assert!(
        LoginCookie::decode(&honest, &at(NOW - 60)).is_some(),
        "an issue time 60 s ahead is inside the skew"
    );
    assert!(
        LoginCookie::decode(&honest, &at(NOW - 61)).is_none(),
        "an issue time 61 s ahead is past the skew"
    );
}

/// An outage that states no Retry-After is answered `Retry-After: 5`; a stated one is sent as
/// stated, so the 5 is the default exactly where none was stated.
#[test]
fn provider_retry_after_secs_holds_at_its_boundary() {
    assert_eq!(PROVIDER_RETRY_AFTER_SECS, 5);
    assert_eq!(provider_retry_after(None), 5);
    let page = provider_unreachable(None);
    assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        page.headers()
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap()),
        Some("5"),
        "no stated Retry-After: the default 5"
    );
    for stated in [4, 5, 6] {
        assert_eq!(
            provider_retry_after(Some(stated)),
            stated,
            "a stated {stated} is sent as stated"
        );
    }
}
