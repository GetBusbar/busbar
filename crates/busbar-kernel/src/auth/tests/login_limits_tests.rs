// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::auth::LoginField;
use std::sync::atomic::AtomicUsize;

fn form(fields: &[(&str, FieldKind)]) -> LoginForm {
    LoginForm {
        fields: fields
            .iter()
            .map(|(n, k)| LoginField {
                name: (*n).into(),
                label: (*n).into(),
                kind: *k,
                required: true,
            })
            .collect(),
    }
}

fn user_pass() -> LoginForm {
    form(&[
        ("username", FieldKind::Text),
        ("password", FieldKind::Password),
    ])
}

fn posted(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// A forwarded submission as plain pairs, to compare.
fn plain(
    submitted: &[(String, busbar_contract::redacted::Secret<String>)],
) -> Vec<(String, String)> {
    submitted
        .iter()
        .map(|(k, v)| (k.clone(), v.expose(&crate::seal::lend()).clone()))
        .collect()
}

// ---- the account key -------------------------------------------------------------------------

#[test]
fn account_aliases_share_one_key() {
    let k = key::AccountKeyer::derive(&[7; 32]);
    let alice = k.fingerprint("alice");
    for alias in [
        "Alice",
        "ALICE",
        " alice ",
        "CORP\\alice",
        "alice@corp.example",
        "ＡＬＩＣＥ",
        "al\u{200B}ice",
        "CORP\\ALICE@corp.example",
    ] {
        assert_eq!(k.fingerprint(alias), alice, "{alias:?}");
    }
    assert_ne!(k.fingerprint("bob"), alice);
    assert_eq!(key::normalise_account("Straße"), "strasse");
    assert_eq!(key::normalise_account("a   b"), "a b");
}

#[test]
fn stored_key_is_hmac_not_plain_username() {
    let k = key::AccountKeyer::derive(&[7; 32]);
    let fp = k.fingerprint("alice");
    assert_eq!(fp.len(), 32);
    assert!(!fp.contains("alice"));
    assert_ne!(
        key::AccountKeyer::derive(&[8; 32]).fingerprint("alice"),
        fp,
        "a different signing key is a different key"
    );
    assert_eq!(
        key::AccountKeyer::derive(&[7; 32]).fingerprint("alice"),
        fp,
        "every node with the same signing key computes the same key"
    );
}

#[test]
fn the_state_key_signs_and_refuses_a_forgery() {
    let k = key::StateKey::derive(&[7; 32]);
    let tag = k.sign(b"payload");
    assert!(k.verify(b"payload", &tag));
    assert!(!k.verify(b"payload2", &tag));
    assert!(!key::StateKey::derive(&[8; 32]).verify(b"payload", &tag));
}

// ---- canonicalisation ------------------------------------------------------------------------

#[test]
fn undeclared_extra_fields_do_not_change_the_key_and_are_not_forwarded() {
    let c = canonicalise(
        &user_pass(),
        &posted(&[
            ("pad", "x"),
            ("password", "pw"),
            ("username", "alice"),
            ("extra", "y"),
        ]),
    )
    .unwrap();
    assert_eq!(c.account.as_deref(), Some("alice"));
    assert_eq!(
        plain(&c.forwarded),
        posted(&[("username", "alice"), ("password", "pw")]),
        "declared names only, in declared order"
    );
}

#[test]
fn duplicate_declared_field_is_refused() {
    assert_eq!(
        canonicalise(
            &user_pass(),
            &posted(&[
                ("username", "r4nd0m"),
                ("username", "ceo"),
                ("password", "x")
            ])
        ),
        Err(DuplicateField("username".into()))
    );
    assert!(
        canonicalise(&user_pass(), &posted(&[("extra", "1"), ("extra", "2")])).is_ok(),
        "an undeclared duplicate is just dropped"
    );
}

#[test]
fn a_second_text_field_does_not_change_the_key() {
    let f = form(&[
        ("username", FieldKind::Text),
        ("password", FieldKind::Password),
        ("totp", FieldKind::Text),
    ]);
    let a = canonicalise(&f, &posted(&[("username", "ceo"), ("totp", "111111")])).unwrap();
    let b = canonicalise(&f, &posted(&[("username", "ceo"), ("totp", "999999")])).unwrap();
    assert_eq!(a.account, b.account);
    assert_eq!(a.account.as_deref(), Some("ceo"));
}

// ---- the orchestrator, against a counting fake plugin -----------------------------------------

struct Fake {
    form: Option<LoginForm>,
    answer: Mutex<Vec<(LoginJudged, Option<RejectHint>)>>,
    default: (LoginJudged, Option<RejectHint>),
    calls: AtomicUsize,
    seen: Mutex<Vec<Vec<(String, String)>>>,
    gate: Option<Arc<tokio::sync::Notify>>,
}

impl Fake {
    fn answering(judged: LoginJudged) -> Self {
        Self {
            form: Some(user_pass()),
            answer: Mutex::new(Vec::new()),
            default: (judged, None),
            calls: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            gate: None,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CredentialDoor for Fake {
    fn declared_form<'a>(&'a self, _: &'a str) -> DoorFuture<'a, Option<LoginForm>> {
        Box::pin(async move { self.form.clone() })
    }
    fn complete<'a>(
        &'a self,
        _: &'a str,
        _: String,
        submitted: Vec<(String, busbar_contract::redacted::Secret<String>)>,
    ) -> DoorFuture<'a, (LoginJudged, Option<RejectHint>)> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.seen).push(plain(&submitted));
            if let Some(g) = &self.gate {
                g.notified().await;
            }
            lock(&self.answer)
                .pop()
                .unwrap_or_else(|| self.default.clone())
        })
    }
}

fn reject() -> LoginJudged {
    LoginJudged::Plugin(LoginOutcome::Reject)
}

fn attempt(user: &str, source: &str) -> CredentialAttempt {
    CredentialAttempt {
        method: "corp-ad".into(),
        state: "st".into(),
        form: posted(&[("username", user), ("password", "WRONG")]),
        source: ClientSource::Known(source.parse().unwrap()),
    }
}

fn no_audit(_: &str, _: &str, _: &'static str, _: &str) {}

async fn run(
    guard: &LoginGuard,
    store: Option<&CoreStore>,
    door: &Fake,
    a: CredentialAttempt,
    now: u64,
) -> CredentialVerdict {
    judge(
        Context {
            guard,
            store,
            keyer: Some(key::AccountKeyer::derive(&[7; 32])),
            door,
            now,
        },
        a,
    )
    .await
}

const T0: u64 = 1_800_000_000;

#[tokio::test]
async fn duplicate_declared_field_is_refused_without_calling_the_plugin() {
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let mut a = attempt("ceo", "203.0.113.1");
    a.form = posted(&[("username", "x"), ("username", "ceo"), ("password", "p")]);
    assert_eq!(
        run(&guard, None, &door, a, T0).await,
        CredentialVerdict::Malformed
    );
    assert_eq!(door.calls(), 0);
}

#[tokio::test]
async fn no_signing_key_refuses_without_calling_the_plugin() {
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let verdict = judge(
        Context {
            guard: &guard,
            store: None,
            keyer: None,
            door: &door,
            now: T0,
        },
        attempt("alice", "203.0.113.1"),
    )
    .await;
    assert!(matches!(verdict, CredentialVerdict::Unavailable { .. }));
    assert_eq!(door.calls(), 0);
}

#[tokio::test]
async fn store_unavailable_refuses_without_calling_the_plugin() {
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let verdict = run(&guard, None, &door, attempt("alice", "203.0.113.1"), T0).await;
    assert!(matches!(verdict, CredentialVerdict::Unavailable { .. }));
    assert_eq!(door.calls(), 0);
}

#[tokio::test]
async fn an_undeclarable_form_refuses_without_calling_the_plugin() {
    let guard = LoginGuard::with_sink(no_audit);
    let mut door = Fake::answering(reject());
    door.form = None;
    let verdict = run(&guard, None, &door, attempt("alice", "203.0.113.1"), T0).await;
    assert!(matches!(verdict, CredentialVerdict::Unavailable { .. }));
    assert_eq!(door.calls(), 0);
}

static AUDITED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture(action: &str, _: &str, _: &'static str, principal: &str) {
    lock(&AUDITED).push((action.to_string(), principal.to_string()));
}

// ---- store-backed (the in-tree memory backend) ----------------------------

async fn store() -> Arc<CoreStore> {
    crate::real_store::core().await
}

#[tokio::test]
async fn fourth_failure_for_one_account_is_refused_without_calling_the_plugin() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    for i in 0..3 {
        assert_eq!(
            run(
                &guard,
                Some(&store),
                &door,
                attempt("alice", &format!("203.0.113.{i}")),
                T0
            )
            .await,
            CredentialVerdict::Declined
        );
    }
    let fourth = run(
        &guard,
        Some(&store),
        &door,
        attempt("ALICE", "198.51.100.9"),
        T0,
    )
    .await;
    assert_eq!(
        fourth,
        CredentialVerdict::Throttled {
            retry_after_secs: 900
        }
    );
    assert_eq!(door.calls(), 3, "the directory saw three binds, not four");
    assert_eq!(
        run(
            &guard,
            Some(&store),
            &door,
            attempt("bob", "198.51.100.9"),
            T0
        )
        .await,
        CredentialVerdict::Declined,
        "another account has its own budget"
    );
}

#[tokio::test]
async fn concurrent_submissions_reserve_before_the_call() {
    let store = store().await;
    let guard = Arc::new(LoginGuard::with_sink(no_audit));
    let gate = Arc::new(tokio::sync::Notify::new());
    let mut fake = Fake::answering(reject());
    fake.gate = Some(gate.clone());
    let door = Arc::new(fake);
    let mut tasks = Vec::new();
    for i in 0..20 {
        let (guard, store, door) = (guard.clone(), store.clone(), door.clone());
        tasks.push(tokio::spawn(async move {
            run(
                &guard,
                Some(&store),
                &door,
                attempt("ceo", &format!("192.0.2.{i}")),
                T0,
            )
            .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        door.calls() <= 3,
        "at most three reached the plugin: {}",
        door.calls()
    );
    gate.notify_waiters();
    for _ in 0..20 {
        gate.notify_waiters();
        tokio::task::yield_now().await;
    }
    let mut throttled = 0;
    for t in tasks {
        if matches!(t.await.unwrap(), CredentialVerdict::Throttled { .. }) {
            throttled += 1;
        }
    }
    assert_eq!(throttled, 17);
    assert_eq!(door.calls(), 3);
}

#[tokio::test]
async fn success_clears_the_account_failures() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    for _ in 0..2 {
        run(
            &guard,
            Some(&store),
            &door,
            attempt("carol", "203.0.113.4"),
            T0,
        )
        .await;
    }
    lock(&door.answer).push((
        LoginJudged::Plugin(LoginOutcome::Identify(Principal::from_id("carol"))),
        None,
    ));
    assert!(matches!(
        run(
            &guard,
            Some(&store),
            &door,
            attempt("carol", "203.0.113.4"),
            T0
        )
        .await,
        CredentialVerdict::Identified(_)
    ));
    for _ in 0..3 {
        assert_eq!(
            run(
                &guard,
                Some(&store),
                &door,
                attempt("carol", "203.0.113.4"),
                T0
            )
            .await,
            CredentialVerdict::Declined,
            "the success released every slot: three fresh failures are allowed again"
        );
    }
}

#[tokio::test]
async fn only_not_run_is_refunded() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let not_run = Fake::answering(LoginJudged::NotRun);
    for _ in 0..10 {
        assert!(matches!(
            run(
                &guard,
                Some(&store),
                &not_run,
                attempt("dave", "203.0.113.5"),
                T0
            )
            .await,
            CredentialVerdict::Unavailable { .. }
        ));
    }
    let declines = Fake::answering(reject());
    for _ in 0..3 {
        assert_eq!(
            run(
                &guard,
                Some(&store),
                &declines,
                attempt("dave", "203.0.113.5"),
                T0
            )
            .await,
            CredentialVerdict::Declined,
            "ten NotRun attempts spent nothing"
        );
    }
    for (judged, name) in [
        (
            LoginJudged::Plugin(LoginOutcome::Outage {
                retry_after_secs: None,
            }),
            "erin",
        ),
        (
            LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed),
            "frank",
        ),
        (LoginJudged::Faulted, "gina"),
    ] {
        let door = Fake::answering(judged.clone());
        for _ in 0..3 {
            run(
                &guard,
                Some(&store),
                &door,
                attempt(name, "198.51.100.20"),
                T0 + 100,
            )
            .await;
        }
        assert!(
            matches!(
                run(
                    &guard,
                    Some(&store),
                    &door,
                    attempt(name, "198.51.100.21"),
                    T0 + 100
                )
                .await,
                CredentialVerdict::Throttled { .. }
            ),
            "{judged:?} keeps its reservation: the bind may have been sent"
        );
        assert_eq!(door.calls(), 3);
    }
}

#[tokio::test]
async fn two_apps_sharing_one_core_store_share_the_account_budget() {
    let store = store().await;
    let node_a = LoginGuard::with_sink(no_audit);
    let node_b = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    run(
        &node_a,
        Some(&store),
        &door,
        attempt("henry", "203.0.113.6"),
        T0,
    )
    .await;
    run(
        &node_b,
        Some(&store),
        &door,
        attempt("henry", "203.0.113.7"),
        T0,
    )
    .await;
    run(
        &node_a,
        Some(&store),
        &door,
        attempt("henry", "203.0.113.8"),
        T0,
    )
    .await;
    assert!(matches!(
        run(
            &node_b,
            Some(&store),
            &door,
            attempt("henry", "203.0.113.9"),
            T0
        )
        .await,
        CredentialVerdict::Throttled { .. }
    ));
    assert_eq!(door.calls(), 3);
}

#[tokio::test]
async fn a_plugin_account_locked_hint_saturates_the_account() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    lock(&door.answer).push((reject(), Some(RejectHint::AccountLocked)));
    assert_eq!(
        run(
            &guard,
            Some(&store),
            &door,
            attempt("ivan", "203.0.113.10"),
            T0
        )
        .await,
        CredentialVerdict::Declined
    );
    assert!(
        matches!(
            run(
                &guard,
                Some(&store),
                &door,
                attempt("ivan", "203.0.113.11"),
                T0
            )
            .await,
            CredentialVerdict::Throttled { .. }
        ),
        "the directory said locked: nothing more is forwarded for the account"
    );
    assert_eq!(door.calls(), 1);
}

#[tokio::test]
async fn the_outage_breaker_answers_503_without_calling_or_counting() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(LoginJudged::Plugin(LoginOutcome::Outage {
        retry_after_secs: None,
    }));
    for i in 0..5 {
        run(
            &guard,
            Some(&store),
            &door,
            attempt(&format!("u{i}"), "203.0.113.12"),
            T0,
        )
        .await;
    }
    let held = run(
        &guard,
        Some(&store),
        &door,
        attempt("judy", "203.0.113.12"),
        T0 + 1,
    )
    .await;
    assert_eq!(
        held,
        CredentialVerdict::Unavailable {
            retry_after_secs: Some(30)
        }
    );
    assert_eq!(door.calls(), 5);
}

#[tokio::test]
async fn throttled_answers_are_identical_across_limiters_and_accounts() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    for _ in 0..3 {
        run(
            &guard,
            Some(&store),
            &door,
            attempt("known", "203.0.113.13"),
            T0,
        )
        .await;
    }
    let by_account = run(
        &guard,
        Some(&store),
        &door,
        attempt("known", "203.0.113.14"),
        T0,
    )
    .await;
    for i in 0..20 {
        run(
            &guard,
            Some(&store),
            &door,
            attempt(&format!("s{i}"), "198.51.100.30"),
            T0,
        )
        .await;
    }
    let by_source = run(
        &guard,
        Some(&store),
        &door,
        attempt("never-seen", "198.51.100.30"),
        T0,
    )
    .await;
    assert_eq!(by_account, by_source);
    assert_eq!(
        by_account,
        CredentialVerdict::Throttled {
            retry_after_secs: 900
        }
    );
}

#[tokio::test]
async fn throttles_are_audited_first_in_window_by_fingerprint_never_by_name() {
    let store = store().await;
    lock(&AUDITED).clear();
    let guard = LoginGuard::with_sink(capture);
    let door = Fake::answering(reject());
    for _ in 0..6 {
        run(
            &guard,
            Some(&store),
            &door,
            attempt("kate", "203.0.113.15"),
            T0,
        )
        .await;
    }
    let audited = lock(&AUDITED).clone();
    let throttled: Vec<_> = audited
        .iter()
        .filter(|(a, _)| a == "auth.login_throttled")
        .collect();
    assert_eq!(throttled.len(), 1, "{audited:?}");
    assert!(throttled[0].1.starts_with("fp:"));
    assert!(audited.iter().all(|(_, p)| !p.contains("kate")));
}

#[tokio::test]
async fn a_login_state_is_single_use() {
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let expires = crate::store::now() + 600;
    assert_eq!(
        claim_state_in(&guard, &store, "state-1", expires - 600, expires).await,
        StateClaim::Fresh
    );
    assert_eq!(
        claim_state_in(&guard, &store, "state-1", expires - 600, expires).await,
        StateClaim::Replayed
    );
    assert_eq!(
        claim_state_in(&guard, &store, "state-2", expires - 600, expires).await,
        StateClaim::Fresh
    );
}

// ---- config ----------------------------------------------------------------------------------

#[test]
fn absent_config_gives_the_owner_signed_defaults() {
    let p = policy::resolve(
        None,
        &Default::default(),
        &crate::config::ClientAddressCfg::default(),
    )
    .unwrap();
    assert_eq!(p, LoginLimitsPolicy::default());
    assert_eq!(p.account.max, 3);
    assert_eq!(p.account.window_secs, 900);
    assert_eq!(p.source.failures.max, 20);
    assert_eq!(p.admin.max, 50);
    assert_eq!(p.admin.window_secs, 300);
}

/// The configuration reference's limits table: global 600 failures per minute (an alarm), per source
/// 20 failures per 15 minutes and 30 submissions per minute, per account 3 per 15 minutes.
#[test]
fn the_owner_signed_defaults_state_the_global_alarm_and_the_submission_rate() {
    let p = LoginLimitsPolicy::default();
    assert!(p.global.enabled);
    assert_eq!(p.global.failures_per_minute, 600);
    assert!(p.source.enabled);
    assert_eq!(p.source.submissions_per_minute, 30);
    assert_eq!(p.source.failures.max, 20);
    assert_eq!(p.source.failures.window_secs, 900);
    assert_eq!(p.account.max, 3);
    assert_eq!(p.account.window_secs, 900);
}

#[test]
fn invalid_limits_are_refused_with_3133() {
    let yaml =
        |s: &str| -> crate::config::LoginLimitsCfg { busbar_contract::yaml::from_str(s).unwrap() };
    for (cfg, needle) in [
        (
            "per_account: { max_failures: 0 }",
            "per_account.max_failures",
        ),
        (
            "per_account: { max_failures: 101 }",
            "per_account.max_failures",
        ),
        ("per_account: { window: 30s }", "per_account.window"),
        ("per_account: { window: 2d }", "per_account.window"),
        ("per_source: { max_failures: 2 }", "exceeds"),
        ("admin: { max_failures: 0 }", "admin.max_failures"),
        ("global: { max_failures_per_minute: 0 }", "global"),
    ] {
        let errors = policy::resolve(
            Some(&yaml(cfg)),
            &Default::default(),
            &crate::config::ClientAddressCfg::default(),
        )
        .unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("BUSBAR-3133: ") && e.contains(needle)),
            "{cfg}: {errors:?}"
        );
    }
    let client_address: crate::config::ClientAddressCfg =
        busbar_contract::yaml::from_str("trusted_proxies: [\"\x310.0.0.1/8\"]").unwrap();
    assert!(policy::resolve(None, &Default::default(), &client_address).is_err());
    assert!(
        busbar_contract::yaml::from_str::<crate::config::LoginLimitsCfg>(
            "per_account: { enabled: false }"
        )
        .is_err(),
        "the per-account limiter has no `enabled`: it cannot be disabled"
    );
}

#[test]
fn a_provider_override_wins_for_its_method() {
    let providers: crate::config::IdentityProviders = busbar_contract::yaml::from_str(
        "corp-ad: { module: example-sso, browser_login: { max_failures: 2, failure_window: 30m } }",
    )
    .unwrap();
    let p = policy::resolve(
        None,
        &providers,
        &crate::config::ClientAddressCfg::default(),
    )
    .unwrap();
    assert_eq!(
        p.account_for("corp-ad"),
        policy::Limit {
            max: 2,
            window_secs: 1800
        }
    );
    assert_eq!(p.account_for("other"), p.account);
}

#[tokio::test]
async fn concurrent_replays_of_one_login_state_have_exactly_one_winner() {
    let store = store().await;
    let guard = Arc::new(LoginGuard::with_sink(no_audit));
    let expires = crate::store::now() + 600;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (guard, store) = (guard.clone(), store.clone());
        tasks.push(tokio::spawn(async move {
            claim_state_in(&guard, &store, "raced-state", expires - 600, expires).await
        }));
    }
    let mut fresh = 0;
    for t in tasks {
        match t.await.unwrap() {
            StateClaim::Fresh => fresh += 1,
            StateClaim::Replayed => {}
            StateClaim::Unavailable => panic!("contention is not an outage"),
        }
    }
    assert_eq!(fresh, 1);
}

static SUMMARIES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn capture_summary(action: &str, resource: &str, _: &'static str, principal: &str) {
    if action == "auth.login_throttled.suppressed" && principal == "login-limiter" {
        lock(&SUMMARIES).push(resource.to_string());
    }
}

/// CODES-C4 (designer 2A): login gains what the one gate gains. A suppressed login record is
/// written by the guard's sweep once its minute has passed, with no further sign-in; and at
/// shutdown (every reading past every window) before its minute has passed. Each once.
#[test]
fn a_suppressed_login_count_is_written_without_another_refusal_and_at_shutdown() {
    let now = T0 - T0 % 60;
    let guard = LoginGuard::with_sink(capture_summary);
    assert!(guard.audit(
        "auth.login_throttled",
        "m",
        "fp:owed-a",
        900,
        node::AuditBudget::Shared,
        now
    ));
    assert!(!guard.audit(
        "auth.login_throttled",
        "m",
        "fp:owed-a",
        900,
        node::AuditBudget::Shared,
        now + 1
    ));
    assert!(!guard.audit(
        "auth.login_throttled",
        "m",
        "fp:owed-a",
        900,
        node::AuditBudget::Shared,
        now + 2
    ));
    guard.write_owed(now + 59, 0);
    assert!(
        lock(&SUMMARIES).is_empty(),
        "nothing owed inside the minute"
    );
    guard.write_owed(now + 60, 0);
    assert_eq!(
        lock(&SUMMARIES).clone(),
        vec!["2".to_string()],
        "the sweep writes the count with no further sign-in"
    );
    guard.write_owed(now + 300, 0);
    assert_eq!(lock(&SUMMARIES).len(), 1, "written once");

    let closing = LoginGuard::with_sink(capture_summary);
    assert!(closing.audit(
        "auth.login_failed",
        "m",
        "fp:owed-b",
        900,
        node::AuditBudget::Shared,
        now
    ));
    assert!(!closing.audit(
        "auth.login_failed",
        "m",
        "fp:owed-b",
        900,
        node::AuditBudget::Shared,
        now + 1
    ));
    closing.write_owed(u64::MAX, u64::MAX);
    assert_eq!(
        lock(&SUMMARIES).clone(),
        vec!["2".to_string(), "1".to_string()],
        "the shutdown write takes the count inside its minute"
    );
}

// ---- the redirect BEGIN, per source (design-review condition 5) ----------------------------

static BEGIN_AUDITED: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

fn capture_begin(action: &str, resource: &str, _: &'static str, principal: &str) {
    lock(&BEGIN_AUDITED).push((action.into(), resource.into(), principal.into()));
}

/// Every anonymous redirect BEGIN calls the login plugin under one of the node's few offload
/// permits, so one source may begin at most `per_source.max_submissions_per_minute` sign-ins a
/// minute: the next is throttled before any plugin call, with the method's Retry-After, and the
/// first throttle of the window is audited `auth.login_throttled` under the source. Another source,
/// a source a minute later, an unknown source and a disabled per-source limiter are not throttled.
#[test]
fn a_source_that_begins_too_many_redirect_logins_is_throttled_before_the_plugin() {
    let guard = LoginGuard::with_sink(capture_begin);
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 3;
    guard.configure(policy.clone());
    let a = ClientSource::Known("203.0.113.7".parse().unwrap());
    let b = ClientSource::Known("198.51.100.9".parse().unwrap());
    for begin in 1..=3 {
        assert_eq!(
            guard.begin_throttled("corp-sso", a, T0),
            None,
            "begin {begin} of the minute is admitted"
        );
    }
    assert_eq!(
        guard.begin_throttled("corp-sso", a, T0 + 1),
        Some(policy.retry_after_secs("corp-sso")),
        "the 4th begin inside the minute is throttled with the method's Retry-After"
    );
    assert_eq!(
        guard.begin_throttled("corp-sso", a, T0 + 2),
        Some(policy.retry_after_secs("corp-sso")),
        "and stays throttled inside the minute"
    );
    assert_eq!(
        guard.begin_throttled("corp-sso", b, T0 + 2),
        None,
        "another source is not throttled"
    );
    assert_eq!(
        guard.begin_throttled(
            "corp-sso",
            ClientSource::Unknown(UnknownSource::NoPeer),
            T0 + 2
        ),
        None,
        "per-source limits do not apply to an unknown source (BUSBAR-4036)"
    );
    assert_eq!(
        guard.begin_throttled("corp-sso", a, T0 + 61),
        None,
        "a minute later the source begins again"
    );
    let rows = lock(&BEGIN_AUDITED).clone();
    let throttles: Vec<_> = rows
        .iter()
        .filter(|(action, resource, _)| action == "auth.login_throttled" && resource == "corp-sso")
        .collect();
    assert_eq!(
        throttles.len(),
        1,
        "the first throttle of the window is audited: {rows:?}"
    );
    assert!(
        throttles[0].2.contains("203.0.113"),
        "the row names the source: {rows:?}"
    );

    let off = LoginGuard::with_sink(no_audit);
    let mut disabled = LoginLimitsPolicy::default();
    disabled.source.enabled = false;
    disabled.source.submissions_per_minute = 1;
    off.configure(disabled);
    for _ in 0..5 {
        assert_eq!(off.begin_throttled("corp-sso", a, T0), None);
    }
}

/// ONE PER-SOURCE BUDGET: redirect sign-in begins and credential form submissions draw from the
/// same `per_source.max_submissions_per_minute`. With a budget of N, k begins and N-k submissions
/// from one source spend it, and the next of EITHER kind is refused before any plugin call;
/// another source keeps its whole budget.
#[tokio::test]
async fn begins_and_submissions_share_one_per_source_budget() {
    const N: u32 = 4;
    const K: u32 = 2;
    let store = store().await;
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = N;
    guard.configure(policy.clone());
    let a = ClientSource::Known("203.0.113.40".parse().unwrap());
    let b = ClientSource::Known("198.51.100.40".parse().unwrap());
    let retry = policy.retry_after_secs("corp-ad");

    for begin in 1..=K {
        assert_eq!(
            guard.begin_throttled("corp-sso", a, T0),
            None,
            "begin {begin} is inside the budget"
        );
    }
    for i in 0..(N - K) {
        let verdict = run(
            &guard,
            Some(&store),
            &door,
            attempt(&format!("shared{i}"), "203.0.113.40"),
            T0,
        )
        .await;
        assert!(
            !matches!(verdict, CredentialVerdict::Throttled { .. }),
            "submission {i} is inside the budget: {verdict:?}"
        );
    }
    assert_eq!(door.calls(), (N - K) as usize);

    assert!(
        guard.begin_throttled("corp-sso", a, T0 + 1).is_some(),
        "a begin after k begins and N-k submissions is refused"
    );
    let next = run(
        &guard,
        Some(&store),
        &door,
        attempt("shared-next", "203.0.113.40"),
        T0 + 1,
    )
    .await;
    assert_eq!(
        next,
        CredentialVerdict::Throttled {
            retry_after_secs: retry
        },
        "a submission after the shared budget is spent is refused"
    );
    assert_eq!(
        door.calls(),
        (N - K) as usize,
        "the refused submission never reached the plugin"
    );

    assert_eq!(
        guard.begin_throttled("corp-sso", b, T0 + 1),
        None,
        "another source's begin is unaffected"
    );
    let other = run(
        &guard,
        Some(&store),
        &door,
        attempt("other-source", "198.51.100.40"),
        T0 + 1,
    )
    .await;
    assert!(
        !matches!(other, CredentialVerdict::Throttled { .. }),
        "another source's submission is unaffected: {other:?}"
    );
}

// ---- FINISH-g4-plugin-login point 7: the begin limit never fails open --------------------------

/// A source busbar cannot tell is never unlimited: every unknown source (no peer, an internal peer
/// forwarding with no trusted proxy, an unparseable forwarded hop) begins in ONE shared bucket of
/// the per-source budget, so the begin after `per_source.max_submissions_per_minute` of them in a
/// minute is throttled before any plugin call, whatever the reason each was unknown.
#[test]
fn unknown_sources_share_one_begin_bucket_and_are_limited() {
    let guard = LoginGuard::with_sink(no_audit);
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 3;
    guard.configure(policy.clone());
    let unknown = [
        UnknownSource::NoPeer,
        UnknownSource::UnconfiguredProxy,
        UnknownSource::Unparseable,
    ];
    for why in unknown {
        assert_eq!(
            guard.begin_throttled("corp-sso", ClientSource::Unknown(why), T0),
            None,
            "{why:?}: inside the shared budget"
        );
    }
    for why in unknown {
        assert_eq!(
            guard.begin_throttled("corp-sso", ClientSource::Unknown(why), T0 + 1),
            Some(policy.retry_after_secs("corp-sso")),
            "{why:?}: the shared bucket is spent: throttled, never unlimited"
        );
    }
    assert_eq!(
        guard.begin_throttled(
            "corp-sso",
            ClientSource::Known("203.0.113.70".parse().unwrap()),
            T0 + 1
        ),
        None,
        "a known source keeps its own budget"
    );
    assert_eq!(
        guard.begin_throttled(
            "corp-sso",
            ClientSource::Unknown(UnknownSource::NoPeer),
            T0 + 61
        ),
        None,
        "a minute later the shared bucket begins again"
    );
}

/// `X-Forwarded-For` from a peer that is not a configured trusted proxy is never believed: with
/// no `trusted_proxies`, an internal peer that forwards is unattributable (the shared bucket) and
/// a public peer is itself the source. Either way, rotating the header buys no fresh budget.
#[test]
fn x_forwarded_for_without_trusted_proxies_is_not_trusted_and_is_limited_as_the_peer() {
    let guard = LoginGuard::with_sink(no_audit);
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    guard.configure(policy.clone());
    let forwarded = |client: &str| {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-forwarded-for", client.parse().unwrap());
        headers
    };
    // An internal peer (unattributable: the shared bucket) and a public one (itself the source).
    for (peer, attributed) in [("10.0.0.5", false), ("8.8.4.4", true)] {
        let peer: std::net::IpAddr = peer.parse().unwrap();
        let mut admitted = 0;
        for i in 0..10 {
            let claimed = format!("198.51.100.{i}");
            let source = guard.source_of(Some(peer), &forwarded(&claimed));
            assert_ne!(
                source,
                ClientSource::Known(claimed.parse().unwrap()),
                "{peer}: the forwarded address is not believed"
            );
            assert_eq!(
                source == ClientSource::Known(peer),
                attributed,
                "{peer}: a public peer is the source, an internal one is unattributable: {source:?}"
            );
            if guard.begin_throttled("corp-sso", source, T0).is_none() {
                admitted += 1;
            }
        }
        assert_eq!(
            admitted, 2,
            "{peer}: ten begins under ten forwarded addresses spend ONE budget"
        );
    }
}

/// THE GLOBAL BEGIN CEILING: whatever the sources, this node admits at most
/// `begin_ceiling_per_minute()` redirect begins a minute (20 x the per-source budget: 600 by
/// default); the next is throttled before any plugin call, and a minute later begins resume.
#[test]
fn the_global_begin_ceiling_refuses_past_its_cap_whatever_the_sources() {
    assert_eq!(
        LoginLimitsPolicy::default().begin_ceiling_per_minute(),
        600,
        "the documented default: 20 x max_submissions_per_minute (30)"
    );
    let guard = LoginGuard::with_sink(no_audit);
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    guard.configure(policy.clone());
    let ceiling = policy.begin_ceiling_per_minute();
    assert_eq!(ceiling, 40);
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0b00_0000 + i).into()));
    for i in 0..ceiling {
        assert_eq!(
            guard.begin_throttled("corp-sso", source(i), T0),
            None,
            "begin {i}: one per source, under the ceiling"
        );
    }
    assert_eq!(
        guard.begin_throttled("corp-sso", source(ceiling), T0 + 1),
        Some(policy.retry_after_secs("corp-sso")),
        "a fresh source past the node ceiling is throttled"
    );
    assert_eq!(
        guard.begin_throttled("corp-sso", source(ceiling + 1), T0 + 61),
        None,
        "a minute later begins resume"
    );

    let mut disabled = policy.clone();
    disabled.source.enabled = false;
    let off = LoginGuard::with_sink(no_audit);
    off.configure(disabled);
    let admitted = (0..ceiling + 5)
        .filter(|&i| off.begin_throttled("corp-sso", source(i), T0).is_none())
        .count();
    assert_eq!(
        admitted, ceiling as usize,
        "the node ceiling holds even with the per-source limiter disabled"
    );
}

static CALLBACK_CEILING_AUDITED: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

fn capture_callback_ceiling(action: &str, resource: &str, _: &'static str, principal: &str) {
    lock(&CALLBACK_CEILING_AUDITED).push((action.into(), resource.into(), principal.into()));
}

/// THE CALLBACK NODE CEILING: with the per-source limiter OFF, a redirect callback is still never
/// unlimited. Each callback whose cookie decodes reaches the single-use claim (a store call), so
/// this node takes at most `begin_ceiling_per_minute()` callbacks a minute, counted apart from the
/// begins (a begin flood that spent the begin ceiling refuses no honest callback); one login
/// cookie replayed from one source for its whole life reaches the store at most that many times a
/// minute, the next is answered 429 before the claim, and the refusal is audited
/// `auth.login_throttled` under `source:node`, as the begin ceiling's is. A minute later
/// callbacks resume.
#[test]
fn callbacks_take_their_own_node_ceiling_even_with_the_per_source_limiter_off() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    policy.source.enabled = false;
    let ceiling = policy.begin_ceiling_per_minute();
    assert_eq!(ceiling, 40);
    let retry = Some(policy.retry_after_secs("corp-sso"));
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0c00_0000 + i).into()));

    // A begin flood spends the begin ceiling; the callbacks have a ceiling of their own.
    let flooded = LoginGuard::with_sink(no_audit);
    flooded.configure(policy.clone());
    for i in 0..ceiling {
        assert_eq!(flooded.begin_throttled("corp-sso", source(i), T0), None);
    }
    assert_eq!(
        flooded.begin_throttled("corp-sso", source(ceiling), T0),
        retry,
        "the begin ceiling is spent"
    );
    for i in 0..ceiling {
        assert_eq!(
            flooded.callback_throttled("corp-sso", source(i), T0),
            None,
            "callback {i}: a begin flood never refuses an honest callback"
        );
    }
    assert_eq!(
        flooded.callback_throttled("corp-sso", source(ceiling), T0 + 1),
        retry,
        "past the node's callback ceiling a fresh source's callback is refused"
    );

    // One cookie replayed from one source, the per-source limiter off.
    lock(&CALLBACK_CEILING_AUDITED).clear();
    let replayed = LoginGuard::with_sink(capture_callback_ceiling);
    replayed.configure(policy.clone());
    let one = source(7);
    let admitted = (0..ceiling + 25)
        .filter(|_| replayed.callback_throttled("corp-sso", one, T0).is_none())
        .count();
    assert_eq!(
        admitted, ceiling as usize,
        "a replayed cookie reaches the claim store at most the node's callback ceiling a minute"
    );
    assert_eq!(
        replayed.callback_throttled("corp-sso", one, T0 + 1),
        retry,
        "and stays refused inside the minute"
    );
    let rows = lock(&CALLBACK_CEILING_AUDITED).clone();
    let throttles: Vec<_> = rows
        .iter()
        .filter(|(action, resource, _)| action == "auth.login_throttled" && resource == "corp-sso")
        .collect();
    assert_eq!(
        throttles.len(),
        1,
        "the first refusal of the minute is audited: {rows:?}"
    );
    assert_eq!(
        throttles[0].2, "source:node",
        "under source `node`, like the begin ceiling's refusal: {rows:?}"
    );
    assert_eq!(
        replayed.callback_throttled("corp-sso", one, T0 + 61),
        None,
        "a minute later callbacks resume"
    );
}

// ---- FINISH-g4 round 3 (6, 7, 10): each limiter warns under its own published code ----------

/// The warns `f` logs on this thread, each its fields by name.
fn warns_of(f: impl FnOnce()) -> Vec<std::collections::BTreeMap<String, String>> {
    use tracing_subscriber::layer::SubscriberExt as _;
    type Fields = std::collections::BTreeMap<String, String>;
    #[derive(Clone, Default)]
    struct Warns(std::sync::Arc<Mutex<Vec<Fields>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warns {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() != tracing::Level::WARN {
                return;
            }
            struct Values(Fields);
            impl tracing::field::Visit for Values {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.insert(field.name().into(), value.into());
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.insert(field.name().into(), format!("{value:?}"));
                }
            }
            let mut values = Values(Fields::new());
            event.record(&mut values);
            lock(&self.0).push(values.0);
        }
    }
    let warns = Warns::default();
    let subscriber = tracing_subscriber::registry().with(warns.clone());
    tracing::subscriber::with_default(subscriber, f);
    let out = lock(&warns.0).clone();
    out
}

/// BUSBAR-4070 / 4071 / 4033: the node begin ceiling, the per-source callback throttle and the
/// per-source begin throttle each warn under their own code on their first refusal of the minute,
/// with the limiter that refused.
#[test]
fn the_begin_ceiling_and_the_callback_throttle_warn_their_own_codes() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    let ceiling = policy.begin_ceiling_per_minute();
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0b00_0000 + i).into()));

    let node = LoginGuard::with_sink(no_audit);
    node.configure(policy.clone());
    let warns = warns_of(|| {
        for i in 0..ceiling {
            assert_eq!(node.begin_throttled("corp-sso", source(i), T0), None);
        }
        assert!(node
            .begin_throttled("corp-sso", source(ceiling), T0 + 1)
            .is_some());
        assert!(node
            .begin_throttled("corp-sso", source(ceiling + 1), T0 + 1)
            .is_some());
    });
    assert_eq!(warns.len(), 1, "the first ceiling refusal warns: {warns:?}");
    assert_eq!(
        warns[0].get("diag").map(String::as_str),
        Some("BUSBAR-4070")
    );
    assert_eq!(warns[0].get("limiter").map(String::as_str), Some("ceiling"));
    assert_eq!(warns[0].get("method").map(String::as_str), Some("corp-sso"));

    let per_source = LoginGuard::with_sink(no_audit);
    per_source.configure(policy.clone());
    let begins = source(1);
    let callbacks = source(2);
    let warns = warns_of(|| {
        for _ in 0..2 {
            assert_eq!(per_source.begin_throttled("corp-sso", begins, T0), None);
            assert_eq!(
                per_source.callback_throttled("corp-sso", callbacks, T0),
                None
            );
        }
        assert!(per_source
            .begin_throttled("corp-sso", begins, T0 + 1)
            .is_some());
        assert!(per_source
            .callback_throttled("corp-sso", callbacks, T0 + 1)
            .is_some());
    });
    let code_of = |limiter: &str| {
        warns
            .iter()
            .find(|w| w.get("limiter").map(String::as_str) == Some(limiter))
            .and_then(|w| w.get("diag").cloned())
    };
    assert_eq!(warns.len(), 2, "one warn per refused source: {warns:?}");
    assert_eq!(code_of("begin").as_deref(), Some("BUSBAR-4033"));
    assert_eq!(code_of("callback").as_deref(), Some("BUSBAR-4071"));
}

// ---- the login audit gate's suppressed-records summary is written with no later row ------------
//
// The round's flush tests, ported onto dev's one writer (2B-features 20:15 P2, assertions
// unchanged): the round's audit flush tick (`flush_audit`, `flush_login_audit`) is dev's refresher
// sweep, `LoginGuard::write_owed(now, _)`; the round's stop flush (`flush_login_audit_at_stop`) is
// dev's shutdown writer, the guard's `Refreshable::last` (the refresher's `last_pass`, called by
// the root's `drain_audit_queue` before the last audit drain). Dev's own test of that writer is
// `a_suppressed_login_count_is_written_without_another_refusal_and_at_shutdown`.

static FLUSHED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_flushed(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&FLUSHED).push((action.into(), resource.into()));
}

fn suppressed_summaries() -> Vec<String> {
    lock(&FLUSHED)
        .iter()
        .filter(|(action, _)| action == "auth.login_throttled.suppressed")
        .map(|(_, count)| count.clone())
        .collect()
}

/// NOTHING GOES SILENT, EVEN WITH NO LATER ROW: the rows the login audit gate held back in a
/// minute are written as one `auth.login_throttled.suppressed` summary once that minute has
/// passed, though no further login row ever arrives (by the refresher's sweep, which calls
/// [`LoginGuard::write_owed`]); a later row does not write it again.
#[test]
fn the_suppressed_count_is_written_once_its_minute_passes_with_no_later_row() {
    lock(&FLUSHED).clear();
    let guard = LoginGuard::with_sink(capture_flushed);
    let minute = T0 - T0 % 60;
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:x", minute));
    for _ in 0..3 {
        assert!(!guard.admit_audit("auth.login_failed", "login:idp:declined:x", minute + 1));
    }
    assert!(
        suppressed_summaries().is_empty(),
        "nothing is summarised inside the minute"
    );

    guard.write_owed(minute + 61, 0);
    assert_eq!(
        suppressed_summaries(),
        vec!["3".to_owned()],
        "the minute passed with no further login row: its suppressed count is written"
    );

    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:x", minute + 120));
    assert_eq!(
        suppressed_summaries(),
        vec!["3".to_owned()],
        "and written once: a later row does not write it again"
    );
}

static TICKED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_ticked(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&TICKED).push((action.into(), resource.into()));
}

static STOPPED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_stopped(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&STOPPED).push((action.into(), resource.into()));
}

static UNTIMED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_untimed(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&UNTIMED).push((action.into(), resource.into()));
}

/// The `auth.login_throttled.suppressed` counts `rows` holds.
fn summaries_in(rows: &Mutex<Vec<(String, String)>>) -> Vec<String> {
    lock(rows)
        .iter()
        .filter(|(action, _)| action == "auth.login_throttled.suppressed")
        .map(|(_, count)| count.clone())
        .collect()
}

/// A count held back in a minute with no later login row is written by the refresher's sweep
/// once that minute has passed, and once: nothing while the minute lasts, nothing again on a
/// later sweep.
#[test]
fn a_suppressed_count_with_no_later_row_is_written_by_the_audit_flush_tick() {
    lock(&TICKED).clear();
    let guard = LoginGuard::with_sink(capture_ticked);
    let minute = T0 - T0 % 60;
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:tick", minute));
    for _ in 0..2 {
        assert!(!guard.admit_audit("auth.login_failed", "login:idp:declined:tick", minute + 1));
    }
    guard.write_owed(minute + 30, 0);
    assert!(
        summaries_in(&TICKED).is_empty(),
        "nothing is summarised while the minute lasts"
    );
    guard.write_owed(minute + 61, 0);
    assert_eq!(
        summaries_in(&TICKED),
        ["2"],
        "the tick after the minute writes its suppressed count"
    );
    guard.write_owed(minute + 122, 0);
    assert_eq!(summaries_in(&TICKED), ["2"], "and writes it once");
    drop(guard);
    assert_eq!(summaries_in(&TICKED), ["2"], "nothing is left to drop");
}

/// The stop writes what the node still holds, the current minute's count included, before the
/// last audit drain (the guard's `Refreshable::last`): a count held at exit is never lost.
#[test]
fn a_suppressed_count_still_held_is_written_at_stop() {
    use crate::refresh::Refreshable as _;
    lock(&STOPPED).clear();
    let guard = LoginGuard::with_sink(capture_stopped);
    let minute = (T0 + 86_400) - (T0 + 86_400) % 60;
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:stop", minute));
    for _ in 0..3 {
        assert!(!guard.admit_audit("auth.login_failed", "login:idp:declined:stop", minute + 1));
    }
    assert!(summaries_in(&STOPPED).is_empty(), "held, not yet written");
    guard.last();
    assert_eq!(
        summaries_in(&STOPPED),
        ["3"],
        "the stop writes the count the minute still holds"
    );
    guard.last();
    drop(guard);
    assert_eq!(summaries_in(&STOPPED), ["3"], "and writes it once");
}

/// No timer is started from the request path: a suppressed record arms nothing, so with no sweep
/// and no later row its count stays held however long the runtime runs; the sweep's own call then
/// writes it.
#[tokio::test(start_paused = true)]
async fn a_suppressed_record_starts_no_timer() {
    lock(&UNTIMED).clear();
    let guard = LoginGuard::with_sink(capture_untimed);
    let minute = T0 - T0 % 60;
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:untimed", minute));
    assert!(!guard.admit_audit(
        "auth.login_failed",
        "login:idp:declined:untimed",
        minute + 1
    ));
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    assert!(
        summaries_in(&UNTIMED).is_empty(),
        "no task the request started wrote it: {:?}",
        summaries_in(&UNTIMED)
    );
    guard.write_owed(minute + 61, 0);
    assert_eq!(summaries_in(&UNTIMED), ["1"], "the tick's call writes it");
}

// ---- FIX ROUND 6 A (features doctor): a node ceiling's row and an account lockout's row are never
// hidden by the shared rejection budget, and a refusal's warn follows its latch, not the budget ----

/// Rows of the round-6 tests; each test reads only the rows of its own method, so none clears it.
static UNHIDDEN: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

fn capture_unhidden(action: &str, resource: &str, _: &'static str, principal: &str) {
    lock(&UNHIDDEN).push((action.into(), resource.into(), principal.into()));
}

/// The `auth.login_throttled` rows written about `method`.
fn throttle_rows_of(method: &str) -> Vec<(String, String, String)> {
    lock(&UNHIDDEN)
        .iter()
        .filter(|(action, resource, _)| action == "auth.login_throttled" && resource == method)
        .cloned()
        .collect()
}

/// The `diag` codes of `warns`, in order.
fn codes_of(warns: &[std::collections::BTreeMap<String, String>]) -> Vec<String> {
    warns
        .iter()
        .filter_map(|w| w.get("diag").cloned())
        .collect()
}

/// Spend the node's shared 60-a-minute budget of rejection rows in `minute`: sixty failed sign-ins
/// from sixty sources.
fn spend_the_shared_budget(guard: &LoginGuard, minute: u64, tag: &str) {
    for i in 0..60 {
        assert!(
            guard.admit_audit(
                "auth.login_failed",
                &format!("login:idp:declined:{tag}-{i}"),
                minute
            ),
            "failed sign-in {i} fits the shared budget"
        );
    }
    assert!(
        !guard.admit_audit(
            "auth.login_failed",
            &format!("login:idp:declined:{tag}-over"),
            minute
        ),
        "the shared budget is spent"
    );
}

/// THE NODE-WIDE REFUSAL IS THE ONE ROW THE OPERATOR MUST GET: sixty failed sign-ins from sixty
/// sources spend the shared budget in a minute, and the node's begin ceiling (4070) and callback
/// ceiling (4071) refusals of that minute are each still audited `auth.login_throttled` under
/// `source:node` and warned, once each.
#[test]
fn a_node_ceiling_refusal_is_audited_and_warned_though_the_shared_budget_is_spent() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.enabled = false;
    policy.source.submissions_per_minute = 2;
    let ceiling = policy.begin_ceiling_per_minute();
    let minute = T0 - T0 % 60;
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0d00_0000 + i).into()));
    let guard = LoginGuard::with_sink(capture_unhidden);
    guard.configure(policy);
    spend_the_shared_budget(&guard, minute, "r6-ceiling");
    for i in 0..ceiling {
        assert_eq!(
            guard.begin_throttled("r6-ceiling-begin", source(i), minute),
            None
        );
        assert_eq!(
            guard.callback_throttled("r6-ceiling-callback", source(i), minute),
            None
        );
    }
    let warns = warns_of(|| {
        for t in 1..3 {
            let past = source(ceiling + t);
            assert!(guard
                .begin_throttled("r6-ceiling-begin", past, minute + u64::from(t))
                .is_some());
            assert!(guard
                .callback_throttled("r6-ceiling-callback", past, minute + u64::from(t))
                .is_some());
        }
    });
    for method in ["r6-ceiling-begin", "r6-ceiling-callback"] {
        let rows = throttle_rows_of(method);
        assert_eq!(
            rows.len(),
            1,
            "{method}: the ceiling's first refusal of the minute is audited though sixty \
             anonymous rows spent the shared budget: {rows:?}"
        );
        assert_eq!(rows[0].2, "source:node", "{method}: under source `node`");
    }
    assert_eq!(
        codes_of(&warns),
        ["BUSBAR-4070", "BUSBAR-4071"],
        "each ceiling warns once, on its first refusal of the minute: {warns:?}"
    );
}

/// THE WARN FOLLOWS THE LATCH: with the shared budget spent, a source's first refusal of the
/// window still warns (its row is counted in the suppressed summary instead of written), and the
/// refusals after it in the window log at debug.
#[test]
fn a_source_refusal_warns_on_its_first_of_the_window_though_its_row_is_over_budget() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    let minute = T0 - T0 % 60;
    let guard = LoginGuard::with_sink(capture_unhidden);
    guard.configure(policy);
    spend_the_shared_budget(&guard, minute, "r6-source");
    let one = ClientSource::Known("192.0.2.77".parse().unwrap());
    for _ in 0..2 {
        assert_eq!(
            guard.begin_throttled("r6-over-budget-source", one, minute),
            None
        );
    }
    let warns = warns_of(|| {
        for t in 1..4 {
            assert!(guard
                .begin_throttled("r6-over-budget-source", one, minute + t)
                .is_some());
        }
    });
    assert_eq!(
        codes_of(&warns),
        ["BUSBAR-4033"],
        "the source's first refusal of the window warns, once, whatever the budget: {warns:?}"
    );
    assert!(
        throttle_rows_of("r6-over-budget-source").is_empty(),
        "its row did not fit the spent shared budget: it is counted, not written"
    );
}

/// THE LDAP BINDING (same mechanism): sixty anonymous rows a minute never hide an account
/// lockout's row or its warn: the per-account throttle row has a budget of its own.
#[test]
fn an_account_lockout_row_and_warn_survive_sixty_anonymous_rows() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime");
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(capture_unhidden);
    let door = Fake::answering(reject());
    let minute = T0 - T0 % 60;
    let on = |source: &str| {
        let mut a = attempt("round6-lockout", source);
        a.method = "r6-lockout-ad".into();
        a
    };
    spend_the_shared_budget(&guard, minute, "r6-account");
    runtime.block_on(async {
        for i in 0..3 {
            assert_eq!(
                run(
                    &guard,
                    Some(&store),
                    &door,
                    on(&format!("203.0.113.{}", 60 + i)),
                    minute
                )
                .await,
                CredentialVerdict::Declined
            );
        }
    });
    let warns = warns_of(|| {
        let verdict = runtime.block_on(run(
            &guard,
            Some(&store),
            &door,
            on("198.51.100.60"),
            minute + 1,
        ));
        assert!(
            matches!(verdict, CredentialVerdict::Throttled { .. }),
            "the fourth failure for the account is throttled: {verdict:?}"
        );
    });
    let rows = throttle_rows_of("r6-lockout-ad");
    assert_eq!(
        rows.len(),
        1,
        "the account lockout's row is written though sixty anonymous rows spent the shared \
         budget: {rows:?}"
    );
    assert!(
        rows[0].2.starts_with("fp:"),
        "keyed by fingerprint: {rows:?}"
    );
    assert!(
        codes_of(&warns).iter().any(|c| c == "BUSBAR-4045"),
        "and its warn is logged: {warns:?}"
    );
}

// ---- FIX ROUND 6 C (features doctor): the node's audit sweep writes a login count with no
// governance ----
//
// Port of the round's `the_audit_upkeep_ticks_and_flushes_login_counts_without_governance`
// (`root/off_path/serve_ticks_tests.rs`) onto dev's one writer (2B-features 20:15 P2). Its
// "with no governance the node's audit upkeep tick is still started" assertion counts the tokio
// task of the round's own tick, which is not ported (rule 4); the property it guarded is held by
// dev's design: the node's guard is kept in the process refresher (`LoginGuard::kept`, called by
// `appbuild` for every node, governance or not), whose own threads sweep it. This test drives that
// writer through a refresher of its own; the count assertions are the round's, unchanged.

static SWEPT: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_swept(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&SWEPT).push((action.into(), resource.into()));
}

#[test]
fn the_audit_sweep_writes_login_counts_without_governance() {
    let guard = Arc::new(LoginGuard::with_sink(capture_swept));
    // A minute already over by the sweep's wall clock.
    let now = crate::store::now();
    let past = now - now % 60 - 120;
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:upkeep", past));
    assert!(!guard.admit_audit("auth.login_failed", "login:idp:declined:upkeep", past + 1));

    let refresher =
        crate::refresh::Refresher::start("test-login-sweep", 1).expect("a sweep thread starts");
    let kept = Arc::downgrade(&guard) as std::sync::Weak<dyn crate::refresh::Refreshable>;
    refresher.keep(kept, std::time::Instant::now());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while summaries_in(&SWEPT).is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "no tick wrote the suppressed login count within 10 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(summaries_in(&SWEPT), ["1"], "the count is written, once");
    drop(guard);
}

/// FIX ROUND 6 (a), the join of A with the credential ceilings: the node's credential begin
/// ceiling (4070, `limiter=credential_begin_ceiling`) and credential submission ceiling (4071,
/// `limiter=credential_submit_ceiling`) are node ceilings like the redirect ones: sixty anonymous
/// rows that spend the shared budget never hide their first refusal's row or its warn.
#[test]
fn a_credential_ceiling_refusal_is_audited_and_warned_though_the_shared_budget_is_spent() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.enabled = false;
    policy.source.submissions_per_minute = 2;
    let ceiling = policy.begin_ceiling_per_minute();
    let minute = T0 - T0 % 60;
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0e00_0000 + i).into()));
    let guard = LoginGuard::with_sink(capture_unhidden);
    guard.configure(policy);
    spend_the_shared_budget(&guard, minute, "r6-credential-ceiling");
    for i in 0..ceiling {
        assert_eq!(
            guard.credential_begin_throttled("r6-credential-begin", Some(source(i)), minute),
            None
        );
        assert!(guard
            .credential_submit_admitted("r6-credential-submit", source(i), minute)
            .is_ok());
    }
    let warns = warns_of(|| {
        for t in 1..3 {
            let past = source(ceiling + t);
            assert!(guard
                .credential_begin_throttled(
                    "r6-credential-begin",
                    Some(past),
                    minute + u64::from(t)
                )
                .is_some());
            assert!(guard
                .credential_submit_admitted("r6-credential-submit", past, minute + u64::from(t))
                .is_err());
        }
    });
    for method in ["r6-credential-begin", "r6-credential-submit"] {
        let rows = throttle_rows_of(method);
        assert_eq!(
            rows.len(),
            1,
            "{method}: the credential ceiling's first refusal of the minute is audited though \
             sixty anonymous rows spent the shared budget: {rows:?}"
        );
        assert_eq!(rows[0].2, "source:node", "{method}: under source `node`");
    }
    assert_eq!(
        codes_of(&warns),
        ["BUSBAR-4070", "BUSBAR-4071"],
        "each credential ceiling warns once, on its first refusal of the minute: {warns:?}"
    );
}

/// 2B-features 17:20 C5: a credential submission's `Debug` never prints a submitted value (the
/// password, the username) or the login's state; it names the method, the posted field names and
/// the source.
#[test]
fn a_credential_attempt_debug_prints_no_submitted_value_and_no_state() {
    let mut a = attempt("alice-in-debug", "203.0.113.9");
    a.state = "state-in-debug".into();
    let printed = format!("{a:?}");
    for secret in ["WRONG", "alice-in-debug", "state-in-debug"] {
        assert!(
            !printed.contains(secret),
            "Debug prints {secret:?}: {printed}"
        );
    }
    for shown in ["corp-ad", "username", "password", "203.0.113.9"] {
        assert!(printed.contains(shown), "Debug names {shown:?}: {printed}");
    }
}

/// 2B-features 19:10 C6: ONE RULE FOR THE THREE DOORS. A credential submission from a source busbar
/// cannot tell (behind an ingress with no `trusted_proxies`) is charged to the one shared bucket,
/// as an unknown source's begin and callback are, so one such client cannot spend the node's
/// submission ceiling.
#[test]
fn a_credential_submission_from_an_unknown_source_is_charged_to_the_shared_bucket() {
    let mut policy = LoginLimitsPolicy::default();
    policy.source.submissions_per_minute = 2;
    let guard = LoginGuard::with_sink(no_audit);
    guard.configure(policy);
    let unknown = ClientSource::Unknown(UnknownSource::UnconfiguredProxy);
    let admitted = (0..10)
        .filter(|_| {
            guard
                .credential_submit_admitted("r6-unknown", unknown, T0)
                .is_ok()
        })
        .count();
    assert_eq!(
        admitted, 2,
        "an unknown source's submissions share the one bucket's budget"
    );
}

/// 2B-features 19:02 R2: an account lockout's row is latched per account and spends no shared
/// count: thirty made-up usernames locked in a minute never hide a real account's lockout row.
#[test]
fn thirty_made_up_lockouts_a_minute_never_hide_a_real_accounts_lockout_row() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime");
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(capture_unhidden);
    let door = Fake::answering(reject());
    let minute = T0 - T0 % 60;
    let mut next_source = 0u32;
    let mut on = |user: &str| {
        next_source += 1;
        let mut a = attempt(user, "203.0.113.1");
        a.method = "r6-r2-lockouts".into();
        a.source = ClientSource::Known(std::net::IpAddr::V4((0x0f00_0000 + next_source).into()));
        a
    };
    let users: Vec<String> = (0..30)
        .map(|i| format!("made-up-{i}"))
        .chain(["the-real-one".to_owned()])
        .collect();
    runtime.block_on(async {
        for user in &users {
            for _ in 0..3 {
                assert_eq!(
                    run(&guard, Some(&store), &door, on(user), minute).await,
                    CredentialVerdict::Declined
                );
            }
            let verdict = run(&guard, Some(&store), &door, on(user), minute + 1).await;
            assert!(
                matches!(verdict, CredentialVerdict::Throttled { .. }),
                "{user}: the fourth failure is throttled: {verdict:?}"
            );
        }
    });
    let rows = throttle_rows_of("r6-r2-lockouts");
    assert_eq!(
        rows.len(),
        users.len(),
        "every lockout's row is written, the real account's after thirty made-up ones: {rows:?}"
    );
}

static FULL_GATE_SUCCESSES: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn capture_full_gate_success(action: &str, resource: &str, _: &'static str, _: &str) {
    lock(&FULL_GATE_SUCCESSES).push((action.into(), resource.into()));
}

/// 2A-sec 21:44 g2: A FULL GATE'S UNLATCHED SUBJECT ROWS ARE BOUNDED BY THE NODE CEILING. With the
/// login audit gate full of live latches, a success row (`AuditBudget::Subject`) is written
/// unlatched; it follows a credential submission the node's submission ceiling admitted, so in one
/// minute no more of them are written than the ceiling, whatever the number of accounts.
#[tokio::test]
async fn a_full_gates_unlatched_subject_rows_never_pass_the_credential_submission_ceiling() {
    let store = store().await;
    let mut policy = LoginLimitsPolicy::default();
    policy.source.enabled = false;
    policy.source.submissions_per_minute = 2;
    let ceiling = policy.begin_ceiling_per_minute();
    let guard = LoginGuard::with_sink(capture_full_gate_success);
    guard.configure(policy);
    let minute = T0 - T0 % 60;
    {
        let mut gates = guard.audit_gates();
        for i in 0..node::MAX_TRACKED {
            let _ = gates.login.admit(
                "auth.login_succeeded",
                &format!("p:{i:08x}"),
                900,
                node::AuditBudget::Subject,
                minute,
            );
        }
        assert_eq!(gates.login.latched, node::MAX_TRACKED, "the gate is full");
    }
    let door = Fake::answering(LoginJudged::Plugin(LoginOutcome::Identify(
        Principal::from_id("r6-g2"),
    )));
    let source = |i: u32| ClientSource::Known(std::net::IpAddr::V4((0x0f00_0000 + i).into()));
    let mut admitted = 0u32;
    for i in 0..(ceiling + 25) {
        let Ok(admission) = guard.credential_submit_admitted("r6-g2-full-gate", source(i), minute)
        else {
            continue;
        };
        admitted += 1;
        let mut a = attempt(&format!("r6-g2-user-{i}"), "203.0.113.200");
        a.method = "r6-g2-full-gate".into();
        a.source = source(i);
        let verdict = judge_admitted(
            Context {
                guard: &guard,
                store: Some(&store),
                keyer: Some(key::AccountKeyer::derive(&[7; 32])),
                door: &door,
                now: minute,
            },
            a,
            admission,
        )
        .await;
        assert!(
            matches!(verdict, CredentialVerdict::Identified(_)),
            "submission {i}: {verdict:?}"
        );
    }
    assert_eq!(
        admitted, ceiling,
        "the node ceiling admits {ceiling} a minute"
    );
    let rows = lock(&FULL_GATE_SUCCESSES)
        .iter()
        .filter(|(action, resource)| {
            action == "auth.login_succeeded" && resource == "r6-g2-full-gate"
        })
        .count();
    assert!(rows > 0, "a success on a full gate is written");
    assert!(
        rows <= ceiling as usize,
        "{rows} unlatched success rows in one minute, past the node's credential submission \
         ceiling of {ceiling}"
    );
    // The 25 submissions past the ceiling write its refusal row, a node-wide (`Exempt`) row that
    // always latches on a full gate (2B-features 19:02 R1, `AuditBudget::Exempt`): the one latch
    // the table may gain. The success rows add none.
    let gates = guard.audit_gates();
    assert_eq!(
        gates.login.latches["auth.login_succeeded"].len(),
        node::MAX_TRACKED,
        "the success rows were written unlatched: the table did not grow"
    );
    assert_eq!(
        gates.login.latched,
        node::MAX_TRACKED + 1,
        "beside the success latches, only the credential submission ceiling's exempt row latched"
    );
}

// ---- PD-ERR1: each login limiter emitter logs its documented code -------------------------------

/// A current-thread runtime to drive the async orchestrator inside [`warns_of`]'s scope.
fn err_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime")
}

/// The warns of `warns` carrying `code` (a registered diagnostic's banner).
fn warns_with(
    warns: &[std::collections::BTreeMap<String, String>],
    code: crate::diagnostics::Diagnostic,
) -> usize {
    let banner = code.banner().to_string();
    warns
        .iter()
        .filter(|w| w.get("diag") == Some(&banner))
        .count()
}

/// BUSBAR-4034: credential sign-in failures past the global alarm threshold trip the alarm, which
/// warns its code once per trip (and writes its node-wide `auth.login_alarm` row).
#[test]
fn err_busbar_4034_global_alarm_trip_logs_the_code() {
    static ALARM_ROWS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn capture_alarm(action: &str, _: &str, _: &'static str, _: &str) {
        lock(&ALARM_ROWS).push(action.to_string());
    }
    let runtime = err_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(capture_alarm);
    let mut policy = LoginLimitsPolicy::default();
    policy.global.failures_per_minute = 2;
    guard.configure(policy);
    let door = Fake::answering(reject());
    let warns = warns_of(|| {
        for i in 0..4 {
            let verdict = runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                attempt(&format!("err4034-{i}"), &format!("203.0.113.{}", 140 + i)),
                T0,
            ));
            assert_eq!(verdict, CredentialVerdict::Declined, "attempt {i}");
        }
    });
    assert_eq!(
        crate::diagnostics::LOGIN_GLOBAL_ALARM.banner().to_string(),
        "BUSBAR-4034"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_GLOBAL_ALARM),
        1,
        "the alarm warns BUSBAR-4034 once per trip: {warns:?}"
    );
    assert!(
        lock(&ALARM_ROWS).iter().any(|a| a == "auth.login_alarm"),
        "and writes its auth.login_alarm row"
    );
}

/// BUSBAR-4035: with no core store the limiter refuses the credential sign-in (Unavailable, the
/// plugin not called) and warns its code once; a repeat logs at debug only.
#[test]
fn err_busbar_4035_limiter_store_unavailable_logs_the_code() {
    let runtime = err_runtime();
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let warns = warns_of(|| {
        for i in 0..2 {
            let verdict = runtime.block_on(run(
                &guard,
                None,
                &door,
                attempt("err4035", &format!("203.0.113.{}", 150 + i)),
                T0,
            ));
            assert_eq!(
                verdict,
                CredentialVerdict::Unavailable {
                    retry_after_secs: None
                }
            );
        }
    });
    assert_eq!(door.calls(), 0, "the plugin is never called");
    assert_eq!(
        crate::diagnostics::LOGIN_LIMITER_STORE_UNAVAILABLE
            .banner()
            .to_string(),
        "BUSBAR-4035"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_LIMITER_STORE_UNAVAILABLE),
        1,
        "warned once on entering the failing state: {warns:?}"
    );
    let warn = warns
        .iter()
        .find(|w| w.get("diag").map(String::as_str) == Some("BUSBAR-4035"))
        .expect("the warn");
    assert_eq!(
        warn.get("during").map(String::as_str),
        Some("no core store"),
        "{warn:?}"
    );
}

/// BUSBAR-4036: an internal peer forwarding X-Forwarded-For with no trusted proxies is an unknown
/// client source; the guard warns the code once per node (later ones at debug).
#[test]
fn err_busbar_4036_unknown_client_source_logs_the_code() {
    let guard = LoginGuard::with_sink(no_audit);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
    let peer: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let warns = warns_of(|| {
        for _ in 0..3 {
            assert!(
                matches!(
                    guard.source_of(Some(peer), &headers),
                    ClientSource::Unknown(_)
                ),
                "an internal forwarding peer with no trusted proxies is unknown"
            );
        }
        assert!(
            matches!(
                guard.source_of(None, &axum::http::HeaderMap::new()),
                ClientSource::Unknown(_)
            ),
            "no peer at all is unknown too"
        );
    });
    assert_eq!(
        crate::diagnostics::LOGIN_CLIENT_ADDRESS_UNKNOWN
            .banner()
            .to_string(),
        "BUSBAR-4036"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_CLIENT_ADDRESS_UNKNOWN),
        1,
        "warned once per node, then at debug: {warns:?}"
    );
    let known = LoginGuard::with_sink(no_audit);
    let quiet = warns_of(|| {
        let public: std::net::IpAddr = "8.8.4.4".parse().unwrap();
        assert_eq!(
            known.source_of(Some(public), &axum::http::HeaderMap::new()),
            ClientSource::Known(public)
        );
    });
    assert_eq!(
        warns_with(&quiet, crate::diagnostics::LOGIN_CLIENT_ADDRESS_UNKNOWN),
        0,
        "a known source logs nothing: {quiet:?}"
    );
}

/// BUSBAR-4038: the presented-and-refused admin credential that spends a source's budget warns the
/// code once and writes `admin.auth_throttled`; the source is then throttled.
#[test]
fn err_busbar_4038_admin_source_spent_budget_logs_the_code() {
    static ADMIN_ROWS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    fn capture_admin(action: &str, resource: &str, _: &'static str, _: &str) {
        lock(&ADMIN_ROWS).push((action.to_string(), resource.to_string()));
    }
    let guard = LoginGuard::with_sink(capture_admin);
    let policy = LoginLimitsPolicy {
        admin: Limit {
            max: 3,
            window_secs: 300,
        },
        ..LoginLimitsPolicy::default()
    };
    guard.configure(policy);
    let source = ClientSource::Known("192.0.2.38".parse().unwrap());
    let warns = warns_of(|| {
        for t in 0..5 {
            guard.admin_refused(source, T0 + t);
        }
    });
    assert_eq!(
        crate::diagnostics::ADMIN_AUTH_THROTTLED_SOURCE
            .banner()
            .to_string(),
        "BUSBAR-4038"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::ADMIN_AUTH_THROTTLED_SOURCE),
        1,
        "the refusal that spends the budget warns, once: {warns:?}"
    );
    assert_eq!(
        lock(&ADMIN_ROWS)
            .iter()
            .filter(|(a, _)| a == "admin.auth_throttled")
            .count(),
        1,
        "and is audited once"
    );
    assert!(guard.admin_throttled(source, T0 + 5).is_some());
}

/// BUSBAR-4039: with no auth.signing_key to key the limiter, a credential sign-in is refused
/// (Unavailable, plugin not called) and the code is warned once.
#[test]
fn err_busbar_4039_limiter_without_signing_key_logs_the_code() {
    let runtime = err_runtime();
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let warns = warns_of(|| {
        for i in 0..2 {
            let verdict = runtime.block_on(judge(
                Context {
                    guard: &guard,
                    store: None,
                    keyer: None,
                    door: &door,
                    now: T0,
                },
                attempt("err4039", &format!("203.0.113.{}", 160 + i)),
            ));
            assert_eq!(
                verdict,
                CredentialVerdict::Unavailable {
                    retry_after_secs: None
                }
            );
        }
    });
    assert_eq!(door.calls(), 0);
    assert_eq!(
        crate::diagnostics::LOGIN_LIMITER_NO_KEY
            .banner()
            .to_string(),
        "BUSBAR-4039"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_LIMITER_NO_KEY),
        1,
        "warned once, then at debug: {warns:?}"
    );
}

/// BUSBAR-4040: five provider outages inside a minute open the method's breaker, which warns the
/// code; the next submission is answered 503 with Retry-After 30 without calling the plugin.
#[test]
fn err_busbar_4040_outage_breaker_opening_logs_the_code() {
    let runtime = err_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(LoginJudged::Plugin(LoginOutcome::Outage {
        retry_after_secs: None,
    }));
    let method_attempt = |user: String| {
        let mut a = attempt(&user, "203.0.113.170");
        a.method = "err4040-ad".into();
        a
    };
    let warns = warns_of(|| {
        for i in 0..5 {
            runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                method_attempt(format!("err4040-{i}")),
                T0,
            ));
        }
    });
    let held = runtime.block_on(run(
        &guard,
        Some(&store),
        &door,
        method_attempt("err4040-held".into()),
        T0 + 1,
    ));
    assert_eq!(
        held,
        CredentialVerdict::Unavailable {
            retry_after_secs: Some(30)
        }
    );
    assert_eq!(door.calls(), 5);
    assert_eq!(
        crate::diagnostics::LOGIN_PROVIDER_BREAKER_OPEN
            .banner()
            .to_string(),
        "BUSBAR-4040"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_PROVIDER_BREAKER_OPEN),
        1,
        "the breaker warns as it opens: {warns:?}"
    );
    let warn = warns
        .iter()
        .find(|w| w.get("diag").map(String::as_str) == Some("BUSBAR-4040"))
        .expect("the warn");
    assert_eq!(warn.get("method").map(String::as_str), Some("err4040-ad"));
}

/// BUSBAR-4041: an account throttled in more than SUSTAINED_WINDOWS consecutive failure windows
/// warns the code (a targeted account), once.
#[test]
fn err_busbar_4041_sustained_account_throttle_logs_the_code() {
    let runtime = err_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let window = LoginLimitsPolicy::default().account.window_secs;
    let start = T0 - T0 % window;
    let on = |i: u64| {
        let mut a = attempt("err4041-target", &format!("198.51.100.{}", 100 + i));
        a.method = "err4041-ad".into();
        a
    };
    // Fill the account's fleet-wide budget (its store slots outlive the test).
    for i in 0..3 {
        assert_eq!(
            runtime.block_on(run(&guard, Some(&store), &door, on(i), start)),
            CredentialVerdict::Declined
        );
    }
    let warns = warns_of(|| {
        for w in 0..=u64::from(node::SUSTAINED_WINDOWS) {
            let verdict = runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                on(10 + w),
                start + w * window,
            ));
            assert!(
                matches!(verdict, CredentialVerdict::Throttled { .. }),
                "window {w}: {verdict:?}"
            );
        }
    });
    assert_eq!(
        door.calls(),
        3,
        "the throttled submissions never reach the plugin"
    );
    assert_eq!(
        crate::diagnostics::LOGIN_ACCOUNT_THROTTLE_SUSTAINED
            .banner()
            .to_string(),
        "BUSBAR-4041"
    );
    assert_eq!(
        warns_with(&warns, crate::diagnostics::LOGIN_ACCOUNT_THROTTLE_SUSTAINED),
        1,
        "warned once, in the window past SUSTAINED_WINDOWS: {warns:?}"
    );
}

/// LIM-AUDIT_SWEEP: the refresher sweeps the login guard's audit gates every 60 seconds exactly.
#[test]
fn audit_sweep_reschedules_in_exactly_sixty_seconds() {
    use crate::refresh::Refreshable as _;
    assert_eq!(AUDIT_SWEEP, std::time::Duration::from_secs(60));
    let guard = LoginGuard::default();
    let now = std::time::Instant::now();
    let next = guard.refresh(now);
    assert_eq!(
        next.duration_since(now),
        std::time::Duration::from_secs(60),
        "the next sweep is due exactly 60 seconds on"
    );
}

// ---- the published diagnostics of the credential limiter: each under its own code -------------

/// The warns of `diag` in `warns`.
fn f3_warns_with(
    warns: &[std::collections::BTreeMap<String, String>],
    diag: &str,
) -> Vec<std::collections::BTreeMap<String, String>> {
    warns
        .iter()
        .filter(|w| w.get("diag").is_some_and(|d| d == diag))
        .cloned()
        .collect()
}

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime")
}

/// BUSBAR-4035: a limiter that cannot reach the core store refuses the sign-in without calling the
/// plugin and warns once; a second outage in the same stretch logs no warn.
#[test]
fn a_limiter_store_outage_warns_busbar_4035_and_refuses_signins() {
    let runtime = current_thread_runtime();
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let warns = warns_of(|| {
        let verdict = runtime.block_on(run(
            &guard,
            None,
            &door,
            attempt("alice", "203.0.113.1"),
            T0,
        ));
        assert!(
            matches!(verdict, CredentialVerdict::Unavailable { .. }),
            "{verdict:?}"
        );
    });
    assert_eq!(door.calls(), 0, "the plugin is not called");
    assert_eq!(
        f3_warns_with(&warns, "BUSBAR-4035").len(),
        1,
        "the first outage warns: {warns:?}"
    );
    let again = warns_of(|| {
        let verdict = runtime.block_on(run(
            &guard,
            None,
            &door,
            attempt("alice", "203.0.113.1"),
            T0 + 1,
        ));
        assert!(matches!(verdict, CredentialVerdict::Unavailable { .. }));
    });
    assert!(
        f3_warns_with(&again, "BUSBAR-4035").is_empty(),
        "a second outage inside the window logs no warn: {again:?}"
    );
}

/// BUSBAR-4036: a client address busbar cannot tell warns once, with its reason.
#[test]
fn an_unknown_client_address_warns_busbar_4036_once() {
    let guard = LoginGuard::with_sink(no_audit);
    let warns = warns_of(|| {
        let first = guard.source_of(None, &axum::http::HeaderMap::new());
        assert_eq!(first, ClientSource::Unknown(UnknownSource::NoPeer));
        let second = guard.source_of(None, &axum::http::HeaderMap::new());
        assert_eq!(second, ClientSource::Unknown(UnknownSource::NoPeer));
    });
    let said = f3_warns_with(&warns, "BUSBAR-4036");
    assert_eq!(said.len(), 1, "one warn, the repeat is debug: {warns:?}");
    assert_eq!(said[0].get("reason").map(String::as_str), Some("NoPeer"));
}

/// BUSBAR-4039: a credential sign-in with no limiter key is refused, warning first and quiet after.
#[test]
fn a_credential_signin_with_no_limiter_key_is_refused_with_busbar_4039() {
    let runtime = current_thread_runtime();
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let signin = |now: u64| {
        runtime.block_on(judge(
            Context {
                guard: &guard,
                store: None,
                keyer: None,
                door: &door,
                now,
            },
            attempt("alice", "203.0.113.1"),
        ))
    };
    let warns = warns_of(|| {
        assert!(matches!(signin(T0), CredentialVerdict::Unavailable { .. }));
    });
    let said = f3_warns_with(&warns, "BUSBAR-4039");
    assert_eq!(said.len(), 1, "{warns:?}");
    assert_eq!(said[0].get("method").map(String::as_str), Some("corp-ad"));
    let again = warns_of(|| {
        assert!(matches!(
            signin(T0 + 1),
            CredentialVerdict::Unavailable { .. }
        ));
    });
    assert!(
        f3_warns_with(&again, "BUSBAR-4039").is_empty(),
        "the repeat is debug, not warn: {again:?}"
    );
    assert_eq!(door.calls(), 0, "the plugin is never called");
}

/// BUSBAR-4040: the breaker opening on a method's fifth outage warns once, naming the method.
#[test]
fn the_login_provider_breaker_open_diagnostic_is_logged_with_busbar_4040() {
    let runtime = current_thread_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(LoginJudged::Plugin(LoginOutcome::Outage {
        retry_after_secs: None,
    }));
    let warns = warns_of(|| {
        for i in 0..6 {
            runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                attempt(&format!("u{i}"), "203.0.113.12"),
                T0,
            ));
        }
    });
    let said = f3_warns_with(&warns, "BUSBAR-4040");
    assert_eq!(said.len(), 1, "{warns:?}");
    assert_eq!(said[0].get("method").map(String::as_str), Some("corp-ad"));
    assert_eq!(door.calls(), 5, "the sixth is answered by the open breaker");
}

/// BUSBAR-4041: an account throttled in more than four consecutive windows warns once on the
/// fifth, with the method and the account's key.
#[test]
fn the_login_account_throttle_sustained_diagnostic_is_logged_with_busbar_4041() {
    let runtime = current_thread_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(no_audit);
    let door = Fake::answering(reject());
    let window = guard.policy().account_for("corp-ad").window_secs;
    let mut per_window = Vec::new();
    for k in 0..5u64 {
        let at = T0 + k * window;
        per_window.push(warns_of(|| {
            if k == 0 {
                for i in 0..3 {
                    runtime.block_on(run(
                        &guard,
                        Some(&store),
                        &door,
                        attempt("sustained-victim", &format!("203.0.113.{}", 100 + i)),
                        at,
                    ));
                }
            }
            let verdict = runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                attempt("sustained-victim", &format!("198.51.100.{}", 100 + k)),
                at,
            ));
            assert!(
                matches!(verdict, CredentialVerdict::Throttled { .. }),
                "window {k}: {verdict:?}"
            );
        }));
    }
    for (k, warns) in per_window.iter().enumerate().take(4) {
        assert!(
            f3_warns_with(warns, "BUSBAR-4041").is_empty(),
            "window {k} is not yet sustained: {warns:?}"
        );
    }
    let said = f3_warns_with(&per_window[4], "BUSBAR-4041");
    assert_eq!(said.len(), 1, "the fifth window warns: {:?}", per_window[4]);
    assert_eq!(said[0].get("method").map(String::as_str), Some("corp-ad"));
    assert!(
        said[0].get("key").is_some_and(|k| k.starts_with("fp:")),
        "{said:?}"
    );
}

/// BUSBAR-4034: failures past the global alarm rate warn once as the alarm trips, with the method
/// and the rate.
#[test]
fn a_burst_of_failures_past_the_global_threshold_warns_busbar_4034() {
    let runtime = current_thread_runtime();
    let store = runtime.block_on(store());
    let guard = LoginGuard::with_sink(no_audit);
    let mut policy = LoginLimitsPolicy::default();
    policy.global.failures_per_minute = 3;
    guard.configure(policy);
    let door = Fake::answering(reject());
    let warns = warns_of(|| {
        for i in 0..6 {
            runtime.block_on(run(
                &guard,
                Some(&store),
                &door,
                attempt(&format!("burst-{i}"), &format!("203.0.113.{}", 150 + i)),
                T0,
            ));
        }
    });
    let said = f3_warns_with(&warns, "BUSBAR-4034");
    assert_eq!(said.len(), 1, "once for the window: {warns:?}");
    assert_eq!(said[0].get("method").map(String::as_str), Some("corp-ad"));
    assert_eq!(
        said[0].get("failures_per_minute").map(String::as_str),
        Some("3")
    );
}

/// BUSBAR-4038: the admin refusal that spends a source's budget warns once, naming the source.
#[test]
fn the_admin_auth_throttled_source_diagnostic_is_logged_with_busbar_4038() {
    let guard = LoginGuard::with_sink(no_audit);
    let source = ClientSource::Known("203.0.113.8".parse().unwrap());
    let warns = warns_of(|| {
        for i in 0..50 {
            guard.admin_refused(source, T0 + i);
        }
    });
    let said = f3_warns_with(&warns, "BUSBAR-4038");
    assert_eq!(
        said.len(),
        1,
        "the refusal that spends the budget warns once: {warns:?}"
    );
    assert!(
        said[0]
            .get("source")
            .is_some_and(|s| s.contains("203.0.113")),
        "the warn names the source: {said:?}"
    );
}
