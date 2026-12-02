// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1, the reference arm (ruling option a): a secret reference the operator wrote in the
//! settings counts as naming a host. Core resolves it, through the same `RefSource` the bind resolves plugin
//! settings with, for the comparison only: its host and port are read from the resolved value (a URL, a DSN, a
//! `host:port` or a host), and the value is never kept, logged or put in any refusal text. A reference that does
//! not resolve refuses with the binder's unresolvable-reference refusal.
//!
//! The images are real linked auth images admitted through the loader's own `admit_linked`; the registry is the
//! production one and `check_endpoints_with_refs` its CHECK chain. The binder plays the kernel binder: at a
//! D_SECRET_PATH node the reference becomes `{"$secret": 1}` (and `secret(_, 1)` answers it); at a D_REF_PATH node
//! `resolve_refs` writes the value `RefSource` answers as a JSON string, or refuses as the kernel binder does.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::plugin_settings::Settings;
use busbar_contract::secret_ref::{SecretRef, SourceReference};
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_ports::binder::{
    BindError, ConfigBinder, DestDef, NetworkEndpoint, RefSource, TrustAnchor,
};

use crate::instance::{Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry};

/// The operator's reference, as the bag holds it before the binder runs.
const REFERENCE: &str = r#"{"env":"OPS_DB_URL"}"#;
/// The canary: the password inside the resolved URL.
const CANARY: &str = "CANARY-8d1f0c";
/// What the reference resolves to.
const VALUE: &str = "postgres://u:CANARY-8d1f0c@db.internal:5432/x";
const NAME: &str = "auth.reach";
const AT_SECRET: &str = "reach-secret-position";
const AT_REF: &str = "reach-ref-position";

const SCHEMA: &str =
    r#"{"type":"object","properties":{"url":{},"declare":{"type":"string"},"style":{}}}"#;

/// The endpoint a fixture's `check` declares for the `declare` word its config holds.
fn declared_for(config: &[u8]) -> Option<&'static str> {
    let text = core::str::from_utf8(config).ok()?;
    if text.contains(r#""declare":"named""#) {
        Some("db.internal:5432")
    } else if text.contains(r#""declare":"other""#) {
        Some("10.0.0.9:5432")
    } else {
        None
    }
}

macro_rules! reach_image {
    ($m:ident, $T:ident, $name:literal, $position:ident, $endpoint:literal) => {
        mod $m {
            use busbar_plugin_sdk::auth;
            use busbar_plugin_sdk::fail::Fail;
            use busbar_plugin_sdk::host::Host;
            use busbar_plugin_sdk::need::{egress, need_flag, ChainBytes};
            use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
            use busbar_plugin_sdk::Auth;

            pub struct $T;

            impl Open for $T {
                async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                    Ok($T)
                }
                fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                    if let Some(dest) = super::declared_for(config) {
                        ends.open(
                            dest,
                            need_flag::TLS_REQUIRED,
                            egress::OPERATOR_INFRASTRUCTURE,
                        );
                    }
                    Ok(())
                }
                fn describe(d: &mut Describe<'_>) {
                    d.methods(auth::M_OUTBOUND)
                        .schema(super::SCHEMA)
                        .$position("/url")
                        .endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, $endpoint);
                    d.item_text(auth::tag::D_OUTBOUND_STYLE, "reach-style");
                }
            }

            impl Auth for $T {}

            busbar_plugin_sdk::plugin!(Auth, $T, name: $name);
        }
    };
}

reach_image!(
    at_secret,
    AtSecret,
    "reach-secret-position",
    secret_path,
    "/url"
);
reach_image!(at_ref, AtRef, "reach-ref-position", ref_path, "/url");
// INTERFACE-MOVE row 17 / R1-CHECK-ENDPOINTS point 6: the reference sits at a secret position that is NOT a declared
// endpoint position.
reach_image!(off_path, OffPath, "reach-off-path", secret_path, "/other");

/// The binder as the kernel binder: `/url` at a secret position becomes `{"$secret": 1}`; at a reference
/// position `resolve_refs` asks `source` and writes its answer as a JSON string, or refuses with the kernel
/// binder's words.
struct Custody {
    frozen: Mutex<Vec<String>>,
}

fn reference() -> SecretRef {
    SecretRef::Source(SourceReference {
        module: "env".into(),
        settings: Settings::default(),
    })
}

impl ConfigBinder for Custody {
    fn freeze_network(
        &self,
        _instance: u64,
        endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        let mut frozen = self.frozen.lock().unwrap_or_else(PoisonError::into_inner);
        frozen.extend(endpoints.iter().map(|e| e.dest.to_string()));
        Ok(())
    }
    fn bind(
        &self,
        _instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        _trust_paths: &[&str],
        _dest_paths: &[&str],
        _ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        let text = String::from_utf8_lossy(config).into_owned();
        if secret_paths.contains(&"/url") {
            return Ok(SecureVec::from(
                text.replace(REFERENCE, r#"{"$secret":1}"#).into_bytes(),
            ));
        }
        Ok(SecureVec::from(text.into_bytes()))
    }
    fn resolve_refs<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        bound: SecureVec,
        source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        Box::pin(async move {
            let text = String::from_utf8_lossy(&bound).into_owned();
            if !text.contains(REFERENCE) {
                return Ok(bound);
            }
            let r = reference();
            let Some(value) = source.resolve(instance, slot, 0, &r).await else {
                return Err(BindError::BadReference {
                    pointer: "/url".into(),
                    text: "the secret reference at /url could not be resolved".into(),
                });
            };
            let value = String::from_utf8_lossy(value.as_slice()).into_owned();
            let resolved = text.replace(REFERENCE, &format!("\"{value}\""));
            Ok(SecureVec::from(resolved.into_bytes()))
        })
    }
    fn unbind(&self, _instance: u64) {}
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        self.bind(
            instance,
            config,
            secret_paths,
            trust_paths,
            dest_paths,
            ref_paths,
        )
    }
    fn unbind_refs(&self, _instance: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(bound))
    }
    fn secret(&self, _instance: u64, handle: u32) -> Option<SecretRef> {
        (handle == 1).then(reference)
    }
    fn trust(&self, _instance: u64, _handle: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, _instance: u64, _handle: u32) -> Option<Arc<DestDef>> {
        None
    }
}

/// Custody's resolve: the value, or a failed resolve. Counts its calls.
struct Source {
    value: Option<&'static str>,
    calls: AtomicUsize,
}

impl RefSource for Source {
    fn resolve<'a>(
        &'a self,
        _instance: u64,
        _slot: u32,
        _binding: u32,
        _reference: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let value = self.value.map(|v| SecureVec::from(v.as_bytes()));
        Box::pin(async move { value })
    }
}

fn registry(custody: &Arc<Custody>) -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    for plugin in [&at_secret::PLUGIN, &at_ref::PLUGIN, &off_path::PLUGIN] {
        let admitted =
            crate::test_host::admit_linked(plugin).expect("the linked auth image admits");
        images.admit(admitted).expect("the auth image is added");
    }
    Registry::new(
        images.finish(),
        Arc::clone(custody) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

fn spec<'a>(identity: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity,
        name: NAME,
        config_json: config,
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    }
}

struct Outcome {
    result: Result<Vec<String>, OpenError>,
    frozen: Vec<String>,
    resolves: usize,
    logs: Vec<String>,
}

/// One CHECK of `identity` over `{"url": <config url>, "declare": <declare>}`, with `value` as custody's answer,
/// every tracing event captured.
fn check(identity: &str, url: &str, declare: &str, value: Option<&'static str>) -> Outcome {
    let custody = Arc::new(Custody {
        frozen: Mutex::new(Vec::new()),
    });
    let registry = registry(&custody);
    let source = Arc::new(Source {
        value,
        calls: AtomicUsize::new(0),
    });
    let refs: Arc<dyn RefSource> = Arc::clone(&source) as Arc<dyn RefSource>;
    let config = format!(r#"{{"url":{url},"declare":"{declare}"}}"#).into_bytes();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let result = tracing::subscriber::with_default(Capture(Arc::clone(&logs)), || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        runtime
            .block_on(registry.check_endpoints_with_refs(&spec(identity, &config), &refs))
            .map(|declared| declared.iter().map(|e| e.dest.to_string()).collect())
    });
    let frozen = custody
        .frozen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let logs = logs.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Outcome {
        result,
        frozen,
        resolves: source.calls.load(Ordering::SeqCst),
        logs,
    }
}

/// Nothing of the resolved value is in `text`.
fn assert_no_value(text: &str, what: &str) {
    for part in [CANARY, VALUE, "postgres://", "db.internal", "u:"] {
        assert!(!text.contains(part), "{what} holds `{part}`: {text}");
    }
}

fn refusal(outcome: &Outcome) -> String {
    match &outcome.result {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(*code, R_CONFIG, "{text}");
            text.clone()
        }
        Err(other) => panic!("refused, but not as CONFIG: {other:?}"),
        Ok(declared) => panic!("admitted: {declared:?}"),
    }
}

#[test]
fn a_reference_at_a_secret_position_names_the_host_its_resolved_url_states() {
    let named = check(AT_SECRET, REFERENCE, "named", Some(VALUE));
    assert_eq!(
        named.result.as_ref().ok(),
        Some(&vec!["db.internal:5432".to_owned()]),
        "the resolved URL names db.internal:5432: {:?}",
        named.result.as_ref().err()
    );
    assert_eq!(named.frozen, ["db.internal:5432"]);
    assert_eq!(named.resolves, 1, "resolved once, for the comparison");
    for line in &named.logs {
        assert_no_value(line, "a log line");
    }

    let other = check(AT_SECRET, REFERENCE, "other", Some(VALUE));
    let text = refusal(&other);
    assert!(
        text.starts_with("BUSBAR-3164: auth.reach (module reach-secret-position) declares"),
        "the private-reach refusal: {text}"
    );
    assert!(!text.contains("10.0.0.9"), "{text}");
    assert_no_value(&text, "the refusal");
    for line in &other.logs {
        assert_no_value(line, "a log line");
    }
    assert!(other.frozen.is_empty(), "nothing frozen");
}

#[test]
fn a_reference_at_a_ref_position_names_the_host_its_resolved_url_states() {
    let named = check(AT_REF, REFERENCE, "named", Some(VALUE));
    assert_eq!(
        named.result.as_ref().ok(),
        Some(&vec!["db.internal:5432".to_owned()]),
        "the resolved URL names db.internal:5432: {:?}",
        named.result.as_ref().err()
    );
    assert_eq!(named.frozen, ["db.internal:5432"]);
    for line in &named.logs {
        assert_no_value(line, "a log line");
    }

    let other = check(AT_REF, REFERENCE, "other", Some(VALUE));
    let text = refusal(&other);
    assert!(
        text.starts_with("BUSBAR-3164: auth.reach (module reach-ref-position) declares"),
        "the private-reach refusal: {text}"
    );
    assert!(!text.contains("10.0.0.9"), "{text}");
    assert_no_value(&text, "the refusal");
    for line in &other.logs {
        assert_no_value(line, "a log line");
    }
}

#[test]
fn a_reference_that_does_not_resolve_refuses_as_unresolvable() {
    let want = "auth.reach: /url: the secret reference at /url could not be resolved";
    for identity in [AT_SECRET, AT_REF] {
        let failed = check(identity, REFERENCE, "named", None);
        let text = refusal(&failed);
        assert_eq!(text, want, "{identity}: the unresolvable-reference refusal");
        assert!(failed.frozen.is_empty(), "{identity}: nothing frozen");
    }
}

#[test]
fn a_plain_setting_that_names_the_host_resolves_nothing() {
    let plain = check(AT_SECRET, r#""db.internal:5432""#, "named", None);
    // `/url` is a secret position: a plain string there does not count, so this one is refused, and no
    // reference was there to resolve.
    refusal(&plain);
    assert_eq!(plain.resolves, 0);
    let plain = check(AT_REF, r#""db.internal:5432""#, "named", None);
    assert_eq!(
        plain.result.as_ref().ok(),
        Some(&vec!["db.internal:5432".to_owned()]),
        "{:?}",
        plain.result.as_ref().err()
    );
    assert_eq!(plain.resolves, 0, "nothing to resolve");
}

/// `--validate` (`Registry::check`, which never opens a secret source) over the bag
/// `{"url": <url>, "declare": <declare>}` of `identity`.
fn validate(identity: &str, url: &str, declare: &str) -> Result<(), OpenError> {
    let custody = Arc::new(Custody {
        frozen: Mutex::new(Vec::new()),
    });
    let registry = registry(&custody);
    let config = format!(r#"{{"url":{url},"declare":"{declare}"}}"#).into_bytes();
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(registry.check(&spec(identity, &config)))
}

/// The live open of `identity` over the same bag, custody answering `value`; the open's refusal text, or None
/// when it opened.
fn open(identity: &str, url: &str, declare: &str, value: Option<&'static str>) -> Option<String> {
    let custody = Arc::new(Custody {
        frozen: Mutex::new(Vec::new()),
    });
    let registry = registry(&custody);
    let refs: Arc<dyn RefSource> = Arc::new(Source {
        value,
        calls: AtomicUsize::new(0),
    });
    let config = format!(r#"{{"url":{url},"declare":"{declare}"}}"#).into_bytes();
    let needs = Arc::new(crate::chains::DeniedNeeds);
    let opened = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(registry.open_auth(&spec(identity, &config), &needs, &refs));
    match opened {
        Ok(_) => None,
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, R_CONFIG, "{text}");
            Some(text)
        }
        Err(other) => panic!("refused, but not as CONFIG: {other:?}"),
    }
}

#[test]
fn validate_defers_a_secret_reference_it_cannot_resolve_and_open_judges_it() {
    // --validate never resolves a secret: a host only a secret-position reference names is deferred, admit and
    // refuse cases alike.
    for declare in ["named", "other"] {
        validate(AT_SECRET, REFERENCE, declare)
            .unwrap_or_else(|e| panic!("{declare}: --validate defers the comparison: {e:?}"));
    }
    // The open judges it before any dial.
    assert_eq!(
        open(AT_SECRET, REFERENCE, "named", Some(VALUE)),
        None,
        "the resolved URL names db.internal:5432"
    );
    let text =
        open(AT_SECRET, REFERENCE, "other", Some(VALUE)).expect("10.0.0.9 is refused at open");
    assert!(
        text.starts_with("BUSBAR-3164: auth.reach (module reach-secret-position) declares"),
        "the private-reach refusal: {text}"
    );
    assert_no_value(&text, "the refusal");
    assert_eq!(
        open(AT_SECRET, REFERENCE, "named", None).as_deref(),
        Some("auth.reach: /url: the secret reference at /url could not be resolved"),
        "an open whose reference does not resolve refuses"
    );
}

#[test]
fn validate_still_refuses_a_plain_setting_that_does_not_name_the_host() {
    match validate(AT_REF, r#""db.internal:5432""#, "other") {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, R_CONFIG, "{text}");
            assert!(
                text.starts_with("BUSBAR-3164: auth.reach (module reach-ref-position) declares"),
                "{text}"
            );
        }
        other => panic!("a plain mismatch refuses at --validate: {other:?}"),
    }
    validate(AT_REF, r#""db.internal:5432""#, "named").expect("a plain match passes --validate");
}

struct Capture(Arc<Mutex<Vec<String>>>);

struct Fields<'a>(&'a mut Vec<String>);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push(format!("{}={value}", field.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Vec::new();
        event.record(&mut Fields(&mut fields));
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(fields.join(" "));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// R1-CHECK-ENDPOINTS points 1 and 5 on a resolved value: it names a host only as an absolute URL, a `host:port`
/// or an IP literal (a bare name, or `user@host` with no scheme, names nothing), and only in the canonical form
/// the freeze dials (ASCII letters, digits, `-` and `.`, any case): a percent-encoded host is never decoded, so
/// no unwiped decode of a resolved secret is made.
#[test]
fn a_resolved_value_names_a_host_only_as_a_canonical_url_or_host_port() {
    for value in [
        "db.internal",
        "ops@db.internal",
        "postgres://u:p@db%2Einternal:5432/x",
    ] {
        let outcome = check(AT_SECRET, REFERENCE, "named", Some(value));
        let text = refusal(&outcome);
        assert!(
            text.starts_with("BUSBAR-3164: auth.reach (module reach-secret-position) declares"),
            "{value}: {text}"
        );
        assert!(outcome.frozen.is_empty(), "{value}: nothing frozen");
    }
    let upper = check(
        AT_SECRET,
        REFERENCE,
        "named",
        Some("postgres://u:p@DB.Internal:5432/x"),
    );
    assert_eq!(
        upper.result.as_ref().ok(),
        Some(&vec!["db.internal:5432".to_owned()]),
        "{:?}",
        upper.result.as_ref().err()
    );
}

/// R1-CHECK-ENDPOINTS point 4: `--validate` never says Ok for what it did not judge. A private-reach endpoint
/// only an unresolvable secret reference may name is reported, per endpoint, as not judged and resolved at open
/// (no host), and the open still judges it. Points 1 and row 17: `--validate` notes, per instance, which setting
/// grants private reach to which host. (One test takes the process's notes, so no other test races it.)
#[test]
fn validate_notes_which_setting_grants_which_host_and_what_it_did_not_judge() {
    use super::operator_hosts::{take_reach_notes, Reach, ReachNote};
    let custody = Arc::new(Custody {
        frozen: Mutex::new(Vec::new()),
    });
    let registry = registry(&custody);
    let run = |name: &'static str, identity: &str, config: &[u8]| {
        let s = InstanceSpec {
            name,
            ..spec(identity, config)
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(registry.check(&s))
    };
    run(
        "auth.notes-deferred",
        AT_SECRET,
        br#"{"url":{"env":"OPS_DB_URL"},"declare":"named"}"#,
    )
    .expect("--validate defers the comparison");
    run(
        "auth.notes-plain",
        AT_REF,
        br#"{"url":"db.internal:5432","declare":"named"}"#,
    )
    .expect("a plain match passes --validate");
    let notes: Vec<ReachNote> = take_reach_notes()
        .into_iter()
        .filter(|n| n.instance.starts_with("auth.notes-"))
        .collect();
    assert_eq!(
        notes,
        [
            ReachNote {
                instance: "auth.notes-deferred".into(),
                module: AT_SECRET.into(),
                setting: "/url".into(),
                reach: Reach::NotJudged,
            },
            ReachNote {
                instance: "auth.notes-plain".into(),
                module: AT_REF.into(),
                setting: "/url".into(),
                reach: Reach::Host("db.internal:5432".into()),
            },
        ]
    );
}

/// INTERFACE-MOVE row 17 / R1-CHECK-ENDPOINTS point 6: a secret reference outside the declared `fetch`
/// positions is never resolved for the comparison and names nothing, so a plugin cannot make core resolve the
/// instance's other secrets by declaring an unnamed private endpoint.
#[test]
fn a_reference_outside_the_declared_endpoint_positions_is_not_resolved() {
    let outcome = check("reach-off-path", REFERENCE, "named", Some(VALUE));
    let text = refusal(&outcome);
    assert!(
        text.starts_with("BUSBAR-3164: auth.reach (module reach-off-path) declares"),
        "{text}"
    );
    assert_no_value(&text, "the refusal");
    assert_eq!(
        outcome.resolves, 0,
        "no reference outside a declared position is resolved"
    );
    assert!(outcome.frozen.is_empty());
}

/// The production registry of [`registry`] with an `env` secret image admitted under `signer`: the module the
/// fixture reference names.
fn registry_with_env(custody: &Arc<Custody>, signer: crate::admit::Signer) -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    for plugin in [&at_secret::PLUGIN, &at_ref::PLUGIN, &off_path::PLUGIN] {
        let admitted =
            crate::test_host::admit_linked(plugin).expect("the linked auth image admits");
        images.admit(admitted).expect("the auth image is added");
    }
    images
        .admit_described(
            "env",
            &[0; 64],
            &[],
            signer,
            crate::instance::Described {
                kind: crate::instance::KindCode::Secret,
                methods: 0,
                facts: 0,
                items: Vec::new(),
                schema: None,
                metrics: Vec::new(),
                endpoint_paths: Box::default(),
            },
        )
        .expect("the env secret image is added");
    Registry::new(
        images.finish(),
        Arc::clone(custody) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

/// R1-CHECK-ENDPOINTS point 3: only operator-written values count. A reference resolved through a dropped-in
/// secret image yields a value that plugin produced: it names nothing and is not even resolved for the
/// comparison (the thing checked must not write its own allow-list). A compiled-in source still counts.
#[test]
fn a_reference_through_a_dropped_in_secret_source_names_no_host() {
    let run = |signer: crate::admit::Signer| {
        let custody = Arc::new(Custody {
            frozen: Mutex::new(Vec::new()),
        });
        let registry = registry_with_env(&custody, signer);
        let source = Arc::new(Source {
            value: Some(VALUE),
            calls: AtomicUsize::new(0),
        });
        let refs: Arc<dyn RefSource> = Arc::clone(&source) as Arc<dyn RefSource>;
        let config = br#"{"url":{"env":"OPS_DB_URL"},"declare":"named"}"#;
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(registry.check_endpoints_with_refs(&spec(AT_SECRET, config), &refs));
        (result, source.calls.load(Ordering::SeqCst))
    };
    let dropped = crate::admit::Signer::Dropped {
        verdict: crate::sign::Verdict::Trusted {
            publisher: "acme".into(),
            first_party: false,
        },
        proof: busbar_artifact_metadata::rows::Verification::default(),
    };
    let (refused, resolves) = run(dropped);
    match refused {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, R_CONFIG, "{text}");
            assert!(
                text.starts_with("BUSBAR-3164: auth.reach (module reach-secret-position) declares"),
                "{text}"
            );
            assert_no_value(&text, "the refusal");
        }
        other => panic!("a dropped-in source's value names no host: {other:?}"),
    }
    assert_eq!(
        resolves, 0,
        "a dropped-in source is not resolved for the comparison"
    );
    let (linked, resolves) = run(crate::admit::Signer::Linked);
    assert!(linked.is_ok(), "a compiled-in source counts: {linked:?}");
    assert_eq!(resolves, 1);
}
