// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust store, driven from the `outbound.tls` YAML an operator writes.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_contract::crypto::testing::rcgen;
use busbar_kernel::config::tls::OutboundTlsCfg;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use super::{TrustRefusal, TrustStore};

/// 2030-01-01T00:00:00Z: the clock every validation below runs at.
fn at_2030() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_893_456_000)
}

struct Ca {
    cert: rcgen::Certificate,
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
}

impl Ca {
    fn pem(&self) -> String {
        self.cert.pem()
    }

    fn issue(&self, name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("params");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2040, 1, 1);
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let leaf = params.signed_by(&key, &issuer).expect("leaf");
        (
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).expect("key der"),
        )
    }
}

fn ca_with(
    name: &str,
    is_ca: bool,
    usages: Option<Vec<rcgen::KeyUsagePurpose>>,
    from: (i32, u8, u8),
    to: (i32, u8, u8),
) -> Ca {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = if is_ca {
        rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained)
    } else {
        rcgen::IsCa::ExplicitNoCa
    };
    if let Some(u) = usages {
        params.key_usages = u;
    }
    params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
    params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
    let cert = params.self_signed(&key).expect("self-signed");
    Ca { cert, params, key }
}

fn ca(name: &str) -> Ca {
    ca_with(name, true, None, (2020, 1, 1), (2040, 1, 1))
}

fn cfg(yaml: &str) -> OutboundTlsCfg {
    busbar_contract::yaml::from_str(yaml).expect("outbound.tls parses")
}

fn inline(pem: &str) -> String {
    format!("{pem:?}")
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn build(yaml: &str) -> Result<TrustStore, Vec<String>> {
    TrustStore::build(&cfg(yaml), at_2030(), &no_env)
}

/// Run a TLS handshake in memory: `client` dialling `name`, the server presenting `chain`.
fn handshake(
    client: Arc<rustls::ClientConfig>,
    name: &str,
    (chain, key): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
) -> Result<(), rustls::Error> {
    let server = std::sync::Arc::unwrap_or_clone(
        busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(chain, key)
        })
        .map_err(|e| match e {
            busbar_contract::crypto::tls::TlsError::Rustls(e) => e,
            other => panic!("{other}"),
        })?,
    );
    let mut c = rustls::ClientConnection::new(
        client,
        ServerName::try_from(name.to_owned()).expect("server name"),
    )?;
    let mut s = rustls::ServerConnection::new(Arc::new(server))?;
    for _ in 0..16 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).expect("write");
        }
        if !buf.is_empty() {
            s.read_tls(&mut buf.as_slice()).expect("read");
            s.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).expect("write");
        }
        if !buf.is_empty() {
            c.read_tls(&mut buf.as_slice()).expect("read");
            c.process_new_packets()?;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err(rustls::Error::General(
        "the handshake did not finish".into(),
    ))
}

fn refused_with(yaml: &str, code: &str) -> String {
    let errors = build(yaml).expect_err("the boot is refused");
    let joined = errors.join("\n");
    assert!(joined.contains(code), "expected {code}: {joined}");
    joined
}

// ---- operator-anchor validation (BUSBAR-3137) ---------------------------------------------

#[test]
fn a_valid_ca_is_accepted_with_its_fingerprint_and_scope() {
    let a = ca("Corp Root");
    let s = build(&format!("trust_anchors: [{}]\n", inline(&a.pem()))).expect("accepted");
    let anchors: Vec<_> = s.anchors().collect();
    assert_eq!(anchors.len(), 1);
    assert_eq!(anchors[0].scope, "global");
    assert_eq!(anchors[0].key, "outbound.tls.trust_anchors[0]");
    assert!(anchors[0].fingerprint().starts_with("sha256:"));
    assert_eq!(anchors[0].fingerprint().len(), "sha256:".len() + 64);
    assert!(
        anchors[0].subject.contains("Corp Root"),
        "{}",
        anchors[0].subject
    );
}

#[test]
fn a_leaf_certificate_is_not_a_trust_anchor() {
    let leaf = ca_with("server.internal", false, None, (2020, 1, 1), (2040, 1, 1));
    let why = refused_with(
        &format!("trust_anchors: [{}]\n", inline(&leaf.pem())),
        "BUSBAR-3137",
    );
    assert!(why.contains("not a CA certificate"), "{why}");
    assert!(why.contains("outbound.tls.trust_anchors[0]"), "{why}");
}

#[test]
fn a_ca_whose_key_usage_cannot_sign_certificates_is_refused() {
    let a = ca_with(
        "No Cert Sign",
        true,
        Some(vec![rcgen::KeyUsagePurpose::DigitalSignature]),
        (2020, 1, 1),
        (2040, 1, 1),
    );
    let why = refused_with(
        &format!(
            "destinations:\n  - match: db.internal\n    trust_anchors: [{}]\n",
            inline(&a.pem())
        ),
        "BUSBAR-3137",
    );
    assert!(why.contains("keyCertSign"), "{why}");
    assert!(why.contains("destinations[0].trust_anchors[0]"), "{why}");
    assert!(
        why.contains("db.internal"),
        "the scoped destination is named: {why}"
    );
}

#[test]
fn an_expired_or_not_yet_valid_ca_is_refused_at_boot() {
    let expired = ca_with("Old", true, None, (2000, 1, 1), (2010, 1, 1));
    let why = refused_with(
        &format!("trust_anchors: [{}]\n", inline(&expired.pem())),
        "BUSBAR-3137",
    );
    assert!(why.contains("expired"), "{why}");
    let future = ca_with("Future", true, None, (2035, 1, 1), (2045, 1, 1));
    let why = refused_with(
        &format!("trust_anchors: [{}]\n", inline(&future.pem())),
        "BUSBAR-3137",
    );
    assert!(why.contains("not valid yet"), "{why}");
}

#[test]
fn not_before_has_five_minutes_of_clock_skew_tolerance() {
    // The clock is at_2030(): a CA valid from exactly five minutes later is accepted, one valid
    // from five minutes and one second later is refused as not valid yet (BUSBAR-3137).
    let valid_from = |ahead_s: u64| {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Skewed");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.not_before = rcgen::date_time_ymd(2030, 1, 1) + Duration::from_secs(ahead_s);
        params.not_after = rcgen::date_time_ymd(2040, 1, 1);
        let cert = params.self_signed(&key).expect("self-signed");
        format!("trust_anchors: [{}]\n", inline(&cert.pem()))
    };
    assert!(
        build(&valid_from(300)).is_ok(),
        "notBefore 300 s ahead is tolerated"
    );
    let why = refused_with(&valid_from(301), "BUSBAR-3137");
    assert!(why.contains("not valid yet"), "{why}");
}

#[test]
fn a_pem_holding_a_private_key_or_nothing_is_refused() {
    let key = rcgen::KeyPair::generate().expect("key").serialize_pem();
    let why = refused_with(
        &format!("trust_anchors: [{}]\n", inline(&key)),
        "BUSBAR-3137",
    );
    assert!(why.contains("private key"), "{why}");
    let why = refused_with("trust_anchors: [\"not pem\"]\n", "BUSBAR-3137");
    assert!(why.contains("no certificate"), "{why}");
    assert!(!why.contains("BEGIN"), "never echoes PEM: {why}");
}

#[test]
fn file_and_env_sources_are_read_and_a_missing_one_is_refused() {
    let a = ca("From File");
    let dir = std::env::temp_dir().join(format!("busbar-trust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("ca.pem");
    std::fs::write(&path, a.pem()).expect("write");
    let pem = a.pem();
    let env = move |name: &str| (name == "CORP_CA").then(|| pem.clone());
    let s = TrustStore::build(
        &cfg(&format!(
            "trust_anchors: [{{ file: {} }}, {{ env: CORP_CA }}]\n",
            path.display()
        )),
        at_2030(),
        &env,
    )
    .expect("file and env anchors load");
    assert_eq!(s.anchors().count(), 2);
    let why = refused_with("trust_anchors: [{ env: UNSET_CA }]\n", "BUSBAR-3137");
    assert!(why.contains("UNSET_CA"), "{why}");
    let why = refused_with(
        "trust_anchors: [{ file: /nonexistent/ca.pem }]\n",
        "BUSBAR-3137",
    );
    assert!(why.contains("/nonexistent/ca.pem"), "{why}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- destination entries ------------------------------------------------------------------

#[test]
fn a_destination_entry_shape_is_validated() {
    refused_with("destinations: [{ match: 'not a host!' }]\n", "BUSBAR-3148");
    refused_with("destinations: [{ match: '*.internal' }]\n", "BUSBAR-3145");
    refused_with(
        "destinations: [{ match: db.internal, pin_spki_sha256: [nope] }]\n",
        "BUSBAR-3148",
    );
}

#[test]
fn the_default_store_leaves_every_dial_on_the_connectors_own_config() {
    let s = build("{}\n").expect("default");
    assert!(s.is_default());
    assert!(matches!(s.config_for("example.com:443"), Ok(None)));
}

#[test]
fn destination_anchors_replace_the_roots_for_the_matching_host_only() {
    let private = ca("Private CA");
    let other = ca("Other CA");
    let s = build(&format!(
        "destinations:\n  - match: dir.corp.internal\n    trust_anchors: [{}]\n",
        inline(&private.pem())
    ))
    .expect("store");
    let for_dir = s
        .config_for("dir.corp.internal:636")
        .expect("ok")
        .expect("own");
    handshake(
        for_dir.clone(),
        "dir.corp.internal",
        private.issue("dir.corp.internal"),
    )
    .expect("a server chaining to the listed CA verifies for the matching host");
    assert!(
        handshake(
            for_dir,
            "dir.corp.internal",
            other.issue("dir.corp.internal")
        )
        .is_err(),
        "a chain to any other CA fails: the entry's anchors are exclusive"
    );
    let elsewhere = s
        .config_for("api.example.com:443")
        .expect("ok")
        .expect("base");
    assert!(
        handshake(elsewhere, "vault.internal", private.issue("vault.internal")).is_err(),
        "the private CA verifies nothing for a host its entry does not match"
    );
}

#[test]
fn include_roots_opts_back_in_and_global_anchors_apply_everywhere_else() {
    let corp = ca("Corp Root");
    let private = ca("Private CA");
    let s = build(&format!(
        "trust_anchors: [{}]\ndestinations:\n  - match: '*.svc.corp.example'\n    trust_anchors: [{}]\n    include_roots: true\n  - match: db.corp.example\n    trust_anchors: [{}]\n",
        inline(&corp.pem()),
        inline(&private.pem()),
        inline(&private.pem()),
    ))
    .expect("store");
    let under = s
        .config_for("a.svc.corp.example")
        .expect("ok")
        .expect("own");
    handshake(
        under.clone(),
        "a.svc.corp.example",
        private.issue("a.svc.corp.example"),
    )
    .expect("own CA");
    handshake(
        under,
        "a.svc.corp.example",
        corp.issue("a.svc.corp.example"),
    )
    .expect("include_roots keeps the global anchors");
    let db = s.config_for("db.corp.example").expect("ok").expect("own");
    assert!(
        handshake(db, "db.corp.example", corp.issue("db.corp.example")).is_err(),
        "without include_roots the global anchor does not apply to a matched host"
    );
    let other = s.config_for("x.example.org").expect("ok").expect("base");
    handshake(other, "x.example.org", corp.issue("x.example.org"))
        .expect("global anchor everywhere else");
    assert!(
        s.config_for("svc.corp.example").expect("ok").is_some(),
        "the wildcard's apex is not matched (falls back to base)"
    );
    assert!(s.matched("svc.corp.example").is_empty());
}

#[test]
fn ip_entries_match_only_ip_literal_dials_and_names_never_select_by_offered_name() {
    let private = ca("Net CA");
    let s = build(&format!(
        "destinations:\n  - match: \x310.20.0.0/16\n    trust_anchors: [{}]\n",
        inline(&private.pem())
    ))
    .expect("store");
    assert_eq!(s.matched("\x310.20.1.2:5432"), ["\x310.20.0.0/16"]);
    assert_eq!(s.matched("[\x310.20.1.2]:5432"), ["\x310.20.0.0/16"]);
    assert!(
        s.matched("db.internal:5432").is_empty(),
        "a name dial never matches an IP entry"
    );
    assert!(s.matched("\x310.21.0.1").is_empty());
}

#[test]
fn roots_none_with_no_anchor_refuses_the_dial_and_a_pin_never_panics() {
    let s = build("roots: none\ndestinations:\n  - match: pinned.internal\n    pin_spki_sha256: sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
        .expect("store");
    let err = s
        .config_for("pinned.internal:443")
        .expect_err("no anchor applies");
    assert!(matches!(err, TrustRefusal::NoAnchors(_)), "{err:?}");
    assert!(err.to_string().contains("BUSBAR-3140"), "{err}");
    assert!(matches!(
        s.config_for("other.example:443"),
        Err(TrustRefusal::NoAnchors(_))
    ));
}

#[test]
fn a_pin_is_held_on_top_of_verification() {
    let private = ca("Pin CA");
    let (chain, key) = private.issue("pinned.internal");
    let spki = crate::tls::client::peer_key_pin(chain[0].as_ref()).expect("spki");
    let s = build(&format!(
        "destinations:\n  - match: pinned.internal\n    trust_anchors: [{}]\n    pin_spki_sha256: {spki}\n",
        inline(&private.pem())
    ))
    .expect("store");
    let c = s.config_for("pinned.internal").expect("ok").expect("own");
    handshake(c.clone(), "pinned.internal", (chain, key)).expect("the pinned key verifies");
    assert!(
        handshake(c, "pinned.internal", private.issue("pinned.internal")).is_err(),
        "another key under the same CA is refused by the pin"
    );
}

/// A self-signed server certificate for `name` (no CA issued it): what `verify: pin` exists for.
fn self_signed(name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("self-signed");
    (
        vec![cert.der().clone()],
        PrivateKeyDer::try_from(signing_key.serialize_der()).expect("key der"),
    )
}

#[test]
fn verify_pin_trusts_the_far_end_by_its_pinned_key_alone() {
    // A factory certificate whose name is not the one dialled: pin-only checks neither chain nor name.
    let (chain, key) = self_signed("factory-default.local");
    let pin = crate::tls::client::peer_key_pin(chain[0].as_ref()).expect("pin");
    // `roots: none` and no anchor: only the pin can admit the far end.
    let s = build(&format!(
        "roots: none\ndestinations:\n  - match: appliance.internal\n    verify: pin\n    pin_spki_sha256: {pin}\n"
    ))
    .expect("store");
    let c = s
        .config_for("appliance.internal:443")
        .expect("a pin-only destination needs no anchor")
        .expect("own config");
    handshake(
        c.clone(),
        "appliance.internal",
        (chain.clone(), key.clone_key()),
    )
    .expect("the pinned self-signed key verifies under a name it does not carry");
    handshake(c, "appliance.internal", self_signed("appliance.internal"))
        .expect_err("another key with the right name is refused");

    // Without `verify: pin` the same pin is layered over chain verification: a self-signed peer
    // no anchor covers is refused even though its key is pinned.
    let layered = build(&format!(
        "destinations:\n  - match: appliance.internal\n    pin_spki_sha256: {pin}\n"
    ))
    .expect("store");
    handshake(
        layered
            .config_for("appliance.internal")
            .expect("ok")
            .expect("own"),
        "appliance.internal",
        (chain, key),
    )
    .expect_err("a pin without `verify: pin` never replaces chain verification");
}

#[test]
fn a_client_identity_is_read_by_core_and_its_key_must_match() {
    let private = ca("Client CA");
    let (chain, key) = private.issue("busbar-client");
    let cert = pem_of("CERTIFICATE", chain[0].as_ref());
    let key_pem = pem_of("PRIVATE KEY", key.secret_der());
    let ok = build(&format!(
        "destinations:\n  - match: ccp.corp.example\n    trust_anchors: [{}]\n    client_identity: {{ cert: {}, key: {} }}\n",
        inline(&private.pem()),
        inline(&cert),
        inline(&key_pem)
    ))
    .expect("identity accepted");
    assert!(ok
        .config_for("ccp.corp.example")
        .expect("ok")
        .expect("own")
        .client_auth_cert_resolver
        .has_certs());
    let other_key = pem_of(
        "PRIVATE KEY",
        &rcgen::KeyPair::generate().expect("key").serialize_der(),
    );
    let why = refused_with(
        &format!(
            "destinations:\n  - match: ccp.corp.example\n    client_identity: {{ cert: {}, key: {} }}\n",
            inline(&cert),
            inline(&other_key)
        ),
        "BUSBAR-3148",
    );
    assert!(
        !why.contains("PRIVATE KEY"),
        "never echoes key material: {why}"
    );
}

fn pem_of(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

// ---- runtime: the hourly sweep ----------------------------------------------------------------

#[test]
fn an_anchor_that_expires_at_runtime_is_withdrawn_and_its_destination_refused() {
    let short = ca_with("Short", true, None, (2020, 1, 1), (2030, 1, 2));
    let s = build(&format!(
        "destinations:\n  - match: db.internal\n    trust_anchors: [{}]\n",
        inline(&short.pem())
    ))
    .expect("valid at boot");
    assert!(s.config_for("db.internal").expect("ok").is_some());
    assert!(s.sweep(at_2030()).is_empty(), "nothing has expired yet");
    let later = at_2030() + Duration::from_secs(2 * 24 * 3600);
    let withdrawn = s.sweep(later);
    assert_eq!(withdrawn.len(), 1);
    let err = s
        .config_for("db.internal")
        .expect_err("the entry has no anchor left");
    assert!(matches!(err, TrustRefusal::Withdrawn(_)), "{err:?}");
    assert!(err.to_string().contains("BUSBAR-5048"), "{err}");
    assert!(s.sweep(later).is_empty(), "withdrawn once");
}

#[test]
fn a_changed_anchor_file_is_noticed_once_per_change() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::{field, span, Event, Metadata, Subscriber};

    struct ChangeCount(Arc<AtomicUsize>);
    impl Subscriber for ChangeCount {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.is_event() && metadata.fields().field("diag").is_some()
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            struct CountDiagnostic<'a>(&'a AtomicUsize);
            impl field::Visit for CountDiagnostic<'_> {
                fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                    if field.name() == "diag" && format!("{value:?}") == "BUSBAR-5049" {
                        self.0.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            event.record(&mut CountDiagnostic(&self.0));
        }
    }

    let a = ca("Rotating");
    let b = ca("Rotated");
    let dir = std::env::temp_dir().join(format!("busbar-trust-rot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("ca.pem");
    std::fs::write(&path, a.pem()).expect("write");
    let s = build(&format!(
        "trust_anchors: [{{ file: {} }}]\n",
        path.display()
    ))
    .expect("store");
    let count = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::with_default(ChangeCount(Arc::clone(&count)), || {
        s.sweep(at_2030());
        assert_eq!(count.load(Ordering::Relaxed), 0, "before the file changes");
        std::fs::write(&path, b.pem()).expect("rotate");
        s.sweep(at_2030());
        assert_eq!(count.load(Ordering::Relaxed), 1, "after the file changes");
        s.sweep(at_2030());
        assert_eq!(
            count.load(Ordering::Relaxed),
            1,
            "no duplicate notification"
        );
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn roots_system_reads_ssl_cert_file_and_refuses_an_empty_bundle() {
    let a = ca("System CA");
    let expired = ca_with("Expired System", true, None, (2000, 1, 1), (2010, 1, 1));
    let dir = std::env::temp_dir().join(format!("busbar-trust-sys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let bundle = dir.join("bundle.pem");
    std::fs::write(&bundle, format!("{}{}", a.pem(), expired.pem())).expect("write");
    let shown = bundle.display().to_string();
    let env = move |name: &str| (name == "SSL_CERT_FILE").then(|| shown.clone());
    let s = TrustStore::build(&cfg("roots: system\n"), at_2030(), &env).expect("system roots");
    assert_eq!(
        s.base.anchors.len(),
        1,
        "the expired root is dropped, not fatal"
    );
    assert_eq!(s.base.dropped.len(), 1);
    let c = s.config_for("x.example").expect("ok").expect("system");
    handshake(c, "x.example", a.issue("x.example")).expect("a system root verifies");
    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "").expect("write");
    let shown = empty.display().to_string();
    let env = move |name: &str| (name == "SSL_CERT_FILE").then(|| shown.clone());
    let errors = TrustStore::build(&cfg("roots: system\n"), at_2030(), &env).expect_err("empty");
    assert!(errors.join("\n").contains("BUSBAR-3140"), "{errors:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn need_plan(trust: Option<&Ca>) -> crate::need::TlsPlan<'static> {
    crate::need::TlsPlan {
        sni: "separate-peer-name.internal",
        alpn: "",
        trust: trust.map(|ca| {
            Arc::new(busbar_kernel::plugin_config::TrustAnchor {
                der: vec![ca.cert.der().to_vec()],
                sha256: busbar_contract::crypto::sha256(ca.cert.der().as_ref()),
            })
        }),
        cert: None,
        waive: false,
    }
}

#[test]
fn native_need_tls_preserves_roots_none_and_logical_host_policy() {
    let private = ca("Native Need CA");
    let s = build(&format!(
        "roots: none\ndestinations:\n  - match: secret.internal\n    trust_anchors: [{}]\n",
        inline(&private.pem())
    ))
    .expect("store");
    let plan = need_plan(None);
    let offered = [b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = s
        .config_for_need("secret.internal", &plan, &offered)
        .expect("logical host policy");
    assert_eq!(config.alpn_protocols, offered);
    handshake(config, "secret.internal", private.issue("secret.internal")).expect("operator CA");
    assert!(matches!(
        s.config_for_need(plan.sni, &plan, &[]),
        Err(TrustRefusal::NoAnchors(_))
    ));
}

#[test]
fn native_need_instance_anchor_does_not_erase_operator_pin_or_withdrawal() {
    let operator = ca_with("Operator CA", true, None, (2020, 1, 1), (2030, 1, 2));
    let instance = ca("Instance CA");
    let (chain, key) = instance.issue("secret.internal");
    let pin = crate::tls::client::peer_key_pin(chain[0].as_ref()).expect("pin");
    let s = build(&format!(
        "roots: none\ndestinations:\n  - match: secret.internal\n    trust_anchors: [{}]\n    pin_spki_sha256: {pin}\n",
        inline(&operator.pem())
    )).expect("store");
    let plan = need_plan(Some(&instance));
    let c = s
        .config_for_need("secret.internal", &plan, &[])
        .expect("composed");
    handshake(c.clone(), "secret.internal", (chain, key)).expect("instance CA and operator pin");
    assert!(handshake(c, "secret.internal", instance.issue("secret.internal")).is_err());
    s.sweep(at_2030() + Duration::from_secs(2 * 24 * 3600));
    assert!(matches!(
        s.config_for_need("secret.internal", &plan, &[]),
        Err(TrustRefusal::Withdrawn(_))
    ));
}

#[test]
fn native_need_client_identity_conflicts_and_waivers_refuse() {
    let private = ca("Native identity CA");
    let (chain, key) = private.issue("client.internal");
    let cert = pem_of("CERTIFICATE", chain[0].as_ref());
    let key_pem = pem_of("PRIVATE KEY", key.secret_der());
    let s = build(&format!(
        "destinations:\n  - match: secret.internal\n    client_identity: {{ cert: {}, key: {} }}\n",
        inline(&cert),
        inline(&key_pem)
    ))
    .expect("store");
    let mut plan = need_plan(None);
    plan.cert = Some(Arc::new(busbar_contract::secure::SecureVec::from(
        format!("{cert}{key_pem}").into_bytes(),
    )));
    assert!(s
        .config_for_need("secret.internal", &plan, &[])
        .expect("same identity")
        .client_auth_cert_resolver
        .has_certs());
    let (other, key) = private.issue("different.internal");
    plan.cert = Some(Arc::new(busbar_contract::secure::SecureVec::from(
        format!(
            "{}{}",
            pem_of("CERTIFICATE", other[0].as_ref()),
            pem_of("PRIVATE KEY", key.secret_der())
        )
        .into_bytes(),
    )));
    assert!(s.config_for_need("secret.internal", &plan, &[]).is_err());
    plan.cert = None;
    plan.waive = true;
    assert!(s.config_for_need("secret.internal", &plan, &[]).is_err());
}

#[test]
fn native_need_waiver_preserves_operator_key_pin() {
    let private = ca("Waived peer CA");
    let (chain, key) = private.issue("other-name.internal");
    let pin = crate::tls::client::peer_key_pin(chain[0].as_ref()).expect("pin");
    let s = build(&format!(
        "destinations:\n  - match: secret.internal\n    pin_spki_sha256: {pin}\n"
    ))
    .expect("store");
    let mut plan = need_plan(None);
    plan.waive = true;
    let c = s
        .config_for_need("secret.internal", &plan, &[])
        .expect("waived");
    handshake(c.clone(), "secret.internal", (chain, key))
        .expect("explicit waiver permits peer name and CA");
    assert!(
        handshake(c, "secret.internal", private.issue("secret.internal")).is_err(),
        "waiver cannot erase configured pin"
    );
}

#[test]
fn native_cached_config_cannot_survive_operator_anchor_withdrawal() {
    let short = ca_with("Native expiring CA", true, None, (2020, 1, 1), (2030, 1, 2));
    let store = Arc::new(
        build(&format!(
            "roots: none\ndestinations:\n  - match: secret.internal\n    trust_anchors: [{}]\n",
            inline(&short.pem())
        ))
        .expect("store"),
    );
    let cache = crate::need::tlsconf::Configs::new(Arc::clone(&store));
    let plan = need_plan(None);
    let first = cache.get("secret.internal", &plan, &[]).expect("warm");
    assert!(Arc::ptr_eq(
        &first,
        &cache.get("secret.internal", &plan, &[]).expect("cached")
    ));
    store.sweep(at_2030() + Duration::from_secs(2 * 24 * 3600));
    assert_eq!(
        cache.get("secret.internal", &plan, &[]).err(),
        Some(busbar_plugin_sdk::host_side::needs::NeedErr::Tls)
    );
}

// ---- rule 37: a Need carrying its own CA is a pinned destination -----------------------------

/// Rule 37 (an auth plugin's issuer egress class): a Need that carries the instance's own CA (an auth plugin's issuer documents
/// when `ca_cert_pem` is set) names a pinned destination of the operator's own, trusted with that CA alone. The
/// policy roots beside it (the bundled public roots, the global `trust_anchors`, a matched entry's anchors even with
/// `include_roots`) verify nothing on that dial. The same store, dialled by a Need with no CA of its own, keeps the
/// policy roots and refuses the private CA. `Public` stands in for a public root: it is a global anchor, which the
/// store composes in the same step as the bundled roots.
#[test]
fn a_need_carrying_its_own_ca_trusts_that_ca_alone() {
    let public = ca("Stand-in Public Root");
    let operator = ca("Operator Destination CA");
    let issuer = ca("Issuer CA");
    let s = build(&format!(
        "trust_anchors: [{}]\ndestinations:\n  - match: idp.corp.example\n    trust_anchors: [{}]\n    include_roots: true\n",
        inline(&public.pem()),
        inline(&operator.pem()),
    ))
    .expect("store");
    let pinned = need_plan(Some(&issuer));
    for host in ["login.example.com", "idp.corp.example"] {
        let c = s
            .config_for_need(host, &pinned, &[])
            .expect("the Need's CA composes");
        handshake(c.clone(), host, issuer.issue(host))
            .expect("a server chaining to the Need's own CA verifies");
        assert!(
            handshake(c.clone(), host, public.issue(host)).is_err(),
            "{host}: a chain to a policy root is refused when the Need carries its own CA"
        );
        assert!(
            handshake(c, host, operator.issue(host)).is_err(),
            "{host}: a matched entry's anchors are not the Need's CA"
        );
    }
    let open = need_plan(None);
    let c = s
        .config_for_need("login.example.com", &open, &[])
        .expect("policy roots");
    handshake(
        c.clone(),
        "login.example.com",
        public.issue("login.example.com"),
    )
    .expect("without a CA of its own the Need keeps the policy roots");
    assert!(
        handshake(c, "login.example.com", issuer.issue("login.example.com")).is_err(),
        "without a CA of its own the private CA verifies nothing"
    );
}

/// SECRETS-AUDIT SA-2: the buffer a TLS source is read into (a client key's PEM among them) wipes
/// itself when it drops, whichever way the source is written. Linux only (A23).
#[test]
fn a_tls_source_read_leaves_no_copy_once_dropped() {
    use busbar_contract::canary_scan::WipeProof;
    use busbar_kernel::config::tls::TlsSource;

    fn read_and_drop(source: &TlsSource, env: crate::tls::store::EnvFn<'_>) {
        let read = crate::off_path::tls::read_source(source, env).expect("the source reads");
        drop(read);
    }

    let proof = WipeProof::text();
    let dir = std::env::temp_dir().join(format!("busbar-trust-wipe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("key.pem");
    {
        let text = proof.text_payload();
        std::fs::write(&path, text.as_str().as_bytes()).expect("write");
    }
    let file = TlsSource::File(path.display().to_string());
    read_and_drop(&file, &no_env);
    proof.assert_absent("a file source's read buffer");
    let _ = std::fs::remove_dir_all(&dir);

    let proof = WipeProof::text();
    {
        let text = proof.text_payload();
        let env = |_: &str| Some(text.as_str().to_owned());
        read_and_drop(&TlsSource::Env("CLIENT_KEY".into()), &env);
    }
    proof.assert_absent("an env source's read buffer");

    let proof = WipeProof::text();
    {
        let text = proof.text_payload();
        let inline = TlsSource::Inline(text.as_str().to_owned().into());
        read_and_drop(&inline, &no_env);
    }
    proof.assert_absent("an inline source and its read buffer");
}

/// SECRETS-AUDIT SA-2: the one copy of a client key the trust store holds, and the buffer every
/// source is read into, are types that wipe themselves when they drop; Debug shows no key.
#[test]
fn the_held_client_key_and_every_read_buffer_wipe_on_drop() {
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop + ?Sized>(_: &T) {}
    let private = ca("Client CA");
    let (chain, key) = private.issue("busbar-client");
    let cert = pem_of("CERTIFICATE", chain[0].as_ref());
    let key_pem = pem_of("PRIVATE KEY", key.secret_der());
    let store = build(&format!(
        "destinations:\n  - match: ccp.corp.example\n    trust_anchors: [{}]\n    client_identity: {{ cert: {}, key: {} }}\n",
        inline(&private.pem()),
        inline(&cert),
        inline(&key_pem)
    ))
    .expect("identity accepted");
    let (held_chain, held_key) = store.entries[0].identity.as_ref().expect("the identity");
    assert_eq!(held_chain, &chain);
    wipes_on_drop(&**held_key);
    assert_eq!(
        held_key.expose(&busbar_kernel::seal::lend()).secret_der(),
        key.secret_der()
    );
    assert!(format!("{held_key:?}").contains("[REDACTED]"));

    let source = busbar_kernel::config::tls::TlsSource::Inline(key_pem.clone().into());
    let (read, _) = crate::off_path::tls::read_source(&source, &no_env).expect("reads");
    wipes_on_drop(&read);
    if let busbar_kernel::config::tls::TlsSource::Inline(text) = &source {
        wipes_on_drop(text);
    }
}

/// SECRETS-AUDIT SA-2 (designer review 15:27, iii): a serialized configuration writes `<redacted>`
/// in place of an inline client key; written back as the key, that placeholder is refused with the
/// cause named (the key must be supplied again), not as a PEM that holds no key.
#[test]
fn a_key_written_back_as_the_redaction_placeholder_is_refused_naming_the_cause() {
    let private = ca("Client CA");
    let (chain, _key) = private.issue("busbar-client");
    let cert = pem_of("CERTIFICATE", chain[0].as_ref());
    let why = refused_with(
        &format!(
            "destinations:\n  - match: ccp.corp.example\n    trust_anchors: [{}]\n    client_identity: {{ cert: {}, key: \"<redacted>\" }}\n",
            inline(&private.pem()),
            inline(&cert)
        ),
        "BUSBAR-3148",
    );
    assert!(
        why.contains("client_identity") && why.contains("must be supplied again"),
        "the refusal names the redacted key: {why}"
    );
}

// ---- the published expiry, repeat, skew and name bounds, at their boundaries -------------------

/// How many events carrying `diag = <code>` `run` emitted on this thread.
fn diag_count(code: &'static str, run: impl FnOnce(&dyn Fn() -> usize)) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::{field, span, Event, Metadata, Subscriber};

    struct Count(&'static str, Arc<AtomicUsize>);
    impl Subscriber for Count {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.is_event() && metadata.fields().field("diag").is_some()
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            struct Visit<'a>(&'static str, &'a AtomicUsize);
            impl field::Visit for Visit<'_> {
                fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                    if field.name() == "diag" && format!("{value:?}") == self.0 {
                        self.1.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            event.record(&mut Visit(self.0, &self.1));
        }
    }

    let count = Arc::new(AtomicUsize::new(0));
    let read = Arc::clone(&count);
    tracing::subscriber::with_default(Count(code, count), || {
        run(&|| read.load(Ordering::Relaxed));
    });
}

/// A store holding one global anchor valid until 2030-01-31T00:00:00Z: exactly 30 days (2 592 000 s)
/// after [`at_2030`].
fn expiring_on_jan_31() -> TrustStore {
    let a = ca_with("Expiring", true, None, (2020, 1, 1), (2030, 1, 31));
    let s = build(&format!("trust_anchors: [{}]\n", inline(&a.pem()))).expect("valid at boot");
    assert_eq!(
        s.anchors().next().expect("the anchor").not_after,
        1_893_456_000 + 2_592_000
    );
    s
}

/// The published expiry warning window is 30 days (2 592 000 s): one second before the anchor is
/// within 30 days of `notAfter` no BUSBAR-3139 is written; at exactly 30 days it is.
#[test]
fn expiry_warning_fires_at_its_published_value() {
    let s = expiring_on_jan_31();
    diag_count("BUSBAR-3139", |count| {
        s.sweep(at_2030() - Duration::from_secs(1));
        assert_eq!(count(), 0, "30 days and one second before notAfter");
        s.sweep(at_2030());
        assert_eq!(count(), 1, "exactly 30 days (2 592 000 s) before notAfter");
    });
}

/// The published repeat of the expiry warning is one day (86 400 s): after the warning, a sweep one
/// second short of a day writes none, the sweep at exactly one day writes it again.
#[test]
fn expiry_warning_repeat_fires_at_its_published_value() {
    let s = expiring_on_jan_31();
    diag_count("BUSBAR-3139", |count| {
        s.sweep(at_2030());
        assert_eq!(count(), 1, "the first warning");
        s.sweep(at_2030() + Duration::from_secs(86_399));
        assert_eq!(count(), 1, "one second short of a day: not repeated");
        s.sweep(at_2030() + Duration::from_secs(86_400));
        assert_eq!(count(), 2, "exactly one day later: repeated");
    });
}

/// The published `notBefore` skew tolerance is five minutes (300 s): an anchor valid from
/// 2030-01-01T00:00:00Z is accepted by a clock 300 s early and refused (BUSBAR-3137, not valid yet)
/// by a clock 301 s early.
#[test]
fn not_before_tolerance_is_exactly_its_published_value() {
    let a = ca_with("Skewed", true, None, (2030, 1, 1), (2040, 1, 1));
    let yaml = format!("trust_anchors: [{}]\n", inline(&a.pem()));
    let at = |early: u64| {
        TrustStore::build(&cfg(&yaml), at_2030() - Duration::from_secs(early), &no_env)
    };
    assert!(
        at(300).is_ok(),
        "a clock 300 s early is inside the tolerance"
    );
    let why = at(301)
        .expect_err("a clock 301 s early is past it")
        .join("\n");
    assert!(why.contains("BUSBAR-3137"), "{why}");
    assert!(why.contains("not valid yet"), "{why}");
}

/// The published host-name bound is 253 bytes: a `*.corp.example` entry with a client identity
/// applies to a 253-byte name under it, and a 254-byte name under it names no entry.
#[test]
fn name_max_admits_253_bytes_and_refuses_254() {
    let private = ca("Client CA");
    let (chain, key) = private.issue("busbar-client");
    let s = build(&format!(
        "destinations:\n  - match: \"*.corp.example\"\n    trust_anchors: [{}]\n    client_identity: {{ cert: {}, key: {} }}\n",
        inline(&private.pem()),
        inline(&pem_of("CERTIFICATE", chain[0].as_ref())),
        inline(&pem_of("PRIVATE KEY", key.secret_der()))
    ))
    .expect("identity accepted");
    let label = "d".repeat(63);
    let name = |last: usize| format!("{label}.{label}.{label}.{}.corp.example", "d".repeat(last));
    assert_eq!(name(48).len(), 253);
    assert_eq!(name(49).len(), 254);
    assert!(s.has_client_identity("x.corp.example"), "the entry applies");
    assert!(
        s.has_client_identity(&name(48)),
        "a 253-byte name is matched"
    );
    assert!(
        !s.has_client_identity(&name(49)),
        "a 254-byte name names no entry"
    );
}
