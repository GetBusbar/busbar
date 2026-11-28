// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Custody (IF §12.2): the per-instance cache, its refusals, templates, leases and the scrub registration that
//! goes with every miss. Every fixture answers at once, so each resolve is polled to completion in one go.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::R_DENIED;
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_plugin_sdk::host_side::scrub::{fail_text, needles};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::secret::SecretAnswer;
use futures::FutureExt;

use super::*;

/// The registry as custody sees it: bindings, scrub sets, secret instances, audit rows and a clock.
#[derive(Default)]
struct World {
    bindings: Mutex<Vec<(CustodyKey, SecretRef)>>,
    scrubs: Mutex<Vec<(u64, Arc<Scrub>)>>,
    sources: Mutex<Vec<(&'static str, SecretSource)>>,
    audits: Mutex<Vec<(u64, u32, CustodyEvent)>>,
    elapsed_s: AtomicU64,
}

struct Host {
    world: Arc<World>,
    base: Instant,
}

impl CustodyHost for Host {
    fn binding(&self, key: CustodyKey) -> Option<SecretRef> {
        let bindings = self.world.bindings.lock().expect("bindings");
        bindings
            .iter()
            .find(|(bound, _)| *bound == key)
            .map(|(_, reference)| reference.clone())
    }

    fn scrub(&self, who: &Caller<'_>) -> Option<Arc<Scrub>> {
        let scrubs = self.world.scrubs.lock().expect("scrubs");
        scrubs
            .iter()
            .find(|(instance, _)| *instance == who.instance)
            .map(|(_, scrub)| Arc::clone(scrub))
    }

    fn source(&self, module: &str) -> Option<SecretSource> {
        let sources = self.world.sources.lock().expect("sources");
        sources
            .iter()
            .find(|(name, _)| *name == module)
            .map(|(_, source)| source.clone())
    }

    fn audit(&self, who: &Caller<'_>, handle: u32, event: CustodyEvent) {
        self.world
            .audits
            .lock()
            .expect("audits")
            .push((who.instance, handle, event));
    }

    fn now(&self) -> Instant {
        self.base + Duration::from_secs(self.world.elapsed_s.load(Ordering::SeqCst))
    }
}

/// A secret source: answers the first value whose name appears in the reference it is handed.
struct Vault {
    values: Mutex<Vec<(&'static str, &'static str)>>,
    lease_s: Option<u64>,
    calls: AtomicUsize,
    mono_ns: AtomicU64,
    fail: Mutex<Option<PortError>>,
}

impl Vault {
    fn new(values: &[(&'static str, &'static str)], lease_s: Option<u64>) -> Arc<Self> {
        Arc::new(Vault {
            values: Mutex::new(values.to_vec()),
            lease_s,
            calls: AtomicUsize::new(0),
            mono_ns: AtomicU64::new(0),
            fail: Mutex::new(None),
        })
    }

    fn set(&self, name: &'static str, value: &'static str) {
        let mut values = self.values.lock().expect("values");
        values.retain(|(held, _)| *held != name);
        values.push((name, value));
    }

    fn mono_ns(&self) -> u64 {
        self.mono_ns.load(Ordering::SeqCst)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SecretPort for Vault {
    fn resolve<'a>(
        &'a self,
        cx: CallCx,
        reference: &'a [u8],
    ) -> BoxFut<'a, Result<SecretAnswer, PortError>> {
        self.mono_ns.store(cx.mono_ns, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = match self.fail.lock().expect("fail").take() {
            Some(error) => Err(error),
            None => {
                let text = core::str::from_utf8(reference).unwrap_or("");
                let values = self.values.lock().expect("values");
                match values.iter().find(|(name, _)| text.contains(name)) {
                    Some((_, value)) => Ok(SecretAnswer {
                        value: SecureVec::from(value.as_bytes()),
                        lease_s: self.lease_s,
                    }),
                    None => Err(PortError::Refused {
                        code: R_NOT_FOUND,
                        text: Box::from("no such name"),
                        error: None,
                    }),
                }
            }
        };
        Box::pin(core::future::ready(answer))
    }
}

struct Fixture {
    world: Arc<World>,
    custody: Custody<Host>,
}

impl Fixture {
    fn new() -> Self {
        let world = Arc::new(World::default());
        let custody = Custody::new(Host {
            world: Arc::clone(&world),
            base: Instant::now(),
        });
        Fixture { world, custody }
    }

    fn source(&self, module: &'static str, instance: u64, port: Arc<Vault>) {
        self.world
            .sources
            .lock()
            .expect("sources")
            .push((module, SecretSource { instance, port }));
    }

    fn instance(&self, instance: u64) -> Arc<Scrub> {
        let scrub = Arc::new(Scrub::new());
        self.world
            .scrubs
            .lock()
            .expect("scrubs")
            .push((instance, Arc::clone(&scrub)));
        scrub
    }

    fn bind(&self, instance: u64, handle: u32, reference: SecretRef) {
        self.world
            .bindings
            .lock()
            .expect("bindings")
            .push((CustodyKey { instance, handle }, reference));
    }

    fn resolve(&self, who: &Caller<'_>, handle: u32) -> Result<Arc<SecureVec>, CustodyDenied> {
        self.custody
            .resolve(who, handle)
            .now_or_never()
            .expect("every fixture answers at once")
    }

    fn audits(&self, event: CustodyEvent) -> usize {
        let audits = self.world.audits.lock().expect("audits");
        audits.iter().filter(|(_, _, seen)| *seen == event).count()
    }

    fn advance(&self, seconds: u64) {
        self.world.elapsed_s.fetch_add(seconds, Ordering::SeqCst);
    }
}

fn caller(instance: u64) -> Caller<'static> {
    Caller {
        plugin: "fixture",
        kind: KindCode::Plane,
        name: "fixture",
        instance,
        slot: 1,
        chain: 1,
        deadline: Instant::now() + Duration::from_secs(60),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

fn source(module: &str, name: &str) -> SecretRef {
    let json = format!(r#"{{"module":"{module}","settings":{{"name":"{name}"}}}}"#);
    busbar_contract::json::parse(json.as_bytes()).expect("a source reference")
}

fn template(text: &str) -> SecretRef {
    let json = format!(
        r#"{{"template":{{"text":"{text}","source":{{"module":"env","setting":"name"}}}}}}"#
    );
    busbar_contract::json::parse(json.as_bytes()).expect("a template reference")
}

fn masked(scrub: &Scrub, value: &str) -> bool {
    !scrub
        .text(&format!("token {value} rejected"))
        .contains(value)
}

fn value(resolved: &Arc<SecureVec>) -> &str {
    core::str::from_utf8(resolved.as_slice()).expect("utf-8")
}

#[test]
fn a_hit_serves_the_published_arc_and_registers_nothing_again() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "sk-live-0001-db")], None);
    fx.source("vault", 50, Arc::clone(&vault));
    let scrub = fx.instance(1);
    fx.bind(1, 3, source("vault", "db"));
    let who = caller(1);
    assert_eq!(fx.custody.generation(&who, 3), 0);
    let first = fx.resolve(&who, 3).expect("resolves");
    let again = fx.resolve(&who, 3).expect("hits");
    assert!(Arc::ptr_eq(&first, &again), "a hit is the published Arc");
    assert_eq!(value(&first), "sk-live-0001-db");
    assert_eq!(vault.calls(), 1);
    assert_eq!(fx.audits(CustodyEvent::Resolved), 1);
    assert_eq!(fx.custody.generation(&who, 3), 1);
    assert!(masked(&scrub, "sk-live-0001-db"));
}

#[test]
fn a_foreign_handle_is_refused_and_audited() {
    let fx = Fixture::new();
    fx.instance(1);
    assert_eq!(
        fx.resolve(&caller(1), 9).err(),
        Some(CustodyDenied::ForeignHandle)
    );
    assert_eq!(fx.audits(CustodyEvent::HandleForeign), 1);
}

#[test]
fn none_is_not_found_and_an_unknown_module_is_no_such_source() {
    let fx = Fixture::new();
    fx.instance(1);
    fx.bind(1, 1, SecretRef::None);
    fx.bind(1, 2, source("nowhere", "db"));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::NotFound)
    );
    assert_eq!(
        fx.resolve(&caller(1), 2).err(),
        Some(CustodyDenied::NoSuchSecretSource)
    );
}

#[test]
fn a_self_reference_and_a_full_stack_are_cycles() {
    let fx = Fixture::new();
    fx.source("own", 1, Vault::new(&[("db", "sk-live-0002-db")], None));
    fx.instance(1);
    fx.instance(2);
    fx.bind(1, 1, source("own", "db"));
    fx.bind(2, 1, source("own", "db"));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::Cycle),
        "A -> A"
    );
    let mut deep = caller(2);
    deep.stack = CallStack {
        ids: [11, 12, 13, 14],
        depth: 4,
    };
    assert_eq!(
        fx.resolve(&deep, 1).err(),
        Some(CustodyDenied::Cycle),
        "depth 4"
    );
    let mut through = caller(2);
    through.stack = CallStack {
        ids: [1, 0, 0, 0],
        depth: 1,
    };
    assert_eq!(
        fx.resolve(&through, 1).err(),
        Some(CustodyDenied::Cycle),
        "A -> B -> A"
    );
}

#[test]
fn refusals_reach_the_plugin_as_variants_with_no_text() {
    let fx = Fixture::new();
    let vault = Vault::new(&[], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "missing"));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::NotFound)
    );
    *vault.fail.lock().expect("fail") = Some(PortError::Refused {
        code: R_DENIED,
        text: Box::from("vault said no for vault-prod-7"),
        error: None,
    });
    assert_eq!(fx.resolve(&caller(1), 1).err(), Some(CustodyDenied::Denied));
    *vault.fail.lock().expect("fail") = Some(PortError::Failed {
        code: F_UNAVAILABLE,
        text: Box::from("vault-prod-7 down"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    });
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::Unavailable)
    );
}

#[test]
fn a_failure_is_never_cached() {
    let fx = Fixture::new();
    let vault = Vault::new(&[], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::NotFound)
    );
    vault.set("db", "sk-live-0003-db");
    assert_eq!(
        value(&fx.resolve(&caller(1), 1).expect("now it resolves")),
        "sk-live-0003-db"
    );
    assert_eq!(vault.calls(), 2);
}

#[test]
fn a_template_registers_its_rendered_value_and_every_fill_in_one_call() {
    let fx = Fixture::new();
    let env = Vault::new(&[("TOKEN", "abc-fill-9q7w"), ("SHORT", "ab")], None);
    fx.source("env", 60, env);
    let scrub = fx.instance(1);
    fx.bind(1, 1, template("Bearer ${TOKEN}"));
    fx.bind(1, 2, template("key ${SHORT}"));
    let rendered = fx.resolve(&caller(1), 1).expect("renders");
    assert_eq!(value(&rendered), "Bearer abc-fill-9q7w");
    assert!(masked(&scrub, "abc-fill-9q7w"), "a fill alone is masked");
    for form in needles(b"abc-fill-9q7w") {
        let form = core::str::from_utf8(&form).expect("ascii");
        assert!(masked(&scrub, form), "{form} survived");
    }
    let shown = fail_text(&scrub, "upstream said abc-fill-9q7w");
    assert!(!shown.contains("abc-fill-9q7w"), "{shown}");
    assert_eq!(fx.audits(CustodyEvent::TooShortToScrub), 0);
    fx.resolve(&caller(1), 2).expect("renders");
    assert_eq!(
        fx.audits(CustodyEvent::TooShortToScrub),
        1,
        "a 2-byte fill is audited"
    );
}

#[test]
fn a_lease_renewal_keeps_the_previous_generation_masked_and_drops_the_one_before() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "alpha-7Q2x-secret")], Some(60));
    fx.source("vault", 50, Arc::clone(&vault));
    let scrub = fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    let who = caller(1);
    fx.resolve(&who, 1).expect("v1");
    vault.set("db", "bravo-9K4m-secret");
    fx.advance(30);
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("v1 still leased")),
        "alpha-7Q2x-secret"
    );
    fx.advance(31);
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("v2")),
        "bravo-9K4m-secret"
    );
    assert_eq!(fx.custody.generation(&who, 1), 2);
    assert!(masked(&scrub, "alpha-7Q2x-secret") && masked(&scrub, "bravo-9K4m-secret"));
    vault.set("db", "charlie-3T8p-secret");
    fx.advance(61);
    fx.resolve(&who, 1).expect("v3");
    assert!(
        !masked(&scrub, "alpha-7Q2x-secret"),
        "two changes old is dropped"
    );
    assert!(masked(&scrub, "bravo-9K4m-secret") && masked(&scrub, "charlie-3T8p-secret"));
}

#[test]
fn each_instance_registers_its_own_first_resolve_even_on_a_source_level_hit() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "sk-live-0004-db")], Some(300));
    fx.source("vault", 50, Arc::clone(&vault));
    let first = fx.instance(1);
    let second = fx.instance(2);
    fx.bind(1, 1, source("vault", "db"));
    fx.bind(2, 4, source("vault", "db"));
    fx.resolve(&caller(1), 1).expect("instance 1");
    assert!(
        !masked(&second, "sk-live-0004-db"),
        "nothing shared before its own resolve"
    );
    fx.resolve(&caller(2), 4).expect("instance 2");
    assert_eq!(
        vault.calls(),
        1,
        "the leased value came from the source-level cache"
    );
    assert!(masked(&first, "sk-live-0004-db") && masked(&second, "sk-live-0004-db"));
    assert_eq!(fx.audits(CustodyEvent::Resolved), 2);
}

#[test]
fn a_dropped_instance_starts_again_empty() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "sk-live-0005-db")], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    fx.resolve(&caller(1), 1).expect("first");
    fx.custody.drop_instance(1);
    assert_eq!(fx.custody.generation(&caller(1), 1), 0);
    fx.resolve(&caller(1), 1).expect("again");
    assert_eq!(
        vault.calls(),
        2,
        "an unleased value is not cached at source level"
    );
}

#[test]
fn no_scrub_set_means_no_value() {
    let fx = Fixture::new();
    fx.source("vault", 50, Vault::new(&[("db", "sk-live-0006-db")], None));
    fx.bind(1, 1, source("vault", "db"));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::Unavailable)
    );
}

#[test]
fn resolve_ref_answers_kernel_callers_and_registers_in_no_instance() {
    let fx = Fixture::new();
    fx.source("vault", 50, Vault::new(&[("db", "sk-live-0007-db")], None));
    let scrub = fx.instance(1);
    let reference = source("vault", "db");
    let cx = CallCx {
        deadline: Instant::now() + Duration::from_secs(60),
        request_id: 0,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let value = fx
        .custody
        .resolve_ref(cx, &reference)
        .now_or_never()
        .expect("ready")
        .expect("resolves");
    assert_eq!(value.value.as_slice(), b"sk-live-0007-db");
    assert_eq!(value.until, None, "an unleased answer has no lease end");
    assert!(!masked(&scrub, "sk-live-0007-db"));
    assert_eq!(fx.audits(CustodyEvent::Resolved), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_misses_of_one_key_make_one_resolve() {
    struct Slow(AtomicUsize);
    impl SecretPort for Slow {
        fn resolve<'a>(
            &'a self,
            _cx: CallCx,
            _reference: &'a [u8],
        ) -> BoxFut<'a, Result<SecretAnswer, PortError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(SecretAnswer {
                    value: SecureVec::from(&b"sk-live-0008-db"[..]),
                    lease_s: None,
                })
            })
        }
    }
    let world = Arc::new(World::default());
    let slow = Arc::new(Slow(AtomicUsize::new(0)));
    world.sources.lock().expect("sources").push((
        "vault",
        SecretSource {
            instance: 50,
            port: Arc::clone(&slow) as Arc<dyn SecretPort>,
        },
    ));
    world
        .scrubs
        .lock()
        .expect("scrubs")
        .push((1, Arc::new(Scrub::new())));
    world.bindings.lock().expect("bindings").push((
        CustodyKey {
            instance: 1,
            handle: 1,
        },
        source("vault", "db"),
    ));
    let custody = Arc::new(Custody::new(Host {
        world: Arc::clone(&world),
        base: Instant::now(),
    }));
    let tasks: Vec<_> = (0..64)
        .map(|_| {
            let custody = Arc::clone(&custody);
            tokio::spawn(async move { custody.resolve(&caller(1), 1).await })
        })
        .collect();
    for task in tasks {
        task.await.expect("joins").expect("resolves");
    }
    assert_eq!(slow.0.load(Ordering::SeqCst), 1);
    let resolved = world
        .audits
        .lock()
        .expect("audits")
        .iter()
        .filter(|(_, _, event)| *event == CustodyEvent::Resolved)
        .count();
    assert_eq!(resolved, 1, "one registration for 64 misses");
}

fn digest(value: &str) -> [u8; 32] {
    busbar_contract::crypto::sha256_parts(&[value.as_bytes()])
}

fn kernel_cx() -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(60),
        request_id: 0,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// DES-454 T22: a leased handle is not a poll subscriber. What it publishes says it is leased, a minting leased
/// source read through `resolve_ref` is served from the source-level cache (no bypass) and writes nothing into
/// the instance, and the handle rotates only at its lease end, through the lease path.
#[test]
fn a_leased_handle_rotates_only_at_its_lease_end_and_a_kernel_read_writes_nothing() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "alpha-7Q2x-leased")], Some(60));
    fx.source("vault", 50, Arc::clone(&vault));
    let scrub = fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    let who = caller(1);
    assert_eq!(fx.custody.held(1, 1), None, "nothing published yet");
    fx.resolve(&who, 1).expect("A");
    let held = fx.custody.held(1, 1).expect("A is published");
    assert_eq!(held.digest, digest("alpha-7Q2x-leased"));
    assert!(held.until.is_some(), "a leased handle says so");

    vault.set("db", "bravo-9K4m-leased");
    let read = fx
        .custody
        .resolve_ref(kernel_cx(), &source("vault", "db"))
        .now_or_never()
        .expect("ready")
        .expect("resolves");
    assert_eq!(
        read.value.as_slice(),
        b"alpha-7Q2x-leased",
        "the lease is never bypassed"
    );
    assert_eq!(read.until, held.until);
    assert_eq!(vault.calls(), 1);
    assert_eq!(
        fx.custody.generation(&who, 1),
        1,
        "a kernel read writes nothing"
    );
    assert_eq!(fx.custody.held(1, 1), Some(held));
    assert!(!masked(&scrub, "bravo-9K4m-leased"));

    fx.advance(61);
    assert_eq!(value(&fx.resolve(&who, 1).expect("B")), "bravo-9K4m-leased");
    assert_eq!(fx.custody.generation(&who, 1), 2);
    let renewed = fx.custody.held(1, 1).expect("B is published");
    assert_eq!(renewed.digest, digest("bravo-9K4m-leased"));
    assert!(masked(&scrub, "alpha-7Q2x-leased") && masked(&scrub, "bravo-9K4m-leased"));
}

/// An unleased handle publishes no lease end: it is the kind a rotation poll compares (DES-454 §2.1).
#[test]
fn an_unleased_handle_publishes_its_digest_and_no_lease_end() {
    let fx = Fixture::new();
    fx.source("vault", 50, Vault::new(&[("db", "sk-live-0009-db")], None));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    fx.resolve(&caller(1), 1).expect("resolves");
    assert_eq!(
        fx.custody.held(1, 1),
        Some(HeldView {
            digest: digest("sk-live-0009-db"),
            until: None,
        })
    );
    fx.custody.drop_instance(1);
    assert_eq!(
        fx.custody.held(1, 1),
        None,
        "a dropped instance holds nothing"
    );
}

/// One BUSBAR coded line: its code, level and fields.
type DiagLine = (u16, tracing::Level, Vec<(&'static str, String)>);

/// What a rotation poll reported: BUSBAR coded lines (code, level, fields), uncoded recoveries and audit rows.
#[derive(Default)]
struct Rotations {
    diags: Mutex<Vec<DiagLine>>,
    infos: AtomicUsize,
    audits: Mutex<Vec<(String, String, &'static str)>>,
}

impl crate::refresh::Report for Rotations {
    fn diag(
        &self,
        diag: &'static crate::diagnostics::Diagnostic,
        level: tracing::Level,
        _message: &str,
        fields: &[(&'static str, String)],
    ) {
        self.diags
            .lock()
            .expect("diags")
            .push((diag.code, level, fields.to_vec()));
    }

    fn info(&self, _message: &str, _fields: &[(&'static str, String)]) {
        self.infos.fetch_add(1, Ordering::SeqCst);
    }

    fn audit(&self, action: &str, resource: &str, outcome: &'static str) {
        self.audits
            .lock()
            .expect("audits")
            .push((action.to_owned(), resource.to_owned(), outcome));
    }
}

impl Rotations {
    fn outcomes(&self) -> Vec<&'static str> {
        self.audits
            .lock()
            .expect("audits")
            .iter()
            .map(|(action, _, outcome)| {
                assert_eq!(action, ROTATE_ACTION);
                *outcome
            })
            .collect()
    }

    fn levels(&self) -> Vec<tracing::Level> {
        self.diags
            .lock()
            .expect("diags")
            .iter()
            .map(|(code, level, fields)| {
                assert_eq!(*code, 8028);
                assert!(fields
                    .iter()
                    .any(|(key, value)| *key == "cause" && value == "unresolvable"));
                *level
            })
            .collect()
    }
}

impl Fixture {
    fn poll(&self, report: &Rotations) {
        self.custody
            .rotate(ROTATION_POLL, report)
            .now_or_never()
            .expect("every fixture answers at once");
    }
}

/// #142 red: a `{file:}`-style (unleased) secret rotated at its source under a running instance. The next
/// request after one rotation poll takes the new value with no reload; the old value stays masked.
#[test]
fn an_unleased_secret_rotated_at_its_source_is_served_after_the_next_poll_with_no_reload() {
    let fx = Fixture::new();
    let file = Vault::new(&[("db", "alpha-7Q2x-file")], None);
    fx.source("file", 50, Arc::clone(&file));
    let scrub = fx.instance(1);
    fx.bind(1, 1, source("file", "db"));
    let who = caller(1);
    assert_eq!(value(&fx.resolve(&who, 1).expect("A")), "alpha-7Q2x-file");

    file.set("db", "bravo-9K4m-file");
    let report = Rotations::default();
    fx.advance(ROTATION_POLL.as_secs());
    fx.poll(&report);

    assert_eq!(
        value(&fx.resolve(&who, 1).expect("B")),
        "bravo-9K4m-file",
        "the next request takes the rotated value"
    );
    assert_eq!(fx.custody.generation(&who, 1), 2);
    assert_eq!(
        fx.custody.held(1, 1).map(|held| held.digest),
        Some(digest("bravo-9K4m-file"))
    );
    assert!(masked(&scrub, "bravo-9K4m-file"), "the new value is masked");
    assert!(
        masked(&scrub, "alpha-7Q2x-file"),
        "the value it replaced stays masked"
    );
    assert_eq!(report.outcomes(), vec![crate::audit_ring::OUTCOME_APPLIED]);
    assert!(report.levels().is_empty());
}

/// An unchanged source leaves the published value as it is: same Arc, same generation, nothing reported.
#[test]
fn an_unchanged_secret_is_left_as_published_and_reports_nothing() {
    let fx = Fixture::new();
    let file = Vault::new(&[("db", "sk-live-0010-db")], None);
    fx.source("file", 50, Arc::clone(&file));
    fx.instance(1);
    fx.bind(1, 1, source("file", "db"));
    let who = caller(1);
    let first = fx.resolve(&who, 1).expect("A");
    let report = Rotations::default();
    fx.poll(&report);
    fx.poll(&report);
    assert_eq!(file.calls(), 3, "each poll re-reads the unleased source");
    assert!(Arc::ptr_eq(&first, &fx.resolve(&who, 1).expect("A")));
    assert_eq!(fx.custody.generation(&who, 1), 1);
    assert!(report.outcomes().is_empty() && report.levels().is_empty());
}

/// A re-read that fails keeps the old value, reports BUSBAR-8028 (cause unresolvable) at most once a window per
/// instance and audits it degraded; the next good poll applies the change and audits it applied.
#[test]
fn a_failed_re_read_keeps_the_old_secret_and_reports_8028_degraded_once_a_window() {
    let fx = Fixture::new();
    let file = Vault::new(&[("db", "alpha-7Q2x-kept")], None);
    fx.source("file", 50, Arc::clone(&file));
    fx.instance(1);
    fx.bind(1, 1, source("file", "db"));
    let who = caller(1);
    fx.resolve(&who, 1).expect("A");
    let report = Rotations::default();
    let unavailable = || PortError::Failed {
        code: F_UNAVAILABLE,
        text: Box::from("the file is unreadable"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    };

    *file.fail.lock().expect("fail") = Some(unavailable());
    fx.poll(&report);
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("A kept")),
        "alpha-7Q2x-kept"
    );
    *file.fail.lock().expect("fail") = Some(unavailable());
    fx.advance(ROTATION_POLL.as_secs());
    fx.poll(&report);
    assert_eq!(
        report.levels(),
        vec![tracing::Level::WARN, tracing::Level::DEBUG],
        "once a window at WARN, the rest at debug"
    );
    assert_eq!(report.outcomes(), vec![crate::audit_ring::OUTCOME_DEGRADED]);
    assert_eq!(fx.custody.generation(&who, 1), 1, "nothing was published");

    file.set("db", "bravo-9K4m-kept");
    fx.advance(ROTATION_POLL.as_secs());
    fx.poll(&report);
    assert_eq!(value(&fx.resolve(&who, 1).expect("B")), "bravo-9K4m-kept");
    assert_eq!(
        report.outcomes(),
        vec![
            crate::audit_ring::OUTCOME_DEGRADED,
            crate::audit_ring::OUTCOME_APPLIED
        ]
    );
    assert_eq!(
        report.infos.load(Ordering::SeqCst),
        1,
        "the recovery is said"
    );
}

/// The revocation rule on the poll: a source that answers not-found keeps the value once (8028 unresolvable,
/// and the driver is asked for a confirming read), then, at least CONFIRM_AFTER later, the same answer drops it:
/// the next resolve reads the source and is refused NotFound, the dropped value stays masked, and 8027 says
/// revoked-at-source. A source that answers again before the confirming read clears the pending revocation.
#[test]
fn a_secret_its_source_answers_not_found_twice_a_second_apart_is_dropped() {
    let fx = Fixture::new();
    let file = Vault::new(&[("db", "alpha-7Q2x-gone")], None);
    fx.source("file", 50, Arc::clone(&file));
    let scrub = fx.instance(1);
    fx.bind(1, 1, source("file", "db"));
    let who = caller(1);
    fx.resolve(&who, 1).expect("A");
    let rotate = |report: &Rotations| {
        fx.custody
            .rotate(ROTATION_POLL, report)
            .now_or_never()
            .expect("every fixture answers at once")
    };

    // Gone, then back before the confirming read: nothing is dropped and the pending revocation clears.
    file.values.lock().expect("values").clear();
    let report = Rotations::default();
    assert!(
        rotate(&report),
        "a first not-found asks for a confirming read"
    );
    file.set("db", "alpha-7Q2x-gone");
    fx.advance(CONFIRM_AFTER.as_secs());
    assert!(!rotate(&report));
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("A kept")),
        "alpha-7Q2x-gone"
    );

    // Gone for good: kept at the first answer, dropped at the confirming one. A new report window, so the
    // first answer of this revocation is the instance's WARN line and audit row of the window.
    fx.advance(REPORT_WINDOW.as_secs());
    file.values.lock().expect("values").clear();
    let report = Rotations::default();
    assert!(rotate(&report));
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("A still held")),
        "alpha-7Q2x-gone"
    );
    fx.advance(CONFIRM_AFTER.as_secs());
    assert!(
        !rotate(&report),
        "a confirmed revocation asks for nothing more"
    );
    assert_eq!(fx.resolve(&who, 1).err(), Some(CustodyDenied::NotFound));
    assert_eq!(fx.custody.held(1, 1), None, "nothing is published");
    assert!(
        masked(&scrub, "alpha-7Q2x-gone"),
        "the dropped value stays masked"
    );
    let lines: Vec<(u16, String)> = report
        .diags
        .lock()
        .expect("diags")
        .iter()
        .map(|(code, _, fields)| {
            assert!(
                fields.iter().all(|(_, text)| !text.contains("alpha-7Q2x")),
                "no log field carries the value"
            );
            (
                *code,
                fields
                    .iter()
                    .find(|(key, _)| *key == "cause")
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default(),
            )
        })
        .collect();
    // RULE REVOKED-SECRET-8027: the first unconfirmed answer is 8028; the confirmed drop is 8027.
    assert_eq!(
        lines,
        [
            (8028, String::from("unresolvable")),
            (8027, String::from("revoked-at-source"))
        ]
    );
    // The first unconfirmed answer keeps its rotation row (degraded); the confirmed drop then writes one
    // security row naming the instance and the source module exactly, never a setting or the value.
    let audits = report.audits.lock().expect("audits").clone();
    assert_eq!(
        audits,
        [
            (
                String::from("plugin.credential.rotate"),
                String::from("plane:fixture"),
                crate::audit_ring::OUTCOME_DEGRADED
            ),
            (
                String::from("plugin.credential.revoke"),
                String::from("plane:fixture/secret:file"),
                crate::audit_ring::OUTCOME_REJECTED
            ),
        ],
        "rotate/degraded at the first answer, then revoke/rejected at the drop"
    );

    // A failure that is not a definitive answer never drops anything.
    file.set("db", "bravo-9K4m-back");
    fx.resolve(&who, 1).expect("B");
    let report = Rotations::default();
    for _ in 0..2 {
        *file.fail.lock().expect("fail") = Some(PortError::Failed {
            code: F_UNAVAILABLE,
            text: Box::from("the file is unreadable"),
            retry_after_s: None,
            backend_status: None,
            error: None,
        });
        assert!(!rotate(&report), "an outage asks for no confirming read");
        fx.advance(CONFIRM_AFTER.as_secs());
    }
    assert_eq!(
        value(&fx.resolve(&who, 1).expect("B kept")),
        "bravo-9K4m-back"
    );
}

/// RULE REVOKED-SECRET-8027, every drop accounted: access to a whole source removed revokes every handle of the
/// instance in the same poll. Each dropped value is one 8027 line (naming its handle) and one revoke/rejected
/// audit row; the first unconfirmed answer stays the instance's one 8028 line and rotate/degraded row.
#[test]
fn two_secrets_revoked_in_one_poll_write_two_audit_rows_and_two_8027_lines() {
    let fx = Fixture::new();
    let file = Vault::new(&[("db", "alpha-7Q2x-one"), ("api", "bravo-9K4m-two")], None);
    fx.source("file", 50, Arc::clone(&file));
    let scrub = fx.instance(1);
    fx.bind(1, 1, source("file", "db"));
    fx.bind(1, 2, source("file", "api"));
    let who = caller(1);
    assert_eq!(value(&fx.resolve(&who, 1).expect("one")), "alpha-7Q2x-one");
    assert_eq!(value(&fx.resolve(&who, 2).expect("two")), "bravo-9K4m-two");

    file.values.lock().expect("values").clear();
    let report = Rotations::default();
    assert!(fx
        .custody
        .rotate(ROTATION_POLL, &report)
        .now_or_never()
        .expect("ready"));
    fx.advance(CONFIRM_AFTER.as_secs());
    assert!(!fx
        .custody
        .rotate(ROTATION_POLL, &report)
        .now_or_never()
        .expect("ready"));

    for handle in [1, 2] {
        assert_eq!(
            fx.resolve(&who, handle).err(),
            Some(CustodyDenied::NotFound)
        );
        assert_eq!(fx.custody.held(1, handle), None, "nothing is published");
    }
    assert!(masked(&scrub, "alpha-7Q2x-one") && masked(&scrub, "bravo-9K4m-two"));

    let diags = report.diags.lock().expect("diags").clone();
    for (_, _, fields) in &diags {
        assert!(
            fields
                .iter()
                .all(|(_, text)| !text.contains("alpha-7Q2x") && !text.contains("bravo-9K4m")),
            "no log field carries a value"
        );
    }
    assert_eq!(
        diags.iter().filter(|(code, _, _)| *code == 8028).count(),
        1,
        "the first unconfirmed answer is the instance's one 8028 line"
    );
    let mut revoked: Vec<String> = diags
        .iter()
        .filter(|(code, _, _)| *code == 8027)
        .map(|(_, level, fields)| {
            assert_eq!(*level, tracing::Level::ERROR);
            assert!(fields
                .iter()
                .any(|(key, value)| *key == "cause" && value == "revoked-at-source"));
            fields
                .iter()
                .find(|(key, _)| *key == "handle")
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        })
        .collect();
    revoked.sort();
    assert_eq!(revoked, ["1", "2"], "one 8027 line per dropped handle");

    let audits = report.audits.lock().expect("audits").clone();
    let revoke = (
        String::from("plugin.credential.revoke"),
        String::from("plane:fixture/secret:file"),
        crate::audit_ring::OUTCOME_REJECTED,
    );
    assert_eq!(
        audits,
        [
            (
                String::from("plugin.credential.rotate"),
                String::from("plane:fixture"),
                crate::audit_ring::OUTCOME_DEGRADED
            ),
            revoke.clone(),
            revoke,
        ],
        "one rotate/degraded row at the first answer, then one revoke/rejected row per dropped value"
    );
}

/// A leased value renews at its lease end through the lease path: the poll never reads its source.
#[test]
fn a_leased_secret_is_not_polled() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "alpha-7Q2x-lease")], Some(3_600));
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    let who = caller(1);
    fx.resolve(&who, 1).expect("A");
    vault.set("db", "bravo-9K4m-lease");
    let report = Rotations::default();
    fx.poll(&report);
    assert_eq!(vault.calls(), 1);
    assert_eq!(value(&fx.resolve(&who, 1).expect("A")), "alpha-7Q2x-lease");
    assert!(report.outcomes().is_empty());
}

#[test]
fn caller_reading_is_the_one_clock_reading_a_custody_miss_hands_the_secret_plugin() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "sk-live-0042-db")], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 3, source("vault", "db"));
    let who = Caller {
        mono_ns: 424_242_424,
        ..caller(1)
    };
    fx.resolve(&who, 3).expect("resolves");
    assert_eq!(
        vault.mono_ns(),
        424_242_424,
        "the miss reuses the caller's reading, no second one"
    );
}

#[test]
fn caller_reading_absent_takes_one_fresh_nonzero_reading() {
    let fx = Fixture::new();
    let vault = Vault::new(&[("db", "sk-live-0043-db")], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 3, source("vault", "db"));
    let who = caller(1);
    assert_eq!(who.mono_ns, 0);
    fx.resolve(&who, 3).expect("resolves");
    assert_ne!(
        vault.mono_ns(),
        0,
        "core takes one reading; 0 is never a time"
    );
}

/// PLUGIN-FAULT-POLICY v3 N7, secret: while the secret instance is OPEN its port answers `Quarantined` before the
/// plugin runs. The resolution fails closed (Unavailable, no value, no text), and the failure is not cached: the
/// first resolve after the instance recovers asks it again.
#[test]
fn an_open_secret_instance_fails_the_resolution() {
    let fx = Fixture::new();
    let vault = Vault::new(&[], None);
    fx.source("vault", 50, Arc::clone(&vault));
    fx.instance(1);
    fx.bind(1, 1, source("vault", "db"));
    vault.set("db", "sk-live-0004-db");
    *vault.fail.lock().expect("fail") = Some(PortError::Call(
        busbar_plugin_sdk::fail::CallError::Quarantined,
    ));
    assert_eq!(
        fx.resolve(&caller(1), 1).err(),
        Some(CustodyDenied::Unavailable),
        "an open secret instance resolves nothing"
    );
    *vault.fail.lock().expect("fail") = None;
    assert_eq!(
        value(&fx.resolve(&caller(1), 1).expect("recovered: it resolves")),
        "sk-live-0004-db"
    );
}

/// SA-14: a source's free refusal text is not kept; only its class (the error kind) is.
#[test]
fn a_refusal_keeps_the_class_and_never_the_sources_text() {
    for error in [
        PortError::Refused {
            code: R_DENIED,
            text: Box::from("vault said no for hunter2-the-secret-value"),
            error: None,
        },
        PortError::Refused {
            code: R_NOT_FOUND,
            text: Box::from("no hunter2-the-secret-value"),
            error: None,
        },
        PortError::Failed {
            code: F_UNAVAILABLE,
            text: Box::from("hunter2-the-secret-value down"),
            retry_after_s: None,
            backend_status: None,
            error: None,
        },
    ] {
        let reason = denied(error)
            .reason
            .expect("a source answer keeps its class");
        assert!(!reason.text.contains("hunter2"), "{}", reason.text);
    }
}
