// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[tokio::test]
async fn without_a_judge_every_destination_is_internal_and_the_condition_is_the_registered_diagnostic(
) {
    let judge = PlaneJudge::unavailable();
    let verdict = judge
        .judge(
            "example.com",
            0,
            0,
            Instant::now() + std::time::Duration::from_secs(1),
        )
        .await;
    assert_eq!(verdict, DEST_INTERNAL);
    assert_eq!(
        crate::diagnostics::PLANE_JUDGE_UNAVAILABLE.slug,
        "plane-judge-unavailable",
        "the row a plane's JUDGE logs is the catalogue's, not free text"
    );
}

/// Every WARN line's `diag` field, in order.
#[derive(Clone, Default)]
struct DiagWarns(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DiagWarns {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        struct Diag(Option<String>);
        impl tracing::field::Visit for Diag {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "diag" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut diag = Diag(None);
        event.record(&mut diag);
        if let Some(diag) = diag.0 {
            self.0.lock().unwrap().push(diag);
        }
    }
}

/// BUSBAR-7108: a deployment with no destination judge says so once, as the registered warning.
/// The latch is per process, so this runs where it is the first judge call (one process per test
/// under nextest).
#[tokio::test]
async fn a_missing_destination_judge_logs_busbar_7108_as_a_warning() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let warns = DiagWarns::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(warns.clone()));
    let verdict = PlaneJudge::unavailable()
        .judge(
            "example.com",
            0,
            0,
            Instant::now() + std::time::Duration::from_secs(1),
        )
        .await;
    assert_eq!(verdict, DEST_INTERNAL);
    assert_eq!(
        *warns.0.lock().unwrap(),
        vec!["BUSBAR-7108".to_string()],
        "the missing judge is logged once, under its registered code"
    );
}

/// A destination judge that answers as the deployment's guard does for a private literal: class 2 admits
/// it (that class refuses no private address), every other class answers internal. Counts the names it
/// is asked to resolve.
#[derive(Default)]
struct Guarded {
    resolved: std::sync::atomic::AtomicUsize,
}

impl DestJudge for Guarded {
    fn judge_name(&self, dest: &str, class: u32, _refuse_private: bool) -> Result<(), u64> {
        if dest.contains("10.0.0.5") && class != 2 {
            Err(u64::from(DEST_INTERNAL))
        } else {
            Ok(())
        }
    }

    fn judge(
        &self,
        dest: &str,
        class: u32,
        refuse_private: bool,
        _done: Box<dyn FnOnce(Admitted) + Send>,
    ) -> Option<Admitted> {
        self.resolved.fetch_add(1, Ordering::Relaxed);
        Some(
            self.judge_name(dest, class, refuse_private)
                .map(|()| {
                    let at: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
                    (at, vec![at.ip()])
                })
                .map_err(|verdict| crate::host_services::Refused {
                    verdict,
                    detail: None,
                }),
        )
    }

    fn judge_answer(
        &self,
        _: &str,
        _: &[std::net::IpAddr],
        _: u32,
    ) -> Result<(), crate::host_services::DestRefusal> {
        Ok(())
    }
}

/// A monotonic reading the rate tests judge at: every lookup of a test is in the same instant unless it says.
const T0: u64 = 1_000_000_000_000;

fn soon() -> Instant {
    Instant::now() + std::time::Duration::from_secs(5)
}

/// CONTROL: in a class that refuses private addresses, a plane JUDGE of a private literal answers
/// internal, as it always has.
#[tokio::test]
async fn a_private_literal_judged_in_class_one_answers_internal() {
    let judge = PlaneJudge::new(Arc::new(Guarded::default()));
    assert_eq!(
        judge.judge("http://10.0.0.5/", 1, 0, soon()).await,
        DEST_INTERNAL
    );
    assert_eq!(
        judge
            .judge("http://10.0.0.5/", 1, JUDGE_RESOLVE, soon())
            .await,
        DEST_INTERNAL
    );
}

/// THE DNS SIDE CHANNEL: a plane may make core resolve at most 64 names a second per plane instance, in
/// bursts of 128. One past the burst is refused (answered `DEST_UNRESOLVABLE`, never asked of the
/// resolver) and counted; another instance has its own allowance, and a judgement the name alone decides
/// (no `JUDGE_RESOLVE`) costs none.
#[tokio::test]
async fn a_plane_instance_past_its_lookup_rate_is_refused_and_counted() {
    let guard = Arc::new(Guarded::default());
    let judge = PlaneJudge::new(guard.clone());
    let (seven, eight) = (JudgeAllowance::new("seven"), JudgeAllowance::new("eight"));
    for n in 0..128 {
        assert_eq!(
            judge
                .judge_as(&seven, T0, "example.com", 0, JUDGE_RESOLVE, soon())
                .await,
            DEST_ALLOWED,
            "lookup {n} is inside the burst"
        );
    }
    assert_eq!(judge.rate_refused(), 0);
    assert_eq!(
        judge
            .judge_as(&seven, T0, "example.com", 0, JUDGE_RESOLVE, soon())
            .await,
        DEST_UNRESOLVABLE,
        "the 129th lookup in the same instant is refused"
    );
    assert_eq!(
        guard.resolved.load(Ordering::Relaxed),
        128,
        "the refused lookup never reached the resolver"
    );
    assert_eq!(judge.rate_refused(), 1, "and it is counted");
    assert_eq!(
        judge
            .judge_as(&seven, T0, "example.com", 0, 0, soon())
            .await,
        DEST_ALLOWED,
        "a name-only judgement is no lookup"
    );
    assert_eq!(
        judge
            .judge_as(&eight, T0, "example.com", 0, JUDGE_RESOLVE, soon())
            .await,
        DEST_ALLOWED,
        "another plane instance has its own allowance"
    );
    assert_eq!(judge.rate_refused(), 1);
}

/// The counters recorded, by metric name (these families carry no labels).
#[derive(Default)]
struct Counted(std::sync::Mutex<std::collections::BTreeMap<String, Arc<AtomicU64>>>);

impl Counted {
    fn get(&self, name: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(name)
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Counted {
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
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(key.name().to_owned())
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

/// OPERATOR-VISIBLE: each JUDGE lookup refused for being past a plane instance's allowance counts once
/// in `busbar_plane_judge_rate_limited_total` (no labels); a lookup inside the allowance, a judgement
/// the name alone decides and a judgement with no instance count nothing.
#[tokio::test]
async fn a_judge_lookup_refused_past_the_rate_counts_once_in_the_rate_limited_counter() {
    const FAMILY: &str = "busbar_plane_judge_rate_limited_total";
    assert_eq!(crate::snapshot::PLANE_JUDGE_RATE_LIMITED_TOTAL, FAMILY);
    let counted = Counted::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let judge = PlaneJudge::new(Arc::new(Guarded::default()));
    let seven = JudgeAllowance::new("seven");
    for _ in 0..128 {
        judge
            .judge_as(&seven, T0, "example.com", 0, JUDGE_RESOLVE, soon())
            .await;
    }
    assert_eq!(counted.get(FAMILY), 0, "inside the burst, nothing counts");
    assert_eq!(
        judge
            .judge_as(&seven, T0, "example.com", 0, JUDGE_RESOLVE, soon())
            .await,
        DEST_UNRESOLVABLE
    );
    assert_eq!(counted.get(FAMILY), 1, "one refusal counts once");
    assert_eq!(judge.rate_refused(), 1);
    judge
        .judge_as(&seven, T0, "example.com", 0, 0, soon())
        .await;
    judge.judge("example.com", 0, JUDGE_RESOLVE, soon()).await;
    assert_eq!(counted.get(FAMILY), 1, "no lookup was refused");
    judge
        .judge_as(&seven, T0, "example.com", 0, JUDGE_RESOLVE, soon())
        .await;
    assert_eq!(counted.get(FAMILY), 2, "the next refusal is the second");
    assert_eq!(judge.rate_refused(), 2);
}

/// The resources of the audit rows the rate-limited refusal wrote: what the judge handed its writer.
static AUDITED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn audit_into_test(resource: &str) {
    AUDITED.lock().unwrap().push(resource.to_owned());
}

/// This test's rows only (tests run in parallel): those of `instance`.
fn audited(instance: &str) -> Vec<String> {
    let prefix = format!("plane:{instance}:");
    AUDITED
        .lock()
        .unwrap()
        .iter()
        .filter(|resource| resource.starts_with(&prefix))
        .cloned()
        .collect()
}

/// AUDITED, RATE-LIMITED, COUNTED: the first JUDGE lookup refused past a plane instance's allowance
/// writes one `plane_judge_rate_limited` row; every later refusal inside the minute is counted (the
/// counter and `rate_refused`) but writes no row; the first refusal after the minute writes the next
/// row, stating the repeats it held. The row names the instance and the code, never the destination.
#[tokio::test]
async fn a_rate_limited_judge_refusal_writes_one_audit_row_and_counts_its_repeats() {
    assert_eq!(ACTION_RATE_LIMITED, "plane_judge_rate_limited");
    assert!(crate::audit::auditlog::AUDIT_ACTIONS.contains(&ACTION_RATE_LIMITED));
    let judge = PlaneJudge::new(Arc::new(Guarded::default())).with_audit(audit_into_test);
    let allowance = JudgeAllowance::new("audit-seven");
    for _ in 0..128 {
        judge
            .judge_as(
                &allowance,
                T0,
                "secret.example.com",
                0,
                JUDGE_RESOLVE,
                soon(),
            )
            .await;
    }
    assert!(
        audited("audit-seven").is_empty(),
        "inside the burst nothing is audited"
    );
    for n in 0..5 {
        assert_eq!(
            judge
                .judge_as(
                    &allowance,
                    T0,
                    "secret.example.com",
                    0,
                    JUDGE_RESOLVE,
                    soon()
                )
                .await,
            DEST_UNRESOLVABLE,
            "refusal {n}"
        );
    }
    assert_eq!(judge.rate_refused(), 5, "every refusal is counted");
    assert_eq!(
        audited("audit-seven"),
        vec!["plane:audit-seven:BUSBAR-7114:suppressed=0".to_owned()],
        "one row for the first refusal, the four repeats held"
    );
    // A minute on: the allowance has refilled, so spend it again, then the next refusal is due a row.
    let later = T0 + 61_000_000_000;
    for _ in 0..128 {
        judge
            .judge_as(
                &allowance,
                later,
                "secret.example.com",
                0,
                JUDGE_RESOLVE,
                soon(),
            )
            .await;
    }
    assert_eq!(
        judge
            .judge_as(
                &allowance,
                later,
                "secret.example.com",
                0,
                JUDGE_RESOLVE,
                soon()
            )
            .await,
        DEST_UNRESOLVABLE
    );
    let rows = audited("audit-seven");
    assert_eq!(
        rows,
        vec![
            "plane:audit-seven:BUSBAR-7114:suppressed=0".to_owned(),
            "plane:audit-seven:BUSBAR-7114:suppressed=4".to_owned(),
        ],
        "the next row states the four repeats it held"
    );
    assert!(
        rows.iter().all(|row| !row.contains("example")),
        "a row never echoes the destination"
    );
    assert_eq!(judge.rate_refused(), 6);
}

/// PER INSTANCE, NO LOCK: the allowance and its audit window are the instance's own atomics, made at
/// instance open. One instance spent to nothing, judging concurrently with another, never costs the
/// other a lookup or a row; and the judge holds no lock a request takes (no `Mutex` in its source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_instances_spent_allowance_and_audit_window_never_touch_anothers() {
    let judge = PlaneJudge::new(Arc::new(Guarded::default())).with_audit(audit_into_test);
    let spent = Arc::new(JudgeAllowance::new("audit-spent"));
    let fresh = Arc::new(JudgeAllowance::new("audit-fresh"));
    let mut tasks = Vec::new();
    for (allowance, asks) in [(Arc::clone(&spent), 400u32), (Arc::clone(&fresh), 128)] {
        let judge = judge.clone();
        tasks.push(tokio::spawn(async move {
            let mut allowed = 0u32;
            for _ in 0..asks {
                if judge
                    .judge_as(&allowance, T0, "example.com", 0, JUDGE_RESOLVE, soon())
                    .await
                    == DEST_ALLOWED
                {
                    allowed += 1;
                }
            }
            allowed
        }));
    }
    let spent_allowed = tasks.remove(0).await.unwrap();
    let fresh_allowed = tasks.remove(0).await.unwrap();
    assert_eq!(spent_allowed, 128, "exactly the burst, under concurrency");
    assert_eq!(fresh_allowed, 128, "the other instance lost nothing");
    assert_eq!(judge.rate_refused(), 272);
    assert_eq!(
        audited("audit-spent").len(),
        1,
        "one row for the spent instance"
    );
    assert!(audited("audit-fresh").is_empty(), "none for the other");
    let source = include_str!("../plane_judge.rs");
    let code = source
        .split("#[path = \"tests/plane_judge_tests.rs\"]")
        .next()
        .unwrap();
    assert!(
        !code.contains("Mutex") && !code.contains("HashMap"),
        "the plane judge keeps no lock and no map a request takes"
    );
}

/// MAX_DESTINATION: a destination of 2048 bytes is judged; one of 2049 is `DEST_NO_HOST` before any
/// judge is asked.
#[tokio::test]
async fn max_destination_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_DESTINATION, 2_048);
    let judge = PlaneJudge::new(Arc::new(Guarded::default()));
    let at_limit = "a".repeat(2_048);
    assert_eq!(judge.judge(&at_limit, 0, 0, soon()).await, DEST_ALLOWED);
    let over = "a".repeat(2_049);
    assert_eq!(judge.judge(&over, 0, 0, soon()).await, DEST_NO_HOST);
}

// ---- PD-LIM2TA: MAX_DESTINATION at and over its boundary, against the real constant ----

#[tokio::test]
async fn lim_max_destination_at_limit_accepted() {
    let judge = PlaneJudge::new(Arc::new(Guarded::default()));
    let at_limit = "a".repeat(MAX_DESTINATION);
    assert_eq!(
        judge.judge(&at_limit, 0, 0, soon()).await,
        DEST_ALLOWED,
        "a destination of MAX_DESTINATION bytes is judged"
    );
}

#[tokio::test]
async fn lim_max_destination_over_limit_refused() {
    let judge = PlaneJudge::new(Arc::new(Guarded::default()));
    let over = "a".repeat(MAX_DESTINATION + 1);
    assert_eq!(
        judge.judge(&over, 0, 0, soon()).await,
        DEST_NO_HOST,
        "a destination one byte over MAX_DESTINATION is DEST_NO_HOST"
    );
}
