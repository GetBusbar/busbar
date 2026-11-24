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
    for n in 0..128 {
        assert_eq!(
            judge
                .judge_as(7, "example.com", 0, JUDGE_RESOLVE, soon())
                .await,
            DEST_ALLOWED,
            "lookup {n} is inside the burst"
        );
    }
    assert_eq!(judge.rate_refused(), 0);
    assert_eq!(
        judge
            .judge_as(7, "example.com", 0, JUDGE_RESOLVE, soon())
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
        judge.judge_as(7, "example.com", 0, 0, soon()).await,
        DEST_ALLOWED,
        "a name-only judgement is no lookup"
    );
    assert_eq!(
        judge
            .judge_as(8, "example.com", 0, JUDGE_RESOLVE, soon())
            .await,
        DEST_ALLOWED,
        "another plane instance has its own allowance"
    );
    assert_eq!(judge.rate_refused(), 1);
}
