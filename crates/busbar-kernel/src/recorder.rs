// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin metrics (IF §12.17): the recorder is `busbar_ports::metric` (the loader names its concrete types); core
//! gives it the audit log at its first use ([`process`]) and serves its families ([`export_families`]).

use std::collections::BTreeMap;

pub use busbar_ports::metric::{
    staging, DeclareError, Family, InstanceMetrics, MetricDecl, Observed, Recorder, Sample, Scope,
    StagedMetrics, Value, MAX_LABEL_SETS,
};

#[cfg(test)]
use crate::snapshot::observe::INSTANCE_LABEL;

/// Core's audit of a plugin's metric refusal (cardinality cap, undeclared id): one operator-visible
/// plugin-refusal row, the recorder's [`busbar_ports::metric::Audit`].
pub fn audit_refusal(kind: &'static str, instance: &str, reason: &str) {
    crate::audit::auditlog::record_plugin_refusal(
        crate::audit::auditlog::PluginRefusal::Op,
        kind,
        instance,
        reason,
    );
}

/// The process's one plugin metrics recorder (DES-NATIVE-HOOKS-PARITY §B.2(5)), auditing into core's audit log:
/// every opened instance records into it, and `/metrics/hooks` serves its [`Scope::Hooks`] families.
pub fn process() -> &'static Recorder {
    busbar_ports::metric::process(audit_refusal)
}

/// The recorder's `scope` families as export families, for the instances `live` keeps (the published
/// generation's names: an instance a reload removed is not served, whatever the table still holds).
///
/// A counter or gauge is one family of its type. A summary (sum, count, min, max) is served as `<name>_sum` and
/// `<name>_count` counters and `<name>_min` and `<name>_max` gauges: core keeps no quantiles, so it never claims
/// a summary type it cannot fill (DES-NATIVE-HOOKS-PARITY §B.2(6)).
#[must_use]
pub fn export_families(
    recorder: &Recorder,
    scope: Scope,
    live: impl Fn(&str) -> bool,
) -> Vec<busbar_contract::export_calls::Family> {
    try_export_families(recorder, scope, live, |_, _, _| {
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap_or_else(|never| match never {})
}

/// Fund each owned hook projection while the recorder lends that same sample.
pub(crate) fn capture_hook_families(
    recorder: &Recorder,
    request: &crate::limits::process_admission::RequestLease,
    live: impl Fn(&str) -> bool,
) -> Result<
    crate::limits::output::Captured<Vec<busbar_contract::export_calls::Family>>,
    crate::limits::output::OutputError,
> {
    let mut scope = crate::limits::output::CaptureScope::new(request)?;
    let families = try_export_families(recorder, Scope::Hooks, live, |name, labels, lines| {
        crate::snapshot::series_labels(&mut scope, name, labels.iter().copied(), lines)
    })?;
    Ok(scope.finish(families))
}

/// Charge a sample projection before copying its name, labels or values.
pub(crate) fn try_export_families<E>(
    recorder: &Recorder,
    scope: Scope,
    live: impl Fn(&str) -> bool,
    mut reserve: impl FnMut(&str, &[(&str, &str)], usize) -> Result<(), E>,
) -> Result<Vec<busbar_contract::export_calls::Family>, E> {
    use busbar_contract::export_calls::codes::{
        SCRAPE_KIND_COUNTER, SCRAPE_KIND_GAUGE, SCRAPE_KIND_UNTYPED,
    };
    use busbar_contract::export_calls::{Family as Out, Sample as OutSample};
    let mut out: BTreeMap<String, Out> = BTreeMap::new();
    recorder.try_visit_samples(scope, live, |name, labels, value| {
        reserve(
            name,
            labels,
            if matches!(value, Value::Summary { .. }) {
                4
            } else {
                1
            },
        )?;
        let mut push = |suffix: &str, kind: u8, value: String| {
            let name = [name, suffix].concat();
            let family = out.entry(name.clone()).or_insert_with(|| Out {
                name: name.clone(),
                help: None,
                unit: None,
                kind,
                samples: Vec::new(),
            });
            if family.kind != kind {
                family.kind = SCRAPE_KIND_UNTYPED;
            }
            family.samples.push(OutSample {
                name,
                labels: labels
                    .iter()
                    .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                value,
            });
        };
        match value {
            Value::Counter(v) => push("", SCRAPE_KIND_COUNTER, v.to_string()),
            Value::Gauge(v) => push("", SCRAPE_KIND_GAUGE, v.to_string()),
            Value::Summary {
                sum,
                count,
                min,
                max,
            } => {
                push("_sum", SCRAPE_KIND_COUNTER, sum.to_string());
                push("_count", SCRAPE_KIND_COUNTER, count.to_string());
                push("_min", SCRAPE_KIND_GAUGE, min.to_string());
                push("_max", SCRAPE_KIND_GAUGE, max.to_string());
            }
        }
        Ok(())
    })?;
    let aliases: Vec<String> = out
        .iter()
        .filter_map(|(name, f)| {
            let base = name.strip_suffix("_total")?;
            (f.kind == SCRAPE_KIND_COUNTER
                && !base.ends_with("_total")
                && out
                    .get(base)
                    .is_some_and(|other| other.kind == SCRAPE_KIND_COUNTER))
            .then(|| name.clone())
        })
        .collect();
    for canonical in aliases {
        let base = canonical.strip_suffix("_total").expect("counter alias");
        let mut alias = out.remove(base).expect("collected counter");
        let family = out.get_mut(&canonical).expect("collected counter");
        for mut sample in alias.samples.drain(..) {
            sample.name.clone_from(&canonical);
            family.samples.push(sample);
        }
    }
    // Raw names stay distinct for plain text and native exports. If OpenMetrics
    // normalization alone would identify two of them, use their exact raw names
    // as untyped families; both sets of samples retain their instance labels.
    let mut ambiguous = std::collections::BTreeSet::new();
    for (name, family) in &out {
        let short = name.strip_suffix("_total").unwrap_or(name);
        for neighbor in [short, short.strip_suffix("_total").unwrap_or(short)] {
            if let Some(other) = out.get(neighbor) {
                if neighbor != name
                    && busbar_ports::metric::scalar_names_overlap(
                        (name, family.kind == SCRAPE_KIND_COUNTER),
                        (neighbor, other.kind == SCRAPE_KIND_COUNTER),
                    )
                {
                    ambiguous.insert(name.clone());
                    ambiguous.insert(neighbor.to_owned());
                }
            }
        }
    }
    for name in ambiguous {
        out.get_mut(&name).expect("collected family").kind = SCRAPE_KIND_UNTYPED;
    }
    for family in out.values_mut() {
        family
            .samples
            .sort_unstable_by(|a, b| a.labels.cmp(&b.labels));
    }
    Ok(out.into_values().collect())
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod tests {
    use super::*;

    use std::sync::Arc;

    use busbar_plugin_abi::records::metric::{
        MX_ADD, MX_COUNTER, MX_GAUGE, MX_OBSERVE, MX_SET, MX_SUMMARY,
    };
    use busbar_plugin_abi::types::KindCode;
    use busbar_ports::metric::LABEL_VALUE_MAX;

    const HITS: MetricDecl<'static> = MetricDecl {
        id: 1,
        kind: MX_COUNTER,
        name: "hits_total",
        label_keys: &["route"],
    };

    fn sample<'a>(f: &'a [Family], name: &str) -> &'a Family {
        f.iter().find(|f| f.name == name).expect("family")
    }

    /// C-METRIC: declared metrics are labelled kind + instance, never plugin, and survive a reconfigure of the
    /// same instance name.
    #[test]
    fn declared_metrics_survive_reconfigure() {
        let r = Recorder::new(audit_refusal);
        let m = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("declare");
        assert_eq!(m.observe(1, MX_ADD, 2.0, &["a"]), Observed::Recorded);
        let again = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("redeclare");
        assert!(Arc::ptr_eq(&m, &again));
        assert_eq!(again.observe(1, MX_ADD, 3.0, &["a"]), Observed::Recorded);
        let snap = r.snapshot(Scope::Metrics);
        let hits = sample(&snap, "hits_total");
        assert_eq!(hits.samples.len(), 1);
        assert_eq!(hits.samples[0].value, Value::Counter(5.0));
        assert_eq!(
            hits.samples[0].labels,
            vec![
                ("kind".into(), "store".into()),
                ("instance".into(), "main".into()),
                ("route".into(), "a".into()),
            ]
        );
        assert!(snap
            .iter()
            .flat_map(|f| &f.samples)
            .all(|s| s.labels.iter().all(|(k, _)| k != "plugin")));
    }

    /// A changed declaration starts the series empty; an undeclared one is gone.
    #[test]
    fn a_changed_declaration_resets_its_series() {
        let r = Recorder::new(audit_refusal);
        let m = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("declare");
        m.observe(1, MX_ADD, 2.0, &["a"]);
        let gauge = MetricDecl {
            kind: MX_GAUGE,
            ..HITS
        };
        m.declare(&[gauge]).expect("redeclare");
        assert!(sample(&r.snapshot(Scope::Metrics), "hits_total")
            .samples
            .is_empty());
        m.declare(&[]).expect("nothing");
        assert!(r.snapshot(Scope::Metrics).is_empty());
    }

    /// `kind` and `instance` are core's labels: a declaration naming one is refused (DescribeInvalid).
    #[test]
    fn reserved_and_malformed_declarations_are_refused() {
        let r = Recorder::new(audit_refusal);
        for (keys, want) in [
            (&["kind"][..], DeclareError::ReservedLabel),
            (&["instance"][..], DeclareError::ReservedLabel),
            (&["Bad"][..], DeclareError::LabelKey),
            (&["a", "a"][..], DeclareError::LabelKey),
            (
                &["a", "b", "c", "d", "e", "f", "g", "h", "i"][..],
                DeclareError::LabelCount,
            ),
        ] {
            let d = MetricDecl {
                label_keys: keys,
                ..HITS
            };
            assert_eq!(r.declare(KindCode::Auth, "x", &[d]).err(), Some(want));
        }
        let bad_name = MetricDecl {
            name: "9lives",
            ..HITS
        };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[bad_name]).err(),
            Some(DeclareError::Name)
        );
        let bad_kind = MetricDecl { kind: 9, ..HITS };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[bad_kind]).err(),
            Some(DeclareError::Kind)
        );
        let twin = MetricDecl {
            name: "other",
            ..HITS
        };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[HITS, twin]).err(),
            Some(DeclareError::DuplicateId)
        );
    }

    /// 256 label sets per metric per instance; the 257th is dropped, and only the first drop is audited.
    #[test]
    fn label_sets_are_capped_per_instance() {
        let r = Recorder::new(audit_refusal);
        let m = r
            .declare(KindCode::Export, "out", &[HITS])
            .expect("declare");
        for i in 0..MAX_LABEL_SETS {
            let v = i.to_string();
            assert_eq!(m.observe(1, MX_ADD, 1.0, &[v.as_str()]), Observed::Recorded);
        }
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &["new"]),
            Observed::Capped { first: true }
        );
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &["newer"]),
            Observed::Capped { first: false }
        );
        assert_eq!(m.observe(1, MX_ADD, 1.0, &["0"]), Observed::Recorded);
        let other = r
            .declare(KindCode::Export, "out2", &[HITS])
            .expect("declare");
        assert_eq!(other.observe(1, MX_ADD, 1.0, &["new"]), Observed::Recorded);
        assert_eq!(
            sample(&r.snapshot(Scope::Metrics), "hits_total")
                .samples
                .len(),
            MAX_LABEL_SETS + 1
        );
    }

    /// Hook metrics are served at SCOPE_HOOKS only; summaries keep sum, count, min and max.
    #[test]
    fn hooks_scope_and_summaries() {
        let r = Recorder::new(audit_refusal);
        let lat = MetricDecl {
            id: 4,
            kind: MX_SUMMARY,
            name: "latency_ms",
            label_keys: &[],
        };
        let h = r.declare(KindCode::Hook, "gate", &[lat]).expect("declare");
        for v in [3.0, 1.0, 8.0] {
            assert_eq!(h.observe(4, MX_OBSERVE, v, &[]), Observed::Recorded);
        }
        assert!(r.snapshot(Scope::Metrics).is_empty());
        let snap = r.snapshot(Scope::Hooks);
        assert_eq!(
            sample(&snap, "latency_ms").samples[0].value,
            Value::Summary {
                sum: 12.0,
                count: 3,
                min: 1.0,
                max: 8.0
            }
        );
    }

    /// B.4(10, 11): a candidate generation's opens stage their sinks. A refused candidate (its staged metrics
    /// dropped) leaves the live hook's series as they were, even when it re-declared the metric differently; a
    /// published one adopts the live series of every unchanged declaration, and its own sink records on from them.
    #[tokio::test]
    async fn a_refused_candidate_leaves_the_live_series_and_a_published_one_adopts_them() {
        let name = "staged-ranker";
        let hits_of = |want: &str| {
            process()
                .snapshot(Scope::Hooks)
                .into_iter()
                .filter(|f| f.name == "hits_total")
                .flat_map(|f| f.samples)
                .find(|s| {
                    s.labels
                        .iter()
                        .any(|(k, v)| k == INSTANCE_LABEL && v == want)
                })
                .map(|s| s.value)
        };
        let live = process()
            .declare(KindCode::Hook, name, &[HITS])
            .expect("declare");
        assert_eq!(live.observe(1, MX_ADD, 3.0, &["a"]), Observed::Recorded);

        let changed = [MetricDecl {
            id: 1,
            kind: MX_GAUGE,
            name: "hits_total",
            label_keys: &["route"],
        }];
        let (refused, staged) =
            staging(async { process().sink(KindCode::Hook, name, &changed) }).await;
        assert!(refused.expect("the candidate's sink").is_some());
        drop(staged);
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(3.0)),
            "a refused candidate's re-declaration reset the live series"
        );

        let unchanged = [MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "hits_total",
            label_keys: &["route"],
        }];
        let (sink, staged) =
            staging(async { process().sink(KindCode::Hook, name, &unchanged) }).await;
        let sink = sink.expect("the candidate's sink").expect("declared");
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(3.0)),
            "an unpublished candidate is not served"
        );
        staged.publish(process());
        sink.record(1, MX_ADD, 2.0, &["a"]);
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(5.0)),
            "the published sink records on from the adopted series"
        );
    }

    #[tokio::test]
    async fn old_and_new_ids_share_only_continuously_declared_series() {
        let r = Recorder::new(audit_refusal);
        let old = r.sink(KindCode::Hook, "rank", &[HITS]).unwrap().unwrap();
        old.record(1, MX_ADD, 3.0, &["a"]);
        let (new, staged) =
            staging(async { r.sink(KindCode::Hook, "rank", &[MetricDecl { id: 2, ..HITS }]) })
                .await;
        let new = new.unwrap().unwrap();
        staged.publish(&r);
        old.record(1, MX_ADD, 4.0, &["a"]);
        new.record(2, MX_ADD, 5.0, &["a"]);
        assert_eq!(
            r.snapshot(Scope::Hooks)[0].samples[0].value,
            Value::Counter(12.0)
        );

        let (_, refused) = staging(async { r.sink(KindCode::Hook, "rank", &[]) }).await;
        drop(refused);
        assert_eq!(r.snapshot(Scope::Hooks)[0].samples.len(), 1);
        let (empty, staged) = staging(async { r.sink(KindCode::Hook, "rank", &[]) }).await;
        assert!(empty.unwrap().is_none());
        staged.publish(&r);
        assert!(r.snapshot(Scope::Hooks).is_empty());
        let (restored, staged) = staging(async { r.sink(KindCode::Hook, "rank", &[HITS]) }).await;
        staged.publish(&r);
        old.record(1, MX_ADD, 10.0, &["a"]);
        assert!(r.snapshot(Scope::Hooks)[0].samples.is_empty());
        restored.unwrap().unwrap().record(1, MX_ADD, 1.0, &["a"]);
        assert_eq!(
            r.snapshot(Scope::Hooks)[0].samples[0].value,
            Value::Counter(1.0)
        );
    }

    #[test]
    fn mixed_export_types_preserve_both_instances_without_a_false_type() {
        let r = Recorder::new(audit_refusal);
        r.declare(KindCode::Hook, "first", &[HITS])
            .unwrap()
            .record(1, MX_ADD, 3.0, &["a"]);
        let gauge = MetricDecl {
            kind: MX_GAUGE,
            ..HITS
        };
        r.declare(KindCode::Hook, "second", &[gauge])
            .unwrap()
            .record(1, MX_SET, 2.0, &["a"]);
        let families = export_families(&r, Scope::Hooks, |_| true);
        assert_eq!(families.len(), 1);
        assert_eq!(
            busbar_contract::export_calls::type_word(families[0].kind),
            Some("untyped")
        );
        assert_eq!(families[0].samples.len(), 2);
        assert_eq!(
            export_families(&r, Scope::Hooks, |name| name == "second")[0].kind,
            busbar_contract::export_calls::codes::SCRAPE_KIND_GAUGE
        );
    }

    #[tokio::test]
    async fn publication_excludes_staged_instances_outside_the_configured_set() {
        let r = Recorder::new(audit_refusal);
        let (sink, stage) =
            staging(async { r.open_sink(KindCode::Hook, "retired", &[HITS]) }).await;
        sink.unwrap().record(1, MX_ADD, 1.0, &["a"]);
        stage.configured(std::iter::empty()).publish(&r);
        assert!(r.snapshot(Scope::Hooks).is_empty());
    }

    #[test]
    fn openmetrics_aliases_keep_distinct_wire_names() {
        let r = Recorder::new(audit_refusal);
        let counter = MetricDecl {
            name: "jobs",
            ..HITS
        };
        let gauge = MetricDecl {
            name: "jobs_total",
            id: 2,
            kind: MX_GAUGE,
            ..HITS
        };
        assert!(matches!(
            r.declare(KindCode::Hook, "one", &[counter, gauge]),
            Err(DeclareError::DuplicateSample)
        ));
        r.declare(KindCode::Hook, "one", &[counter])
            .unwrap()
            .record(1, MX_ADD, 2.0, &["x"]);
        r.declare(KindCode::Hook, "two", &[gauge])
            .unwrap()
            .record(2, MX_SET, 1.0, &["x"]);
        let out = export_families(&r, Scope::Hooks, |_| true);
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .all(|f| f.kind == busbar_contract::export_calls::codes::SCRAPE_KIND_UNTYPED));
    }

    #[test]
    fn a_budgeted_hook_scrape_stops_visiting_on_capacity_refusal() {
        use crate::limits::output::OutputError;
        use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
        use std::cell::Cell;

        let recorder = Recorder::new(audit_refusal);
        for instance in ["a", "b"] {
            let handle = recorder.declare(KindCode::Hook, instance, &[HITS]).unwrap();
            handle.record(1, MX_ADD, 1.0, &["ok"]);
        }
        let process = ProcessAdmission::with_limits(0, 1, 0);
        let request = process.try_enter(AdmissionClass::Data).unwrap();
        let visited = Cell::new(0);
        let result = capture_hook_families(&recorder, &request, |_| {
            visited.set(visited.get() + 1);
            true
        });
        assert!(matches!(result, Err(OutputError::Capacity)));
        assert_eq!(visited.get(), 1);
        assert_eq!(process.used(), (0, 0));
    }

    #[test]
    fn a_budgeted_hook_summary_uses_one_observation_for_all_four_lines() {
        use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};

        let recorder = Recorder::new(audit_refusal);
        let summary = MetricDecl {
            id: 1,
            kind: MX_SUMMARY,
            name: "duration",
            label_keys: &[],
        };
        let handle = recorder
            .declare(KindCode::Hook, "hook", &[summary])
            .unwrap();
        handle.record(1, MX_OBSERVE, 1.0, &[]);
        let process = ProcessAdmission::with_limits(0, 4 * 1024 * 1024, 0);
        let request = process.try_enter(AdmissionClass::Data).unwrap();
        let (start, ready) = std::sync::mpsc::sync_channel(0);
        let captured = std::thread::scope(|threads| {
            threads.spawn(move || {
                ready.recv().unwrap();
                handle.record(1, MX_OBSERVE, 3.0, &[]);
            });
            capture_hook_families(&recorder, &request, |_| {
                start.send(()).unwrap();
                true
            })
            .unwrap()
        });
        let values = captured
            .value()
            .iter()
            .map(|family| {
                assert_eq!(family.samples.len(), 1);
                (family.name.as_str(), family.samples[0].value.as_str())
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(values.len(), 4);
        assert_eq!(values["duration_min"], "1");
        assert!(matches!(
            (
                values["duration_sum"],
                values["duration_count"],
                values["duration_max"]
            ),
            ("1", "1", "1") | ("4", "2", "3")
        ));
        assert!(process.used().0 > 0);
        drop(captured);
        assert_eq!(process.used(), (0, 0));
    }

    /// Observations that do not fit their declaration are dropped, not recorded.
    #[test]
    fn misfit_observations_are_dropped() {
        let r = Recorder::new(audit_refusal);
        let m = r
            .declare(KindCode::Secret, "vault", &[HITS])
            .expect("declare");
        assert_eq!(m.observe(2, MX_ADD, 1.0, &["a"]), Observed::Undeclared);
        assert_eq!(m.observe(1, MX_SET, 1.0, &["a"]), Observed::WrongOp);
        assert_eq!(m.observe(1, MX_ADD, -1.0, &["a"]), Observed::BadValue);
        assert_eq!(m.observe(1, MX_ADD, f64::NAN, &["a"]), Observed::BadValue);
        assert_eq!(m.observe(1, MX_ADD, 1.0, &[]), Observed::LabelCount);
        let long = "x".repeat(100);
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &[long.as_str()]),
            Observed::Recorded
        );
        let snap = r.snapshot(Scope::Metrics);
        assert_eq!(
            sample(&snap, "hits_total").samples[0].labels[2].1.len(),
            LABEL_VALUE_MAX
        );
    }
}
