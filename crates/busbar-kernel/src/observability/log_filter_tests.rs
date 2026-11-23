// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn percent_decoding_preserves_components_that_would_be_invalid_utf8() {
    for encoded in ["%FF", "%C3", "ok%20%FF", "%E2%82"] {
        assert_eq!(percent_decode(encoded), encoded);
    }
    assert_eq!(percent_decode("%E2%82%AC"), "€");
    assert_eq!(percent_decode("%2541"), "%41");
    assert_eq!(percent_decode("naïve%20x"), "naïve x");
    assert_eq!(percent_decode("%Q1%"), "%Q1%");
}

/// A span-name capture layer, standing in for an exporter layer: it records exactly the
/// spans a layer at its position would export.
#[derive(Clone, Default)]
struct SpanCapture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl<S> tracing_subscriber::Layer<S> for SpanCapture
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut v) = self.0.lock() {
            v.push(attrs.metadata().name().to_string());
        }
    }
}

#[test]
fn exporter_level_floors_at_debug_and_never_trails_stderr() {
    let (control, _) = LogControl::start(None, false);
    let stderr = control.current();
    let exporter = trace_floor(&stderr);
    let stderr =
        tracing_subscriber::layer::Filter::<tracing_subscriber::Registry>::max_level_hint(&*stderr)
            .expect("a Targets filter states its max level");
    assert!(
        exporter >= tracing_subscriber::filter::LevelFilter::DEBUG,
        "an exporter must capture debug spans; got {exporter:?}"
    );
    assert!(
        exporter >= stderr,
        "an exporter must never be less verbose than stderr; got exporter={exporter:?} stderr={stderr:?}"
    );
}

#[test]
fn a_registry_level_filter_gates_the_exporter_layer() {
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;

    let per_layer = SpanCapture::default();
    {
        let subscriber = tracing_subscriber::registry()
            .with(SpanCapture::default().with_filter(LevelFilter::INFO))
            .with(per_layer.clone().with_filter(LevelFilter::DEBUG));
        let _g = tracing::subscriber::set_default(subscriber);
        let _s = tracing::debug_span!("forward").entered();
    }
    assert_eq!(
        *per_layer.0.lock().unwrap(),
        vec!["forward".to_string()],
        "per-layer filters must let the exporter layer see debug spans the stderr layer skips"
    );

    let under_global = SpanCapture::default();
    {
        let subscriber = tracing_subscriber::registry()
            .with(LevelFilter::INFO)
            .with(under_global.clone().with_filter(LevelFilter::DEBUG));
        let _g = tracing::subscriber::set_default(subscriber);
        let _s = tracing::debug_span!("forward").entered();
    }
    assert!(
        under_global.0.lock().unwrap().is_empty(),
        "a registry-level filter suppresses the callsite for every layer beneath it"
    );
}

use tracing::Level;
use tracing_subscriber::filter::LevelFilter;

fn hint(t: &tracing_subscriber::filter::Targets) -> LevelFilter {
    tracing_subscriber::layer::Filter::<tracing_subscriber::Registry>::max_level_hint(t)
        .expect("a Targets filter states its max level")
}

/// Every target the console must treat alike under a bare level: busbar's own, its dependencies',
/// and an event bridged from another component.
const TARGETS: &[&str] = &[
    "busbar::proxy::engine",
    "busbar_kernel::plane_driver",
    "busbar::request",
    "hyper::proto",
    "rustls::conn",
    "example_loader::dispatch",
];

#[test]
fn an_absent_or_blank_filter_is_info_for_every_target() {
    for raw in [None, Some(""), Some("   ")] {
        let t = console_filter(raw).expect("unset is the default");
        assert_eq!(hint(&t), LevelFilter::INFO, "{raw:?}");
        for target in TARGETS {
            assert!(t.would_enable(target, &Level::INFO), "{raw:?} {target}");
            assert!(!t.would_enable(target, &Level::DEBUG), "{raw:?} {target}");
        }
    }
}

#[test]
fn every_bare_level_1_5_x_accepted_reads_exactly_as_it_did() {
    // 1.5.x read a bare level as `.trim().parse::<tracing::Level>()`, the one level for every target.
    for raw in [
        "error", "warn", "info", "debug", "trace", "DEBUG", "Info", " warn ", "1", "2", "3", "4",
        "5",
    ] {
        let was: Level = raw.trim().parse().expect("1.5.x accepted it");
        let t = console_filter(Some(raw)).expect("still accepted");
        assert_eq!(hint(&t), LevelFilter::from_level(was), "log: {raw}");
        for target in TARGETS {
            for level in [
                Level::ERROR,
                Level::WARN,
                Level::INFO,
                Level::DEBUG,
                Level::TRACE,
            ] {
                assert_eq!(
                    t.would_enable(target, &level),
                    level <= was,
                    "log: {raw} target={target} level={level}"
                );
            }
        }
    }
}

#[test]
fn off_is_now_honoured_rather_than_read_as_info() {
    for raw in ["off", "OFF", "0"] {
        let t = console_filter(Some(raw)).expect("off is a level");
        assert_eq!(hint(&t), LevelFilter::OFF, "log: {raw}");
        assert!(!t.would_enable("busbar::proxy::engine", &Level::ERROR));
    }
}

#[test]
fn directive_syntax_filters_per_target_over_an_info_default() {
    let t = console_filter(Some("busbar=debug,hyper=warn")).expect("documented syntax");
    assert!(t.would_enable("busbar::proxy::engine", &Level::DEBUG));
    assert!(t.would_enable("busbar_kernel::plane_driver", &Level::DEBUG));
    assert!(t.would_enable("busbar::request", &Level::DEBUG));
    assert!(!t.would_enable("busbar::request", &Level::TRACE));
    assert!(!t.would_enable("hyper::proto", &Level::INFO));
    assert!(t.would_enable("hyper::proto", &Level::WARN));
    // A target no directive names keeps the default: naming one never silences the rest.
    assert!(t.would_enable("rustls::conn", &Level::INFO));
    assert!(!t.would_enable("rustls::conn", &Level::DEBUG));
    assert_eq!(hint(&t), LevelFilter::DEBUG);

    let t = console_filter(Some("warn, busbar::request = debug")).expect("spaces are trimmed");
    assert!(t.would_enable("busbar::request", &Level::DEBUG));
    assert!(!t.would_enable("busbar::proxy::engine", &Level::INFO));
    assert!(t.would_enable("busbar::proxy::engine", &Level::WARN));
}

#[test]
fn an_unreadable_filter_is_an_error_naming_the_value_and_the_start_runs_at_info() {
    for raw in [
        "debgu",
        "verbose",
        "busbar",
        "busbar=loud",
        "busbar=",
        "=debug",
        "debug,",
        ",",
        "debug,info",
        "[forward]=debug",
        "busbar[forward]=debug",
        "busbar{request_id}=debug",
        "busbar=debug=trace",
    ] {
        let err = console_filter(Some(raw)).expect_err(raw);
        let shown = err.to_string();
        assert!(
            shown.contains(&format!("{raw:?}")),
            "the error names the value: {shown}"
        );
        assert!(
            shown.contains("busbar=debug"),
            "the error shows the syntax: {shown}"
        );
        // UD-45: the start never stops on it. `--log` says it once, with the same reason, and the
        // filter in force is info.
        let (control, warnings) = LogControl::start(Some(raw), false);
        assert_eq!(hint(&control.current()), LevelFilter::INFO, "--log {raw}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("--log"), "{warnings:?}");
        assert!(warnings[0].contains(&shown), "{warnings:?}");
        assert!(warnings[0].contains("`info`"), "{warnings:?}");
    }
}

#[test]
fn exporter_still_floors_at_debug_and_follows_a_more_verbose_directive() {
    let exporter = |raw: &str| trace_floor(&console_filter(Some(raw)).expect(raw));
    assert_eq!(exporter("info"), LevelFilter::DEBUG);
    assert_eq!(exporter("off"), LevelFilter::DEBUG);
    assert_eq!(exporter("busbar=warn"), LevelFilter::DEBUG);
    assert_eq!(exporter("trace"), LevelFilter::TRACE);
    assert_eq!(exporter("info,busbar::proxy=trace"), LevelFilter::TRACE);
}

#[test]
fn the_console_filter_stays_on_its_layer_so_exporter_sees_debug_spans() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;

    let exporter_side = SpanCapture::default();
    {
        let console = console_filter(Some("busbar=warn")).expect("valid");
        let subscriber = tracing_subscriber::registry()
            .with(SpanCapture::default().with_filter(console))
            .with(exporter_side.clone().with_filter(LevelFilter::DEBUG));
        let _g = tracing::subscriber::set_default(subscriber);
        let _s = tracing::debug_span!(target: "busbar::proxy::engine", "forward").entered();
    }
    assert_eq!(
        *exporter_side.0.lock().unwrap(),
        vec!["forward".to_string()]
    );
}

/// DEPENDENCY-LADDER C6 (percent-encoding) pins every escape shape before the hand decoder goes:
/// upper and lower hex, a `%` short of two hex digits (also at the very end), no `+` rule here,
/// and the whole input kept when the decoded bytes are not UTF-8.
#[test]
fn percent_decode_pins_every_escape_shape_before_the_crate_swap() {
    for (encoded, decoded) in [
        ("", ""),
        ("plain", "plain"),
        ("a%2Fb", "a/b"),
        ("a%2fb", "a/b"),
        ("%41%42", "AB"),
        ("%4", "%4"),
        ("100%", "100%"),
        ("%%41", "%A"),
        ("%zz", "%zz"),
        ("%4g", "%4g"),
        ("a+b", "a+b"),
        ("%2B", "+"),
        ("%C3%A9", "\u{e9}"),
        ("%e9", "%e9"),
        ("%00", "\0"),
    ] {
        assert_eq!(percent_decode(encoded), decoded, "{encoded:?}");
    }
}

// UD-45: one logging surface in Busbar's own terms. `log:` in the configuration is the source of
// truth and reloads; `--log` overrides it for one run; `RUST_LOG` is never read; a filter that does
// not read warns once and never stops anything.

/// The configured view a generation built from `text` carries: `log:` through the document read,
/// `resolve` and the readback projection, as boot and every reload build it.
fn generation_view(text: &str) -> crate::config::readback::ConfiguredView {
    let deploy = crate::config::deploy_from_yaml_str(text, &crate::config::Grammar::empty())
        .expect("the document reads");
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("the document resolves");
    crate::config::readback::ConfiguredView::from_root(&cfg, &crate::config::PluginsCfg::default())
}

const DOC: &str = "providers: {}\n";

#[test]
fn log_filter_key_in_the_config_yields_that_filter() {
    let view = generation_view(&format!("{DOC}log: debug\n"));
    assert_eq!(view.configured_log(), Some("debug"));
    let (control, warnings) = LogControl::start(None, false);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        hint(&control.current()),
        LevelFilter::INFO,
        "before the config"
    );
    assert_eq!(control.apply_configured(view.configured_log()), None);
    assert_eq!(hint(&control.current()), LevelFilter::DEBUG);
    let shown = control.view(view.configured_log());
    assert_eq!(shown.configured.as_deref(), Some("debug"));
    assert_eq!(shown.in_force, "debug");
    assert_eq!(shown.source, "config");
    assert!(!shown.flag_overrides);
    // The admin configuration read carries the section.
    let section = &view.sections["log"];
    assert_eq!(section["configured"], "debug", "{section}");
    // Absent is info, and says nothing.
    let absent = generation_view(DOC);
    assert_eq!(absent.configured_log(), None);
    assert_eq!(log_view(None).in_force, "info");
}

#[test]
fn log_filter_flag_overrides_the_key_and_a_reload_does_not_replace_it() {
    let (control, warnings) = LogControl::start(Some("warn"), false);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(hint(&control.current()), LevelFilter::WARN);
    for configured in ["debug", "trace", "debgu"] {
        assert_eq!(
            control.apply_configured(Some(configured)),
            None,
            "{configured}"
        );
        assert_eq!(hint(&control.current()), LevelFilter::WARN, "{configured}");
    }
    let shown = control.view(Some("trace"));
    assert_eq!(shown.in_force, "warn");
    assert_eq!(shown.source, "flag");
    assert!(shown.flag_overrides);
}

#[test]
fn log_filter_reload_without_the_flag_changes_the_filter_in_force() {
    let (control, _) = LogControl::start(None, false);
    assert_eq!(control.apply_configured(Some("info")), None);
    assert_eq!(hint(&control.current()), LevelFilter::INFO);
    assert_eq!(control.apply_configured(Some("debug")), None);
    assert_eq!(hint(&control.current()), LevelFilter::DEBUG);
    assert_eq!(control.view(Some("debug")).in_force, "debug");
    // Removing the key is info again.
    assert_eq!(control.apply_configured(None), None);
    assert_eq!(hint(&control.current()), LevelFilter::INFO);
    assert_eq!(control.view(None).source, "default");
}

#[test]
fn log_filter_ignores_rust_log_and_says_so_once_without_its_value() {
    let (control, warnings) = LogControl::start(None, true);
    assert_eq!(hint(&control.current()), LevelFilter::INFO);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let line = &warnings[0];
    assert!(line.contains("RUST_LOG"), "{line}");
    assert!(line.contains("--log"), "{line}");
    assert!(line.contains("`log:`"), "{line}");
    // With the flag the variable is still only named, never read.
    let (control, warnings) = LogControl::start(Some("error"), true);
    assert_eq!(hint(&control.current()), LevelFilter::ERROR);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

#[test]
fn log_filter_misspelt_key_is_info_and_one_warning_and_the_boot_proceeds() {
    let view = generation_view(&format!("{DOC}log: debgu\n"));
    assert_eq!(
        view.configured_log(),
        Some("debgu"),
        "the document is not refused"
    );
    let (control, _) = LogControl::start(None, false);
    let warning = control
        .apply_configured(view.configured_log())
        .expect("one warning");
    assert!(warning.contains("`log:`"), "{warning}");
    assert!(warning.contains("\"debgu\""), "{warning}");
    assert!(warning.contains("busbar=debug"), "{warning}");
    assert!(warning.contains("`info`"), "{warning}");
    assert_eq!(hint(&control.current()), LevelFilter::INFO);
    // The same value on the next publication is not said again.
    assert_eq!(control.apply_configured(view.configured_log()), None);
}

#[test]
fn log_filter_bad_reload_keeps_the_previous_filter() {
    let (control, _) = LogControl::start(None, false);
    assert_eq!(control.apply_configured(Some("busbar=debug")), None);
    let warning = control
        .apply_configured(Some("busbar=loud"))
        .expect("one warning");
    assert!(warning.contains("`busbar=debug`"), "{warning}");
    assert_eq!(hint(&control.current()), LevelFilter::DEBUG);
    assert_eq!(control.view(Some("busbar=loud")).in_force, "busbar=debug");
}

/// The swap reaches a live subscriber: the same callsite, skipped under info, is written once the
/// configuration says debug, because the swap rebuilds the cached callsite interest.
#[test]
fn log_filter_swap_reaches_the_live_console_layer() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;

    #[derive(Clone, Default)]
    struct Count(std::sync::Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Count {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (control, _) = LogControl::start(None, false);
    let seen = Count::default();
    let subscriber =
        tracing_subscriber::registry().with(seen.clone().with_filter(control.filter()));
    let _g = tracing::subscriber::set_default(subscriber);
    let probe = || tracing::debug!(target: "busbar::log_filter_probe", "probe");
    probe();
    assert_eq!(seen.0.load(Ordering::Relaxed), 0, "info skips debug");
    assert_eq!(control.apply_configured(Some("debug")), None);
    probe();
    assert_eq!(
        seen.0.load(Ordering::Relaxed),
        1,
        "debug is written after the swap"
    );
    assert_eq!(control.apply_configured(Some("warn")), None);
    probe();
    assert_eq!(seen.0.load(Ordering::Relaxed), 1, "warn skips it again");
}
