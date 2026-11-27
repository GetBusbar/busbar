// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn percent_decode(s: &str) -> String {
    String::from_utf8(busbar_contract::net::percent_decoded_bytes(s))
        .unwrap_or_else(|_| s.to_owned())
}

pub const HOTPATH_LEVEL: tracing::Level = tracing::Level::DEBUG;

/// Whether any subscriber layer may record at [`HOTPATH_LEVEL`]: the one global max-level load
/// every disabled `debug!` already performs. Gate debug-only work (clock reads, field values) on it.
#[inline]
#[must_use]
pub fn hotpath_enabled() -> bool {
    tracing::level_filters::LevelFilter::current() >= HOTPATH_LEVEL
}

/// One log event that carries plugin text (IF §12.16 round 34, PLUGIN-ERROR-CODES §2.6). `message` is core's own
/// words. The plugin's text is a plain `&str` field `text` (never `message`, never `%` or `?`), so the stock `fmt`
/// formatter writes it with `{:?}`: one quoted value with `"`, `\`, `\n`, `\r`, `\t` and other controls escaped,
/// which cannot open a new field or line. On a text line `text` is the joined `"{code}: {text}"`; `plugin_diag`
/// is a second plain field, present only with a code. `kind` and `instance` name the instance in operator
/// vocabulary. No custom formatter is installed: this path is the whole rule.
pub fn plugin_text(
    level: tracing::Level,
    kind: &str,
    instance: &str,
    message: &str,
    text: &crate::plugin_text::PluginText,
) {
    let joined = text.to_string();
    let joined = joined.as_str();
    let diag = text.code.map(|code| code.to_string());
    macro_rules! emit {
        ($level:ident) => {
            match diag.as_deref() {
                Some(plugin_diag) => {
                    tracing::$level!(kind, instance, plugin_diag, text = joined, "{message}")
                }
                None => tracing::$level!(kind, instance, text = joined, "{message}"),
            }
        };
    }
    match level {
        tracing::Level::ERROR => emit!(error),
        tracing::Level::WARN => emit!(warn),
        tracing::Level::INFO => emit!(info),
        tracing::Level::DEBUG => emit!(debug),
        _ => emit!(trace),
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod plugin_text_tests {
    use crate::plugin_text::{PluginCode, PluginText};
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured(f: impl FnOnce()) -> String {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = lines
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).expect("utf-8 log")
    }

    const SENT: &str = "  BUSBAR-6013 bad\tthing\nx\x1b[2K";

    /// PLUGIN-ERROR-CODES T1b: one line; `plugin_diag` and the joined `text` in the stock formatter's Debug
    /// spelling; core's own message unchanged.
    #[test]
    fn plugin_text_escaped_on_text_lines() {
        let t = PluginText::new(
            Some(PluginCode {
                plugin: "acme-store",
                number: 3,
            }),
            SENT,
        );
        let out = captured(|| {
            super::plugin_text(tracing::Level::WARN, "store", "main", "open refused", &t);
        });
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("open refused"), "{out}");
        assert!(
            out.contains(r#"plugin_diag="BUSBAR-acme-store-0003""#),
            "{out}"
        );
        assert!(
            out.contains(r#"text="BUSBAR-acme-store-0003:   BUSBAR-6013 bad\tthing\nx\u{1b}[2K""#),
            "{out}"
        );
        assert!(out.contains(r#"kind="store""#), "{out}");
        assert!(out.contains(r#"instance="main""#), "{out}");
    }

    /// T1b/T2: a no-code text that imitates a field writes no `plugin_diag` field outside the quoted value, and a
    /// quote or backslash it sends is escaped.
    #[test]
    fn a_no_code_text_cannot_forge_a_field() {
        let t = PluginText::new(None, "x plugin_diag=\"BUSBAR-4013\" \\ end");
        let out = captured(|| {
            super::plugin_text(tracing::Level::ERROR, "auth", "sso", "verify failed", &t);
        });
        assert_eq!(out.lines().count(), 1, "{out}");
        let quoted = r#"text="x plugin_diag=\"BUSBAR-4013\" \\ end""#;
        assert!(out.contains(quoted), "{out}");
        let outside = out.replacen(quoted, "", 1);
        assert!(!outside.contains("plugin_diag"), "{out}");
    }
}

/// A log filter (`log:` or `--log`) that could not be read. It is never fatal: the caller warns
/// once, naming where the value came from, and keeps a filter it can read (`info` at boot, the
/// filter already in force on a reload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError {
    value: String,
    why: String,
}

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} is not a log filter: {}. A filter is one level (off, error, warn, info, debug, \
             trace) or comma-separated target=level directives with at most one bare level, e.g. \
             busbar=debug,hyper=warn",
            self.value, self.why
        )
    }
}

impl std::error::Error for FilterError {}

/// Why the stderr subscriber was not installed: a global subscriber was already in place.
#[derive(Debug)]
pub struct LoggingError(tracing::subscriber::SetGlobalDefaultError);

impl std::fmt::Display for LoggingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tracing subscriber already initialized: {}", self.0)
    }
}

impl std::error::Error for LoggingError {}

/// Read one console log filter, the grammar `log:` and `--log` share.
///
/// * absent, empty or blank: `info`.
/// * one bare level word (`debug`, `WARN`, `3`, `off`): that level for every target (the 1.5.x
///   level reading, which also took `Level` digits `1`..`5`); `off`/`0` are honoured.
/// * comma-separated directives (`busbar=debug,hyper=warn`, `warn,busbar::request=debug`): a
///   per-target filter. A bare level among them sets the level of every target no directive
///   names; with none, that level is `info`, so naming one target never silences the rest.
///
/// Anything else is an error. A bare word that is not a level is refused rather than read as
/// "this target at trace" (the `tracing-subscriber` reading), because a misspelt level (`debgu`)
/// would otherwise silently turn every other target off.
///
/// The filter is a [`Targets`](tracing_subscriber::filter::Targets): a static per-target table, so
/// each callsite's interest is decided once and cached until the filter is replaced (no per-event
/// matching, no span or field directives, no regex).
pub fn console_filter(
    raw: Option<&str>,
) -> Result<tracing_subscriber::filter::Targets, FilterError> {
    use tracing_subscriber::filter::{LevelFilter, Targets};
    let err = |why: String| FilterError {
        value: raw.unwrap_or_default().to_string(),
        why,
    };
    let raw = raw.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Ok(info_filter());
    }
    let mut default: Option<LevelFilter> = None;
    let mut targets = Targets::new();
    for part in raw.split(',').map(str::trim) {
        if part.is_empty() {
            return Err(err("it has an empty directive".to_string()));
        }
        match part.split_once('=') {
            None => {
                let level = part.parse::<LevelFilter>().map_err(|_| {
                    err(format!(
                        "`{part}` is not a level (to name a target, write `{part}=<level>`)"
                    ))
                })?;
                if default.replace(level).is_some() {
                    return Err(err("it names more than one default level".to_string()));
                }
            }
            Some((target, level)) => {
                let (target, level) = (target.trim(), level.trim());
                if target.is_empty() || target.contains(['[', ']', '{', '}', '=', ' ']) {
                    return Err(err(format!(
                        "`{part}` does not name a target (span and field directives are not \
                         supported)"
                    )));
                }
                let level = match level.parse::<LevelFilter>() {
                    Ok(parsed) if !level.is_empty() => parsed,
                    _ => return Err(err(format!("`{level}` in `{part}` is not a level"))),
                };
                targets = targets.with_target(target, level);
            }
        }
    }
    Ok(targets.with_default(default.unwrap_or(LevelFilter::INFO)))
}

/// `info` for every target: the filter when nothing names one, and the fallback for one that does
/// not read.
fn info_filter() -> tracing_subscriber::filter::Targets {
    tracing_subscriber::filter::Targets::new()
        .with_default(tracing_subscriber::filter::LevelFilter::INFO)
}

/// The filter text as the operator wrote it, trimmed; `info` when blank or absent.
fn shown(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|raw| !raw.is_empty()) {
        Some(raw) => raw.to_owned(),
        None => DEFAULT_FILTER.to_owned(),
    }
}

/// The trace export's level for a console filter: the console's most verbose level, floored at
/// `DEBUG`, so the export never trails the console and always sees the hot-path spans.
fn trace_floor(
    console: &tracing_subscriber::filter::Targets,
) -> tracing_subscriber::filter::LevelFilter {
    use tracing_subscriber::filter::LevelFilter;
    tracing_subscriber::layer::Filter::<tracing_subscriber::Registry>::max_level_hint(console)
        .unwrap_or(LevelFilter::TRACE)
        .max(LevelFilter::DEBUG)
}

/// The filter used when neither `--log` nor `log:` names one.
const DEFAULT_FILTER: &str = "info";

/// The toolchain variable Busbar no longer reads. Only whether it is set is looked at; its value
/// is never read or echoed.
const RUST_LOG: &str = "RUST_LOG";

/// The one line a start says when `RUST_LOG` is set.
const RUST_LOG_IGNORED: &str = "RUST_LOG is set and is ignored: Busbar does not read it. Set the \
     log filter with `log:` in config.yaml (reloadable) or `--log <filter>` for one run";

/// The one line a filter that does not read is said with: where it came from, why, and the filter
/// that stays in force.
fn not_used(origin: &str, error: &FilterError, kept: &str) -> String {
    format!("the log filter from {origin} is not used: {error}. The filter in force is `{kept}`")
}

/// Where the console filter in force came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogSource {
    /// Nothing named one (or the one named did not read at boot): `info`.
    Default,
    /// The configuration's `log:`.
    Config,
    /// This run's `--log`.
    Flag,
}

impl LogSource {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Config => "config",
            Self::Flag => "flag",
        }
    }
}

/// The admin configuration read's `log` section: the generation's `log:` as written, the filter
/// in force now, where that came from, and whether this run's `--log` overrides `log:`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct LogView {
    pub configured: Option<String>,
    pub in_force: String,
    pub source: &'static str,
    pub flag_overrides: bool,
}

/// The console layer's filter: the [`Targets`](tracing_subscriber::filter::Targets) in force,
/// swapped whole by [`LogControl`]. Each read is one atomic load; callsite interest stays cached
/// until a swap rebuilds it.
#[derive(Clone)]
struct LiveFilter(std::sync::Arc<arc_swap::ArcSwap<tracing_subscriber::filter::Targets>>);

impl<S> tracing_subscriber::layer::Filter<S> for LiveFilter {
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        tracing_subscriber::layer::Filter::<S>::enabled(&**self.0.load(), meta, cx)
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing_subscriber::layer::Filter::<S>::callsite_enabled(&**self.0.load(), meta)
    }

    fn max_level_hint(&self) -> Option<tracing_subscriber::filter::LevelFilter> {
        tracing_subscriber::layer::Filter::<S>::max_level_hint(&**self.0.load())
    }
}

/// What the filter in force is and where it came from.
struct InForce {
    text: String,
    source: LogSource,
    /// The last `log:` value applied (or judged and refused), so an unchanged value is neither
    /// re-parsed nor re-warned on every publication.
    configured: Option<String>,
}

/// The process's one console log filter: `--log` for the whole run when given, else the
/// configuration's `log:` as each generation is published, else `info`. A filter that does not
/// read never stops anything: it is said once and the filter in force stays.
pub struct LogControl {
    live: std::sync::Arc<arc_swap::ArcSwap<tracing_subscriber::filter::Targets>>,
    flag: bool,
    state: std::sync::Mutex<InForce>,
}

impl LogControl {
    /// The filter a start installs before any configuration is read, and the lines to say once
    /// the subscriber is live: `--log` when given (a bad one is `info`), else `info`. `rust_log_set`
    /// says whether `RUST_LOG` is in the environment; it is never read as a filter.
    #[must_use]
    pub fn start(flag: Option<&str>, rust_log_set: bool) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        if rust_log_set {
            warnings.push(RUST_LOG_IGNORED.to_owned());
        }
        let (targets, text, source) = match flag {
            None => (info_filter(), DEFAULT_FILTER.to_owned(), LogSource::Default),
            Some(raw) => match console_filter(Some(raw)) {
                Ok(targets) => (targets, shown(Some(raw)), LogSource::Flag),
                Err(error) => {
                    warnings.push(not_used("--log", &error, DEFAULT_FILTER));
                    (info_filter(), DEFAULT_FILTER.to_owned(), LogSource::Flag)
                }
            },
        };
        let control = Self {
            live: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(targets)),
            flag: flag.is_some(),
            state: std::sync::Mutex::new(InForce {
                text,
                source,
                configured: None,
            }),
        };
        (control, warnings)
    }

    /// The filter in force now.
    #[must_use]
    pub fn current(&self) -> std::sync::Arc<tracing_subscriber::filter::Targets> {
        self.live.load_full()
    }

    /// The console layer's filter, following every later swap.
    fn filter(&self) -> LiveFilter {
        LiveFilter(std::sync::Arc::clone(&self.live))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, InForce> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Apply a published generation's `log:`. With `--log` given nothing changes. An unchanged
    /// value does nothing; a changed one that reads is installed at once; one that does not read
    /// keeps the filter in force and returns the one line to say.
    pub fn apply_configured(&self, configured: Option<&str>) -> Option<String> {
        let mut state = self.state();
        if state.configured.as_deref() == configured {
            return None;
        }
        state.configured = configured.map(str::to_owned);
        if self.flag {
            return None;
        }
        match console_filter(configured) {
            Ok(targets) => {
                let text = shown(configured);
                let source = if configured.is_some_and(|raw| !raw.trim().is_empty()) {
                    LogSource::Config
                } else {
                    LogSource::Default
                };
                if text != state.text || source != state.source {
                    self.live.store(std::sync::Arc::new(targets));
                    tracing::callsite::rebuild_interest_cache();
                }
                state.text = text;
                state.source = source;
                None
            }
            Err(error) => Some(not_used("`log:`", &error, &state.text)),
        }
    }

    /// The `log` section for a generation configured with `configured`.
    #[must_use]
    pub fn view(&self, configured: Option<&str>) -> LogView {
        let state = self.state();
        LogView {
            configured: configured.map(str::to_owned),
            in_force: state.text.clone(),
            source: state.source.word(),
            flag_overrides: self.flag,
        }
    }
}

/// The process's console filter, set once by [`init_logging`].
static LOG: std::sync::OnceLock<LogControl> = std::sync::OnceLock::new();

/// The `log` section of the admin configuration read. Without a live subscriber (`--validate`, a
/// test) it states what `configured` would put in force.
#[must_use]
pub fn log_view(configured: Option<&str>) -> LogView {
    if let Some(control) = LOG.get() {
        return control.view(configured);
    }
    let (in_force, source) = match console_filter(configured) {
        Ok(_) if configured.is_some_and(|raw| !raw.trim().is_empty()) => {
            (shown(configured), LogSource::Config)
        }
        _ => (DEFAULT_FILTER.to_owned(), LogSource::Default),
    };
    LogView {
        configured: configured.map(str::to_owned),
        in_force,
        source: source.word(),
        flag_overrides: false,
    }
}

/// Apply a published generation's `log:` to the live console filter: at boot once the first
/// generation is built, then from the publication applier on every apply and reload.
pub fn apply_configured_log(configured: Option<&str>) {
    if let Some(warning) = LOG
        .get()
        .and_then(|control| control.apply_configured(configured))
    {
        tracing::warn!("{warning}");
    }
}

/// [`apply_configured_log`] for the generation `app` was built from.
pub fn apply_generation_log(app: &crate::state::App) {
    apply_configured_log(
        app.configured_view
            .as_ref()
            .and_then(|view| view.configured_log()),
    );
}

pub fn init_log_bridge() -> Result<(), tracing_log::log::SetLoggerError> {
    tracing_log::LogTracer::init()
}

/// Install the process's one subscriber: a stderr `fmt` layer under the live console filter
/// (`--log` when `flag` is given, else `info` until the configuration's `log:` is applied), and
/// the trace export layer. `RUST_LOG` is never read; when it is set, one warning says so. Logs
/// ALWAYS go to stderr, as in 1.5.5, so stdout is never written by logging and stays free for a
/// plane serving its protocol on stdout (`--stdio`).
pub fn init_logging(
    flag: Option<&str>,
) -> Result<crate::export::traces::TracePublisher, LoggingError> {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;
    let (control, warnings) = LogControl::start(flag, std::env::var_os(RUST_LOG).is_some());
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_filter(control.filter());
    let (export_layer, publisher) = crate::export::traces::dormant(trace_floor(&control.current()));
    let subscriber = tracing_subscriber::registry()
        .with(export_layer)
        .with(fmt_layer);
    tracing::subscriber::set_global_default(subscriber).map_err(LoggingError)?;
    let _ = LOG.set(control);
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    Ok(publisher)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "log_filter_tests.rs"]
mod log_filter_tests;
