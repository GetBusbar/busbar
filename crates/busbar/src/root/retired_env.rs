// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The launch variables 1.5.5 read and 1.6.0 retired (BUSBAR-3029). An old launcher is
//! converted, never refused: boot and `--validate` say one line for each one set
//! ([`check_launch_env`]), before migrating or loading config, and the start goes on.
use std::ffi::OsString;

/// What 1.6 does with a retired launch variable that is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carry {
    /// Read as 1.5.5 read it: the providers catalog path, as `--providers` takes it, when the
    /// command line names none ([`providers_path`]).
    ProvidersPath,
    /// Read as 1.5.5 read it (`0` or empty is off, anything else on) and applied over the
    /// configuration key it names ([`upstream_flags`]).
    UpstreamFlag,
    /// Read as 1.5.5 read it (a positive integer, else not read) and ordered around
    /// `advanced.worker_threads` as 1.5.5 ordered it: the first worker variable in the table wins
    /// over the key, the second only stands in for an unset key ([`worker_counts`]).
    WorkerCount,
}

/// Launch env vars 1.6.0 retired. The ONLY place in the workspace that spells their names
/// (law: `dist/default/tests/retired_env_single_source.rs` and this file's tests).
pub(crate) struct Retired {
    pub name: &'static str,
    /// An empty BUSBAR_PROVIDERS selected nothing in 1.5.5, so it counts as unset.
    pub empty_is_unset: bool,
    pub carry: Carry,
    /// What the engine does with it, and what to write instead.
    pub line: &'static str,
}

pub(crate) const RETIRED_LAUNCH_ENV: [Retired; 5] = [
    Retired {
        name: "BUSBAR_PROVIDERS",
        empty_is_unset: true,
        carry: Carry::ProvidersPath,
        line: "read as the providers catalog path, as 1.5.5 read it, unless --providers names one; \
               set `providers_file:` in config.yaml (default: providers.yaml beside config.yaml) or \
               pass --providers, then remove it from the launcher",
    },
    Retired {
        name: "BUSBAR_WORKER_THREADS",
        empty_is_unset: false,
        carry: Carry::WorkerCount,
        line: "chooses the data-plane worker count, as 1.5.5 ordered it: it wins over \
               `advanced.worker_threads`; set that key in config.yaml, then remove it from the \
               launcher",
    },
    Retired {
        name: "TOKIO_WORKER_THREADS",
        empty_is_unset: false,
        carry: Carry::WorkerCount,
        line: "chooses the data-plane worker count when `advanced.worker_threads` is unset, as \
               1.5.5 ordered it; set that key in config.yaml, then remove it from the launcher",
    },
    Retired {
        name: "BUSBAR_UPSTREAM_HTTP1_ONLY",
        empty_is_unset: false,
        carry: Carry::UpstreamFlag,
        line: "applied over `outbound.http1_only`, as 1.5.5 applied it; set that key in \
               config.yaml, then remove it from the launcher",
    },
    Retired {
        name: "BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE",
        empty_is_unset: false,
        carry: Carry::UpstreamFlag,
        line: "applied over `outbound.h2_prior_knowledge`, as 1.5.5 applied it; set that key in \
               config.yaml, then remove it from the launcher",
    },
];

fn set(r: &Retired, env: &impl Fn(&str) -> Option<OsString>) -> Option<OsString> {
    env(r.name).filter(|v| !(r.empty_is_unset && v.is_empty()))
}

/// What a worker variable that is set but not a positive integer is said to do, as 1.5.5 said it
/// (warned, not read, the next source decides), never echoing its value.
pub(crate) const WORKER_COUNT_NOT_READ: &str =
    "does not read it: it is not a positive integer, so the next source in the order 1.5.5 used \
     chooses the data-plane worker count; set `advanced.worker_threads` in config.yaml, then \
     remove it from the launcher";

/// A worker variable's count, as 1.5.5 read it: a positive integer (surrounding spaces allowed),
/// else `None` (not read; the next source decides).
fn worker_count(value: &std::ffi::OsStr) -> Option<std::num::NonZeroUsize> {
    value.to_str()?.trim().parse().ok()
}

/// One line for every set retired variable, naming what the engine does with it and never
/// echoing its value. Nothing here refuses a start.
pub(crate) fn check_launch_env(env: impl Fn(&str) -> Option<OsString>) -> Vec<String> {
    RETIRED_LAUNCH_ENV
        .iter()
        .filter_map(|r| set(r, &env).map(|value| (r, value)))
        .map(|(r, value)| {
            let line = match r.carry {
                Carry::WorkerCount if worker_count(&value).is_none() => WORKER_COUNT_NOT_READ,
                _ => r.line,
            };
            format!(
                "{code}: {name} is set; busbar 1.6 {line}.",
                code = busbar_kernel::diagnostics::RETIRED_ENV_VAR_IGNORED.banner(),
                name = r.name,
            )
        })
        .collect()
}

/// The launcher's two worker counts, as 1.5.5 read them, in table order: `(first, second)`, each
/// `None` when unset or not a positive integer. The first wins over `advanced.worker_threads`, the
/// second stands in for an unset key: `config::sections::data_workers_for(first, key, second)`.
pub(crate) fn worker_counts(
    env: impl Fn(&str) -> Option<OsString>,
) -> (
    Option<std::num::NonZeroUsize>,
    Option<std::num::NonZeroUsize>,
) {
    let mut counts = RETIRED_LAUNCH_ENV
        .iter()
        .filter(|r| r.carry == Carry::WorkerCount)
        .map(|r| set(r, &env).as_deref().and_then(worker_count));
    let first = counts.next().flatten();
    let second = counts.next().flatten();
    (first, second)
}

/// What boot says once when a stated worker count is held to the cap: the source (the variable's
/// name, or the key), what it stated and what runs. Never a secret: a count is not one.
pub(crate) fn worker_count_held_line(
    source: busbar_kernel::config::sections::WorkerSource,
    stated: usize,
) -> String {
    use busbar_kernel::config::sections::WorkerSource;
    let mut names = RETIRED_LAUNCH_ENV
        .iter()
        .filter(|r| r.carry == Carry::WorkerCount)
        .map(|r| r.name);
    let (first, second) = (names.next().unwrap_or(""), names.next().unwrap_or(""));
    let name = match source {
        WorkerSource::Launch => first,
        WorkerSource::Key => "advanced.worker_threads",
        WorkerSource::Fallback => second,
    };
    let cap = busbar_kernel::config::sections::MAX_WORKER_THREADS;
    format!("{name} stated {stated}, running {cap}: one engine runs at most {cap} data workers")
}

/// The name of the retired variable that selects the providers catalog, for the migration's facts.
pub(crate) fn providers_env_name() -> Option<&'static str> {
    RETIRED_LAUNCH_ENV
        .iter()
        .find(|r| r.carry == Carry::ProvidersPath)
        .map(|r| r.name)
}

/// The providers catalog path a launcher's retired variable names, as 1.5.5 read it.
pub(crate) fn providers_path(env: impl Fn(&str) -> Option<OsString>) -> Option<String> {
    RETIRED_LAUNCH_ENV
        .iter()
        .find(|r| r.carry == Carry::ProvidersPath)
        .and_then(|r| set(r, &env))
        .map(|v| v.to_string_lossy().into_owned())
}

/// The names of the retired variables that carry an upstream protocol flag, in table order. The
/// admin config tree reports them as process inputs.
pub(crate) fn upstream_flag_names() -> impl Iterator<Item = &'static str> {
    RETIRED_LAUNCH_ENV
        .iter()
        .filter(|r| r.carry == Carry::UpstreamFlag)
        .map(|r| r.name)
}

/// The upstream protocol flags with a launcher's retired variables applied over the configured
/// values, as 1.5.5 applied them (`0` or empty is off, anything else on): `(http1_only,
/// h2_prior_knowledge)`.
pub(crate) fn upstream_flags(
    configured: (bool, bool),
    env: impl Fn(&str) -> Option<OsString>,
) -> (bool, bool) {
    let mut flags = RETIRED_LAUNCH_ENV
        .iter()
        .filter(|r| r.carry == Carry::UpstreamFlag)
        .map(|r| env(r.name).map(|v| v != "0" && !v.is_empty()));
    let http1_only = flags.next().flatten().unwrap_or(configured.0);
    let h2_prior_knowledge = flags.next().flatten().unwrap_or(configured.1);
    (http1_only, h2_prior_knowledge)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    /// The data-plane worker count in 1.5.5's order (DT-1 ruling, docs/configuration.md
    /// `advanced.worker_threads`): BUSBAR_WORKER_THREADS > advanced.worker_threads >
    /// TOKIO_WORKER_THREADS > one per core; a variable that is not a positive integer is not read
    /// and the next source decides.
    #[test]
    fn the_worker_variables_choose_the_count_in_the_order_1_5_5_used() {
        use busbar_kernel::config::sections::{data_workers, data_workers_for};
        let key = std::num::NonZeroUsize::new(7);
        let count = |pairs: &[(&str, &str)], key| {
            let (first, second) = worker_counts(env_of(pairs));
            data_workers_for(first, key, second)
        };
        let both = [
            ("BUSBAR_WORKER_THREADS", "4"),
            ("TOKIO_WORKER_THREADS", "3"),
        ];
        assert_eq!(count(&both, key), 4, "the first variable wins over the key");
        assert_eq!(
            count(&[("TOKIO_WORKER_THREADS", "3")], key),
            7,
            "the key wins over the second"
        );
        assert_eq!(
            count(&[("TOKIO_WORKER_THREADS", " 3 ")], None),
            3,
            "the second stands in for an unset key"
        );
        assert_eq!(count(&[], None), data_workers(), "none set: one per core");
        for bad in ["0", "", "-2", "four", "99999999999999999999999"] {
            assert_eq!(
                count(
                    &[
                        ("BUSBAR_WORKER_THREADS", bad),
                        ("TOKIO_WORKER_THREADS", "3")
                    ],
                    key
                ),
                7,
                "{bad:?} is not read: the key decides"
            );
            assert_eq!(
                count(&[("TOKIO_WORKER_THREADS", bad)], None),
                data_workers(),
                "{bad:?} is not read: one per core"
            );
            let lines = check_launch_env(env_of(&[("BUSBAR_WORKER_THREADS", bad)]));
            assert_eq!(lines.len(), 1, "said once: {lines:#?}");
            assert!(lines[0].contains(WORKER_COUNT_NOT_READ), "{}", lines[0]);
            assert!(
                bad.len() < 2 || !lines[0].contains(bad),
                "never echoes the value: {}",
                lines[0]
            );
        }
    }

    /// The owner's rule: an old launcher is converted, never refused. Every retired variable set
    /// is said once, in table order, never echoing its value, and the start goes on.
    #[test]
    fn every_retired_launch_variable_is_said_once_and_never_refuses() {
        let banner = busbar_kernel::diagnostics::RETIRED_ENV_VAR_IGNORED.banner();
        let lines = check_launch_env(env_of(&[
            ("BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE", "1"),
            ("BUSBAR_UPSTREAM_HTTP1_ONLY", ""),
            ("BUSBAR_WORKER_THREADS", "4"),
            ("BUSBAR_PROVIDERS", "/old/providers.yaml"),
            ("TOKIO_WORKER_THREADS", "3"),
        ]));
        assert_eq!(lines.len(), RETIRED_LAUNCH_ENV.len(), "{lines:#?}");
        for (line, retired) in lines.iter().zip(&RETIRED_LAUNCH_ENV) {
            assert!(
                line.starts_with(&format!("{banner}: {} is set; ", retired.name)),
                "{line}"
            );
            assert!(line.contains(retired.line), "{line}");
            assert!(
                !line.contains("/old/providers.yaml"),
                "never echoes the value: {line}"
            );
        }
        assert!(check_launch_env(env_of(&[])).is_empty());
        assert!(
            check_launch_env(env_of(&[("BUSBAR_PROVIDERS", "")])).is_empty(),
            "an empty BUSBAR_PROVIDERS selected nothing"
        );
    }

    /// 1.5.5 read BUSBAR_PROVIDERS as the catalog path; an empty one selected nothing.
    #[test]
    fn the_providers_variable_is_the_catalog_path_as_1_5_5_read_it() {
        assert_eq!(
            providers_path(env_of(&[("BUSBAR_PROVIDERS", "/old/providers.yaml")])).as_deref(),
            Some("/old/providers.yaml")
        );
        assert_eq!(providers_path(env_of(&[("BUSBAR_PROVIDERS", "")])), None);
        assert_eq!(providers_path(env_of(&[])), None);
    }

    /// 1.5.5 applied the two upstream variables over the configuration: `0` or empty is off,
    /// anything else on; unset leaves the configured value.
    #[test]
    fn the_upstream_variables_apply_over_the_configuration_as_1_5_5_applied_them() {
        assert_eq!(upstream_flags((true, true), env_of(&[])), (true, true));
        assert_eq!(
            upstream_flags(
                (false, true),
                env_of(&[
                    ("BUSBAR_UPSTREAM_HTTP1_ONLY", "1"),
                    ("BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE", "0"),
                ])
            ),
            (true, false)
        );
        assert_eq!(
            upstream_flags(
                (true, false),
                env_of(&[
                    ("BUSBAR_UPSTREAM_HTTP1_ONLY", ""),
                    ("BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE", "yes"),
                ])
            ),
            (false, true)
        );
    }

    /// Every `"..."` literal in `source` (line comments skipped) that contains `BUSBAR_`, with
    /// the line it starts on.
    fn busbar_literals(source: &str) -> Vec<(String, &str)> {
        let lines: Vec<&str> = source.lines().collect();
        let mut found = Vec::new();
        let mut chars = source.char_indices().peekable();
        let mut line = 0;
        while let Some((_, c)) = chars.next() {
            match c {
                '\n' => line += 1,
                '/' if chars.peek().is_some_and(|(_, n)| *n == '/') => {
                    for (_, n) in chars.by_ref() {
                        if n == '\n' {
                            line += 1;
                            break;
                        }
                    }
                }
                '"' => {
                    let start_line = line;
                    let mut literal = String::new();
                    while let Some((_, n)) = chars.next() {
                        match n {
                            '"' => break,
                            '\\' => {
                                if let Some((_, escaped)) = chars.next() {
                                    if escaped == '\n' {
                                        line += 1;
                                    }
                                    literal.push(escaped);
                                }
                            }
                            '\n' => {
                                line += 1;
                                literal.push(n);
                            }
                            _ => literal.push(n),
                        }
                    }
                    if literal.contains("BUSBAR_") {
                        found.push((literal, lines[start_line]));
                    }
                }
                _ => {}
            }
        }
        found
    }

    #[test]
    fn retired_names_are_spelled_only_in_the_retired_table() {
        let source = include_str!("retired_env.rs");
        let production = &source[..source
            .find("\n#[cfg(test)]\nmod tests")
            .expect("this file has a test tail")];
        let literals = busbar_literals(production);
        let mut spelled: Vec<&str> = literals.iter().map(|(text, _)| text.as_str()).collect();
        spelled.sort();
        let mut table: Vec<&str> = RETIRED_LAUNCH_ENV
            .iter()
            .map(|r| r.name)
            .filter(|name| name.starts_with("BUSBAR_"))
            .collect();
        table.sort();
        assert_eq!(
            spelled, table,
            "every BUSBAR_ literal outside the tests is one RETIRED_LAUNCH_ENV name, each once"
        );
        for (text, line) in &literals {
            assert!(
                line.trim_start().starts_with("name:"),
                "{text} is spelled outside a RETIRED_LAUNCH_ENV `name:` field: {line}"
            );
        }
    }

    #[test]
    fn the_literal_scanner_finds_planted_names() {
        let planted = "// \"BUSBAR_IN_A_COMMENT\"\nlet a = env(\"BUSBAR_NEW_KNOB\");\nif x == \"BUSBAR_PROVIDERS\" {}\nlet b = \"other\";\n";
        let found: Vec<String> = busbar_literals(planted)
            .into_iter()
            .map(|(text, _)| text)
            .collect();
        assert_eq!(found, ["BUSBAR_NEW_KNOB", "BUSBAR_PROVIDERS"]);
    }
}
