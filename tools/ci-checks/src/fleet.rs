// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The fleet manifest checks (IF §15, §17 row X1): `fleet/deps.toml`'s `[min3-closure]` and
//! `plugins.yaml`'s repo list, and C-ALIAS's manifest job. Both files are read line by line: their
//! shape is fixed and this keeps the checks free of a TOML dependency.

use std::collections::BTreeSet;
use std::path::Path;

use super::Outcome;

/// The 35 ported OSS plugin repos (busbar-hook-headroom is discontinued). TCP and stdio are core
/// carriers, not plugins: their two old repos have no entry.
pub(crate) const PORTED_REPOS: usize = 35;
/// Never a plugin: kept in `excluded_repos` with no manifest entry.
pub(crate) const EXCLUDED: [&str; 2] = ["hindsight-hook", "busbar-hook-headroom"];
/// Crates a plugin's normal and build graph may not name (IF §15 rule 1a).
pub(crate) const CLOSURE_FORBIDDEN: [&str; 6] = [
    "busbar-contract",
    "plugin-loader",
    "busbar-kernel",
    "busbar-core-connector",
    "busbar-plugin-abi",
    "busbar-plugin-test",
];

/// One `plugins.yaml` entry.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub repo: String,
    pub alias: Option<String>,
    pub manifest_name: Option<String>,
    pub former_names: Vec<String>,
    /// Third-party crates the plugin consumes through a GetBusbar fork (`port_crates:`).
    pub port_crates: Vec<String>,
    /// The `port_crates` whose fork lives on the GitLab (`gitlab_ports:`).
    pub gitlab_ports: Vec<String>,
    /// The entry's kind (`store`, `plane`, ...).
    pub kind: Option<String>,
    /// The `module:` spellings it no longer answers to.
    pub retired: Vec<String>,
    /// The concept words the plugin declares as its own (its root term, resource kinds, units, protocol
    /// words): the core boundary scan refuses them in core (`boundary.rs`, rule S2).
    pub vocabulary: Vec<String>,
    /// Core's own crate that serves this plugin's protocol (`issuer_crate:`): inside it the entry's
    /// vocabulary is core's word (`boundary.rs`, S2 and S12).
    pub issuer_crate: Option<String>,
    /// The well-known authorization-server paths of that protocol, which core serves (S9).
    pub issuer_paths: Vec<String>,
    /// The well-known protected-resource paths of that protocol, which a plane never states (S7).
    pub resource_paths: Vec<String>,
    /// The names the plugin once gave its provider protocol word (`protocol_word_names:`): S13 reads an
    /// expression so named as one protocol word (`protocol_opaque.rs`).
    pub protocol_word_names: Vec<String>,
    /// The names it once gave a list of them (`protocol_list_names:`, S13).
    pub protocol_list_names: Vec<String>,
}

/// The entries and the excluded repo list of a `plugins.yaml`.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    pub entries: Vec<Entry>,
    pub excluded: Vec<String>,
    /// Core's compound words a plugin's vocabulary word may sit inside (`core_compounds:`).
    pub core_compounds: Vec<String>,
    /// Words core's own kinds define, which S2 leaves to core even where a plugin claims one (`core_kind_words:`,
    /// PM ruling ZERO-WAVE R1).
    pub core_kind_words: Vec<String>,
    /// The plane kind's ABI items that name kinds core owns, which S5 passes by exact identifier
    /// (`core_kind_items:`, designer 1 BOUNDARY-DESIGN-GROUPS G06b).
    pub core_kind_items: Vec<String>,
    /// 1.5.5 customer-contract metric label keys, each `METRIC:key`, which S2 leaves on that metric's macro
    /// (`contract_metric_labels:`, designer 1 BOUNDARY-DESIGN-GROUPS G09c).
    pub contract_metric_labels: Vec<String>,
}

fn strip_comment(value: &str) -> &str {
    match value.find(" #") {
        Some(at) => value[..at].trim(),
        None => value.trim(),
    }
}

fn unquote(value: &str) -> String {
    value
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_string()
}

fn inline_list(value: &str) -> Vec<String> {
    let inner = value.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(unquote)
        .filter(|word| !word.is_empty())
        .collect()
}

pub(crate) fn parse_registry(text: &str) -> Registry {
    let mut registry = Registry::default();
    let mut in_excluded = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent == 0 {
            if let Some(rest) = trimmed.strip_prefix("core_compounds:") {
                registry.core_compounds = inline_list(strip_comment(rest));
            } else if let Some(rest) = trimmed.strip_prefix("core_kind_words:") {
                registry.core_kind_words = inline_list(strip_comment(rest));
            } else if let Some(rest) = trimmed.strip_prefix("core_kind_items:") {
                registry.core_kind_items = inline_list(strip_comment(rest));
            } else if let Some(rest) = trimmed.strip_prefix("contract_metric_labels:") {
                registry.contract_metric_labels = inline_list(strip_comment(rest));
            }
            in_excluded = trimmed.split(':').next() == Some("excluded_repos");
            continue;
        }
        if in_excluded {
            if let Some(item) = trimmed.strip_prefix("- ") {
                registry.excluded.push(unquote(strip_comment(item)));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- repo:") {
            registry.entries.push(Entry {
                repo: unquote(strip_comment(rest)),
                ..Entry::default()
            });
            continue;
        }
        if indent < 4 {
            continue;
        }
        let Some(entry) = registry.entries.last_mut() else {
            continue;
        };
        if let Some(rest) = trimmed.strip_prefix("alias:") {
            entry.alias = Some(unquote(strip_comment(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("manifest_name:") {
            entry.manifest_name = Some(unquote(strip_comment(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("former_names:") {
            entry.former_names = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("port_crates:") {
            entry.port_crates = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("gitlab_ports:") {
            entry.gitlab_ports = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("kind:") {
            entry.kind = Some(unquote(strip_comment(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("retired:") {
            entry.retired = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("vocabulary:") {
            entry.vocabulary = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("issuer_crate:") {
            entry.issuer_crate = Some(unquote(strip_comment(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("issuer_paths:") {
            entry.issuer_paths = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("resource_paths:") {
            entry.resource_paths = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("protocol_word_names:") {
            entry.protocol_word_names = inline_list(strip_comment(rest));
        } else if let Some(rest) = trimmed.strip_prefix("protocol_list_names:") {
            entry.protocol_list_names = inline_list(strip_comment(rest));
        }
    }
    registry
}

/// The `key = value` lines of one `[section]`, comments dropped.
fn toml_section(text: &str, name: &str) -> Vec<(String, String)> {
    let header = format!("[{name}]");
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            inside = trimmed == header;
            continue;
        }
        if !inside || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            out.push((key.trim().to_string(), strip_comment(value).to_string()));
        }
    }
    out
}

/// `fleet/deps.toml`'s MIN-3 closure and `plugins.yaml`'s repo list (IF §15 rules 1a, 1b; WBS X1 row).
pub(crate) fn fleet_findings(deps_toml: &str, plugins_yaml: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let closure = toml_section(deps_toml, "min3-closure");
    if closure.is_empty() {
        findings.push("fleet/deps.toml: no [min3-closure] table".to_string());
    }
    // SDK-CRATE-DESIGN §6: one busbar crate, the sdk; no busbar dev-dependency (busbar-plugin-test is gone).
    if let Some((key, value)) = closure
        .iter()
        .find(|(name, _)| name == "plugin_busbar_dev_dependency")
    {
        findings.push(format!(
            "fleet/deps.toml: [min3-closure] {key} is {value}; a plugin has no busbar dev-dependency (IF §15 rule 1b)"
        ));
    }
    for (key, want) in [
        ("plugin_busbar_dependency", super::plugin_rules::SDK),
        ("helper_busbar_dependency", super::plugin_rules::SDK),
    ] {
        let got = closure.iter().find(|(name, _)| name == key);
        match got {
            Some((_, value)) if unquote(value) == want => {}
            Some((_, value)) => findings.push(format!(
                "fleet/deps.toml: [min3-closure] {key} is {value}, must be \"{want}\""
            )),
            None => findings.push(format!("fleet/deps.toml: [min3-closure] lacks {key}")),
        }
    }
    let forbidden: Vec<String> = closure
        .iter()
        .find(|(name, _)| name == "forbidden_plugin_dependencies")
        .map(|(_, value)| inline_list(value))
        .unwrap_or_default();
    for name in CLOSURE_FORBIDDEN {
        if !forbidden.iter().any(|word| word == name) {
            findings.push(format!(
                "fleet/deps.toml: [min3-closure] forbidden_plugin_dependencies lacks {name}"
            ));
        }
    }

    let registry = parse_registry(plugins_yaml);
    let mut seen = BTreeSet::new();
    for entry in &registry.entries {
        if !seen.insert(entry.repo.clone()) {
            findings.push(format!("plugins.yaml: repo {} appears twice", entry.repo));
        }
        if EXCLUDED.contains(&entry.repo.as_str()) {
            findings.push(format!(
                "plugins.yaml: {} is excluded and must have no manifest entry",
                entry.repo
            ));
        }
    }
    for name in EXCLUDED {
        if !registry.excluded.iter().any(|word| word == name) {
            findings.push(format!("plugins.yaml: excluded_repos lacks {name}"));
        }
    }
    let ported = registry.entries.len();
    if ported != PORTED_REPOS {
        findings.push(format!(
            "plugins.yaml: {ported} ported repos, the MIN-3 fleet is {PORTED_REPOS}"
        ));
    }
    findings
}

/// The words a first-party plugin answers to: repo, manifest name, alias and former names of every
/// entry (the §15.8 core scan's word list; the enterprise stamps are added from `extra`).
pub(crate) fn plugin_words(plugins_yaml: &str, extra: &str) -> BTreeSet<String> {
    let mut words = BTreeSet::new();
    for entry in parse_registry(plugins_yaml).entries {
        words.insert(entry.repo);
        words.extend(entry.alias);
        words.extend(entry.manifest_name);
        words.extend(entry.former_names);
    }
    for line in extra.lines() {
        let word = line.trim();
        if !word.is_empty() && !word.starts_with('#') {
            words.insert(word.to_string());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The registry's `vocabulary:` lists (ARCH-PLAN §4, DESIGN-REFINE R15): every plane entry declares one, and no
/// word is claimed by two entries, names one of core's kinds or is a core word. Words compare normalized
/// (`root_term` is `root-term`).
pub(crate) fn vocabulary_findings(plugins_yaml: &str) -> Vec<String> {
    use super::boundary::{normalize, CORE_WORDS};
    let mut findings = Vec::new();
    let mut owner: std::collections::BTreeMap<String, &str> = std::collections::BTreeMap::new();
    let registry = parse_registry(plugins_yaml);
    for entry in &registry.entries {
        if entry.kind.as_deref() == Some("plane") && entry.vocabulary.is_empty() {
            findings.push(format!(
                "plugins.yaml: {} is a plane and declares no `vocabulary:`",
                entry.repo
            ));
        }
        for word in &entry.vocabulary {
            let key = normalize(word);
            if super::plugin_rules::KINDS
                .iter()
                .any(|kind| normalize(kind) == key)
                || CORE_WORDS.iter().any(|core| normalize(core) == key)
            {
                findings.push(format!(
                    "plugins.yaml: {} claims `{word}`, which is core's (a kind or a core word)",
                    entry.repo
                ));
            }
            match owner.get(&key) {
                Some(first) if *first != entry.repo => findings.push(format!(
                    "plugins.yaml: `{word}` is claimed by {first} and {}",
                    entry.repo
                )),
                Some(_) => {}
                None => {
                    owner.insert(key, &entry.repo);
                }
            }
        }
    }
    findings
}

/// C-ALIAS, X1's manifest job (IF §12.10 item 2, round 12). `headers` holds one `repo: word, word`
/// line per shipped image (its header `former_names`); a repo with no line has no shipped image and is
/// skipped (listed as a note by the caller, never a finding).
pub(crate) fn alias_findings(plugins_yaml: &str, headers: &str) -> Vec<String> {
    let registry = parse_registry(plugins_yaml);
    let mut findings = Vec::new();
    let mut shipped = std::collections::BTreeMap::new();
    for line in headers.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((repo, words)) = line.split_once(':') else {
            findings.push(format!(
                "headers: malformed line `{line}`, expected `repo: word, word`"
            ));
            continue;
        };
        let repo = repo.trim();
        if !registry.entries.iter().any(|entry| entry.repo == repo) {
            findings.push(format!(
                "{repo}: a shipped header names a repo plugins.yaml does not list"
            ));
        }
        let set: BTreeSet<String> = words
            .split(',')
            .map(|word| word.trim().to_string())
            .filter(|word| !word.is_empty())
            .collect();
        shipped.insert(repo.to_string(), set);
    }
    for entry in &registry.entries {
        if registry.excluded.contains(&entry.repo) {
            findings.push(format!(
                "{}: an excluded repo must have no manifest entry",
                entry.repo
            ));
            continue;
        }
        let Some(header) = shipped.get(&entry.repo) else {
            continue;
        };
        let mut need: BTreeSet<&String> = entry.former_names.iter().collect();
        need.extend(entry.alias.iter());
        for word in need {
            if !header.contains(word) {
                findings.push(format!(
                    "{}: header former_names {header:?} lacks `{word}` (plugins.yaml alias/former_names)",
                    entry.repo
                ));
            }
        }
    }
    findings
}

pub(crate) fn fleet_manifest(root: &Path) -> Outcome {
    let read = |name: &str| {
        std::fs::read_to_string(root.join(name)).map_err(|error| format!("{name}: {error}"))
    };
    let yaml = read("plugins.yaml")?;
    let mut findings = fleet_findings(&read("fleet/deps.toml")?, &yaml);
    findings.extend(vocabulary_findings(&yaml));
    Ok(findings)
}

/// `c-alias <headers-file>`: plugins.yaml against the shipped headers' former_names.
pub(crate) fn c_alias(root: &Path, args: &[String]) -> Outcome {
    let headers = args
        .first()
        .ok_or("c-alias <headers-file>: one `repo: word, word` line per shipped image")?;
    let yaml = std::fs::read_to_string(root.join("plugins.yaml"))
        .map_err(|error| format!("plugins.yaml: {error}"))?;
    let text = std::fs::read_to_string(headers).map_err(|error| format!("{headers}: {error}"))?;
    let shipped: BTreeSet<&str> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once(':'))
        .map(|(repo, _)| repo.trim())
        .collect();
    if shipped.is_empty() {
        return Err(format!(
            "{headers}: no `repo: word, word` line, so no shipped header was checked"
        ));
    }
    for entry in &parse_registry(&yaml).entries {
        if !shipped.contains(entry.repo.as_str()) {
            println!(
                "c-alias: note: {} has no header line (no shipped image), skipped",
                entry.repo
            );
        }
    }
    Ok(alias_findings(&yaml, &text))
}
