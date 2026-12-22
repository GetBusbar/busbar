// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Supply-chain checks over `deny.toml` and `Cargo.toml` files (IF §15.0, §15 rules 4 and 8). A deny.toml
//! is compared as text sections, so a drift is reported by section; `[patch]` is read with a TOML parser.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::fleet::parse_registry;
use super::Outcome;

#[cfg(test)]
mod vet_policy_tests;

/// Crates plugins consume through a GetBusbar fork (IF §15 rule 4 ports and rule 8): core's root
/// `[patch]` and the plugin's must carry the same source and rev. Each plugin declares its own in
/// `plugins.yaml` (`port_crates:`, `gitlab_ports:`); this is the union over the registry. Port crates
/// whose fork lives on the GitLab, not on a personal hosting account, are the `gitlab_ports:` union.
fn declared_ports() -> (BTreeSet<String>, BTreeSet<String>) {
    // The registry is the only source of the forked crates: an unreadable one must fail the check, never empty it.
    let yaml = std::fs::read_to_string(super::repo_root().join("plugins.yaml"))
        .expect("plugins.yaml declares the forked plugin crates (supply check)");
    let registry = parse_registry(&yaml);
    let mut ports = BTreeSet::new();
    let mut gitlab = BTreeSet::new();
    for entry in registry.entries {
        ports.extend(entry.port_crates);
        gitlab.extend(entry.gitlab_ports);
    }
    (ports, gitlab)
}
const GITLAB_HOST: &str = "github.com";

/// A deny.toml as its sections: header and comment-free body. `[licenses]` tables and `[bans] skip`
/// are the per-repo parts (§15.0), so they are dropped.
fn deny_sections(text: &str) -> Vec<(String, String)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut skip_depth: i32 = 0;
    let mut skipping = false;
    for line in text.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if !skipping && code.starts_with('[') && code.ends_with(']') {
            sections.push((code.to_string(), Vec::new()));
            continue;
        }
        let Some(current) = sections.last_mut() else {
            continue;
        };
        // `skip` alone: `skip-tree` turns the duplicate ban off for a whole subtree.
        let is_skip = code
            .split('=')
            .next()
            .is_some_and(|key| key.trim().trim_matches('"') == "skip");
        if current.0 == "[bans]" && (skipping || is_skip) {
            if !skipping {
                skipping = true;
                skip_depth = 0;
            }
            skip_depth += code.matches('[').count() as i32 - code.matches(']').count() as i32;
            if skip_depth <= 0 {
                skipping = false;
            }
            continue;
        }
        current.1.push(code.to_string());
    }
    sections
        .into_iter()
        .filter(|(header, _)| !header.contains("licenses"))
        .map(|(header, body)| (header, body.join("\n")))
        .collect()
}

/// IF §15.0: the plugin's deny.toml equals the template outside `[bans] skip` and `[licenses]`, and
/// the template (so the plugin) sets `exclude-dev = true`.
pub(crate) fn template_drift(template: &str, plugin: &str, name: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let want = deny_sections(template);
    let got = deny_sections(plugin);
    for (header, body) in &want {
        if header == "[graph]"
            && !body
                .lines()
                .any(|line| line.replace(' ', "") == "exclude-dev=true")
        {
            findings
                .push("template deny.toml: [graph] lacks `exclude-dev = true` (§15.0)".to_string());
        }
    }
    if !want.iter().any(|(header, _)| header == "[graph]") {
        findings.push(
            "template deny.toml: no [graph] table (§15.0 needs exclude-dev = true)".to_string(),
        );
    }
    if !got.iter().any(|(header, body)| {
        header == "[graph]"
            && body
                .lines()
                .any(|line| line.replace(' ', "") == "exclude-dev=true")
    }) {
        findings.push(format!(
            "{name}: [graph] lacks `exclude-dev = true` (§15.0)"
        ));
    }
    for (index, (header, body)) in want.iter().enumerate() {
        match got.get(index) {
            Some((got_header, got_body)) if got_header == header && got_body == body => {}
            Some((got_header, _)) if got_header != header => findings.push(format!(
                "{name}: section {got_header} where the template has {header} (position {index})"
            )),
            Some(_) => findings.push(format!(
                "{name}: section {header} differs from the template (§15.0 template-drift)"
            )),
            None => findings.push(format!("{name}: section {header} missing (template-drift)")),
        }
    }
    for (header, _) in got.iter().skip(want.len()) {
        findings.push(format!(
            "{name}: extra section {header} not in the template"
        ));
    }
    findings
}

/// The `[patch.<source>]` entries of a Cargo.toml: crate -> (git, rev). None when it does not parse,
/// which is [`unparsed`]'s finding.
pub(crate) fn patch_entries(text: &str) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    let Ok(doc) = toml_edit::ImDocument::parse(text) else {
        return out;
    };
    let sources = doc.get("patch").and_then(toml_edit::Item::as_table_like);
    for (_, source) in sources.into_iter().flat_map(|table| table.iter()) {
        let entries = source.as_table_like();
        for (key, spec) in entries.into_iter().flat_map(|table| table.iter()) {
            let value = |field: &str| spec.get(field).and_then(toml_edit::Item::as_str);
            out.insert(
                value("package").unwrap_or(key).to_string(),
                (
                    value("git").unwrap_or_default().to_string(),
                    value("rev").unwrap_or_default().to_string(),
                ),
            );
        }
    }
    out
}

/// The finding that `text` is no TOML, so its `[patch]` is unknown (never read as empty).
fn unparsed(text: &str, name: &str) -> Option<String> {
    let error = toml_edit::ImDocument::parse(text).err()?;
    Some(format!(
        "{name}: its [patch] cannot be read (§15 rule 8): {error}"
    ))
}

/// Whether a git URL's host is the GitLab.
fn on_gitlab(git: &str) -> bool {
    let Some((_, rest)) = git.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    host.split(':')
        .next()
        .is_some_and(|host| host.eq_ignore_ascii_case(GITLAB_HOST))
}

/// IF §15 rule 8: core's root `[patch]` and the plugin repo's agree on every port crate, and a GitLab
/// port is sourced from the GitLab.
pub(crate) fn patch_drift(core: &str, plugin: &str, name: &str) -> Vec<String> {
    let mut findings = Vec::new();
    findings.extend(unparsed(core, "core's Cargo.toml"));
    findings.extend(unparsed(plugin, name));
    let core = patch_entries(core);
    let plugin = patch_entries(plugin);
    let (ports, _) = declared_ports();
    for krate in &ports {
        match (core.get(krate), plugin.get(krate)) {
            (Some(a), Some(b)) if a != b => findings.push(format!(
                "{name}: [patch] {krate} is {b:?}, core's root has {a:?} (§15 rule 8 drift)"
            )),
            (Some(a), None) => findings.push(format!(
                "{name}: core [patch]es {krate} ({a:?}) and this repo does not (§15 rule 8 drift)"
            )),
            (None, Some(b)) => findings.push(format!(
                "{name}: this repo [patch]es {krate} ({b:?}) and core's root does not (§15 rule 8 drift)"
            )),
            _ => {}
        }
    }
    findings
}

/// IF §15 rule 8 on core alone: a GitLab port is sourced from the GitLab fork.
pub(crate) fn core_patch_findings(core: &str) -> Vec<String> {
    let (ports, gitlab) = declared_ports();
    let mut findings = Vec::new();
    findings.extend(unparsed(core, "Cargo.toml"));
    for (krate, (git, rev)) in patch_entries(core) {
        if gitlab.contains(&krate) && !on_gitlab(&git) {
            findings.push(format!(
                "Cargo.toml: [patch] {krate} is {git}, a port crate is a GetBusbar GitLab fork ({GITLAB_HOST}) (§15 rule 8)"
            ));
        }
        if rev.is_empty() && ports.contains(&krate) {
            findings.push(format!("Cargo.toml: [patch] {krate} names no rev"));
        }
    }
    findings
}

/// IF §15 rule 8 on a plugin repo's Cargo.toml: every `[patch]` entry has an `upstream PR:` URL
/// comment on the line above it, and no `path =` points outside the repo.
pub(crate) fn manifest_findings(repo_root: &Path, manifest: &Path, text: &str) -> Vec<String> {
    let rel = manifest
        .strip_prefix(repo_root)
        .unwrap_or(manifest)
        .display()
        .to_string();
    let dir: PathBuf = manifest.parent().unwrap_or(repo_root).to_path_buf();
    let mut findings = Vec::new();
    let mut in_patch = false;
    let mut previous = "";
    for (index, line) in text.lines().enumerate() {
        let code = line.trim();
        if code.starts_with('[') {
            in_patch = code.starts_with("[patch");
        } else if in_patch
            && !code.starts_with('#')
            && code.contains('=')
            && code.contains("git")
            && !(previous.trim_start().starts_with('#')
                && previous.contains("upstream PR:")
                && previous.contains("http"))
        {
            findings.push(format!(
                "{rel}:{}: [patch] entry without an `upstream PR: <url>` comment on the line above (§15 rule 8)",
                index + 1
            ));
        }
        if !code.starts_with('#') {
            for (at, _) in code.match_indices("path") {
                // `typed-path = ` is a crate, not the key.
                if code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '-') {
                    continue;
                }
                let Some(tail) = code[at + 4..].trim_start().strip_prefix('=') else {
                    continue;
                };
                let tail = tail.trim_start();
                let Some(quote) = tail.chars().next().filter(|c| matches!(*c, '"' | '\'')) else {
                    continue;
                };
                let target = tail[1..].split(quote).next().unwrap_or("");
                if !super::normalize(&dir.join(target)).starts_with(repo_root) {
                    findings.push(format!(
                        "{rel}:{}: path dependency `{target}` points outside the repo (§15 rule 8)",
                        index + 1
                    ));
                }
            }
        }
        if !code.is_empty() {
            previous = line;
        }
    }
    findings
}

/// `template-drift <template deny.toml> <deny.toml>...`
pub(crate) fn template_drift_cli(args: &[String]) -> Outcome {
    let (template, plugins) = args
        .split_first()
        .ok_or("template-drift <template deny.toml> <deny.toml>...")?;
    let want = std::fs::read_to_string(template).map_err(|error| format!("{template}: {error}"))?;
    let mut findings = Vec::new();
    for plugin in plugins {
        let got = std::fs::read_to_string(plugin).map_err(|error| format!("{plugin}: {error}"))?;
        findings.extend(template_drift(&want, &got, plugin));
    }
    if plugins.is_empty() {
        findings.extend(template_drift(&want, &want, template));
    }
    Ok(findings)
}

/// `patch-drift <Cargo.toml>...` against core's root Cargo.toml.
pub(crate) fn patch_drift_cli(root: &Path, args: &[String]) -> Outcome {
    let core = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    let mut findings = core_patch_findings(&core);
    for plugin in args {
        let text = std::fs::read_to_string(plugin).map_err(|error| format!("{plugin}: {error}"))?;
        findings.extend(patch_drift(&core, &text, plugin));
    }
    Ok(findings)
}
