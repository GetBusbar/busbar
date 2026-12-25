// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parsing and validation of `export:` plugin instances and `uninstalled: { accept: skip }` rules.

use crate::load::{settings_of, DocExt as _, Settled};
use std::path::PathBuf;

use busbar_host::errors::Refusal;
use busbar_plugin_sdk::{export as x, yaml::prelude::*};

const EXPORT_INVALID: u16 = 3131;
const MAX_REASON_CHARS: usize = 256;

/// One operator file-sink destination bound to `{"$dest": idx}` declared by `D_DEST_PATH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportDest {
    pub path: PathBuf,
    pub rotate_mb: u64,
    pub keep_files: usize,
}

/// One configured `export.<name>` instance specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportConfig {
    pub name: String,
    pub module: String,
    pub settings_json: String,
    pub accept: u8,
    pub streams: Vec<u32>,
    pub fields: Option<Vec<String>>,
    pub destinations: Vec<ExportDest>,
    pub skip_reason: Option<String>,
}

fn stream_id(word: &str) -> Option<u32> {
    match word {
        "metrics" => Some(x::STREAM_METRICS),
        "logs" => Some(x::STREAM_LOGS),
        "traces" => Some(x::STREAM_TRACES),
        "costs" => Some(x::STREAM_COSTS),
        "routing" => Some(x::STREAM_ROUTING),
        "events" => Some(x::STREAM_EVENTS),
        "identity" => Some(x::STREAM_IDENTITY),
        "content" => Some(x::STREAM_CONTENT),
        _ => None,
    }
}

fn effective_dests(settings: Option<&Value>) -> Vec<&Value> {
    let Some(s) = settings.filter(|v| !v.is_null()) else {
        return Vec::new();
    };
    let has = |d: &&Value| d.str_of("path").is_some_and(|p| !p.is_empty());
    match Some(s)
        .filter(has)
        .or_else(|| s.get("destination").filter(has))
    {
        Some(d) => vec![d],
        None => s
            .seq_of("destinations")
            .into_iter()
            .flatten()
            .filter(has)
            .collect(),
    }
}

fn valid_dest_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\0')
        && !std::path::Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn parse_dest(value: &Value) -> Option<ExportDest> {
    let path = value.str_of("path").filter(|p| valid_dest_path(p))?;
    let rotate_mb = value.u64_of("rotate_mb").unwrap_or(100);
    let keep_files = value
        .get("keep")
        .or_else(|| value.get("keep_files"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(5);
    Some(ExportDest {
        path: PathBuf::from(path),
        rotate_mb,
        keep_files,
    })
}

fn reason_at<'v>(accepted: &'v Value, at: &str) -> Result<&'v str, String> {
    if accepted.str_of("accept") != Some("skip") {
        return Err(format!("{at}.accept must be `skip`"));
    }
    let reason = accepted.str_of("reason").map_or("", str::trim);
    if reason.is_empty() {
        return Err(format!(
            "{at}.reason is required: say why this instance may run without its plugin"
        ));
    }
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(format!(
            "{at}.reason is longer than {MAX_REASON_CHARS} characters"
        ));
    }
    if reason.chars().any(char::is_control) {
        return Err(format!(
            "{at}.reason must be one line with no control character"
        ));
    }
    Ok(reason)
}

/// Every `export:` instance judged at static load time. When `plugins.enabled` is true, unknown-module
/// refusals are deferred to `Settled::judge_exports` once dropped-in export images are admitted.
pub(crate) fn judge(doc: &Value, refusals: &mut Vec<String>) {
    let plugins_enabled = doc.at_bool("plugins", "enabled").unwrap_or(false);
    let instances = doc.map_of("export");
    for (name, def) in instances.into_iter().flatten() {
        let name = name.as_str().unwrap_or_default();
        let module = def.str_of("module").map_or(name, str::trim);
        let refuse = |detail: String| Refusal::new(EXPORT_INVALID, detail).to_string();
        if def.bool_of("durable") == Some(true) {
            refusals.push(refuse(format!(
                "export.{name}.durable: durable export spooling is not supported in this release"
            )));
        }
        // A file destination's path and rotation (`rotate_mb` 0 would never rotate; past the bounds it is unbounded disk).
        for dest in effective_dests(def.get("settings")) {
            if dest.str_of("path").is_some_and(|p| !valid_dest_path(p)) {
                refusals.push(refuse(format!(
                    "export.{name}.settings.path must not contain NUL bytes or `..` components"
                )));
            }
            for (key, least, most) in [
                ("rotate_mb", 1, 10_240),
                ("keep", 0, 100),
                ("keep_files", 0, 100),
            ] {
                if dest
                    .get(key)
                    .is_some_and(|v| !v.as_u64().is_some_and(|n| (least..=most).contains(&n)))
                {
                    refusals.push(refuse(format!(
                        "export.{name}.settings.{key} must be {least} to {most}"
                    )));
                }
            }
        }
        if let Some(raw) = def.get("streams").filter(|v| !v.is_null()) {
            let Some(items) = raw.as_sequence() else {
                refusals.push(refuse(format!("export.{name}.streams: must be a list")));
                continue;
            };
            if items.is_empty() {
                refusals.push(refuse(format!(
                    "export.{name}.streams: must name at least one item"
                )));
            }
            let mut seen = Vec::new();
            for item in items {
                let Some(word) = item.as_str() else {
                    refusals.push(refuse(format!(
                        "export.{name}.streams: entries must be strings"
                    )));
                    continue;
                };
                match stream_id(word) {
                    None => refusals.push(refuse(format!(
                        "export.{name}.streams: unknown item `{word}`"
                    ))),
                    Some(id) if seen.contains(&id) => refusals.push(refuse(format!(
                        "export.{name}.streams: duplicate item `{word}`"
                    ))),
                    Some(id) => seen.push(id),
                }
            }
        }
        judge_fields(name, def, refusals);
        if let Some(accepted) = def.get("uninstalled") {
            let at = format!("export.{name}.uninstalled");
            refusals.extend(reason_at(accepted, &at).err().map(refuse));
            continue;
        }
        if !plugins_enabled {
            refusals.push(refuse(format!(
                "export.{name}.module: unknown exporter '{module}': no installed export plugin provides `{module}`; \
                 installed: none. Install the export plugin that answers to `{module}` (its identity or a former name)"
            )));
        }
    }
}

impl_one! {
    fn judge_fields(name: &str, def: &Value, refusals: &mut Vec<String>) { let refuse = |d: String| Refusal::new(EXPORT_INVALID, d).to_string(); let Some(raw) = def.get("fields").filter(|v| !v.is_null()) else { return; }; let Some(items) = raw.as_sequence() else { refusals.push(refuse(format!("export.{name}.fields: must be a list of strings"))); return; }; let mut seen = Vec::new(); for item in items { match item.as_str().map(str::trim).filter(|s| !s.is_empty()) { None => refusals.push(refuse(format!("export.{name}.fields: entries must be non-empty strings"))), Some(f) if seen.contains(&f) => refusals.push(refuse(format!("export.{name}.fields: duplicate item `{f}`"))), Some(f) => seen.push(f) } } }
}

impl Settled {
    impl_one! {
        /// One line per instance skipped under its `uninstalled` acceptance: no plugin `installed` answers to its module.
        pub fn skipped_exports(&self, installed: impl Fn(&str) -> bool) -> Vec<String> {
            let skipped = |e: ExportConfig| { let reason = e.skip_reason.filter(|_| !installed(&e.module))?; let (name, module) = (e.name, e.module); Some(format!("export.{name}: no installed export plugin answers to `{module}`, so the instance is skipped and exports nothing (export.{name}.uninstalled accepts it: {reason}). Install the export plugin that answers to `{module}` (its identity or a former name), then remove the acceptance")) };
            self.exports().into_iter().filter_map(skipped).collect()
        }
        /// Configured `export.<name>` instances, in document order.
        pub fn exports(&self) -> Vec<ExportConfig> { self.named("export", |name, def| { let module = def.str_of("module").map_or(name, str::trim).to_owned(); let skip_reason = def.get("uninstalled").filter(|u| u.str_of("accept") == Some("skip")).and_then(|u| u.get("reason")?.as_str()).map(|r| r.trim().to_owned()); let settings_json = settings_of(def); let mut streams = Vec::new(); for id in def.seq_of("streams").into_iter().flatten().filter_map(|i| stream_id(i.as_str()?)) { if !streams.contains(&id) { streams.push(id); } } let fields = def.seq_of("fields").map(|items| items.iter().filter_map(|i| i.as_str().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())).collect()); let destinations = effective_dests(def.get("settings")).into_iter().filter_map(parse_dest).collect(); Some(ExportConfig { name: name.to_owned(), module, settings_json, accept: self.accept(&["export", name]), streams, fields, destinations, skip_reason }) }) }
    }

    /// Configured `audit.to` exporter instance name, when present.
    pub fn audit_export(&self) -> Option<String> {
        let doc = self.document();
        doc.get("audit")?
            .get("to")?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn uninstalled_export_acceptance_requires_accept_skip() {
        let settled = crate::load::read(
            "config_version: 1\nexport:\n  audit:\n    module: otlp\n    uninstalled: { accept: deny, reason: required for audit }\n",
        )
        .expect("settles");
        assert!(
            !settled.refusals.is_empty(),
            "accept: deny must not pass uninstalled export acceptance"
        );
        assert!(
            settled.exports()[0].skip_reason.is_none(),
            "accept: deny must not populate skip_reason"
        );
    }

    #[test]
    fn export_refuses_durable_empty_unknown_and_duplicate_entries_at_load() {
        for yaml in [
            "config_version: 1\nplugins: { enabled: true }\nexport:\n  e: { module: otlp, durable: true }\n",
            "config_version: 1\nplugins: { enabled: true }\nexport:\n  e: { module: otlp, streams: [] }\n",
            "config_version: 1\nplugins: { enabled: true }\nexport:\n  e: { module: otlp, streams: [bogus] }\n",
            "config_version: 1\nplugins: { enabled: true }\nexport:\n  e: { module: otlp, streams: [logs, logs] }\n",
        ] {
            let settled = crate::load::read(yaml).expect("settles");
            assert!(
                !settled.refusals.is_empty(),
                "invalid export config must fail closed at load: {yaml}"
            );
        }
    }
}
