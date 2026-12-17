// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `export:` instances against the export modules this build answers (rc1's `resolve_export_in` and
//! `configured_instance`). This core links no export plugin, so no `module:` word is installed: an instance is
//! refused as an unknown exporter (BUSBAR-3131), unless its `uninstalled: { accept: skip, reason }` acceptance lets
//! the configuration skip it with one warning (the 1.6.0 upgrade of a 1.5.5 built-in exporter writes one).

use crate::load::{document, settings_of, DocExt as _, Settled};
use std::path::PathBuf;

use busbar_errors::Refusal;
use busbar_plugin_sdk::{export as x, yaml::prelude::*};

/// rc1's CONFIG_EXPORT_INVALID.
const EXPORT_INVALID: u16 = 3131;
/// rc1's bound on every acceptance's reason (`MAX_REASON_CHARS`).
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

/// The destination(s) in effect for `settings`, shared by validation and parsing: its own `path`, else its
/// `destination`, else its `destinations`.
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

fn parse_dest(value: &Value) -> Option<ExportDest> {
    let path = value.str_of("path").filter(|p| !p.is_empty())?;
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

/// The reason of the acceptance at `at` (its full key), or rc1's refusal of it.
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
pub(crate) fn judge(doc: &Value, refusals: &mut Vec<String>) -> Vec<String> {
    let plugins_enabled = doc.at_bool("plugins", "enabled").unwrap_or(false);
    let mut skipped = Vec::new();
    let instances = doc.map_of("export");
    for (name, def) in instances.into_iter().flatten() {
        let name = name.as_str().unwrap_or_default();
        let module = def.str_of("module").map_or("", str::trim);
        let refuse = |detail: String| Refusal::new(EXPORT_INVALID, detail).to_string();
        if def.bool_of("durable") == Some(true) {
            refusals.push(refuse(format!(
                "export.{name}.durable: durable export spooling is not supported in this release"
            )));
        }
        // A file destination's rotation (`rotate_mb` 0 would never rotate; past the bounds it is unbounded disk).
        for dest in effective_dests(def.get("settings")) {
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
        if let Some(accepted) = def.get("uninstalled") {
            let at = format!("export.{name}.uninstalled");
            match reason_at(accepted, &at) {
                Err(why) => refusals.push(refuse(why)),
                Ok(reason) => skipped.push(format!(
                    "export.{name}: no installed export plugin answers to `{module}`, so the instance is skipped \
                     and exports nothing ({at} accepts it: {reason}). Install the export plugin that answers to \
                     `{module}` (its identity or a former name), then remove the acceptance"
                )),
            }
            continue;
        }
        if !plugins_enabled {
            refusals.push(refuse(format!(
                "export.{name}.module: unknown exporter '{module}': no installed export plugin provides `{module}`; \
                 installed: none. Install the export plugin that answers to `{module}` (its identity or a former name)"
            )));
        }
    }
    skipped
}

impl Settled {
    /// Configured `export.<name>` instances, in document order.
    pub fn exports(&self) -> Vec<ExportConfig> {
        self.named("export", |name, def| {
            let module = def.str_of("module").map_or(name, str::trim).to_owned();
            let skip_reason = def
                .get("uninstalled")
                .filter(|u| u.str_of("accept") == Some("skip"))
                .and_then(|u| u.get("reason")?.as_str())
                .map(|r| r.trim().to_owned());
            let settings_json = settings_of(def);
            let mut streams = Vec::new();
            let ids = def.seq_of("streams").into_iter().flatten();
            for id in ids.filter_map(|i| stream_id(i.as_str()?)) {
                if !streams.contains(&id) {
                    streams.push(id);
                }
            }
            let dests = effective_dests(def.get("settings")).into_iter();
            let destinations = dests.filter_map(parse_dest).collect();
            let accept = self.accept(&["export", name]);
            Some(ExportConfig {
                name: name.to_owned(),
                module,
                settings_json,
                accept,
                streams,
                destinations,
                skip_reason,
            })
        })
    }

    /// Configured `audit.to` exporter instance name, when present.
    pub fn audit_export(&self) -> Option<String> {
        let doc = document(&self.source.0).ok()?;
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
