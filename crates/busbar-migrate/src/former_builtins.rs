// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIG-BUILTIN: a module 1.5.5 linked into its binary may be a separately installed plugin in 1.6.0
//! (owner: "No, separate plugins"). A 1.5.5 setup that used one is carried: the entry stays as
//! written, nothing is refused, and when the boot lists the words its installed plugins answer to
//! (identities and `former_names`, [`crate::Moves::modules`]), one report line per entry whose word
//! none answers to says to install the plugin that does. Core holds no table of which plugin a word
//! was (CC-58): a plugin answers to its former words itself (`former_names`), and the loader's
//! unknown-module refusal names any word nothing answers to. An exporter the distribution states it
//! ships as a separately installed plugin ([`crate::Moves::installed_exporters`]) is also accepted as
//! `uninstalled` ([`carry_exporters`]), so the 1.5.5 setup boots before that plugin is installed.
//!
//! The line names the section, the instance and the module word, never a setting: a signing secret
//! or a webhook url stays a reference in the config and out of the report.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::escape_control;
use crate::InstalledExporter;

/// Core's export kind section, whose instances name their plugin by `module:`.
const EXPORT: &str = "export";

/// The export instance's acceptance key (`ExportDefCfg::uninstalled`) and its one `accept` word.
const UNINSTALLED: &str = "uninstalled";
const SKIP: &str = "skip";

/// 1d: each `export:` instance of a 1.5.5 document whose `module:` word names an exporter 1.5.5
/// linked in that this distribution ships as a separately installed plugin (`installed`, data the
/// distribution states) is carried, never refused (UD-36, UD-64): the entry is kept as written and
/// gains `uninstalled: { accept: skip, reason }`, so the boot skips it with a warning while that
/// plugin is not installed and loads it once it is. One report line per instance names the plugin
/// to install, never a setting value. The word is read on `resolved`; the acceptance is written
/// on `root`. An entry that already states an acceptance is left as written.
pub(crate) fn carry_exporters(
    root: &mut Pairs,
    resolved: &Value,
    installed: &[InstalledExporter],
    report: &mut Vec<String>,
) {
    if installed.is_empty() {
        return;
    }
    let Some(Value::Map(entries)) = root.get_key_mut(EXPORT) else {
        return;
    };
    for (instance, entry) in entries.iter_mut() {
        let (Some(instance), Value::Map(fields)) = (instance.as_str(), entry) else {
            continue;
        };
        if fields.contains_key(UNINSTALLED) {
            continue;
        }
        let Some(word) = module_of(resolved.at(EXPORT).at(instance)) else {
            continue;
        };
        let Some(plugin) = installed
            .iter()
            .find(|plugin| plugin.words.iter().any(|known| known == word))
        else {
            continue;
        };
        // One short plain line: the patch writer keeps the operator's flow mappings in flow
        // style, where a folded (long) scalar or a `,` would not read back as written.
        let reason = format!("{word} was built in; install {}", plugin.identity);
        let mut acceptance = Pairs::new();
        acceptance.insert_key("accept", Value::from(SKIP));
        acceptance.insert_key("reason", Value::from(reason.as_str()));
        fields.insert_key(UNINSTALLED, Value::Map(acceptance));
        let shown = escape_control(instance);
        report.push(format!(
            "export.{shown}: `module: {}` was linked into 1.5.5 and is the separately installed \
             plugin `{}` in 1.6.0. The entry is kept as written, and the upgrade wrote \
             `export.{shown}.{UNINSTALLED}: {{ accept: {SKIP} }}`: until that plugin is installed \
             the boot skips this instance with a warning and it exports nothing. Install it, then \
             remove the acceptance.",
            escape_control(word),
            escape_control(&plugin.identity)
        ));
    }
}

/// The sections whose entries name a plugin instance by `module:` (core's kinds: export, auth,
/// hook). `store:` is one instance, read on its own.
const SECTIONS: [&str; 3] = ["export", "identity-providers", "hooks"];

/// The module word of one instance entry.
fn module_of(entry: &Value) -> Option<&str> {
    entry
        .as_mapping()
        .and_then(|settings| settings.get_key("module"))
        .and_then(|word| word.as_str())
}

/// 1d: one report line for each instance of `resolved` whose `module:` word no installed plugin
/// answers to. `modules` is `None` when the boot cannot list them: nothing is reported, and the
/// boot's own unknown-module refusal speaks. The document is not changed.
pub(crate) fn report_plugins(
    resolved: &Value,
    modules: Option<&[String]>,
    report: &mut Vec<String>,
) {
    let Some(modules) = modules else {
        return;
    };
    let answered = |word: &str| modules.iter().any(|known| known == word);
    let line = |path: &str, word: &str| {
        format!(
            "{path}: `module: {}` is answered by no installed plugin. The entry is kept as written: \
             install the plugin that answers to `{}` (its identity or a former name; a module \
             1.5.5 linked in may be a separate plugin in 1.6.0) for it to load.",
            escape_control(word),
            escape_control(word)
        )
    };
    for section in SECTIONS {
        let Some(entries) = resolved.at(section).as_mapping() else {
            continue;
        };
        for (instance, entry) in entries {
            if let (Some(instance), Some(word)) = (instance.as_str(), module_of(entry)) {
                if !answered(word) {
                    report.push(line(
                        &format!("{section}.{}", escape_control(instance)),
                        word,
                    ));
                }
            }
        }
    }
    if let Some(word) = module_of(resolved.at("store")) {
        if !answered(word) {
            report.push(line("store", word));
        }
    }
}
