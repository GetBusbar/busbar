// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIG-BUILTIN: a module 1.5.5 linked into its binary may be a separately installed plugin in 1.6.0
//! (owner: "No, separate plugins"). A 1.5.5 setup that used one is carried: the entry stays as
//! written, nothing is refused, and when the boot lists the words its installed plugins answer to
//! (identities and `former_names`, [`crate::Moves::modules`]), one report line per entry whose word
//! none answers to says to install the plugin that does. Core holds no table of which plugin a word
//! was (CC-58): a plugin answers to its former words itself (`former_names`), and the loader's
//! unknown-module refusal names any word nothing answers to.
//!
//! The line names the section, the instance and the module word, never a setting: a signing secret
//! or a webhook url stays a reference in the config and out of the report.

use busbar_contract::yaml::{MappingExt, Value, ValueExt};

use crate::migrate_1_6::escape_control;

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
