// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the provider auth split (ARCH-PLAN E06/E16, D2): `providers:` is core's generic connection
//! library, and an entry binds its outbound credential by naming an auth instance. A 1.5.5 entry
//! carried the style word and its keys inline (`auth: <style>`, `api_key`, `token_url`, `token_uri`,
//! `scope`, `subject`); each becomes the auth instance
//! `identity-providers.<p>-outbound: {module: <owner>, settings: {style, credential, settings}}` and
//! the entry names it (`providers.<p>.auth: <p>-outbound`). The owner is the one installed auth
//! plugin declaring the style (`D_OUTBOUND_STYLE`, handed in by the boot): core holds no style table
//! and branches on no style. The credential's slot is recorded in the plan's side table ([`Mark`]),
//! so the owning plugin converts a 1.5.5 value on the converting open; core reads no credential.
//!
//! Only the deployment's own entries are split (values move as written, references and all): a
//! style a provider inherits from the catalog alone stays core's implicit catalog-styled binding,
//! because copying a catalog value into config.yaml would copy a resolved value.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::legacy_credentials::Mark;
use crate::migrate_1_6::{escape_control, remove_kept};
use crate::moves::AUTH_INSTANCES;
use crate::templates::{computed, is_template};
use crate::Refusal;

/// The 1.5.5 entry key holding the credential, and the binding's credential slot.
const CREDENTIAL_KEY: &str = "api_key";
/// The binding's own credential key (the auth binding grammar, `{style, credential, settings}`).
const CREDENTIAL_SLOT: &str = "credential";
/// The 1.5.5 entry keys the style's owner reads, carried into the binding's `settings`.
const FORWARDED: [&str; 4] = ["token_url", "token_uri", "scope", "subject"];

/// The name core gives a provider's binding.
fn binding_name(provider: &str) -> String {
    format!("{provider}-outbound")
}

/// Split every deployment provider entry that states a style word. `styles` is
/// `(module word, D_OUTBOUND_STYLE words)` per installed auth plugin.
///
/// # Errors
/// CONFIG when the binding's name is taken, the style is a template slot, or no installed auth
/// plugin (or several) declares the style.
pub(crate) fn split(
    root: &mut Pairs,
    styles: &[(String, Vec<String>)],
    report: &mut Vec<String>,
    marks: &mut Vec<Mark>,
) -> Result<(), Refusal> {
    let names: Vec<String> = match root.get_key("providers") {
        Some(Value::Map(providers)) => providers
            .iter()
            .filter_map(|(name, _)| name.as_str().map(str::to_owned))
            .collect(),
        _ => return Ok(()),
    };
    for name in names {
        let Some(style_value) = root
            .get_key("providers")
            .and_then(|providers| providers.get(name.as_str()))
            .and_then(|entry| entry.get("auth"))
        else {
            continue;
        };
        if is_template(style_value) {
            return Err(computed(&format!(
                "providers.{}.auth",
                escape_control(&name)
            )));
        }
        let Some(style) = style_value.as_str().map(str::to_owned) else {
            continue;
        };
        let instance = binding_name(&name);
        if root
            .get_key(AUTH_INSTANCES)
            .and_then(|instances| instances.get(instance.as_str()))
            .is_some()
        {
            return Err(Refusal::Config(format!(
                "{AUTH_INSTANCES}.{}: the name 1.6.0 gives the 1.5.5 provider `{}`'s outbound \
                 binding is already taken; rename that instance, then boot again; nothing was \
                 written",
                escape_control(&instance),
                escape_control(&name)
            )));
        }
        let owners: Vec<&str> = styles
            .iter()
            .filter(|(_, words)| words.iter().any(|word| *word == style))
            .map(|(module, _)| module.as_str())
            .collect();
        let module = match owners.as_slice() {
            [one] => (*one).to_owned(),
            [] => {
                return Err(Refusal::Config(format!(
                    "providers.{}.auth: no installed auth plugin implements the outbound style \
                     `{}`; install the one that does, then boot again; nothing was written",
                    escape_control(&name),
                    escape_control(&style)
                )))
            }
            several => {
                return Err(Refusal::Config(format!(
                    "providers.{}.auth: several installed auth plugins implement the outbound style \
                     `{}` ({}), so the upgrade cannot choose; write `providers.{}.auth` as an \
                     instance of one of them, then boot again; nothing was written",
                    escape_control(&name),
                    escape_control(&style),
                    several.join(", "),
                    escape_control(&name)
                )))
            }
        };
        let Some(Value::Map(entry)) = root
            .get_key_mut("providers")
            .and_then(|providers| providers.get_mut(name.as_str()))
        else {
            continue;
        };
        let credential = remove_kept(entry, CREDENTIAL_KEY);
        let mut forwarded = Pairs::new();
        for key in FORWARDED {
            if let Some(value) = remove_kept(entry, key) {
                forwarded.push((Value::from(key), value));
            }
        }
        entry.insert_key("auth", Value::from(instance.as_str()));
        let mut settings: Pairs = vec![(Value::from("style"), Value::from(style.as_str()))];
        let marked = credential.is_some();
        if let Some(credential) = credential {
            settings.push((Value::from(CREDENTIAL_SLOT), credential));
        }
        if !forwarded.is_empty() {
            settings.push((Value::from("settings"), Value::Map(forwarded)));
        }
        let binding = Value::Map(vec![
            (Value::from("module"), Value::from(module.as_str())),
            (Value::from("settings"), Value::Map(settings)),
        ]);
        if !root.contains_key(AUTH_INSTANCES)
            || root.get_key(AUTH_INSTANCES).is_some_and(Value::is_null)
        {
            if root.contains_key(AUTH_INSTANCES) {
                remove_kept(root, AUTH_INSTANCES);
            }
            crate::patch::schema_insert(root, AUTH_INSTANCES, Value::Map(Pairs::new()));
        }
        let Some(Value::Map(instances)) = root.get_key_mut(AUTH_INSTANCES) else {
            return Err(Refusal::Config(format!(
                "`{AUTH_INSTANCES}` is not a mapping; 1.5.5 refused this too; nothing was written"
            )));
        };
        instances.insert_key(instance.as_str(), binding);
        if marked {
            marks.push(Mark {
                instance: vec!["auth".to_owned(), instance.clone()],
                pointer: format!("/{CREDENTIAL_SLOT}"),
            });
        }
        report.push(format!(
            "providers.{p}: its outbound style `{s}` and its credential settings are now the auth \
             instance {AUTH_INSTANCES}.{i} (`module: {m}`), and the entry names it \
             (`providers.{p}.auth: {i}`); the plugin converts a 1.5.5 credential on this boot",
            p = escape_control(&name),
            s = escape_control(&style),
            i = escape_control(&instance),
            m = escape_control(&module)
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/provider_bindings_tests.rs"]
mod tests;
