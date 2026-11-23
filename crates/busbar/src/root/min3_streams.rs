// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The streams instance's effective settings. The plane checks its selection rules and uses the
//! same resolved model protocols when a caller selects an entry. The authored bag stays separate
//! so settling an unrelated setting never pins a model to its provider's current protocol.

use busbar_contract::json::{JsonContainerTrait, JsonValueMutTrait, JsonValueTrait, Map, Value};

pub(super) const SECTION: &str = "streams";

fn section(bag: &Value) -> &Value {
    bag.get(SECTION).unwrap_or(bag)
}

fn section_mut(bag: &mut Value) -> &mut Value {
    if bag.get(SECTION).is_some() {
        return &mut bag[SECTION];
    }
    bag
}

pub(super) fn resolve(bag: &mut Value, providers: &Map) -> Result<(), String> {
    let Some(models) = section_mut(bag)
        .get_mut("models")
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    for (name, member) in models.iter_mut() {
        let at = || format!("streams.models.{name}");
        let member = member
            .as_object_mut()
            .ok_or_else(|| format!("{}: expected a member", at()))?;
        let provider = member
            .get(&"provider")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{}.provider: expected a provider name", at()))?;
        let protocol = providers
            .get(&provider)
            .and_then(|entry| entry.get("protocol"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "{}.provider: unknown provider or missing protocol for '{provider}'",
                    at()
                )
            })?;
        let field = if member.get(&"dialect").is_some() {
            "dialect"
        } else {
            "protocol"
        };
        if let Some(stated) = member.get(&field).filter(|value| !value.is_null()) {
            if stated.as_str() != Some(protocol) {
                return Err(format!(
                    "{}.{field}: provider '{provider}' resolves to protocol '{protocol}'",
                    at()
                ));
            }
        } else {
            member.insert(&field, Value::from(protocol));
        }
    }
    Ok(())
}

pub(super) fn remove_resolved(settled: &mut Value, authored: &Value) {
    let models = section(authored).get("models");
    if let Some(settled) = section_mut(settled)
        .get_mut("models")
        .and_then(Value::as_object_mut)
    {
        for (name, member) in settled.iter_mut() {
            let Some(before) = models.and_then(|models| models.get(name)) else {
                continue;
            };
            let Some(member) = member.as_object_mut() else {
                continue;
            };
            for field in ["protocol", "dialect"] {
                match before.get(field) {
                    None => {
                        member.remove(&field);
                    }
                    Some(value) if value.is_null() => {
                        member.insert(&field, value.clone());
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_contract::json::json;

    #[test]
    fn check_and_open_receive_the_resolved_protocol_without_provider_secrets() {
        let providers =
            json!({"one":{"protocol":"alpha","private":"hidden"},"two":{"protocol":"beta"}});
        let authored = json!({"models":{"a":{"provider":"two","upstream_model":"wire"},"b":{"provider":"one","dialect":null}}});
        let mut bag = authored.clone();
        resolve(&mut bag, providers.as_object().unwrap()).unwrap();
        assert_eq!(
            bag["models"]["a"],
            json!({"provider":"two","protocol":"beta","upstream_model":"wire"})
        );
        assert_eq!(bag["models"]["b"]["dialect"], "alpha");
        remove_resolved(&mut bag, &authored);
        assert_eq!(bag, authored);
    }

    #[test]
    fn mismatched_member_protocol_names_the_member_and_resolved_protocol() {
        let providers = json!({"one":{"protocol":"alpha"}});
        let mut bag = json!({"models":{"a":{"provider":"one","protocol":"beta"}}});
        let why = resolve(&mut bag, providers.as_object().unwrap()).unwrap_err();
        assert_eq!(
            why,
            "streams.models.a.protocol: provider 'one' resolves to protocol 'alpha'"
        );
    }
}
