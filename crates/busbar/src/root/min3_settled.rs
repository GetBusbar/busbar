// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core-owned mapping of admitted instances' actual CONFIG answers into the migration writer.

use super::Configured;
use busbar_contract::json;
use busbar_contract::secure::{
    SecureJson, SecureJsonView as View, SecureString, SecureVec, SecureYaml,
};
use busbar_plugin_loader::instance::{Described, Settled};
use busbar_plugin_sdk::{records::tag, types::KindCode};

/// Store connection settings can carry credentials in driver-specific URI or keyword syntax.
/// During an upgrade, seal the whole locator wherever its owner admits both an endpoint and
/// a secret reference. An already authored source reference remains a mapping and is preserved.
pub(super) fn migrating_answer(
    index: u32,
    instance: &Configured,
    described: &Described,
    settled: Settled,
) -> Result<busbar_migrate::Settled, String> {
    let mut answer = self::answer(index, instance, described, settled)?;
    if instance.kind == KindCode::Store {
        let bag = SecureJson::parse(answer.settings.as_deref().unwrap_or_default().as_bytes())
            .map_err(|_| format!("CONFIG: instance {index} returned invalid store settings"))?;
        for path in described.paths(tag::D_REF_PATH) {
            if described
                .endpoint_paths()
                .iter()
                .any(|endpoint| endpoint.pointer.as_ref() == path)
            {
                expand(bag.view(), path, &mut answer.allowed_lifts)?;
            }
        }
    }
    Ok(answer)
}

pub(super) fn answer(
    index: u32,
    instance: &Configured,
    described: &Described,
    settled: Settled,
) -> Result<busbar_migrate::Settled, String> {
    let config = SecureJson::parse_settled(settled.config_json.as_slice())
        .map_err(|_| format!("CONFIG: instance {index} returned invalid CONFIG"))?;
    let registrations: Vec<_> = described.registration_paths().collect();
    let core = busbar_kernel::upstreams::core_secret_paths(&config, &registrations)
        .map_err(|errors| format!("CONFIG: instance {index}: {}", errors.join("; ")))?;
    let consumed = busbar_kernel::upstreams::core_field_paths(&config, &registrations)
        .map_err(|errors| format!("CONFIG: instance {index}: {}", errors.join("; ")))?;
    let mut allowed_lifts = std::collections::BTreeSet::new();
    for path in described.paths(tag::D_SECRET_PATH) {
        expand(config.view(), path, &mut allowed_lifts)?;
    }
    allowed_lifts.retain(|path| {
        !consumed.iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|tail| tail.starts_with('/'))
        })
    });
    allowed_lifts.extend(core);
    // The literals this instance was handed at its declared secret positions (#441): the settled
    // document may hold none of them in plaintext.
    let known_secrets = SecureJson::parse(&instance.config)
        .map(|input| {
            let mut positions = std::collections::BTreeSet::new();
            for path in described.paths(tag::D_SECRET_PATH) {
                let _ = expand(input.view(), path, &mut positions);
            }
            positions
                .iter()
                .filter_map(|position| input.pointer(position))
                .filter_map(|value| value.as_text())
                .filter(|text| !text.is_empty())
                .map(|text| SecureString::from(text.expose()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let (path, placement) = match instance.kind {
        // A plane's block is written under its section key (its root term), never its instance name.
        KindCode::Plane => (
            vec![super::section_key(described, &instance.name)],
            busbar_migrate::BagPlacement::Block,
        ),
        KindCode::Store => (
            vec!["store".to_owned()],
            busbar_migrate::BagPlacement::Settings,
        ),
        KindCode::Secret => (
            vec!["secrets".to_owned(), instance.name.clone()],
            busbar_migrate::BagPlacement::Settings,
        ),
        // An authored auth instance is `identity-providers.<name>: {module, settings}`, the only place
        // the 1.6 reader takes one from (`auth:` is the inbound chain and refuses any other key). A
        // provider's implicit binding never reaches here: it files as the provider's `api_key`.
        KindCode::Auth => (
            vec!["identity-providers".to_owned(), instance.name.clone()],
            busbar_migrate::BagPlacement::Settings,
        ),
        // An export sink is `export.<name>: {module, settings, ..}` in 1.5.5 and 1.6 alike: its
        // settled bag replaces `settings` and leaves the block's core keys (its stream list,
        // `insecure_transport`, ..) as written. Its references come back in the operator's form,
        // under the same guards.
        KindCode::Export => (
            vec!["export".to_owned(), instance.name.clone()],
            busbar_migrate::BagPlacement::Settings,
        ),
        // A hook is `hooks.<name>: {module, kind, settings, ..}` in 1.5.5 and 1.6 alike (the
        // instance is named by its key, `min3_hooks::configured`): its settled bag replaces
        // `settings` and leaves the definition's core keys (`kind`, `on_error`, `prompt`, ..) as
        // written, under the same guards as an export sink's.
        KindCode::Hook => (
            vec!["hooks".to_owned(), instance.name.clone()],
            busbar_migrate::BagPlacement::Settings,
        ),
        _ => {
            return Err(format!(
                "CONFIG: instance {index} has no authored settlement path"
            ))
        }
    };
    let core_cfg = settled
        .core_cfg
        .into_iter()
        .map(|fragment| {
            let value = SecureJson::parse_settled(fragment.value_json.as_slice())
                .map_err(|_| "invalid JSON".to_owned())
                .and_then(|value| to_yaml(value.view()))
                .map_err(|_| format!("CONFIG: instance {index} returned invalid CORE_CFG"))?;
            Ok(busbar_migrate::CoreCfg {
                section: fragment.section,
                name: fragment.name.into(),
                value,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let settings = core::str::from_utf8(settled.config_json.as_slice())
        .map_err(|_| format!("CONFIG: instance {index} returned invalid CONFIG"))?;
    Ok(busbar_migrate::Settled {
        index,
        path,
        placement,
        settings: Some(SecureString::from(settings)),
        core_cfg,
        allowed_lifts,
        known_secrets,
        registrations: registrations.iter().map(|p| String::from(*p)).collect(),
    })
}

/// LEGACY-KEYFILE-MARKER r2 §6 for core's implicit binding of provider `provider`: its settled
/// `credential` is filed as `providers.<provider>.api_key`, the documented 1.6 shape (the binding has
/// no authored block of its own). The caller has run the marked-slot guard over this answer.
pub(super) fn provider_credential(
    index: u32,
    provider: &str,
    settled: Settled,
) -> Result<busbar_migrate::Settled, String> {
    if !settled.core_cfg.is_empty() {
        return Err(format!(
            "CONFIG: instance {index}: a provider's credential binding answered core config"
        ));
    }
    let settings = core::str::from_utf8(settled.config_json.as_slice())
        .map_err(|_| format!("CONFIG: instance {index} returned invalid CONFIG"))?;
    Ok(busbar_migrate::Settled {
        index,
        path: vec!["providers".to_owned(), provider.to_owned()],
        placement: busbar_migrate::BagPlacement::ProviderCredential,
        settings: Some(SecureString::from(settings)),
        core_cfg: Vec::new(),
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
    })
}

/// A plugin's settled CORE_CFG value as YAML (the migration writer's tree): numbers through the facade's one
/// conversion ([`json::to_yaml`] of the number alone, a core-built value), text and names as the writer needs them.
/// The tree stays in wiping custody as it is built: each text is copied once, into a [`SecureString`], and handed to
/// the guarded container it joins.
fn to_yaml(value: View<'_>) -> Result<SecureYaml, String> {
    use busbar_contract::json::JsonValueTrait as _;
    use busbar_contract::secure::{JsonKind, SecretText};
    use busbar_contract::yaml::{Value as Yaml, ValueExt as _};
    Ok(SecureYaml::new(match value.kind() {
        JsonKind::Null => Yaml::Null,
        JsonKind::Bool => Yaml::Bool(value.as_bool().unwrap_or_default()),
        JsonKind::String => Yaml::Text(
            SecureString::from(value.as_text().map(SecretText::expose).unwrap_or_default())
                .into_string(),
        ),
        JsonKind::Number => {
            let lexeme = value.number_text().map(SecretText::expose).unwrap_or("0");
            let number = json::parse_value(lexeme.as_bytes()).map_err(|_| "invalid JSON")?;
            if !number.is_number() {
                return Err("invalid JSON".to_owned());
            }
            json::to_yaml(&number)?
        }
        JsonKind::Array => {
            let mut out = SecureYaml::new(Yaml::Array(Vec::with_capacity(value.len())));
            for item in value.items() {
                let item = to_yaml(item)?.take();
                out.as_sequence_mut().expect("sequence").push(item);
            }
            out.take()
        }
        JsonKind::Object => {
            let mut out = SecureYaml::new(Yaml::Map(Vec::new()));
            for (key, member) in value.members() {
                let member = to_yaml(member)?.take();
                let key = Yaml::Text(SecureString::from(key.expose()).into_string());
                out.as_mapping_mut().expect("mapping").push((key, member));
            }
            out.take()
        }
    }))
}

fn expand(
    config: View<'_>,
    pattern: &str,
    out: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let tokens = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern
            .strip_prefix('/')
            .ok_or("CONFIG: malformed described secret pointer")?
            .split('/')
            .map(|token| {
                let mut result = String::new();
                let mut chars = token.chars();
                while let Some(ch) = chars.next() {
                    result.push(match ch {
                        '~' => match chars.next() {
                            Some('0') => '~',
                            Some('1') => '/',
                            _ => {
                                return Err("CONFIG: malformed described secret pointer".to_owned())
                            }
                        },
                        other => other,
                    });
                }
                Ok(result)
            })
            .collect::<Result<Vec<_>, String>>()?
    };
    fn walk(
        node: View<'_>,
        tokens: &[String],
        path: String,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        let Some((head, rest)) = tokens.split_first() else {
            out.insert(path);
            return;
        };
        if node.is_array() {
            if head == "*" {
                for (index, child) in node.items().enumerate() {
                    walk(child, rest, format!("{path}/{index}"), out);
                }
            } else if let Some(child) = json::pointer_index(head).and_then(|index| node.at(index)) {
                walk(child, rest, format!("{path}/{head}"), out);
            }
        } else if let Some(child) = node.get(head) {
            let escaped = head.replace('~', "~0").replace('/', "~1");
            walk(child, rest, format!("{path}/{escaped}"), out);
        }
    }
    walk(config, &tokens, String::new(), out);
    Ok(())
}

/// Pure post-LIFT validation; no secret resolution, backend read or plugin entry. `planes` holds each
/// plane's section key (where its settled block sits) and its registration pointers; each registration naming a
/// `providers:` entry resolves against `library`, as the boot resolved it.
pub(super) fn candidate(
    text: &str,
    planes: &[(String, Vec<String>)],
    library: &super::RegistrationLibrary,
) -> Result<(), String> {
    use busbar_contract::yaml::ValueExt;
    let resolved = SecureString::from(busbar_kernel::config::interpolate_env(text)?);
    let doc: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(resolved.as_str())
        .map_err(|_| "CONFIG: settled document is invalid YAML".to_owned())?;
    for (name, pointers) in planes {
        let empty = busbar_contract::yaml::Value::Map(Vec::new());
        let bag = doc.get(name.as_str()).unwrap_or(&empty);
        // The bag is written straight into custody and read into the custody tree: no sonic tree holds it.
        let mut written = SecureVec::new();
        json::to_writer(&mut written, bag)
            .map_err(|_| format!("CONFIG: {name}: settled bag is not JSON"))?;
        let authored = SecureJson::parse(&written)
            .map_err(|_| format!("CONFIG: {name}: settled bag is not JSON"))?;
        drop(written);
        let pointers: Vec<_> = pointers.iter().map(String::as_str).collect();
        library
            .declared(name, name, &authored, &pointers)
            .map_err(|errors| format!("CONFIG: {name}: {}", errors.join("; ")))?;
    }
    Ok(())
}

/// LEGACY-KEYFILE-MARKER r2 §5 with conditions B-S2 and A-L3: the step-5 leak guard of an instance
/// carrying side-table marks. `bound` is its bag as written (references as authored), `settled` its
/// settled answer, `secret_patterns` the image's D_SECRET_PATH items, `marked` the side-table
/// pointers. `original` gives a marked slot's original reference resolved in memory with trailing
/// CR/LF trimmed; `regular_file` stats a path (following symlinks, relative to the working
/// directory). Refusals name the instance and pointer only, never a value.
pub(super) fn guard_marked(
    shown: &str,
    bound: View<'_>,
    settled: View<'_>,
    secret_patterns: &[&str],
    marked: &[String],
    original: &dyn Fn(&str) -> Option<busbar_contract::secure::SecureString>,
    regular_file: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let mut slots = std::collections::BTreeSet::new();
    for pattern in secret_patterns {
        expand(bound, pattern, &mut slots)?;
        expand(settled, pattern, &mut slots)?;
    }
    slots.extend(marked.iter().cloned());
    for pointer in &slots {
        let before = at(bound, pointer);
        let after = at(settled, pointer);
        let unchanged = match (before, after) {
            (None, None) => true,
            (Some(before), Some(after)) => before.same(after),
            _ => false,
        };
        if unchanged {
            continue;
        }
        let is_marked = marked.contains(pointer);
        let converted = is_marked
            && after.and_then(file_target).is_some_and(|file| {
                key_file_name(file)
                    && original(pointer)
                        .as_ref()
                        .map(busbar_contract::secure::SecureString::as_str)
                        == Some(file)
                    && regular_file(file)
            });
        if converted {
            continue;
        }
        return Err(if is_marked {
            format!("CONFIG: `{shown}`: `{pointer}` was not converted to an existing key file")
        } else {
            format!("CONFIG: `{shown}`: the credential slot `{pointer}` must settle unchanged")
        });
    }
    if !equal_except(bound, settled, "", marked) {
        return Err(format!(
            "CONFIG: `{shown}`: its settled configuration changed outside its marked credential"
        ));
    }
    Ok(())
}

/// `{file: F}` exactly: one key, a string.
fn file_target(value: View<'_>) -> Option<&str> {
    if !value.is_object() || value.len() != 1 {
        return None;
    }
    value.get("file")?.as_text().map(|file| file.expose())
}

/// A key-file name core may write: non-empty, at most 4096 bytes, no C0, DEL or C1 character.
fn key_file_name(file: &str) -> bool {
    !file.is_empty() && file.len() <= 4096 && !file.chars().any(char::is_control)
}

/// B-S2: `a` and `b` are equal everywhere except at (and under) the `marked` pointers.
fn equal_except(a: View<'_>, b: View<'_>, path: &str, marked: &[String]) -> bool {
    if marked.iter().any(|pointer| pointer == path) {
        return true;
    }
    if a.is_object() && b.is_object() {
        return a.len() == b.len()
            && a.members().all(|(key, left)| {
                let key = key.expose();
                b.get(key).is_some_and(|right| {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    equal_except(left, right, &format!("{path}/{escaped}"), marked)
                })
            });
    }
    if a.is_array() && b.is_array() {
        return a.len() == b.len()
            && a.items()
                .zip(b.items())
                .enumerate()
                .all(|(index, (left, right))| {
                    equal_except(left, right, &format!("{path}/{index}"), marked)
                });
    }
    a.same(b)
}

/// The value at an RFC 6901 `pointer` of `value`, if present.
pub(super) fn at<'v>(value: View<'v>, pointer: &str) -> Option<View<'v>> {
    if pointer.is_empty() {
        return Some(value);
    }
    let mut node = value;
    for token in pointer.strip_prefix('/')?.split('/') {
        let token = token.replace("~1", "/").replace("~0", "~");
        node = if node.is_array() {
            node.at(token.parse::<usize>().ok()?)?
        } else {
            node.get(&token)?
        };
    }
    Some(node)
}

#[cfg(test)]
mod expansion_tests {
    use super::*;

    #[test]
    fn array_positions_use_canonical_indexes_and_wildcards() {
        let input = SecureJson::parse(br#"["a","b"]"#).unwrap();
        for (pattern, expected) in [
            ("/1", vec!["/1"]),
            ("/01", vec![]),
            ("/+1", vec![]),
            ("/2", vec![]),
            ("/*", vec!["/0", "/1"]),
        ] {
            let mut paths = std::collections::BTreeSet::new();
            expand(input.view(), pattern, &mut paths).unwrap();
            assert_eq!(
                paths.iter().map(String::as_str).collect::<Vec<_>>(),
                expected
            );
        }
    }
}
