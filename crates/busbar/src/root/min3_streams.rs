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

/// The far protocols a streams door can serve (the Twilio adapter dials OpenAI Realtime).
const OPENAI_REALTIME: &str = "openai_realtime";
const GEMINI_LIVE: &str = "gemini_live";

/// Each door the streams settings name, with the protocol its far end must speak.
const DOORS: [(&str, &str); 4] = [
    ("realtime", OPENAI_REALTIME),
    ("gemini", GEMINI_LIVE),
    ("twilio", OPENAI_REALTIME),
    ("sdp", OPENAI_REALTIME),
];

/// A name as a caller of `protocol` may spell it: Gemini callers may add the `models/` prefix.
fn alias<'a>(protocol: &str, name: &'a str) -> &'a str {
    if protocol == GEMINI_LIVE {
        name.strip_prefix("models/").unwrap_or(name)
    } else {
        name
    }
}

/// One selectable entry: its name, its resolved protocol and the model name sent on the wire.
#[derive(Clone, Copy)]
struct Entry<'a> {
    name: &'a str,
    protocol: &'a str,
    wire: &'a str,
}

/// The name two entries both answer to. Entry names answer at every door; a wire name answers
/// only under its own protocol, so the same wire model may serve two protocols.
fn clash<'a>(a: Entry<'a>, b: Entry<'_>) -> Option<&'a str> {
    let (a_name, a_wire) = (alias(a.protocol, a.name), alias(a.protocol, a.wire));
    let (b_name, b_wire) = (alias(b.protocol, b.name), alias(b.protocol, b.wire));
    [
        (a_name, b_name, true),
        (a_name, b_wire, true),
        (a_wire, b_name, true),
        (a_wire, b_wire, a.protocol == b.protocol),
    ]
    .into_iter()
    .find(|(x, y, counts)| *counts && x == y)
    .map(|(x, ..)| x)
}

/// LOAD-TIME CHECK of the resolved streams selection (after [`resolve`]): every member speaks a
/// streams protocol, every configured door names an entry whose provider speaks the door's own
/// protocol (no cross-protocol bridging), and no selector a caller can send names two entries.
/// The error names the setting that is wrong; the instance does not open.
pub(super) fn validate(bag: &Value) -> Result<(), String> {
    let bag = section(bag);
    let mut entries = Vec::new();
    if let Some(models) = bag.get("models") {
        let models = models
            .as_object()
            .ok_or_else(|| "streams.models: expected a map of entries".to_owned())?;
        for (name, member) in models.iter() {
            let protocol = ["protocol", "dialect"]
                .into_iter()
                .find_map(|field| member.get(field).and_then(Value::as_str))
                .ok_or_else(|| format!("streams.models.{name}: no resolved protocol"))?;
            if ![OPENAI_REALTIME, GEMINI_LIVE].contains(&protocol) {
                return Err(format!(
                    "streams.models.{name}: protocol '{protocol}' is not served by a streams door \
                     ({OPENAI_REALTIME} or {GEMINI_LIVE})"
                ));
            }
            let wire = member
                .get("upstream_model")
                .and_then(Value::as_str)
                .unwrap_or(name);
            entries.push(Entry {
                name,
                protocol,
                wire,
            });
        }
    }
    if let Some(doors) = bag.get("doors").filter(|doors| !doors.is_null()) {
        let doors = doors
            .as_object()
            .ok_or_else(|| "streams.doors: expected a map of doors".to_owned())?;
        for (door, entry) in doors.iter() {
            let Some(&(_, needs)) = DOORS.iter().find(|(key, _)| *key == door) else {
                return Err(format!(
                    "streams.doors.{door}: not a streams door (realtime, gemini, twilio or sdp)"
                ));
            };
            if entry.is_null() {
                continue;
            }
            let entry = entry
                .as_str()
                .ok_or_else(|| format!("streams.doors.{door}: expected an entry name"))?;
            let speaks = entries
                .iter()
                .find(|one| one.name == entry)
                .ok_or_else(|| {
                    format!("streams.doors.{door}: '{entry}' is not an entry of streams.models")
                })?
                .protocol;
            if speaks != needs {
                return Err(format!(
                    "streams.doors.{door}: entry '{entry}' speaks '{speaks}', the door serves '{needs}'"
                ));
            }
        }
    }
    for (at, one) in entries.iter().enumerate() {
        for other in &entries[at + 1..] {
            if let Some(name) = clash(*one, *other) {
                return Err(format!(
                    "streams.models: entries '{}' and '{}' both answer to '{name}'",
                    one.name, other.name
                ));
            }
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

/// The streams image numbers its D_ROUTE declarations in door order. The SDP setting controls
/// the mint, offer and sideband together. A legacy single-model bag configured all six.
pub(super) fn serves(bag: &Value, route: u32) -> bool {
    let key = match route {
        1..=3 => "sdp",
        4 => "gemini",
        5 => "twilio",
        6 => "realtime",
        _ => return true,
    };
    let bag = section(bag);
    match bag.get("doors") {
        Some(doors) => doors.get(key).and_then(Value::as_str).is_some(),
        None => bag
            .get("session")
            .and_then(|s| s.get("model"))
            .and_then(Value::as_str)
            .is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_contract::json::json;

    #[test]
    fn only_configured_doors_claim_routes_and_the_legacy_model_keeps_all_six() {
        let served = |bag: Value| (1..=6).filter(|id| serves(&bag, *id)).collect::<Vec<_>>();
        for (bag, ids) in [
            (json!({}), vec![]),
            (json!({"doors":{}}), vec![]),
            (json!({"doors":{"sdp":"a"}}), vec![1, 2, 3]),
            (json!({"doors":{"gemini":"a","realtime":"b"}}), vec![4, 6]),
            (json!({"doors":{"twilio":"a","gemini":null}}), vec![5]),
            (
                json!({"streams":{"session":{"model":"old"}}}),
                vec![1, 2, 3, 4, 5, 6],
            ),
        ] {
            assert_eq!(served(bag), ids);
        }
    }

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

    /// The documented two-provider example: each door names an entry its own protocol serves.
    fn example() -> Value {
        json!({"streams":{
            "models":{
                "realtime":{"provider":"openai","protocol":"openai_realtime","upstream_model":"gpt-realtime"},
                "live":{"provider":"google","dialect":"gemini_live","upstream_model":"models/gemini-live-2.5"}
            },
            "doors":{"realtime":"realtime","twilio":"realtime","sdp":"realtime","gemini":"live"}
        }})
    }

    #[test]
    fn the_resolved_example_selection_loads() {
        assert_eq!(validate(&example()), Ok(()));
        // Absent and null doors serve nothing and are not checked.
        assert_eq!(
            validate(&json!({"models":{"a":{"protocol":"gemini_live"}},"doors":{"sdp":null}})),
            Ok(())
        );
        // A legacy single-model bag has no doors to check.
        assert_eq!(
            validate(
                &json!({"session":{"model":"a"},"models":{"a":{"protocol":"openai_realtime"}}})
            ),
            Ok(())
        );
    }

    #[test]
    fn a_door_that_names_an_unknown_entry_or_another_protocol_is_refused_by_name() {
        let mut bag = example();
        bag["streams"]["doors"]["gemini"] = Value::from("realtime");
        assert_eq!(
            validate(&bag).unwrap_err(),
            "streams.doors.gemini: entry 'realtime' speaks 'openai_realtime', the door serves 'gemini_live'"
        );
        let mut bag = example();
        bag["streams"]["doors"]["twilio"] = Value::from("live");
        assert_eq!(
            validate(&bag).unwrap_err(),
            "streams.doors.twilio: entry 'live' speaks 'gemini_live', the door serves 'openai_realtime'"
        );
        let mut bag = example();
        bag["streams"]["doors"]["sdp"] = Value::from("missing");
        assert_eq!(
            validate(&bag).unwrap_err(),
            "streams.doors.sdp: 'missing' is not an entry of streams.models"
        );
        let mut bag = example();
        bag["streams"]["doors"]["nova"] = Value::from("realtime");
        assert_eq!(
            validate(&bag).unwrap_err(),
            "streams.doors.nova: not a streams door (realtime, gemini, twilio or sdp)"
        );
    }

    #[test]
    fn a_member_on_a_protocol_no_door_serves_is_refused() {
        let why = validate(&json!({"models":{"s":{"protocol":"bedrock_sonic"}}})).unwrap_err();
        assert!(
            why.starts_with("streams.models.s: protocol 'bedrock_sonic' is not served"),
            "{why}"
        );
    }

    #[test]
    fn a_selector_that_names_two_entries_is_refused_at_load() {
        // Two entries of one protocol share a wire model.
        let why = validate(&json!({"models":{
            "a":{"protocol":"openai_realtime","upstream_model":"gpt-realtime"},
            "b":{"protocol":"openai_realtime","upstream_model":"gpt-realtime"}
        }}))
        .unwrap_err();
        assert_eq!(
            why,
            "streams.models: entries 'a' and 'b' both answer to 'gpt-realtime'"
        );
        // An entry's name is another entry's wire model (the Gemini prefix is not a difference).
        let why = validate(&json!({"models":{
            "gemini-live":{"protocol":"openai_realtime","upstream_model":"x"},
            "live":{"protocol":"gemini_live","upstream_model":"models/gemini-live"}
        }}))
        .unwrap_err();
        assert_eq!(
            why,
            "streams.models: entries 'gemini-live' and 'live' both answer to 'gemini-live'"
        );
        // The same wire model under two protocols is not ambiguous: each door matches its own.
        assert_eq!(
            validate(&json!({"models":{
                "a":{"protocol":"openai_realtime","upstream_model":"shared"},
                "b":{"protocol":"gemini_live","upstream_model":"models/shared"}
            }})),
            Ok(())
        );
        // An entry whose wire model is its own name answers to one name only.
        assert_eq!(
            validate(&json!({"models":{"a":{"protocol":"openai_realtime","upstream_model":"a"}}})),
            Ok(())
        );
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
