// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Discovery and botocore document shapes expressed as JSON Schema for the pinned-document validator.

use super::{json, schema, tree, Map, SchemaShape, SpecError, Value, DRAFT_2020_12};

fn reference(name: &str) -> Value {
    let escaped = name.replace('~', "~0").replace('/', "~1");
    json!({"$ref": format!("#/$defs/{escaped}")})
}

fn proto_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn discovery(shape: &Value) -> Value {
    let Some(object) = shape.as_object() else {
        return shape.clone();
    };
    if let Some(name) = shape["$ref"].as_str() {
        return reference(name);
    }
    let mut out = Map::new();
    if let Some(kind) = shape["type"].as_str().filter(|kind| *kind != "any") {
        out.insert("type".to_owned(), json!(kind));
    }
    if let Some(choices) = object.get("enum") {
        out.insert("enum".to_owned(), choices.clone());
    }
    if let Some(properties) = shape["properties"].as_object() {
        let mut said = Map::new();
        let mut required = Vec::new();
        for (name, property) in properties.iter() {
            said.insert(name.clone(), discovery(property));
            let proto = proto_name(name);
            if proto != name.as_str() {
                said.insert(proto.clone(), discovery(property));
            }
            if property["required"].as_bool() == Some(true) {
                // Proto JSON accepts either spelling, including for a required field.
                required.push(if proto == name.as_str() {
                    json!({"required": [name]})
                } else {
                    json!({"anyOf": [{"required": [name]}, {"required": [proto]}]})
                });
            }
        }
        out.insert("properties".to_owned(), Value::from(said));
        if !required.is_empty() {
            out.insert("allOf".to_owned(), Value::from(required));
        }
        out.insert(
            "additionalProperties".to_owned(),
            object
                .get("additionalProperties")
                .map_or(json!(false), discovery),
        );
    } else if let Some(extra) = object.get("additionalProperties") {
        out.insert("additionalProperties".to_owned(), discovery(extra));
    }
    if let Some(items) = object.get("items") {
        out.insert("items".to_owned(), discovery(items));
    }
    Value::from(out)
}

fn named_shape<'a>(shape: &'a Value, member: &str) -> Result<&'a str, SpecError> {
    shape[member]["shape"]
        .as_str()
        .ok_or_else(|| SpecError::new(format!("botocore `{member}` does not name its shape")))
}

fn bounds(shape: &Value, out: &mut Map, minimum: &str, maximum: &str) {
    if let Some(n) = shape.get("min") {
        out.insert(minimum.to_owned(), n.clone());
    }
    if let Some(n) = shape.get("max") {
        out.insert(maximum.to_owned(), n.clone());
    }
}

fn structure(shape: &Value, out: &mut Map) -> Result<(), SpecError> {
    let mut properties = Map::new();
    let mut required = Vec::new();
    if let Some(members) = shape["members"].as_object() {
        for (name, member) in members.iter() {
            if matches!(
                member["location"].as_str(),
                Some("uri" | "header" | "headers" | "querystring")
            ) {
                continue;
            }
            let target = member["shape"].as_str().ok_or_else(|| {
                SpecError::new(format!("botocore member `{name}` does not name its shape"))
            })?;
            properties.insert(name.clone(), reference(target));
            if shape["required"]
                .as_array()
                .is_some_and(|names| names.iter().any(|n| n.as_str() == Some(name.as_str())))
            {
                required.push(json!(name));
            }
        }
    }
    if shape["exception"].as_bool() == Some(true) {
        properties.insert("__type".to_owned(), json!({"type": "string"}));
        properties.insert("code".to_owned(), json!({"type": "string"}));
    }
    out.insert("type".to_owned(), json!("object"));
    out.insert("properties".to_owned(), Value::from(properties));
    out.insert("additionalProperties".to_owned(), json!(false));
    if !required.is_empty() {
        out.insert("required".to_owned(), Value::from(required));
    }
    if shape["union"].as_bool() == Some(true) {
        out.insert("minProperties".to_owned(), json!(1));
        out.insert("maxProperties".to_owned(), json!(1));
    }
    Ok(())
}

fn smithy(shape: &Value) -> Result<Value, SpecError> {
    if shape["document"].as_bool() == Some(true) {
        return Ok(json!({}));
    }
    let mut out = Map::new();
    match shape["type"].as_str() {
        Some("structure") => structure(shape, &mut out)?,
        Some("list") => {
            out.insert("type".to_owned(), json!("array"));
            out.insert("items".to_owned(), reference(named_shape(shape, "member")?));
            bounds(shape, &mut out, "minItems", "maxItems");
        }
        Some("map") => {
            out.insert("type".to_owned(), json!("object"));
            out.insert(
                "additionalProperties".to_owned(),
                reference(named_shape(shape, "value")?),
            );
        }
        Some("string") => {
            out.insert("type".to_owned(), json!("string"));
            for keyword in ["enum", "pattern"] {
                if let Some(value) = shape.get(keyword) {
                    out.insert(keyword.to_owned(), value.clone());
                }
            }
            bounds(shape, &mut out, "minLength", "maxLength");
        }
        Some("integer" | "long") => {
            out.insert("type".to_owned(), json!("integer"));
            bounds(shape, &mut out, "minimum", "maximum");
        }
        Some("float" | "double") => {
            out.insert("type".to_owned(), json!("number"));
            bounds(shape, &mut out, "minimum", "maximum");
        }
        Some("boolean") => {
            out.insert("type".to_owned(), json!("boolean"));
        }
        Some("blob") => {
            out.insert("type".to_owned(), json!("string"));
        }
        Some("timestamp") => {
            out.insert("type".to_owned(), json!(["number", "string"]));
        }
        other => {
            return Err(SpecError::new(format!(
                "unsupported botocore shape type {other:?}"
            )))
        }
    }
    Ok(Value::from(out))
}

pub(super) fn read(
    reader: &str,
    name: &str,
    bytes: &[u8],
    pointer: &str,
) -> Result<SchemaShape, SpecError> {
    let document = tree(name, bytes)?;
    let (collection, prefix) = if reader == "discovery" {
        ("schemas", "#/schemas/")
    } else {
        ("shapes", "#/shapes/")
    };
    let (envelope, at) = if reader == "discovery" {
        pointer
            .split_once('=')
            .map_or((None, pointer), |(member, at)| {
                (Some(member.trim()), at.trim())
            })
    } else {
        (None, pointer)
    };
    let target = at
        .strip_prefix(prefix)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SpecError::new(format!(
                "{name}: a {reader} pointer is {prefix}<Name>: {pointer}"
            ))
        })?;
    let shapes = document[collection].as_object().ok_or_else(|| {
        SpecError::new(format!("{name}: no {collection} in this {reader} document"))
    })?;
    if json::pointer(&document, &at[1..]).is_none() {
        return Err(SpecError::new(format!(
            "{name}: the pointer `{at}` names nothing"
        )));
    }
    let mut defs = Map::new();
    for (key, shape) in shapes.iter() {
        let said = if reader == "discovery" {
            discovery(shape)
        } else {
            smithy(shape)?
        };
        defs.insert(key.clone(), said);
    }
    let mut root = json!({"$schema": DRAFT_2020_12, "$defs": defs});
    let translated = format!("#/$defs/{target}");
    let message = json!({"$ref": translated});
    if let Some(member) = envelope {
        if member.is_empty() {
            return Err(SpecError::new(format!(
                "{name}: an error envelope needs a member name"
            )));
        }
        // AIP-193's HTTP error adds the google.rpc.Code name to the proto Status message.
        let status_at = format!("/$defs/{target}/properties");
        let properties = json::pointer_mut(&mut root, &status_at)
            .and_then(|v| v.as_object_mut())
            .ok_or_else(|| {
                SpecError::new(format!(
                    "{name}: an HTTP error envelope must wrap a message"
                ))
            })?;
        properties.insert("status".to_owned(), json!({"type": "string"}));
        let mut properties = Map::new();
        properties.insert(member.to_owned(), message);
        root["type"] = json!("object");
        root["properties"] = Value::from(properties);
        root["required"] = json!([member]);
        root["additionalProperties"] = json!(false);
    } else {
        root["$ref"] = message["$ref"].clone();
    }
    let compiled = json::to_vec(&root).map_err(|e| SpecError::new(e.to_string()))?;
    schema(&format!("{name} [{reader}]"), &compiled, "")
}
