// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Schema projection of the canonical credential mutation outcomes.
use crate::RESPONSES_KEY;
use serde_json::{json, Map, Value};

fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/{name}")})
}

pub(super) fn complete(paths: &mut Map<String, Value>, schemas: &mut Map<String, Value>) {
    if let Some(codes) = schemas
        .get_mut("Error")
        .and_then(|schema| schema.pointer_mut("/properties/error/properties/code/enum"))
        .and_then(Value::as_array_mut)
    {
        for code in [
            "idempotency_mismatch",
            "mutation_applied",
            "action_in_flight",
        ] {
            if !codes.contains(&json!(code)) {
                codes.push(json!(code));
            }
        }
    }
    schemas.insert("MutationAppliedError".into(),json!({
        "type":"object",
        "properties":{
            "error":{"type":"object","properties":{"code":{"const":"mutation_applied"},"message":{"type":"string"}},"required":["code","message"]},
            "effect":{"const":"applied"},"operation":{"enum":["key.rotate","key.patch","key.delete"]},
            "resource":{"type":"string","description":"Non-secret key:<id> identity"},
            "recovery":{"enum":["rotate_with_new_action","reread_resource"]},"credential_recoverable":{"const":false}
        },
        "required":["error","effect","operation","resource","recovery","credential_recoverable"],
        "description":"The key mutation is known committed; a later cache/readback step failed. This is not a rejected/no-effect mutation. Reconcile the named resource. Rotation's new secret is not recoverable from this response; never repeat the old action to rotate again."
    }));
    let prefix = busbar_core_admin::v1::contract::ADMIN_PREFIX;
    for (path, method) in [
        ("/keys/{id}/rotate", "post"),
        ("/keys/{id}", "patch"),
        ("/keys/{id}", "delete"),
    ] {
        if let Some(operation) = paths
            .get_mut(&format!("{prefix}{path}"))
            .and_then(|methods| methods.get_mut(method))
        {
            operation[RESPONSES_KEY]["409"]["content"]["application/json"]["schema"] =
                json!({"anyOf":[reference("Error"),reference("MutationAppliedError")]});
        }
    }
}
