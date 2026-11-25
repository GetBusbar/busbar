// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API r5 section 2 (MR2): `x-busbar-verb` on every scoped operation of the generated
//! document is its verb-table row's name. Moved with the generator from busbar-core-admin
//! (src/v1/json/tests/admin_grant_tests.rs).

use busbar_core_admin::admin_codec::verbs::name_at;

#[test]
fn openapi_every_op_has_verb() {
    let doc = busbar_openapi_gen::openapi_doc();
    let paths = doc["paths"].as_object().expect("paths");
    for (path, methods) in paths {
        for (method, op) in methods.as_object().expect("methods") {
            if !op.is_object() || op.get("x-busbar-required-scope").is_none() {
                continue;
            }
            let verb = op["x-busbar-verb"].as_str().unwrap_or_else(|| {
                panic!("{method} {path} carries x-busbar-required-scope but no x-busbar-verb")
            });
            assert_eq!(
                name_at(&method.to_uppercase(), path),
                Some(verb),
                "{method} {path}: the verb is the table row's name"
            );
        }
    }
}
