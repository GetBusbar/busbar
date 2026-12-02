// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-owned user-input schemas. These are separate from plugin lifecycle settings schemas:
//! SecretRef syntax is parsed before material is resolved and lent to a plugin.

use serde_json::{json, Value};

mod core;
mod host;
mod integer_token;
#[cfg(test)]
mod store_secret_tests;
mod tables;

pub(super) use core::{
    component_reference as core_reference, insert_components as insert_core_components,
};
#[cfg(test)]
mod tests;

fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/$defs/{name}")})
}
fn nullable(schema: Value) -> Value {
    json!({"anyOf":[schema,{"type":"null"}]})
}
fn strings() -> Value {
    json!({"type":"array","items":{"type":"string"}})
}
fn dictionary(value: Value) -> Value {
    json!({"type":"object","additionalProperties":value})
}
fn object(properties: Value) -> Value {
    json!({"type":"object","properties":properties,"additionalProperties":false})
}

pub fn schema_document() -> Value {
    let mut definitions = tables::definitions();
    core::definitions(&mut definitions);
    host::definitions(&mut definitions);
    let mut secret = busbar_contract::secret_ref::oneof_schema();
    secret["writeOnly"] = json!(true);
    secret["description"] = json!(
        "Core user-input SecretRef grammar. Plugin-declared shorthand is resolved separately; use explicit module/settings for portable forms. Never an inline credential."
    );
    definitions.insert("SecretRef".into(), secret);
    let accept = json!({"enum":["plaintext","unverified_tls"]});
    let mut insecure = object(json!({
        "accept":{"oneOf":[accept.clone(),{"type":"array","items":accept}]},
        "reason":nullable(json!({"type":"string"}))
    }));
    insecure["required"] = json!(["accept"]);
    insecure["description"] = json!(
        "TRANSPORT-SECURITY-POLICY §4: the insecure transports this instance accepts, beside its module. Absent or null: verified TLS only."
    );
    insecure["x-busbar-runtime-validation"] =
        json!(["the accepted list and its reason are judged at load (BUSBAR-3163)"]);
    definitions.insert("InsecureTransport".into(), insecure);
    let mut reach = json!({"type":"array","uniqueItems":true,"items":{"type":"string"}});
    reach["description"] = json!(
        "H-OUTBOUND-AUTHZ §3.10: the origins this instance may reach at a private or loopback address, beside its module; the instance-scoped analogue of a registration's allow_private. Each is an exact origin `https://host[:port]`, `http://` only to a loopback host, or any port on loopback (`http(s)://localhost:*`, `127.0.0.1:*`, `[::1]:*`). Absent, null or empty: no lift."
    );
    reach["x-busbar-runtime-validation"] = json!([
        "each entry is an exact origin, judged at load (BUSBAR-3166)",
        "each entry is an origin the instance declares at check (BUSBAR-3166)"
    ]);
    definitions.insert("PrivateReach".into(), reach);
    let store_object = object(json!({
        "module":{"type":"string","default":""},
        "settings":{"type":"object","default":{},"x-busbar-module-settings":true},
        "insecure_transport":nullable(reference("InsecureTransport")),
        "private_reach":nullable(reference("PrivateReach"))
    }));
    let mut store = json!({"oneOf":[store_object,{
        "type":"array","prefixItems":[{"type":"string"},{"type":"object","x-busbar-module-settings":true}],
        "items":{},"minItems":0,"maxItems":2,
        "description":"Existing positional parser form: [], [module], or [module, settings]. Omitted trailing fields use the same defaults as the object form."
    }]});
    store["description"] = json!(
        "The singular store wrapper, canonically an object. Its parser also accepts a positional array. Omitted module defaults to an empty string and omitted settings to an empty object; configuration resolution requires a selected store module."
    );
    store["x-busbar-runtime-validation"] = json!([
        "a store selection is required and its module must resolve to an admitted store",
        "module lifecycle settings after host secret resolution",
        "store changes require a process restart"
    ]);
    definitions.insert("Store".into(), store);
    let mut secret_module_object = object(json!({
        "module":{"type":"string"},
        "settings":{"type":"object","default":{},"x-busbar-module-settings":true},
        "insecure_transport":nullable(reference("InsecureTransport")),
        "private_reach":nullable(reference("PrivateReach"))
    }));
    secret_module_object["required"] = json!(["module"]);
    let mut secret_module = json!({"oneOf":[secret_module_object,{
        "type":"array","prefixItems":[{"type":"string"},{"type":"object","x-busbar-module-settings":true}],
        "items":{},"minItems":1,"maxItems":2,
        "description":"Existing positional parser form: [module] or [module, settings]. Omitted settings default to an empty object."
    }]});
    secret_module["description"] = json!(
        "One named secret instance under secrets (IF §8.2), keyed by its instance name, canonically an object: module names the admitted secret image (or a declared former name) and settings are its own initialization settings. The parser also accepts a positional array. Per-reference SecretRef settings are a separate input."
    );
    secret_module["x-busbar-runtime-validation"] = json!([
        "module must resolve to an admitted secret image; built-in env/file modules take no module-level configuration",
        "initialization SecretRefs resolve only through the bootstrap env/file resolvers, never another secret plugin",
        "module lifecycle settings after bootstrap secret resolution",
        "secret module initialization changes require a process restart"
    ]);
    definitions.insert("SecretModule".into(), secret_module);
    let mut secrets = dictionary(reference("SecretModule"));
    secrets["default"] = json!({});
    secrets["description"] = json!(
        "Module-keyed secret initialization map. Module selection and bootstrap SecretRef restrictions are runtime validation, not new wrapper fields."
    );
    let scope = nullable(json!({"enum":["read-only","full"]}));
    definitions.insert(
        "BrowserLogin".into(),
        object(json!({
            "max_failures":nullable(json!({"type":"integer","minimum":0,"maximum":u32::MAX,
                "x-busbar-integer-token":"unsigned"})),
            "failure_window":nullable(json!({"type":"string"}))
        })),
    );
    let mut identity = object(json!({
        "module":{"type":"string"}, "max_admin_scope":scope,
        "token":nullable(reference("SecretRef")),
        "browser_login":nullable(reference("BrowserLogin")),
        "settings":{"type":"object","default":{},"x-busbar-module-settings":true},
        "insecure_transport":nullable(reference("InsecureTransport")),
        "private_reach":nullable(reference("PrivateReach"))
    }));
    identity["required"] = json!(["module"]);
    identity["x-busbar-runtime-validation"] = json!([
        "module resolution",
        "operator token applicability",
        "browser login kind and client-secret requirement",
        "module lifecycle settings after host secret resolution"
    ]);
    definitions.insert("IdentityProvider".into(), identity);
    let modes =
        nullable(json!({"type":"array","items":{"enum":["time-bound","user-bound","both"]}}));
    // A grant is `allowed_<root term>`, every plane alike (a plane's member sets among the kinds it
    // grants): the owner accepts any nonempty root term after allowed_ and never appends an s;
    // whether a loaded plane declares the term is runtime validation's. Three-state as the owning
    // parser reads it: a list, or `null` (no list). Dot matches line terminators too: the owning
    // parser uses a string prefix, not ASCII IDs.
    let plane_grant = "^allowed_[\\s\\S]+$";
    let mut ceiling = object(json!({
        "max_ttl":nullable(json!({"type":"string"})), "binding_modes":modes
    }));
    ceiling["patternProperties"] = json!({});
    ceiling["patternProperties"][plane_grant] = nullable(strings());
    definitions.insert("MintCeiling".into(), ceiling);
    definitions.insert(
        "AuthPolicy".into(),
        object(json!({
            "self_mint":nullable(json!({"type":"boolean"})), "binding_modes":modes,
            "max_ttl":nullable(json!({"type":"string"})),
            "mint_ceilings":dictionary(reference("MintCeiling"))
        })),
    );
    let verb_names: Vec<_> = busbar_core_admin::verb::admin_grant_rows()
        .map(|row| row.name)
        .collect();
    let mut binding = object(json!({
        "group":nullable(json!({"type":"string"})),
        "admin_scope":scope,"verbs":{"anyOf":[{"const":"*"},{"type":"array","items":{"enum":verb_names}},{"type":"null"}],
            "x-busbar-runtime-validation":"Names must be declared by this build's admin verb table."}
    }));
    binding["patternProperties"] = json!({});
    binding["patternProperties"][plane_grant] = nullable(strings());
    binding["x-busbar-runtime-validation"] = json!([
        "plane grant root terms must be declared by an installed plane",
        "verb names must exist in the closed admin table",
        "group and member-set references"
    ]);
    definitions.insert("RoleBinding".into(), binding);
    let mut admin_names = strings();
    admin_names["default"] = json!(busbar_kernel::config::auth::default_admin_auth_names());
    let mut chain = strings();
    chain["default"] = json!([]);
    let mut auth = object(json!({
        "signing_key":nullable(reference("SecretRef")),"chain":chain,"admin_auth":admin_names,
        "role_bindings":dictionary(dictionary(reference("RoleBinding"))),
        "key_ttl":nullable(json!({"type":"string"})),"policy":reference("AuthPolicy"),
        "require_if_match":nullable(json!({"type":"boolean"}))
    }));
    auth["x-busbar-runtime-validation"] = json!([
        "provider names and signing key requirements",
        "duration parsing and policy ceiling consistency",
        "named role grants and plane declarations"
    ]);
    definitions.insert("Auth".into(), auth);
    definitions.insert("Export".into(), export_schema());
    let mut document = json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "x-busbar-settings-profile":"integer-token-v1",
        "$defs":definitions,
        "type":"object",
        "properties":{
            "auth":nullable(reference("Auth")),
            "identity-providers":dictionary(reference("IdentityProvider")),
            "export":dictionary(reference("Export")),
            "providers":dictionary(reference("ProviderDeployment")),
            "plugins":reference("Plugins"),
            "groups":dictionary(reference("Group")),
            "hooks":dictionary(reference("HookDefinition")),
            "store":nullable(reference("Store")),
            "secrets":secrets
        },
        "additionalProperties":true,
        "x-busbar-partial":true,
        "description":"User-input forms for host-owned fields and installed planes that explicitly declare raw user-configuration schemas. Not a complete boot schema: undeclared top-level blocks remain with their owning parser. The provider catalog is a separate document using ProviderCatalogEntry."
    });
    // The core issuer's section is the kernel config's `issuer` block (`DeployCfg::issuer`); its
    // grammar is the installed issuer owner's input schema.
    document["properties"]["issuer"] = nullable(reference(host::ISSUER_INPUT_DEF));
    document
}

fn export_schema() -> Value {
    let capabilities = busbar_kernel::export::configuration_capabilities();
    let producers = capabilities["streams"]
        .as_array()
        .expect("owning producer table is an array");
    let names: Vec<_> = producers.iter().map(|s| s["name"].clone()).collect();
    let fields: std::collections::BTreeSet<_> = producers
        .iter()
        .flat_map(|s| s["produced_fields"].as_array().unwrap())
        .map(|s| s.as_str().unwrap())
        .collect();
    let field_list = json!({"type":"array","minItems":1,"uniqueItems":true,
        "items":{"enum":fields}});
    let mut schema = object(json!({
        "module":{"type":"string"},
        "streams":nullable(json!({"type":"array","minItems":1,"uniqueItems":true,"items":{"enum":names}})),
        "fields":nullable(field_list),
        "durable":{"const":false,"default":false,"description":"true is rejected by the owning resolver; durable spooling is not implemented."},
        "settings":{"type":"object","default":{},"x-busbar-module-settings":true}
    }));
    schema["required"] = json!(["module"]);
    let mut rules = Vec::new();
    for producer in producers {
        let present = json!({"required":["streams"],"properties":{"streams":{"type":"array","contains":{"const":producer["name"]}}}});
        let then = if producer["fields_override"] == false {
            json!({"properties":{"fields":{"type":"null"}}})
        } else {
            let required: Vec<_> = producer["pinned_fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| json!({"contains":{"const":field}}))
                .collect();
            json!({"properties":{"fields":{"anyOf":[{"type":"null"},{"type":"array","allOf":required}]}}})
        };
        rules.push(json!({"if":present,"then":then}));
    }
    // Enumerate the finite subscribed sets to prevent fields from a different stream. With
    // no subscription stated the module owns the default; runtime admission performs that
    // context-dependent check.
    for mask in 1..(1usize << producers.len()) {
        let selected: Vec<_> = producers
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, s)| s)
            .collect();
        let names: Vec<_> = selected.iter().map(|s| s["name"].clone()).collect();
        let available: std::collections::BTreeSet<_> = selected
            .iter()
            .flat_map(|s| s["produced_fields"].as_array().unwrap())
            .map(|s| s.as_str().unwrap())
            .collect();
        rules.push(json!({"if":{"required":["streams"],"properties":{"streams":{"type":"array","minItems":names.len(),"maxItems":names.len(),"items":{"enum":names}}}},
            "then":{"properties":{"fields":{"anyOf":[{"type":"null"},{"type":"array","items":if available.is_empty() { json!({"not":{}}) } else { json!({"enum":available}) }}]}}}}));
    }
    schema["allOf"] = json!(rules);
    schema["x-busbar-capabilities"] = capabilities;
    schema["x-busbar-runtime-validation"] = json!([
        "module exists and carries each selected stream",
        "omitted streams use the module's carried streams; fields are checked against those defaults",
        "module lifecycle settings after host secret resolution"
    ]);
    schema
}

pub(super) fn extension() -> Value {
    let scope_kinds: std::collections::BTreeSet<_> =
        busbar_kernel::plane_driver::registry::plane_decls()
            .iter()
            .flat_map(|declaration| declaration.scope_kinds.iter().copied())
            .collect();
    let mut extension = json!({"version":1,"context":"user_configuration","reference_base":"schema","schema":schema_document(),
        "declared_plane_scope_kinds":scope_kinds,
        "admin_verbs":busbar_core_admin::verb::admin_grant_rows().map(|row|json!({"name":row.name,"scope":row.scope.as_str()})).collect::<Vec<_>>(),
        "ownership":{
            "plugins":"host PluginsCfg loader, trust/fetch policy; runtime-only first_party_floors excluded",
            "groups":"host GroupCfg, compact LimitCfg and ChildDefault; runtime validation owns tree and member-set references",
            "hooks":"deploy HookDefCfg; admin POST/PUT use distinct HookCfg schema",
            "auth":"host AuthDeployCfg and policy prepass",
            "identity-providers":"host IdentityProviderCfg wrapper; module owns settings",
            "export":"host ExportDefCfg and export projection resolver; module owns settings",
            "store":"host StoreCfg singular wrapper; selected store module owns settings",
            "secrets":"host SecretModuleCfg map keyed by module; initialization settings resolve only bootstrap env/file SecretRefs",
            "providers":"host ProviderDeploy grammar; protocol-specific remainder belongs to the plane",
            "provider_catalog":"separate document: map of ProviderCatalogEntry",
            "other_plane_sections":"declaring plane owns its user-input grammar; lifecycle settings_schema is not a substitute"
        },
        "validation":"This generated form contract does not certify boot. Resolve plugin and plane capabilities, references, secret material, duration/URL semantics and cross-field policy using the normal configuration validation path. Plugin lifecycle schemas describe the resolved settings crossing, not raw user SecretRef input."});
    extension["ownership"]["issuer"] = json!(
        "installed authorization-server owner input_schema; absence is explicitly unsupported"
    );
    extension
}

pub fn validator(schema: &Value) -> jsonschema::Validator {
    integer_token::validator(schema).expect("generated user-configuration schema compiles")
}
