// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A 1.5.x CONFIG STILL READS (the config grammar is additive-only). Two rules over core's source:

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use proc_macro2::TokenTree;
use syn::visit::Visit;

use crate::walk;

const SNAPSHOT: &str = "crates/busbar-kernel/src/config/config-schema.snapshot.json";

/// The 1.5.x top-level sections whose grammar a plane owns: each is accepted at boot by the linked
const PLANE_SECTIONS: &[(&str, &str)] = &[
    ("DeployCfg", "agent_push"),
    ("DeployCfg", "agents"),
    ("DeployCfg", "decisions"),
    ("DeployCfg", "mcp"),
    ("DeployCfg", "streams"),
    ("DeployCfg", "tools"),
];

/// Core's crates: a config type a plugin owns is that plugin's to keep.
const CORE_SRC: &[&str] = &[
    "crates/busbar-kernel/src",
    "crates/busbar-contract/src",
    "crates/busbar/src",
    "crates/busbar-core-admin/src",
    "crates/busbar-core-oauth2/src",
    "crates/busbar-core-connector/src",
];

fn rename_all(rule: &str, field: &str) -> String {
    let words: Vec<&str> = field.split('_').filter(|w| !w.is_empty()).collect();
    let cap = |w: &str| {
        let mut c = w.chars();
        c.next()
            .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
            .unwrap_or_default()
    };
    match rule {
        "kebab-case" => field.replace('_', "-"),
        "lowercase" => field.to_ascii_lowercase(),
        "UPPERCASE" | "SCREAMING_SNAKE_CASE" => field.to_ascii_uppercase(),
        "SCREAMING-KEBAB-CASE" => field.to_ascii_uppercase().replace('_', "-"),
        "camelCase" => words
            .iter()
            .enumerate()
            .map(|(i, w)| if i == 0 { (*w).to_string() } else { cap(w) })
            .collect(),
        "PascalCase" => words.iter().map(|w| cap(w)).collect(),
        _ => field.to_string(),
    }
}

/// The key names a field's `#[serde(..)]` adds or replaces: the values of `rename` and `alias` (and
/// whether a field-level `rename` replaces the field's own name), not every string literal such as a
/// `default = "path"` or `with = "module"`.
fn serde_names(attrs: &[syn::Attribute]) -> (bool, Vec<String>) {
    let mut renamed = false;
    let mut names = Vec::new();
    for a in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let toks = walk::tokens(&a.meta);
        for (i, t) in toks.iter().enumerate() {
            let TokenTree::Ident(id) = t else { continue };
            let is_rename = id == "rename";
            if !is_rename && id != "alias" {
                continue;
            }
            for j in i + 1..(i + 6).min(toks.len()) {
                match &toks[j] {
                    TokenTree::Punct(p) if p.as_char() == ',' => break,
                    TokenTree::Literal(l)
                        if matches!(&toks[j - 1], TokenTree::Punct(p) if p.as_char() == '=')
                            && !matches!(toks.get(j - 2), Some(TokenTree::Ident(w)) if w == "serialize") =>
                    {
                        if let Some(s) = l
                            .to_string()
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                        {
                            renamed |= is_rename;
                            names.push(s.to_string());
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    (renamed, names)
}

/// The `rename_all` rule of a struct's `#[serde(..)]`, if any.
fn rename_rule(attrs: &[syn::Attribute]) -> Option<String> {
    for a in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let toks = walk::tokens(&a.meta);
        for (i, t) in toks.iter().enumerate() {
            if matches!(t, TokenTree::Ident(id) if id == "rename_all") {
                if let Some(TokenTree::Literal(l)) = toks.get(i + 2) {
                    let s = l.to_string();
                    return Some(s.trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

/// Every key each struct named `name` accepts, over every declaration of that name in core.
fn accepted_keys(sources: &[walk::Source]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for src in sources {
        for item in walk::items(&src.file.items) {
            let syn::Item::Struct(s) = item else { continue };
            let rule = rename_rule(&s.attrs);
            let keys = out.entry(s.ident.to_string()).or_default();
            let syn::Fields::Named(named) = &s.fields else {
                continue;
            };
            for f in &named.named {
                let Some(id) = &f.ident else { continue };
                let rust = id.to_string();
                let rust = rust.strip_prefix("r#").unwrap_or(&rust).to_string();
                let (renamed, names) = serde_names(&f.attrs);
                if !renamed {
                    keys.insert(match &rule {
                        Some(r) => rename_all(r, &rust),
                        None => rust,
                    });
                }
                keys.extend(names);
            }
        }
    }
    out
}

/// Match the plane's actual descriptor against the frozen field's type, recursively.
fn descriptor_shape_matches(
    shape: &busbar_contract::provider_keys::Shape,
    rust: &str,
    types: &json::Map,
) -> bool {
    use busbar_contract::provider_keys::Shape;
    match (shape, rust) {
        (Shape::Str, "String")
        | (Shape::Bool, "bool")
        | (Shape::StrMap, "HashMap<String, String>") => true,
        (Shape::List(inner), text) if text.starts_with("Vec<") && text.ends_with('>') => {
            descriptor_shape_matches(inner, &text[4..text.len() - 1], types)
        }
        (Shape::OneOf(words), name) => types.get(&name).is_some_and(|ty| {
            if ty["kind"] != "enum" {
                return false;
            }
            let mut actual = words.clone();
            actual.sort();
            let mut expected: Vec<String> = ty["variants"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect();
            expected.sort();
            actual == expected
        }),
        (Shape::Table(table), name) => types.get(&name).is_some_and(|ty| {
            if ty["kind"] != "struct"
                || table.name.as_deref() != Some(name)
                || ty["deny_unknown_fields"].as_bool() != Some(table.deny_unknown)
            {
                return false;
            }
            let fields = ty["fields"].as_object().unwrap();
            table.keys.len() == fields.len()
                && table.keys.iter().all(|key| {
                    fields.get(&key.name).is_some_and(|field| {
                        field["optional"].as_bool() == Some(!key.required)
                            && descriptor_shape_matches(
                                &key.shape,
                                field["type"].as_str().unwrap(),
                                types,
                            )
                    })
                })
        }),
        _ => false,
    }
}

/// The actual plane descriptor is bound to the registry's independently pinned source capture.
fn descriptor_provider_entries(
    sources: &[walk::Source],
    types: &json::Map,
) -> BTreeMap<String, BTreeSet<String>> {
    let registry: json::Value = busbar_contract::yaml::from_str(
        &std::fs::read_to_string(walk::repo().join("plugins.yaml")).unwrap(),
    )
    .unwrap();
    let captures: Vec<_> = registry["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|owner| owner.get("provider_key_census").is_some())
        .collect();
    assert_eq!(
        captures.len(),
        1,
        "the census requires its declared source capture"
    );
    let owner = captures[0];
    assert_eq!(owner["kind"].as_str(), Some("plane"));
    let capture = &owner["provider_key_census"];
    let fixture: json::Value = json::parse_value(
        std::fs::read_to_string(walk::repo().join(capture["fixture"].as_str().unwrap()))
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let text = fixture["descriptor_text"].as_str().unwrap();
    let provenance = &fixture["provenance"];
    assert_eq!(
        provenance["repository"].as_str().unwrap(),
        format!(
            "https://github.com/GetBusbar/{}",
            owner["repo"].as_str().unwrap()
        )
    );
    for field in ["commit", "path", "constant", "sha256"] {
        assert_eq!(
            provenance[field].as_str().unwrap(),
            capture[field].as_str().unwrap(),
            "the captured {field} must match the registry's immutable source record"
        );
    }
    let revision = capture["commit"].as_str().unwrap();
    assert_eq!(revision.len(), 40);
    assert!(revision.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        busbar_contract::sha256_hex(text.as_bytes()),
        capture["sha256"].as_str().unwrap()
    );
    let descriptor = busbar_contract::provider_keys::decode(text.as_bytes())
        .expect("the actual plane descriptor decodes");
    let parser = sources
        .iter()
        .find(|s| s.rel == "crates/busbar-kernel/src/config/providers.rs")
        .unwrap();

    let core: BTreeSet<String> = parser
        .file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Const(c) if c.ident == "CORE_PROVIDER_KEYS" => Some(walk::tokens(&c.expr)),
            _ => None,
        })
        .flatten()
        .filter_map(|t| match t {
            TokenTree::Literal(l) => Some(l.to_string().trim_matches('"').to_string()),
            _ => None,
        })
        .collect();
    assert!(core.contains("base_url"));
    let fields = accepted_keys(sources);
    let mut entries = BTreeMap::new();
    for item in &parser.file.items {
        let syn::Item::Macro(m) = item else { continue };
        if !m.mac.path.is_ident("provider_entry") {
            continue;
        }
        let args: Vec<String> = m
            .mac
            .tokens
            .clone()
            .into_iter()
            .filter_map(|t| match t {
                TokenTree::Ident(id) => Some(id.to_string()),
                _ => None,
            })
            .collect();
        if args.len() != 4 || !fields.get(&args[0]).is_some_and(|f| f.contains("options")) {
            continue;
        }
        let table = match args[3].as_str() {
            "Catalog" => &descriptor.catalog,
            "Deployment" => &descriptor.deployment,
            "Entry" => &descriptor.entry,
            _ => continue,
        };
        let Some(frozen) = types.get(&args[0]).and_then(|t| t["fields"].as_object()) else {
            continue;
        };
        let keys = table
            .keys
            .iter()
            .filter(|key| !core.contains(&key.name))
            .filter(|key| {
                frozen.get(&key.name).is_some_and(|field| {
                    field["optional"].as_bool() == Some(!key.required)
                        && descriptor_shape_matches(
                            &key.shape,
                            field["type"].as_str().unwrap(),
                            types,
                        )
                })
            })
            .map(|key| key.name.clone())
            .collect();
        entries.insert(args[0].clone(), keys);
    }
    let syntax = &parser.file;
    let tokens = quote::quote!(#syntax).to_string();
    // Since d3dc7a93fd the descriptor keys are delegated by behaviour, not by descriptor typing: the
    // parser keeps every non-core key verbatim in the entry's options, and the catalog projects to
    // an admitted plane exactly the keys that plane's own schema owns (IF round 14 §8.6: "nested lists
    // and tables (error_map, model_capabilities) travel inside it"). Both halves must stay.
    assert!(tokens.contains("next_value :: < Value >"));
    assert!(tokens.contains("options . insert"));
    assert!(tokens.contains("entry . options = options"));
    let catalog = sources
        .iter()
        .find(|s| s.rel == "crates/busbar-kernel/src/off_path/plane_provider_catalog.rs")
        .expect("the provider catalog source");
    let catalog = &catalog.file;
    let projection = quote::quote!(#catalog).to_string();
    assert!(projection.contains("schema . owns (k)"));
    assert!(projection.contains("validation_paths"));
    entries
}

fn removed_config_keys(
    types: &json::Map,
    declared: &BTreeMap<String, BTreeSet<String>>,
    delegated: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let mut removed = Vec::new();
    for (name, ty) in types {
        if ty["kind"] != "struct" {
            continue;
        }
        let Some(keys) = declared.get(name) else {
            continue;
        };
        for (field, _) in ty["fields"].as_object().unwrap() {
            if !keys.contains(field)
                && !PLANE_SECTIONS.contains(&(name, field))
                && !delegated.get(name).is_some_and(|keys| keys.contains(field))
            {
                removed.push(format!("{name}.{field}"));
            }
        }
    }
    removed
}

#[test]
fn a_renamed_field_does_not_keep_its_old_name_accepted() {
    let types: json::Value = json::json!({
        "S": {"kind": "struct", "fields": {"timeout_ms": {}}},
        "A": {"kind": "struct", "fields": {"old": {}}},
    });
    let src = r#"
        #[serde(rename_all = "kebab-case")]
        struct S { timeout_ms: u64 }
        struct A { #[serde(alias = "old", default = "other")] new: u64 }
    "#;
    let file = syn::parse_file(src).unwrap();
    let sources = [walk::Source {
        rel: "planted.rs".to_string(),
        file,
    }];
    let declared = accepted_keys(&sources);
    let removed = removed_config_keys(types.as_object().unwrap(), &declared, &BTreeMap::new());
    assert_eq!(removed, vec!["S.timeout_ms".to_string()]);
}

#[test]
fn descriptor_delegation_does_not_hide_removal_of_unrelated_core_fields() {
    let snapshot: json::Value = json::parse_value(
        std::fs::read_to_string(walk::repo().join(SNAPSHOT))
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let types = snapshot["types"].as_object().unwrap();
    let sources = walk::production(CORE_SRC);
    let mut declared = accepted_keys(&sources);
    let delegated = descriptor_provider_entries(&sources, types);
    for (name, field) in [
        ("ProviderDef", "base_url"),
        ("ProviderDeploy", "token_url"),
        ("HealthCfg", "mode"),
    ] {
        assert!(declared.get_mut(name).unwrap().remove(field));
        assert!(
            removed_config_keys(types, &declared, &delegated).contains(&format!("{name}.{field}"))
        );
    }

    assert!(!descriptor_shape_matches(
        &busbar_contract::provider_keys::Shape::Str,
        "bool",
        types
    ));
}

#[test]
fn historical_config_key_changes_match_the_explicit_migration_contract() {
    let text = std::fs::read_to_string(walk::repo().join(SNAPSHOT)).expect("the snapshot");
    let snapshot: json::Value = json::parse_value(text.as_bytes()).expect("the snapshot is JSON");
    let types = snapshot["types"].as_object().expect("`types`");
    let sources = walk::production(CORE_SRC);
    let declared = accepted_keys(&sources);
    let descriptor_entries = descriptor_provider_entries(&sources, types);
    let checked = types
        .iter()
        .filter(|(name, ty)| ty["kind"] == "struct" && declared.contains_key(*name))
        .count();
    let removed = removed_config_keys(types, &declared, &descriptor_entries);
    assert!(
        checked > 0,
        "no snapshot struct is declared in core: the walk is wrong"
    );
    // Current parsing refuses this retired selector. The one-shot 1.6 migrator removes it
    // while preserving config.locked; see migrate_1_6::drop_overlay_selector and migration-1.6.md.
    // ROOT-TERM-CUT (ARCH-PLAN D1, D1b): root `models`, `pools`, `rate_card` and `per_request_fee`
    // and the token limits `limits.default_max_tokens` and `limits.reasoning_effort_budgets` are the
    // llm plane's own, inside its `pools:` block. The upgrade moves each there from the plane's
    // declared adopted roots (D_ADOPTS_ROOT; busbar-migrate `arch_1_6_moves`), so a 1.5.x config
    // still reads.
    // PROVIDER-KEY-DELEGATION (d3dc7a93fd): `max_output_key`, `anthropic_adaptive_thinking`,
    // `native_structured_output` and `model_capabilities` were typed core fields of ProviderCfg,
    // ProviderDef and ProviderDeploy in 1.5.5. 1.6.0 core keeps them verbatim in the entry options and
    // projects them to the plane whose schema owns them; the migrator needs no rewrite (the config
    // is unchanged) and migration-1.6.md says so.
    // An additional removal or accidental reintroduction must change this explicit contract.
    assert_eq!(
        removed,
        [
            "ConfigMgmtCfg.overlay",
            "DeployCfg.models",
            "DeployCfg.per_request_fee",
            "DeployCfg.pools",
            "DeployCfg.rate_card",
            "LimitsCfg.default_max_tokens",
            "LimitsCfg.reasoning_effort_budgets",
            "ProviderCfg.anthropic_adaptive_thinking",
            "ProviderCfg.max_output_key",
            "ProviderCfg.model_capabilities",
            "ProviderCfg.native_structured_output",
            "ProviderDef.anthropic_adaptive_thinking",
            "ProviderDef.max_output_key",
            "ProviderDef.model_capabilities",
            "ProviderDef.native_structured_output",
            "ProviderDeploy.anthropic_adaptive_thinking",
            "ProviderDeploy.max_output_key",
            "ProviderDeploy.model_capabilities",
            "ProviderDeploy.native_structured_output",
        ],
        "config key changes must match documented migration, not blanket historical parity"
    );
}

struct Calls<'a> {
    target: &'a str,
    in_fn: Option<String>,
    callers: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Calls<'_> {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        let outer = self.in_fn.replace(f.sig.ident.to_string());
        syn::visit::visit_item_fn(self, f);
        self.in_fn = outer;
    }
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*c.func {
            if p.path
                .segments
                .last()
                .is_some_and(|s| s.ident == self.target)
            {
                if let Some(f) = &self.in_fn {
                    self.callers.insert(f.clone());
                }
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
}

fn callers_of(rel: &str, target: &str) -> BTreeSet<String> {
    let src = walk::one(rel);
    let mut v = Calls {
        target,
        in_fn: None,
        callers: BTreeSet::new(),
    };
    v.visit_file(&src.file);
    v.callers
}

#[test]
fn the_admin_config_verbs_parse_with_the_boot_parser() {
    let admin = callers_of(
        "crates/busbar-core-admin/src/v1/json/handlers.rs",
        "deploy_from_deserializer",
    );
    for verb in ["apply_config", "validate_config"] {
        assert!(
            admin.contains(verb),
            "admin `{verb}` does not parse with `deploy_from_deserializer`: {admin:?}"
        );
    }
    let boot = callers_of(
        "crates/busbar-kernel/src/config/prepass.rs",
        "deploy_from_deserializer",
    );
    assert!(
        boot.contains("deploy_from_yaml_str"),
        "the boot parser `deploy_from_yaml_str` does not go through `deploy_from_deserializer`: {boot:?}"
    );
}
