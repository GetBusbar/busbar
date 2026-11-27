// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONFIG BASELINE (1.6.0, core grammar only; a 1.5.x config reads through the 1.6 migrator). Two rules over core's source:

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use proc_macro2::TokenTree;
use syn::visit::Visit;

use crate::walk;

const SNAPSHOT: &str = "crates/busbar-kernel/src/config/config-schema.snapshot.json";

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
    // The snapshot is the 1.6.0 core grammar: the retired overlay selector and the llm plane's
    // root terms (`models`, `pools`, `rate_card`, `per_request_fee`, the token limits) moved out of
    // core, and the one-shot 1.6 migrator (migration-1.6.md) moves a 1.5.x config, so the snapshot
    // records none of them. A key the snapshot records that core stops accepting must be removed
    // from the snapshot in the same change, with its migration. So the snapshot records core's
    // idle-connection limits under their 1.6.0 names (`idle_conns_per_host`,
    // `idle_conn_timeout_secs`; the 1.5.5 `pool_*` names move by key-moves.tsv), and no typed
    // `allowed_pools` on RoleBindingCfg or MintCeilingCfg: that is the llm plane's grant
    // (`allowed_<root term>`), read with every plane's grant by the flattened `plane_grants`.
    // PROVIDER-KEY-DELEGATION (d3dc7a93fd): `max_output_key`, `anthropic_adaptive_thinking`,
    // `native_structured_output` and `model_capabilities` were typed core fields of ProviderCfg,
    // ProviderDef and ProviderDeploy in 1.5.5. 1.6.0 core keeps them verbatim in the entry options and
    // projects them to the plane whose schema owns them; the migrator needs no rewrite (the config
    // is unchanged) and migration-1.6.md says so. The snapshot still records them for the provider census.
    // An additional removal or accidental reintroduction must change this explicit contract.
    assert_eq!(
        removed,
        [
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
    parser_bindings: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Calls<'_> {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        let outer = self.in_fn.replace(f.sig.ident.to_string());
        let bindings = std::mem::take(&mut self.parser_bindings);
        syn::visit::visit_item_fn(self, f);
        self.parser_bindings = bindings;
        self.in_fn = outer;
    }
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let outer = self.parser_bindings.clone();
        syn::visit::visit_block(self, block);
        self.parser_bindings = outer;
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        // Admin passes a typed parser into the shared apply/validate service. A binding alone
        // does not satisfy the rule: a later call must actually consume it.
        let binding = match &local.pat {
            syn::Pat::Ident(binding) => Some(binding),
            syn::Pat::Type(typed) => match &*typed.pat {
                syn::Pat::Ident(binding) => Some(binding),
                _ => None,
            },
            _ => None,
        };
        if let Some(binding) = binding {
            self.parser_bindings.remove(&binding.ident.to_string());
        }
        if let syn::Pat::Type(typed) = &local.pat {
            if let (syn::Pat::Ident(binding), syn::Type::Path(ty), Some(init)) =
                (&*typed.pat, &*typed.ty, &local.init)
            {
                if binding.mutability.is_none() && ty.path.is_ident("BodyParser") {
                    if let syn::Expr::Path(path) = &*init.expr {
                        if path
                            .path
                            .segments
                            .last()
                            .is_some_and(|s| s.ident == self.target)
                        {
                            self.parser_bindings.insert(binding.ident.to_string());
                        }
                    }
                }
            }
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        let direct = matches!(&*c.func, syn::Expr::Path(p)
            if p.path.segments.last().is_some_and(|s| s.ident == self.target));
        if direct || c.args.iter().any(|arg| self.is_parser_binding(arg)) {
            if let Some(f) = &self.in_fn {
                self.callers.insert(f.clone());
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
    fn visit_expr_method_call(&mut self, c: &'ast syn::ExprMethodCall) {
        if c.args.iter().any(|arg| self.is_parser_binding(arg)) {
            if let Some(f) = &self.in_fn {
                self.callers.insert(f.clone());
            }
        }
        syn::visit::visit_expr_method_call(self, c);
    }
}

impl Calls<'_> {
    fn is_parser_binding(&self, expr: &syn::Expr) -> bool {
        matches!(expr, syn::Expr::Path(p)
            if p.path.get_ident().is_some_and(|name| self.parser_bindings.contains(&name.to_string())))
    }
}

fn callers_of(rel: &str, target: &str) -> BTreeSet<String> {
    let src = walk::one(rel);
    let mut v = Calls {
        target,
        in_fn: None,
        callers: BTreeSet::new(),
        parser_bindings: BTreeSet::new(),
    };
    v.visit_file(&src.file);
    v.callers
}

#[test]
fn parser_rule_requires_the_selected_parser_to_reach_a_call() {
    let file = syn::parse_file(
        r#"
        fn direct() { deploy_from_deserializer(input); }
        fn apply() {
            let parse: BodyParser = config::deploy_from_deserializer;
            read_apply_body(input, parse);
        }
        fn validate() {
            let parse: BodyParser = config::deploy_from_deserializer;
            service.validate_config(input, parse);
        }
        fn unused() { let parse: BodyParser = config::deploy_from_deserializer; }
        fn wrong() { let parse: BodyParser = other_parser; read_apply_body(input, parse); }
        fn another_function() { read_apply_body(input, parse); }
        fn shadowed() {
            let parse: BodyParser = config::deploy_from_deserializer;
            let parse = other_parser;
            read_apply_body(input, parse);
        }
        fn mutable() {
            let mut parse: BodyParser = config::deploy_from_deserializer;
            parse = other_parser;
            read_apply_body(input, parse);
        }
        "#,
    )
    .unwrap();
    let mut scan = Calls {
        target: "deploy_from_deserializer",
        in_fn: None,
        callers: BTreeSet::new(),
        parser_bindings: BTreeSet::new(),
    };
    scan.visit_file(&file);
    assert_eq!(
        scan.callers,
        BTreeSet::from(["direct".into(), "apply".into(), "validate".into()])
    );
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
