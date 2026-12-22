// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `raw-global-alloc`: Layer-1 production allocator enforcement.
//!
//! 1. Production engine binaries (`crates/busbar/src/main.rs`, `crates/busbar-core/src/main.rs`,
//!    and `dist/default/src/main.rs` if present) MUST install raw `tikv_jemallocator::Jemalloc`
//!    under `#[cfg(not(target_env = "msvc"))]` and raw `std::alloc::System` under
//!    `#[cfg(target_env = "msvc")]`. Wrapping global allocators (such as `Zeroizing<...>`) are
//!    banned.
//! 2. Production engine crates (`crates/busbar`, `crates/busbar-core`, `crates/busbar-ffi`,
//!    `dist/default`) MUST NOT contain `impl GlobalAlloc`, wrapping allocators (`Zeroizing<...>`),
//!    or `zero_alloc` outside test-only code (`tests/`, `benches/`, `#[cfg(test)]`, and
//!    `busbar-ffi`'s `#[cfg(feature = "test-support")]`-gated `test_alloc` / `test_watch` modules).
//!    Custom and probe allocators in `tests/`, `benches/`, and check binaries are never banned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprLit, ImplItem, Item, ItemImpl, ItemMod, ItemStatic, Lit, Meta,
    PathArguments, Token, TraitItem, Type, UseTree,
};

use super::{
    impl_item_attrs, is_test, item_attrs, module_dir, normalize, path_attr, rel, sorted_entries,
    trait_item_attrs, Outcome, TestModule,
};

const REQUIRED_BINARIES: [&str; 2] = ["crates/busbar/src/main.rs", "dist/default/src/main.rs"];
const OPTIONAL_BINARIES: [&str; 0] = [];
const PROD_CRATES: [&str; 3] = ["crates/busbar", "crates/busbar-ffi", "dist/default"];
const FFI_TEST_ONLY_FILES: [&str; 2] = [
    "crates/busbar-ffi/src/test_alloc.rs",
    "crates/busbar-ffi/src/test_watch.rs",
];
const FFI_TEST_ONLY_MODS: [&str; 2] = ["test_alloc", "test_watch"];

/// The packages whose [`BANNED_FEATURES`] build an allocator (the sdk's forwards to `busbar-ffi`'s).
const ALLOC_PACKAGES: [&str; 2] = ["busbar-ffi", "busbar-plugin-sdk"];
const BANNED_FEATURES: [&str; 2] = ["zero-alloc", "test-support"];

const JEMALLOC_PATH: [&str; 2] = ["tikv_jemallocator", "Jemalloc"];
const SYSTEM_PATH: [&str; 3] = ["std", "alloc", "System"];

pub(crate) fn raw_global_alloc(root: &Path) -> Outcome {
    let mut findings = Vec::new();
    for bin in REQUIRED_BINARIES {
        let path = root.join(bin);
        if !path.is_file() {
            findings.push(format!(
                "{bin}: missing production engine binary entrypoint"
            ));
            continue;
        }
        check_prod_binary(root, &path, &mut findings)?;
    }
    for bin in OPTIONAL_BINARIES {
        let path = root.join(bin);
        if path.is_file() {
            check_prod_binary(root, &path, &mut findings)?;
        }
    }
    for crate_dir in PROD_CRATES {
        check_manifest(root, crate_dir, &mut findings)?;
    }
    check_ffi_test_support_gates(root, &mut findings)?;
    scan_prod_crates(root, &mut findings)?;
    Ok(findings)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AllocCfg {
    NonMsvc,
    Msvc,
    Other,
}

fn has_global_allocator(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| installs_allocator(&attr.meta))
}

/// `global_allocator`, bare or applied by a `cfg_attr` (nested ones included).
fn installs_allocator(meta: &Meta) -> bool {
    match meta {
        Meta::List(list) if list.path.is_ident("cfg_attr") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .map_or_else(
                |_| list.tokens.to_string().contains("global_allocator"),
                |args| args.iter().skip(1).any(installs_allocator),
            ),
        _ => meta.path().is_ident("global_allocator"),
    }
}

fn is_target_env_msvc(meta: &Meta) -> bool {
    match meta {
        Meta::NameValue(nv) if nv.path.is_ident("target_env") => matches!(
            &nv.value,
            Expr::Lit(ExprLit {
                lit: Lit::Str(s),
                ..
            }) if s.value() == "msvc"
        ),
        _ => false,
    }
}

fn classify_cfg(attrs: &[Attribute]) -> AllocCfg {
    let mut cfgs = attrs.iter().filter(|attr| attr.path().is_ident("cfg"));
    let Some(first) = cfgs.next() else {
        return AllocCfg::Other;
    };
    if cfgs.next().is_some() {
        return AllocCfg::Other;
    }
    let Ok(meta) = first.parse_args::<Meta>() else {
        return AllocCfg::Other;
    };
    match &meta {
        m if is_target_env_msvc(m) => AllocCfg::Msvc,
        Meta::List(list)
            if list.path.is_ident("not")
                && list
                    .parse_args::<Meta>()
                    .is_ok_and(|inner| is_target_env_msvc(&inner)) =>
        {
            AllocCfg::NonMsvc
        }
        _ => AllocCfg::Other,
    }
}

fn path_matches(path: &syn::Path, expected: &[&str]) -> bool {
    path.segments.len() == expected.len()
        && path
            .segments
            .iter()
            .zip(expected)
            .all(|(seg, name)| seg.ident == *name && matches!(seg.arguments, PathArguments::None))
}

fn is_raw_type(ty: &Type, expected: &[&str]) -> bool {
    match ty {
        Type::Path(tp) if tp.qself.is_none() => path_matches(&tp.path, expected),
        _ => false,
    }
}

fn is_raw_expr(expr: &Expr, expected: &[&str]) -> bool {
    match expr {
        Expr::Path(ep) if ep.qself.is_none() => path_matches(&ep.path, expected),
        _ => false,
    }
}

fn is_feature_meta(meta: &Meta, feature: &str) -> bool {
    match meta {
        Meta::NameValue(nv) if nv.path.is_ident("feature") => matches!(
            &nv.value,
            Expr::Lit(ExprLit {
                lit: Lit::Str(s),
                ..
            }) if s.value() == feature
        ),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|all| all.iter().any(|m| is_feature_meta(m, feature))),
        _ => false,
    }
}

fn has_cfg_feature(attrs: &[Attribute], feature: &str) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<Meta>()
                .is_ok_and(|meta| is_feature_meta(&meta, feature))
    })
}

struct BinaryScan {
    rel_path: String,
    test_depth: usize,
    non_msvc_ok: usize,
    msvc_ok: usize,
    findings: Vec<String>,
}

impl<'ast> Visit<'ast> for BinaryScan {
    fn visit_item(&mut self, item: &'ast Item) {
        let test = usize::from(is_test(item_attrs(item)));
        self.test_depth += test;
        visit::visit_item(self, item);
        self.test_depth -= test;
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        if self.test_depth == 0 && has_global_allocator(&item.attrs) {
            let line = item.ident.span().start().line;
            match classify_cfg(&item.attrs) {
                AllocCfg::NonMsvc => {
                    if is_raw_type(&item.ty, &JEMALLOC_PATH)
                        && is_raw_expr(&item.expr, &JEMALLOC_PATH)
                    {
                        self.non_msvc_ok += 1;
                    } else {
                        self.findings.push(format!(
                            "{}:{line}: #[cfg(not(target_env = \"msvc\"))] #[global_allocator] must be raw `tikv_jemallocator::Jemalloc` (no wrapping GlobalAlloc)",
                            self.rel_path
                        ));
                    }
                }
                AllocCfg::Msvc => {
                    if is_raw_type(&item.ty, &SYSTEM_PATH) && is_raw_expr(&item.expr, &SYSTEM_PATH)
                    {
                        self.msvc_ok += 1;
                    } else {
                        self.findings.push(format!(
                            "{}:{line}: #[cfg(target_env = \"msvc\")] #[global_allocator] must be raw `std::alloc::System` (no wrapping GlobalAlloc)",
                            self.rel_path
                        ));
                    }
                }
                AllocCfg::Other => {
                    self.findings.push(format!(
                        "{}:{line}: #[global_allocator] in production engine binary must be gated by #[cfg(not(target_env = \"msvc\"))] (raw tikv_jemallocator::Jemalloc) or #[cfg(target_env = \"msvc\")] (raw std::alloc::System)",
                        self.rel_path
                    ));
                }
            }
        }
        visit::visit_item_static(self, item);
    }
}

fn check_prod_binary(root: &Path, file: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let rel_path = rel(root, file);
    let text = std::fs::read_to_string(file).map_err(|error| format!("{rel_path}: {error}"))?;
    let ast = match syn::parse_file(&text) {
        Ok(ast) => ast,
        Err(error) => {
            findings.push(format!(
                "{rel_path}: could not parse production engine binary to verify raw #[global_allocator]: {error}"
            ));
            return Ok(());
        }
    };
    let mut scan = BinaryScan {
        rel_path: rel_path.clone(),
        test_depth: usize::from(is_test(&ast.attrs)),
        non_msvc_ok: 0,
        msvc_ok: 0,
        findings: Vec::new(),
    };
    scan.visit_file(&ast);
    findings.extend(scan.findings);
    if scan.non_msvc_ok != 1 {
        findings.push(format!(
            "{rel_path}: expected 1 #[cfg(not(target_env = \"msvc\"))] #[global_allocator] static using raw `tikv_jemallocator::Jemalloc`, found {}",
            scan.non_msvc_ok
        ));
    }
    if scan.msvc_ok != 1 {
        findings.push(format!(
            "{rel_path}: expected 1 #[cfg(target_env = \"msvc\")] #[global_allocator] static using raw `std::alloc::System`, found {}",
            scan.msvc_ok
        ));
    }
    Ok(())
}

/// The `[workspace.dependencies]` row of `workspace` that dependency row `name` inherits.
fn inherited<'w>(
    workspace: &'w toml_edit::Item,
    name: &str,
    spec: &toml_edit::Item,
) -> Option<&'w toml_edit::Item> {
    if spec.get("workspace").and_then(toml_edit::Item::as_bool) != Some(true) {
        return None;
    }
    workspace.get("workspace")?.get("dependencies")?.get(name)
}

fn check_manifest(root: &Path, crate_dir: &str, findings: &mut Vec<String>) -> Result<(), String> {
    let path = root.join(crate_dir).join("Cargo.toml");
    if !path.is_file() {
        return Ok(());
    }
    let rel_path = rel(root, &path);
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{rel_path}: {error}"))?;
    let doc = toml_edit::ImDocument::parse(text.as_str())
        .map_err(|error| format!("{rel_path}: {error}"))?;
    if crate_dir == "crates/busbar-ffi"
        && doc
            .get("features")
            .and_then(toml_edit::Item::as_table_like)
            .is_some_and(|features| features.get("zero-alloc").is_some())
    {
        findings.push(format!(
            "{rel_path}: banned feature `zero-alloc` (wrapping global allocators are banned in production engine crates)"
        ));
    }
    // A crate that is its own workspace (dist/default) inherits from itself, every other from the root.
    let root_manifest = root.join("Cargo.toml");
    let root_text = if root_manifest.is_file() {
        std::fs::read_to_string(&root_manifest).map_err(|error| format!("Cargo.toml: {error}"))?
    } else {
        String::new()
    };
    let root_doc = toml_edit::ImDocument::parse(root_text.as_str())
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    let workspace = if doc.get("workspace").is_some() {
        doc.as_item()
    } else {
        root_doc.as_item()
    };
    // The names this manifest gives the allocator packages (a renamed row is one more).
    let mut keys = Vec::from(ALLOC_PACKAGES.map(str::to_owned));
    let mut check_group = |group: &toml_edit::Item| {
        for kind in ["dependencies", "build-dependencies"] {
            let Some(deps) = group.get(kind).and_then(toml_edit::Item::as_table_like) else {
                continue;
            };
            for (name, spec) in deps.iter() {
                let rows = [Some(spec), inherited(workspace, name, spec)];
                let package = rows
                    .iter()
                    .flatten()
                    .find_map(|row| row.get("package").and_then(toml_edit::Item::as_str))
                    .unwrap_or(name);
                let Some(package) = [package, name]
                    .into_iter()
                    .find(|name| ALLOC_PACKAGES.contains(name))
                else {
                    continue;
                };
                keys.push(name.to_owned());
                let features = rows
                    .iter()
                    .flatten()
                    .filter_map(|row| row.get("features").and_then(toml_edit::Item::as_array))
                    .flat_map(|features| features.iter())
                    .filter_map(toml_edit::Value::as_str);
                for feat in features.filter(|feat| BANNED_FEATURES.contains(feat)) {
                    findings.push(format!(
                        "{rel_path}: [{kind}] enables banned `{package}` feature `{feat}` in a production engine crate"
                    ));
                }
            }
        }
    };
    check_group(doc.as_item());
    if let Some(targets) = doc.get("target").and_then(toml_edit::Item::as_table_like) {
        for (_, target) in targets.iter() {
            check_group(target);
        }
    }
    let features = doc.get("features").and_then(toml_edit::Item::as_table_like);
    for (feature, list) in features.into_iter().flat_map(|table| table.iter()) {
        let entries = list.as_array().into_iter().flat_map(|list| list.iter());
        for entry in entries.filter_map(toml_edit::Value::as_str) {
            let banned = match entry.split_once('/') {
                Some((dep, feat)) => {
                    let dep = dep.trim_end_matches('?');
                    BANNED_FEATURES.contains(&feat) && keys.iter().any(|key| key == dep)
                }
                None => {
                    crate_dir == "crates/busbar-ffi"
                        && feature == "default"
                        && entry == "test-support"
                }
            };
            if banned {
                findings.push(format!(
                    "{rel_path}: [features] `{feature}` enables banned `{entry}` in a production engine crate"
                ));
            }
        }
    }
    Ok(())
}

fn check_ffi_test_support_gates(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let lib = root.join("crates/busbar-ffi/src/lib.rs");
    if !lib.is_file() {
        return Ok(());
    }
    let rel_path = rel(root, &lib);
    let text = std::fs::read_to_string(&lib).map_err(|error| format!("{rel_path}: {error}"))?;
    let ast = match syn::parse_file(&text) {
        Ok(ast) => ast,
        Err(error) => {
            findings.push(format!(
                "{rel_path}: could not parse busbar-ffi root to verify test-support allocator gates: {error}"
            ));
            return Ok(());
        }
    };
    for item in &ast.items {
        if is_test(item_attrs(item)) {
            continue;
        }
        if let Item::Mod(module) = item {
            let name = module.ident.to_string();
            if FFI_TEST_ONLY_MODS.contains(&name.as_str())
                && !has_cfg_feature(&module.attrs, "test-support")
            {
                let line = module.ident.span().start().line;
                findings.push(format!(
                    "{rel_path}:{line}: test-only allocator module `{name}` must be gated by #[cfg(feature = \"test-support\")]"
                ));
            }
        }
    }
    Ok(())
}

fn collect_prod_sources(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if !matches!(name.as_str(), "tests" | "benches" | "examples" | "target") {
                collect_prod_sources(&path, out)?;
            }
        } else if name.ends_with(".rs") {
            // A name proves nothing: only a `#[cfg(test)]` declaration makes a file test code.
            out.push(path);
        }
    }
    Ok(())
}

struct SourceScan {
    is_prod_binary: bool,
    dir: PathBuf,
    file_dir: PathBuf,
    inline: usize,
    test_depth: usize,
    hits: Vec<(usize, String)>,
    test_modules: Vec<TestModule>,
}

impl SourceScan {
    fn hit(&mut self, line: usize, reason: String) {
        if self.test_depth == 0 {
            self.hits.push((line, reason));
        }
    }

    fn guarded(&mut self, attrs: &[Attribute], walk: impl FnOnce(&mut Self)) {
        let test = usize::from(is_test(attrs));
        self.test_depth += test;
        walk(self);
        self.test_depth -= test;
    }

    fn check_use_tree(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => {
                if path.ident == "zero_alloc" || path.ident == "Zeroizing" {
                    self.hit(
                        path.ident.span().start().line,
                        format!(
                            "wrapping allocator `{}` is banned in production engine crates",
                            path.ident
                        ),
                    );
                }
                self.check_use_tree(&path.tree);
            }
            UseTree::Name(name) => {
                if name.ident == "zero_alloc" || name.ident == "Zeroizing" {
                    self.hit(
                        name.ident.span().start().line,
                        format!(
                            "wrapping allocator `{}` is banned in production engine crates",
                            name.ident
                        ),
                    );
                }
            }
            UseTree::Rename(rename) => {
                if rename.ident == "zero_alloc" || rename.ident == "Zeroizing" {
                    self.hit(
                        rename.ident.span().start().line,
                        format!(
                            "wrapping allocator `{}` is banned in production engine crates",
                            rename.ident
                        ),
                    );
                } else if rename.ident == "GlobalAlloc" {
                    self.hit(
                        rename.ident.span().start().line,
                        "re-exporting or aliasing `GlobalAlloc` is banned in production engine crates"
                            .to_owned(),
                    );
                }
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.check_use_tree(item);
                }
            }
            UseTree::Glob(_) => {}
        }
    }

    fn scan_tokens(&mut self, stream: TokenStream) {
        for token in stream {
            match token {
                TokenTree::Group(group) => self.scan_tokens(group.stream()),
                TokenTree::Ident(ident)
                    if ident == "GlobalAlloc"
                        || ident == "Zeroizing"
                        || ident == "zero_alloc"
                        || ident == "global_allocator" =>
                {
                    self.hit(
                        ident.span().start().line,
                        format!(
                            "`{ident}` inside macro tokens is banned in production engine crates"
                        ),
                    );
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for SourceScan {
    fn visit_item(&mut self, item: &'ast Item) {
        self.guarded(item_attrs(item), |scan| visit::visit_item(scan, item));
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        self.guarded(impl_item_attrs(item), |scan| {
            visit::visit_impl_item(scan, item);
        });
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        self.guarded(trait_item_attrs(item), |scan| {
            visit::visit_trait_item(scan, item);
        });
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let name = module.ident.to_string();
        if name == "zero_alloc" {
            self.hit(
                module.ident.span().start().line,
                "module `zero_alloc` is banned in production engine crates".to_owned(),
            );
        }
        if module.content.is_some() {
            let outer = self.dir.clone();
            self.dir.push(&name);
            self.inline += 1;
            visit::visit_item_mod(self, module);
            self.inline -= 1;
            self.dir = outer;
        } else if self.test_depth > 0 {
            let file = match path_attr(&module.attrs) {
                Some(path) if self.inline > 0 => normalize(&self.dir.join(path)),
                Some(path) => normalize(&self.file_dir.join(path)),
                None => normalize(&self.dir.join(format!("{name}.rs"))),
            };
            // A file a `mod` declaration reaches is never a crate root, whatever its name.
            let tree = if file.ends_with("mod.rs") {
                file.parent().map(Path::to_path_buf).unwrap_or_default()
            } else {
                file.with_extension("")
            };
            self.test_modules.push(TestModule { file, tree });
        }
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if let Some(last) = item
            .trait_
            .as_ref()
            .and_then(|(_, trait_path, _)| trait_path.segments.last())
            .filter(|seg| seg.ident == "GlobalAlloc")
        {
            self.hit(
                last.ident.span().start().line,
                "`impl GlobalAlloc` is banned in production engine crates (use raw tikv_jemallocator::Jemalloc / std::alloc::System)"
                    .to_owned(),
            );
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        if !self.is_prod_binary && has_global_allocator(&item.attrs) {
            self.hit(
                item.ident.span().start().line,
                "unexpected #[global_allocator] in production engine library crate".to_owned(),
            );
        }
        visit::visit_item_static(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item.ident == "Zeroizing" {
            self.hit(
                item.ident.span().start().line,
                "wrapping allocator `Zeroizing` is banned in production engine crates".to_owned(),
            );
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if item.ident == "Zeroizing" {
            self.hit(
                item.ident.span().start().line,
                "wrapping allocator `Zeroizing` is banned in production engine crates".to_owned(),
            );
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if item.ident == "Zeroizing" {
            self.hit(
                item.ident.span().start().line,
                "wrapping allocator `Zeroizing` is banned in production engine crates".to_owned(),
            );
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.check_use_tree(&item.tree);
        visit::visit_item_use(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        for seg in &path.segments {
            if seg.ident == "Zeroizing" || seg.ident == "zero_alloc" {
                self.hit(
                    seg.ident.span().start().line,
                    format!(
                        "wrapping allocator `{}` is banned in production engine crates",
                        seg.ident
                    ),
                );
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

fn scan_prod_source(file: &Path, is_prod_binary: bool, text: &str) -> SourceScan {
    let mut scan = SourceScan {
        is_prod_binary,
        dir: module_dir(file),
        file_dir: file.parent().map(Path::to_path_buf).unwrap_or_default(),
        inline: 0,
        test_depth: 0,
        hits: Vec::new(),
        test_modules: Vec::new(),
    };
    match syn::parse_file(text) {
        Ok(ast) => {
            scan.test_depth = usize::from(is_test(&ast.attrs));
            scan.visit_file(&ast);
        }
        Err(error) => {
            let note = format!(" (scanned by line: syn could not parse the file: {error})");
            for (index, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                if code.contains("GlobalAlloc")
                    || code.contains("Zeroizing")
                    || code.contains("zero_alloc")
                    || (!is_prod_binary && code.contains("global_allocator"))
                {
                    scan.hits.push((
                        index + 1,
                        format!("banned allocator pattern in production engine crate{note}"),
                    ));
                }
            }
        }
    }
    scan
}

fn scan_prod_crates(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let mut files = Vec::new();
    for crate_dir in PROD_CRATES {
        let src = root.join(crate_dir).join("src");
        if src.is_dir() {
            collect_prod_sources(&src, &mut files)?;
        }
    }
    let mut hits = Vec::new();
    let mut test_modules = Vec::new();
    for file in files {
        let rel_path = rel(root, &file);
        if FFI_TEST_ONLY_FILES.contains(&rel_path.as_str()) {
            continue;
        }
        let is_prod_binary = REQUIRED_BINARIES.contains(&rel_path.as_str())
            || OPTIONAL_BINARIES.contains(&rel_path.as_str());
        let text =
            std::fs::read_to_string(&file).map_err(|error| format!("{rel_path}: {error}"))?;
        let scan = scan_prod_source(&file, is_prod_binary, &text);
        test_modules.extend(scan.test_modules);
        for (line, reason) in scan.hits {
            hits.push((file.clone(), rel_path.clone(), line, reason));
        }
    }
    let mut seen = BTreeSet::new();
    for (file, rel_path, line, reason) in hits {
        if test_modules.iter().any(|module| module.covers(&file)) {
            continue;
        }
        let entry = format!("{rel_path}:{line}: {reason}");
        if seen.insert(entry.clone()) {
            findings.push(entry);
        }
    }
    Ok(())
}
