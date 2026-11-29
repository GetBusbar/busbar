// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ESCAPES v2 (UNSAFE-MIN r3.1 §4.6; owner ruling, SDK-CRATE-DESIGN §10): `unsafe` lives only in busbar-ffi, the one
//! unsafe crate (the plugin boundary, core's loader door, OS calls, test allocators), and its count never rises.
//! `only_busbar_ffi_holds_unsafe` counts escape tokens per package: every package but busbar-ffi counts 0.
//!
//! The register is `unsafe.yaml` at the repository root (owner-approved through CODEOWNERS), read through
//! the YAML facade. CI fails on any drift between it and the code:
//! - **E1.** Every tracked `.rs` file (`git ls-files`, so standalone workspaces such as `tools/plugin-bench`
//!   and `dist/default` too) outside `crates/busbar-ffi/` holds no `unsafe` token, no linker identifier
//!   (`no_mangle`, `export_name`, `link_section`, `global_asm`, `naked_asm`), no `extern` block, no
//!   `allow`/`expect`/`warn` of `unsafe_code` in any form, no `include!` of an `OUT_DIR` path, and is no
//!   `build.rs` that writes `.rs`, except at an `interim` row, whose count is exact and never rises.
//! - **E2.** Every package root except busbar-ffi carries `#![forbid(unsafe_code)]` and
//!   `#![doc(test(attr(forbid(unsafe_code))))]`, except an `interim_roots` row.
//! - **Vendored upstream.** A `vendored` row names one unmodified upstream package under `third_party/`
//!   that we build from source only because a `[patch]` cannot reach it otherwise (it was a crates.io
//!   dependency, outside this scan, before). Its files' escape counts are pinned exactly and never rise,
//!   its root is excused from the crate-level forbid (upstream `unsafe` cannot forbid itself), and the
//!   row states the upstream release, the reason and the change that deletes it. It never covers a
//!   first-party path.
//! - **E3 and the owner's pins.** busbar-ffi's files are exactly the pinned list; each file's count
//!   (`unsafe` tokens, doc code included, plus `allow`/`expect(unsafe_code)`) equals its pin; the total
//!   equals the sum and never rises against the merge base or the target tip (`origin/dev`), or on
//!   dev's own line against the named previous dev head (`BUSBAR_LOC_BASE`, an ancestor of HEAD) or
//!   the first parent; a net-zero move between files passes. The one exception is an owner-approved
//!   rise (`ffi.approved_rises`), honoured only exactly: from that base total to that total, all of it in
//!   the named file behind its feature, the rest of busbar-ffi at or below the base. Its dependencies
//!   and its dependents are pinned. No fail-open: an unresolvable base, a missing register at a base
//!   that should have one, an unparseable register, a missing or moved `ffi` row, or a tracked file that
//!   does not lex all fail.
//! - **E4-E6, E10.** One exported macro, `export!`, whose `#[unsafe(no_mangle)]` is the only `unsafe` token
//!   in any macro body; no `$`-metavariable inside an `unsafe` construct; a `// SAFETY:` comment above every
//!   `unsafe` block and impl; the root denies its four lints and no file lowers them.
//!
//! A7 and the module forbid list stay in `escapes.json` (version 2): an `allow`/`expect` of `dead_code`
//! or an `unused*` lint in production code never grows, and a module that forbids unsafe keeps it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::scan::{self, EscapeCounts, Parsed};

const REGISTER: &str = "unsafe.yaml";
const ESCAPES: &str = "crates/busbar-kernel/tests/arch/escapes.json";
/// The ONE crate that may hold `unsafe` (owner ruling, SDK-CRATE-DESIGN §10). Pinned here and in the register; a
/// different path fails.
const FFI_PATH: &str = "crates/busbar-ffi";
/// busbar-ffi's root file.
const FFI_ROOT: &str = "crates/busbar-ffi/src/lib.rs";
/// busbar-ffi's manifest: its dependencies are pinned, none a `busbar-*` crate, a path or a workspace row.
const FFI_MANIFEST: &str = "crates/busbar-ffi/Cargo.toml";
/// busbar-plugin-sdk's manifest: its one busbar dependency is busbar-ffi beside it; no other path or workspace row.
const SDK_MANIFEST: &str = "crates/busbar-plugin-sdk/Cargo.toml";

// ---- the register ----

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Register {
    version: u32,
    ffi: Ffi,
    #[serde(default)]
    interim: BTreeMap<String, Row>,
    #[serde(default)]
    interim_roots: BTreeMap<String, RootRow>,
    /// Vendored upstream packages that hold `unsafe`: package directory (under `third_party/`) → row.
    #[serde(default)]
    vendored: BTreeMap<String, VendoredRow>,
    /// Core's loader module (dlopen, symbol resolve, the image bounds check): the one other file that may hold
    /// boundary `unsafe`, at an exact count. Absent before the sdk crate.
    #[serde(default)]
    loader: Option<Loader>,
}

/// Core's loader module: its path, its exact `unsafe` count and why.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Loader {
    path: String,
    tokens: usize,
    reason: String,
}

/// The tree's whole count: busbar-ffi, a loader row (registers between the split and busbar-ffi held one) and every
/// interim row. It never rises: moving an interim site into busbar-ffi (owner ruling, SDK-CRATE-DESIGN §10) moves
/// its tokens between the parts, and replacing one with a safe API lowers it.
fn boundary_total(register: &Register) -> usize {
    register.ffi.total
        + register.loader.as_ref().map_or(0, |loader| loader.tokens)
        + register
            .interim
            .values()
            .map(|row| row.tokens)
            .sum::<usize>()
}

/// One vendored upstream package allowed its upstream `unsafe`: the exact count per file (relative to the
/// package directory; a file not named must hold none), the upstream release, why it is vendored, and the
/// change that deletes the row.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct VendoredRow {
    upstream: String,
    files: BTreeMap<String, usize>,
    reason: String,
    by: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Ffi {
    path: String,
    total: usize,
    files: BTreeMap<String, FileRow>,
    dependencies: BTreeMap<String, String>,
    /// busbar-ffi's dependents (manifest path → `host`, `forwards host` or `no host`), exactly (E12).
    #[serde(default)]
    dependents: BTreeMap<String, String>,
    /// The owner's approved rises of `total`, each exact (see [`approved_rise_holds`]).
    #[serde(default)]
    approved_rises: Vec<ApprovedRise>,
}

/// One rise of busbar-ffi's total the owner approved: from `from` to `to`, all of it in `file` (`tokens` =
/// `to - from`), a module behind `feature`.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct ApprovedRise {
    from: usize,
    to: usize,
    file: String,
    tokens: usize,
    feature: String,
    ruling: String,
    reason: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct FileRow {
    tokens: usize,
    reason: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Row {
    tokens: usize,
    /// The package (wave) that deletes it.
    by: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct RootRow {
    by: String,
}

fn parse_register(name: &str, text: &str) -> Result<Register, String> {
    let register: Register =
        busbar_contract::yaml::from_str(text).map_err(|error| format!("{name}: {error}"))?;
    if register.version != 2 {
        return Err(format!("{name}: unknown version {}", register.version));
    }
    Ok(register)
}

// ---- the tree the judge sees ----

/// Everything the judge reads, so the fixtures can build one in memory.
struct Tree {
    /// Every tracked `.rs` file: path → source.
    files: BTreeMap<String, String>,
    /// Every tracked `Cargo.toml` except the root workspace manifest: path → text.
    manifests: BTreeMap<String, String>,
    /// Every package root (conventional roots of every tracked package and the workspace's own targets).
    roots: BTreeSet<String>,
    /// The conventional roots of vendored `third_party/` packages: judged by the crate-level half of E2 only.
    vendored_roots: BTreeSet<String>,
}

/// One register at a comparison revision: Some(register), or None when the file is absent there.
type AtBase = (String, Option<Register>);

fn in_ffi(path: &str) -> bool {
    path.strip_prefix(FFI_PATH)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The `vendored` row covering `path`, as (package directory, path relative to it, row).
fn vendored_row<'a>(
    register: &'a Register,
    path: &'a str,
) -> Option<(&'a str, &'a str, &'a VendoredRow)> {
    register.vendored.iter().find_map(|(dir, row)| {
        path.strip_prefix(dir.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .map(|relative| (dir.as_str(), relative, row))
    })
}

/// Whether `rise` covers a rise of busbar-ffi's total from `before` to `now.ffi.total`, exactly as the owner
/// approved it: the base total is `from`; the register's and the measured totals are both `to`; `tokens` is
/// `to - from`; the named file is pinned and measures exactly `tokens`; every other busbar-ffi file together
/// measures at most `from`, so shipped `unsafe` cannot rise under cover of it; the file is a module the root
/// declares only behind `feature`; and the ruling and reason are stated. Anything else is not covered.
fn approved_rise_holds(
    rise: &ApprovedRise,
    before: usize,
    now: &Register,
    measured_ffi: &BTreeMap<String, usize>,
    tree: &Tree,
) -> bool {
    let measured_total: usize = measured_ffi.values().sum();
    let in_file = measured_ffi.get(&rise.file).copied();
    let stem = rise
        .file
        .strip_prefix("src/")
        .unwrap_or(&rise.file)
        .strip_suffix(".rs");
    let gated = stem.is_some_and(|stem| {
        tree.files.get(FFI_ROOT).is_some_and(|root| {
            root.contains(&format!(
                "#[cfg(feature = \"{}\")]\npub mod {stem};",
                rise.feature
            ))
        })
    });
    rise.from == before
        && rise.to == now.ffi.total
        && measured_total == rise.to
        && rise.from.checked_add(rise.tokens) == Some(rise.to)
        && now.ffi.files.get(&rise.file).map(|row| row.tokens) == Some(rise.tokens)
        && in_file == Some(rise.tokens)
        && measured_total
            .checked_sub(rise.tokens)
            .is_some_and(|outside| outside <= rise.from)
        && gated
        && !rise.feature.trim().is_empty()
        && !rise.ruling.trim().is_empty()
        && !rise.reason.trim().is_empty()
}

/// The judge: every failure, worded for the person who has to fix it.
fn judge(tree: &Tree, now: &Register, bases: &[AtBase]) -> Vec<String> {
    let mut failures = Vec::new();
    let mut counts: BTreeMap<&str, EscapeCounts> = BTreeMap::new();
    for (path, source) in &tree.files {
        match scan::escape_counts(path, source) {
            Ok(found) => {
                counts.insert(path, found);
            }
            Err(error) => failures.push(error),
        }
    }

    // E3 and the pins: the path, the file list, the per-file counts and the total.
    if now.ffi.path != FFI_PATH {
        failures.push(format!(
            "unsafe.yaml: ffi.path is `{}`; the boundary module is `{FFI_PATH}` and does not move",
            now.ffi.path
        ));
    }
    let measured_ffi: BTreeMap<String, usize> = counts
        .iter()
        .filter(|(path, _)| in_ffi(path))
        .map(|(path, found)| (path[FFI_PATH.len() + 1..].to_string(), found.ffi()))
        .collect();
    for (file, tokens) in &measured_ffi {
        match now.ffi.files.get(file) {
            None => failures.push(format!(
                "busbar-ffi: {file} is not a pinned file ({tokens} tokens); busbar-ffi holds only the \
                 pinned modules, and a new file needs the owner"
            )),
            Some(row) if *tokens > row.tokens => failures.push(format!(
                "busbar-ffi: {file} has {tokens} unsafe tokens, above its pin of {}; the count never rises",
                row.tokens
            )),
            Some(row) if *tokens < row.tokens => failures.push(format!(
                "busbar-ffi: {file} has {tokens} unsafe tokens, below its pin of {}: lower its pin to {tokens}",
                row.tokens
            )),
            Some(_) => {}
        }
    }
    for (file, row) in &now.ffi.files {
        if !measured_ffi.contains_key(file) {
            failures.push(format!(
                "busbar-ffi: the pinned file {file} does not exist; remove its row"
            ));
        }
        if row.reason.trim().is_empty() {
            failures.push(format!("busbar-ffi: the pin of {file} gives no reason"));
        }
    }
    let measured_total: usize = measured_ffi.values().sum();
    let pinned_sum: usize = now.ffi.files.values().map(|row| row.tokens).sum();
    if now.ffi.total != pinned_sum {
        failures.push(format!(
            "busbar-ffi: total is {} but the file pins sum to {pinned_sum}",
            now.ffi.total
        ));
    }
    if measured_total > now.ffi.total {
        failures.push(format!(
            "busbar-ffi: {measured_total} unsafe tokens, above the total of {}; it never rises",
            now.ffi.total
        ));
    } else if measured_total < now.ffi.total {
        failures.push(format!(
            "busbar-ffi: {measured_total} unsafe tokens, below the total of {}: lower `total` to {measured_total}",
            now.ffi.total
        ));
    }

    // E4-E6 and E10 inside busbar-ffi.
    let mut exported = Vec::new();
    for (path, source) in tree.files.iter().filter(|(path, _)| in_ffi(path)) {
        let (macros, findings) = scan::ffi_macro_findings(source);
        exported.extend(macros);
        failures.extend(
            findings
                .into_iter()
                .map(|finding| format!("{path}: {finding}")),
        );
        for line in scan::unsafe_without_safety(source) {
            failures.push(format!(
                "{path}:{line}: an `unsafe` block or impl without a `// SAFETY:` comment above it (E6)"
            ));
        }
        if path != FFI_ROOT && scan::lowers_any(source, &scan::FFI_ROOT_LINTS[1..]) {
            failures.push(format!(
                "{path}: allows a lint busbar-ffi's root denies (E10); it is never lowered below the root"
            ));
        }
    }
    if exported != ["export"] {
        failures.push(format!(
            "busbar-ffi exports {exported:?}; it exports exactly one macro, `export!` (E4)"
        ));
    }
    // busbar-ffi's root denies the three unsafe lints (`unsafe_code` itself is the crate's purpose; every other
    // crate forbids it, E2).
    match tree.files.get(FFI_ROOT) {
        Some(lib) => {
            let denies = scan::inner_denies(lib);
            for lint in &scan::FFI_ROOT_LINTS[1..] {
                if !denies.contains(*lint) {
                    failures.push(format!(
                        "{FFI_ROOT}: the root lacks `#![deny({lint})]` (E10)"
                    ));
                }
            }
        }
        None => failures.push(format!("{FFI_ROOT} is missing")),
    }
    match tree
        .manifests
        .get(SDK_MANIFEST)
        .map(|text| manifest::sdk_reach(text))
    {
        Some(Ok(())) | None => {}
        Some(Err(error)) => failures.push(format!("{SDK_MANIFEST}: {error}")),
    }

    // The dependency and dependent pins.
    match tree.manifests.get(FFI_MANIFEST) {
        Some(text) => match manifest::ffi_dependencies(text) {
            Ok(found) if found == now.ffi.dependencies => {}
            Ok(found) => failures.push(format!(
                "busbar-ffi depends on {found:?}; the pinned list is {:?} (a new dependency needs the owner)",
                now.ffi.dependencies
            )),
            Err(error) => failures.push(format!("{FFI_MANIFEST}: {error}")),
        },
        None => failures.push(format!("{FFI_MANIFEST} is missing")),
    }
    let mut dependents = BTreeMap::new();
    for (path, text) in &tree.manifests {
        if path == FFI_MANIFEST {
            continue;
        }
        if let Some(role) = manifest::ffi_dependent(text) {
            dependents.insert(path.clone(), role);
        }
    }
    for (path, role) in &dependents {
        if now.ffi.dependents.get(path) != Some(role) {
            failures.push(format!(
                "{path} depends on busbar-ffi ({role}); the pinned dependents are {:?} (E12: only the sdk \
                 forwards `host`, the loader enables it, the crates whose OS calls or test allocator moved into \
                 busbar-ffi name it without; a plugin never enables `host`)",
                now.ffi.dependents
            ));
        }
    }
    for path in now.ffi.dependents.keys() {
        if !dependents.contains_key(path) {
            failures.push(format!(
                "unsafe.yaml: ffi.dependents names {path}, which does not depend on busbar-ffi; remove the row (E12)"
            ));
        }
    }

    // One unsafe crate: the loader's door to an image is busbar-ffi's `loader` module, so a loader row is a second
    // place and is refused (a register before busbar-ffi held one; it parses, for the base comparison).
    if let Some(loader) = &now.loader {
        failures.push(format!(
            "unsafe.yaml: the loader row names {} ({}); busbar-ffi is the one unsafe crate (SDK-CRATE-DESIGN §10): \
             move it into busbar-ffi and remove the row",
            loader.path,
            loader.reason
        ));
    }

    // E1: nothing outside busbar-ffi, except the exact interim rows and the exact vendored pins.
    for (path, found) in counts.iter().filter(|(path, _)| !in_ffi(path)) {
        let tokens = found.outside();
        if let Some((dir, relative, row)) = vendored_row(now, path) {
            let pinned = row.files.get(relative).copied().unwrap_or(0);
            if tokens != pinned {
                failures.push(format!(
                    "unsafe: the vendored {path} has {tokens} escape tokens; its pin in vendored {dir} is \
                     {pinned}: a vendored package holds exactly its upstream `unsafe` (re-measured only \
                     for an owner-approved upstream bump)"
                ));
            }
            continue;
        }
        match now.interim.get(*path) {
            None if tokens > 0 => failures.push(format!(
                "unsafe: {path} has {tokens} escape tokens ({found:?}); `unsafe` lives only in busbar-ffi"
            )),
            None => {}
            Some(row) if tokens > row.tokens => failures.push(format!(
                "unsafe: {path} has {tokens} escape tokens, above its interim row of {}; interim never rises",
                row.tokens
            )),
            Some(row) if tokens < row.tokens => failures.push(format!(
                "unsafe: {path} has {tokens} escape tokens, below its interim row of {}: lower it to {tokens}{}",
                row.tokens,
                if tokens == 0 { " (delete the row)" } else { "" }
            )),
            Some(_) => {}
        }
    }
    for (path, row) in &now.interim {
        if !counts.contains_key(path.as_str()) {
            failures.push(format!(
                "unsafe: the interim row {path} names no tracked .rs file; remove it"
            ));
        }
        if in_ffi(path) {
            failures.push(format!(
                "unsafe: {path} is busbar-ffi's; it has no interim row"
            ));
        }
        if row.by.trim().is_empty() {
            failures.push(format!(
                "unsafe: the interim row {path} names no deleting package"
            ));
        }
    }

    for (dir, row) in &now.vendored {
        let is_package = dir
            .strip_prefix("third_party/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
            && tree.manifests.contains_key(&format!("{dir}/Cargo.toml"));
        if !is_package {
            failures.push(format!(
                "unsafe: the vendored row {dir} names no package directly under third_party/; vendored \
                 rows cover upstream packages only"
            ));
        }
        for (file, pinned) in &row.files {
            if *pinned == 0 || !counts.contains_key(format!("{dir}/{file}").as_str()) {
                failures.push(format!(
                    "unsafe: the vendored pin {dir}/{file} names no tracked .rs file or pins 0; remove it"
                ));
            }
        }
        for (field, value) in [
            ("upstream", &row.upstream),
            ("reason", &row.reason),
            ("by", &row.by),
        ] {
            if value.trim().is_empty() {
                failures.push(format!("unsafe: the vendored row {dir} gives no {field}"));
            }
        }
    }

    // E2: package roots. A vendored root must still carry the crate-level forbid; only the doctest
    // attribute half is waived for it (vendored doctests are never built or shipped by us). The root of
    // a package in a `vendored` row holds pinned upstream `unsafe` and is excused from the forbid.
    for root in &tree.vendored_roots {
        if vendored_row(now, root).is_some() {
            continue;
        }
        let Some(source) = tree.files.get(root) else {
            continue;
        };
        if !Parsed::new(source).inner_lint("forbid") {
            failures.push(format!(
                "unsafe: the vendored package root {root} lacks `#![forbid(unsafe_code)]` (E2)"
            ));
        }
    }
    for root in &tree.roots {
        if in_ffi(root) {
            continue;
        }
        let Some(source) = tree.files.get(root) else {
            continue;
        };
        let forbids =
            Parsed::new(source).inner_lint("forbid") && scan::forbids_unsafe_in_doctests(source);
        match (forbids, now.interim_roots.contains_key(root)) {
            (false, false) => failures.push(format!(
                "unsafe: the package root {root} lacks `#![forbid(unsafe_code)]` and \
                 `#![doc(test(attr(forbid(unsafe_code))))]` (E2)"
            )),
            (true, true) => failures.push(format!(
                "unsafe: the package root {root} now forbids unsafe code: remove its interim_roots row"
            )),
            _ => {}
        }
    }
    for (root, row) in &now.interim_roots {
        if !tree.roots.contains(root) {
            failures.push(format!(
                "unsafe: the interim_roots row {root} names no package root; remove it"
            ));
        }
        if row.by.trim().is_empty() {
            failures.push(format!(
                "unsafe: the interim_roots row {root} names no deleting package"
            ));
        }
    }

    // Against the merge base and the target tip.
    let present: Vec<&Register> = bases.iter().filter_map(|(_, at)| at.as_ref()).collect();
    if !present.is_empty() && present.len() != bases.len() {
        for (revision, at) in bases {
            if at.is_none() {
                failures.push(format!(
                    "unsafe: {REGISTER} is missing at {revision}, which predates the register while the \
                     target has it: merge the target branch first"
                ));
            }
        }
    }
    for (revision, at) in bases {
        let Some(before) = at else {
            continue;
        };
        if boundary_total(now) > boundary_total(before)
            && !now
                .ffi
                .approved_rises
                .iter()
                .any(|rise| approved_rise_holds(rise, before.ffi.total, now, &measured_ffi, tree))
        {
            failures.push(format!(
                "unsafe: the tree's total {} (busbar-ffi plus every interim row) rose above {} at {revision}; \
                 no package adds an unsafe token",
                boundary_total(now),
                boundary_total(before)
            ));
        }
        for (path, row) in &now.interim {
            if before
                .interim
                .get(path)
                .is_none_or(|old| row.tokens > old.tokens)
            {
                failures.push(format!(
                    "unsafe: the interim row {path} was added or raised against {revision}; interim only falls"
                ));
            }
        }
        for root in now.interim_roots.keys() {
            if !before.interim_roots.contains_key(root) {
                failures.push(format!(
                    "unsafe: the interim_roots row {root} was added against {revision}"
                ));
            }
        }
        // A vendored row arrives with its package (owner-approved through CODEOWNERS on the register);
        // once present, its pins never rise and it gains no file.
        for (dir, row) in &now.vendored {
            let Some(old) = before.vendored.get(dir) else {
                continue;
            };
            for (file, pinned) in &row.files {
                if old.files.get(file).is_none_or(|was| pinned > was) {
                    failures.push(format!(
                        "unsafe: the vendored pin {dir}/{file} was added or raised against {revision}; \
                         vendored pins only fall"
                    ));
                }
            }
        }
    }
    failures
}

/// The measured register, as YAML rows to paste after an intended change (owner-approved).
fn measured_rows(tree: &Tree) -> String {
    let mut out = String::from("measured interim (path: tokens):\n");
    for (path, source) in &tree.files {
        if let Ok(found) = scan::escape_counts(path, source) {
            let tokens = if in_ffi(path) {
                found.ffi()
            } else {
                found.outside()
            };
            if tokens > 0 {
                out.push_str(&format!("  {path}: {tokens}\n"));
            }
        }
    }
    out
}

// ---- manifests (a line reader: the pinned manifests are plain) ----

mod manifest {
    use std::collections::BTreeMap;

    /// (section, key, value) for every `key = value` entry; `[a.b.name]` headers read as key `name`
    /// in section `a.b`; values may span lines until their brackets close; `#` comments are dropped.
    pub fn entries(text: &str) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        let mut section = String::new();
        let mut pending: Option<(String, String)> = None;
        let mut table: Option<usize> = None;
        for raw in text.lines() {
            let line = strip_comment(raw).trim().to_string();
            if let Some((key, mut value)) = pending.take() {
                value.push(' ');
                value.push_str(&line);
                if balanced(&value) {
                    out.push((section.clone(), key, value));
                } else {
                    pending = Some((key, value));
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            if let Some(header) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                let header = header.trim_matches(|c| c == '[' || c == ']').trim();
                section = header.to_string();
                table = None;
                for kind in ["dev-dependencies.", "build-dependencies.", "dependencies."] {
                    if let Some((before, name)) = split_table(header, kind) {
                        section.clone_from(&before);
                        out.push((before, name, String::new()));
                        table = Some(out.len() - 1);
                        break;
                    }
                }
                continue;
            }
            // Inside a `[x.dependencies.name]` table every line is part of that one entry's value.
            if let Some(at) = table {
                if let Some(entry) = out.get_mut(at) {
                    entry.2.push_str(&line);
                    entry.2.push_str(", ");
                }
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim().trim_matches('"').to_string();
                let key = key.split('.').next().unwrap_or(&key).to_string();
                let value = value.trim().to_string();
                if balanced(&value) {
                    out.push((section.clone(), key, value));
                } else {
                    pending = Some((key, value));
                }
            }
        }
        out
    }

    /// `x.dependencies.name` → (`x.dependencies`, `name`).
    fn split_table(header: &str, kind: &str) -> Option<(String, String)> {
        let at = header.find(kind)?;
        let name = &header[at + kind.len()..];
        (!name.is_empty() && !name.contains('.')).then(|| {
            (
                header[..at + kind.len() - 1].to_string(),
                name.trim_matches('"').to_string(),
            )
        })
    }

    fn balanced(value: &str) -> bool {
        let open = value.matches(['[', '{']).count();
        let close = value.matches([']', '}']).count();
        open <= close
    }

    fn strip_comment(line: &str) -> &str {
        let mut quoted = false;
        for (at, c) in line.char_indices() {
            match c {
                '"' => quoted = !quoted,
                '#' if !quoted => return &line[..at],
                _ => {}
            }
        }
        line
    }

    /// busbar-plugin-sdk's reach: its one busbar dependency is busbar-ffi beside it (`path = "../busbar-ffi"`, the
    /// pair travels in one git tag); no other busbar crate, no other path and no workspace row.
    pub(crate) fn sdk_reach(text: &str) -> Result<(), String> {
        for (section, key, value) in entries(text) {
            if !section.ends_with("dependencies") {
                continue;
            }
            if key == "busbar-ffi" {
                if !value.contains("path = \"../busbar-ffi\"") {
                    return Err(
                        "busbar-ffi is named other than by `path = \"../busbar-ffi\"`".to_string(),
                    );
                }
                continue;
            }
            if key.starts_with("busbar-")
                || value.contains("path =")
                || value.contains("workspace = true")
            {
                return Err(format!(
                    "`{key}` is a busbar crate, a path or a workspace row; the sdk names only busbar-ffi beside it"
                ));
            }
        }
        Ok(())
    }

    /// How a manifest depends on busbar-ffi: `host` (a row enables `host`, or `loader`, which implies it),
    /// `forwards host` (a feature enables `busbar-ffi/host`), `no host`; None when it does not.
    pub(crate) fn ffi_dependent(text: &str) -> Option<String> {
        let mut role = None;
        let mut forwards = false;
        for (section, key, value) in entries(text) {
            if key == "busbar-ffi" && section.ends_with("dependencies") {
                let host = value.contains("\"host\"")
                    || value.contains("\"loader\"")
                    || role == Some("host");
                role = Some(if host { "host" } else { "no host" });
            }
            if section == "features" && value.contains("busbar-ffi/host") {
                forwards = true;
            }
        }
        role.map(|role| if forwards { "forwards host" } else { role }.to_string())
    }

    /// busbar-ffi's dependencies, each with its role: `always`, the first feature (in manifest order) that
    /// enables an optional one (`dep:<name>`), `optional`, `dev`, `build`, or the target cfg it is under. The sdk is
    /// self-contained: a `busbar-*` dependency, a path dependency or a workspace row is an error.
    pub(crate) fn ffi_dependencies(text: &str) -> Result<BTreeMap<String, String>, String> {
        let entries = entries(text);
        let features: Vec<(String, String)> = entries
            .iter()
            .filter(|(section, _, _)| section == "features")
            .map(|(_, key, value)| (key.clone(), value.clone()))
            .collect();
        let mut out = BTreeMap::new();
        for (section, key, value) in &entries {
            if (section == "package" || section == "lib") && (key == "build" || key == "proc-macro")
            {
                return Err(format!(
                    "`{key}` is set; busbar-ffi has no build script and no proc macro"
                ));
            }
            let role = match section.as_str() {
                "dependencies" if value.contains("optional = true") => features
                    .iter()
                    .find(|(_, list)| list.contains(&format!("\"dep:{key}\"")))
                    .map_or_else(|| "optional".to_string(), |(feature, _)| feature.clone()),
                "dependencies" => "always".to_string(),
                "dev-dependencies" => "dev".to_string(),
                "build-dependencies" => "build".to_string(),
                target if target.starts_with("target.") && target.ends_with(".dependencies") => {
                    target["target.".len()..target.len() - ".dependencies".len()]
                        .trim_matches(|c| c == '\'' || c == '"')
                        .to_string()
                }
                _ => continue,
            };
            if key.starts_with("busbar-")
                || value.contains("path =")
                || value.contains("workspace = true")
            {
                return Err(format!(
                    "`{key}` is a busbar crate, a path or a workspace row; busbar-ffi builds alone (SDK-CRATE-DESIGN §10)"
                ));
            }
            out.insert(key.clone(), role);
        }
        Ok(out)
    }
}

// ---- the real tree ----

fn read_tree(root: &Path, failures: &mut Vec<String>) -> Tree {
    let mut files = BTreeMap::new();
    match scan::tracked(root, "*.rs") {
        Some(paths) => {
            for path in paths {
                match std::fs::read(root.join(&path)) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(source) => {
                            files.insert(path, source);
                        }
                        Err(_) => failures.push(format!(
                            "{path}: not UTF-8; every tracked .rs file is scanned"
                        )),
                    },
                    Err(error) => failures.push(format!(
                        "{path}: {error}; every tracked .rs file is scanned"
                    )),
                }
            }
        }
        None => failures.push("git ls-files failed: the walk needs the Git index".to_string()),
    }
    let mut manifests = BTreeMap::new();
    for path in scan::tracked(root, "*Cargo.toml").unwrap_or_default() {
        if path == "Cargo.toml" || !path.ends_with("/Cargo.toml") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(root.join(&path)) {
            manifests.insert(path, text);
        }
    }
    let (mut roots, vendored_roots) = manifest_roots(&manifests, &files);
    let workspace = scan::load();
    for package in &workspace.packages {
        for target in package.production_roots() {
            roots.insert(workspace.relative(target));
        }
    }
    Tree {
        files,
        manifests,
        roots,
        vendored_roots,
    }
}

/// The conventional roots of every tracked package manifest, as (first-party, vendored). Vendored roots are
/// the packages under `third_party/` (outside the workspace, upstream sources the core scan skips too,
/// ba869d548e): they cannot carry first-party doctest attributes, so E2 judges them by the crate-level
/// `forbid(unsafe_code)` only, and E1 still walks every tracked `.rs` file, vendored ones included. A
/// package in a `vendored` register row is excused from the forbid and its files' counts are its pins. This
/// test does not check that vendored sources match their upstream release.
fn manifest_roots(
    manifests: &BTreeMap<String, String>,
    files: &BTreeMap<String, String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut roots = BTreeSet::new();
    let mut vendored = BTreeSet::new();
    for path in manifests.keys() {
        let is_vendored = path.starts_with("third_party/");
        let dir = &path[..path.len() - "Cargo.toml".len()];
        for root_file in ["src/lib.rs", "src/main.rs"] {
            let candidate = format!("{dir}{root_file}");
            if files.contains_key(&candidate) {
                if is_vendored {
                    vendored.insert(candidate);
                } else {
                    roots.insert(candidate);
                }
            }
        }
    }
    (roots, vendored)
}

/// The comparison revisions (UNSAFE-MIN A11): the merge base with the target tip and the tip itself,
/// or, on the target branch itself, the first parent, or the named previous dev head
/// (`super::choose_base`, which also refuses every unresolvable case).
fn comparison_revisions(root: &Path) -> Result<Vec<String>, String> {
    let chosen = super::comparison_base(root)?;
    let mut revisions = vec![chosen.base];
    if let Some(tip) = chosen.tip {
        if !revisions.contains(&tip) {
            revisions.push(tip);
        }
    }
    Ok(revisions)
}

fn register_at(root: &Path, revision: &str) -> Result<Option<Register>, String> {
    let spec = format!("{revision}:{REGISTER}");
    if super::git(root, &["cat-file", "-e", &spec]).is_none() {
        return Ok(None);
    }
    let text = super::git(root, &["show", &spec]).ok_or(format!("git show {spec} failed"))?;
    parse_register(&spec, &text).map(Some)
}

#[test]
fn unsafe_lives_only_in_busbar_ffi_and_never_rises() {
    let root = scan::load().root;
    if !super::git_history::present(&root, "the unsafe register ratchet") {
        return;
    }
    let mut failures = Vec::new();
    let text = std::fs::read_to_string(root.join(REGISTER))
        .unwrap_or_else(|error| panic!("{REGISTER}: {error}"));
    let now = parse_register(REGISTER, &text).unwrap_or_else(|error| panic!("{error}"));
    let tree = read_tree(&root, &mut failures);
    let mut bases = Vec::new();
    match comparison_revisions(&root) {
        Ok(revisions) => {
            for revision in revisions {
                match register_at(&root, &revision) {
                    Ok(at) => bases.push((revision, at)),
                    Err(error) => failures.push(error),
                }
            }
        }
        Err(error) => failures.push(error),
    }
    failures.extend(judge(&tree, &now, &bases));
    if !failures.is_empty() {
        panic!("{}\n{}", measured_rows(&tree), failures.join("\n"));
    }
}

// ---- one unsafe crate (owner ruling, SDK-CRATE-DESIGN §10): the count per crate ----

/// The `unsafe` tokens of every package, summed over its tracked `.rs` files (a file belongs to the package of the
/// deepest manifest above it), and a failure for every package other than busbar-ffi that counts any. Vendored
/// `third_party/` packages are upstream code, a dependency like any crate, and stay outside the count (PM decision, as for a
/// crates.io dependency); a file under no package is named as such.
fn per_crate(tree: &Tree) -> (BTreeMap<String, usize>, Vec<String>) {
    let dirs: Vec<&str> = tree
        .manifests
        .keys()
        .filter_map(|manifest| manifest.strip_suffix("Cargo.toml"))
        .collect();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    for (path, source) in &tree.files {
        if path.starts_with("third_party/") {
            continue;
        }
        let Ok(found) = scan::escape_counts(path, source) else {
            continue;
        };
        // `unsafe` itself: the keyword (doc code included), allows of `unsafe_code`, and the linker identifiers and
        // extern blocks that need it. An `OUT_DIR` include or a `build.rs` writing `.rs` is no `unsafe` (E1 still
        // pins those per file).
        let tokens = if in_ffi(path) {
            found.ffi()
        } else {
            found.ffi() + found.linker + found.extern_blocks
        };
        if tokens == 0 {
            continue;
        }
        let package = dirs
            .iter()
            .filter(|dir| path.starts_with(**dir))
            .max_by_key(|dir| dir.len())
            .map_or_else(
                || "(no package)".to_string(),
                |dir| dir.trim_end_matches('/').to_string(),
            );
        *totals.entry(package).or_default() += tokens;
    }
    let failures = totals
        .iter()
        .filter(|(package, _)| package.as_str() != FFI_PATH)
        .map(|(package, tokens)| {
            format!(
                "unsafe: {package} holds {tokens} unsafe tokens; busbar-ffi ({FFI_PATH}) is the one crate that may \
                 hold `unsafe` (owner ruling, SDK-CRATE-DESIGN §10): replace it with a safe API or move it into \
                 busbar-ffi"
            )
        })
        .collect();
    (totals, failures)
}

#[test]
fn only_busbar_ffi_holds_unsafe() {
    let root = scan::load().root;
    let mut failures = Vec::new();
    let tree = read_tree(&root, &mut failures);
    let (totals, found) = per_crate(&tree);
    failures.extend(found);
    assert!(
        failures.is_empty(),
        "per-crate unsafe tokens: {totals:?}\n{}",
        failures.join("\n")
    );
}

// ---- A7 and the module forbid list (escapes.json, version 2) ----

#[derive(Deserialize)]
struct Escapes {
    version: u32,
    /// File → `allow`/`expect` attributes naming `dead_code` or `unused*`.
    dead_code: BTreeMap<String, usize>,
    /// Modules that forbid unsafe today and keep it.
    forbid: BTreeSet<String>,
    /// File → the owner ruling that admits its forbid-list removal for one merge.
    #[serde(default)]
    admitted: BTreeMap<String, String>,
}

#[test]
fn dead_code_escapes_never_grow_and_forbids_stay() {
    let mut workspace = scan::load();
    let root = workspace.root.clone();
    let text = std::fs::read_to_string(root.join(ESCAPES)).expect(ESCAPES);
    let escapes: Escapes = sonic_rs::from_str(&text).expect(ESCAPES);
    assert_eq!(escapes.version, 2, "{ESCAPES}: unknown version");
    workspace.walk(&BTreeSet::new());

    let mut dead: BTreeMap<String, usize> = BTreeMap::new();
    let mut forbids: BTreeSet<String> = BTreeSet::new();
    for path in workspace
        .files
        .iter()
        .filter(|(_, reached)| reached.production)
        .map(|(path, _)| path)
    {
        let source = std::fs::read_to_string(path).expect("read reached file");
        let file = Parsed::new(&source);
        let relative = workspace.relative(path);
        dead.insert(relative.clone(), file.dead_code_allows());
        if file.inner_lint("forbid") {
            forbids.insert(relative);
        }
    }
    let mut failures = Vec::new();
    for (file, count) in &dead {
        let frozen = escapes.dead_code.get(file).copied().unwrap_or(0);
        if *count > frozen {
            failures.push(format!(
                "dead code: {file} has {count} `allow`/`expect` of dead_code or unused* in production \
                 code (frozen at {frozen}); delete the dead item instead (203)"
            ));
        }
    }
    for file in &escapes.forbid {
        if !forbids.contains(file) && !escapes.admitted.contains_key(file) {
            failures.push(format!(
                "forbid: {file} must keep `#![forbid(unsafe_code)]` (if the file moved, move the entry)"
            ));
        }
    }
    for file in &forbids {
        if !escapes.forbid.contains(file) {
            failures.push(format!(
                "forbid: {file} forbids unsafe code; add it to the frozen forbid list"
            ));
        }
    }
    // Without Git history (an unpacked source archive) only the base comparison is skipped.
    let history = super::git_history::present(&root, "the dead-code and forbid ratchet");
    match history.then(|| super::base_revision(&root)) {
        None => {}
        Some(Err(error)) => failures.push(format!("no base revision for {ESCAPES}: {error}")),
        Some(Ok(base)) => {
            if let Some(text) = super::file_at(&root, &base, ESCAPES) {
                if let Ok(before) = sonic_rs::from_str::<Escapes>(&text) {
                    for (file, count) in &escapes.dead_code {
                        if *count > before.dead_code.get(file).copied().unwrap_or(0) {
                            failures.push(format!(
                                "dead code: the frozen count for {file} rose; it can only fall"
                            ));
                        }
                    }
                    for file in &before.forbid {
                        if !escapes.forbid.contains(file) && !escapes.admitted.contains_key(file) {
                            failures.push(format!(
                                "forbid: {file} left the forbid list; a forbid is never lifted"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---- RT1-RT5 and the owner's pins, as string fixtures ----

#[cfg(test)]
mod fixtures {
    use super::*;

    const FFI_LIB: &str = "#![deny(unsafe_code)]\n#![deny(unsafe_op_in_unsafe_fn)]\n\
        #![deny(clippy::undocumented_unsafe_blocks)]\n#![deny(clippy::multiple_unsafe_ops_per_block)]\n";
    const FFI_HEADER: &str = "#![allow(unsafe_code)]\n#[macro_export]\nmacro_rules! export {\n    \
        ($p:path) => {\n        const _: () = {\n            #[unsafe(no_mangle)]\n            \
        pub extern \"C\" fn busbar_plugin() -> *const $crate::Plugin { $crate::LinkedPlugin::as_ptr(&$p) }\n        \
        };\n    };\n}\n";
    const FFI_RAW: &str = "#![allow(unsafe_code)]\nfn get(p: *const u8) -> u8 {\n    \
        // SAFETY: fixture.\n    unsafe { *p }\n}\n";
    const FFI_MANIFEST: &str = "[package]\nname = \"busbar-ffi\"\n\n[features]\nhost = [\"dep:libloading\", \
        \"dep:object\"]\n\n[dependencies]\nzerocopy = { version = \"0.8\" }\nlibloading = { version = \"0.9\", \
        optional = true }\nobject = { version = \"0.37\", optional = true }\n\n\
        [target.'cfg(loom)'.dependencies]\nloom = { version = \"0.7\" }\n";
    /// A loader module of four tokens: its two loads and two views.
    const LOADER: &str =
        "fn a(p: *const u8) -> u8 {\n    // SAFETY: fixture.\n    unsafe { *p }\n}\n\
        fn b(p: *const u8) -> u8 {\n    // SAFETY: fixture.\n    unsafe { *p }\n}\n";
    const ROOT_OK: &str = "#![forbid(unsafe_code)]\n#![doc(test(attr(forbid(unsafe_code))))]\n";

    fn register_text(total: usize, raw: usize, extra: &str) -> String {
        format!(
            "version: 2\nffi:\n  path: crates/busbar-ffi\n  total: {total}\n  files:\n    \
             src/lib.rs: {{ tokens: 0, reason: root lints }}\n    \
             src/header.rs: {{ tokens: 2, reason: export }}\n    \
             src/raw.rs: {{ tokens: {raw}, reason: views }}\n  dependencies:\n    zerocopy: always\n    \
             libloading: host\n    object: host\n    loom: cfg(loom)\n{extra}"
        )
    }

    fn register(total: usize, raw: usize, extra: &str) -> Register {
        parse_register("fixture", &register_text(total, raw, extra)).expect("fixture register")
    }

    fn tree() -> Tree {
        let mut files = BTreeMap::new();
        files.insert(
            "crates/busbar-ffi/src/lib.rs".to_string(),
            FFI_LIB.to_string(),
        );
        files.insert(
            "crates/busbar-ffi/src/header.rs".to_string(),
            FFI_HEADER.to_string(),
        );
        files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            FFI_RAW.to_string(),
        );
        files.insert("crates/x/src/lib.rs".to_string(), ROOT_OK.to_string());
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "crates/busbar-ffi/Cargo.toml".to_string(),
            FFI_MANIFEST.to_string(),
        );
        manifests.insert(
            "crates/x/Cargo.toml".to_string(),
            "[package]\nname = \"x\"\n".to_string(),
        );
        Tree {
            files,
            manifests,
            roots: ["crates/x/src/lib.rs".to_string()].into_iter().collect(),
            vendored_roots: BTreeSet::new(),
        }
    }

    fn base() -> Vec<AtBase> {
        vec![("base".to_string(), Some(register(4, 2, "")))]
    }

    fn red(tree: &Tree, now: &Register, bases: &[AtBase], wants: &str) {
        let failures = judge(tree, now, bases);
        assert!(
            failures.iter().any(|failure| failure.contains(wants)),
            "expected a failure containing {wants:?}, got {failures:?}"
        );
    }

    #[test]
    fn the_fixture_baseline_is_green() {
        let failures = judge(&tree(), &register(4, 2, ""), &base());
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// A vendored `third_party/` package root is judged by the crate-level forbid only (the doctest half
    /// is waived, dev loop 40394), a first-party root still needs both, and E1 still reds an `unsafe`
    /// token in a vendored file.
    #[test]
    fn vendored_roots_need_the_forbid_but_not_the_doctest_attribute() {
        let mut tree = tree();
        for dir in ["third_party/v", "crates/y"] {
            tree.manifests.insert(
                format!("{dir}/Cargo.toml"),
                "[package]\nname = \"v\"\n".to_string(),
            );
            tree.files
                .insert(format!("{dir}/src/lib.rs"), "fn f() {}\n".to_string());
        }
        let (roots, vendored) = manifest_roots(&tree.manifests, &tree.files);
        assert!(!roots.contains("third_party/v/src/lib.rs"), "{roots:?}");
        assert!(roots.contains("crates/y/src/lib.rs"), "{roots:?}");
        assert!(
            vendored.contains("third_party/v/src/lib.rs"),
            "{vendored:?}"
        );
        assert!(!vendored.contains("crates/y/src/lib.rs"), "{vendored:?}");
        tree.roots = roots;
        tree.vendored_roots = vendored;
        // The vendored root without the crate-level forbid reds as E2; the first-party root without
        // the doctest attribute still reds.
        let failures = judge(&tree, &register(4, 2, ""), &base());
        assert!(
            failures.iter().any(|failure| failure
                .contains("the vendored package root third_party/v/src/lib.rs lacks")),
            "{failures:?}"
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("the package root crates/y/src/lib.rs lacks")),
            "{failures:?}"
        );
        // The vendored root with the forbid and no doctest attribute passes.
        tree.files.insert(
            "third_party/v/src/lib.rs".to_string(),
            "#![forbid(unsafe_code)]\nfn f() {}\n".to_string(),
        );
        let failures = judge(&tree, &register(4, 2, ""), &base());
        assert!(
            !failures
                .iter()
                .any(|failure| failure.contains("third_party")),
            "{failures:?}"
        );
        tree.files.insert(
            "third_party/v/src/lib.rs".to_string(),
            "fn f() { unsafe {} }\n".to_string(),
        );
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "unsafe: third_party/v/src/lib.rs has 1 escape tokens",
        );
    }

    /// A `vendored` row excuses exactly its upstream package: the pinned counts pass and its root needs no
    /// forbid; a pin off by one, a token in an unpinned file, a missing reason, a pin raised against a base
    /// that has the row, or a row naming a first-party crate reds.
    #[test]
    fn a_vendored_row_pins_upstream_unsafe_exactly() {
        let mut tree = tree();
        tree.manifests.insert(
            "third_party/v/Cargo.toml".to_string(),
            "[package]\nname = \"v\"\n".to_string(),
        );
        tree.files.insert(
            "third_party/v/src/lib.rs".to_string(),
            "mod raw;\n".to_string(),
        );
        tree.files.insert(
            "third_party/v/src/raw.rs".to_string(),
            "fn f() { unsafe {} }\n".to_string(),
        );
        let (roots, vendored) = manifest_roots(&tree.manifests, &tree.files);
        tree.roots = roots;
        tree.vendored_roots = vendored;
        let row = |dir: &str, raw: usize, reason: &str| {
            format!(
                "  {dir}:\n    upstream: v 1.0.0\n    files:\n      src/raw.rs: {raw}\n    \
                 reason: \"{reason}\"\n    by: the next upstream release\n"
            )
        };
        let vendored =
            |raw: usize, reason: &str| format!("vendored:\n{}", row("third_party/v", raw, reason));
        let failures = judge(&tree, &register(4, 2, &vendored(1, "a patch")), &base());
        assert!(failures.is_empty(), "{failures:?}");
        // Without the row the package is judged as any vendored one: E1 and the forbid red.
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "the vendored package root third_party/v/src/lib.rs lacks",
        );
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "unsafe: third_party/v/src/raw.rs has 1 escape tokens",
        );
        // The pin is exact, and the row gives its reason.
        red(
            &tree,
            &register(4, 2, &vendored(2, "a patch")),
            &base(),
            "its pin in vendored third_party/v is 2",
        );
        red(
            &tree,
            &register(4, 2, &vendored(1, " ")),
            &base(),
            "the vendored row third_party/v gives no reason",
        );
        // A pin never rises against a base that already has the row.
        let at_base = vec![(
            "base".to_string(),
            Some(register(4, 2, &vendored(0, "a patch"))),
        )];
        red(
            &tree,
            &register(4, 2, &vendored(1, "a patch")),
            &at_base,
            "the vendored pin third_party/v/src/raw.rs was added or raised against base",
        );
        // A row cannot cover a first-party crate.
        let both = format!(
            "{}{}",
            vendored(1, "a patch"),
            row("crates/x", 1, "first party")
        );
        red(
            &tree,
            &register(4, 2, &both),
            &base(),
            "the vendored row crates/x names no package directly under third_party/",
        );
        // A token in a file the row does not name reds.
        tree.files.insert(
            "third_party/v/src/lib.rs".to_string(),
            "mod raw;\nfn g() { unsafe {} }\n".to_string(),
        );
        red(
            &tree,
            &register(4, 2, &vendored(1, "a patch")),
            &base(),
            "the vendored third_party/v/src/lib.rs has 1 escape tokens",
        );
    }

    /// RT1: a walk red for each tree, the standalone workspaces included.
    #[test]
    fn walk_reds_for_each_tree() {
        for path in [
            "crates/busbar-contract/src/a.rs",
            "crates/plugin-loader/src/a.rs",
            "crates/busbar-core-connector/src/a.rs",
            "crates/busbar-kernel/src/a.rs",
            "crates/busbar-crypto-backend/src/a.rs",
            "dist/default/tests/a.rs",
            "tools/plugin-bench/src/a.rs",
            "tools/system-hammer/src/a.rs",
            "ci/hop/src/a.rs",
        ] {
            let mut tree = tree();
            tree.files
                .insert(path.to_string(), "fn f() { unsafe {} }\n".to_string());
            red(
                &tree,
                &register(4, 2, ""),
                &base(),
                &format!("unsafe: {path} has 1 escape tokens"),
            );
        }
        for (source, what) in [
            (
                "#[unsafe(no_mangle)] pub extern \"C\" fn f() {}\n",
                "no_mangle",
            ),
            ("#[export_name = \"f\"] pub fn f() {}\n", "export_name"),
            ("unsafe extern \"C\" { fn f(); }\n", "extern block"),
            ("#![cfg_attr(unix, allow(unsafe_code))]\n", "cfg_attr allow"),
            (
                "#![expect(non_snake_case, unsafe_code)]\n",
                "multi-lint expect",
            ),
            ("core::arch::global_asm!(\"nop\");\n", "global_asm"),
            (
                "include!(concat!(env!(\"OUT_DIR\"), \"/g.rs\"));\n",
                "OUT_DIR include",
            ),
        ] {
            let mut tree = tree();
            tree.files
                .insert("crates/x/src/b.rs".to_string(), source.to_string());
            let failures = judge(&tree, &register(4, 2, ""), &base());
            assert!(
                failures
                    .iter()
                    .any(|failure| failure.contains("unsafe: crates/x/src/b.rs has")),
                "{what}: {failures:?}"
            );
        }
        let mut tree = tree();
        tree.files.insert(
            "tools/gen/build.rs".to_string(),
            "fn main() { std::fs::write(\"gen.rs\", \"\").ok(); }\n".to_string(),
        );
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "unsafe: tools/gen/build.rs has 1",
        );
    }

    /// RT2: root reds, the backends and the `doc(test)` attribute included.
    #[test]
    fn root_reds() {
        for (source, why) in [
            ("#![deny(unsafe_code)]\n", "deny only"),
            ("#![forbid(unsafe_code)]\n", "no doc(test)"),
            ("#![doc(test(attr(forbid(unsafe_code))))]\n", "no forbid"),
        ] {
            for root in [
                "crates/busbar-crypto-backend/src/lib.rs",
                "crates/x/src/lib.rs",
            ] {
                let mut tree = tree();
                tree.files.insert(root.to_string(), source.to_string());
                tree.roots.insert(root.to_string());
                let failures = judge(&tree, &register(4, 2, ""), &base());
                assert!(
                    failures
                        .iter()
                        .any(|failure| failure.contains(&format!("package root {root} lacks"))),
                    "{why} at {root}: {failures:?}"
                );
            }
        }
    }

    /// RT3 `ffi_total_never_rises`: each fixture is red; a net-zero move passes.
    #[test]
    fn ffi_total_never_rises() {
        // A total raised (and measured to match) against the base.
        let mut raised = tree();
        raised.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            format!("{FFI_RAW}fn g(p: *const u8) -> u8 {{\n    // SAFETY: fixture.\n    unsafe {{ *p }}\n}}\n"),
        );
        red(
            &raised,
            &register(5, 3, ""),
            &base(),
            "rose above 4 at base",
        );
        // An `admitted` row on ffi: the register refuses unknown keys.
        assert!(parse_register(
            "fixture",
            &format!("{}admitted:\n  ffi: ruling\n", register_text(4, 2, ""))
        )
        .is_err());
        // Measured below the total.
        red(&tree(), &register(5, 3, ""), &base(), "lower its pin to 2");
        red(&tree(), &register(5, 3, ""), &base(), "lower `total` to 4");
        // A `#[doc(hidden)]`-line token and a `cfg(test)` token count.
        for source in [
            "#[doc(hidden)] pub unsafe fn f() {}\n",
            "#[cfg(test)]\nmod t { fn f() { unsafe {} } }\n",
        ] {
            let mut tree = tree();
            tree.files
                .insert("crates/x/src/c.rs".to_string(), source.to_string());
            red(
                &tree,
                &register(4, 2, ""),
                &base(),
                "unsafe: crates/x/src/c.rs has 1",
            );
        }
        // A private macro's `unsafe`.
        let mut private_macro = tree();
        private_macro.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            "#![allow(unsafe_code)]\nmacro_rules! m { () => { unsafe {} }; }\n".to_string(),
        );
        red(
            &private_macro,
            &register(4, 2, ""),
            &base(),
            "an `unsafe` token in the body of macro_rules! m",
        );
        // A `build.rs` with `include!` inside busbar-ffi: not a pinned file.
        let mut build = tree();
        build.files.insert(
            "crates/busbar-ffi/src/build.rs".to_string(),
            "fn main() { include!(\"x.rs\"); }\n".to_string(),
        );
        red(
            &build,
            &register(4, 2, ""),
            &base(),
            "build.rs is not a pinned file",
        );
        // A deleted `ffi` row.
        assert!(parse_register("fixture", "version: 2\ninterim: {}\n").is_err());
        // A moved path.
        let moved =
            register_text(4, 2, "").replace("path: crates/busbar-ffi", "path: crates/elsewhere");
        let moved = parse_register("fixture", &moved).expect("parses");
        red(&tree(), &moved, &base(), "does not move");
        // A pre-U0 base (no register) while the target tip has one; and a missing base file.
        let pre_u0 = vec![
            ("pre-u0".to_string(), None),
            ("tip".to_string(), Some(register(4, 2, ""))),
        ];
        red(&tree(), &register(4, 2, ""), &pre_u0, "missing at pre-u0");
        // A net-zero move between pinned files passes.
        let mut moved_token = tree();
        moved_token.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            "#![allow(unsafe_code)]\n".to_string(),
        );
        moved_token.files.insert(
            "crates/busbar-ffi/src/header.rs".to_string(),
            format!("{FFI_HEADER}// SAFETY: fixture.\nunsafe impl Sync for X {{}}\n"),
        );
        let net_zero = register_text(4, 1, "")
            .replace("src/header.rs: { tokens: 2", "src/header.rs: { tokens: 3");
        let net_zero = parse_register("fixture", &net_zero).expect("parses");
        let failures = judge(&moved_token, &net_zero, &base());
        assert!(failures.is_empty(), "a net-zero move passes: {failures:?}");
    }

    /// A file of three tokens: its allow and two blocks.
    const FFI_WATCH: &str = "#![allow(unsafe_code)]\nfn a(p: *const u8) -> u8 {\n    \
        // SAFETY: fixture.\n    unsafe { *p }\n}\nfn b(p: *const u8) -> u8 {\n    \
        // SAFETY: fixture.\n    unsafe { *p }\n}\n";
    /// One more token, for a planted block.
    const PLANTED: &str =
        "fn planted(p: *const u8) -> u8 {\n    // SAFETY: fixture.\n    unsafe { *p }\n}\n";
    /// The owner's rise from the fixture base's 4 to 7: `watch.rs`, 3 tokens, behind `test-support`.
    const RISE: &str = "  approved_rises:\n    - { from: 4, to: 7, file: src/watch.rs, tokens: 3, \
        feature: test-support, ruling: \"owner, fixture\", reason: \"fixture\" }\n";

    /// The fixture tree with `watch.rs` added as a `test-support` module of busbar-ffi.
    fn watch_tree() -> Tree {
        let mut tree = tree();
        tree.files.insert(
            "crates/busbar-ffi/src/lib.rs".to_string(),
            format!("{FFI_LIB}#[cfg(feature = \"test-support\")]\npub mod watch;\n"),
        );
        tree.files.insert(
            "crates/busbar-ffi/src/watch.rs".to_string(),
            FFI_WATCH.to_string(),
        );
        tree
    }

    /// The register with `watch.rs` pinned at `watch` tokens, and `rise` (or nothing) as its approved rises.
    fn watch_register(total: usize, raw: usize, watch: usize, rise: &str) -> Register {
        let text = register_text(total, raw, "")
            .replace(
                "  dependencies:\n",
                &format!(
                    "    src/watch.rs: {{ tokens: {watch}, reason: watch }}\n  dependencies:\n"
                ),
            )
            .replace(
                "    loom: cfg(loom)\n",
                &format!("    loom: cfg(loom)\n{rise}"),
            );
        parse_register("fixture", &text).expect("fixture register")
    }

    /// The owner's approved rise passes exactly as approved; without the entry it is red.
    #[test]
    fn an_approved_rise_passes_only_as_approved() {
        let failures = judge(&watch_tree(), &watch_register(7, 2, 3, RISE), &base());
        assert!(
            failures.is_empty(),
            "the approved rise passes: {failures:?}"
        );
        red(
            &watch_tree(),
            &watch_register(7, 2, 3, ""),
            &base(),
            "rose above 4 at base",
        );
        // Not behind the named feature: red.
        let mut ungated = watch_tree();
        ungated.files.insert(
            "crates/busbar-ffi/src/lib.rs".to_string(),
            format!("{FFI_LIB}pub mod watch;\n"),
        );
        red(
            &ungated,
            &watch_register(7, 2, 3, RISE),
            &base(),
            "rose above 4 at base",
        );
        // Against a base at another total, the entry does not apply.
        let other = vec![("other".to_string(), Some(register(5, 3, "")))];
        red(
            &watch_tree(),
            &watch_register(7, 2, 3, RISE),
            &other,
            "rose above 5 at other",
        );
    }

    /// A planted token anywhere fails, whether the pins are raised to cover it or not.
    #[test]
    fn a_planted_token_under_an_approved_rise_is_red() {
        let rise = watch_register(7, 2, 3, RISE);
        // In the approved file, pins raised to match: the total is not the approved one.
        let mut in_watch = watch_tree();
        in_watch.files.insert(
            "crates/busbar-ffi/src/watch.rs".to_string(),
            format!("{FFI_WATCH}{PLANTED}"),
        );
        red(
            &in_watch,
            &watch_register(8, 2, 4, RISE),
            &base(),
            "rose above 4 at base",
        );
        red(&in_watch, &rise, &base(), "above its pin of 3");
        // In another busbar-ffi file, pins raised to match.
        let mut in_raw = watch_tree();
        in_raw.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            format!("{FFI_RAW}{PLANTED}"),
        );
        red(
            &in_raw,
            &watch_register(8, 3, 3, RISE),
            &base(),
            "rose above 4 at base",
        );
        // In another busbar-ffi file, paid for by a token taken out of the approved file (the total stays at the
        // approved figure): what is outside the approved file rose, so it is red.
        let mut traded = in_raw;
        traded.files.insert(
            "crates/busbar-ffi/src/watch.rs".to_string(),
            "#![allow(unsafe_code)]\nfn a(p: *const u8) -> u8 {\n    // SAFETY: fixture.\n    unsafe { *p }\n}\n"
                .to_string(),
        );
        red(
            &traded,
            &watch_register(7, 3, 2, RISE),
            &base(),
            "rose above 4 at base",
        );
        // Outside busbar-ffi: E1, as without the entry.
        let mut outside = watch_tree();
        outside
            .files
            .insert("crates/x/src/d.rs".to_string(), PLANTED.to_string());
        red(&outside, &rise, &base(), "unsafe: crates/x/src/d.rs has 1");
    }

    /// RT4: tests hold no `unsafe` (TST-7): no test-range exemption.
    #[test]
    fn tests_hold_no_unsafe() {
        let mut tree = tree();
        tree.files.insert(
            "crates/x/tests/t.rs".to_string(),
            "#[test]\nfn t() { unsafe {} }\n".to_string(),
        );
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "unsafe: crates/x/tests/t.rs has 1",
        );
    }

    /// RT5: a `$`-metavariable inside an `unsafe` construct of a busbar-ffi macro (E5).
    #[test]
    fn a_metavariable_inside_unsafe_is_red() {
        let mut tree = tree();
        tree.files.insert(
            "crates/busbar-ffi/src/header.rs".to_string(),
            FFI_HEADER.replace("#[unsafe(no_mangle)]", "#[unsafe(export_name = $p)]"),
        );
        red(&tree, &register(4, 2, ""), &base(), "(E5)");
    }

    /// The owner's pins: no new file, no move without its pin, no new dependency, no new dependent.
    #[test]
    fn ffi_files_dependencies_and_dependents_are_pinned() {
        let mut new_file = tree();
        new_file.files.insert(
            "crates/busbar-ffi/src/alloc.rs".to_string(),
            "pub fn f() {}\n".to_string(),
        );
        red(
            &new_file,
            &register(4, 2, ""),
            &base(),
            "src/alloc.rs is not a pinned file",
        );

        let mut moved = tree();
        moved.files.insert(
            "crates/busbar-ffi/src/header.rs".to_string(),
            format!("{FFI_HEADER}// SAFETY: fixture.\nunsafe impl Sync for X {{}}\n"),
        );
        moved.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            "#![allow(unsafe_code)]\n".to_string(),
        );
        red(&moved, &register(4, 2, ""), &base(), "above its pin of 2");

        let mut dependency = tree();
        dependency.manifests.insert(
            "crates/busbar-ffi/Cargo.toml".to_string(),
            format!("{FFI_MANIFEST}libc = \"0.2\"\n").replace(
                "[target.'cfg(loom)'.dependencies]\nloom = { version = \"0.7\" }\nlibc = \"0.2\"\n",
                "[target.'cfg(loom)'.dependencies]\nloom = { version = \"0.7\" }\n\n[dependencies.libc]\nversion = \"0.2\"\n",
            ),
        );
        red(
            &dependency,
            &register(4, 2, ""),
            &base(),
            "a new dependency needs the owner",
        );

        let mut dependent = tree();
        dependent.manifests.insert(
            "crates/busbar-kernel/Cargo.toml".to_string(),
            "[dependencies]\nbusbar-ffi = { path = \"../busbar-ffi\" }\n".to_string(),
        );
        red(&dependent, &register(4, 2, ""), &base(), "E12");

        let mut plugin_host = tree();
        plugin_host.manifests.insert(
            "plugins/p/Cargo.toml".to_string(),
            "[dependencies]\nbusbar-ffi = { git = \"x\", features = [\"host\"] }\n".to_string(),
        );
        red(&plugin_host, &register(4, 2, ""), &base(), "E12");

        let mut no_safety = tree();
        no_safety.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            "#![allow(unsafe_code)]\nfn get(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n"
                .to_string(),
        );
        red(&no_safety, &register(4, 2, ""), &base(), "(E6)");

        let mut lowered = tree();
        lowered.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            format!("#![allow(clippy::undocumented_unsafe_blocks)]\n{FFI_RAW}"),
        );
        red(&lowered, &register(4, 2, ""), &base(), "(E10)");
    }

    #[test]
    fn doc_code_in_busbar_ffi_counts_and_prose_does_not() {
        let mut tree = tree();
        tree.files.insert(
            "crates/busbar-ffi/src/raw.rs".to_string(),
            format!("{FFI_RAW}/// ```\n/// unsafe {{ }}\n/// ```\n/// ```text\n/// unsafe\n/// ```\nfn h() {{}}\n"),
        );
        red(
            &tree,
            &register(4, 2, ""),
            &base(),
            "src/raw.rs has 3 unsafe tokens",
        );
    }

    /// One unsafe crate: a loader row (a second place, as before busbar-ffi) is refused, and the per-crate count names
    /// every package other than busbar-ffi that holds an escape token; vendored upstream packages stay outside it.
    #[test]
    fn only_busbar_ffi_holds_unsafe_per_crate() {
        const ROW: &str =
            "loader:\n  path: crates/plugin-loader/src/image.rs\n  tokens: 2\n  reason: dlopen\n";
        let with_row = parse_register("fixture", &register_text(4, 2, ROW)).expect("parses");
        red(
            &tree(),
            &with_row,
            &base(),
            "busbar-ffi is the one unsafe crate",
        );

        let (totals, failures) = per_crate(&tree());
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(totals.get("crates/busbar-ffi"), Some(&4));

        let mut planted = tree();
        planted
            .files
            .insert("crates/x/src/os.rs".to_string(), LOADER.to_string());
        planted
            .files
            .insert("third_party/up/src/lib.rs".to_string(), LOADER.to_string());
        planted.manifests.insert(
            "third_party/up/Cargo.toml".to_string(),
            "[package]\nname = \"up\"\n".to_string(),
        );
        let (totals, failures) = per_crate(&planted);
        assert_eq!(totals.get("crates/x"), Some(&2));
        assert!(
            !totals.contains_key("third_party/up"),
            "vendored upstream stays outside the count"
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("crates/x holds 2 unsafe tokens"),
            "{failures:?}"
        );
    }

    /// The sdk names busbar-ffi beside it and nothing else by path or workspace row.
    #[test]
    fn the_sdk_reaches_only_busbar_ffi() {
        let ok = "[dependencies]\nbusbar-ffi = { path = \"../busbar-ffi\", version = \"=1.6.0-rc.2\" }\nzeroize = \"1.9\"\n";
        let mut good = tree();
        good.manifests.insert(
            "crates/busbar-plugin-sdk/Cargo.toml".to_string(),
            ok.to_string(),
        );
        // The sdk is pinned as busbar-ffi's one dependent here, with the role its manifest gives (no features).
        let pinned = "  dependents:\n    crates/busbar-plugin-sdk/Cargo.toml: no host\n";
        let failures = judge(&good, &register(4, 2, pinned), &base());
        assert!(failures.is_empty(), "{failures:?}");
        for bad in [
            "[dependencies]\nbusbar-ffi = { git = \"x\" }\n",
            "[dependencies]\nbusbar-ffi = { path = \"../busbar-ffi\" }\nbusbar-crypto = { version = \"1\" }\n",
            "[dependencies]\nbusbar-ffi = { path = \"../busbar-ffi\" }\nzstd = { path = \"../zstd\" }\n",
            "[dev-dependencies]\nzstd = { workspace = true }\n",
        ] {
            let mut leak = tree();
            leak.manifests.insert("crates/busbar-plugin-sdk/Cargo.toml".to_string(), bad.to_string());
            red(&leak, &register(4, 2, ""), &base(), "crates/busbar-plugin-sdk/Cargo.toml");
        }
    }
}
