// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3's architecture guards (pm/designs/RC3-DESIGN.md §3.3), run by busbar-ci's `cv3-guards` job as `corev3-arch`,
//! and `corev3-filter`, the root-suite rows `core-default-corev3` runs against the rc3 binary.
//!
//! `corev3-arch` fails on any of:
//! - **budget**: a crate of `LAYERS` with no row in `ci/rc3/budgets.tsv`, a crate over its row, the crates' total over 60,500 (owner ruling C-43,
//!   adjusted 13 Dec 2026), or the rows themselves summing over 60,500. Counted as `core-lines` counts (`count_lines`),
//!   but stricter: `build.rs` counts, so no code hides in a generator;
//! - **abi-untouched**: on pre-cutover rc3 (`dist/corev3/Cargo.toml`), the diff from base touches
//!   none of `ABI_PATHS`; post-cutover on `dev`, `abi-frozen` holds `crates/busbar-plugin-sdk/abi.frozen`
//!   and its guarded paths frozen without an `Owner-Ruling`. The checkout must hold the base commit
//!   (`CI_MERGE_REQUEST_DIFF_BASE_SHA`, else origin/dev's merge base): without it a full clone fails, and a
//!   shallow one says the guard was skipped and passes;
//! - **unsafe / allow**: an rc3 crate root without `#![forbid(unsafe_code)]`, or any `allow` attribute, in a
//!   `cfg_attr` or a macro's body too;
//! - **layering**: an rc3 crate depending on a busbar crate its row in `LAYERS` does not name, however its
//!   manifest spells the dependency;
//! - **host-side contract**: an rc3 crate naming one of `busbar-contract`'s HOST-SIDE modules (core code), or
//!   importing that crate under another name or by a glob, which would hide one;
//! - **plugin rows**: dist/corev3's workspace pins and patches differing from dist/default's.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::str::FromStr;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::UseTree;

use super::core_lines::count_lines;
use super::{sorted_entries, Outcome};

const BUDGETS: &str = "ci/rc3/budgets.tsv";
const SCOREBOARD: &str = "ci/rc3/scoreboard.tsv";
/// The owner's ceiling for the whole core (Owner ruling 13 Dec: C-43 adjusted to 60,500 strictly for verified P0
/// security/defaults/correctness fixes; 1.5.5 migrator cut follows in MR 2).
pub(crate) const CEILING: usize = 60_500;

/// The ABI and everything above it that rc3 links unchanged.
const ABI_PATHS: &[&str] = &[
    "crates/busbar-plugin-sdk/",
    "crates/busbar-ffi/",
    "crates/busbar-crypto/",
    "crates/busbar-crypto-backend/",
    "crates/busbar-artifact-verifier/",
    "crates/busbar-seal/",
    "crates/busbar-contract/src/",
    "crates/busbar-contract/Cargo.toml",
    "unsafe.yaml",
    "pins/",
];

/// Each rc3 crate and the busbar crates it may depend on (RC3-DESIGN §1.1 layering).
const LAYERS: [(&str, &[&str]); 5] = [
    (
        "busbar-host",
        &[
            "busbar-plugin-sdk",
            "busbar-crypto",
            "busbar-artifact-verifier",
        ],
    ),
    ("busbar-config", &["busbar-host", "busbar-plugin-sdk"]),
    (
        "busbar-engine",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-plugin-sdk",
            "busbar-crypto",
            "busbar-contract",
        ],
    ),
    (
        "busbar-admin",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-engine",
            "busbar-plugin-sdk",
            "busbar-crypto",
        ],
    ),
    (
        "busbar",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-engine",
            "busbar-admin",
            "busbar-crypto",
            "busbar-artifact-verifier",
        ],
    ),
];

/// busbar-contract's HOST-SIDE modules (its lib.rs header): core code, so rc3 may not use them.
const CONTRACT_HOST_SIDE: [&str; 6] = [
    "auth",
    "auth_calls",
    "conn",
    "host_records",
    "observation",
    "services",
];

/// `<crate>\t<lines>` rows; `#` and blank lines are comments.
pub(crate) fn parse_budgets(text: &str) -> Result<Vec<(String, usize)>, String> {
    let mut rows = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let (name, lines) = line
            .split_once('\t')
            .ok_or_else(|| format!("{BUDGETS}: row `{line}` is not `<crate>\\t<lines>`"))?;
        let lines = lines
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("{BUDGETS}: row `{line}`: {e}"))?;
        rows.push((name.to_owned(), lines));
    }
    Ok(rows)
}

/// Every counted `.rs` file of a crate directory: `src/` and `build.rs`, never tests, benches or examples.
fn crate_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if !matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                crate_files(&path, out)?;
            }
        } else if name.ends_with(".rs")
            && name != "tests.rs"
            && !name.ends_with("_tests.rs")
            && !name.ends_with("_test.rs")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// A crate's counted lines (rc3's rule: `core-lines` plus `build.rs`).
pub(crate) fn crate_lines(dir: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    crate_files(dir, &mut files)?;
    let mut total = 0;
    for file in files {
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        total += count_lines(&text);
    }
    Ok(total)
}

fn budget(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let text =
        std::fs::read_to_string(root.join(BUDGETS)).map_err(|e| format!("{BUDGETS}: {e}"))?;
    let rows = parse_budgets(&text)?;
    let ceilings: usize = rows.iter().map(|(_, n)| n).sum();
    if ceilings > CEILING {
        findings.push(format!(
            "corev3-arch: {BUDGETS} rows sum to {ceilings}, over the {CEILING} ceiling: only the owner raises it"
        ));
    }
    let mut total = 0;
    for (name, ceiling) in &rows {
        let dir = root.join("crates").join(name);
        if !dir.is_dir() {
            findings.push(format!(
                "corev3-arch: `{name}` has a budget row but no crate"
            ));
            continue;
        }
        let lines = crate_lines(&dir)?;
        total += lines;
        println!("corev3-arch: {name} {lines}/{ceiling}");
        if lines > *ceiling {
            findings.push(format!(
                "corev3-arch: `{name}` is {lines} lines, over its budget of {ceiling} (+{})",
                lines - ceiling
            ));
        }
    }
    for (name, _) in LAYERS {
        if root.join("crates").join(name).is_dir() && !rows.iter().any(|(row, _)| row == name) {
            findings.push(format!(
                "corev3-arch: `{name}` has no budget row in {BUDGETS}"
            ));
        }
    }
    println!("corev3-arch: total {total}/{CEILING}");
    if total > CEILING {
        findings.push(format!(
            "corev3-arch: the rc3 core is {total} lines, over the {CEILING} ceiling"
        ));
    }
    Ok(())
}

/// The diff base: the merge request's (CI), else the merge base with origin/dev.
fn diff_base(root: &Path) -> Result<String, String> {
    if let Ok(base) = std::env::var("CI_MERGE_REQUEST_DIFF_BASE_SHA") {
        if !base.is_empty() {
            return Ok(base);
        }
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["merge-base", "HEAD", "origin/dev"])
        .output()
        .map_err(|e| format!("git merge-base: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned());
    }
    Err("abi-untouched: no diff base (CI_MERGE_REQUEST_DIFF_BASE_SHA unset, no origin/dev)".into())
}

fn has_commit(root: &Path, rev: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "-e", &format!("{rev}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Whether `root` is in a shallow clone; a git that cannot answer is not one, so the guard fails closed.
fn is_shallow(root: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

/// The first of `revs` this checkout does not hold, as the error that stops the guard.
fn revs_held(root: &Path, revs: &[&str]) -> Result<(), String> {
    match revs.iter().find(|rev| !has_commit(root, rev)) {
        Some(rev) => Err(format!(
            "abi-untouched: {rev} is not in this checkout; fetch it"
        )),
        None => Ok(()),
    }
}

fn abi_untouched(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    // A merged-result pipeline's HEAD also carries the target's newer commits: diff the MR head, not HEAD.
    let head = std::env::var("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".into());
    let held = diff_base(root).and_then(|base| {
        revs_held(root, &[&base, &head])?;
        Ok(base)
    });
    let base = match held {
        Ok(base) => base,
        // A shallow clone does not hold the history to diff; a full one that lacks a commit fails.
        Err(why) if is_shallow(root) => {
            println!("corev3-arch: abi-untouched skipped in a shallow clone: {why}");
            return Ok(());
        }
        Err(why) => return Err(why),
    };
    if !root.join("dist/corev3/Cargo.toml").exists() {
        findings.extend(super::abi_frozen::abi_frozen(root, &[base, head])?);
        return Ok(());
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", &base, &head, "--"])
        .output()
        .map_err(|e| format!("git diff: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff {base}..{head}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    for path in String::from_utf8_lossy(&out.stdout).lines() {
        if ABI_PATHS.iter().any(|&p| path.starts_with(p)) {
            findings.push(format!(
                "corev3-arch: `{path}` changed: rc3 links the ABI and everything above it byte-identical"
            ));
        }
    }
    Ok(())
}

/// The `busbar-*` packages a manifest depends on, in any dependency table (`[target.*]` ones included) and any
/// TOML spelling. A renamed row is the package it names, stated here or in `workspace`, the root manifest whose
/// `[workspace.dependencies]` a `workspace = true` row inherits.
fn busbar_deps(manifest: &str, workspace: &str) -> Result<BTreeSet<String>, String> {
    use toml_edit::{ImDocument, Item};
    let doc = ImDocument::parse(manifest).map_err(|error| error.to_string())?;
    let workspace =
        ImDocument::parse(workspace).map_err(|error| format!("the root Cargo.toml: {error}"))?;
    let shared = workspace
        .get("workspace")
        .and_then(|table| table.get("dependencies"));
    let mut groups = vec![doc.as_item()];
    if let Some(targets) = doc.get("target").and_then(Item::as_table_like) {
        groups.extend(targets.iter().map(|(_, target)| target));
    }
    let mut deps = BTreeSet::new();
    for group in groups {
        for kind in [
            "dependencies",
            "dev-dependencies",
            "dev_dependencies",
            "build-dependencies",
            "build_dependencies",
        ] {
            let Some(table) = group.get(kind).and_then(Item::as_table_like) else {
                continue;
            };
            for (name, spec) in table.iter() {
                let inherited = spec
                    .get("workspace")
                    .and_then(|_| shared.and_then(|rows| rows.get(name)));
                let package = inherited.unwrap_or(spec).get("package");
                let package = package.and_then(Item::as_str).unwrap_or(name);
                if package.starts_with("busbar-") {
                    deps.insert(package.to_owned());
                }
            }
        }
    }
    Ok(deps)
}

/// The lines of the `allow` attributes in `tokens`, those a `cfg_attr` applies and those in a macro's body
/// included.
fn allow_lines(tokens: TokenStream, out: &mut Vec<usize>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let punct = |at: Option<usize>, c: char| {
        at.and_then(|at| trees.get(at))
            .is_some_and(|tree| matches!(tree, TokenTree::Punct(p) if p.as_char() == c))
    };
    for (at, tree) in trees.iter().enumerate() {
        let TokenTree::Group(group) = tree else {
            continue;
        };
        let (before, second) = (at.checked_sub(1), at.checked_sub(2));
        let attribute = group.delimiter() == Delimiter::Bracket
            && (punct(before, '#') || (punct(before, '!') && punct(second, '#')));
        match group.stream().into_iter().next() {
            Some(TokenTree::Ident(name)) if attribute && name == "allow" => {
                out.push(name.span().start().line);
            }
            Some(TokenTree::Ident(name)) if attribute && name == "cfg_attr" => {
                applied_allows(group.stream(), out);
            }
            _ => allow_lines(group.stream(), out),
        }
    }
}

/// The lines of every `allow(..)` among the attributes a `cfg_attr` applies.
fn applied_allows(tokens: TokenStream, out: &mut Vec<usize>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match (tree, trees.get(at + 1)) {
            (TokenTree::Ident(name), Some(TokenTree::Group(_))) if name == "allow" => {
                out.push(name.span().start().line);
            }
            (TokenTree::Group(group), _) => applied_allows(group.stream(), out),
            _ => {}
        }
    }
}

/// busbar-contract as code names it.
const CONTRACT: &str = "busbar_contract";

/// The places a file names a HOST-SIDE module of busbar-contract, or imports that crate so that later uses of
/// one cannot be told: `(line, what)`.
#[derive(Default)]
struct ContractUses(BTreeSet<(usize, String)>);

impl ContractUses {
    fn module(&mut self, name: &syn::Ident) {
        if CONTRACT_HOST_SIDE.iter().any(|module| name == module) {
            self.0
                .insert((name.span().start().line, host_side(&name.to_string())));
        }
    }

    fn hidden(&mut self, line: usize) {
        self.0.insert((
            line,
            "busbar-contract is imported under another name or by a glob, which hides a HOST-SIDE module; name its items by path"
                .to_owned(),
        ));
    }

    /// `inside`: `tree` is what follows `busbar_contract::`.
    fn import(&mut self, tree: &UseTree, inside: bool) {
        match tree {
            UseTree::Path(path) if inside => self.module(&path.ident),
            UseTree::Path(path) if path.ident == CONTRACT => self.import(&path.tree, true),
            UseTree::Group(group) => {
                for item in &group.items {
                    self.import(item, inside);
                }
            }
            UseTree::Name(name) if inside => self.module(&name.ident),
            UseTree::Rename(rename) if rename.ident == if inside { "self" } else { CONTRACT } => {
                self.hidden(rename.ident.span().start().line);
            }
            UseTree::Rename(rename) if inside => self.module(&rename.ident),
            UseTree::Glob(glob) if inside => self.hidden(glob.star_token.span.start().line),
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for ContractUses {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.import(&item.tree, false);
        visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        if item.ident == CONTRACT && item.rename.is_some() {
            self.hidden(item.ident.span().start().line);
        }
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let mut names = path.segments.iter().map(|segment| &segment.ident);
        if let (Some(first), Some(second)) = (names.next(), names.next()) {
            if first == CONTRACT {
                self.module(second);
            }
        }
        visit::visit_path(self, path);
    }
}

fn host_side(module: &str) -> String {
    format!("busbar-contract's HOST-SIDE `{module}` is core code, not reused ABI")
}

/// The source rules over one file of an rc3 crate (`rel` from the repository root): no `allow` attribute, no
/// host-side contract module.
fn source_findings(rel: &str, text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut uses = ContractUses::default();
    match (TokenStream::from_str(text), syn::parse_file(text)) {
        (Ok(tokens), Ok(file)) => {
            allow_lines(tokens, &mut lines);
            uses.visit_file(&file);
        }
        (Err(error), _) => return vec![format!("corev3-arch: {rel}: {error}")],
        (_, Err(error)) => return vec![format!("corev3-arch: {rel}: syn: {error}")],
    }
    // A macro's body is no path to syn: there the text is read.
    for (n, line) in text.lines().enumerate() {
        for module in CONTRACT_HOST_SIDE {
            if line.contains(&format!("{CONTRACT}::{module}::"))
                || line.contains(&format!("{CONTRACT}::{module};"))
            {
                uses.0.insert((n + 1, host_side(module)));
            }
        }
    }
    let allows = lines
        .into_iter()
        .map(|line| (line, "no #[allow] in the rc3 core".to_owned()));
    let mut found: Vec<(usize, String)> = allows.chain(uses.0).collect();
    found.sort();
    found
        .into_iter()
        .map(|(line, what)| format!("corev3-arch: {rel}:{line}: {what}"))
        .collect()
}

fn sources(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let root_manifest = root.join("Cargo.toml");
    let workspace = if root_manifest.is_file() {
        std::fs::read_to_string(&root_manifest).map_err(|e| format!("Cargo.toml: {e}"))?
    } else {
        String::new()
    };
    for (name, allowed) in LAYERS {
        let dir = root.join("crates").join(name);
        if !dir.is_dir() {
            continue;
        }
        let manifest =
            std::fs::read_to_string(dir.join("Cargo.toml")).map_err(|e| format!("{name}: {e}"))?;
        let deps = busbar_deps(&manifest, &workspace)
            .map_err(|error| format!("crates/{name}/Cargo.toml: {error}"))?;
        for dep in deps {
            if !allowed.contains(&dep.as_str()) {
                findings.push(format!(
                    "corev3-arch: `{name}` may not depend on `{dep}` (RC3-DESIGN §1.1 layering)"
                ));
            }
        }
        let lib =
            std::fs::read_to_string(dir.join("src/lib.rs")).map_err(|e| format!("{name}: {e}"))?;
        if !lib.contains("#![forbid(unsafe_code)]") {
            findings.push(format!(
                "corev3-arch: `{name}` src/lib.rs lacks #![forbid(unsafe_code)]"
            ));
        }
        let mut files = Vec::new();
        crate_files(&dir, &mut files)?;
        let tests = dir.join("tests");
        if tests.is_dir() {
            crate_files_all(&tests, &mut files)?;
        }
        for file in files {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            findings.extend(source_findings(&rel, &text));
        }
    }
    Ok(())
}

/// Every `.rs` file under `dir`, tests included (for the source scans, not the count).
fn crate_files_all(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            crate_files_all(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The workspace pins and patches of a dist manifest: from `[workspace.dependencies]` up to its first profile.
fn plugin_rows(manifest: &str) -> Option<&str> {
    let start = manifest.find("\n[workspace.dependencies]")?;
    let end = manifest[start..]
        .find("\n[profile.")
        .map_or(manifest.len(), |e| start + e);
    Some(&manifest[start..end])
}

fn same_plugins(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let read = |p: &str| std::fs::read_to_string(root.join(p)).map_err(|e| format!("{p}: {e}"));
    let default = read("dist/default/Cargo.toml")?;
    let rc3_path = root.join("dist/corev3/Cargo.toml");
    if rc3_path.exists() {
        let rc3 = read("dist/corev3/Cargo.toml")?;
        if plugin_rows(&default).is_none() || plugin_rows(&default) != plugin_rows(&rc3) {
            findings.push(
                "corev3-arch: dist/corev3's [workspace.dependencies] and [patch] rows differ from dist/default's: rc3 links the same plugins".into(),
            );
        }
    } else if plugin_rows(&default).is_none() || !default.contains("[package.metadata.busbar.rc3]")
    {
        findings.push(
            "corev3-arch: dist/default/Cargo.toml must declare [package.metadata.busbar.rc3] and [workspace.dependencies]".into(),
        );
    }
    Ok(())
}

fn raw_alloc(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    if !root.join("crates/busbar/src/main.rs").is_file()
        && !root.join("dist/default/src/main.rs").is_file()
    {
        return Ok(());
    }
    findings.extend(super::raw_alloc::raw_global_alloc(root)?);
    Ok(())
}

fn release_opt_level(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    if !root.join("Cargo.toml").is_file() || !root.join("dist/default/Cargo.toml").is_file() {
        return Ok(());
    }
    findings.extend(super::release_opt_level::release_opt_level(root)?);
    Ok(())
}

/// Every guard runs; one that cannot run is a finding too, so no guard hides another's findings.
pub(crate) fn corev3_arch(root: &Path) -> Outcome {
    type Guard = fn(&Path, &mut Vec<String>) -> Result<(), String>;
    let mut findings = Vec::new();
    let guards: [Guard; 6] = [
        budget,
        sources,
        same_plugins,
        abi_untouched,
        raw_alloc,
        release_opt_level,
    ];
    for guard in guards {
        if let Err(error) = guard(root, &mut findings) {
            findings.push(format!("corev3-arch: {error}"));
        }
    }
    Ok(findings)
}

/// `corev3-filter [branch]`: prints the nextest filterset of the root-suite rows rc3 must pass so far: one term
/// per `<binary id>\t<test>\t<milestone>` row of `ci/rc3/scoreboard.tsv`, in file order (a test of `*` is the
/// whole binary). The branch is accepted and unused.
pub(crate) fn corev3_filter(root: &Path) -> Result<String, String> {
    let text =
        std::fs::read_to_string(root.join(SCOREBOARD)).map_err(|e| format!("{SCOREBOARD}: {e}"))?;
    let mut terms = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let mut cols = line.split('\t');
        let (Some(binary), Some(test)) = (cols.next(), cols.next()) else {
            return Err(format!(
                "{SCOREBOARD}: row `{line}` is not `<binary id>\\t<test>\\t<milestone>`"
            ));
        };
        // `*`: every test of the binaries the id (a nextest glob) matches: the full-suite measure.
        if test == "*" {
            terms.push(format!("(binary_id({binary}))"));
        } else {
            terms.push(format!("(binary_id({binary}) & (test(={test})))"));
        }
    }
    if terms.is_empty() {
        return Err(format!("{SCOREBOARD}: no rows"));
    }
    Ok(terms.join(" | "))
}
