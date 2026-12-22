// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The core/plugin boundary rules (ARCH-PLAN §4, BOUNDARY-AUDIT "Source rules"; owner, 19 Nov: "core knows
//! nothing about specific plugins, only kinds" and "plugins know only how to talk to core").
//!
//! Over core's tree (`core-boundary`), every Rust file of the repository but `dist/` (composition) and test code
//! (S1; MGR-C1: no list of scanned paths, so a file no task owns is scanned too). Core speaks the seven kinds,
//! the ONE-PATH steps and its generic services, nothing specific (owner rule, ONE-PATH.md):
//! - S1: the §15.8 identity rule (`core_scan.rs`) over that whole scope, not the old crate list;
//! - S2 concept-words: no plugin concept word in an identifier, a string literal or a comment. The words are
//!   generated, never kept here: each `plugins.yaml` entry's `vocabulary:` (the plugin's root term, resource
//!   kinds, units and protocol words) plus its distinctive names (repo, manifest name, former names);
//! - S3 no-plane-string-branch: no literal equal to a plugin word in `==`/`!=`, `eq`, a pattern (`match` arm,
//!   `if let`, at any depth), `matches!`, a `const`/`static` array, `serde(rename|alias)`, or a segment of a
//!   route path;
//!   inside an issuer entry's `issuer_crate:` that entry's vocabulary is core's literal, as S2 allows it there;
//!   an array of two or more literals, each a top-level directory of the repository scanned, is paths;
//! - S4 auth-reads-no-plane-block: core's authn, ingress and validation code reads no key out of a plane's
//!   block (it absorbs busbar-contract's `plane_agnostic_auth`, whose plane words S2 now covers everywhere);
//! - S5 abi-kind-neutral: the plane kind's ABI items carry no authn word outside the `retired {}` list
//!   and the registry's `core_kind_items:` (the exact identifiers that name kinds core owns, G06b);
//! - S6 one-authn-impl: a chain runner (`run_chain*`) is called only from `busbar-kernel/src/auth/native_*`.
//! - S11 one-arrival: outside the loader's image-arrival code (admission and image identity, archive fetch,
//!   unpacking, signature check), no branch (`if`/`while` conditions incl. `let` patterns, `match` scrutinee,
//!   arms and guards, `matches!`) reads whether a plugin was linked or dropped in
//!   (owner, ONE-PATH.md: "core <> 7 kinds <> drop in or compiled in (same thing)"). Not such a read: a match
//!   arm that only binds a name, a hash-chain compound (`CHAIN_COMPOUNDS`), and the linked image set handed to
//!   a call whose result is matched (`LINKED_SET`);
//! - S12 issuer-plane-blind: core's issuer crate (a `plugins.yaml` entry's `issuer_crate:`, tests included)
//!   names no plane word; S2 allows that entry's vocabulary inside that crate only. R22 keeps the kernel's
//!   top-level issuer block, so S12 does not ask the kernel to drop that identifier.
//! - S13 protocol-word-opaque (`protocol_opaque.rs`): no string literal is compared to a provider protocol word
//!   (D_PROVIDER_PROTOCOL), whatever the literal says; core matches the word only against words plugins state.
//!
//! Over a plugin repository (`plugin-boundary <repo-dir>`, run from the plugin's CI):
//! - S7 planes-no-auth: a plane names no authn item or word outside a third-party payload module;
//! - S8 auth-no-planes: an auth plugin names no plane and no route;
//! - S9 plugin-deps: `Cargo.lock` holds no other plugin's repository, no `busbar-ports`, one engine rev, and
//!   no auth repo carries a `-<alias>-as` crate of an issuer entry or states `D_SERVE_PUBLIC` with one of
//!   its `issuer_paths:`, the repo's own crates depend on no engine crate but `busbar-plugin-sdk`, and the engine
//!   reaches the lock only as `busbar-plugin-sdk` from the forge at `?tag=sdk-v<its version>#<full commit>` and
//!   busbar-ffi beneath it from that very source (SDK-CRATE-DESIGN §3, §10; the `MIRROR`, in any case, never is);
//! - S10 fs-by-capability: file access only in a repo whose manifest declares the filesystem need
//!   (`[package.metadata.busbar] needs = ["filesystem"]`), never by repo name (CC-64).
//!
//! S7-S10 read every source the repository ships (`plugin_rules::shipped_sources`); a crate root or a module
//! compiled from a file outside those is itself a finding.
//!
//! Code inside a macro's body is read by S1, S3, S4, S6 and S11 as any other.
//!
//! Test code is never scanned: `tests/` trees, test files by name, `#[cfg(test)]` items and modules,
//! `#[test]` fns. There is no allowlist: a finding is fixed in the code. One table is not read by S3: the
//! const arrays of the migrator's `UPGRADE`, which name the exporters 1.5.5 had built in; its comparisons,
//! patterns and route paths are read. One file is not read by S2, by
//! a tested rule: the frozen-text home `FROZEN_TEXT_HOME` (frozen 1.5.5 customer text only, its shape
//! checked instead). S2 also leaves, each by a tested rule on registry data (`plugins.yaml`): the 1.5.5
//! customer-contract metric label keys `contract_metric_labels:` (that key literal of that metric only, G09c).
//! S2 does not read the config migrator's crate `MIGRATOR_HOME` (its input is 1.5.5 config, G08; KEEP),
//! a retired `diagnostics!` row, or a `RETIRED_VALUES` table declaration (D9: a retired item keeps its name, G13),
//! nor the segments of a `use` path into a third-party crate of the file's own `Cargo.toml` (that crate's API,
//! which core cannot rename; an `as` alias is core's name and is read, G15), nor the first segment of a
//! repo-path string literal (`"<root>/..."`, `<root>` a top-level directory of the repository: a path, as S3
//! reads a table of roots; designer 2A-move 07:05; the rest of the literal is read), nor, in G15's form (ruling
//! 1B 07:06 Q2 (ii)), the host of a `scheme://` URL literal or a literal argument of a process command
//! (`Command::new(..)` and the `.arg`/`.args` of a chain rooted at one): third-party names core cannot rename.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::ParseStream;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprLit, Item, Lit, Pat, Token};

use super::core_scan::{identity_hits, str_value, test_file, visit_macro_code};
use super::fleet::parse_registry;
use super::plugin_rules::{fs_lines, is_plugin_crate, shipped_sources, KINDS};
use super::{
    is_test, item_attrs, path_attr, rel, rust_files, scan_source, sorted_entries, Outcome,
};

/// Core words a plugin may never claim: `provider(s)`, the generic connection library (D2). A word a plane
/// claims is never one of them, even where core reserves it as a block key (E18-C1, M14).
pub(crate) const CORE_WORDS: [&str; 2] = ["provider", "providers"];

/// S4's subject: core's authn, ingress and validation code. `(path, stem)`: a directory or file, or (stem)
/// every file whose path starts with it.
const S4_SCOPE: [(&str, bool); 6] = [
    ("crates/busbar-kernel/src/auth", false),
    ("crates/busbar-kernel/src/inbound", false),
    ("crates/busbar-kernel/src/config_validate", false),
    ("crates/busbar/src/root/min3_auth", true),
    ("crates/busbar/src/root/listener_native", true),
    ("crates/busbar/src/root/min3_listener_plan.rs", false),
];
/// Receivers that hold a plane's block in core (S4): a keyed read through one is a read of plane config.
const BLOCK_RECEIVERS: [&str; 6] = ["block", "section", "sections", "plane", "term", "bag"];
/// Keyed reads (S4).
const KEYED_READS: [&str; 8] = [
    "get",
    "get_mut",
    "contains_key",
    "remove",
    "shift_remove",
    "get_key",
    "get_str",
    "pointer",
];
/// S5: where the plugin interface declares its kinds.
const KINDS_DIR: &str = "crates/busbar-plugin-sdk/src/kinds";
/// S5's subject: the plane kind's ABI items.
const PLANE_ABI: [&str; 2] = [
    "crates/busbar-plugin-sdk/src/kinds/plane",
    "crates/busbar-contract/src/plane/codes",
];
/// Authn words (core's own vocabulary): S5 refuses them in the plane kind's ABI.
const AUTHN_WORDS: [&str; 7] = [
    "auth",
    "cred",
    "challenge",
    "ticket",
    "mint",
    "audience",
    "resource_metadata",
];
/// S6: the only home of a chain runner's callers.
const CHAIN_HOME: &str = "crates/busbar-kernel/src/auth/native_";
/// S2 frozen-text home (designer 1, BOUNDARY-DESIGN-GROUPS G10): the one core file S2 does not read for
/// concept words, the kernel's frozen 1.5.5 customer text the shadow-oracle golden pins byte for byte.
/// Exactly this path; it holds only `const NAME: &str = "text";` items (anything else is a finding there),
/// and every other rule still reads it.
pub(crate) const FROZEN_TEXT_HOME: &str = "crates/busbar-engine/src/frozen_customer_text.rs";
/// S2 migrator scope (boundary plan G08 / PT1 F3, recommended YES by the security doctor; KEEP): the migrator's
/// INPUT is 1.5.5 config, so its 1.5.5 key names (a plane's own blocks) are the words it must read and report.
/// S2 does not read the files under exactly this crate path; every other rule still reads them (S3 all but one
/// table, [`UPGRADE`]), and the same word in any other crate (the binary's `root/migrate.rs` included) is still
/// a finding.
pub(crate) const MIGRATOR_HOME: &str = "tools/busbar-migrate/";
/// S3: the migrator's file whose const table names the exporters 1.5.5 had built in, each with the plugin that
/// replaces it. S3 leaves its const arrays; it reads everything else in the file.
const UPGRADE: &str = "tools/busbar-migrate/src/upgrade.rs";
/// S3's name for a literal of a `const`/`static` array.
const CONST_ARRAY: &str = "a const array";
/// S7: authn words a plane never states (core authenticates, then calls the plane), beside each issuer entry's
/// `resource_paths:`. The plane's former route credential items are retired: the loader refuses them
/// (`describe.retired`), so S7 names none.
const PLANE_AUTH_WORDS: [&str; 7] = [
    "bearer",
    "www-authenticate",
    "resource_metadata",
    "authorization_servers",
    "canonical_uri",
    "issuer",
    "audience",
];
/// S7: a third-party protocol payload module (a path component or file stem) may carry those words.
const PAYLOAD_MODULES: [&str; 2] = ["payload", "payloads"];
/// S8: what an auth plugin never names beside the planes themselves.
const AUTH_NEVER: [&str; 4] = ["plane", "planes", "route", "routes"];
/// S9: the only engine crate a plugin's own crates depend on (SDK-CRATE-DESIGN §2).
const PLUGIN_ENGINE_DEPS: [&str; 1] = [super::plugin_rules::SDK];
/// S9: the engine crate beneath the sdk (the one-unsafe-crate ruling): in the lock, never a direct dependency.
const FFI: &str = "busbar-ffi";
/// S9: GetBusbar's mirror, which is never a source of an engine crate (any scheme, any case).
const MIRROR: &str = "https://github.com/GetBusbar/";
/// S9: an engine crate no plugin graph may hold at all.
const NEVER_IN_PLUGIN: [&str; 1] = ["busbar-ports"];
/// S9: the engine's own crates, retired names included. None is ever a plugin repository's own: a lock row of one
/// without a source is a vendored or path copy.
const ENGINE_CRATES: [&str; 22] = [
    super::plugin_rules::SDK,
    FFI,
    "busbar",
    "busbar-admin",
    "busbar-artifact-verifier",
    "busbar-config",
    "busbar-contract",
    "busbar-core-connector",
    "busbar-crypto",
    "busbar-crypto-backend",
    "busbar-engine",
    "busbar-host",
    "busbar-kernel",
    "busbar-kernel-breaker",
    "busbar-plugin-abi",
    "busbar-plugin-bench",
    "busbar-plugin-conformance",
    "busbar-plugin-loader",
    "busbar-plugin-test",
    "busbar-ports",
    "busbar-seal",
    "plugin-loader",
];
/// S10: the manifest need that grants file access.
const FS_NEED: &str = "filesystem";
/// S9: the suffix of an authorization-server crate (`-<alias>-as`), which no auth repo carries for a
/// protocol core serves itself.
const SERVER_CRATE_SUFFIX: &str = "-as";
const SERVE_PUBLIC: &str = "D_SERVE_PUBLIC";

// ---- the generated vocabulary ---------------------------------------------------------------------------------

/// The words the rules refuse, generated from `plugins.yaml` (and the enterprise stamps).
#[derive(Debug, Default)]
pub(crate) struct Vocab {
    /// S2: each concept word, keyed by its normalized form (lower-case letters and digits only).
    pub concept: BTreeMap<String, String>,
    /// S12: the claimed words S2 leaves to core's kinds (the registry's `core_kind_words:`, PM ruling ZERO-WAVE
    /// R1: words two of core's own kinds define in their interface), keyed as [`Vocab::concept`] is. S3 keeps
    /// them in [`Vocab::branch`]: a literal equal to one is still the claiming plane's key. Every other word of
    /// the claiming entry stays refused everywhere.
    pub kind_claimed: BTreeMap<String, String>,
    /// S5: the plane kind's ABI identifiers that name kinds core owns (the registry's `core_kind_items:`,
    /// designer 1 BOUNDARY-DESIGN-GROUPS G06b), exactly as written: an identifier equal to one is core's
    /// vocabulary; any other authn word in the plane kind's ABI is still refused.
    pub kind_items: BTreeSet<String>,
    /// S2: the 1.5.5 customer-contract metric label keys (the registry's `contract_metric_labels:`, designer 1
    /// BOUNDARY-DESIGN-GROUPS G09c) as `(metric, label key)`: that key literal of that metric's macro is not
    /// read; the same word anywhere else, another metric's key included, is still refused.
    pub contract_labels: BTreeSet<(String, String)>,
    /// S3: literal values (lower-case) that name a plugin or one of its words.
    pub branch: BTreeSet<String>,
    /// S8: the planes' names (their aliases), normalized.
    pub planes: BTreeMap<String, String>,
    /// S1: the §15.8 identity words.
    pub identity: BTreeSet<String>,
    /// S2: core's compound words (`core_compounds:`), normalized: a concept word inside one is core's.
    pub compounds: Vec<String>,
    /// S2, S7, S9, S12: the protocols core serves itself (each entry naming an `issuer_crate:`).
    pub issuers: Vec<Issuer>,
    /// S13: the names that hold a provider protocol word or a list of them (core's and the entries' stated ones).
    pub protocol_names: super::protocol_opaque::ProtocolNames,
}

/// One protocol core serves itself, as its `plugins.yaml` entry states it.
#[derive(Debug, Default)]
pub(crate) struct Issuer {
    /// Core's crate that serves it, as a path prefix from the repository root (`crates/<crate>/`).
    pub dir: String,
    /// The entry's vocabulary, normalized: core's own words inside [`Issuer::dir`] only (S2).
    pub words: Vec<String>,
    /// The same vocabulary as S3 holds it (lower-case, as [`Vocab::branch`] stores it): core's own literals
    /// inside [`Issuer::dir`] only (S3).
    pub branch: Vec<String>,
    /// The authorization-server crate suffix no auth repo carries (`-<alias>-as`, S9).
    pub server_crate: String,
    /// The well-known authorization-server paths core serves (S9).
    pub server_paths: Vec<String>,
    /// The well-known protected-resource paths a plane never states (S7).
    pub resource_paths: Vec<String>,
}

/// Lower-case letters and digits only: `price_table`, `PriceTable` and `price-table` are one word.
pub(crate) fn normalize(word: &str) -> String {
    word.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

impl Vocab {
    pub(crate) fn new(plugins_yaml: &str, extra: &str) -> Self {
        let registry = parse_registry(plugins_yaml);
        let core: BTreeSet<String> = CORE_WORDS.iter().map(|w| normalize(w)).collect();
        let kind: BTreeSet<String> = registry
            .core_kind_words
            .iter()
            .map(|w| normalize(w))
            .collect();
        let mut vocab = Vocab {
            identity: super::fleet::plugin_words(plugins_yaml, extra),
            protocol_names: super::protocol_opaque::ProtocolNames::new(&registry),
            compounds: registry
                .core_compounds
                .iter()
                .map(|c| normalize(c))
                .collect(),
            kind_items: registry.core_kind_items.iter().cloned().collect(),
            contract_labels: registry
                .contract_metric_labels
                .iter()
                .filter_map(|entry| entry.split_once(':'))
                .map(|(metric, label)| (metric.trim().to_string(), label.trim().to_string()))
                .collect(),
            ..Vocab::default()
        };
        for entry in &registry.entries {
            if let Some(issuer_crate) = &entry.issuer_crate {
                vocab.issuers.push(Issuer {
                    dir: format!("crates/{issuer_crate}/"),
                    words: entry.vocabulary.iter().map(|w| normalize(w)).collect(),
                    branch: entry
                        .vocabulary
                        .iter()
                        .filter(|w| !core.contains(&normalize(w)))
                        .map(|w| w.to_ascii_lowercase())
                        .collect(),
                    server_crate: format!(
                        "-{}{SERVER_CRATE_SUFFIX}",
                        entry.alias.as_deref().unwrap_or(&entry.repo)
                    ),
                    server_paths: entry.issuer_paths.clone(),
                    resource_paths: entry.resource_paths.clone(),
                });
            }
            let plane = entry.kind.as_deref() == Some("plane");
            let mut names: Vec<&String> = vec![&entry.repo];
            names.extend(entry.manifest_name.iter());
            names.extend(entry.former_names.iter());
            names.extend(entry.retired.iter().filter(|w| w.contains('-')));
            for name in names {
                vocab.branch.insert(name.to_ascii_lowercase());
                vocab.concept.insert(normalize(name), name.clone());
            }
            for word in &entry.vocabulary {
                if core.contains(&normalize(word)) {
                    continue;
                }
                vocab.branch.insert(word.to_ascii_lowercase());
                if kind.contains(&normalize(word)) {
                    vocab.kind_claimed.insert(normalize(word), word.clone());
                } else {
                    vocab.concept.insert(normalize(word), word.clone());
                }
            }
            if plane {
                if let Some(alias) = &entry.alias {
                    vocab.planes.insert(normalize(alias), alias.clone());
                }
            }
        }
        for line in extra.lines().map(str::trim) {
            if !line.is_empty() && !line.starts_with('#') {
                vocab.branch.insert(line.to_ascii_lowercase());
                vocab.concept.insert(normalize(line), line.to_string());
            }
        }
        vocab.concept.retain(|key, _| !key.is_empty());
        vocab.planes.retain(|key, _| !key.is_empty());
        vocab
    }
}

/// The words of `text`, lower-cased: split at anything that is not a letter or digit and at camel-case
/// boundaries (`PriceTable` is `price table`, `HTTPServer` is `http server`, `V2Route` is `v2 route`; `s3`
/// stays one word).
pub(crate) fn words_of(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut word = String::new();
    for (at, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            continue;
        }
        if c.is_ascii_uppercase() && !word.is_empty() {
            let prev = chars[at - 1];
            let next_lower = chars.get(at + 1).is_some_and(char::is_ascii_lowercase);
            if prev.is_ascii_lowercase() || next_lower {
                out.push(std::mem::take(&mut word));
            }
        }
        word.push(c.to_ascii_lowercase());
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// Each listed word found in `words` as a run of whole words whose letters joined are the word
/// (`price` `table` is `price_table`), outside the `compounds` (normalized: core's own compound words).
/// Values are the words as declared, in order of first appearance.
pub(crate) fn listed_in(
    words: &[String],
    list: &BTreeMap<String, String>,
    compounds: &[String],
) -> Vec<String> {
    let longest = list.keys().map(String::len).max().unwrap_or(0);
    let mut masked = vec![false; words.len()];
    for compound in compounds {
        for (start, end) in runs(words, |joined| joined == compound.as_str(), compound.len()) {
            masked[start..end].fill(true);
        }
    }
    let mut found = Vec::new();
    for (start, end) in runs(words, |joined| list.contains_key(joined), longest) {
        if masked[start..end].iter().any(|m| *m) {
            continue;
        }
        let key: String = words[start..end].concat();
        if let Some(word) = list.get(&key) {
            if !found.contains(word) {
                found.push(word.clone());
            }
        }
    }
    found
}

/// Every `[start, end)` run of words whose concatenation `hit` accepts, the joined length capped.
fn runs(words: &[String], hit: impl Fn(&str) -> bool, cap: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for start in 0..words.len() {
        let mut joined = String::new();
        for (end, word) in words.iter().enumerate().skip(start) {
            joined.push_str(word);
            if joined.len() > cap {
                break;
            }
            if hit(&joined) {
                out.push((start, end + 1));
            }
        }
    }
    out
}

// ---- test regions ---------------------------------------------------------------------------------------------

/// The line ranges of a file's test items (`#[cfg(test)]`, `#[test]`), inline modules entered.
fn test_ranges(items: &[Item], out: &mut Vec<(usize, usize)>) {
    for item in items {
        if is_test(item_attrs(item)) {
            out.push(span_lines(item));
            continue;
        }
        match item {
            Item::Mod(module) => {
                if let Some((_, inner)) = &module.content {
                    test_ranges(inner, out);
                }
            }
            Item::Impl(block) => {
                for inner in &block.items {
                    if let syn::ImplItem::Fn(f) = inner {
                        if is_test(&f.attrs) {
                            out.push(span_lines(f));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// The lines of every RETIRED entry of a `diagnostics!` catalogue table (its doc attributes through its
/// `;`): a published code keeps its number, slug and text once retired, so S2 does not read it (D9: a
/// retired item keeps its number). Only an entry whose `retired` field is the literal `true` is skipped;
/// a live entry is read like any other code.
fn retired_entry_ranges(items: &[Item], out: &mut Vec<(usize, usize)>) {
    for item in items {
        let Item::Macro(table) = item else {
            continue;
        };
        if !table
            .mac
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "diagnostics")
        {
            continue;
        }
        let toks: Vec<TokenTree> = table.mac.tokens.clone().into_iter().collect();
        let mut start: Option<usize> = None;
        let mut retired = false;
        for (at, tok) in toks.iter().enumerate() {
            let line = tok.span().start().line;
            let start_line = *start.get_or_insert(line);
            match tok {
                TokenTree::Punct(p) if p.as_char() == '=' && entry_is_retired(&toks[at + 1..]) => {
                    retired = true;
                }
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    if retired {
                        out.push((start_line, line));
                    }
                    start = None;
                    retired = false;
                }
                _ => {}
            }
        }
    }
}

/// Whether the tokens after an entry's `=` are `code, Class, Severity, "slug", "since", true`: the
/// catalogue row of a retired code.
fn entry_is_retired(rest: &[TokenTree]) -> bool {
    let comma = |at: usize| matches!(rest.get(at), Some(TokenTree::Punct(p)) if p.as_char() == ',');
    let literal = |at: usize| matches!(rest.get(at), Some(TokenTree::Literal(_)));
    let ident = |at: usize| matches!(rest.get(at), Some(TokenTree::Ident(_)));
    literal(0)
        && comma(1)
        && ident(2)
        && comma(3)
        && ident(4)
        && comma(5)
        && literal(6)
        && comma(7)
        && literal(8)
        && comma(9)
        && matches!(rest.get(10), Some(TokenTree::Ident(id)) if id == "true")
}

/// The lines of every `RETIRED_VALUES` table declaration (`RETIRED_VALUES: <type> = <entries>;`, in a kind's
/// value list or a `const`) through its `;`: a retired value keeps its old name (D9, E01: a retired number
/// with its old name), so S2 does not read the table, as it does not read a retired `diagnostics!` row. A
/// use of the table (`plane::RETIRED_VALUES.len()`) and every live value beside it are read as any code.
fn retired_value_ranges(items: &[Item], out: &mut Vec<(usize, usize)>) {
    for item in items.iter().filter(|item| !is_test(item_attrs(item))) {
        retired_value_tokens(item.to_token_stream(), out);
    }
}

fn retired_value_tokens(stream: TokenStream, out: &mut Vec<(usize, usize)>) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let colon = |at: usize| matches!(toks.get(at), Some(TokenTree::Punct(p)) if p.as_char() == ':');
    let mut at = 0;
    while at < toks.len() {
        match &toks[at] {
            // The declaration's `NAME:` (a type follows), never a path's `NAME::`.
            TokenTree::Ident(id) if id == "RETIRED_VALUES" && colon(at + 1) && !colon(at + 2) => {
                let start = id.span().start().line;
                let mut end = start;
                while let Some(tok) = toks.get(at) {
                    end = tok.span().end().line;
                    if matches!(tok, TokenTree::Punct(p) if p.as_char() == ';') {
                        break;
                    }
                    at += 1;
                }
                out.push((start, end));
            }
            TokenTree::Group(g) => retired_value_tokens(g.stream(), out),
            _ => {}
        }
        at += 1;
    }
}

fn span_lines(node: &impl Spanned) -> (usize, usize) {
    let span = node.span();
    (span.start().line, span.end().line)
}

// ---- S2: concept words ----------------------------------------------------------------------------------------

/// S2 over one file: `(line, word)` for every concept word in code, a literal or a comment outside test items.
/// `masks` are the token spans S2 does not read (each one token on one line, see [`Mask`]); the rest of
/// that line is read as any other.
pub(crate) fn concept_hits(
    text: &str,
    file: Option<&syn::File>,
    list: &BTreeMap<String, String>,
    compounds: &[String],
    masks: &[Mask],
) -> Vec<(usize, String)> {
    let mut skip = Vec::new();
    if let Some(file) = file {
        test_ranges(&file.items, &mut skip);
        retired_entry_ranges(&file.items, &mut skip);
        retired_value_ranges(&file.items, &mut skip);
    }
    let mut hits = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if skip.iter().any(|(a, b)| (*a..=*b).contains(&number)) {
            continue;
        }
        let line = masked_line(line, number, masks);
        for word in listed_in(&words_of(&line), list, compounds) {
            hits.push((number, word));
        }
    }
    hits
}

/// One token S2 does not read: `(line, from, to)`, its line and its character columns `[from, to)`.
pub(crate) type Mask = (usize, usize, usize);

/// The mask of a token on one line (a token spanning lines is never masked: it is read).
fn mask_of(span: proc_macro2::Span) -> Option<Mask> {
    let (start, end) = (span.start(), span.end());
    (start.line == end.line).then_some((start.line, start.column, end.column))
}

/// `line` (number `number`) with every character a mask covers blanked.
fn masked_line<'t>(line: &'t str, number: usize, masks: &[Mask]) -> std::borrow::Cow<'t, str> {
    let here: Vec<(usize, usize)> = masks
        .iter()
        .filter(|(at, _, _)| *at == number)
        .map(|(_, from, to)| (*from, *to))
        .collect();
    if here.is_empty() {
        return std::borrow::Cow::Borrowed(line);
    }
    line.chars()
        .enumerate()
        .map(|(column, c)| {
            if here.iter().any(|(from, to)| (*from..*to).contains(&column)) {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .into()
}

/// The metrics macros whose label keys S2 may leave to a 1.5.5 customer contract.
const METRIC_MACROS: [&str; 3] = ["counter", "gauge", "histogram"];

/// The quoted text of a plain string literal token (`"key"` is `key`).
fn unquoted(literal: &str) -> Option<&str> {
    literal.strip_prefix('"')?.strip_suffix('"')
}

/// The token spans S2 does not read in one parsed file (production items only).
struct S2Masks<'v> {
    /// The registry's `contract_metric_labels:` as `(metric, label key)` (G09c).
    labels: &'v BTreeSet<(String, String)>,
    /// The third-party crates the file's own crate depends on, as code names them (G15).
    external: &'v BTreeSet<String>,
    /// The repository's top-level directory names (S3's roots): the first segment of a repo-path literal (S2).
    roots: &'v BTreeSet<String>,
    masks: Vec<Mask>,
}

impl S2Masks<'_> {
    /// G09c: a label key literal (`"key" => value`) of a metrics macro whose metric (the last identifier or
    /// string literal before the first `,`) and key the registry lists as a 1.5.5 customer contract.
    fn contract_labels(&mut self, mac: &syn::Macro) {
        if !mac
            .path
            .segments
            .last()
            .is_some_and(|s| METRIC_MACROS.iter().any(|m| s.ident == *m))
        {
            return;
        }
        let toks: Vec<TokenTree> = mac.tokens.clone().into_iter().collect();
        let mut metric = None;
        for tok in &toks {
            match tok {
                TokenTree::Punct(p) if p.as_char() == ',' => break,
                TokenTree::Ident(id) => metric = Some(id.to_string()),
                TokenTree::Literal(lit) => {
                    metric = unquoted(&lit.to_string()).map(str::to_string);
                }
                _ => {}
            }
        }
        let Some(metric) = metric else {
            return;
        };
        let punct = |tok: Option<&TokenTree>, c: char| matches!(tok, Some(TokenTree::Punct(p)) if p.as_char() == c);
        for (at, tok) in toks.iter().enumerate() {
            let TokenTree::Literal(lit) = tok else {
                continue;
            };
            if !(punct(toks.get(at + 1), '=') && punct(toks.get(at + 2), '>')) {
                continue;
            }
            let Some(label) = unquoted(&lit.to_string()).map(str::to_string) else {
                continue;
            };
            if self.labels.contains(&(metric.clone(), label)) {
                self.masks.extend(mask_of(lit.span()));
            }
        }
    }

    /// A repo-path literal (designer 2A-move 07:05, as S3 reads a table of roots as paths): a plain string
    /// literal whose text begins `<root>/`, `<root>` a top-level directory of the repository scanned
    /// (`"crates/busbar-kernel/src/lib.rs"`), names that directory, which core cannot rename by a word: S2
    /// does not read that one first segment. The rest of the path, any other literal, a raw or escaped
    /// spelling, a bare `"<root>"`, the same text in a comment and every identifier are still read.
    fn repo_path(&mut self, lit: &syn::LitStr) {
        let value = lit.value();
        let Some((first, _)) = value.split_once('/') else {
            return;
        };
        if !self.roots.contains(first)
            || !lit.token().to_string().starts_with(&format!("\"{first}/"))
        {
            return;
        }
        let start = lit.span().start();
        let from = start.column + 1;
        self.masks
            .push((start.line, from, from + first.chars().count()));
    }

    /// A URL literal's host (ruling 1B 07:06 Q2 (ii), in G15's form): a plain string literal that is a
    /// `scheme://` URL names a third-party host (`"https://<forge host>/GetBusbar/busbar"`), which core cannot
    /// rename: S2 does not read its authority, up to the first `/`, `?` or `#`. The path and query, a host
    /// with no scheme, a URL inside other text, a raw or escaped spelling, the same URL in a comment and
    /// every identifier are still read.
    fn url_host(&mut self, lit: &syn::LitStr) {
        let value = lit.value();
        let Some((scheme, rest)) = value.split_once("://") else {
            return;
        };
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let prefix = format!("\"{scheme}://{host}");
        if !scheme_ok || host.is_empty() || !lit.token().to_string().starts_with(&prefix) {
            return;
        }
        let start = lit.span().start();
        let from = start.column + 1 + scheme.chars().count() + 3;
        self.masks
            .push((start.line, from, from + host.chars().count()));
    }

    /// A process command's literal argument (ruling 1B 07:06 Q2 (ii)): the program of a `Command::new(..)`
    /// call and each argument of an `.arg(..)`/`.args([..])` along a method chain rooted at one name a
    /// third-party program and its own flags, which core cannot rename: S2 does not read those plain string
    /// literals. A receiver not rooted at `Command::new` (its type is not known here), the command's other
    /// calls (`.env`), a literal built by a macro and every other literal are still read.
    fn command_program(&mut self, call: &syn::ExprCall) {
        if is_command_new(&call.func) {
            for arg in &call.args {
                self.command_literal(arg);
            }
        }
    }

    fn command_args(&mut self, call: &syn::ExprMethodCall) {
        let method = call.method.to_string();
        if !matches!(method.as_str(), "arg" | "args") {
            return;
        }
        let mut receiver = &*call.receiver;
        while let Expr::MethodCall(inner) = receiver {
            receiver = &inner.receiver;
        }
        let rooted = matches!(receiver, Expr::Call(root) if is_command_new(&root.func));
        if rooted {
            for arg in &call.args {
                self.command_literal(arg);
            }
        }
    }

    /// A plain string literal, or each one of an array (`["a", "b"]`, `&["a"]`), masked whole.
    fn command_literal(&mut self, expr: &Expr) {
        match expr {
            Expr::Lit(ExprLit {
                lit: Lit::Str(s), ..
            }) => self.masks.extend(mask_of(s.span())),
            Expr::Reference(r) => self.command_literal(&r.expr),
            Expr::Paren(p) => self.command_literal(&p.expr),
            Expr::Array(array) => {
                for elem in &array.elems {
                    self.command_literal(elem);
                }
            }
            _ => {}
        }
    }

    /// G15: a `use` tree whose first segment is a third-party crate the file's crate depends on names that
    /// crate's API (`windows_sys::Win32::System::Threading`), which core cannot rename: its
    /// segments are not read. An `as` alias is core's own name and is still read; so is every other path.
    fn external_use(&mut self, tree: &syn::UseTree) {
        let first = match tree {
            syn::UseTree::Path(path) => &path.ident,
            syn::UseTree::Name(name) => &name.ident,
            syn::UseTree::Rename(rename) => &rename.ident,
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.external_use(inner);
                }
                return;
            }
            syn::UseTree::Glob(_) => return,
        };
        if self.external.contains(&first.to_string()) {
            self.mask_use(tree);
        }
    }

    fn mask_use(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(path) => {
                self.masks.extend(mask_of(path.ident.span()));
                self.mask_use(&path.tree);
            }
            syn::UseTree::Name(name) => self.masks.extend(mask_of(name.ident.span())),
            // The imported name is the crate's; the alias after `as` is core's and is read.
            syn::UseTree::Rename(rename) => self.masks.extend(mask_of(rename.ident.span())),
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.mask_use(inner);
                }
            }
            syn::UseTree::Glob(_) => {}
        }
    }
}

impl<'ast> Visit<'ast> for S2Masks<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.contract_labels(node);
        visit::visit_macro(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.repo_path(node);
        self.url_host(node);
        visit::visit_lit_str(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.command_program(node);
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.command_args(node);
        visit::visit_expr_method_call(self, node);
    }

    // A doc comment is an attribute literal: it is comment text, read whole, never a repo-path literal.
    fn visit_attribute(&mut self, _node: &'ast syn::Attribute) {}

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.external_use(&node.tree);
        visit::visit_item_use(self, node);
    }
}

/// Whether `func` is the path `Command::new` (`std::process::Command::new`, an imported `Command::new`).
fn is_command_new(func: &Expr) -> bool {
    let Expr::Path(path) = func else {
        return false;
    };
    let segments: Vec<String> = path
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    segments.ends_with(&["Command".to_string(), "new".to_string()])
}

/// The token spans S2 does not read in `file`, from the registry data in `vocab` and the third-party crates
/// `external` of the file's own crate and the repository's top-level directory names `roots`.
fn s2_masks(
    file: &syn::File,
    vocab: &Vocab,
    external: &BTreeSet<String>,
    roots: &BTreeSet<String>,
) -> Vec<Mask> {
    let mut scan = S2Masks {
        labels: &vocab.contract_labels,
        external,
        roots,
        masks: Vec::new(),
    };
    scan.visit_file(file);
    scan.masks
}

/// The concept words as S2 reads them inside an issuer crate: the protocol words core serves are its own.
fn issuer_concept(list: &BTreeMap<String, String>, issuer: &Issuer) -> BTreeMap<String, String> {
    let mut out = list.clone();
    for word in &issuer.words {
        out.remove(word);
    }
    out
}

/// The branch words as S3 reads them inside an issuer crate: the protocol literals core serves are its own.
fn issuer_words(branch: &BTreeSet<String>, issuer: &Issuer) -> BTreeSet<String> {
    let mut out = branch.clone();
    for word in &issuer.branch {
        out.remove(word);
    }
    out
}

/// Whether `rel` sits inside `issuer`'s directory or is its sibling module root (`<dir>.rs`).
fn in_issuer(rel: &str, issuer: &Issuer) -> bool {
    rel.starts_with(&issuer.dir)
        || rel
            .strip_suffix(".rs")
            .is_some_and(|stem| stem == issuer.dir.trim_end_matches('/'))
}

/// Whether `rel` is part of the 1.5.5 config migrator (G08).
fn is_migrator_home(rel: &str) -> bool {
    rel.starts_with(MIGRATOR_HOME)
}

/// S12 issuer-plane-blind: each issuer crate (tests included) holds no plane root term, plane key or plane
/// name (the generated word list of S2, plus the planes' names). Its entry's vocabulary is its own.
/// DESIGN-REFINE R22 keeps the kernel's top-level issuer block, so the kernel is not asked to drop that
/// identifier here; the kernel's issuance words stay refused by S2.
pub(crate) fn issuer_blind(root: &Path, vocab: &Vocab) -> Outcome {
    let mut findings = Vec::new();
    for issuer in &vocab.issuers {
        let dir = root.join(issuer.dir.trim_end_matches('/'));
        let mod_file = dir.with_extension("rs");
        if !dir.is_dir() && !mod_file.is_file() {
            continue;
        }
        let mut list = issuer_concept(&vocab.concept, issuer);
        list.extend(vocab.kind_claimed.clone());
        list.extend(vocab.planes.clone());
        let mut files = Vec::new();
        if dir.is_dir() {
            walk_repo(&dir, &mut files)?;
        }
        if mod_file.is_file() {
            files.push(mod_file);
        }
        for file in files
            .iter()
            .filter(|f| f.extension().is_some_and(|e| e == "rs"))
        {
            let relative = rel(root, file);
            let text =
                std::fs::read_to_string(file).map_err(|error| format!("{relative}: {error}"))?;
            // No parse: test items and files are read too, so no test range is skipped.
            for (line, word) in concept_hits(&text, None, &list, &vocab.compounds, &[]) {
                findings.push(format!(
                    "{relative}:{line}: the plane word `{word}` in the issuer crate \
                     (S12 issuer-plane-blind)"
                ));
            }
        }
    }
    Ok(findings)
}

// ---- S3: no plane string branch --------------------------------------------------------------------------------

fn lit_str(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()),
        Expr::Paren(p) => lit_str(&p.expr),
        Expr::Reference(r) => lit_str(&r.expr),
        Expr::Group(g) => lit_str(&g.expr),
        _ => None,
    }
}

struct Branch<'v> {
    words: &'v BTreeSet<String>,
    /// The top-level directory names of the repository scanned: a table of them is paths, not words.
    roots: &'v BTreeSet<String>,
    hits: Vec<(usize, String)>,
}

impl Branch<'_> {
    fn check(&mut self, value: &str, line: usize, site: &str) {
        if self.words.contains(&value.to_ascii_lowercase()) {
            self.hits.push((line, format!("`{value}` in {site}")));
        }
    }

    fn check_expr(&mut self, expr: &Expr, site: &str) {
        if let Some(value) = lit_str(expr) {
            self.check(&value, expr.span().start().line, site);
        }
    }

    /// The plugin words among the segments of a route path (`/a/b?c`).
    fn check_route(&mut self, value: &str, line: usize) {
        if !value.starts_with('/') {
            return;
        }
        for segment in value.split(['/', '?']).filter(|s| !s.is_empty()) {
            if self.words.contains(&segment.to_ascii_lowercase()) {
                self.hits
                    .push((line, format!("`{segment}` in the route path `{value}`")));
            }
        }
    }

    /// A table of the repository's own roots: at least two literals, every literal the name of a top-level
    /// directory of the repository scanned (`["crates", "dist"]`). Its literals are paths, not words.
    fn roots_table(&self, array: &syn::ExprArray) -> bool {
        let literals: Vec<String> = array.elems.iter().filter_map(lit_str).collect();
        literals.len() >= 2 && literals.iter().all(|value| self.roots.contains(value))
    }

    /// The literals of an array initializer (`[..]`, `&[..]`), recursively; a table of the repository's
    /// own top-level directories is paths, not words.
    fn check_array(&mut self, expr: &Expr) {
        match expr {
            Expr::Array(array) => {
                let table = self.roots_table(array);
                for elem in &array.elems {
                    if !table {
                        self.check_expr(elem, CONST_ARRAY);
                    }
                    self.check_array(elem);
                }
            }
            Expr::Reference(r) => self.check_array(&r.expr),
            Expr::Tuple(tuple) => {
                for elem in &tuple.elems {
                    self.check_expr(elem, CONST_ARRAY);
                    self.check_array(elem);
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for Branch<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        self.check_array(&node.expr);
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.check_array(&node.expr);
        visit::visit_item_static(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            self.check_expr(&node.left, "a comparison");
            self.check_expr(&node.right, "a comparison");
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if matches!(
            node.method.to_string().as_str(),
            "eq" | "ne" | "eq_ignore_ascii_case"
        ) {
            self.check_expr(&node.receiver, "a comparison");
            if let Some(arg) = node.args.first() {
                self.check_expr(arg, "a comparison");
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        if let Pat::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) = node
        {
            self.check(&s.value(), s.span().start().line, "a match arm");
        }
        visit::visit_pat(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if node.path().is_ident("serde") {
            let mut toks = Vec::new();
            super::plugin_rules::flatten(node.meta.to_token_stream(), &mut toks);
            for pair in toks.windows(3) {
                // `rename(serialize = "..", deserialize = "..")`: flattening drops the parentheses.
                let key = matches!(
                    pair[0].text.as_str(),
                    "rename" | "alias" | "serialize" | "deserialize"
                );
                if let Some(value) = str_value(&pair[2].text).filter(|_| key && pair[1].text == "=")
                {
                    self.check(&value, pair[2].line, "serde(rename)");
                }
            }
        }
        if !node.path().is_ident("doc") {
            visit::visit_attribute(self, node);
        }
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.check_route(&node.value(), node.span().start().line);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "matches")
        {
            let parsed = node.parse_body_with(|input: ParseStream| {
                let scrutinee: Expr = input.parse()?;
                input.parse::<Token![,]>()?;
                let rest: TokenStream = input.parse()?;
                Ok((scrutinee, rest))
            });
            if let Ok((scrutinee, rest)) = parsed {
                self.visit_expr(&scrutinee);
                let mut toks = Vec::new();
                super::plugin_rules::flatten(rest, &mut toks);
                for tok in &toks {
                    if let Some(value) = str_value(&tok.text) {
                        self.check(&value, tok.line, "matches!");
                        self.check_route(&value, tok.line);
                    }
                }
            }
        } else {
            visit_macro_code(&node.tokens, self);
        }
        visit::visit_macro(self, node);
    }
}

/// S3 over one parsed file; `roots` are the top-level directory names of the repository scanned.
pub(crate) fn branch_hits(
    file: &syn::File,
    words: &BTreeSet<String>,
    roots: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    let mut scan = Branch {
        words,
        roots,
        hits: Vec::new(),
    };
    scan.visit_file(file);
    scan.hits
}

// ---- S4: auth reads no plane block -----------------------------------------------------------------------------

fn in_s4_scope(rel: &str) -> bool {
    S4_SCOPE.iter().any(|(path, stem)| {
        if *stem {
            rel.starts_with(path)
        } else {
            rel == *path || rel == format!("{path}.rs") || rel.starts_with(&format!("{path}/"))
        }
    })
}

/// The identifiers along a receiver chain (`cfg.sections`, `self.block()`, `plane_block[..]`).
fn receiver_words(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Path(p) => {
            if let Some(last) = p.path.segments.last() {
                out.extend(words_of(&last.ident.to_string()));
            }
        }
        Expr::Field(f) => {
            receiver_words(&f.base, out);
            if let syn::Member::Named(id) = &f.member {
                out.extend(words_of(&id.to_string()));
            }
        }
        Expr::MethodCall(m) => {
            receiver_words(&m.receiver, out);
            out.extend(words_of(&m.method.to_string()));
        }
        Expr::Reference(r) => receiver_words(&r.expr, out),
        Expr::Paren(p) => receiver_words(&p.expr, out),
        Expr::Unary(u) => receiver_words(&u.expr, out),
        Expr::Index(i) => receiver_words(&i.expr, out),
        Expr::Call(c) => receiver_words(&c.func, out),
        Expr::Try(t) => receiver_words(&t.expr, out),
        _ => {}
    }
}

fn names_a_block(receiver: &Expr) -> bool {
    let mut words = Vec::new();
    receiver_words(receiver, &mut words);
    words.iter().any(|w| BLOCK_RECEIVERS.contains(&w.as_str()))
}

struct BlockReads {
    hits: Vec<(usize, String)>,
}

impl<'ast> Visit<'ast> for BlockReads {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if KEYED_READS.contains(&method.as_str()) && names_a_block(&node.receiver) {
            if let Some(key) = node.args.first().and_then(lit_str) {
                self.hits.push((
                    node.method.span().start().line,
                    format!("reads `{key}` out of a plane block (`.{method}`)"),
                ));
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        if names_a_block(&node.expr) {
            if let Some(key) = lit_str(&node.index) {
                self.hits.push((
                    node.index.span().start().line,
                    format!("reads `{key}` out of a plane block (`[..]`)"),
                ));
            }
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        visit_macro_code(&node.tokens, self);
        visit::visit_macro(self, node);
    }
}

/// S4 over one parsed file of its scope.
pub(crate) fn block_read_hits(file: &syn::File) -> Vec<(usize, String)> {
    let mut scan = BlockReads { hits: Vec::new() };
    scan.visit_file(file);
    scan.hits
}

// ---- S5: the plane kind's ABI carries no authn word --------------------------------------------------------------

fn in_plane_abi(rel: &str) -> bool {
    PLANE_ABI.iter().any(|path| {
        rel == format!("{path}.rs")
            || rel.starts_with(&format!("{path}/"))
            || rel.starts_with(&format!("{path}_"))
    })
}

/// Identifiers and string literals of `stream` with their lines: doc text, the declaration of a
/// `RETIRED_TAGS`/`RETIRED_VALUES` table and, in a `kind!` table (`kind_table`), its `retired { .. }` group
/// (D9: a retired item keeps its number, under the kind's retired list) are not read. Elsewhere `retired` and
/// a use of either table are code like any other.
fn live_tokens(stream: TokenStream, kind_table: bool, out: &mut Vec<(usize, String)>) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let colon = |at: usize| matches!(toks.get(at), Some(TokenTree::Punct(p)) if p.as_char() == ':');
    let mut at = 0;
    while at < toks.len() {
        match &toks[at] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                let next = if matches!(toks.get(at + 1), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                {
                    at + 2
                } else {
                    at + 1
                };
                if let Some(TokenTree::Group(g)) = toks.get(next) {
                    let doc = g.delimiter() == Delimiter::Bracket
                        && matches!(g.stream().into_iter().next(), Some(TokenTree::Ident(id)) if id == "doc");
                    if !doc {
                        live_tokens(g.stream(), kind_table, out);
                    }
                    at = next + 1;
                    continue;
                }
            }
            // A kind's `retired { .. }` list: its brace group is not read.
            TokenTree::Ident(id)
                if kind_table
                    && id == "retired"
                    && matches!(toks.get(at + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace) =>
            {
                at += 2;
                continue;
            }
            // `RETIRED_TAGS: ..` / `RETIRED_VALUES: ..` (E01: a retired number with its old name): the
            // declaration is not read to its `;`. `NAME::` is a path, a use.
            TokenTree::Ident(id)
                if (id == "RETIRED_TAGS" || id == "RETIRED_VALUES")
                    && colon(at + 1)
                    && !colon(at + 2) =>
            {
                while at < toks.len()
                    && !matches!(&toks[at], TokenTree::Punct(p) if p.as_char() == ';')
                {
                    at += 1;
                }
                continue;
            }
            TokenTree::Group(g) => live_tokens(g.stream(), kind_table, out),
            TokenTree::Ident(id) => out.push((id.span().start().line, id.to_string())),
            TokenTree::Literal(lit) => {
                let text = lit.to_string();
                if text.contains('"') {
                    out.push((lit.span().start().line, text));
                }
            }
            TokenTree::Punct(_) => {}
        }
        at += 1;
    }
}

/// The live tokens of a file's production items.
fn production_live(file: &syn::File) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    collect_items(&file.items, &mut out);
    out
}

fn collect_items(items: &[Item], out: &mut Vec<(usize, String)>) {
    for item in items {
        if is_test(item_attrs(item)) {
            continue;
        }
        if let Item::Mod(module) = item {
            if let Some((_, inner)) = &module.content {
                collect_items(inner, out);
                continue;
            }
        }
        let kind_table = matches!(item, Item::Macro(table)
            if table.mac.path.segments.last().is_some_and(|last| last.ident == "kind"));
        live_tokens(item.to_token_stream(), kind_table, out);
    }
}

fn word_list(list: &[&str]) -> BTreeMap<String, String> {
    list.iter()
        .map(|w| (normalize(w), (*w).to_string()))
        .collect()
}

/// S5 over one parsed plane-kind ABI file. An identifier exactly equal to one of `kind_items` (the registry's
/// `core_kind_items:`: an item naming a kind core owns) is core's vocabulary and not read; a literal never is.
pub(crate) fn plane_abi_hits(
    file: &syn::File,
    kind_items: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    let authn = word_list(&AUTHN_WORDS);
    let mut hits = Vec::new();
    for (line, text) in production_live(file) {
        if kind_items.contains(&text) {
            continue;
        }
        for word in listed_in(&words_of(&text), &authn, &[]) {
            hits.push((line, format!("the authn word `{word}` in `{text}`")));
        }
    }
    hits
}

// ---- S6: one authn implementation ------------------------------------------------------------------------------

struct ChainCalls {
    hits: Vec<(usize, String)>,
}

impl<'ast> Visit<'ast> for ChainCalls {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*node.func {
            if let Some(last) = p.path.segments.last() {
                let name = last.ident.to_string();
                if name.starts_with("run_chain") {
                    self.hits
                        .push((last.ident.span().start().line, format!("calls `{name}`")));
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if name.starts_with("run_chain") {
            self.hits
                .push((node.method.span().start().line, format!("calls `.{name}`")));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        visit_macro_code(&node.tokens, self);
        visit::visit_macro(self, node);
    }
}

// ---- S11: linked or dropped in is the same plugin ------------------------------------------------------------------

/// The words of an image's arrival (owner, ONE-PATH.md: "drop in or compiled in (same thing)").
const ARRIVAL_WORDS: [&str; 5] = ["linked", "dropped_in", "drop_in", "dropin", "compiled_in"];
/// The loader's image-arrival code (admission and image identity: `admit.rs` with `Signer`/`Image`; archive fetch,
/// unpacking and signature check): the only place that may
/// tell a linked image from a dropped-in one. A path, or a directory prefix ending in `/`.
const ARRIVAL_CODE: [&str; 6] = [
    "crates/plugin-loader/src/admit.rs",
    "crates/plugin-loader/src/fetch.rs",
    "crates/plugin-loader/src/tarball.rs",
    "crates/plugin-loader/src/verification.rs",
    "crates/plugin-loader/src/sign.rs",
    "crates/plugin-loader/src/release_trust/",
];
/// Compounds in which an arrival word is about a hash chain, not an image: `encode_linked` encodes a journal
/// frame linked to the hash of the one before it.
const CHAIN_COMPOUNDS: &[&str] = &["encode_linked"];
/// The set of linked images. A `match` on a call's result that hands this set to the call branches on that
/// result; read any other way in a condition the name is an arrival word like the rest.
const LINKED_SET: &str = "linked_only";

struct ArrivalBranches {
    words: BTreeMap<String, String>,
    hits: Vec<(usize, String)>,
}

impl ArrivalBranches {
    /// A branch whose condition reads an arrival word (an identifier, a field, a method or a literal).
    fn condition(&mut self, tokens: TokenStream, site: &str) {
        self.condition_but(tokens, site, None);
    }

    /// `condition`, with the compound `handed` left unread too.
    fn condition_but(&mut self, tokens: TokenStream, site: &str, handed: Option<&'static str>) {
        let compounds: Vec<String> = CHAIN_COMPOUNDS
            .iter()
            .copied()
            .chain(handed)
            .map(normalize)
            .collect();
        let mut text = Vec::new();
        live_tokens(tokens, false, &mut text);
        for (line, token) in text {
            for word in listed_in(&words_of(&token), &self.words, &compounds) {
                self.hits
                    .push((line, format!("`{word}` in {site} (`{token}`)")));
            }
        }
    }
}

/// Whether a match arm's whole pattern is a new name (`other => ..`): it matches anything, so it tests
/// nothing. A capitalized name can be an imported variant or a constant, so it is read.
fn only_binds(pat: &Pat) -> bool {
    matches!(pat, Pat::Ident(name) if name.subpat.is_none()
        && name.ident.to_string().starts_with(|c: char| c.is_ascii_lowercase()))
}

impl<'ast> Visit<'ast> for ArrivalBranches {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.condition(node.cond.to_token_stream(), "an `if`");
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.condition(node.cond.to_token_stream(), "a `while`");
        visit::visit_expr_while(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let handed = matches!(&*node.expr, Expr::Call(_)).then_some(LINKED_SET);
        self.condition_but(node.expr.to_token_stream(), "a `match`", handed);
        for arm in &node.arms {
            if !only_binds(&arm.pat) {
                self.condition(arm.pat.to_token_stream(), "a match arm");
            }
            if let Some((_, guard)) = &arm.guard {
                self.condition(guard.to_token_stream(), "a match guard");
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "matches")
        {
            self.condition(node.tokens.clone(), "`matches!`");
        } else {
            visit_macro_code(&node.tokens, self);
        }
        visit::visit_macro(self, node);
    }
}

/// S11 over one parsed file outside the loader's arrival code: no branch on linked versus dropped in.
pub(crate) fn arrival_branch_hits(file: &syn::File) -> Vec<(usize, String)> {
    let mut scan = ArrivalBranches {
        words: word_list(&ARRIVAL_WORDS),
        hits: Vec::new(),
    };
    scan.visit_file(file);
    scan.hits.sort();
    scan.hits.dedup();
    scan.hits
}

/// S6 over one parsed file outside the chain's home.
pub(crate) fn chain_call_hits(file: &syn::File) -> Vec<(usize, String)> {
    let mut scan = ChainCalls { hits: Vec::new() };
    scan.visit_file(file);
    scan.hits
}

// ---- core's tree ---------------------------------------------------------------------------------------------

/// One finding line per hit: `<rel>:<line>: <what><note> (<rule>)`.
/// S2 frozen-text home: `(line, what)` for every item of `FROZEN_TEXT_HOME` that is not frozen text, a
/// `const NAME: &str = "text";` carrying doc comments at most.
fn frozen_home_hits(file: &syn::File) -> Vec<(usize, String)> {
    let text_const = |item: &Item| {
        let Item::Const(constant) = item else {
            return false;
        };
        let is_str = matches!(&*constant.ty, syn::Type::Reference(reference)
            if matches!(&*reference.elem, syn::Type::Path(path)
                if path.qself.is_none() && path.path.is_ident("str")));
        let is_literal = matches!(
            &*constant.expr,
            Expr::Lit(ExprLit {
                lit: Lit::Str(_),
                ..
            })
        );
        let docs_only = constant
            .attrs
            .iter()
            .all(|attr| attr.path().is_ident("doc"));
        is_str && is_literal && docs_only
    };
    file.items
        .iter()
        .filter(|item| !text_const(item))
        .map(|item| {
            (
                span_lines(item).0,
                "an item that is not a frozen text constant (`const NAME: &str = \"text\";`)"
                    .to_string(),
            )
        })
        .collect()
}

fn emit(findings: &mut Vec<String>, rel: &str, hits: Vec<(usize, String)>, rule: &str, what: &str) {
    for (line, note) in hits {
        findings.push(format!("{rel}:{line}: {what}{note} ({rule})"));
    }
}

/// Every rule S1-S6 over one core source file (`rel` from the repository root); `roots` are the names of the
/// repository's top-level directories (S3: a table of them is paths, not words). The file's crate is taken
/// to depend on no third-party crate (see [`core_file_findings_in`]).
#[cfg(test)] // the tests' entry point; the check calls core_file_findings_in
pub(crate) fn core_file_findings(
    rel: &str,
    text: &str,
    vocab: &Vocab,
    roots: &BTreeSet<String>,
) -> Vec<String> {
    core_file_findings_in(rel, text, vocab, roots, &BTreeSet::new())
}

/// `core_file_findings` for a file whose crate depends on the third-party crates `external` (as code names
/// them, [`external_crates`]): S2 does not read a `use` path into one of them (G15).
pub(crate) fn core_file_findings_in(
    rel: &str,
    text: &str,
    vocab: &Vocab,
    roots: &BTreeSet<String>,
    external: &BTreeSet<String>,
) -> Vec<String> {
    let mut findings = Vec::new();
    let parsed = syn::parse_file(text);
    let file = match &parsed {
        Ok(file) if is_test(&file.attrs) => return findings,
        Ok(file) => Some(file),
        Err(error) => {
            findings.push(format!(
                "{rel}: syn: {error} (S2 scanned by line; S1, S3-S6 need a parse)"
            ));
            None
        }
    };
    if file.is_some() {
        match identity_hits(text, &vocab.identity) {
            Ok(hits) => emit(&mut findings, rel, hits, "S1, §15 rule 8", ""),
            Err(error) => findings.push(format!("{rel}: {error}")),
        }
    }
    let issuer_list;
    let issuer_branch;
    let (list, branch) = match vocab.issuers.iter().find(|issuer| in_issuer(rel, issuer)) {
        Some(issuer) => {
            issuer_list = issuer_concept(&vocab.concept, issuer);
            issuer_branch = issuer_words(&vocab.branch, issuer);
            (&issuer_list, &issuer_branch)
        }
        None => (&vocab.concept, &vocab.branch),
    };
    // S2 frozen-text home: exactly that path, and only once it parses (its shape is what is read instead).
    match file {
        Some(home) if rel == FROZEN_TEXT_HOME => emit(
            &mut findings,
            rel,
            frozen_home_hits(home),
            "S2 frozen-text home",
            "the frozen-text home holds ",
        ),
        // S2 migrator scope: the crate whose input is 1.5.5 config (G08).
        _ if is_migrator_home(rel) => {}
        _ => {
            let masks = file
                .map(|f| s2_masks(f, vocab, external, roots))
                .unwrap_or_default();
            let concept: Vec<(usize, String)> =
                concept_hits(text, file, list, &vocab.compounds, &masks)
                    .into_iter()
                    .map(|(line, word)| (line, format!("`{word}`")))
                    .collect();
            emit(
                &mut findings,
                rel,
                concept,
                "S2 concept-words",
                "the plugin concept word ",
            );
        }
    }
    if let Some(file) = file {
        let mut branches = branch_hits(file, branch, roots);
        if rel == UPGRADE {
            branches.retain(|(_, note)| !note.ends_with(CONST_ARRAY));
        }
        emit(
            &mut findings,
            rel,
            branches,
            "S3 no-plane-string-branch",
            "core branches on a plugin word: ",
        );
        if in_s4_scope(rel) {
            emit(
                &mut findings,
                rel,
                block_read_hits(file),
                "S4 auth-reads-no-plane-block",
                "authn/ingress code ",
            );
        }
        if in_plane_abi(rel) {
            emit(
                &mut findings,
                rel,
                plane_abi_hits(file, &vocab.kind_items),
                "S5 abi-kind-neutral",
                "the plane kind's ABI carries ",
            );
        }
        if !rel.starts_with(CHAIN_HOME) {
            emit(
                &mut findings,
                rel,
                chain_call_hits(file),
                "S6 one-authn-impl",
                "a second chain runner: ",
            );
        }
        emit(
            &mut findings,
            rel,
            super::protocol_opaque::protocol_literal_hits(file, &vocab.protocol_names),
            "S13 protocol-word-opaque",
            "core branches on a provider protocol word: ",
        );
        if !ARRIVAL_CODE
            .iter()
            .any(|path| rel == *path || rel.starts_with(path))
        {
            emit(
                &mut findings,
                rel,
                arrival_branch_hits(file),
                "S11 one-arrival",
                "core branches on how a plugin arrived: ",
            );
        }
    }
    findings
}

/// S1-S6 over every Rust file under `root` but `dist/`, build output, vendored `third_party/` and test code (S1, MGR-C1).
pub(crate) fn scan_core(root: &Path, vocab: &Vocab) -> Outcome {
    let mut findings = Vec::new();
    let mut files = Vec::new();
    // S3: the repository's top-level directory names (every directory directly under the root).
    let mut roots = BTreeSet::new();
    for dir in sorted_entries(root)? {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if dir.is_dir() && !name.is_empty() {
            roots.insert(name.to_string());
        }
        // `third_party/` holds vendored upstream crates (the DTLS crate), kept out of the cargo workspace: not
        // Busbar core, audited as vendored code instead (D9008). It still counts as a repository root for S3.
        if matches!(name, "dist" | "target" | "third_party") || name.starts_with('.') {
            continue;
        }
        if dir.is_dir() {
            rust_files(&dir, &mut files)?;
        } else if dir.extension().is_some_and(|e| e == "rs") {
            files.push(dir);
        }
    }
    let mut texts = Vec::new();
    let mut test_modules = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {error}", rel(root, &file)))?;
        test_modules.extend(scan_source(&file, &text).test_modules);
        texts.push((file, text));
    }
    // G15: the third-party crates of each file's own crate, by its manifest (read once per manifest), against the
    // workspace's first-party crates (read once, when the first crate manifest needs them; K2: an unreadable
    // root manifest is an error of the check, never an empty workspace).
    let mut workspace: Option<Workspace> = None;
    let mut externals: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for (file, text) in texts {
        let relative = rel(root, &file);
        if test_file(Path::new(&relative)) || test_modules.iter().any(|m| m.covers(&file)) {
            continue;
        }
        let manifest = file
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(root))
            .map(|dir| dir.join("Cargo.toml"))
            .find(|manifest| manifest.is_file());
        let external = match manifest {
            Some(manifest) => {
                if !externals.contains_key(&manifest) {
                    let body = std::fs::read_to_string(&manifest)
                        .map_err(|error| format!("{}: {error}", rel(root, &manifest)))?;
                    if workspace.is_none() {
                        workspace = Some(Workspace::read(root)?);
                    }
                    if let Some(workspace) = &workspace {
                        externals.insert(manifest.clone(), external_crates(&body, workspace));
                    }
                }
                externals.get(&manifest).cloned().unwrap_or_default()
            }
            None => BTreeSet::new(),
        };
        findings.extend(core_file_findings_in(
            &relative, &text, vocab, &roots, &external,
        ));
    }
    findings.extend(foreign_kinds(root)?);
    findings.extend(issuer_blind(root, vocab)?);
    Ok(findings)
}

/// G15: one dependency as the first-party decision reads it: the package it names (its `package`, else its
/// key), whether it has a `path` and its `git` source, if any.
#[derive(Debug)]
struct DepSource {
    package: String,
    path: bool,
    git: Option<String>,
}

impl DepSource {
    fn of(name: &str, spec: &toml_edit::Item) -> Self {
        DepSource {
            package: spec
                .get("package")
                .and_then(toml_edit::Item::as_str)
                .unwrap_or(name)
                .to_string(),
            path: spec.get("path").is_some(),
            git: spec
                .get("git")
                .and_then(toml_edit::Item::as_str)
                .map(source_key),
        }
    }
}

/// A source URL as cargo compares it: case, a trailing `/` and a trailing `.git` do not make another source.
fn source_key(url: &str) -> String {
    let url = url.trim().trim_end_matches('/').to_ascii_lowercase();
    url.strip_suffix(".git").map(str::to_string).unwrap_or(url)
}

/// G15 (review 2A-sec 16:10, K1 and K2): the first-party crates of this repository, from the root manifest.
/// A crate is first-party when it is a workspace member (by package name), when it has a `path`, or when its
/// `git` source is one the root manifest `[patch]`es to a `path` in this tree for that crate (busbar-crypto's
/// `busbar-crypto-backend`). Path-ness alone does not decide it.
#[derive(Debug, Default)]
pub(crate) struct Workspace {
    /// The workspace members' package names.
    members: BTreeSet<String>,
    /// The `members` entries, as written.
    member_patterns: Vec<String>,
    /// `[workspace.dependencies]`, by key.
    deps: BTreeMap<String, DepSource>,
    /// Each `[patch.'<source>']` table (by [`source_key`]): the crates it patches to a `path` in this tree.
    patched: BTreeMap<String, BTreeSet<String>>,
}

impl Workspace {
    /// The root manifest `Cargo.toml` under `root` and each member's manifest. K2: an unreadable or unparseable
    /// manifest is an error, never an empty workspace (which would make every workspace dependency external).
    pub(crate) fn read(root: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(root.join("Cargo.toml"))
            .map_err(|error| format!("Cargo.toml: {error}"))?;
        let mut workspace = Self::parse(&text)?;
        for pattern in workspace.member_patterns.clone() {
            for manifest in member_manifests(root, &pattern)? {
                let body = std::fs::read_to_string(&manifest)
                    .map_err(|error| format!("{}: {error}", rel(root, &manifest)))?;
                let doc = toml_edit::ImDocument::parse(body.as_str())
                    .map_err(|error| format!("{}: {error}", rel(root, &manifest)))?;
                let name = doc
                    .get("package")
                    .and_then(|p| p.get("name"))
                    .and_then(toml_edit::Item::as_str)
                    .ok_or_else(|| format!("{}: no [package] name", rel(root, &manifest)))?;
                workspace.members.insert(name.to_string());
            }
        }
        Ok(workspace)
    }

    /// The root manifest's text: its own package, `members`, `[workspace.dependencies]` and `[patch.*]`.
    /// Members' package names are [`Workspace::read`]'s. An unparseable manifest is an error (K2).
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let doc =
            toml_edit::ImDocument::parse(text).map_err(|error| format!("Cargo.toml: {error}"))?;
        let mut workspace = Workspace::default();
        if let Some(name) = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml_edit::Item::as_str)
        {
            workspace.members.insert(name.to_string());
        }
        if let Some(members) = doc
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(toml_edit::Item::as_array)
        {
            for member in members.iter() {
                let member = member
                    .as_str()
                    .ok_or("Cargo.toml: a workspace member is not a string")?;
                workspace.member_patterns.push(member.to_string());
            }
        }
        if let Some(deps) = doc
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(toml_edit::Item::as_table_like)
        {
            for (name, spec) in deps.iter() {
                workspace
                    .deps
                    .insert(name.to_string(), DepSource::of(name, spec));
            }
        }
        if let Some(patch) = doc.get("patch").and_then(toml_edit::Item::as_table_like) {
            for (source, table) in patch.iter() {
                let Some(table) = table.as_table_like() else {
                    continue;
                };
                let local = table
                    .iter()
                    .filter(|(_, spec)| spec.get("path").is_some())
                    .map(|(name, _)| name.to_string());
                workspace
                    .patched
                    .entry(source_key(source))
                    .or_default()
                    .extend(local);
            }
        }
        Ok(workspace)
    }

    fn first_party(&self, dep: &DepSource) -> bool {
        dep.path
            || self.members.contains(&dep.package)
            || dep.git.as_ref().is_some_and(|source| {
                self.patched
                    .get(source)
                    .is_some_and(|local| local.contains(&dep.package))
            })
    }
}

/// The manifests a `members` entry names: `dir/name`, or one `*` in its last segment (`crates/*`) over the
/// directories holding a `Cargo.toml`. Any other glob is an error (the check does not guess a member set).
fn member_manifests(root: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let (dir, last) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    let glob = |c: char| matches!(c, '*' | '?' | '[' | ']' | '{' | '}');
    if dir.contains(glob) || last.matches('*').count() > 1 || last.contains(|c| glob(c) && c != '*')
    {
        return Err(format!(
            "Cargo.toml: workspace member `{pattern}`: only one `*` in the last segment is read"
        ));
    }
    let Some((prefix, suffix)) = last.split_once('*') else {
        return Ok(vec![root.join(pattern).join("Cargo.toml")]);
    };
    let mut out = Vec::new();
    for entry in sorted_entries(&root.join(dir))? {
        let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let manifest = entry.join("Cargo.toml");
        if name.len() >= prefix.len() + suffix.len()
            && name.starts_with(prefix)
            && name.ends_with(suffix)
            && manifest.is_file()
        {
            out.push(manifest);
        }
    }
    Ok(out)
}

/// G15: the third-party crates a crate manifest depends on, as code names them (`windows-sys` is
/// `windows_sys`), from every dependency table (`[dependencies]`, `[build-dependencies]`,
/// `[dev-dependencies]` and each `[target.'cfg(..)'.*]`). A first-party crate ([`Workspace`]: a member, a
/// `path`, or a `git` source the root patches to this tree), here or through `workspace = true`, is never
/// one of them. An unreadable manifest names none.
pub(crate) fn external_crates(manifest: &str, workspace: &Workspace) -> BTreeSet<String> {
    let Ok(doc) = toml_edit::ImDocument::parse(manifest) else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    let mut group = |group: &toml_edit::Item| {
        for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
            let Some(deps) = group.get(kind).and_then(toml_edit::Item::as_table_like) else {
                continue;
            };
            for (name, spec) in deps.iter() {
                let inherited = spec
                    .get("workspace")
                    .and_then(toml_edit::Item::as_bool)
                    .unwrap_or(false);
                let first_party = if inherited {
                    workspace
                        .deps
                        .get(name)
                        .is_some_and(|dep| workspace.first_party(dep))
                } else {
                    workspace.first_party(&DepSource::of(name, spec))
                };
                if first_party {
                    continue;
                }
                out.insert(name.replace('-', "_"));
            }
        }
    };
    group(doc.as_item());
    if let Some(targets) = doc.get("target").and_then(toml_edit::Item::as_table_like) {
        for (_, target) in targets.iter() {
            group(target);
        }
    }
    out
}

/// S5: the plugin interface speaks exactly core's seven kinds: every production module under
/// `busbar-plugin-abi/src/kinds` is one of them (or the `mod.rs` that lists them).
fn foreign_kinds(root: &Path) -> Outcome {
    let dir = root.join(KINDS_DIR);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    for path in sorted_entries(&dir)? {
        let relative = rel(root, &path);
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let module = path.is_dir() || path.extension().is_some_and(|e| e == "rs");
        if !module || stem == "mod" || test_file(Path::new(&relative)) || KINDS.contains(&stem) {
            continue;
        }
        findings.push(format!(
            "{relative}: the plugin interface declares `{stem}`, which is not one of core's kinds ({}) \
             (S5 abi-kind-neutral)",
            KINDS.join(", ")
        ));
    }
    Ok(findings)
}

/// `--words <file>`: the enterprise stamps (an empty path is the list absent). Any other argument is an error: a
/// misspelled `--words` would run the check without them.
pub(crate) fn extra_words(args: &[String]) -> Result<String, String> {
    let mut words = String::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg != "--words" {
            return Err(format!(
                "unknown argument `{arg}` (usage: [--words <file>])"
            ));
        }
        let path = iter.next().ok_or("--words needs a file")?;
        if !path.is_empty() {
            words = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
        }
    }
    Ok(words)
}

/// `core-boundary [--words <file>]`.
pub(crate) fn core_boundary(root: &Path, args: &[String]) -> Outcome {
    let yaml = std::fs::read_to_string(root.join("plugins.yaml"))
        .map_err(|error| format!("plugins.yaml: {error}"))?;
    scan_core(root, &Vocab::new(&yaml, &extra_words(args)?))
}

// ---- a plugin repository ---------------------------------------------------------------------------------------

/// One `[[package]]` of a `Cargo.lock`: its line, name, source and dependency names.
#[derive(Debug, Default)]
struct LockPackage {
    line: usize,
    name: String,
    version: String,
    source: Option<String>,
    deps: Vec<String>,
}

fn quoted(value: &str) -> String {
    value
        .trim()
        .trim_matches(',')
        .trim()
        .trim_matches('"')
        .to_string()
}

fn parse_lock(text: &str) -> Vec<LockPackage> {
    let mut packages: Vec<LockPackage> = Vec::new();
    let mut in_deps = false;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            packages.push(LockPackage {
                line: index + 1,
                ..LockPackage::default()
            });
            in_deps = false;
            continue;
        }
        let Some(package) = packages.last_mut() else {
            continue;
        };
        if in_deps {
            if trimmed.starts_with(']') {
                in_deps = false;
            } else if let Some(name) = quoted(trimmed).split(' ').next() {
                package.deps.push(name.to_string());
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name = ") {
            package.name = quoted(rest);
            package.line = index + 1;
        } else if let Some(rest) = trimmed.strip_prefix("version = ") {
            package.version = quoted(rest);
        } else if let Some(rest) = trimmed.strip_prefix("source = ") {
            package.source = Some(quoted(rest));
        } else if let Some(rest) = trimmed.strip_prefix("dependencies = [") {
            in_deps = !rest.contains(']');
            for name in rest.trim_end_matches(']').split(',').map(quoted) {
                if let Some(name) = name.split(' ').next().filter(|n| !n.is_empty()) {
                    package.deps.push(name.to_string());
                }
            }
        }
    }
    packages
}

/// The repository a git source names (`git+https://host/Org/busbar-store-x.git?rev=..#..` is
/// `busbar-store-x`), and its rev.
fn git_repo(source: &str) -> Option<(String, String)> {
    let url = source.strip_prefix("git+")?;
    let (url, rev) = url.split_once('#').unwrap_or((url, ""));
    let path = url.split('?').next().unwrap_or(url);
    let repo = path.trim_end_matches('/').rsplit('/').next()?;
    Some((repo.trim_end_matches(".git").to_string(), rev.to_string()))
}

/// S9's source rule for one locked package: GetBusbar on the `MIRROR` is never a source (any case), and the
/// engine is one only as `busbar-plugin-sdk` from [`ENGINE_GIT`](super::plugin_rules::ENGINE_GIT) at
/// `?tag=sdk-v<the package's version>#<full commit>`, plus busbar-ffi beneath it (the one-unsafe-crate ruling,
/// SDK-CRATE-DESIGN §10) from the sdk's very source at the sdk's version. Those two names are held to that whatever
/// their source is, a registry or another repository included. Which commit the tag names is
/// busbar-release's `source-guard` (it asks the forge); this reads the lock alone.
fn engine_source_finding(
    package: &LockPackage,
    source: &str,
    sdk: Option<&LockPackage>,
) -> Option<String> {
    use super::plugin_rules::{ENGINE_GIT, SDK, SDK_TAG_PREFIX};
    let name = &package.name;
    let reserved = name == SDK || name == FFI;
    let Some(url) = source.strip_prefix("git+") else {
        return reserved.then(|| {
            format!(
                "{name} {} comes from {source}; its only source is git+{ENGINE_GIT} by its {SDK_TAG_PREFIX} tag",
                package.version
            )
        });
    };
    let place = url.split(['?', '#']).next().unwrap_or(url);
    let mirror = MIRROR.split_once("://").map_or(MIRROR, |(_, rest)| rest);
    if place
        .to_ascii_lowercase()
        .contains(&mirror.to_ascii_lowercase())
    {
        return Some(format!(
            "{name} comes from {source}; the mirror ({MIRROR}) is never a source"
        ));
    }
    if !reserved && git_repo(source).is_none_or(|(repo, _)| !repo.eq_ignore_ascii_case("busbar")) {
        return None;
    }
    if name == FFI {
        let Some(sdk) = sdk else {
            return Some(format!(
                "{FFI} comes from {source} with no {SDK} to stand beside"
            ));
        };
        if sdk.source.as_deref() != Some(source) || sdk.version != package.version {
            return Some(format!(
                "{FFI} {} comes from {source}; it travels with {SDK}: {} from {}",
                package.version,
                sdk.version,
                sdk.source.as_deref().unwrap_or("?")
            ));
        }
        return None;
    }
    if name != SDK {
        return Some(format!(
            "{name} comes from the engine ({source}); the engine reaches a plugin only as {SDK} (and {FFI} beneath it)"
        ));
    }
    let want = format!("git+{ENGINE_GIT}?tag={SDK_TAG_PREFIX}{}#", package.version);
    let Some(commit) = source.strip_prefix(&want) else {
        return Some(format!(
            "{SDK} {} comes from {source}; its source is {want}<commit>",
            package.version
        ));
    };
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!(
            "{SDK} {}: the locked commit `{commit}` is not a full commit id",
            package.version
        ));
    }
    None
}

/// S9 over a plugin repo's `Cargo.lock`; `own_repo` is `busbar-<kind>-<name>`.
pub(crate) fn lock_findings(lock: &str, own_repo: &str) -> Vec<String> {
    let packages = parse_lock(lock);
    // The repository's own crates have no source; neither has a vendored engine crate, which is never its own.
    let own: BTreeSet<&str> = packages
        .iter()
        .filter(|p| p.source.is_none() && !ENGINE_CRATES.contains(&p.name.as_str()))
        .map(|p| p.name.as_str())
        .collect();
    // The sdk the lock resolved from a source: busbar-ffi travels with it.
    let sdk = packages
        .iter()
        .find(|p| p.name == super::plugin_rules::SDK && p.source.is_some());
    let mut findings = Vec::new();
    let mut revs: BTreeMap<String, usize> = BTreeMap::new();
    for package in &packages {
        let at = format!("Cargo.lock:{}", package.line);
        if package.source.is_none() {
            if ENGINE_CRATES.contains(&package.name.as_str()) {
                findings.push(format!(
                    "{at}: {} has no source: a vendored or path copy of an engine crate is never the \
                     repository's own (S9 plugin-deps)",
                    package.name
                ));
            }
            for dep in &package.deps {
                let engine = dep.starts_with("busbar-") || dep == "plugin-loader";
                if engine
                    && !own.contains(dep.as_str())
                    && !PLUGIN_ENGINE_DEPS.contains(&dep.as_str())
                {
                    findings.push(format!(
                        "{at}: {} depends on {dep}; a plugin's engine dependencies are {} (S9 plugin-deps)",
                        package.name,
                        PLUGIN_ENGINE_DEPS.join(", ")
                    ));
                }
            }
        }
        if NEVER_IN_PLUGIN.contains(&package.name.as_str()) {
            findings.push(format!(
                "{at}: {} is in the plugin's graph (S9 plugin-deps)",
                package.name
            ));
        }
        if let Some(finding) = package
            .source
            .as_deref()
            .and_then(|source| engine_source_finding(package, source, sdk))
        {
            findings.push(format!("{at}: {finding} (S9 plugin-deps)"));
        }
        if let Some((repo, rev)) = package.source.as_deref().and_then(git_repo) {
            if repo == "busbar" {
                revs.entry(rev).or_insert(package.line);
            } else if is_plugin_crate(&repo) && repo != own_repo {
                findings.push(format!(
                    "{at}: {} comes from another plugin's repository, {repo} (S9 plugin-deps)",
                    package.name
                ));
            }
        }
    }
    if revs.len() > 1 {
        let list: Vec<String> = revs
            .iter()
            .map(|(rev, line)| format!("{rev} (Cargo.lock:{line})"))
            .collect();
        findings.push(format!(
            "Cargo.lock: engine crates at {} revs: {}; one engine rev per plugin (S9 plugin-deps)",
            revs.len(),
            list.join(", ")
        ));
    }
    findings
}

/// The `[package]` name of a `Cargo.toml`.
fn package_name(manifest: &str) -> Option<String> {
    let doc = toml_edit::ImDocument::parse(manifest).ok()?;
    doc.get("package")?.get("name")?.as_str().map(str::to_owned)
}

/// Whether a `Cargo.toml` declares the filesystem need: `needs = [.. "filesystem" ..]` under
/// `[package.metadata.busbar]`.
pub(crate) fn declares_fs_need(manifest: &str) -> bool {
    let Ok(doc) = toml_edit::ImDocument::parse(manifest) else {
        return false;
    };
    ["package", "metadata", "busbar", "needs"]
        .into_iter()
        .try_fold(doc.as_item(), |item, key| item.get(key))
        .and_then(toml_edit::Item::as_array)
        .is_some_and(|needs| needs.iter().any(|need| need.as_str() == Some(FS_NEED)))
}

/// S7 over one plane source file: the fixed authn words, and each issuer entry's protected-resource paths.
pub(crate) fn plane_auth_hits(file: &syn::File, issuers: &[Issuer]) -> Vec<(usize, String)> {
    let mut words = word_list(&PLANE_AUTH_WORDS);
    for path in issuers.iter().flat_map(|issuer| &issuer.resource_paths) {
        words.insert(normalize(path), path.clone());
    }
    let toks = production_live(file);
    let mut hits = Vec::new();
    for (line, text) in &toks {
        if text.starts_with("AUTH_") {
            hits.push((*line, format!("the authn item `{text}`")));
            continue;
        }
        for word in listed_in(&words_of(text), &words, &[]) {
            hits.push((*line, format!("the authn word `{word}` in `{text}`")));
        }
    }
    hits.extend(field_auth(file));
    hits
}

/// `<expr>.auth` (the plane request's retired `auth` field) in production code.
fn field_auth(file: &syn::File) -> Vec<(usize, String)> {
    struct Fields(Vec<(usize, String)>);
    impl<'ast> Visit<'ast> for Fields {
        fn visit_item(&mut self, item: &'ast Item) {
            if !is_test(item_attrs(item)) {
                visit::visit_item(self, item);
            }
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            if !is_test(&node.attrs) {
                visit::visit_impl_item_fn(self, node);
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if matches!(&node.member, syn::Member::Named(id) if id == "auth") {
                self.0.push((
                    node.member.span().start().line,
                    "reads the request's `.auth`".to_string(),
                ));
            }
            visit::visit_expr_field(self, node);
        }
    }
    let mut scan = Fields(Vec::new());
    scan.visit_file(file);
    scan.0
}

/// S8 over one auth source file: plane names and words, `plane`, `route`.
pub(crate) fn auth_plane_hits(
    file: &syn::File,
    planes: &BTreeMap<String, String>,
) -> Vec<(usize, String)> {
    let mut list = planes.clone();
    list.extend(word_list(&AUTH_NEVER));
    let mut hits = Vec::new();
    for (line, text) in production_live(file) {
        for word in listed_in(&words_of(&text), &list, &[]) {
            hits.push((line, format!("the plane word `{word}` in `{text}`")));
        }
    }
    hits
}

fn walk_repo(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Cargo's own output, not a source module that happens to be named `target`.
        if name == ".git" || super::no_sonic_rs::is_cargo_target_dir(dir, dir, &path)? {
            continue;
        }
        if path.is_dir() {
            walk_repo(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// The modules (`#[path = ".."]`) and `include!`d files a source's production code takes by a path that climbs
/// (`../`): `(line, path)`.
fn climbing_sources(file: &syn::File) -> Vec<(usize, String)> {
    struct Climbs(Vec<(usize, String)>);
    impl Climbs {
        fn note(&mut self, line: usize, path: String) {
            if path.split('/').any(|part| part == "..") {
                self.0.push((line, path));
            }
        }
    }
    impl<'ast> Visit<'ast> for Climbs {
        fn visit_item(&mut self, item: &'ast Item) {
            if !is_test(item_attrs(item)) {
                visit::visit_item(self, item);
            }
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            if !is_test(&node.attrs) {
                visit::visit_impl_item_fn(self, node);
            }
        }
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            if let Some(path) = path_attr(&module.attrs).filter(|_| module.content.is_none()) {
                self.note(module.ident.span().start().line, path);
            }
            visit::visit_item_mod(self, module);
        }
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            let include = node
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "include");
            match node.parse_body::<syn::LitStr>() {
                Ok(path) if include => self.note(path.span().start().line, path.value()),
                _ => {
                    visit_macro_code(&node.tokens, self);
                }
            }
            visit::visit_macro(self, node);
        }
    }
    let mut scan = Climbs(Vec::new());
    scan.visit_file(file);
    scan.0
}

/// The `[lib]` and `[[bin]]` paths a `Cargo.toml` states for its shipped crate roots. A `[[bin]]` in the
/// `fuzz_targets/` of a package marked `cargo-fuzz = true` is a fuzz harness and ships nowhere.
pub(crate) fn crate_roots(manifest: &str) -> Vec<String> {
    let Ok(doc) = toml_edit::ImDocument::parse(manifest) else {
        return Vec::new();
    };
    let path = |target: &dyn toml_edit::TableLike| {
        target
            .get("path")
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned)
    };
    let lib = doc.get("lib").and_then(toml_edit::Item::as_table_like);
    let bin = doc.get("bin");
    let tables = bin
        .and_then(toml_edit::Item::as_array_of_tables)
        .into_iter()
        .flat_map(toml_edit::ArrayOfTables::iter)
        .filter_map(|bin| path(bin));
    // `bin = [{ .. }]`, the same table inline.
    let inline = bin
        .and_then(toml_edit::Item::as_array)
        .into_iter()
        .flat_map(toml_edit::Array::iter)
        .filter_map(toml_edit::Value::as_inline_table)
        .filter_map(|bin| path(bin));
    let fuzz = doc
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("cargo-fuzz"))
        .and_then(toml_edit::Item::as_bool)
        == Some(true);
    let harness = |bin: &str| fuzz && Path::new(bin).parent() == Some(Path::new("fuzz_targets"));
    lib.and_then(path)
        .into_iter()
        .chain(tables.chain(inline).filter(|bin| !harness(bin)))
        .collect()
}

/// S7-S10 over one plugin repository checkout.
pub(crate) fn scan_plugin_repo(repo: &Path, vocab: &Vocab) -> Outcome {
    let mut paths = Vec::new();
    walk_repo(repo, &mut paths)?;
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", rel(repo, path)))
    };
    let sources = shipped_sources(repo, &paths)?;
    // Whether `target`, stated in the file `from`, is one of them.
    let is_shipped = |from: &Path, target: &str| {
        let dir = from.parent().unwrap_or(repo);
        let file = super::normalize(&dir.join(target));
        sources.iter().any(|(path, _)| *path == file)
    };
    let mut findings = Vec::new();
    let mut names = Vec::new();
    let mut fs_need = false;
    for path in paths.iter().filter(|p| p.ends_with("Cargo.toml")) {
        let text = read(path)?;
        names.extend(package_name(&text));
        fs_need |= declares_fs_need(&text);
        for target in crate_roots(&text) {
            if !is_shipped(path, &target) {
                findings.push(format!(
                    "{}: the crate root `{target}` is no shipped source of this repository, so no rule reads \
                     it; keep it under `src` (S7-S10 shipped sources)",
                    rel(repo, path)
                ));
            }
        }
    }
    let own = names
        .iter()
        .filter(|name| is_plugin_crate(name))
        .map(|name| name.trim_end_matches("-plugin"))
        .min_by_key(|name| name.len())
        .ok_or("no busbar-<kind>-<name> package in the repository")?
        .to_string();
    let kind = own.split('-').nth(1).unwrap_or("").to_string();
    if kind == "auth" {
        for path in paths.iter().filter(|p| p.ends_with("Cargo.toml")) {
            if let Some(name) = package_name(&read(path)?) {
                if vocab
                    .issuers
                    .iter()
                    .any(|issuer| name.ends_with(&issuer.server_crate))
                {
                    findings.push(format!(
                        "{}: an auth repo carries the crate `{name}`; core serves the authorization \
                         server, never a plugin (S9 plugin-deps)",
                        rel(repo, path)
                    ));
                }
            }
        }
    }
    let lock = repo.join("Cargo.lock");
    if lock.is_file() {
        findings.extend(lock_findings(&read(&lock)?, &own));
    } else {
        findings.push(
            "Cargo.lock: missing; the S9 lock rules cannot be checked (S9 plugin-deps)".to_string(),
        );
    }
    // The repository, not one file of it, states `D_SERVE_PUBLIC` with a path core serves.
    let mut serves: Option<String> = None;
    let mut serves_path = false;
    for (path, text) in &sources {
        let relative = rel(repo, path);
        if !fs_need {
            for line in fs_lines(text) {
                findings.push(format!(
                    "{relative}:{line}: file access, and no manifest declares the `{FS_NEED}` need \
                     (S10 fs-by-capability, §15 rule 9)"
                ));
            }
        }
        let file = match syn::parse_file(text) {
            Ok(file) if is_test(&file.attrs) => continue,
            Ok(file) => file,
            Err(error) => {
                findings.push(format!("{relative}: syn: {error}"));
                continue;
            }
        };
        for (line, target) in climbing_sources(&file) {
            if !is_shipped(path, &target) {
                findings.push(format!(
                    "{relative}:{line}: compiles `{target}`, no shipped source of this repository, so no rule \
                     reads it; keep it under `src` (S7-S10 shipped sources)"
                ));
            }
        }
        let payload = relative.split('/').any(|part| {
            let stem = part.strip_suffix(".rs").unwrap_or(part);
            PAYLOAD_MODULES
                .iter()
                .any(|p| stem == *p || stem.ends_with(&format!("_{p}")))
        });
        let hits: Vec<(usize, String, &str)> = match kind.as_str() {
            "plane" if !payload => plane_auth_hits(&file, &vocab.issuers)
                .into_iter()
                .map(|(line, note)| (line, note, "S7 planes-no-auth"))
                .collect(),
            "auth" => auth_plane_hits(&file, &vocab.planes)
                .into_iter()
                .map(|(line, note)| (line, note, "S8 auth-no-planes"))
                .collect(),
            _ => Vec::new(),
        };
        for (line, note, rule) in hits {
            findings.push(format!("{relative}:{line}: {note} ({rule})"));
        }
        if kind == "auth" {
            for (line, text) in production_live(&file) {
                if text == SERVE_PUBLIC && serves.is_none() {
                    serves = Some(format!("{relative}:{line}"));
                }
                serves_path |= text.contains('"')
                    && vocab
                        .issuers
                        .iter()
                        .flat_map(|issuer| &issuer.server_paths)
                        .any(|p| text.contains(p.as_str()));
            }
        }
    }
    if let Some(at) = serves.filter(|_| serves_path) {
        findings.push(format!(
            "{at}: an auth plugin states `{SERVE_PUBLIC}` with a well-known authorization-server path; core \
             serves it (S9 plugin-deps)"
        ));
    }
    Ok(findings)
}

/// `plugin-boundary <repo-dir> [--words <file>]`: the plane names come from core's `plugins.yaml`.
pub(crate) fn plugin_boundary(root: &Path, args: &[String]) -> Outcome {
    let dir = args
        .first()
        .filter(|arg| !arg.starts_with("--"))
        .ok_or("plugin-boundary <repo-dir> [--words <file>]: the repo dir comes first")?;
    let yaml = std::fs::read_to_string(root.join("plugins.yaml"))
        .map_err(|error| format!("plugins.yaml: {error}"))?;
    let vocab = Vocab::new(&yaml, &extra_words(&args[1..])?);
    // Absolute: a source is matched to the paths other sources state by its whole path.
    let repo = std::fs::canonicalize(dir).map_err(|error| format!("{dir}: {error}"))?;
    scan_plugin_repo(&repo, &vocab)
}
