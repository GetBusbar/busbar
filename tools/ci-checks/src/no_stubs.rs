// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-stubs` (RULES A.5/A.6, busbar#284): a stub or a skipped test is not a finished one, so no first-party
//! Rust file under `crates/` or the repo's utility crates invokes `todo!` or `unimplemented!`, and no file under `crates/`
//! carries `#[ignore]` (also through `cfg_attr`), with one exception: the cost-measurement tests that a named
//! CI job runs explicitly (NO-SKIP-CIJOBS) are listed in [`ALLOWED_IGNORES`], each file for the stated number
//! of tests. The list only shrinks: an entry whose file holds no ignore any more is itself a finding.
//!
//! The scan reads tokens, not text: a comment, a doc comment or a string literal that spells `todo!(` is not a
//! use, and a stub inside a macro body is found. A file that does not lex is scanned line by line instead, so
//! it is never skipped.

use std::path::Path;
use std::str::FromStr;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{rel, sorted_entries, Outcome};

/// The trees scanned for stub macros: `crates` and the utility tree that holds this checker crate (the first
/// component of this file's workspace-relative path).
fn stub_roots() -> [&'static str; 2] {
    ["crates", file!().split('/').next().unwrap_or_default()]
}

/// The trees scanned for ignored tests.
const IGNORE_ROOTS: [&str; 1] = ["crates"];

/// The stub macros.
const STUBS: [&str; 2] = ["todo", "unimplemented"];

/// The ignores a named CI job runs explicitly (the three cost measurements, run by NO-SKIP-CIJOBS): the file
/// and how many ignored tests it may hold.
pub(crate) const ALLOWED_IGNORES: [(&str, usize); 3] = [
    ("crates/busbar-kernel/src/channels/carrier_tests.rs", 1),
    (
        "crates/busbar-kernel/src/plane_driver/tests/port_observations_tests.rs",
        1,
    ),
    (
        "crates/busbar/src/root/plane_node/terminal_book_tests.rs",
        1,
    ),
];

/// One finding class on one line.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Stub(&'static str),
    Ignore,
}

pub(crate) fn no_stubs(root: &Path) -> Outcome {
    let mut findings = Vec::new();
    let mut ignores_seen = vec![0usize; ALLOWED_IGNORES.len()];
    for top in stub_roots() {
        let dir = root.join(top);
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_sources(&dir, &mut files)?;
        for file in files {
            let path = rel(root, &file);
            let text =
                std::fs::read_to_string(&file).map_err(|error| format!("{path}: {error}"))?;
            let ignores_apply = IGNORE_ROOTS.contains(&top);
            let mut ignore_lines = Vec::new();
            for (line, kind) in scan(&text) {
                match kind {
                    Kind::Stub(name) => findings.push(format!(
                        "{path}:{line}: `{name}!` is a stub (RULES A.5, busbar#284); write the code or delete the test"
                    )),
                    Kind::Ignore if ignores_apply => ignore_lines.push(line),
                    Kind::Ignore => {}
                }
            }
            let allowed = ALLOWED_IGNORES.iter().position(|(name, _)| *name == path);
            let cap = allowed.map_or(0, |at| ALLOWED_IGNORES[at].1);
            if let Some(at) = allowed {
                ignores_seen[at] = ignore_lines.len();
            }
            for line in ignore_lines.into_iter().skip(cap) {
                findings.push(format!(
                    "{path}:{line}: `#[ignore]` skips a test (RULES A.6, busbar#284); make it run, or delete it"
                ));
            }
        }
    }
    for ((path, _), seen) in ALLOWED_IGNORES.iter().zip(ignores_seen) {
        if seen == 0 {
            findings.push(format!(
                "{}: ALLOWED_IGNORES entry `{path}` is stale (the file holds no #[ignore] any more); delete the entry",
                file!()
            ));
        }
    }
    Ok(findings)
}

/// The stub findings of one file's text, as `path:line: ...` lines (ignores are judged by [`no_stubs`]).
#[cfg(test)]
pub(crate) fn findings_for(path: &str, text: &str) -> Vec<String> {
    scan(text)
        .into_iter()
        .filter_map(|(line, kind)| match kind {
            Kind::Stub(name) => Some(format!("{path}:{line}: `{name}!` is a stub")),
            Kind::Ignore => None,
        })
        .collect()
}

/// Every `.rs` file under `dir`, in path order, skipping build output.
fn rust_sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            if !path.file_name().is_some_and(|name| name == "target") {
                rust_sources(&path, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The (line, kind) of every stub macro call and `ignore` attribute in a source.
fn scan(text: &str) -> Vec<(usize, Kind)> {
    let mut hits = Vec::new();
    match TokenStream::from_str(text) {
        Ok(tokens) => walk(tokens, &mut hits),
        Err(_) => {
            for (index, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                for name in STUBS {
                    if code.contains(&format!("{name}!")) {
                        hits.push((index + 1, Kind::Stub(stub_name(name))));
                    }
                }
                if code.contains("#[ignore")
                    || (code.contains("cfg_attr") && code.contains("ignore"))
                {
                    hits.push((index + 1, Kind::Ignore));
                }
            }
        }
    }
    hits
}

fn stub_name(name: &str) -> &'static str {
    STUBS
        .into_iter()
        .find(|stub| *stub == name)
        .unwrap_or("todo")
}

fn walk(tokens: TokenStream, hits: &mut Vec<(usize, Kind)>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Ident(ident) => {
                let next_bang =
                    matches!(trees.get(at + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!');
                if next_bang {
                    if let Some(name) = STUBS.into_iter().find(|stub| ident == stub) {
                        hits.push((ident.span().start().line, Kind::Stub(name)));
                    }
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                // `#[...]` or `#![...]`: the attribute body is the next bracket group.
                let group = trees[at + 1..].iter().take(2).find_map(|tree| match tree {
                    TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                        Some(group)
                    }
                    _ => None,
                });
                if let Some(group) = group {
                    if is_ignore(group.stream()) {
                        hits.push((punct.span().start().line, Kind::Ignore));
                    }
                }
            }
            TokenTree::Group(group) => walk(group.stream(), hits),
            _ => {}
        }
    }
}

/// Whether an attribute body is `ignore`, `ignore = ".."`, or a `cfg_attr(.., ignore)`.
fn is_ignore(body: TokenStream) -> bool {
    let mut tokens = body.into_iter();
    match tokens.next() {
        Some(TokenTree::Ident(ident)) if ident == "ignore" => true,
        Some(TokenTree::Ident(ident)) if ident == "cfg_attr" => {
            matches!(tokens.next(), Some(TokenTree::Group(group)) if mentions_ignore(group.stream()))
        }
        _ => false,
    }
}

fn mentions_ignore(stream: TokenStream) -> bool {
    stream.into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => ident == "ignore",
        TokenTree::Group(group) => mentions_ignore(group.stream()),
        _ => false,
    })
}
