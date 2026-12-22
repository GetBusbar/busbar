// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `one-codec` (SDKCRATE, owner ruling "plugins read and write to the ABI; core does the exact same"): the
//! ABI is defined once, in the sdk (`crates/busbar-plugin-sdk`, before the split `crates/busbar-plugin-abi`
//! and `crates/busbar-ffi`), and core uses those names and codecs. A second definition outside the sdk is a
//! finding:
//!
//! 1. an integer `const` whose name and value are an sdk ABI number (a tag, flag, code or bound the sdk names:
//!    `NAME: <int> = <literal>;` or a kind block's `NAME = <literal>;`). Only names with an underscore are
//!    compared, so a short generic word (`GET`, `LIMIT`) that happens to share a value is not one;
//! 2. a `#[repr(C)]` struct with the name of an sdk record (a `#[repr(C)]` struct or a kind block's pod): a
//!    record layout restated;
//! 3. a `#[repr(C)]` struct whose name ends in `Head`: a call head built by hand, where the sdk's
//!    `<kind>::pack::<method>` is the one host-side call encoder.
//!
//! The scan reads tokens, not text: comments, doc text and string literals are not code. A file that does not
//! lex is a finding, so no file is skipped silently. `crates/busbar-plugin-test` is not scanned: it is being
//! dissolved into the conformance runner, whose own crate is scanned. The scanner fixtures under
//! this crate's `tests/fixtures` are scanner input, not core.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

use super::{no_sonic_rs::is_cargo_target_dir, rel, sorted_entries, Outcome};

/// The sdk's source trees, relative to the repository root (whichever exist).
pub(crate) const SDK: [&str; 3] = [
    "crates/busbar-plugin-sdk",
    "crates/busbar-plugin-abi",
    "crates/busbar-ffi",
];

/// The first-party trees scanned for core code, each a top-level directory written as a path.
const TREES: [&str; 6] = ["crates/", "dist/", "tools/", "fuzz/", "ci/", "testing/"];

/// Paths under the trees that are not core code (see the module text).
const NOT_CORE: [&str; 2] = [
    "crates/busbar-plugin-test",
    "tools/ci-checks/tests/fixtures",
];

/// The integer types an ABI number is written with.
const INT_TYPES: [&str; 12] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

/// What the sdk names: its integer numbers (a name may carry a different value in each kind) and its records
/// (the `#[repr(C)]` structs and the kind blocks' pods).
#[derive(Default)]
pub(crate) struct Alphabet {
    pub(crate) numbers: BTreeMap<String, BTreeSet<u128>>,
    pub(crate) structs: BTreeSet<String>,
}

pub(crate) fn one_codec(root: &Path) -> Outcome {
    let mut alphabet = Alphabet::default();
    let mut sdk_files = Vec::new();
    for dir in SDK {
        let dir = root.join(dir);
        if dir.is_dir() {
            rust_files(root, &dir, &[], &mut sdk_files)?;
        }
    }
    if sdk_files.is_empty() {
        return Err(format!("no sdk source under {}", SDK.join(", ")));
    }
    for file in &sdk_files {
        let path = rel(root, file);
        let text = std::fs::read_to_string(file).map_err(|error| format!("{path}: {error}"))?;
        let tokens = TokenStream::from_str(&text)
            .map_err(|error| format!("{path}: does not lex: {error}"))?;
        learn(tokens, &mut alphabet);
    }
    let mut skipped: Vec<&str> = SDK.to_vec();
    skipped.extend(NOT_CORE);
    let mut files = Vec::new();
    for dir in TREES {
        let dir = root.join(dir);
        if dir.is_dir() {
            rust_files(root, &dir, &skipped, &mut files)?;
        }
    }
    let mut findings = Vec::new();
    for file in files {
        let path = rel(root, &file);
        let text = std::fs::read_to_string(&file).map_err(|error| format!("{path}: {error}"))?;
        findings.extend(file_findings(&path, &text, &alphabet));
    }
    Ok(findings)
}

/// Every `.rs` file under `dir`, in path order, skipping build output and the `skipped` paths.
fn rust_files(
    root: &Path,
    dir: &Path,
    skipped: &[&str],
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let at = rel(root, &path);
        if skipped
            .iter()
            .any(|skip| at == *skip || at.starts_with(&format!("{skip}/")))
        {
            continue;
        }
        if path.is_dir() {
            if !path.file_name().is_some_and(|name| name == ".git")
                && !is_cargo_target_dir(root, dir, &path)?
            {
                rust_files(root, &path, skipped, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// One core file's findings. `path` is only for the text.
pub(crate) fn file_findings(path: &str, text: &str, alphabet: &Alphabet) -> Vec<String> {
    match TokenStream::from_str(text) {
        Ok(tokens) => {
            let mut findings = Vec::new();
            scan(tokens, alphabet, path, &mut findings);
            findings
        }
        Err(error) => vec![format!(
            "{path}: does not lex ({error}); the one-codec scan reads every file"
        )],
    }
}

/// An ABI-shaped name: upper snake case with at least one underscore.
fn abi_name(name: &str) -> bool {
    name.contains('_')
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// An integer literal's value: decimal, `0x`, `0o` or `0b`, with `_` separators and an integer suffix.
pub(crate) fn int_value(literal: &str) -> Option<u128> {
    let mut text: String = literal.chars().filter(|c| *c != '_').collect();
    // No hex digit is `u` or `i`, so a literal that ends in a type name ends in its suffix.
    if let Some(suffix) = INT_TYPES
        .iter()
        .find(|suffix| text.len() > suffix.len() && text.ends_with(*suffix))
    {
        text.truncate(text.len() - suffix.len());
    }
    if let Some(hex) = text.strip_prefix("0x") {
        u128::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = text.strip_prefix("0o") {
        u128::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = text.strip_prefix("0b") {
        u128::from_str_radix(bin, 2).ok()
    } else {
        text.parse().ok()
    }
}

fn is_punct(token: Option<&TokenTree>, ch: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == ch)
}

/// A lone `:` (a type annotation, not half of a `::` path).
fn is_colon(token: Option<&TokenTree>) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Alone)
}

fn ident(token: Option<&TokenTree>) -> Option<String> {
    match token {
        Some(TokenTree::Ident(ident)) => Some(ident.to_string()),
        _ => None,
    }
}

fn int_literal(token: Option<&TokenTree>) -> Option<u128> {
    match token {
        Some(TokenTree::Literal(literal)) => int_value(&literal.to_string()),
        _ => None,
    }
}

/// `NAME: <int> = <literal> ;` at `at` (the name's index): the value.
fn typed_number(level: &[TokenTree], at: usize) -> Option<u128> {
    if !is_colon(level.get(at + 1)) {
        return None;
    }
    let ty = ident(level.get(at + 2))?;
    if !INT_TYPES.contains(&ty.as_str()) || !is_punct(level.get(at + 3), '=') {
        return None;
    }
    let value = int_literal(level.get(at + 4))?;
    is_punct(level.get(at + 5), ';').then_some(value)
}

/// `NAME = <literal> ;` at `at` (a kind block's tag): the value.
fn bare_number(level: &[TokenTree], at: usize) -> Option<u128> {
    if !is_punct(level.get(at + 1), '=') || is_punct(level.get(at + 2), '=') {
        return None;
    }
    let value = int_literal(level.get(at + 2))?;
    is_punct(level.get(at + 3), ';').then_some(value)
}

/// Records every number and struct name of one sdk file, inside macro bodies too.
pub(crate) fn learn(tokens: TokenStream, alphabet: &mut Alphabet) {
    learn_level(tokens, false, alphabet);
}

/// One token level. `pods`: the level is a kind block's `pods { .. }` body, whose every struct is a record
/// (the macro writes their `#[repr(C)]`); elsewhere a struct is a record when it is `#[repr(C)]`.
fn learn_level(tokens: TokenStream, pods: bool, alphabet: &mut Alphabet) {
    let level: Vec<TokenTree> = tokens.into_iter().collect();
    let mut repr = false;
    for (at, token) in level.iter().enumerate() {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                if let Some(TokenTree::Group(attr)) = level.get(at + 1) {
                    if attr.delimiter() == Delimiter::Bracket && repr_c(&attr.stream()) {
                        repr = true;
                    }
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => repr = false,
            TokenTree::Group(group) => {
                if group.delimiter() == Delimiter::Brace {
                    repr = false;
                }
                let block = ident(at.checked_sub(1).and_then(|before| level.get(before)));
                let into_pods =
                    group.delimiter() == Delimiter::Brace && block.as_deref() == Some("pods");
                learn_level(group.stream(), into_pods, alphabet);
            }
            TokenTree::Ident(word) => {
                let word = word.to_string();
                if word == "struct" {
                    if let Some(name) = ident(level.get(at + 1)) {
                        if pods || repr {
                            alphabet.structs.insert(name);
                        }
                    }
                    repr = false;
                } else if abi_name(&word) {
                    if let Some(value) =
                        typed_number(&level, at).or_else(|| bare_number(&level, at))
                    {
                        alphabet.numbers.entry(word).or_default().insert(value);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether a `#[...]` attribute's bracket body is `repr(C ...)`.
fn repr_c(body: &TokenStream) -> bool {
    let mut tokens = body.clone().into_iter();
    match (tokens.next(), tokens.next()) {
        (Some(TokenTree::Ident(word)), Some(TokenTree::Group(args)))
            if word == "repr" && args.delimiter() == Delimiter::Parenthesis =>
        {
            args.stream()
                .into_iter()
                .any(|arg| matches!(arg, TokenTree::Ident(arg) if arg == "C"))
        }
        _ => false,
    }
}

fn scan(tokens: TokenStream, alphabet: &Alphabet, path: &str, findings: &mut Vec<String>) {
    let level: Vec<TokenTree> = tokens.into_iter().collect();
    let mut repr = false;
    for (at, token) in level.iter().enumerate() {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                if let Some(TokenTree::Group(attr)) = level.get(at + 1) {
                    if attr.delimiter() == Delimiter::Bracket && repr_c(&attr.stream()) {
                        repr = true;
                    }
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => repr = false,
            TokenTree::Group(group) => {
                if group.delimiter() == Delimiter::Brace {
                    repr = false;
                }
                if group.delimiter() != Delimiter::Bracket
                    || !is_punct(at.checked_sub(1).and_then(|before| level.get(before)), '#')
                {
                    scan(group.stream(), alphabet, path, findings);
                }
            }
            TokenTree::Ident(word) if word == "const" => {
                let Some(name) = ident(level.get(at + 1)) else {
                    continue;
                };
                if !abi_name(&name) {
                    continue;
                }
                let Some(value) = typed_number(&level, at + 1) else {
                    continue;
                };
                if alphabet
                    .numbers
                    .get(&name)
                    .is_some_and(|values| values.contains(&value))
                {
                    let line = level[at + 1].span().start().line;
                    findings.push(format!(
                        "{path}:{line}: `{name}` = {value} restates an sdk ABI number; name the sdk's own \
                         (one alphabet, one codec)"
                    ));
                }
            }
            TokenTree::Ident(word) if word == "struct" && repr => {
                repr = false;
                let Some(name) = ident(level.get(at + 1)) else {
                    continue;
                };
                let line = level[at + 1].span().start().line;
                if alphabet.structs.contains(&name) {
                    findings.push(format!(
                        "{path}:{line}: `#[repr(C)] struct {name}` restates an sdk record layout; use the sdk's \
                         (one alphabet, one codec)"
                    ));
                } else if name.ends_with("Head") {
                    findings.push(format!(
                        "{path}:{line}: `#[repr(C)] struct {name}` is a call head built by hand; the sdk's \
                         `<kind>::pack::<method>` is the one call encoder (one alphabet, one codec)"
                    ));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "one_codec_tests.rs"]
mod one_codec_tests;
