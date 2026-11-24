// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! YAML GOLDENS (YAML-3.0-MOVE ruling 3): what busbar's config reader makes of every input of the
//! YAML corpus, frozen in `fixtures/yaml_goldens.txt`, so that a parser upgrade is a visible diff
//! instead of a silent change of meaning.
//!
//! The goldens are generated in CI from the parser busbar ships when they are written (the
//! serde-saphyr and granit-parser forks, before the move to the published crate), with the
//! pipeline id in the file's header; after the move the same test compares the published parser
//! against them. The forks are deleted only after the goldens are committed and green on the
//! published crate.
//!
//! Two modes, one test (`yaml_goldens`):
//! - `BUSBAR_YAML_GOLDENS_WRITE=1`: read the corpus (each read twice: a read whose two outcomes
//!   differ is written `unstable`, never pinned) and write the goldens to
//!   `BUSBAR_YAML_GOLDENS_OUT` (default: the committed file), recording `CI_PIPELINE_ID`,
//!   `CI_COMMIT_SHA` and the serde-saphyr row of the root `Cargo.lock`.
//! - otherwise: compare, and fail listing every input whose outcome differs from its golden
//!   (less the [`ACCEPTED`] differences, each with its reason). While the committed file holds no
//!   rows (the pending placeholder) the comparison is SKIPPED with the reason printed.
//!
//! Three reads per input, all through `busbar_contract::yaml` (so the printable-set refusal and
//! the error path are part of the outcome):
//! - `untyped`: `yaml::from_str::<Value>`;
//! - `deploy`: `deploy_from_deserializer` under the llm plane's grammar (what `deploy_from_yaml_str`
//!   reads a config.yaml into);
//! - `catalog`: `providers::catalog` (what a providers.yaml is read into).
//!
//! The canonical form of an outcome (one line, stable, diff-friendly):
//! - accepted, untyped: the tree in the canonical form of busbar-contract
//!   `tests/yaml_vectors/expected.tsv` (mappings sorted by key) when at most [`SHOWN`] characters,
//!   else `fnv64:<hex> chars:<n>` of that form;
//! - accepted, typed: `fnv64:<hex> lines:<n>` of the value's pretty `Debug` lines, sorted (its
//!   maps are `HashMap`s; redacted fields print as redacted);
//! - refused: `refused <category> at <line>:<column>` (or `at -`), then ` path=<path>` when below
//!   the root, then ` message="<text>"` only when the category is `message` (a reader's own
//!   refusal, whose text is the refusal); the parser's own wording is never pinned.
//!
//! An input is keyed by its name and the FNV-1a 64 hash of its text. A repository file edited
//! after the goldens were written is `stale` (listed, not compared); a file added since is
//! `unpinned` (listed). The 1,141 recorded 1.5.5 inputs are a committed fixture: one of them stale
//! or missing fails the test.
//!
//! The corpus: every `*.yaml` / `*.yml` file in the repository (build output and VCS directories
//! skipped), every fenced ```yaml / ```yml block in a `*.md` file, and the 1,141 recorded 1.5.5
//! config-surface inputs (busbar-contract
//! `tests/fixtures/yaml_1_5_5/serde_yaml_ng-0.10.0-config-surface.jsonl`).

use std::collections::BTreeMap;
use std::fmt::{Debug, Write as _};
use std::path::{Path, PathBuf};

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::yaml::{self, Value};

/// The committed goldens, relative to this crate.
const GOLDENS: &str = "src/config/tests/fixtures/yaml_goldens.txt";

/// The longest untyped canonical form written out in full.
const SHOWN: usize = 160;

/// The three reads, in file order.
const READS: [&str; 3] = ["untyped", "deploy", "catalog"];

/// Differences from the goldens accepted on purpose: (input name, read, why). Each names the ruling
/// or the change that makes the new reading the intended one.
const ACCEPTED: &[(&str, &str, &str)] = &[];

const SURFACE: &str =
    "crates/busbar-contract/tests/fixtures/yaml_1_5_5/serde_yaml_ng-0.10.0-config-surface.jsonl";
const SURFACE_PREFIX: &str = "1.5.5-surface:";

// ---- Canonical forms ----

/// FNV-1a, 64 bits: a stable key for a text across processes and platforms.
fn fnv64(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn canonical(value: &Value) -> String {
    let mut out = String::new();
    render(value, &mut out);
    out
}

fn render(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(i) => {
            let _ = write!(out, "{}", i128::from(*i));
        }
        Value::Float(f) if f.is_nan() => out.push_str(".nan"),
        Value::Float(f) if f.is_infinite() => {
            out.push_str(if f.is_sign_negative() {
                "-.inf"
            } else {
                ".inf"
            });
        }
        Value::Float(f) => {
            let _ = write!(out, "{f:?}");
        }
        Value::Text(s) => quote(s, out),
        Value::Bytes(b) => {
            out.push_str("!!binary ");
            for byte in b {
                let _ = write!(out, "{byte:02x}");
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                render(item, out);
            }
            out.push(']');
        }
        Value::Map(pairs) => {
            let mut entries: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (canonical(k), canonical(v)))
                .collect();
            entries.sort();
            out.push('{');
            for (n, (k, v)) in entries.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{k}: {v}");
            }
            out.push('}');
        }
        Value::Tag(id, inner) => {
            let name = yaml::tag_name(*id).unwrap_or_else(|| format!("!<{id}>"));
            let _ = write!(out, "{name} ");
            render(inner, out);
        }
        other => {
            let _ = write!(out, "{other:?}");
        }
    }
}

/// `s` double-quoted: printable ASCII literal except `"` and `\`, every other character
/// `\u{hex}`, so a golden line never holds a tab, a newline or an invisible character.
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            other => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    out.push('"');
}

fn refusal(error: &yaml::Error) -> String {
    let mut out = format!("refused {}", error.category());
    match error.location() {
        Some(at) => {
            let _ = write!(out, " at {}:{}", at.line(), at.column());
        }
        None => out.push_str(" at -"),
    }
    if let Some(path) = error.path() {
        out.push_str(" path=");
        quote(path, &mut out);
    }
    if error.category() == "message" {
        out.push_str(" message=");
        quote(error.message(), &mut out);
    }
    out
}

/// A typed value's pretty `Debug` lines, sorted, as `fnv64:<hex> lines:<n>`.
fn typed_form<T: Debug>(value: &T) -> String {
    let text = format!("{value:#?}");
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    let joined = lines.join("\n");
    format!("fnv64:{} lines:{}", fnv64(&joined), lines.len())
}

fn untyped_form(value: &Value) -> String {
    let form = canonical(value);
    if form.chars().count() <= SHOWN {
        format!("ok {form}")
    } else {
        format!("ok fnv64:{} chars:{}", fnv64(&form), form.chars().count())
    }
}

/// The three outcomes of one input, in [`READS`] order.
fn outcomes(text: &str, grammar: &super::Grammar) -> [String; 3] {
    let untyped = match yaml::from_str::<Value>(text) {
        Ok(value) => untyped_form(&value),
        Err(e) => refusal(&e),
    };
    let deploy = match yaml::with_deserializer(text, |d| {
        super::deploy_from_deserializer(d, grammar).map(|c| typed_form(&c))
    }) {
        Ok(form) => format!("ok {form}"),
        Err(e) => refusal(&e),
    };
    let catalog = match yaml::with_deserializer(text, |d| {
        super::providers::catalog(d, grammar).map(|c| typed_form(&c))
    }) {
        Ok(form) => format!("ok {form}"),
        Err(e) => refusal(&e),
    };
    [untyped, deploy, catalog]
}

// ---- The corpus ----

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Directories that hold no source: build output, VCS state, vendored packages, CI reports.
fn skipped_dir(name: &str) -> bool {
    matches!(name, "target" | "node_modules" | "ci-reports") || name.starts_with('.')
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if !skipped_dir(&name) {
                walk(&path, out);
            }
        } else if kind.is_file()
            && [".yaml", ".yml", ".md"]
                .iter()
                .any(|ext| name.ends_with(ext))
        {
            out.push(path);
        }
    }
}

/// The fenced ```yaml / ```yml blocks of a markdown text, in order.
fn yaml_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut open: Option<String> = None;
    for line in markdown.lines() {
        let fence = line.trim_start();
        match &mut open {
            None => {
                let info = fence.strip_prefix("```").map(str::trim);
                if matches!(info, Some(i) if i == "yaml" || i == "yml") {
                    open = Some(String::new());
                }
            }
            Some(block) => {
                if fence.starts_with("```") {
                    blocks.push(std::mem::take(block));
                    open = None;
                } else {
                    block.push_str(line);
                    block.push('\n');
                }
            }
        }
    }
    blocks
}

/// Every input, named: `file:<path>`, `md:<path>#<n>`, or `1.5.5-surface:<record name>`.
fn corpus() -> Vec<(String, String)> {
    let root = repo_root();
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut inputs = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if rel.ends_with(".md") {
            for (n, block) in yaml_blocks(&text).into_iter().enumerate() {
                inputs.push((format!("md:{rel}#{n}"), block));
            }
        } else {
            inputs.push((format!("file:{rel}"), text));
        }
    }
    let surface = root.join(SURFACE);
    let surface = std::fs::read_to_string(&surface)
        .unwrap_or_else(|e| panic!("read {}: {e}", surface.display()));
    for line in surface.lines() {
        let record: json::Value = json::parse_value(line.as_bytes()).expect("a fixture record");
        let name = record["name"].as_str().expect("a record name");
        let input = record["input"].as_str().expect("a record input");
        inputs.push((format!("{SURFACE_PREFIX}{name}"), input.to_owned()));
    }
    inputs
}

// ---- The goldens file ----

/// One input's golden: its text's hash and its three outcomes.
struct Golden {
    hash: String,
    outcomes: BTreeMap<String, String>,
}

/// The goldens' rows (`<name>\t<hash>\t<read>\t<outcome>`); `#` lines are the header.
fn parse_goldens(text: &str) -> BTreeMap<String, Golden> {
    let mut goldens: BTreeMap<String, Golden> = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(4, '\t');
        let (Some(name), Some(hash), Some(read), Some(outcome)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            panic!("{GOLDENS}:{}: not a golden row: {line:?}", n + 1);
        };
        let golden = goldens.entry(name.to_owned()).or_insert_with(|| Golden {
            hash: hash.to_owned(),
            outcomes: BTreeMap::new(),
        });
        assert_eq!(
            golden.hash,
            hash,
            "{GOLDENS}:{}: {name} has two hashes",
            n + 1
        );
        golden.outcomes.insert(read.to_owned(), outcome.to_owned());
    }
    goldens
}

/// The `serde-saphyr` package row of the root `Cargo.lock` (version and source), for the header.
fn parser_row() -> String {
    let lock = std::fs::read_to_string(repo_root().join("Cargo.lock")).unwrap_or_default();
    let mut rows = Vec::new();
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == "name = \"serde-saphyr\"" {
            let version = lines.next().unwrap_or_default();
            let source = lines.next().unwrap_or_default();
            rows.push(format!("{version} {source}"));
        }
    }
    if rows.is_empty() {
        "unknown".to_owned()
    } else {
        rows.join("; ")
    }
}

fn write_goldens(inputs: &[(String, String)], grammar: &super::Grammar) {
    let out = std::env::var("BUSBAR_YAML_GOLDENS_OUT").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDENS),
        PathBuf::from,
    );
    let pipeline = std::env::var("CI_PIPELINE_ID").unwrap_or_else(|_| "none (not CI)".to_owned());
    let commit = std::env::var("CI_COMMIT_SHA").unwrap_or_else(|_| "unknown".to_owned());
    let mut rows = String::new();
    let mut unstable = 0usize;
    for (name, text) in inputs {
        let hash = fnv64(text);
        let first = outcomes(text, grammar);
        let second = outcomes(text, grammar);
        for ((read, a), b) in READS.iter().zip(&first).zip(&second) {
            let outcome = if a == b {
                a.clone()
            } else {
                unstable += 1;
                "unstable".to_owned()
            };
            let _ = writeln!(rows, "{name}\t{hash}\t{read}\t{outcome}");
        }
    }
    let header = format!(
        "# YAML goldens (YAML-3.0-MOVE ruling 3): busbar's config reader over the YAML corpus.\n\
         # Written by busbar-kernel config::yaml_goldens::yaml_goldens with BUSBAR_YAML_GOLDENS_WRITE=1;\n\
         # the format is that test's module doc. Do not edit by hand: regenerate in CI.\n\
         # pipeline: {pipeline}\n\
         # commit: {commit}\n\
         # parser: serde-saphyr {}\n\
         # inputs: {}\n\
         # unstable reads (not pinned): {unstable}\n",
        parser_row(),
        inputs.len()
    );
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    }
    std::fs::write(&out, header + &rows).unwrap_or_else(|e| panic!("write {}: {e}", out.display()));
    eprintln!(
        "YAML GOLDENS WRITTEN: {} inputs, {unstable} unstable reads, pipeline {pipeline}, to {}",
        inputs.len(),
        out.display()
    );
}

/// The goldens hold: written with `BUSBAR_YAML_GOLDENS_WRITE=1`, compared otherwise (module doc).
#[test]
fn yaml_goldens() {
    crate::tests::bind_llm_plane();
    let grammar = crate::tests::pools_grammar(crate::tests::LLM);
    let inputs = corpus();
    assert!(
        inputs.len() > 1_141,
        "the corpus was found ({} inputs)",
        inputs.len()
    );
    if std::env::var("BUSBAR_YAML_GOLDENS_WRITE").as_deref() == Ok("1") {
        write_goldens(&inputs, &grammar);
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDENS);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let goldens = parse_goldens(&text);
    if goldens.is_empty() {
        let reason = format!(
            "YAML GOLDENS SKIPPED: {GOLDENS} holds no goldens yet (the pending placeholder). \
             Generate them in CI (busbar-release job `yaml-goldens`, BUSBAR_YAML_GOLDENS_WRITE=1) \
             from the parser busbar ships, and commit the artifact; until then nothing is compared."
        );
        println!("{reason}");
        eprintln!("{reason}");
        return;
    }
    let accepted =
        |name: &str, read: &str| ACCEPTED.iter().any(|(n, r, _)| *n == name && *r == read);
    let mut differences = Vec::new();
    let (mut compared, mut stale, mut unpinned, mut unstable) =
        (0usize, Vec::new(), 0usize, 0usize);
    let mut seen = std::collections::BTreeSet::new();
    for (name, text) in &inputs {
        seen.insert(name.as_str());
        let Some(golden) = goldens.get(name) else {
            unpinned += 1;
            continue;
        };
        if golden.hash != fnv64(text) {
            stale.push(name.clone());
            continue;
        }
        compared += 1;
        let now = outcomes(text, &grammar);
        for (read, outcome) in READS.iter().zip(&now) {
            match golden.outcomes.get(*read).map(String::as_str) {
                Some("unstable") => unstable += 1,
                Some(want) if want == outcome.as_str() => {}
                want => {
                    if !accepted(name, read) {
                        differences.push(format!(
                            "{name} [{read}]\n    golden: {}\n    now:    {outcome}",
                            want.unwrap_or("(none)")
                        ));
                    }
                }
            }
        }
    }
    let missing: Vec<&String> = goldens
        .keys()
        .filter(|name| !seen.contains(name.as_str()))
        .collect();
    let surface_lost: Vec<String> = stale
        .iter()
        .filter(|name| name.starts_with(SURFACE_PREFIX))
        .cloned()
        .chain(
            missing
                .iter()
                .filter(|name| name.starts_with(SURFACE_PREFIX))
                .map(|name| (*name).clone()),
        )
        .collect();
    let unused: Vec<&str> = ACCEPTED
        .iter()
        .filter(|(n, r, _)| goldens.get(*n).and_then(|g| g.outcomes.get(*r)).is_none())
        .map(|(n, _, _)| *n)
        .collect();
    eprintln!(
        "YAML GOLDENS: {compared} inputs compared, {} stale (edited since), {unpinned} unpinned \
         (new since), {} retired, {unstable} unstable reads not compared, {} accepted differences",
        stale.len(),
        missing.len(),
        ACCEPTED.len()
    );
    assert!(
        surface_lost.is_empty(),
        "recorded 1.5.5 inputs changed or missing (that fixture never changes): {surface_lost:?}"
    );
    assert!(
        unused.is_empty(),
        "ACCEPTED names readings no golden holds: {unused:?}"
    );
    assert!(
        differences.is_empty(),
        "{} reads differ from the YAML goldens ({compared} inputs compared):\n{}",
        differences.len(),
        differences.join("\n")
    );
}
