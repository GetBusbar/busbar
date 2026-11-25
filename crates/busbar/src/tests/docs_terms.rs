// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DOCS160-GUARD: the docs cannot drift from the 1.6.0 binary. Every term of these kinds that a
//! page under `docs/` names must exist in what the binary itself declares:
//!
//! - `BUSBAR-NNNN` codes: the installed diagnostics catalogue (neutral and plane codes), the
//!   source `docs/diagnostics.md` and `docs/errors/` are generated from;
//! - `busbar` command-line flags (in a `busbar ...` command): the CLI help
//!   (`root::cli::render_help`) and the principal-transition flags;
//! - `/api/v1/admin/...` paths: the `paths` of the committed admin OpenAPI document;
//! - `BUSBAR_*` environment variables: the names the engine's non-test source reads;
//! - plugin and plane names (`busbar-<kind>-<name>`): the first-party registry `plugins.yaml`;
//! - config keys (an inline-code dotted path rooted at a config section, and a backticked word in
//!   a heading): every segment a property of the admin document (its `x-busbar-config-schemas`
//!   user-configuration schema and every view) or a word of the engine's non-test source.
//!
//! The generated pages (`docs/diagnostics.md`, `docs/errors/`) are compared against a fresh
//! generation by `catalogue_tests` instead. Release-history pages (the migration and upgrade
//! guides, advisories) name removed terms on purpose; only their codes are checked. A hit a docs
//! card already owns is a row of `docs_terms_owed.tsv` beside this file: fix the page and delete
//! the row.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

/// The admin API document the default distribution publishes (dist/default/openapi.json).
const ADMIN_DOCUMENT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json"));
const PLUGINS_YAML: &str = include_str!("../../../../plugins.yaml");
const SHIPPED_CONFIG: &str = include_str!("../../../../config.yaml");
const OWED: &str = include_str!("docs_terms_owed.tsv");

/// Pages the generators own (compared whole by `catalogue_tests`).
const GENERATED: [&str; 2] = ["diagnostics.md", "errors/"];

/// Release-history pages: they name removed keys, flags and plugins on purpose. Only codes are
/// checked there (a code is never deleted, so a page naming one still resolves). `migration-1.6.md`
/// is the one version-upgrade page: the general rule, 1.5.5 to 1.6.0 (with the overlay and plugin
/// SDK parts), and older releases to 1.5.5.
const HISTORY: [&str; 3] = [
    "migration-1.6.md",
    "advisories/",
    "security/advisories/",
];

/// Names a page uses as the operator's own choice, never a name the binary declares.
const EXAMPLES: [(&str, &str); 3] = [
    // the operator's `env:` secret name in operations.md's sample `--validate` output
    ("env", "BUSBAR_CLIENT_TOKEN"),
    // plugins.md's illustrative third-party store plugin names
    ("plugin", "busbar-store-example"),
    ("plugin", "busbar-store-other"),
];

const PLUGIN_KINDS: [&str; 7] = [
    "store",
    "secret",
    "auth",
    "hook",
    "export",
    "plane",
    "transport",
];

/// A dotted inline-code span ending in one of these is a file name, not a config key.
const FILE_EXTENSIONS: [&str; 24] = [
    "md", "yaml", "yml", "json", "rs", "toml", "sh", "txt", "py", "tsv", "pem", "crt", "key", "so",
    "dylib", "gz", "tar", "sig", "pub", "html", "js", "mjs", "log", "db",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    page: String,
    kind: &'static str,
    term: String,
}

impl Hit {
    fn row(&self) -> String {
        format!("{}\t{}\t{}", self.page, self.kind, self.term)
    }
}

/// What the binary declares, one set per kind of term.
struct Vocab {
    codes: BTreeSet<u16>,
    flags: BTreeSet<String>,
    admin_paths: Vec<Vec<String>>,
    env: BTreeSet<String>,
    plugins: BTreeSet<String>,
    config_roots: BTreeSet<String>,
    config_words: BTreeSet<String>,
}

fn repo() -> PathBuf {
    PathBuf::from(env!("BUSBAR_CORE_DIR")).join("../..")
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn is_placeholder(s: &str) -> bool {
    s == "*" || (s.starts_with('<') && s.ends_with('>')) || (s.starts_with('{') && s.ends_with('}'))
}

/// The engine's non-test Rust source: `crates/` and `dist/`, without `tests` directories and
/// `*tests.rs` files.
fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if !(matches!(name.as_str(), "tests" | "target" | "fixtures" | "benches")
                || name.starts_with('.'))
            {
                source_files(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(path);
        }
    }
}

/// Every object member name under a `properties` map anywhere in `value`.
fn property_names(value: &json::Value, out: &mut BTreeSet<String>) {
    if let Some(object) = value.as_object() {
        for (key, member) in object.iter() {
            if key == "properties" {
                if let Some(properties) = member.as_object() {
                    out.extend(properties.iter().map(|(name, _)| name.to_string()));
                }
            }
            property_names(member, out);
        }
    } else if let Some(items) = value.as_array() {
        for item in items.iter() {
            property_names(item, out);
        }
    }
}

fn segments(path: &str) -> Vec<String> {
    path.trim_end_matches('/')
        .split('/')
        .skip(1)
        .map(|s| {
            if (is_placeholder(s) && s != "*") || s.starts_with(':') {
                "{}".to_owned()
            } else {
                s.to_owned()
            }
        })
        .collect()
}

fn vocab() -> Vocab {
    let codes = crate::root::linked::register_diagnostics()
        .all()
        .into_iter()
        .map(|d| d.code)
        .collect();

    let mut flags: BTreeSet<String> = long_flags(&crate::root::cli::render_help("docs"))
        .into_iter()
        .collect();
    flags.extend(
        crate::root::principal_transition::FLAGS
            .iter()
            .map(|f| (*f).to_owned()),
    );

    let document =
        json::parse_value(ADMIN_DOCUMENT.as_bytes()).expect("the committed admin document parses");
    let admin_paths = document
        .get("paths")
        .and_then(|p| p.as_object())
        .expect("the admin document has paths")
        .iter()
        .map(|(path, _)| segments(path))
        .collect();
    let mut config_words = BTreeSet::new();
    property_names(&document, &mut config_words);
    let mut config_roots: BTreeSet<String> = document
        .get("x-busbar-config-schemas")
        .and_then(|x| x.get("schema"))
        .and_then(|s| s.get("properties"))
        .and_then(|p| p.as_object())
        .expect("the admin document carries the user-configuration schema")
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    config_roots.extend(
        option_env!("BUSBAR_LINKED_SECTIONS")
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned),
    );
    config_roots.extend(SHIPPED_CONFIG.lines().filter_map(|l| {
        let (key, _) = l.split_once(':')?;
        is_ident(key).then(|| key.to_owned())
    }));
    let reference = std::fs::read_to_string(repo().join("docs/configuration.md"))
        .expect("read docs/configuration.md");
    config_roots.extend(
        reference
            .lines()
            .filter(|l| l.starts_with('#'))
            .flat_map(inline_spans)
            .filter(|s| is_ident(s))
            .map(str::to_owned),
    );

    let mut env = BTreeSet::new();
    let mut files = Vec::new();
    source_files(&repo().join("crates"), &mut files);
    source_files(&repo().join("dist"), &mut files);
    assert!(
        files.len() > 100,
        "the engine source walk found {} files: the vocabulary would be empty",
        files.len()
    );
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        env.extend(env_tokens(&text));
        config_words.extend(
            text.split(|c: char| {
                !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            })
            .filter(|w| is_ident(w))
            .map(str::to_owned),
        );
    }

    let plugins = PLUGINS_YAML
        .lines()
        .map(str::trim_start)
        .filter(|l| {
            let l = l.trim_start_matches("- ");
            [
                "repo:",
                "crate:",
                "manifest_name:",
                "asset_prefix:",
                "former_names:",
                "checkout_dir:",
            ]
            .iter()
            .any(|key| l.starts_with(key))
        })
        .flat_map(plugin_names)
        .collect();

    Vocab {
        codes,
        flags,
        admin_paths,
        env,
        plugins,
        config_roots,
        config_words,
    }
}

/// The inline code spans of one prose line.
fn inline_spans(line: &str) -> impl Iterator<Item = &str> {
    line.split('`').skip(1).step_by(2).filter(|s| !s.is_empty())
}

fn is_flag_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// Every `--long-flag` in `text`.
fn long_flags(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find("--") {
        let start = i + at;
        let name = start + 2;
        let mut end = name;
        while end < bytes.len() && is_flag_byte(bytes[end]) {
            end += 1;
        }
        let boundary = start == 0 || !is_flag_byte(bytes[start - 1]);
        if boundary && end > name && bytes[name].is_ascii_lowercase() {
            out.push(text[start..end].trim_end_matches('-').to_owned());
        }
        i = end.max(name);
    }
    out
}

/// The long flags given to a `busbar` command in one command line.
fn busbar_flags(line: &str) -> Vec<String> {
    const WORD: &str = "busbar";
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = line[i..].find(WORD) {
        let start = i + at;
        let end = start + WORD.len();
        i = end;
        let before = &line[..start];
        let command = (start == 0
            || matches!(
                bytes[start - 1],
                b' ' | b'\t' | b'/' | b'$' | b'(' | b'`' | b'"' | b'\''
            ))
            && matches!(bytes.get(end), Some(b' ' | b'\t'))
            // `cargo -p busbar --features ..`: the package, not the command
            && !["-p ", "--package ", "--bin ", "-n "]
                .iter()
                .any(|p| before.ends_with(p));
        if !command {
            continue;
        }
        let rest = &line[end..];
        let stop = [rest.find(['|', ';', '&', '`']), rest.find(" #")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        out.extend(long_flags(&rest[..stop]));
    }
    out
}

/// Every `BUSBAR-NNNN` code named in `text`.
fn codes_in(text: &str) -> Vec<u16> {
    const PREFIX: &str = "BUSBAR-";
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find(PREFIX) {
        let start = i + at + PREFIX.len();
        i = start;
        let digits = bytes[start..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 4 {
            if let Ok(code) = text[start..start + 4].parse() {
                out.push(code);
            }
        }
    }
    out
}

fn is_env_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

/// Every `BUSBAR_*` name in source text, as `(start, end)` of the run.
fn env_runs(text: &str) -> Vec<(usize, usize)> {
    const PREFIX: &str = "BUSBAR_";
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find(PREFIX) {
        let start = i + at;
        let mut end = start + PREFIX.len();
        while end < bytes.len() && is_env_byte(bytes[end]) {
            end += 1;
        }
        i = end;
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            continue;
        }
        out.push((start, end));
    }
    out
}

fn env_tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    env_runs(text).into_iter().filter_map(|(start, end)| {
        let name = text[start..end].trim_end_matches('_');
        (name.len() > "BUSBAR".len()).then(|| name.to_owned())
    })
}

/// The `BUSBAR_*` environment variables a page names as Busbar's: not an operator's own `env:` /
/// `${..}` secret name, not a prefix (`BUSBAR_T_*`) or a placeholder (`BUSBAR_<INSTANCE>_..`).
fn env_names(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    env_runs(text)
        .into_iter()
        .filter_map(|(start, end)| {
            let before = &text[..start];
            if ["env:", "env: ", "${", "env."]
                .iter()
                .any(|p| before.ends_with(p))
            {
                return None;
            }
            let run = &text[start..end];
            if run.ends_with('_') && matches!(bytes.get(end), Some(b'*' | b'<' | b'{')) {
                return None;
            }
            let name = run.trim_end_matches('_');
            (name.len() > "BUSBAR".len()).then(|| name.to_owned())
        })
        .collect()
}

/// Every `/api/v1/admin/...` path named in `text`.
fn admin_paths_in(text: &str) -> Vec<String> {
    const MOUNT: &str = "/api/v1/admin";
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find(MOUNT) {
        let start = i + at;
        let end = text[start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || "/_.{}<>:*-".contains(c)))
            .map_or(text.len(), |e| start + e);
        i = end.max(start + MOUNT.len());
        out.push(
            text[start..end]
                .trim_end_matches(['.', ':', ','])
                .to_owned(),
        );
    }
    out
}

fn admin_path_known(vocab: &Vocab, path: &str) -> bool {
    let named = segments(path);
    if named.len() <= 3 {
        return true; // the mount itself
    }
    let wildcard = named.last().is_some_and(|s| s == "*");
    let named = if wildcard {
        &named[..named.len() - 1]
    } else {
        &named[..]
    };
    vocab.admin_paths.iter().any(|known| {
        (if wildcard {
            known.len() >= named.len()
        } else {
            known.len() == named.len()
        }) && named
            .iter()
            .zip(known)
            .all(|(n, k)| n == k || n == "{}" || k == "{}")
    })
}

/// Every first-party-shaped plugin name (`busbar-<kind>-<name>`) in `text`, a trailing version
/// (`busbar-store-example-1.6.0`) dropped.
fn plugin_names(text: &str) -> Vec<String> {
    const PREFIX: &str = "busbar-";
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find(PREFIX) {
        let start = i + at;
        let mut end = start + PREFIX.len();
        while end < bytes.len() && is_flag_byte(bytes[end]) {
            end += 1;
        }
        i = end;
        if start > 0
            && (bytes[start - 1].is_ascii_alphanumeric() || matches!(bytes[start - 1], b'-' | b'_'))
        {
            continue;
        }
        if matches!(bytes.get(end), Some(b'<' | b'*' | b'{')) {
            continue;
        }
        let mut name = text[start..end].trim_end_matches('-');
        while let Some((head, last)) = name.rsplit_once('-') {
            if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
                name = head;
            } else {
                break;
            }
        }
        let Some((kind, tail)) = name
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('-'))
        else {
            continue;
        };
        if PLUGIN_KINDS.contains(&kind) && !tail.is_empty() {
            out.push(name.to_owned());
        }
    }
    out
}

/// The identifier segments of a config-key span (`pools.<name>.breaker.trip_after`,
/// `auth.chain[0].module: keys`), or `None` when the span is not one.
fn config_path<'a>(span: &'a str, vocab: &Vocab) -> Option<Vec<&'a str>> {
    let span = span.trim();
    let path = &span[..span.find([' ', ':', '=', ',', '(']).unwrap_or(span.len())];
    let raw: Vec<&str> = path.split('.').collect();
    if raw.len() < 2 || raw.iter().any(|s| s.is_empty()) {
        return None;
    }
    if raw
        .last()
        .is_some_and(|last| FILE_EXTENSIONS.contains(last))
    {
        return None;
    }
    let root = raw[0].split('[').next().unwrap_or("");
    if !vocab.config_roots.contains(root) {
        return None;
    }
    let mut words = Vec::new();
    for segment in raw {
        if is_placeholder(segment) {
            continue;
        }
        let word = segment.split('[').next().unwrap_or("");
        if word.is_empty() {
            continue;
        }
        if !is_ident(word) {
            return None;
        }
        words.push(word);
    }
    Some(words)
}

fn hit(hits: &mut Vec<Hit>, page: &str, kind: &'static str, term: String) {
    if !EXAMPLES.contains(&(kind, term.as_str())) {
        hits.push(Hit {
            page: page.to_owned(),
            kind,
            term,
        });
    }
}

fn under(page: &str, list: &[&str]) -> bool {
    list.iter().any(|entry| {
        if entry.ends_with('/') {
            page.starts_with(entry)
        } else {
            page == *entry
        }
    })
}

/// Every term of `text` (the page `page`, relative to `docs/`) the binary does not declare.
fn scan(page: &str, text: &str, vocab: &Vocab) -> Vec<Hit> {
    let mut hits = Vec::new();
    for code in codes_in(text) {
        if !vocab.codes.contains(&code) {
            hit(&mut hits, page, "code", format!("BUSBAR-{code:04}"));
        }
    }
    if under(page, &HISTORY) {
        return hits;
    }
    for name in env_names(text) {
        if !vocab.env.contains(&name) {
            hit(&mut hits, page, "env", name);
        }
    }
    for path in admin_paths_in(text) {
        if !admin_path_known(vocab, &path) {
            hit(&mut hits, page, "endpoint", path);
        }
    }
    for name in plugin_names(text) {
        if !vocab.plugins.contains(&name) {
            hit(&mut hits, page, "plugin", name);
        }
    }
    // Command lines: a fenced line (a `\` continuation joined) or a prose inline span.
    let mut commands: Vec<String> = Vec::new();
    let mut fenced = false;
    let mut pending = String::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            if !pending.is_empty() {
                commands.push(std::mem::take(&mut pending));
            }
            continue;
        }
        if fenced {
            if let Some(head) = line.trim_end().strip_suffix('\\') {
                pending.push_str(head);
                pending.push(' ');
            } else {
                pending.push_str(line);
                commands.push(std::mem::take(&mut pending));
            }
            continue;
        }
        let heading = trimmed.starts_with('#');
        for span in inline_spans(line) {
            commands.push(span.to_owned());
            if heading && is_ident(span) && !vocab.config_words.contains(span) {
                hit(&mut hits, page, "config", span.to_owned());
            }
            if let Some(words) = config_path(span, vocab) {
                let unknown: Vec<&str> = words
                    .into_iter()
                    .filter(|w| !vocab.config_words.contains(*w))
                    .collect();
                if !unknown.is_empty() {
                    hit(
                        &mut hits,
                        page,
                        "config",
                        format!("{} (unknown: {})", span.trim(), unknown.join(", ")),
                    );
                }
            }
        }
    }
    for command in &commands {
        for flag in busbar_flags(command) {
            if !vocab.flags.contains(&flag) {
                hit(&mut hits, page, "flag", flag);
            }
        }
    }
    hits
}

fn markdown_pages(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            markdown_pages(&path, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

/// The owed rows: `page<TAB>kind<TAB>term<TAB>owner`.
fn owed() -> BTreeSet<(String, String, String)> {
    OWED.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            assert!(
                cols.len() >= 3,
                "docs_terms_owed.tsv row is not page<TAB>kind<TAB>term<TAB>owner: {l}"
            );
            (cols[0].to_owned(), cols[1].to_owned(), cols[2].to_owned())
        })
        .collect()
}

/// The guard: every page's terms against the binary's own declarations.
#[test]
fn every_docs_term_exists_in_the_binary_catalogue() {
    let vocab = vocab();
    let docs = repo().join("docs");
    let mut files = Vec::new();
    markdown_pages(&docs, &mut files);
    assert!(files.len() > 20, "found {} docs pages", files.len());
    let mut hits = BTreeSet::new();
    for file in &files {
        let page = file
            .strip_prefix(&docs)
            .expect("a page under docs/")
            .to_string_lossy()
            .replace('\\', "/");
        if under(&page, &GENERATED) {
            continue;
        }
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("read {page}: {e}"));
        hits.extend(scan(&page, &text, &vocab));
    }
    let owed = owed();
    let key = |h: &Hit| (h.page.clone(), h.kind.to_owned(), h.term.clone());
    let paid: Vec<String> = owed
        .iter()
        .filter(|row| !hits.iter().any(|h| key(h) == **row))
        .map(|(page, kind, term)| format!("{page}\t{kind}\t{term}"))
        .collect();
    if !paid.is_empty() {
        eprintln!(
            "docs_terms_owed.tsv rows no page hits any more (delete them):\n{}",
            paid.join("\n")
        );
    }
    let fresh: Vec<String> = hits
        .iter()
        .filter(|h| !owed.contains(&key(h)))
        .map(Hit::row)
        .collect();
    assert!(
        fresh.is_empty(),
        "{} docs term(s) name nothing the 1.6.0 binary declares. Fix the page (or, for a page a \
         docs card already owns, add the row to crates/busbar/src/tests/docs_terms_owed.tsv):\n{}",
        fresh.len(),
        fresh.join("\n")
    );
}

/// The scanner itself: one planted stale term of every kind is caught, and the live spelling of
/// each beside it is not.
#[test]
fn the_guard_catches_a_planted_stale_term_of_every_kind() {
    let vocab = vocab();
    let page = "planted.md";
    let text = "\
# Planted

Set `auth.planted_stale_key` (live: `auth.role_bindings`). See BUSBAR-9999 (live: BUSBAR-3101).
Read `BUSBAR_PLANTED_STALE_VAR` (live: `BUSBAR_CONFIG`). Call `GET /api/v1/admin/planted-stale`
(live: `POST /api/v1/admin/keys/{id}/revoke`, `/api/v1/admin/config/versions/7`). Load
`busbar-store-planted-stale` (live: `busbar-store-mysql-1.6.0`).

```sh
busbar --validate -c config.yaml \\
  --planted-stale-flag
cargo build -p busbar --features test-harness
```
";
    let hits: BTreeSet<(String, String)> = scan(page, text, &vocab)
        .into_iter()
        .map(|h| (h.kind.to_owned(), h.term))
        .collect();
    let expected: BTreeSet<(String, String)> = [
        (
            "config",
            "auth.planted_stale_key (unknown: planted_stale_key)",
        ),
        ("code", "BUSBAR-9999"),
        ("env", "BUSBAR_PLANTED_STALE_VAR"),
        ("endpoint", "/api/v1/admin/planted-stale"),
        ("plugin", "busbar-store-planted-stale"),
        ("flag", "--planted-stale-flag"),
    ]
    .into_iter()
    .map(|(k, t)| (k.to_owned(), t.to_owned()))
    .collect();
    assert_eq!(hits, expected);
    // A release-history page keeps its removed terms; only its codes are checked.
    let history: Vec<&str> = scan("migration-1.6.md", text, &vocab)
        .iter()
        .map(|h| h.kind)
        .collect();
    assert_eq!(history, ["code"]);
}

// ---------------------------------------------------------------------------------------------
// SAR-HEDGE-GUARD-ENGINE: the docs describe 1.6.0 as released.
//
// Owner rule (20 Nov 2026): every doc states what 1.6.0 does. A 1.6.0 feature is never "not
// switched on", "still being qualified", "in development", "planned" or "coming"; where the code
// lags, the code is fixed, not the page caveated, and a thing outside 1.6.0 is not announced.
// This is the same phrase list as example-private/marketing `website/scripts/check-hedges.mjs`, with
// comments (`<!-- -->` and `//` lines) skipped. It scans `docs/` (not the generated
// `diagnostics.md` and `errors/`), `THREAT_MODEL.md`, `SECURITY.md` and `README.md`.
// ---------------------------------------------------------------------------------------------

/// `(label, lower-case phrases)`: a phrase matches on word boundaries.
const HEDGES: [(&str, &[&str]); 10] = [
    (
        "not switched on",
        &["not switched on", "not yet switched on"],
    ),
    (
        "being qualified / qualification pending",
        &[
            "being qualified",
            "qualification pending",
            "qualification is pending",
            "qualification still pending",
            "qualification is still pending",
        ],
    ),
    (
        "in development / under development",
        &[
            "in development",
            "under development",
            "in active development",
            "under active development",
        ],
    ),
    (
        "coming soon / coming later",
        &["coming soon", "coming later"],
    ),
    ("pre-release", &["pre-release", "prerelease"]),
    ("release candidate", &["release candidate"]),
    ("still pending", &["still pending"]),
    (
        "not yet <shipped>",
        &[
            "not yet released",
            "not yet available",
            "not yet passed",
            "not yet shipped",
            "not yet activated",
            "not yet active",
            "not yet wired",
            "not yet proven",
            "not yet implemented",
            "not yet enabled",
            "not yet live",
            "not yet run",
            "not yet qualified",
            "not yet built",
            "not yet published",
        ],
    ),
    (
        "is planned / planned, not",
        &[
            "is planned",
            "are planned",
            "was planned",
            "were planned",
            "planned not",
            "planned, not",
            "planned and not",
            "planned, and not",
            "planned for 1.6",
            "planned for enterprise",
        ],
    ),
    ("release gate", &["release gate", "release gates"]),
];

/// Exact phrases that name a real product state, not a hedge.
const ALLOWED_HEDGE_PHRASES: [&str; 4] = [
    "**not yet released**",
    "pre-release config",
    "pre-release builds",
    "1.6 pre-release",
];

/// Comments are not copy: blank `<!-- -->` blocks (keeping line numbers) and `//` lines.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find("-->").map_or(tail.len(), |e| e + 3);
        out.extend(
            tail[..end]
                .chars()
                .map(|c| if c == '\n' { '\n' } else { ' ' }),
        );
        rest = &tail[end..];
    }
    out.push_str(rest);
    out.lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn contains_phrase(haystack: &str, phrase: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    haystack.match_indices(phrase).any(|(at, _)| {
        let before = haystack[..at].chars().next_back();
        let after = haystack[at + phrase.len()..].chars().next();
        !before.is_some_and(word) && !after.is_some_and(word)
    })
}

/// The labels of every hedge on one line.
fn hedges_in(line: &str) -> Vec<&'static str> {
    let mut subject = line.to_ascii_lowercase();
    for phrase in ALLOWED_HEDGE_PHRASES {
        subject = subject.replace(phrase, "");
    }
    HEDGES
        .iter()
        .filter(|(_, phrases)| phrases.iter().any(|p| contains_phrase(&subject, p)))
        .map(|(label, _)| *label)
        .collect()
}

/// `path:line  label: text` for every hedge in `text`.
fn hedge_hits(path: &str, text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for (i, line) in strip_comments(text).lines().enumerate() {
        for label in hedges_in(line) {
            let shown: String = line.trim().chars().take(120).collect();
            hits.push(format!("{path}:{}  {label}: {shown}", i + 1));
        }
    }
    hits
}

#[test]
fn no_doc_hedges_a_released_1_6_0_feature() {
    let root = repo();
    let docs = root.join("docs");
    let mut files = Vec::new();
    markdown_pages(&docs, &mut files);
    files.retain(|f| {
        let page = f
            .strip_prefix(&docs)
            .expect("a page under docs/")
            .to_string_lossy()
            .replace('\\', "/");
        !under(&page, &GENERATED)
    });
    for top in ["THREAT_MODEL.md", "SECURITY.md", "README.md"] {
        files.push(root.join(top));
    }
    assert!(files.len() > 20, "scanned {} files", files.len());
    let mut hits = Vec::new();
    for file in &files {
        let shown = file
            .strip_prefix(&root)
            .expect("under the repository")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("read {shown}: {e}"));
        hits.extend(hedge_hits(&shown, &text));
    }
    assert!(
        hits.is_empty(),
        "{} hedge(s). State what 1.6.0 does; if the code does not do it yet, fix the code; if it \
         is not in 1.6.0, remove it:\n{}",
        hits.len(),
        hits.join("\n")
    );
}

#[test]
fn the_hedge_guard_catches_a_planted_hedge_and_spares_plain_copy() {
    for planted in [
        "Some protections are still being qualified.",
        "Signing is implemented but not switched on.",
        "Enterprise plugins are in development.",
        "The exporter is under active development.",
        "FIPS: coming soon.",
        "Draft against the 1.6.0 pre-release.",
        "This is a release candidate.",
        "Release signing is still pending.",
        "Busbar 1.6.0 has not yet passed it.",
        "The richer catalog is planned.",
        "FIPS mode: planned, not yet released.",
        "**Release gate:** every kind must verify TLS.",
    ] {
        assert!(!hedges_in(planted).is_empty(), "not caught: {planted}");
    }
    for plain in [
        "Every connection verifies TLS by default.",
        "A listing marked **Not yet released** has no installable release.",
        "A pre-release config that wrote it separately keeps working.",
        "tokens issued but not yet used, per API key",
        "For a planned replacement, create a new token.",
        "https://img.example.com/beta/v/release/x?include_prereleases",
    ] {
        assert!(hedges_in(plain).is_empty(), "wrongly caught: {plain}");
    }
    let commented = "<!-- still being qualified\nin development -->\n// coming soon\nreal copy";
    assert!(hedge_hits("c.md", commented).is_empty());
    let planted = "real\nit is still being qualified";
    assert_eq!(hedge_hits("p.md", planted).len(), 1);
    assert!(hedge_hits("p.md", planted)[0].starts_with("p.md:2  "));
}
