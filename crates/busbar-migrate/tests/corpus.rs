// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATION FRAMEWORK M6 (MG-4, money): the golden corpus, run on the library.
//!
//! `corpus/<release>/<case>/` holds what that release really ran, so a case is self-contained:
//! - its files, copied as they are into a fresh config directory: `config.yaml`, the providers
//!   catalog, the 1.5.5 overlay where the case has one;
//! - `facts.yaml`, the facts the boot knows that the files do not say (all keys optional):
//!   `open_units`, `catalog_keys` (default: core's catalog grammar and the models plane's declared
//!   keys), `env` (the environment, the only variables the case sees), `ephemeral_stores`,
//!   `operator_modules` (the
//!   `identity-providers` modules bound as the operator credential), `legacy` (`term` and
//!   `columns`, the plane's `D_LEGACY_CLASS` map), `self_ids` (`[subject, epoch, id]`, the
//!   self-serve key id derivation), `fetch_paths` (`[{words, pointers}]`, each installed module's
//!   declared `fetch` endpoint positions, `D_ENDPOINT_PATH`) and `real_binary_refuses` (what a
//!   released case stated, when it was captured, of the shipped binary's refusals; read by
//!   nothing: the shipped binary is the target format's, so its judgment is that format's expected
//!   output, `to-<N>/refuses.txt`);
//! - `records.tsv`, the record snapshot as the store emits it, where the case has one: for 1.5.5,
//!   one `head` line per legacy table (`head <table> <role> <primary-key columns> <columns>`) and
//!   one `row` line per row (`row <table> <cell>...`; a cell is `n` (NULL), `i:<integer>` or
//!   `t:<text>`), tab-separated.
//!
//! Per target format N, `to-<N>/` holds the expected output: `files/<name>` for every file the
//! upgrade wrote or changed (config.yaml's bytes, the planned catalog), `listing.txt` (every file
//! in the directory after it, the directory lock aside), `changes.txt` (the typed change list:
//! owner, action and the rendered line), and for a case with records `totals.tsv` (per ledger and
//! unit, the exact totals out) and `reach.tsv` (each key's reach before and after). A path of the
//! scratch directory reads as `<dir>`. Beside them, `refuses.txt` where the shipped binary refuses
//! the planned document by design: the only codes it may refuse it with, one per line
//! (dist/default/tests/upgrade_corpus.rs judges it; this library run neither produces nor blesses
//! it, and keeps it through a bless).
//!
//! Per case, asserted: the bytes and the change list equal the golden; the plan and the write
//! succeed, so proof four held (an edit no change claims is VERIFY); planning twice from the same
//! bytes gives the same document, catalog and changes; the output enters no step (it is stamped
//! with this busbar's format, its window is current, and planning it is refused as nothing to do);
//! the kept copy is byte-identical to the original; the records step consumes every row and the
//! totals in equal the totals out per unit, exactly; no key reaches more than before; and the
//! directory a crash left at each write point (the files written before the stamped document, then
//! the stamped document beside config.yaml, then the kept copy) upgrades to the same output.
//!
//! IMMUTABLE: each `corpus/<release>/MANIFEST` lists the SHA-256 of every file of that release
//! (`<hex>  <path>`), outside an expected-output directory marked `UNRELEASED`: a released file
//! that changes is red; cases are added, never edited. A target format's expected output is
//! `UNRELEASED` until its release is tagged (format 1 freezes at the 1.6.0 tag), and only then is
//! it captured from the tagged binary's own output and listed. Until then, an `UNRELEASED`
//! directory that differs prints the output it should hold (`CORPUS-BLESS <path> <hex>`), and
//! `BUSBAR_CORPUS_BLESS=1` writes it there instead; a released one is never rewritten. A red case
//! is a fault for the holder of the migrate file it shows, never an edited golden.

#[path = "support/recovery.rs"]
mod recovery;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use busbar_contract::persistence::cells::{self, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::records::VirtualKey;
use busbar_contract::secure::SecureVec;
use busbar_contract::upgrade::{self, Window, RELEASES};
use busbar_contract::yaml::{self, Value, ValueExt as _};
use busbar_migrate::records::units::LegacyColumns;
use busbar_migrate::records::{
    self, Candidate, Committed, Native, Page, RecordStore, StoreFail, HEAD, ROW, SUMMARY_KEY,
};
use busbar_migrate::{
    Change, Facts, FetchPaths, Inputs, Moves, Operator, SchemePort, Written, CONFIG_FORMAT,
};

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus");
const MANIFEST: &str = "MANIFEST";
const UNRELEASED: &str = "UNRELEASED";
/// The shipped binary's judgment of the planned document, in `to-<N>/` (the module's header).
const REFUSES: &str = "refuses.txt";
const FACTS: &str = "facts.yaml";
const RECORDS: &str = "records.tsv";
const FILES: &str = "files";
const BLESS: &str = "BUSBAR_CORPUS_BLESS";
/// The default distribution's manifest: its `[package.metadata.busbar.scheme-ports]` table is the default port each
/// plugin's distribution entry states for its URL schemes, which the boot hands the upgrade (DEFAULT-PORTS).
const DISTRIBUTION: &str = include_str!("../../../dist/default/Cargo.toml");
/// The directory lock beside config.yaml (never removed, never read for content).
const LOCK_SUFFIX: &str = ".busbar-lock";
/// The suffix of a kept original.
const KEPT_SUFFIX: &str = ".1.5.5";
/// A temporary of a holder that died before its rename: no live process has this pid (above
/// Linux's `pid_max` ceiling of 2^22).
const DEAD_TEMP: &str = ".busbar-new.4194305";
/// The catalog keys the models plane declares when a case states none, beside core's catalog grammar
/// (`catalog_grammar_keys`): the properties of the models plane's `PROVIDER_KEYS_SCHEMA` at the pinned rev
/// ada0133f45, as the boot adds them (`provider_keys`).
const PLANE_CATALOG_KEYS: [&str; 5] = [
    "error_map",
    "max_output_key",
    "anthropic_adaptive_thinking",
    "native_structured_output",
    "model_capabilities",
];
/// The facts keys a case may state.
const FACT_KEYS: [&str; 9] = [
    "open_units",
    "catalog_keys",
    "env",
    "ephemeral_stores",
    "operator_modules",
    "legacy",
    "self_ids",
    "fetch_paths",
    "real_binary_refuses",
];
/// The scale of a 1.6.0 unit count: whole units x 10^6.
const SCALE: u128 = 1_000_000;
/// The R0 roles of the legacy tables whose rows are money (`busbar_plugin_sdk::kinds::store`).
const USAGE: i64 = 5;
const METERING: i64 = 6;
/// The R0 role of a key table.
const KEY: i64 = 1;
/// The 1.5.5 count columns a plane's legacy map names.
const COUNT_COLUMNS: [&str; 4] = [
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

// ---- the case's environment: the only variables the upgrade sees ----

static CASE_ENV: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static OPERATOR_MODULES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn case_env(name: &str) -> Option<String> {
    CASE_ENV
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn operator_names(module: &str) -> bool {
    OPERATOR_MODULES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|named| named == module)
}

/// The SHA-256 of the operator token a 1.5.5 reference resolves to: an `{env: NAME}` reference
/// through the case's environment; the source is named, never the value.
fn operator_digest(reference: &Value) -> Result<String, String> {
    let name = reference
        .get("env")
        .and_then(|name| name.as_str())
        .ok_or_else(|| "the case resolves only `{env: NAME}` operator references".to_owned())?;
    let token = case_env(name).ok_or_else(|| format!("`{name}` is not set in the case"))?;
    Ok(hex(&busbar_contract::crypto::sha256(token.as_bytes())))
}

/// The boot's strict parse is the real binary's leg (dist/default/tests/upgrade_corpus.rs).
fn accept(_: &str, _: Option<&str>) -> Result<(), String> {
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ---- a scratch config directory ----

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-corpus-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        Self(dir)
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.0.join(name), bytes).expect("a scratch file");
    }

    /// Every entry in the directory, by name: a file's bytes; a directory as `<name>/`, empty.
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&self.0)
            .expect("the scratch directory")
            .map(|entry| {
                let entry = entry.expect("an entry");
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry.path().is_dir() {
                    return (format!("{name}/"), Vec::new());
                }
                (name, std::fs::read(entry.path()).expect("a scratch file"))
            })
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- a case ----

struct CaseFacts {
    open_units: Vec<String>,
    catalog_keys: Vec<String>,
    env: Vec<(String, String)>,
    ephemeral_stores: Option<Vec<String>>,
    operator_modules: Vec<String>,
    legacy: Option<(String, Vec<(String, String)>)>,
    self_ids: Vec<(String, u64, String)>,
    fetch_paths: Vec<FetchPaths>,
}

enum Owned {
    Null,
    Int(i64),
    Text(String),
}

impl Owned {
    fn cell(&self) -> Cell<'_> {
        match self {
            Self::Null => Cell::Null,
            Self::Int(n) => Cell::Int(*n),
            Self::Text(text) => Cell::Text(text),
        }
    }
}

struct Table {
    id: String,
    role: i64,
    pk: Vec<String>,
    names: Vec<String>,
    rows: Vec<Vec<Owned>>,
}

impl Table {
    fn column(&self, name: &str) -> Option<usize> {
        self.names.iter().position(|n| n == name)
    }
}

struct Case {
    /// `<release>/<case>`.
    name: String,
    dir: PathBuf,
    /// The config format the release wrote.
    from: u64,
    inputs: BTreeMap<String, Vec<u8>>,
    facts: CaseFacts,
    tables: Option<Vec<Table>>,
}

fn strings(value: Option<&Value>, what: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .as_sequence()
        .ok_or_else(|| format!("{what} is not a list"))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{what} holds a non-text entry"))
        })
        .collect()
}

fn read_facts(text: &str) -> Result<CaseFacts, String> {
    let doc: Value = yaml::from_str(text).map_err(|error| format!("{FACTS}: {error}"))?;
    let empty = Vec::new();
    let pairs = match doc.as_mapping() {
        Some(pairs) => pairs,
        None if text.trim().is_empty() => &empty,
        None => return Err(format!("{FACTS} is not a mapping")),
    };
    for (key, _) in pairs {
        let key = key.as_str().unwrap_or("");
        if !FACT_KEYS.contains(&key) {
            return Err(format!("{FACTS}: `{key}` is not a fact the corpus reads"));
        }
    }
    let mut catalog_keys = strings(doc.get("catalog_keys"), "catalog_keys")?;
    if doc.get("catalog_keys").is_none() {
        catalog_keys = busbar_kernel::config::providers::catalog_written_keys()
            .chain(PLANE_CATALOG_KEYS.iter().copied())
            .map(str::to_owned)
            .collect();
    }
    let mut env = Vec::new();
    if let Some(map) = doc.get("env") {
        for (key, value) in map.as_mapping().ok_or("env is not a mapping")? {
            match (key.as_str(), value.as_str()) {
                (Some(key), Some(value)) => env.push((key.to_owned(), value.to_owned())),
                _ => return Err("env holds a non-text name or value".to_owned()),
            }
        }
    }
    let legacy = match doc.get("legacy") {
        None => None,
        Some(legacy) => {
            let term = legacy
                .get("term")
                .and_then(|term| term.as_str())
                .ok_or("legacy.term is not text")?
                .to_owned();
            let mut columns = Vec::new();
            for pair in legacy
                .get("columns")
                .and_then(|columns| columns.as_sequence())
                .ok_or("legacy.columns is not a list")?
            {
                let pair = strings(Some(pair), "legacy.columns entry")?;
                let [from, class] = pair.as_slice() else {
                    return Err("legacy.columns entry is not [column, class]".to_owned());
                };
                columns.push((from.clone(), class.clone()));
            }
            Some((term, columns))
        }
    };
    let mut self_ids = Vec::new();
    if let Some(list) = doc.get("self_ids") {
        for entry in list.as_sequence().ok_or("self_ids is not a list")? {
            let parts = entry
                .as_sequence()
                .ok_or("a self_ids entry is not a list")?;
            match parts.as_slice() {
                [sub, epoch, id] => self_ids.push((
                    sub.as_str()
                        .ok_or("a self_ids subject is not text")?
                        .to_owned(),
                    epoch
                        .as_u64()
                        .ok_or("a self_ids epoch is not a whole number")?,
                    id.as_str().ok_or("a self_ids id is not text")?.to_owned(),
                )),
                _ => return Err("a self_ids entry is not [subject, epoch, id]".to_owned()),
            }
        }
    }
    let mut fetch_paths = Vec::new();
    if let Some(list) = doc.get("fetch_paths") {
        for entry in list.as_sequence().ok_or("fetch_paths is not a list")? {
            fetch_paths.push(FetchPaths {
                words: strings(entry.get("words"), "fetch_paths words")?,
                pointers: strings(entry.get("pointers"), "fetch_paths pointers")?,
            });
        }
    }
    Ok(CaseFacts {
        open_units: strings(doc.get("open_units"), "open_units")?,
        catalog_keys,
        env,
        ephemeral_stores: match doc.get("ephemeral_stores") {
            Some(list) => Some(strings(Some(list), "ephemeral_stores")?),
            None => None,
        },
        operator_modules: strings(doc.get("operator_modules"), "operator_modules")?,
        legacy,
        self_ids,
        fetch_paths,
    })
}

fn read_cell(text: &str) -> Result<Owned, String> {
    if text == "n" {
        return Ok(Owned::Null);
    }
    if let Some(n) = text.strip_prefix("i:") {
        return n
            .parse()
            .map(Owned::Int)
            .map_err(|_| format!("`{text}` is not an integer cell"));
    }
    if let Some(t) = text.strip_prefix("t:") {
        return Ok(Owned::Text(t.to_owned()));
    }
    Err(format!("`{text}` is not a cell (n, i:<integer>, t:<text>)"))
}

fn read_records(text: &str) -> Result<Vec<Table>, String> {
    let mut tables: Vec<Table> = Vec::new();
    for (no, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |what: String| format!("{RECORDS}:{}: {what}", no + 1);
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["head", id, role, pk, names] => tables.push(Table {
                id: (*id).to_owned(),
                role: role.parse().map_err(|_| at(format!("role `{role}`")))?,
                pk: pk.split(',').map(str::to_owned).collect(),
                names: names.split(',').map(str::to_owned).collect(),
                rows: Vec::new(),
            }),
            ["row", id, cells @ ..] => {
                let table = tables
                    .iter_mut()
                    .find(|table| table.id == *id)
                    .ok_or_else(|| at(format!("a row of `{id}` before its head")))?;
                if cells.len() != table.names.len() {
                    return Err(at(format!(
                        "{} cells for {} columns",
                        cells.len(),
                        table.names.len()
                    )));
                }
                let row = cells
                    .iter()
                    .map(|cell| read_cell(cell))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(at)?;
                table.rows.push(row);
            }
            _ => return Err(at("not a head or row line".to_owned())),
        }
    }
    Ok(tables)
}

fn is_expected_dir(name: &str) -> bool {
    name.strip_prefix("to-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn releases() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = std::fs::read_dir(CORPUS)
        .expect("the corpus directory")
        .map(|entry| entry.expect("an entry"))
        .filter(|entry| entry.path().is_dir())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            )
        })
        .collect();
    out.sort();
    out
}

fn cases() -> Vec<Result<Case, (String, String)>> {
    let mut out = Vec::new();
    for (release, dir) in releases() {
        let row = RELEASES
            .iter()
            .find(|row| row.release == release)
            .unwrap_or_else(|| panic!("corpus/{release} names no release of the release table"));
        let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("a release directory")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.is_dir())
            .collect();
        names.sort();
        for case_dir in names {
            let name = format!(
                "{release}/{}",
                case_dir.file_name().unwrap_or_default().to_string_lossy()
            );
            out.push(read_case(&name, &case_dir, row.config).map_err(|why| (name, why)));
        }
    }
    out
}

fn read_case(name: &str, dir: &Path, from: u64) -> Result<Case, String> {
    let mut inputs = BTreeMap::new();
    let mut facts = None;
    let mut tables = None;
    for entry in std::fs::read_dir(dir).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let file = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if path.is_dir() {
            if is_expected_dir(&file) {
                continue;
            }
            return Err(format!("`{file}` is a directory; a case's inputs are flat"));
        }
        let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
        match file.as_str() {
            FACTS => {
                facts = Some(read_facts(
                    std::str::from_utf8(&bytes).map_err(|_| format!("{FACTS} is not UTF-8"))?,
                )?);
            }
            RECORDS => {
                tables = Some(read_records(
                    std::str::from_utf8(&bytes).map_err(|_| format!("{RECORDS} is not UTF-8"))?,
                )?);
            }
            _ => {
                inputs.insert(file, bytes);
            }
        }
    }
    if !inputs.contains_key("config.yaml") {
        return Err("the case has no config.yaml".to_owned());
    }
    Ok(Case {
        name: name.to_owned(),
        dir: dir.to_path_buf(),
        from,
        inputs,
        facts: facts.ok_or_else(|| format!("the case has no {FACTS}"))?,
        tables,
    })
}

// ---- the records step over the case's snapshot ----

/// The IMPORT namespace in memory: a candidate applies only when its exact predicates hold, and a
/// native record written twice at one address is refused (the native store's absent predicate).
#[derive(Default)]
struct Import {
    rows: RefCell<BTreeMap<Vec<u8>, Vec<u8>>>,
    written: RefCell<Vec<Native>>,
}

fn address(native: &Native) -> String {
    match native {
        Native::Key(key) => format!("key/{}", key.id),
        Native::Usage(cell) => format!("usage/{}/{}", cell.bucket, cell.window_start),
        Native::Metering(row) => format!(
            "meter/{}/{}/{}/{}",
            row.bucket, row.key_id, row.provider, row.lane
        ),
        other => format!("{other:?}"),
    }
}

impl RecordStore for Import {
    fn scan(&self, ns: NamespaceId, after: Option<&[u8]>, limit: u32) -> Result<Page, StoreFail> {
        assert_eq!(ns.0, IMPORT_NS.0);
        let rows = self.rows.borrow();
        let mut rest = rows
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| k.as_slice() > a));
        let page: Vec<_> = rest
            .by_ref()
            .take(limit as usize)
            .map(|(k, v)| (k.clone(), SecureVec::from(v.clone())))
            .collect();
        let next = match (page.last(), rest.next()) {
            (Some((last, _)), Some(_)) => Some(last.clone()),
            _ => None,
        };
        Ok(Page { rows: page, next })
    }

    fn read(&self, _: NamespaceId, key: &[u8]) -> Result<Option<SecureVec>, StoreFail> {
        Ok(self
            .rows
            .borrow()
            .get(key)
            .map(|v| SecureVec::from(v.clone())))
    }

    fn commit(&self, c: Candidate) -> Result<Committed, StoreFail> {
        let mut rows = self.rows.borrow_mut();
        if !c
            .exact
            .iter()
            .all(|(_, k, v)| rows.get(k).map(Vec::as_slice) == Some(&v[..]))
        {
            return Ok(Committed::Conflict);
        }
        let mut written = self.written.borrow_mut();
        let mut taken: Vec<String> = written.iter().map(address).collect();
        for native in &c.records {
            let at = address(native);
            if taken.contains(&at) {
                return Ok(Committed::Conflict);
            }
            taken.push(at);
        }
        for (_, k) in &c.delete {
            rows.remove(k);
        }
        for (_, k, v) in &c.put {
            rows.insert(k.clone(), v.to_vec());
        }
        written.extend(c.records);
        Ok(Committed::Applied)
    }

    fn register(&self) -> Result<(), StoreFail> {
        Ok(())
    }
}

/// The SUMMARY a store writes with legacy rows: tags 1..=8, every count on tag 8 (`R0_ROW`).
fn summary(legacy_rows: i64) -> Vec<u8> {
    let mut out = vec![Cell::Int(6), Cell::Int(7)];
    for tag in 1..=ROW {
        let n = if tag == ROW { legacy_rows } else { 0 };
        out.extend([Cell::Int(n), Cell::Int(n), Cell::Int(0)]);
    }
    let digest = [0u8; 32];
    out.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    cells::value(&out)
}

fn import(tables: &[Table]) -> Import {
    let store = Import::default();
    {
        let mut rows = store.rows.borrow_mut();
        let mut n = 0i64;
        for table in tables {
            let mut head = vec![
                Cell::Text(&table.id),
                Cell::Int(table.role),
                Cell::Int(i64::try_from(table.pk.len()).expect("a key width")),
            ];
            head.extend(table.names.iter().map(|name| Cell::Text(name)));
            rows.insert(
                cells::key(HEAD, &[Cell::Text(&table.id)]),
                cells::value(&head),
            );
            for row in &table.rows {
                let mut key = vec![Cell::Text(&table.id)];
                for name in &table.pk {
                    let at = table
                        .column(name)
                        .unwrap_or_else(|| panic!("`{}`: no column `{name}`", table.id));
                    key.push(row[at].cell());
                }
                let mut value = vec![Cell::Text(&table.id)];
                value.extend(row.iter().map(Owned::cell));
                rows.insert(cells::key(ROW, &key), cells::value(&value));
                n += 1;
            }
        }
        rows.insert(SUMMARY_KEY.to_vec(), summary(n));
    }
    store
}

type Totals = BTreeMap<(String, String), u128>;

fn ledger(role: i64) -> Option<&'static str> {
    match role {
        USAGE => Some("usage"),
        METERING => Some("metering"),
        _ => None,
    }
}

/// What 1.5.5's own read returned, per ledger and unit: every money row's request counts, and each
/// count column under the class the plane's map names (scale 6); a negative count read as 0.
fn totals_in(tables: &[Table], legacy: &[(String, String)]) -> Totals {
    let mut out = Totals::new();
    for table in tables {
        let Some(ledger) = ledger(table.role) else {
            continue;
        };
        for row in &table.rows {
            let count = |name: &str| -> u128 {
                match table.column(name).map(|at| &row[at]) {
                    Some(Owned::Int(n)) => u128::from(u64::try_from(*n).unwrap_or(0)),
                    _ => 0,
                }
            };
            for unit in ["requests", "billable_requests"] {
                *out.entry((ledger.to_owned(), unit.to_owned())).or_default() += count(unit);
            }
            for column in COUNT_COLUMNS {
                let n = count(column);
                if n == 0 {
                    continue;
                }
                let class = legacy
                    .iter()
                    .find(|(from, _)| from == column)
                    .map_or(column, |(_, class)| class.as_str());
                *out.entry((ledger.to_owned(), class.to_owned()))
                    .or_default() += n * SCALE;
            }
        }
    }
    out
}

/// The same totals of the native records the step wrote.
fn totals_out(written: &[Native]) -> Totals {
    let mut out = Totals::new();
    let mut add = |ledger: &str, unit: &str, n: u64| {
        if n > 0 || unit.ends_with("requests") {
            *out.entry((ledger.to_owned(), unit.to_owned())).or_default() += u128::from(n);
        }
    };
    for native in written {
        match native {
            Native::Metering(row) => {
                add("metering", "requests", row.units.requests);
                add("metering", "billable_requests", row.units.billable_requests);
                for (class, n) in &row.classes {
                    add("metering", class, *n);
                }
            }
            Native::Usage(cell) => {
                add("usage", "requests", cell.head.requests);
                add("usage", "billable_requests", cell.head.billable_requests);
                for ((_, units), classes) in cell.lanes.iter().zip(&cell.classes) {
                    add("usage", "requests", units.requests);
                    add("usage", "billable_requests", units.billable_requests);
                    for (class, n) in classes {
                        add("usage", class, *n);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// A key's reach: every pool, or exactly these scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    /// Every scope of every kind (a 1.6.0 key with no stated list).
    Everything,
    /// `(kind, value)`, `value` `*` for every one of the kind.
    Scopes(BTreeSet<(String, String)>),
}

impl Reach {
    fn shown(&self) -> String {
        match self {
            Self::Everything => "every kind".to_owned(),
            Self::Scopes(scopes) if scopes.is_empty() => "nothing".to_owned(),
            Self::Scopes(scopes) => scopes
                .iter()
                .map(|(kind, value)| format!("{kind}:{value}"))
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// Whether every scope of `self` is reached by `before`.
    fn within(&self, before: &Self) -> bool {
        match (self, before) {
            (_, Self::Everything) => true,
            (Self::Everything, Self::Scopes(_)) => false,
            (Self::Scopes(after), Self::Scopes(before)) => after.iter().all(|(kind, value)| {
                before.contains(&(kind.clone(), "*".to_owned()))
                    || (value != "*" && before.contains(&(kind.clone(), value.clone())))
            }),
        }
    }
}

/// A 1.5.5 key row's reach: `allowed_pools` NULL is every pool; a JSON list is those pools.
fn reach_before(table: &Table, row: &[Owned]) -> Result<Reach, String> {
    let pools = match table.column("allowed_pools").map(|at| &row[at]) {
        None | Some(Owned::Null) => return Ok(Reach::Scopes(scope_set(&[("pool", "*")]))),
        Some(Owned::Text(json)) => json,
        Some(Owned::Int(_)) => return Err("allowed_pools is an integer".to_owned()),
    };
    let list: Value = yaml::from_str(pools).map_err(|error| error.to_string())?;
    let names = strings(Some(&list), "allowed_pools")?;
    Ok(Reach::Scopes(
        names
            .into_iter()
            .map(|name| ("pool".to_owned(), name))
            .collect(),
    ))
}

fn scope_set(scopes: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    scopes
        .iter()
        .map(|(kind, value)| ((*kind).to_owned(), (*value).to_owned()))
        .collect()
}

fn reach_after(key: &VirtualKey) -> Reach {
    match &key.allowed_scopes {
        None => Reach::Everything,
        Some(scopes) => Reach::Scopes(
            scopes
                .iter()
                .map(|scope| (scope.kind.clone(), scope.value.clone()))
                .collect(),
        ),
    }
}

/// The records step over the snapshot: `(totals.tsv, reach.tsv)`, or why it is red.
fn run_records(case: &Case, tables: &[Table]) -> Result<(String, String), String> {
    let (term, columns) = case
        .facts
        .legacy
        .clone()
        .ok_or("a case with records states the plane's legacy map (facts `legacy`)")?;
    let pairs: Vec<(&str, &str)> = columns
        .iter()
        .map(|(from, class)| (from.as_str(), class.as_str()))
        .collect();
    let legacy = LegacyColumns {
        term: &term,
        columns: &pairs,
    };
    let self_ids = case.facts.self_ids.clone();
    let derive = move |sub: &str, epoch: u64| -> String {
        self_ids
            .iter()
            .find(|(s, e, _)| s == sub && *e == epoch)
            .map_or_else(|| format!("not-{sub}-{epoch}"), |(_, _, id)| id.clone())
    };
    let inputs = records::Inputs {
        seal: None,
        self_id: Some(&derive),
        self_provider: None,
        stamped: false,
        // The scope kind the plane declaring the 1.5.5 names states (test data, as the boot hands it in).
        grant_kind: Some("pool"),
    };
    let store = import(tables);
    let report = records::run_with(&store, &inputs, Some(&legacy))
        .map_err(|refusal| format!("the records step refused: {refusal}"))?
        .ok_or("the records step found nothing to convert")?;
    let rows: u64 = tables.iter().map(|table| table.rows.len() as u64).sum();
    if report.legacy_rows != rows {
        return Err(format!(
            "{} of {rows} legacy rows converted",
            report.legacy_rows
        ));
    }
    if !store.rows.borrow().is_empty() {
        return Err("IMPORT still holds rows after the step".to_owned());
    }
    let written = store.written.borrow();
    let (want, got) = (totals_in(tables, &columns), totals_out(&written));
    if want != got {
        return Err(format!(
            "the totals in are not the totals out, per unit: in {want:?}, out {got:?}"
        ));
    }
    let mut totals = String::new();
    for ((ledger, unit), n) in &got {
        let _ = writeln!(totals, "{ledger}\t{unit}\t{n}");
    }
    let mut before = BTreeMap::new();
    for table in tables.iter().filter(|table| table.role == KEY) {
        for row in &table.rows {
            let id = match table.column("id").map(|at| &row[at]) {
                Some(Owned::Text(id)) => id.clone(),
                _ => return Err(format!("`{}`: a key row with no text id", table.id)),
            };
            before.insert(id, reach_before(table, row)?);
        }
    }
    let mut reach = String::new();
    let mut keys = 0;
    for native in written.iter() {
        let Native::Key(key) = native else {
            continue;
        };
        keys += 1;
        let after = reach_after(key);
        let was = before
            .get(&key.id)
            .ok_or_else(|| format!("key `{}` was not a 1.5.5 key", key.id))?;
        if !after.within(was) {
            return Err(format!(
                "key `{}` reaches more than before: {} after, {} before",
                key.id,
                after.shown(),
                was.shown()
            ));
        }
        let _ = writeln!(
            reach,
            "{}\t{}\t{}\t{}",
            key.id,
            was.shown(),
            after.shown(),
            key.idp_subject.as_deref().unwrap_or("-")
        );
    }
    if keys != before.len() {
        return Err(format!("{keys} keys written of {}", before.len()));
    }
    Ok((totals, reach))
}

// ---- the config upgrade ----

/// What one upgrade of a case left.
#[derive(Debug, PartialEq, Eq)]
struct Output {
    /// The files written or changed, by name.
    files: BTreeMap<String, Vec<u8>>,
    /// Every file after it, the lock aside.
    listing: Vec<String>,
    changes: String,
}

fn changes_text(changes: &[Change]) -> String {
    let mut out = String::new();
    for change in changes {
        let _ = writeln!(
            out,
            "{:?}\t{:?}\t{}",
            change.owner,
            change.action,
            change.line().replace('\n', "\\n")
        );
    }
    out
}

fn facts_of(case: &Case, dir: &Path) -> Facts {
    Facts {
        open_units: case.facts.open_units.clone(),
        catalog_keys: case.facts.catalog_keys.clone(),
        env: case_env,
        recovery_key_file: Some(recovery::key()),
        providers_env: "BUSBAR_PROVIDERS",
        cwd: dir.to_path_buf(),
        ephemeral_stores: case.facts.ephemeral_stores.clone(),
        // What the plane that owned 1.5.5's member sets declares (test data, as the boot hands it in):
        // its grant (root term, scope kind) and its 1.5.5 routed entries. It moves nothing.
        moves: Moves {
            reach: Some(busbar_migrate::LegacyReach {
                term: "pools".to_owned(),
                kind: "pool".to_owned(),
                routed: vec![vec!["models".to_owned()]],
            }),
            // The installed modules' declared `fetch` endpoint positions the case states.
            fetch_paths: case.facts.fetch_paths.clone(),
            // The scheme ports the distribution entries state, as the boot hands them in.
            scheme_ports: distribution_scheme_ports(),
            ..Moves::default()
        },
        operator: Operator {
            names: operator_names,
            digest: operator_digest,
        },
        exporter_roles: busbar_migrate::ExporterRoles::default(),
        // No name answers: a case judges its hosts as written, never by real DNS.
        resolver: busbar_migrate::Resolver::new(|_| Vec::new()),
    }
}

/// The scratch directory's path read as `<dir>`.
fn normal(dir: &Path, bytes: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let dir = dir.display().to_string();
    // Windows joins a name onto the directory with `\`; the goldens read `<dir>/<name>`.
    #[cfg(windows)]
    let text = text.replace(&format!("{dir}\\"), "<dir>/");
    text.replace(&dir, "<dir>").into_bytes()
}

/// Plan and write the case in `scratch` (its files already there); the output.
fn upgrade(case: &Case, scratch: &Scratch) -> Result<Output, String> {
    let dir = &scratch.0;
    let config = dir.join("config.yaml");
    let facts = facts_of(case, dir);
    let os_env = |name: &str| case_env(name).map(std::ffi::OsString::from);
    let interpolate = |text: &str| {
        busbar_kernel::config::interpolate_env_lookup(
            text,
            busbar_kernel::config::EnvSubst::Strict,
            &mut Vec::new(),
            case_env,
        )
    };
    let inputs = Inputs {
        path: &config,
        facts: &facts,
        check: &accept,
        env: &os_env,
        interpolate: &interpolate,
        ignore_overlay: false,
    };
    let plan = busbar_migrate::plan(&inputs).map_err(|refusal| format!("plan: {refusal}"))?;
    let again =
        busbar_migrate::plan(&inputs).map_err(|refusal| format!("the second plan: {refusal}"))?;
    if again.planned() != plan.planned()
        || again.catalog() != plan.catalog()
        || again.changes() != plan.changes()
    {
        return Err("planning twice from the same bytes did not give the same plan".to_owned());
    }
    let changes = changes_text(plan.changes());
    match busbar_migrate::write(&plan, &accept) {
        Ok(Written::Stamped) => {}
        Ok(other) => return Err(format!("write: {other:?}")),
        Err(refusal) => return Err(format!("write: {refusal}")),
    }
    let after = scratch.files();
    let written = after
        .get("config.yaml")
        .ok_or("config.yaml is gone after the write")?;
    let text = std::str::from_utf8(written).map_err(|_| "config.yaml is not UTF-8")?;
    match upgrade::config_version(text) {
        Ok(found) if found == CONFIG_FORMAT => {}
        other => return Err(format!("the output's stamp is {other:?}")),
    }
    if !matches!(upgrade::window(CONFIG_FORMAT), Window::Current) {
        return Err("the output's format is not this busbar's current window".to_owned());
    }
    match busbar_migrate::plan(&inputs) {
        Err(refusal)
            if refusal.word() == "CONFIG" && refusal.to_string().contains("nothing to upgrade") => {
        }
        Err(refusal) => return Err(format!("planning the output: {refusal}")),
        Ok(_) => return Err("the output entered a step again".to_owned()),
    }
    let mut files = BTreeMap::new();
    let mut listing = Vec::new();
    let suffixes = [upgrade::backup_suffix(case.from), KEPT_SUFFIX.to_owned()];
    let config = scratch.0.join("config.yaml");
    busbar_migrate::restore_original(&config, &recovery::key()).map_err(|e| e.to_string())?;
    for (name, bytes) in &after {
        if name.ends_with(LOCK_SUFFIX) {
            continue;
        }
        listing.push(name.clone());
        if name.ends_with('/') {
            continue;
        }
        if name == "config.yaml.1.5.5.overlay-index" {
            if !bytes.starts_with(b"\0busbar-overlay-index-v1\0v1:aead:") {
                return Err("missing authenticated overlay index".into());
            }
            continue;
        }
        let original = suffixes
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix.as_str()));
        if let Some(original) = original {
            if let Some(kept) = case.inputs.get(original) {
                if original == "config.yaml" {
                    if !bytes.starts_with(b"\0busbar-config-rollback-v1\0v1:aead:") {
                        return Err("missing authenticated config rollback envelope".to_owned());
                    }
                    if std::fs::read(&config).map_err(|e| e.to_string())? != *kept {
                        return Err("restored config differs from its original bytes".to_owned());
                    }
                } else if bytes.starts_with(b"\0busbar-overlay-rollback-v1\0v1:aead:") {
                    if std::fs::read(scratch.0.join(original)).map_err(|e| e.to_string())? != *kept
                    {
                        return Err("restored overlay differs from its original bytes".into());
                    }
                } else if kept != bytes {
                    return Err(format!("{name} is not byte-identical to {original}"));
                }
                continue;
            }
        }
        if case.inputs.get(name) != Some(bytes) {
            files.insert(name.clone(), normal(dir, bytes));
        }
    }
    if !after.contains_key(&format!("config.yaml{}", upgrade::backup_suffix(case.from))) {
        return Err("the original config.yaml was not kept".to_owned());
    }
    Ok(Output {
        files,
        listing,
        changes: String::from_utf8(normal(dir, changes.as_bytes())).unwrap_or(changes),
    })
}

fn fresh(case: &Case) -> Scratch {
    let scratch = Scratch::new();
    for (name, bytes) in &case.inputs {
        scratch.put(name, bytes);
    }
    scratch
}

/// The directory a crash left at each write point upgrades to `clean`.
fn converges(case: &Case, clean: &Output) -> Result<(), String> {
    let config = clean
        .files
        .get("config.yaml")
        .ok_or("no config.yaml output")?;
    let before: Vec<(&String, &Vec<u8>)> = clean
        .files
        .iter()
        .filter(|(name, _)| name.as_str() != "config.yaml")
        .collect();
    let kept = format!("config.yaml{}", upgrade::backup_suffix(case.from));
    for point in 0..3 {
        let scratch = fresh(case);
        for (name, bytes) in &before {
            scratch.put(name, bytes);
        }
        if point >= 1 {
            scratch.put(&format!("config.yaml{DEAD_TEMP}"), config);
        }
        if point >= 2 {
            scratch.put(&kept, &case.inputs["config.yaml"]);
        }
        let again = upgrade(case, &scratch)
            .map_err(|why| format!("after a crash at write point {point}: {why}"))?;
        if &again != clean {
            return Err(format!(
                "after a crash at write point {point} the upgrade did not converge: {:?} against \
                 {:?}",
                again.listing, clean.listing
            ));
        }
    }
    Ok(())
}

// ---- the expected output ----

/// The artifacts a case's run produced, by path under `to-<N>/`.
fn artifacts(output: &Output, records: Option<&(String, String)>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (name, bytes) in &output.files {
        out.insert(format!("{FILES}/{name}"), bytes.clone());
    }
    let mut listing = String::new();
    for name in &output.listing {
        listing.push_str(name);
        listing.push('\n');
    }
    out.insert("listing.txt".to_owned(), listing.into_bytes());
    out.insert(
        "changes.txt".to_owned(),
        output.changes.clone().into_bytes(),
    );
    if let Some((totals, reach)) = records {
        out.insert("totals.tsv".to_owned(), totals.clone().into_bytes());
        out.insert("reach.tsv".to_owned(), reach.clone().into_bytes());
    }
    out
}

/// Every file under `dir`, by its path relative to `dir` (`/`-separated).
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((at, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else {
            continue;
        };
        for entry in entries {
            let entry = entry.expect("an entry");
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.path().is_dir() {
                stack.push((entry.path(), format!("{name}/")));
            } else {
                out.insert(name, std::fs::read(entry.path()).expect("a corpus file"));
            }
        }
    }
    out
}

/// Compare the produced artifacts with `to-<CONFIG_FORMAT>/`; `Err` says how they differ, after
/// printing (or, blessed, writing) an unreleased directory's new content.
fn against_golden(case: &Case, produced: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    let target = case.dir.join(format!("to-{CONFIG_FORMAT}"));
    let unreleased = !target.exists() || target.join(UNRELEASED).exists();
    let mut golden = tree(&target);
    golden.remove(UNRELEASED);
    let refuses = golden.remove(REFUSES);
    if &golden == produced {
        return Ok(());
    }
    let mut differ: Vec<&str> = produced
        .iter()
        .filter(|(path, bytes)| golden.get(*path) != Some(*bytes))
        .map(|(path, _)| path.as_str())
        .collect();
    differ.extend(
        golden
            .keys()
            .filter(|path| !produced.contains_key(*path))
            .map(String::as_str),
    );
    if !unreleased {
        return Err(format!(
            "the released golden to-{CONFIG_FORMAT}/ differs at {differ:?}; a released golden \
             never changes: the upgrade's output changed"
        ));
    }
    if std::env::var_os(BLESS).is_some() {
        let _ = std::fs::remove_dir_all(&target);
        for (path, bytes) in produced {
            let file = target.join(path);
            std::fs::create_dir_all(file.parent().expect("a parent")).expect("bless a directory");
            std::fs::write(file, bytes).expect("bless a file");
        }
        if let Some(refuses) = refuses {
            std::fs::write(target.join(REFUSES), refuses).expect("keep the binary's judgment");
        }
        std::fs::write(target.join(UNRELEASED), b"").expect("bless the marker");
        return Ok(());
    }
    for (path, bytes) in produced {
        println!(
            "CORPUS-BLESS {}/to-{CONFIG_FORMAT}/{path} {}",
            case.name,
            hex(bytes)
        );
    }
    Err(format!(
        "the unreleased to-{CONFIG_FORMAT}/ differs at {differ:?} (the output it should hold is \
         printed as CORPUS-BLESS lines; {BLESS}=1 writes it)"
    ))
}

fn run_case(case: &Case) -> Result<(), String> {
    CASE_ENV
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone_from(&case.facts.env);
    OPERATOR_MODULES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone_from(&case.facts.operator_modules);
    let scratch = fresh(case);
    let output = upgrade(case, &scratch)?;
    drop(scratch);
    let records = match &case.tables {
        Some(tables) => Some(run_records(case, tables)?),
        None => None,
    };
    let produced = artifacts(&output, records.as_ref());
    let golden = against_golden(case, &produced);
    converges(case, &output)?;
    golden
}

/// Every case of every released version upgrades to its golden on the library, with every per-case
/// assertion of M6 (the module's header). Each case is stated red or green.
#[test]
fn every_corpus_case_upgrades_to_its_golden() {
    let mut red = Vec::new();
    let mut ran = 0;
    for case in cases() {
        ran += 1;
        let (name, verdict) = match case {
            Ok(case) => {
                let verdict = run_case(&case);
                (case.name, verdict)
            }
            Err((name, why)) => (name, Err(format!("the case cannot be read: {why}"))),
        };
        match verdict {
            Ok(()) => println!("CORPUS {name} green"),
            Err(why) => {
                println!("CORPUS {name} red: {why}");
                red.push(format!("{name}: {why}"));
            }
        }
    }
    assert!(ran > 0, "the corpus holds no case");
    assert!(
        red.is_empty(),
        "{} red of {ran}:\n{}",
        red.len(),
        red.join("\n")
    );
}

/// Every released file of the corpus is listed in its release's MANIFEST with its digest, and every
/// listed file is there: a released case is never edited, only new ones are added.
#[test]
fn each_released_corpus_file_matches_its_manifest() {
    let mut red = Vec::new();
    for (release, dir) in releases() {
        let manifest = std::fs::read_to_string(dir.join(MANIFEST))
            .unwrap_or_else(|error| panic!("corpus/{release}/{MANIFEST}: {error}"));
        let mut listed = BTreeMap::new();
        for line in manifest.lines().filter(|line| !line.is_empty()) {
            let (digest, path) = line
                .split_once("  ")
                .unwrap_or_else(|| panic!("corpus/{release}/{MANIFEST}: `{line}`"));
            assert!(
                listed.insert(path.to_owned(), digest.to_owned()).is_none(),
                "corpus/{release}/{MANIFEST} lists {path} twice"
            );
        }
        let mut files = tree(&dir);
        files.remove(MANIFEST);
        let unreleased: Vec<String> = files
            .keys()
            .filter(|path| path.ends_with(&format!("/{UNRELEASED}")))
            .map(|path| path.trim_end_matches(UNRELEASED).to_owned())
            .collect();
        files.retain(|path, _| !unreleased.iter().any(|dir| path.starts_with(dir.as_str())));
        for (path, bytes) in &files {
            let digest = hex(&busbar_contract::crypto::sha256(bytes));
            match listed.get(path) {
                Some(want) if *want == digest => {}
                Some(_) => red.push(format!(
                    "corpus/{release}/{path} changed after its release (a released case is never \
                     edited; add a new case instead)"
                )),
                None => red.push(format!(
                    "corpus/{release}/{path} is not in {MANIFEST}; a new released file is listed \
                     as `{digest}  {path}`"
                )),
            }
        }
        for path in listed.keys() {
            if !files.contains_key(path) {
                red.push(format!(
                    "corpus/{release}/{path} is listed in {MANIFEST} and gone (a released case \
                     is never removed)"
                ));
            }
        }
    }
    assert!(red.is_empty(), "{}", red.join("\n"));
}

/// The four files of `src/tests/golden/` are the corpus's seed, bytes unchanged.
#[test]
fn the_seed_cases_are_the_golden_files_byte_for_byte() {
    let seed = |path: &str| std::fs::read(Path::new(CORPUS).join(path)).expect("a seed file");
    for (case, source, golden) in [
        (
            "store_less",
            include_bytes!("../src/tests/golden/store_less.1.5.5.yaml").as_slice(),
            include_bytes!("../src/tests/golden/store_less.1.6.yaml").as_slice(),
        ),
        (
            "fleet",
            include_bytes!("../src/tests/golden/fleet.1.5.5.yaml").as_slice(),
            include_bytes!("../src/tests/golden/fleet.1.6.yaml").as_slice(),
        ),
    ] {
        assert_eq!(seed(&format!("1.5.5/{case}/config.yaml")), source, "{case}");
        assert_eq!(
            seed(&format!(
                "1.5.5/{case}/to-{CONFIG_FORMAT}/{FILES}/config.yaml"
            )),
            golden,
            "{case}"
        );
    }
}

/// The scheme ports [`DISTRIBUTION`] states (`[package.metadata.busbar.scheme-ports]`, each row
/// `<identity> = "<scheme>:<port> ..."`), as the boot hands them in (`src/linked_gen.rs` `scheme_port_rows`).
fn distribution_scheme_ports() -> Vec<SchemePort> {
    let mut ports = Vec::new();
    let mut inside = false;
    for line in DISTRIBUTION.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == "[package.metadata.busbar.scheme-ports]";
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (_, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("a scheme-ports row is `<identity> = \"...\"`: {line}"));
        for stated in value.trim().trim_matches('"').split_whitespace() {
            let (scheme, port) = stated
                .split_once(':')
                .unwrap_or_else(|| panic!("a scheme port is `<scheme>:<port>`: {stated}"));
            ports.push(SchemePort {
                scheme: scheme.to_owned(),
                port: port
                    .parse()
                    .unwrap_or_else(|_| panic!("a scheme port's port is 1-65535: {stated}")),
            });
        }
    }
    ports
}
