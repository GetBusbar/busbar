// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-PLAN E16 (with DESIGN-REVIEW E16-C1, M6) red-first: every 1.5.5 shape core used to own
//! moves through a generic mechanism driven by what the installed planes declare, and nothing else.
//! A 1.5.5 config with `models:`, a `limits` key, a root `rate_card:` and `per_request_fee:`
//! migrates to the D1b (the plane's block, `D_ADOPTS_ROOT`) and D3a (`units.<class>` under the
//! plane's card by its `D_LEGACY_CLASS` map, the fee under `fees`) shapes; `issuer:` (core's own)
//! and the provider entry (its format does not change) are kept as written; a 1.5.5 ledger converts
//! to `(lane, unit, count)` rows with identical totals; and a legacy name the plane declares no
//! class for refuses the upgrade naming it, never dropped and never zeroed.

#[path = "support/recovery.rs"]
mod recovery;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::records::units::{self, LegacyColumns, UnitCounts};
use busbar_migrate::records::{Metering, Units, UsageCell};
use busbar_migrate::{plan, Adopted, Facts, Inputs, LegacyPlane, Moves};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-arch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    /// config.yaml with `text`, and the empty catalog 1.5.5 required beside it.
    fn deployment(&self, text: &str) -> PathBuf {
        std::fs::write(self.0.join("providers.yaml"), "{}\n").expect("catalog");
        let path = self.0.join("config.yaml");
        std::fs::write(&path, text).expect("config.yaml");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn accept(_: &str, _: Option<&str>) -> Result<(), String> {
    Ok(())
}

const SOURCE: &str = "\
# a 1.5.5 gateway
listen: 0.0.0.0:8080
auth:
  chain: [keys]
providers:
  vertex:
    protocol: gemini
    auth: jwt-bearer
    api_key: { env: VERTEX_SA }
    scope: https://www.googleapis.com/auth/cloud-platform
models:
  gemini:
    provider: vertex
limits:
  default_max_tokens: 4096
  pool_max_idle_per_host: 8
rate_card:
  gemini:
    input_utok: 1.25
    output_utok: 10
per_request_fee: 2
issuer:
  issuer: https://gw.example.com
store:
  module: memory
";

/// The term a stand-in plane declares.
const TERM: &str = "xyz";

/// The stand-in plane's `D_LEGACY_CLASS` map: its 1.5.5 card fields and ledger columns, each to one
/// of its declared classes, and its card fields on the 1.5.5 protocol the fixture's lane speaks
/// (`<field>.<protocol>`, RULING (c)): `gemini` billed every tier as its own, and counted no write.
const LEGACY: [(&str, &str); 12] = [
    ("input_utok.gemini", "input"),
    ("output_utok.gemini", "output"),
    ("cache_read_utok.gemini", "cache_read"),
    ("cache_write_utok.gemini", "cache_write"),
    ("input_utok", "input"),
    ("output_utok", "output"),
    ("cache_read_utok", "cache_read"),
    ("cache_write_utok", "cache_write"),
    ("tokens_input", "input"),
    ("tokens_output", "output"),
    ("tokens_cache_read", "cache_read"),
    ("tokens_cache_write", "cache_write"),
];

fn legacy_plane(map: &[(&str, &str)]) -> LegacyPlane {
    LegacyPlane {
        term: TERM.to_owned(),
        classes: map
            .iter()
            .map(|(from, class)| ((*from).to_owned(), (*class).to_owned()))
            .collect(),
    }
}

/// What a build whose plane declares `xyz`, adopts `models` and a limits key, and maps its legacy
/// names, hands the upgrade.
fn declared(map: &[(&str, &str)]) -> Facts {
    let mut facts = Facts::of_process(Vec::new(), vec!["protocol".to_owned()], "BUSBAR_PROVIDERS");
    facts.env = no_env;
    facts.resolver = busbar_migrate::Resolver::new(|_| Vec::new());
    facts.recovery_key_file = Some(recovery::key());
    let adopt = |from: &[&str], into: &[&str]| Adopted {
        from: from.iter().map(|s| (*s).to_owned()).collect(),
        term: TERM.to_owned(),
        into: into.iter().map(|s| (*s).to_owned()).collect(),
    };
    facts.moves = Moves {
        terms: vec![TERM.to_owned()],
        adopted: vec![
            adopt(&["models"], &["models"]),
            adopt(
                &["limits", "default_max_tokens"],
                &["limits", "default_max_tokens"],
            ),
        ],
        legacy: Some(legacy_plane(map)),
        // The 1.5.5 grant and routed entries as the plane that owned 1.5.5's member sets declares them.
        reach: Some(busbar_migrate::LegacyReach {
            term: "pools".to_owned(),
            kind: "pool".to_owned(),
            routed: vec![vec!["models".to_owned()]],
        }),
        ..Moves::default()
    };
    facts
}

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

#[test]
fn arch_1_6_moves_a_1_5_5_config_to_the_plane_owned_shapes() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let facts = declared(&LEGACY);
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let doc: Value = yaml::from_str(planned.planned()).expect("the planned document parses");

    // D1b: the plane's root block holds what it adopted; core keeps its own limits key.
    assert!(doc.get("models").is_none(), "{}", planned.planned());
    assert_eq!(
        at(&doc, &[TERM, "models", "gemini", "provider"]).and_then(Value::as_str),
        Some("vertex")
    );
    assert_eq!(
        at(&doc, &[TERM, "limits", "default_max_tokens"]).and_then(ValueExt::as_u64),
        Some(4096)
    );
    // Core's own connection key keeps its value under its 1.6.0 name (formats/1.5.5/key-moves.tsv).
    assert_eq!(
        at(&doc, &["limits", "idle_conns_per_host"]).and_then(ValueExt::as_u64),
        Some(8)
    );
    assert!(at(&doc, &["limits", "pool_max_idle_per_host"]).is_none());
    assert!(at(&doc, &["limits", "default_max_tokens"]).is_none());

    // D3a: the card and the fee sit under the plane's block, every field a declared class, priced
    // as on 1.5.5 by the plane's rows for the lane's 1.5.5 protocol `gemini` (omitted cache_read and
    // cache_write at 0: 1.5.5 billed them at 0 there, and its gemini reader counted no write).
    assert!(doc.get("rate_card").is_none() && doc.get("per_request_fee").is_none());
    let lane = at(&doc, &[TERM, "rate_card", "gemini"]).expect("the lane moved");
    assert!(lane.get("input_utok").is_none() && lane.get("output_utok").is_none());
    let units = lane.get("units").expect("the lane's units");
    assert!(units.get("input").is_some(), "input priced");
    assert!(units.get("output").is_some(), "output priced");
    assert_eq!(
        units.get("cache_write").and_then(ValueExt::as_u64),
        Some(0),
        "cache_write at 0, as 1.5.5 billed it on this protocol (RULING (c); was: at input)"
    );
    assert_eq!(
        units.get("cache_read").and_then(ValueExt::as_u64),
        Some(0),
        "cache_read at 0, as 1.5.5 billed it"
    );
    assert_eq!(
        at(&doc, &[TERM, "fees", "per_request"]).and_then(ValueExt::as_u64),
        Some(2)
    );

    // Kept as written: core's `issuer:` and the provider entry's format (M6).
    assert_eq!(
        at(&doc, &["issuer", "issuer"]).and_then(Value::as_str),
        Some("https://gw.example.com")
    );
    assert_eq!(
        at(&doc, &["providers", "vertex", "auth"]).and_then(Value::as_str),
        Some("jwt-bearer")
    );
    assert_eq!(
        at(&doc, &["providers", "vertex", "api_key", "env"]).and_then(Value::as_str),
        Some("VERTEX_SA")
    );
    assert!(at(&doc, &["providers", "vertex", "scope"]).is_some());
    assert!(at(&doc, &["identity-providers", "vertex-outbound"]).is_none());
}

// OAC-5 under DESIGN-REFINE R22: the documented `issuer:` block stays the top-level `issuer:` (no
// `auth.issuance`, no `identity-providers.oauth-as` instance, no chain member, no `public_url`
// derived from its `issuer`). The upgrade writes nothing for it, whatever its keys, and running it
// a second time changes nothing.

/// A 1.5.5 config with `public_url` (when given) and an `issuer:` block naming `issuer`.
fn with_oauth_as(public_url: Option<&str>, issuer: &str) -> String {
    let public_url = public_url.map_or_else(String::new, |url| format!("public_url: {url}\n"));
    format!(
        "listen: 0.0.0.0:8080\n{public_url}auth:\n  chain: [keys]\nissuer:\n  issuer: {issuer}\n  \
         key_id: as-1\n  default_grant: [read]\n  access_token_ttl_secs: 600\n  fapi2: true\n\
         store:\n  module: memory\n"
    )
}

/// The upgrade of `text`: the planned document, its report, and the proof that a second run over
/// the planned file changes nothing (it is stamped, so the upgrade refuses with nothing to do).
fn upgraded_once(text: &str) -> (Value, Vec<String>) {
    let dir = Dir::new();
    let path = dir.deployment(text);
    let facts = declared(&LEGACY);
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let doc: Value = yaml::from_str(planned.planned()).expect("the planned document parses");
    std::fs::write(&path, planned.planned()).expect("the planned config.yaml");
    let again = plan(&Inputs::new(&path, &facts, &accept)).expect_err("a second run is a no-op");
    assert_eq!(again.word(), "CONFIG", "{again}");
    assert!(again.to_string().contains("nothing to upgrade"), "{again}");
    (doc, planned.report().to_vec())
}

/// Nothing the cancelled moves would have written is present, and no report line names the block.
fn nothing_written_for_oauth_as(doc: &Value, report: &[String]) {
    assert!(at(doc, &["auth", "issuance"]).is_none(), "no auth.issuance");
    assert!(
        at(doc, &["identity-providers", "oauth-as"]).is_none()
            && at(doc, &["identity-providers", "issuer"]).is_none(),
        "no auth instance for the authorization server"
    );
    assert_eq!(
        at(doc, &["auth", "chain"]),
        Some(&yaml::from_str::<Value>("[keys]").unwrap()),
        "the chain is unchanged"
    );
    assert!(
        at(doc, &["auth", "role_bindings"]).is_none(),
        "no role binding written"
    );
    assert!(
        report.iter().all(|line| !line.contains("issuer")),
        "{report:?}"
    );
}

#[test]
fn oauth_as_block_loads_unchanged() {
    let source = with_oauth_as(Some("https://gw.example.com"), "https://gw.example.com");
    let (doc, report) = upgraded_once(&source);
    let before: Value = yaml::from_str(&source).expect("the source parses");
    assert_eq!(
        doc.get("issuer"),
        before.get("issuer"),
        "every key of the block kept as written"
    );
    assert_eq!(doc.get("public_url"), before.get("public_url"));
    nothing_written_for_oauth_as(&doc, &report);
}

#[test]
fn oauth_as_issuer_is_not_written_to_public_url_when_absent() {
    let (doc, report) = upgraded_once(&with_oauth_as(None, "https://gw.example.com"));
    assert!(doc.get("public_url").is_none(), "no public_url derived");
    assert_eq!(
        at(&doc, &["issuer", "issuer"]).and_then(Value::as_str),
        Some("https://gw.example.com"),
        "the issuer identity is kept"
    );
    nothing_written_for_oauth_as(&doc, &report);
}

#[test]
fn oauth_as_issuer_that_differs_is_kept_and_writes_nothing() {
    let (doc, report) = upgraded_once(&with_oauth_as(
        Some("https://gw.example.com"),
        "https://as.example.com/tenant",
    ));
    assert_eq!(
        doc.get("public_url").and_then(Value::as_str),
        Some("https://gw.example.com"),
        "public_url unchanged"
    );
    assert_eq!(
        at(&doc, &["issuer", "issuer"]).and_then(Value::as_str),
        Some("https://as.example.com/tenant"),
        "the issuer identity is never changed: clients keep discovering it and issued tokens keep verifying"
    );
    nothing_written_for_oauth_as(&doc, &report);
}

#[test]
fn oauth_as_absent_writes_nothing() {
    let (doc, report) =
        upgraded_once("listen: 0.0.0.0:8080\nauth:\n  chain: [keys]\nstore:\n  module: memory\n");
    assert!(doc.get("issuer").is_none(), "no block created");
    assert!(doc.get("public_url").is_none(), "no public_url created");
    nothing_written_for_oauth_as(&doc, &report);
}

/// A destination an operator already uses is never overwritten: a pool named like an adopted root
/// refuses CONFIG naming the path, and nothing is planned.
#[test]
fn arch_1_6_moves_never_overwrite_an_occupied_destination() {
    let dir = Dir::new();
    let path = dir.deployment(&format!(
        "{SOURCE}{TERM}:\n  models:\n    members: [gemini]\n"
    ));
    let facts = declared(&LEGACY);
    let refusal = plan(&Inputs::new(&path, &facts, &accept)).expect_err("occupied destination");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(
        refusal.to_string().contains(&format!("`{TERM}.models`")),
        "{refusal}"
    );
}

/// LAW 7 keeps 1.5.5 serving (RULES A6): a 1.5.5 document that names a provider and nothing the
/// plane adopts (no `models:`, no `pools:`) gets that plane's section written empty, so the plane
/// 1.5.5 always served is opened on the upgraded node; the provider entry is kept as written. A
/// section the operator wrote is kept, and a document with no providers gets none.
#[test]
fn a_1_5_5_providers_only_config_keeps_the_legacy_plane_open() {
    let (doc, report) = upgraded_once(
        "listen: 127.0.0.1:8080\nauth:\n  chain: [keys]\nproviders:\n  mock:\n    api_key: none\n\
         store:\n  module: memory\n",
    );
    assert_eq!(
        doc.get(TERM),
        Some(&Value::Map(Vec::new())),
        "the legacy plane's section is written empty: {doc:?}"
    );
    assert_eq!(
        at(&doc, &["providers", "mock", "api_key"]).and_then(Value::as_str),
        Some("none"),
        "the provider entry is kept as written"
    );
    assert!(
        report
            .iter()
            .any(|line| line.contains(&format!("`{TERM}: {{}}`"))),
        "one report line names the written section: {report:?}"
    );

    let (written, _) = upgraded_once(&format!(
        "listen: 127.0.0.1:8080\nauth:\n  chain: [keys]\nproviders:\n  mock:\n    api_key: none\n\
         {TERM}:\n  format: 5\nstore:\n  module: memory\n"
    ));
    assert_eq!(
        at(&written, &[TERM, "format"]).and_then(ValueExt::as_u64),
        Some(5),
        "a section the operator wrote is kept as written"
    );

    let (bare, _) = upgraded_once("listen: 127.0.0.1:8080\nauth:\n  chain: [keys]\n");
    assert!(
        bare.get(TERM).is_none(),
        "no providers, no section written: {bare:?}"
    );
}

/// A build whose planes declare nothing moves nothing: the root shapes stay for the core that
/// still reads them.
#[test]
fn arch_1_6_moves_nothing_without_declarations() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let mut facts = Facts::of_process(Vec::new(), vec!["protocol".to_owned()], "BUSBAR_PROVIDERS");
    facts.env = no_env;
    facts.resolver = busbar_migrate::Resolver::new(|_| Vec::new());
    facts.recovery_key_file = Some(recovery::key());
    let planned = plan(&Inputs::new(&path, &facts, &accept)).expect("plans");
    let doc: Value = yaml::from_str(planned.planned()).expect("parses");
    for root in ["models", "rate_card", "per_request_fee", "issuer"] {
        assert!(
            doc.get(root).is_some(),
            "{root} kept:\n{}",
            planned.planned()
        );
    }
}

/// E16-C1: a 1.5.5 card field or ledger column the plane declares no class for refuses the
/// upgrade naming it; the price and the counts are never dropped and never zeroed.
#[test]
fn undeclared_legacy_column_refused() {
    let dir = Dir::new();
    let path = dir.deployment(SOURCE);
    let without_output: Vec<(&str, &str)> = LEGACY
        .iter()
        .copied()
        .filter(|(from, _)| !from.contains("output"))
        .collect();
    let facts = declared(&without_output);
    let refusal = plan(&Inputs::new(&path, &facts, &accept)).expect_err("undeclared field");
    assert_eq!(refusal.word(), "CONFIG", "{refusal}");
    assert!(
        refusal
            .to_string()
            .contains("`rate_card.gemini.output_utok`"),
        "{refusal}"
    );

    let columns = LegacyColumns {
        term: TERM,
        columns: &without_output,
    };
    for output in [0, 5] {
        let refused = units::of_units("gemini", &counts(1, 3, output, 0, 0), &columns)
            .expect_err("undeclared column");
        assert_eq!(refused.word(), "UNKNOWN", "{refused}");
        assert!(refused.to_string().contains("`tokens_output`"), "{refused}");
    }
}

fn counts(requests: u64, input: u64, output: u64, read: u64, write: u64) -> Units {
    Units {
        requests,
        billable_requests: requests,
        tokens_input: input,
        tokens_output: output,
        tokens_cache_read: read,
        tokens_cache_write: write,
    }
}

#[test]
fn arch_1_6_moves_a_1_5_5_ledger_round_trips_with_identical_totals() {
    let columns: Vec<(&str, &str)> = LEGACY
        .iter()
        .copied()
        .filter(|(from, _)| from.starts_with("tokens_"))
        .collect();
    let legacy = LegacyColumns {
        term: TERM,
        columns: &columns,
    };
    let metering = [
        Metering {
            bucket: "b1".to_owned(),
            key_id: "k1".to_owned(),
            provider: "vertex".to_owned(),
            lane: "gemini".to_owned(),
            key_group_at_use: "g".to_owned(),
            pricing_version: "v1".to_owned(),
            units: counts(3, 1_250_000_000, 2_000_000, 7_000_000, 0),
            classes: Vec::new(),
        },
        Metering {
            bucket: "b1".to_owned(),
            key_id: "k2".to_owned(),
            provider: "vertex".to_owned(),
            lane: "flash".to_owned(),
            key_group_at_use: "g".to_owned(),
            pricing_version: "v1".to_owned(),
            units: counts(1, u64::MAX / 4, 1, 0, 9_000_000),
            classes: Vec::new(),
        },
    ];
    let usage = UsageCell {
        bucket: "b1".to_owned(),
        window_start: 1_700_000_000,
        headless: false,
        head: counts(4, 0, 0, 0, 0),
        lanes: vec![
            ("gemini".to_owned(), counts(3, 5, 6, 7, 8)),
            ("flash".to_owned(), counts(1, 1, 0, 0, 2)),
        ],
        classes: vec![Vec::new(), Vec::new()],
    };
    let mut rows: Vec<UnitCounts> = metering
        .iter()
        .map(|row| units::of_units(&row.lane, &row.units, &legacy).expect("converts"))
        .collect();
    rows.extend(
        usage
            .lanes
            .iter()
            .map(|(lane, cell)| units::of_units(lane, cell, &legacy).expect("converts")),
    );

    // Every lane is qualified with its plane; request counts are carried whole.
    for (row, lane) in rows.iter().zip(["gemini", "flash", "gemini", "flash"]) {
        assert_eq!(row.lane, units::qualified(TERM, lane));
        assert_ne!(row.lane, lane);
    }
    assert_eq!(
        rows.iter().map(|row| row.requests).sum::<u64>(),
        3 + 1 + 3 + 1
    );

    // The per-unit totals equal the 1.5.5 per-column totals, exactly.
    let sources: Vec<Units> = metering
        .iter()
        .map(|row| row.units)
        .chain(usage.lanes.iter().map(|(_, units)| *units))
        .collect();
    let column = |pick: fn(&Units) -> u64| -> u64 { sources.iter().map(pick).sum() };
    let totals = units::totals(&rows).expect("totals");
    let total = |unit: &str| {
        totals
            .iter()
            .find(|(name, _)| name == unit)
            .map_or(0, |(_, count)| *count)
    };
    assert_eq!(total("input"), column(|u| u.tokens_input));
    assert_eq!(total("output"), column(|u| u.tokens_output));
    assert_eq!(total("cache_read"), column(|u| u.tokens_cache_read));
    assert_eq!(total("cache_write"), column(|u| u.tokens_cache_write));
}

// PV-10 / UD-60 (owner YES, 19 Nov 20:09): 1.5.5 sent to a provider whose effective `base_url` (the
// operator's entry over the catalog it read) is http:// with no setting. 1.6.0 admits plaintext only
// under the dialling instance's `insecure_transport`, so the upgrade writes that acceptance on the
// plane that serves the provider, with a reason, one warning line and one audit row per provider. A
// credential to a host that is not loopback cannot be carried (1.6.0 never sends one in clear) and
// is reported instead; an https:// provider gets nothing.

/// The 1.5.5 catalog of the plaintext cases: a loopback Ollama, a LAN vLLM and a cloud entry.
const PLAIN_CATALOG: &str = "\
ollama:
  protocol: openai
  base_url: http://127.0.0.1:11434/v1
vllm:
  protocol: openai
  base_url: http://10.0.0.5:8000/v1
cloud:
  protocol: openai
  base_url: https://api.example.com/v1
";

/// A 1.5.5 config whose models use `providers` (written under `providers:` as given).
fn with_providers(providers: &str, models: &str) -> String {
    format!(
        "listen: 127.0.0.1:8080\nauth:\n  chain: [keys]\nproviders:\n{providers}models:\n{models}\
         store:\n  module: memory\n"
    )
}

/// [`upgraded_once`] over `text` with [`PLAIN_CATALOG`] beside it.
fn upgraded_with_catalog(text: &str) -> (Value, Vec<String>) {
    let dir = Dir::new();
    let path = dir.deployment(text);
    std::fs::write(dir.0.join("providers.yaml"), PLAIN_CATALOG).expect("catalog");
    let facts = declared(&LEGACY);
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"));
    let doc: Value = yaml::from_str(planned.planned()).expect("the planned document parses");
    std::fs::write(&path, planned.planned()).expect("the planned config.yaml");
    let again = plan(&Inputs::new(&path, &facts, &accept)).expect_err("a second run is a no-op");
    assert!(again.to_string().contains("nothing to upgrade"), "{again}");
    (doc, planned.report().to_vec())
}

/// The report lines that name `providers.<name>`.
fn lines_naming<'r>(report: &'r [String], name: &str) -> Vec<&'r String> {
    let needle = format!("`providers.{name}");
    report
        .iter()
        .filter(|line| line.contains(&needle))
        .collect()
}

#[test]
fn a_1_5_5_http_provider_keeps_answering() {
    let (doc, report) = upgraded_with_catalog(&with_providers(
        "  ollama:\n    api_key: none\n  vllm:\n    api_key: none\n",
        "  llama:\n    provider: ollama\n  qwen:\n    provider: vllm\n",
    ));
    let acceptance = at(&doc, &[TERM, "insecure_transport"])
        .unwrap_or_else(|| panic!("the serving plane carries the acceptance: {doc:?}"));
    assert_eq!(
        acceptance.get("accept").and_then(Value::as_str),
        Some("plaintext")
    );
    let reason = acceptance
        .get("reason")
        .and_then(Value::as_str)
        .expect("a reason");
    assert!(
        reason.contains("1.5.5") && !reason.trim_start().starts_with("<why"),
        "{reason}"
    );
    for name in ["ollama", "vllm"] {
        let lines = lines_naming(&report, name);
        assert_eq!(lines.len(), 1, "one warning line per provider: {report:?}");
        assert!(
            lines[0].starts_with("BUSBAR-3162: ")
                && lines[0].contains(&format!("{TERM}.insecure_transport"))
                && lines[0].contains("was written by the migration"),
            "{}",
            lines[0]
        );
    }
    assert!(
        lines_naming(&report, "ollama")[0].contains("127.0.0.1:11434")
            && !lines_naming(&report, "ollama")[0].contains("/v1"),
        "the host is named, the path is not"
    );
    // The provider entries are left as written (M6): nothing renamed, no credential moved.
    assert_eq!(
        at(&doc, &["providers", "ollama", "api_key"]).and_then(Value::as_str),
        Some("none")
    );
    assert!(at(&doc, &["providers", "ollama", "insecure_transport"]).is_none());
}

#[test]
fn a_credentialed_plaintext_provider_off_loopback_is_reported() {
    let (doc, report) = upgraded_with_catalog(&with_providers(
        "  vllm:\n    api_key: { env: VLLM_KEY }\n",
        "  qwen:\n    provider: vllm\n",
    ));
    assert!(
        at(&doc, &[TERM, "insecure_transport"]).is_none(),
        "no acceptance carries a credential in clear off loopback: {doc:?}"
    );
    let lines = lines_naming(&report, "vllm");
    assert_eq!(lines.len(), 1, "{report:?}");
    assert!(
        lines[0].starts_with("BUSBAR-3160: ")
            && lines[0].contains("10.0.0.5:8000")
            && lines[0].contains("api_key: none")
            && lines[0].contains("https://")
            && !lines[0].contains("was written by the migration"),
        "{}",
        lines[0]
    );
    // A credential to a loopback literal is carried: 1.6.0 admits it under the acceptance.
    let (doc, report) = upgraded_with_catalog(&with_providers(
        "  ollama:\n    api_key: { env: OLLAMA_KEY }\n",
        "  llama:\n    provider: ollama\n",
    ));
    assert!(at(&doc, &[TERM, "insecure_transport"]).is_some(), "{doc:?}");
    assert!(lines_naming(&report, "ollama")[0].starts_with("BUSBAR-3162: "));
}

#[test]
fn an_https_provider_gets_no_acceptance() {
    let (doc, report) = upgraded_with_catalog(&with_providers(
        "  cloud:\n    api_key: { env: CLOUD_KEY }\n  ollama:\n    api_key: none\n    base_url: \
         https://127.0.0.1:11434/v1\n",
        "  big:\n    provider: cloud\n  llama:\n    provider: ollama\n",
    ));
    assert!(at(&doc, &[TERM, "insecure_transport"]).is_none(), "{doc:?}");
    assert!(lines_naming(&report, "cloud").is_empty(), "{report:?}");
    assert!(
        lines_naming(&report, "ollama").is_empty(),
        "the operator's https:// entry wins over the catalog's http://: {report:?}"
    );
}

#[test]
fn an_operator_acceptance_is_kept_and_nothing_is_written() {
    let source = format!(
        "{}{TERM}:\n  insecure_transport: {{ accept: plaintext, reason: \"lab box\" }}\n",
        with_providers(
            "  ollama:\n    api_key: none\n",
            "  llama:\n    provider: ollama\n"
        )
    );
    let (doc, report) = upgraded_with_catalog(&source);
    assert_eq!(
        at(&doc, &[TERM, "insecure_transport", "reason"]).and_then(Value::as_str),
        Some("lab box")
    );
    assert!(lines_naming(&report, "ollama").is_empty(), "{report:?}");
}

// R3 (DESIGN-REFINE §1): legacy rows are read only through their table's head, by name and role.

use std::cell::RefCell;
use std::collections::BTreeMap;

use busbar_contract::persistence::cells::{self, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::secure::SecureVec;
use busbar_migrate::records::{
    self, Candidate, Committed, Native, Page, RecordStore, StoreFail, HEAD, ROW,
};

/// An IMPORT namespace in memory that applies a candidate only when its exact predicates hold.
#[derive(Default)]
struct Import {
    rows: RefCell<BTreeMap<Vec<u8>, Vec<u8>>>,
    written: RefCell<Vec<Native>>,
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
        for (_, k) in &c.delete {
            rows.remove(k);
        }
        for (_, k, v) in &c.put {
            rows.insert(k.clone(), v.to_vec());
        }
        self.written.borrow_mut().extend(c.records);
        Ok(Committed::Applied)
    }

    fn register(&self) -> Result<(), StoreFail> {
        Ok(())
    }
}

/// The 1.5.5 role of a metering table (its R0 tag in 1.5.5).
const METERING_ROLE: i64 = 6;

/// A store's IMPORT for one metering table named `table` whose columns are `names` (a head unless
/// `headless`), one row per `values`, and the SUMMARY counting tags 1..=8.
fn import(table: &str, names: &[&str], values: &[Vec<Cell<'_>>], headless: bool) -> Import {
    import_role(METERING_ROLE, table, names, values, headless)
}

/// [`import`] for a table of any 1.5.5 role.
fn import_role(
    role: i64,
    table: &str,
    names: &[&str],
    values: &[Vec<Cell<'_>>],
    headless: bool,
) -> Import {
    let store = Import::default();
    {
        let mut rows = store.rows.borrow_mut();
        if !headless {
            let mut head = vec![Cell::Text(table), Cell::Int(role), Cell::Int(1)];
            head.extend(names.iter().map(|name| Cell::Text(name)));
            rows.insert(cells::key(HEAD, &[Cell::Text(table)]), cells::value(&head));
        }
        for (at, row) in values.iter().enumerate() {
            let pk = i64::try_from(at).unwrap();
            let mut cells_of = vec![Cell::Text(table)];
            cells_of.extend(row.iter().copied());
            rows.insert(
                cells::key(ROW, &[Cell::Text(table), Cell::Int(pk)]),
                cells::value(&cells_of),
            );
        }
        let n = i64::try_from(values.len()).unwrap();
        let mut summary = vec![Cell::Int(6), Cell::Int(7)];
        for tag in 1..=8u8 {
            let counted = if tag == ROW { n } else { 0 };
            summary.extend([Cell::Int(counted), Cell::Int(counted), Cell::Int(0)]);
        }
        let digest = [0u8; 32];
        summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
        rows.insert(records::SUMMARY_KEY.to_vec(), cells::value(&summary));
    }
    store
}

const STAMPED: records::Inputs<'static> = records::Inputs {
    seal: None,
    self_id: None,
    self_provider: None,
    stamped: true,
    // The scope kind the plane declaring the 1.5.5 names states (test data, as the boot hands it in).
    grant_kind: Some("pool"),
};

fn token_columns() -> Vec<(&'static str, &'static str)> {
    LEGACY
        .iter()
        .copied()
        .filter(|(from, _)| from.starts_with("tokens_"))
        .collect()
}

type MeteredRow = (String, u64, Vec<(String, u64)>);

/// The metering rows written, as `(model, requests, classes)`.
fn written(store: &Import) -> Vec<MeteredRow> {
    let mut out: Vec<_> = store
        .written
        .borrow()
        .iter()
        .filter_map(|native| match native {
            Native::Metering(row) => {
                let mut classes = row.classes.clone();
                classes.sort();
                Some((row.lane.clone(), row.units.requests, classes))
            }
            _ => None,
        })
        .collect();
    out.sort();
    out
}

#[test]
fn legacy_columns_read_by_name() {
    let columns = token_columns();
    let legacy = LegacyColumns {
        term: TERM,
        columns: &columns,
    };
    let first = [
        "bucket",
        "key_id",
        "provider",
        "model",
        "key_group_at_use",
        "pricing_version",
        "requests",
        "billable_requests",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ];
    let row = |model: &'static str, input: i64, output: i64| {
        vec![
            Cell::Text("1700"),
            Cell::Text("k1"),
            Cell::Text("vertex"),
            Cell::Text(model),
            Cell::Text("g"),
            Cell::Text("v1"),
            Cell::Int(2),
            Cell::Int(2),
            Cell::Int(input),
            Cell::Int(output),
            Cell::Int(0),
            Cell::Int(7),
        ]
    };
    let rows = [row("gemini", 5, 9), row("flash", 1, 0)];
    // The same data with the columns in another order: the head says which is which.
    let order: [usize; 12] = [11, 3, 8, 0, 6, 1, 9, 2, 10, 4, 7, 5];
    let second: Vec<&str> = order.iter().map(|at| first[*at]).collect();
    let shuffled: Vec<Vec<Cell<'_>>> = rows
        .iter()
        .map(|cells| order.iter().map(|at| cells[*at]).collect())
        .collect();
    let a = import("usage_metering", &first, &rows, false);
    let b = import("api_metering", &second, &shuffled, false);
    records::run_with(&a, &STAMPED, Some(&legacy)).expect("converts");
    records::run_with(&b, &STAMPED, Some(&legacy)).expect("converts");
    let converted = written(&a);
    assert_eq!(
        converted,
        written(&b),
        "one meaning whatever the column order"
    );
    let s6 = |n: u64| n * 1_000_000;
    assert_eq!(
        converted,
        [
            (
                "flash".to_owned(),
                2,
                vec![
                    ("cache_write".to_owned(), s6(7)),
                    ("input".to_owned(), s6(1))
                ]
            ),
            (
                "gemini".to_owned(),
                2,
                vec![
                    ("cache_write".to_owned(), s6(7)),
                    ("input".to_owned(), s6(5)),
                    ("output".to_owned(), s6(9))
                ]
            ),
        ]
    );
    assert!(
        a.rows.borrow().is_empty(),
        "rows, head and SUMMARY consumed"
    );
}

#[test]
fn legacy_row_without_head_refused() {
    let columns = token_columns();
    let legacy = LegacyColumns {
        term: TERM,
        columns: &columns,
    };
    let store = import(
        "usage_metering",
        &["bucket"],
        &[vec![Cell::Text("1700")]],
        true,
    );
    let refusal = records::run_with(&store, &STAMPED, Some(&legacy)).expect_err("no head");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
    assert!(store.written.borrow().is_empty(), "nothing written");
}

#[test]
fn unknown_legacy_column_refused() {
    let columns = token_columns();
    let legacy = LegacyColumns {
        term: TERM,
        columns: &columns,
    };
    let names = [
        "bucket",
        "key_id",
        "provider",
        "model",
        "key_group_at_use",
        "pricing_version",
        "requests",
        "billable_requests",
        "tokens_mystery",
    ];
    let row = vec![
        Cell::Text("1700"),
        Cell::Text("k1"),
        Cell::Text("vertex"),
        Cell::Text("gemini"),
        Cell::Text("g"),
        Cell::Text("v1"),
        Cell::Int(1),
        Cell::Int(1),
        Cell::Int(0),
    ];
    let store = import("usage_metering", &names, &[row], false);
    let refusal = records::run_with(&store, &STAMPED, Some(&legacy)).expect_err("unknown");
    assert_eq!(refusal.word(), "UNKNOWN", "{refusal}");
    assert!(
        refusal.to_string().contains("`tokens_mystery`"),
        "{refusal}"
    );
    assert!(store.written.borrow().is_empty(), "nothing written");
}

// KEY ACCESS = DENY BY DEFAULT (owner, ARCH-DECISIONS.md §7): in 1.6.0 a key or binding with no
// `allowed_*` reaches nothing. 1.5.5 had only the LLM plane, and there an omitted `allowed_pools` was
// every pool (v1.5.5 `crates/api/src/store.rs` `scope_allowed`: `None` = all). So the upgrade keeps
// every 1.5.5 grant's reach: a stated `allowed_pools` is kept exactly; an omitted one becomes
// `allowed_pools: ["*"]`, with one warning line; nothing is written for any other kind.

const BINDINGS: &str = "\
listen: 0.0.0.0:8080
auth:
  chain: [keys, sso]
  role_bindings:
    sso:
      dev: { allowed_pools: [fast] }
      ops: { group: g }
store:
  module: memory
";

/// The members of the binding at `role` that name a grant (`allowed_*`).
fn grant_members<'v>(doc: &'v Value, role: &str) -> Vec<&'v str> {
    at(doc, &["auth", "role_bindings", "sso", role])
        .and_then(ValueExt::as_mapping)
        .map(|pairs| {
            pairs
                .iter()
                .filter_map(|(key, _)| key.as_str())
                .filter(|key| key.starts_with("allowed_"))
                .collect()
        })
        .unwrap_or_default()
}

fn planned_bindings() -> (Value, Vec<String>) {
    let dir = Dir::new();
    let path = dir.deployment(BINDINGS);
    let facts = declared(&LEGACY);
    let planned = plan(&Inputs::new(&path, &facts, &accept)).expect("plans");
    (
        yaml::from_str(planned.planned()).expect("parses"),
        planned.report().to_vec(),
    )
}

#[test]
fn scoped_binding_keeps_1_5_5_reach() {
    let (doc, _) = planned_bindings();
    assert_eq!(
        grant_members(&doc, "dev"),
        ["allowed_pools"],
        "no kind widened"
    );
    assert_eq!(
        at(
            &doc,
            &["auth", "role_bindings", "sso", "dev", "allowed_pools"]
        ),
        Some(&yaml::from_str::<Value>("[fast]").unwrap())
    );
}

/// A 1.5.5 binding with no `allowed_pools` reached every pool; deny by default would leave it none.
#[test]
fn unscoped_binding_keeps_every_pool() {
    let (doc, report) = planned_bindings();
    assert_eq!(grant_members(&doc, "ops"), ["allowed_pools"], "pools only");
    assert_eq!(
        at(
            &doc,
            &["auth", "role_bindings", "sso", "ops", "allowed_pools"]
        ),
        Some(&yaml::from_str::<Value>("['*']").unwrap())
    );
    let warned: Vec<&String> = report
        .iter()
        .filter(|line| line.contains("allowed_pools: [\"*\"]"))
        .collect();
    assert_eq!(warned.len(), 1, "one warning line: {report:?}");
    assert!(warned[0].contains("sso.\"ops\""), "{}", warned[0]);
}

/// Only pools are written: no grant for any other kind, declared now or later.
#[test]
fn kind_absent_at_migration_not_written() {
    let (doc, _) = planned_bindings();
    for role in ["dev", "ops"] {
        assert_eq!(grant_members(&doc, role), ["allowed_pools"], "{role}");
    }
}

const KEY_NAMES: [&str; 12] = [
    "id",
    "name",
    "key_group",
    "allowed_pools",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "updated_at",
    "expires_at",
    "deleted_at",
    "revision",
];

fn key_row(id: &'static str, pools: Cell<'static>) -> Vec<Cell<'static>> {
    vec![
        Cell::Text(id),
        Cell::Text("n"),
        Cell::Null,
        pools,
        Cell::Text("{}"),
        Cell::Int(1),
        Cell::Text("h"),
        Cell::Int(1),
        Cell::Int(1),
        Cell::Null,
        Cell::Null,
        Cell::Int(0),
    ]
}

#[test]
fn scoped_key_row_keeps_1_5_5_reach() {
    let rows = [
        key_row("vk_scoped", Cell::Text("[\"fast\"]")),
        key_row("vk_open", Cell::Null),
    ];
    let store = import_role(1, "keys", &KEY_NAMES, &rows, false);
    records::run_with(&store, &STAMPED, None).expect("converts");
    let keys: BTreeMap<String, Option<Vec<(String, String)>>> = store
        .written
        .borrow()
        .iter()
        .filter_map(|native| match native {
            Native::Key(key) => Some((
                key.id.clone(),
                key.allowed_scopes.as_ref().map(|scopes| {
                    scopes
                        .iter()
                        .map(|s| (s.kind.clone(), s.value.clone()))
                        .collect()
                }),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        keys["vk_scoped"],
        Some(vec![("pool".to_owned(), "fast".to_owned())]),
        "the pool list only: no other kind written"
    );
    assert_eq!(
        keys["vk_open"],
        Some(vec![("pool".to_owned(), "*".to_owned())]),
        "a 1.5.5 key with no allowed_pools still reaches every pool (deny by default in 1.6.0)"
    );
}

// R33 (DESIGN-REFINE §17): a plane's migrate answer may state an audience on a route the operator left
// without one (stricter), in the RFC 8707 form core checks; it never changes or removes an audience
// and never writes `auth_instances` or any other route key. The rest of a route block stays core's.
// In a module of the file's name, so the file's `arch_1_6_moves` filter runs them.
mod arch_1_6_moves {
    use super::{at, no_env, Dir, TERM};
    use busbar_contract::secure::SecureString;
    use busbar_contract::yaml::{self, Value, ValueExt};
    use busbar_migrate::{apply_settled, BagPlacement, Refusal, Settled};

    const AUDIENCE: &str = "https://gw.example.com/mcp";

    /// A document whose `zed` plane block carries `routes` (YAML, indented under `zed:`) as written.
    fn plane_doc(routes: &str) -> String {
        format!("listen: 0.0.0.0:8080\n{TERM}:\n  old: true\n{routes}store:\n  module: memory\n")
    }

    /// The plane's migrate answer: its whole settled block.
    fn plane_answer(bag: &str) -> Settled {
        Settled {
            index: 1,
            path: vec![TERM.to_owned()],
            settings: Some(SecureString::from(bag)),
            core_cfg: Vec::new(),
            allowed_lifts: Default::default(),
            known_secrets: Vec::new(),
            registrations: Vec::new(),
            placement: BagPlacement::Block,
        }
    }

    /// `text` settled with the plane's answer `bag`: the written document.
    fn settle(text: &str, bag: &str) -> Result<(String, Value), Refusal> {
        let dir = Dir::new();
        let path = dir.deployment(text);
        let applied = apply_settled(text, &path, &[plane_answer(bag)], false, no_env)?;
        let doc = yaml::from_str(applied.text()).expect("the settled document parses");
        Ok((applied.text().to_owned(), doc))
    }

    /// The audience the written document binds to route `id` (the route key in either YAML form).
    fn route_audience(doc: &Value, id: u64) -> Option<&str> {
        at(doc, &[TERM, "routes"])
            .and_then(ValueExt::as_mapping)?
            .iter()
            .find(|(key, _)| {
                key.as_str() == Some(id.to_string().as_str()) || key.as_u64() == Some(id)
            })
            .and_then(|(_, route)| route.get("audience"))
            .and_then(Value::as_str)
    }

    fn bound(ids: &[u64]) -> String {
        let routes: Vec<String> = ids
            .iter()
            .map(|id| format!("\"{id}\":{{\"audience\":\"{AUDIENCE}\"}}"))
            .collect();
        format!("{{\"format\":2,\"routes\":{{{}}}}}", routes.join(","))
    }

    #[test]
    fn plane_adds_route_audience_once() {
        let (text, doc) = settle(&plane_doc(""), &bound(&[2, 3, 4])).unwrap_or_else(|refusal| {
            panic!("a plane adds an audience to an unbound route: {refusal}")
        });
        for id in [2, 3, 4] {
            assert_eq!(
                route_audience(&doc, id),
                Some(AUDIENCE),
                "route {id}:\n{text}"
            );
        }
        assert!(
            at(&doc, &[TERM, "old"]).is_none(),
            "the plane's bag is replaced"
        );

        // Settling the written document again with the same answer changes nothing.
        let (again, _) = settle(&text, &bound(&[2, 3, 4])).expect("the same audience restated");
        assert_eq!(again, text);

        // The operator already bound route 2 to the same audience (a YAML integer key): kept, not doubled.
        let written = plane_doc(&format!("  routes:\n    2:\n      audience: {AUDIENCE}\n"));
        let (text, doc) = settle(&written, &bound(&[2, 3])).expect("an equal audience");
        assert_eq!(route_audience(&doc, 2), Some(AUDIENCE));
        assert_eq!(route_audience(&doc, 3), Some(AUDIENCE));
        assert_eq!(
            at(&doc, &[TERM, "routes"])
                .and_then(ValueExt::as_mapping)
                .map(Vec::len),
            Some(2),
            "{text}"
        );

        // Only an audience a token can name (RFC 8707 section 2), on a route number.
        for bag in [
            r#"{"format":2,"routes":{"2":{"audience":"gw.example.com/mcp"}}}"#,
            r#"{"format":2,"routes":{"2":{"audience":"https://gw.example.com/mcp#frag"}}}"#,
            r#"{"format":2,"routes":{"2":{"audience":""}}}"#,
            r#"{"format":2,"routes":{"2":{"audience":["https://gw.example.com/mcp"]}}}"#,
            r#"{"format":2,"routes":{"mcp":{"audience":"https://gw.example.com/mcp"}}}"#,
        ] {
            let refused = settle(&plane_doc(""), bag).expect_err(bag);
            assert_eq!(refused.word(), "CONFIG", "{bag}: {refused}");
        }
    }

    #[test]
    fn plane_cannot_change_route_audience() {
        let written = plane_doc(&format!(
            "  routes:\n    2:\n      audience: {AUDIENCE}\n      auth_instances: [keys]\n"
        ));
        let refused = settle(
            &written,
            r#"{"format":2,"routes":{"2":{"audience":"https://elsewhere.example/mcp"}}}"#,
        )
        .expect_err("a plane never changes an audience");
        assert_eq!(refused.word(), "CONFIG", "{refused}");
        assert!(
            refused.to_string().contains("routes.2.audience"),
            "{refused}"
        );

        // A plane that states no routes, or a route without its audience, removes nothing.
        for bag in [r#"{"format":2}"#, r#"{"format":2,"routes":{"2":{}}}"#] {
            let (text, doc) =
                settle(&written, bag).unwrap_or_else(|refusal| panic!("{bag}: {refusal}"));
            assert_eq!(route_audience(&doc, 2), Some(AUDIENCE), "{bag}:\n{text}");
            assert_eq!(
                at(&doc, &[TERM, "routes"]),
                at(
                    &yaml::from_str::<Value>(&written).unwrap(),
                    &[TERM, "routes"]
                ),
                "the operator's route block stays as written: {bag}"
            );
        }
    }

    #[test]
    fn plane_cannot_write_auth_instances() {
        for (written, bag) in [
            (
                plane_doc(""),
                r#"{"format":2,"routes":{"2":{"auth_instances":["keys"]}}}"#,
            ),
            (
                plane_doc(""),
                r#"{"format":2,"routes":{"2":{"audience":"https://gw.example.com/mcp","auth_instances":["keys"]}}}"#,
            ),
            (
                plane_doc("  routes:\n    2:\n      auth_instances: [keys]\n"),
                r#"{"format":2,"routes":{"2":{"auth_instances":["anyone"]}}}"#,
            ),
        ] {
            let refused = settle(&written, bag).expect_err("a plane never writes auth_instances");
            assert_eq!(refused.word(), "CONFIG", "{bag}: {refused}");
            assert!(
                refused.to_string().contains("auth_instances"),
                "{bag}: {refused}"
            );
        }
    }
}
