// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE'S FACTS ON CORE'S WIRE (card PS-4, MONEY, decided by the owner's rule, owner to
//! review). The website is the spec (marketing `website/src`, `docs/` = `content/docs/docs/`); the
//! owner's design decides the shape. The collision: core's admin wire speaks the seven kinds and no
//! plane vocabulary (RULES D1, D5, D6: "No token/model/provider columns in core"; "Core admin wire
//! speaks only the 7 kinds"), while the site still promises:
//!
//! - (a) `pages/console.astro:54`, `docs/console/money.md:15, :113`: Console spend by model and by
//!   provider, and token rate cards;
//! - (b) `docs/export.md:85-105, :352`, `docs/console/request-metadata.md:26, :42`: pool, lane,
//!   provider, model and token fields in exports and request metadata;
//! - (c) `pages/planes/mcp.astro:620`: "The chain is scoped by caller, not by time: each caller's
//!   calls form their own run, so deleting one caller's history does not hide in everyone else's
//!   traffic.";
//! - (d) `docs/console/relay.md:34`: "In the planned design the relay holds the engine's `/audit` and
//!   `/records` event streams open and pulls `/metrics` on Console's schedule".
//!
//! DECISION (owner rule 1: the site's promise stands; the owner's design decides the shape): every
//! one of those values reaches the wire as a PLANE-SUPPLIED class or fact, opaque to core (the plane
//! ledgers (unit, count); its `D_FACT_KEY` label facts are what core "may copy, opaque, into
//! audit/usage/export attributes"). Core adds no field of its own for them and removes none the
//! plane states. The shape this file holds core to, where the wire has no member for it yet, uses
//! the names core already serves for the same thing: a record's facts are its `attributes` (the
//! `UnitRecord` member), the facts a kind's records carry are its `/kinds` row's
//! `record_attributes` (a JSON Schema: its `properties` are the fact names), class counts are
//! `classes` / `usage.classes`.
//!
//! The five cases, one test each (case 1 is two: its exact money, then its facts):
//!
//! 1. the usage read is reported PER MEMBER as well as per key, each member row holding the
//!    plane-declared classes (unit, count) and the plane's label facts, so a reader totals spend
//!    by model and by provider exactly: the sum over members is the key's spend, an integer. The
//!    member check is shown able to fail: the same check refuses the two members' spends swapped.
//!    (Per GROUP: the group usage read answers enforcement buckets, PROOF-MONEY-GROUPS C59's case,
//!    not repeated here.)
//! 2. nothing in the usage answer is a core-named plane word: every word the plane declares at its
//!    describe read (its root term, its kinds, its noun, its usage classes and their unit families,
//!    its label facts), read at run time and never a list typed here, sits only inside a
//!    plane-declared class map or fact map;
//! 3. one export record a dropped-in file exporter writes carries the same facts and class counts,
//!    as opaque attributes, as the unit's ledger line (its sealed record);
//! 4. two callers' tool calls, and two callers' A2A tasks, sit on the node's ONE audit chain, interleaved,
//!    and that chain verifies line by line. RULED (integrator PM, P084 out): the product and
//!    `docs/operations.md` ("Every node writes the durable admin audit log, each to its own chain")
//!    keep one chain per node, not one per caller; promise (c) above is the site's, not the product's;
//! 5. `openapi.json` lists the audit event stream and the records event stream the relay pulls.
//!
//! Every fact asserted here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;
use e2e_support::xdialect::signed_card;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, post_json, send, Deployment, Key, Node, Scripted, WAIT};

// ------------------------------------------------------------------------------------------------
// The priced llm deployment: one pool of two members on two providers.
// ------------------------------------------------------------------------------------------------

/// The pool the two members serve.
const POOL: &str = "duo";
/// The two members (models), each on its own provider, each priced on its own lane.
const EAST: Member = Member {
    model: "m-east",
    provider: "p-east",
    input_rate: 2000,
    output_rate: 8000,
    prompt_tokens: 7,
    completion_tokens: 3,
};
const WEST: Member = Member {
    model: "m-west",
    provider: "p-west",
    input_rate: 3000,
    output_rate: 5000,
    prompt_tokens: 11,
    completion_tokens: 5,
};
/// Calls named directly at each member, then at the pool.
const DIRECT_EAST: usize = 2;
const DIRECT_WEST: usize = 3;
const THROUGH_POOL: usize = 4;

/// One member of the pool, its provider, its lane's prices (micro-units per counted unit) and what
/// its provider reports for every call.
#[derive(Clone, Copy)]
struct Member {
    model: &'static str,
    provider: &'static str,
    input_rate: u128,
    output_rate: u128,
    prompt_tokens: u64,
    completion_tokens: u64,
}

impl Member {
    /// One call's exact price on this member's lane (no flat fee: `per_request: 0`).
    fn per_call(&self) -> u128 {
        u128::from(self.prompt_tokens) * self.input_rate
            + u128::from(self.completion_tokens) * self.output_rate
    }
}

/// What one member row of the usage read must hold for `calls` calls served by `member`: its
/// provider, its request count, its spend, and its two priced classes' counts and costs.
#[derive(Clone, Debug, PartialEq)]
struct Expected {
    member: &'static str,
    provider: &'static str,
    requests: u128,
    spend: u128,
    /// (class, count, cost), by the class words the CLASSES of [`Member`] were priced under.
    classes: Vec<(&'static str, u128, u128)>,
}

fn expected(member: &Member, calls: usize) -> Expected {
    let calls = calls as u128;
    Expected {
        member: member.model,
        provider: member.provider,
        requests: calls,
        spend: member.per_call() * calls,
        classes: vec![
            (
                "input",
                u128::from(member.prompt_tokens) * calls,
                u128::from(member.prompt_tokens) * calls * member.input_rate,
            ),
            (
                "output",
                u128::from(member.completion_tokens) * calls,
                u128::from(member.completion_tokens) * calls * member.output_rate,
            ),
        ],
    }
}

/// A loopback plaintext provider needs the operator's stated acceptance (a key of `pools:`).
const LLM_PLAINTEXT: &str =
    "  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";

/// The deployment: two keyless OpenAI providers, one model on each, the pool over both, each
/// model priced on its own lane.
fn priced_duo(tag: &str, east: &Scripted, west: &Scripted) -> Deployment {
    Deployment::new(tag)
        .keyless_provider(EAST.provider, "openai", &east.url(""))
        .keyless_provider(WEST.provider, "openai", &west.url(""))
        .section(&format!(
            "pools:\n  models:\n    {e}:\n      provider: {ep}\n    {w}:\n      provider: {wp}\n  \
             {POOL}:\n    members:\n      - {{ model: {e} }}\n      - {{ model: {w} }}\n\
             {LLM_PLAINTEXT}  rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(EAST.model, EAST.input_rate, EAST.output_rate),
            common::llm_card::lane(WEST.model, WEST.input_rate, WEST.output_rate),
            e = EAST.model,
            ep = EAST.provider,
            w = WEST.model,
            wp = WEST.provider,
        ))
}

fn chat(model: &str) -> Vec<u8> {
    format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"ping"}}]}}"#).into_bytes()
}

/// The traffic every money case sends: each member named directly, then the pool. Which member
/// served each pool call is read from the providers, never assumed.
fn send_traffic(node: &Node, key: &Key) {
    for (model, calls) in [
        (EAST.model, DIRECT_EAST),
        (WEST.model, DIRECT_WEST),
        (POOL, THROUGH_POOL),
    ] {
        for call in 0..calls {
            let reply = post_json(node.data, "/v1/chat/completions", &key.token, &chat(model));
            assert_eq!(
                reply.status,
                200,
                "call {call} to `{model}` is served: {}",
                reply.text()
            );
        }
    }
}

/// The calls each provider served (a probe is not a POST).
fn served(east: &Scripted, west: &Scripted) -> (usize, usize) {
    let served = (
        east.posts("chat/completions"),
        west.posts("chat/completions"),
    );
    assert_eq!(
        served.0 + served.1,
        DIRECT_EAST + DIRECT_WEST + THROUGH_POOL,
        "every call reached exactly one provider once"
    );
    assert!(
        served.0 >= DIRECT_EAST && served.1 >= DIRECT_WEST,
        "each member served at least the calls named at it: {served:?}"
    );
    served
}

/// One operator read on the admin listener, answered 200 with JSON.
fn admin_json(node: &Node, path: &str) -> Value {
    let reply = node.operator("GET", path, None);
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    busbar_contract::json::parse_value(&reply.body)
        .unwrap_or_else(|why| panic!("GET {path} answers JSON ({why}): {}", reply.text()))
}

/// A whole number written as a JSON integer, as decimal text, or as a decimal with only zero
/// fractional digits (a class count is exact decimal at scale 6). Anything else is not whole.
fn whole(value: &Value) -> Option<u128> {
    if let Some(n) = value.as_u64() {
        return Some(u128::from(n));
    }
    let text = match value.as_str() {
        Some(text) => text.to_owned(),
        None => busbar_contract::json::number_text(value)?,
    };
    let (int, frac) = text.split_once('.').unwrap_or((text.as_str(), ""));
    if !frac.bytes().all(|b| b == b'0') {
        return None;
    }
    int.parse().ok()
}

/// The usage read once the node has filed every call the key made.
fn usage_after(node: &Node, key: &Key, calls: usize) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let usage = admin_json(node, "/api/v1/admin/usage");
        let filed = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
            .and_then(|row| whole(&row["requests"]));
        if filed == Some(calls as u128) {
            return usage;
        }
        assert!(
            Instant::now() < deadline,
            "the engine never filed {calls} requests for the key: {usage}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether the usage read's member rows are exactly `want`: one row per expected member, its
/// provider, requests and spend exact, its two priced classes' counts and costs exact, every other
/// class it carries costing nothing, and its class costs summing to its spend.
fn members_match(usage: &Value, want: &[Expected]) -> Result<(), String> {
    let rows = usage["by_member"]
        .as_array()
        .ok_or_else(|| format!("the usage read has no `by_member` rows: {usage}"))?;
    if rows.len() != want.len() {
        return Err(format!(
            "{} member rows, {} expected: {usage}",
            rows.len(),
            want.len()
        ));
    }
    // Every member's fault is reported, not only the first, with the whole answer.
    let faults: Vec<String> = want
        .iter()
        .filter_map(|expect| member_matches(rows, expect).err())
        .collect();
    if faults.is_empty() {
        Ok(())
    } else {
        Err(format!("{}\nthe usage read: {usage}", faults.join("\n")))
    }
}

/// [`members_match`] for one expected member.
fn member_matches(rows: &[Value], expect: &Expected) -> Result<(), String> {
    let row = rows
        .iter()
        .find(|row| row["member"] == expect.member)
        .ok_or_else(|| format!("no member row for `{}`", expect.member))?;
    // Checked last, so a wrong provider does not hide the member's money.
    let provider = if row["provider"] == expect.provider {
        Ok(())
    } else {
        Err(format!(
            "member `{}` is filed under provider {}, not `{}` (its spend and classes are \
                 otherwise exact): {row}",
            expect.member, row["provider"], expect.provider
        ))
    };
    for (what, got, want) in [
        ("requests", whole(&row["requests"]), expect.requests),
        ("spend_micros", whole(&row["spend_micros"]), expect.spend),
    ] {
        if got != Some(want) {
            return Err(format!(
                "member `{}` {what} is {got:?}, {want} expected: {row}",
                expect.member
            ));
        }
    }
    let classes = row["classes"]
        .as_object()
        .ok_or_else(|| format!("member `{}` states no classes: {row}", expect.member))?;
    let mut costed: u128 = 0;
    for (class, usage) in classes {
        let cost = whole(&usage["cost"])
            .ok_or_else(|| format!("class `{class}` states no whole cost: {row}"))?;
        costed += cost;
        match expect.classes.iter().find(|(name, _, _)| *name == class) {
            Some((_, count, price)) => {
                if whole(&usage["count"]) != Some(*count) || cost != *price {
                    return Err(format!(
                        "member `{}` class `{class}` is {usage}, count {count} cost {price} \
                             expected",
                        expect.member
                    ));
                }
            }
            None if cost != 0 => {
                return Err(format!(
                    "member `{}` is charged for class `{class}` it never used: {usage}",
                    expect.member
                ))
            }
            None => {}
        }
    }
    for (class, _, _) in &expect.classes {
        if !classes.contains_key(class) {
            return Err(format!(
                "member `{}` does not state class `{class}`: {row}",
                expect.member
            ));
        }
    }
    if costed != expect.spend {
        return Err(format!(
            "member `{}` class costs sum to {costed}, its spend is {}",
            expect.member, expect.spend
        ));
    }
    provider
}

/// The plane whose root term is `term`: its `/kinds` row and its describe read.
fn plane_of(node: &Node, term: &str) -> (Value, Value) {
    let kinds = admin_json(node, "/api/v1/admin/kinds?category=plane");
    let row = kinds["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["root_term"] == term))
        .cloned()
        .unwrap_or_else(|| panic!("no plane kind declares the root term `{term}`: {kinds}"));
    let kind = row["kind"].as_str().expect("a kind row's id").to_owned();
    let instances = admin_json(node, &format!("/api/v1/admin/kinds/{kind}/instances"));
    let id = instances["items"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the `{kind}` plane has an instance: {instances}"))
        .to_owned();
    let describe = admin_json(node, &format!("/api/v1/admin/kinds/{kind}/instances/{id}"));
    (row, describe)
}

/// The label facts the plane declares a record of its kind carries: the property names of its
/// `/kinds` row's `record_attributes` (the JSON Schema of those facts).
fn declared_facts(kind_row: &Value) -> BTreeSet<String> {
    kind_row["record_attributes"]["properties"]
        .as_object()
        .map(|properties| properties.iter().map(|(name, _)| name.to_owned()).collect())
        .unwrap_or_default()
}

/// The declared label facts core fills from `source` (`served` or `named`): the property names of
/// the `/kinds` row's `record_attributes` whose schema states that `source`.
fn facts_of_source(kind_row: &Value, source: &str) -> BTreeSet<String> {
    kind_row["record_attributes"]["properties"]
        .as_object()
        .map(|properties| {
            properties
                .iter()
                .filter(|(_, schema)| schema["source"] == source)
                .map(|(name, _)| name.to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The root term the deployment above writes its llm plane under.
fn llm_root_term() -> &'static str {
    "pools"
}

// ------------------------------------------------------------------------------------------------
// Case 2: the plane's words, read off its describe.
// ------------------------------------------------------------------------------------------------

/// The plane's vocabulary as its describe read states it: nouns (matched as a whole word segment,
/// singular or plural) and names (matched as a whole member name).
struct Vocabulary {
    nouns: BTreeSet<String>,
    names: BTreeSet<String>,
}

fn vocabulary(kind_row: &Value, describe: &Value) -> Vocabulary {
    let facts = &describe["runtime"]["plane"]["facts"];
    let mut nouns = BTreeSet::new();
    let mut names = BTreeSet::new();
    for single in ["root_term", "subject_noun", "admin_noun", "audit_kind"] {
        if let Some(word) = facts[single].as_str() {
            nouns.insert(word.to_owned());
        }
    }
    for list in ["scope_kinds", "owned_config_sections", "record_kinds"] {
        for word in facts[list].as_array().into_iter().flatten() {
            if let Some(word) = word.as_str() {
                nouns.insert(word.to_owned());
            }
        }
    }
    for class in facts["billable_classes"].as_array().into_iter().flatten() {
        if let Some(name) = class["class"].as_str() {
            names.insert(name.to_owned());
        }
        if let Some(family) = class["family"].as_str() {
            nouns.insert(family.to_owned());
        }
    }
    names.extend(declared_facts(kind_row));
    nouns.retain(|noun| !noun.is_empty());
    Vocabulary { nouns, names }
}

impl Vocabulary {
    /// The plane word a member name of core's is, if it is one.
    fn hit(&self, member: &str) -> Option<String> {
        if self.names.contains(member) {
            return Some(member.to_owned());
        }
        member.split('_').find_map(|segment| {
            self.nouns
                .iter()
                .find(|noun| segment == noun.as_str() || segment == format!("{noun}s"))
                .cloned()
        })
    }
}

/// Every member name of `value` that is a plane word, outside the plane-declared class maps
/// (`classes`) and fact maps (`attributes`), as `path: member (word)`.
fn plane_words(value: &Value, words: &Vocabulary, path: &str, out: &mut Vec<String>) {
    if let Some(members) = value.as_object() {
        for (name, inner) in members {
            if let Some(word) = words.hit(name) {
                out.push(format!("{path}/{name} ({word})"));
            }
            if name == "classes" || name == "attributes" {
                continue;
            }
            plane_words(inner, words, &format!("{path}/{name}"), out);
        }
    } else if let Some(items) = value.as_array() {
        for (at, item) in items.iter().enumerate() {
            plane_words(item, words, &format!("{path}/{at}"), out);
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Case 4: the audit chain's lines, read as a third party reads them.
// ------------------------------------------------------------------------------------------------

/// A position or count written as a JSON integer or decimal text.
fn position(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

/// Every line of the node's audit chain from the first to the tip (`/audit/head`,
/// `/audit/range`), records and cover lines alike.
fn chain_lines(node: &Node) -> Vec<Value> {
    let head = admin_json(node, "/api/v1/admin/audit/head");
    let Some(tip) = position(&head["head"]["seq"]) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            None => format!("/api/v1/admin/audit/range?from=1&to={tip}"),
            Some(at) => format!("/api/v1/admin/audit/range?from=1&to={tip}&cursor={at}"),
        };
        let page = admin_json(node, &path);
        for name in ["records", "cover"] {
            lines.extend(page[name].as_array().into_iter().flatten().cloned());
        }
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    lines.sort_by_key(|line| position(&line["seq"]));
    lines.dedup_by_key(|line| position(&line["seq"]));
    lines
}

/// The data lines of each caller, once each caller has `each` of them sealed.
fn callers_lines(node: &Node, keys: &[&Key], each: usize) -> Vec<Vec<Value>> {
    let deadline = Instant::now() + WAIT;
    loop {
        let lines = chain_lines(node);
        let of: Vec<Vec<Value>> = keys
            .iter()
            .map(|key| {
                lines
                    .iter()
                    .filter(|line| line["subject_value"] == key.id.as_str())
                    .cloned()
                    .collect()
            })
            .collect();
        if of.iter().all(|mine| mine.len() >= each) {
            return of;
        }
        assert!(
            Instant::now() < deadline,
            "each caller never had {each} sealed lines: {:?}",
            of.iter().map(Vec::len).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The node's one chain verifies line by line: every line after the first links to the line
/// before it (`prev_hash` is its `hash`), whichever caller each line is of.
fn verifies_as_one(lines: &[Value]) -> Result<(), String> {
    let hash = |line: &Value| line["hash"].as_str().unwrap_or_default().to_owned();
    for pair in lines.windows(2) {
        if pair[1]["prev_hash"].as_str() != Some(hash(&pair[0]).as_str()) {
            return Err(format!(
                "line {} links to {}, not to the chain's previous line {} ({})",
                pair[1]["seq"],
                pair[1]["prev_hash"],
                pair[0]["seq"],
                hash(&pair[0])
            ));
        }
    }
    Ok(())
}

/// Two callers' lines (two each) sit on the node's one chain, and that chain verifies as one run.
fn one_chain(node: &Node, a: &Key, b: &Key, what: &str) {
    let of = callers_lines(node, &[a, b], 2);
    let lines = chain_lines(node);
    for (mine, who) in [(&of[0], "a"), (&of[1], "b")] {
        for line in mine.iter() {
            assert!(
                lines.iter().any(|on| on["hash"] == line["hash"]),
                "{what}: caller {who}'s line {} is not on the node's chain",
                line["seq"]
            );
        }
    }
    if let Err(why) = verifies_as_one(&lines) {
        panic!(
            "{what}: the node's one chain does not verify (one chain per node, \
             docs/operations.md): {why}\ncaller a: {:?}\ncaller b: {:?}",
            of[0], of[1]
        );
    }
}

// ------------------------------------------------------------------------------------------------
// Case 4: the MCP tool server (a real MCP server on a loopback TLS socket, as `e2e_mcp_tool_drift`).
// ------------------------------------------------------------------------------------------------

const MCP_PROTOCOL: &str = "2026-07-28";
const MCP_SERVER: &str = "probe";
const MCP_TOOL: &str = "ping";
const MCP_DESCRIPTION: &str = "Returns the label it was given.";

fn canonical(value: &Value) -> String {
    if let Some(map) = value.as_object() {
        let mut members: Vec<(&str, &Value)> = map.iter().collect();
        members.sort_by(|a, b| a.0.cmp(b.0));
        let body: Vec<String> = members
            .into_iter()
            .map(|(k, v)| {
                let key = busbar_contract::json::to_string(k).expect("a member name is JSON");
                format!("{key}:{}", canonical(v))
            })
            .collect();
        format!("{{{}}}", body.join(","))
    } else if let Some(items) = value.as_array() {
        let body: Vec<String> = items.iter().map(canonical).collect();
        format!("[{}]", body.join(","))
    } else {
        value.to_string()
    }
}

fn ping_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "label": { "type": "string" } },
        "additionalProperties": false,
    })
}

/// The approval digest (pinned to the plane's cross-language fixture in `qa_mcp_integrity.rs`).
fn ping_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [MCP_TOOL, MCP_DESCRIPTION, &canonical(&ping_schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

/// Every request the tool server read: its head (request line and fields, as sent) and body, in arrival order.
type ToolRequests = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

struct ToolServer {
    port: u16,
    pin: String,
    ca_pem: String,
    calls: Arc<AtomicUsize>,
    seen: ToolRequests,
}

impl ToolServer {
    fn start() -> ToolServer {
        use busbar_contract::crypto::testing::rcgen::{
            BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData as _,
        };
        let ca_key = KeyPair::generate().expect("a CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA parameters");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().expect("a tool server key");
        let leaf = CertificateParams::new(vec!["127.0.0.1".into()])
            .expect("the tool server's SAN")
            .signed_by(&key, &issuer)
            .expect("the tool server's certificate");
        let pin = {
            let mut h = busbar_contract::crypto::Sha256::new();
            h.update(&key.subject_public_key_info());
            hex::encode(h.finish())
        };
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .expect("the tool server's key DER"),
            )
        })
        .expect("the tool server's TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the tool server");
        let port = listener.local_addr().expect("its address").port();
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let seen: ToolRequests = Arc::default();
        let kept = Arc::clone(&seen);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (tls, counted, kept) =
                    (Arc::clone(&tls), Arc::clone(&counted), Arc::clone(&kept));
                std::thread::spawn(move || {
                    if conn.set_read_timeout(Some(WAIT)).is_err()
                        || conn.set_write_timeout(Some(WAIT)).is_err()
                    {
                        return;
                    }
                    let Ok(session) = rustls::ServerConnection::new(tls) else {
                        return;
                    };
                    serve_tool(rustls::StreamOwned::new(session, conn), &counted, &kept);
                });
            }
        });
        ToolServer {
            port,
            pin,
            ca_pem: ca.pem(),
            calls,
            seen,
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/mcp", self.port)
    }
}

fn read_body(conn: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    conn.read_exact(&mut body).ok()?;
    Some((head, body))
}

fn serve_tool(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    calls: &AtomicUsize,
    seen: &std::sync::Mutex<Vec<(String, Vec<u8>)>>,
) {
    let Some((head, body)) = read_body(&mut conn) else {
        return;
    };
    seen.lock()
        .expect("the tool server's requests")
        .push((head.clone(), body.clone()));
    if !head.starts_with("POST ") {
        return common::upstream::respond(&mut conn, 404, &json!({}));
    }
    let request: Value = busbar_contract::json::parse_value(&body).unwrap_or_default();
    let id = request.get("id").cloned().unwrap_or_default();
    let answer = match request.get("method").and_then(Value::as_str) {
        Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "tools": [{ "name": MCP_TOOL, "description": MCP_DESCRIPTION, "inputSchema": ping_schema() }],
        } }),
        Some("tools/call") => {
            calls.fetch_add(1, Ordering::SeqCst);
            let label = busbar_contract::json::pointer(&request, "/params/arguments/label")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [{ "type": "text", "text": format!("ping: {label}") }],
                "isError": false,
            } })
        }
        other => json!({ "jsonrpc": "2.0", "id": id, "error": {
            "code": -32601, "message": format!("unknown method {other:?}"),
        } }),
    };
    common::upstream::respond(&mut conn, 200, &answer);
}

/// The MCP plane's section: `probe` with `ping` approved at what it serves (the approval is the
/// operator's `trust.tools` entry, as `e2e_mcp_tool_drift`).
fn mcp_section(server: &ToolServer) -> String {
    format!(
        r#"tools:
  format: 2
  canonical_uri: "http://127.0.0.1:{{data_port}}/mcp"
  resource:
    authorization_servers: ["http://127.0.0.1:{{admin_port}}"]
  servers:
    {MCP_SERVER}:
      url: "{url}"
      tls:
        trust: {ca_pem}
        pin_spki: ["{pin}"]
      core_upstream: true
      allow_private: true
      verify_ttl: "0s"
      pin:
        mechanism: cert_spki
      tools_allow:
        {MCP_TOOL}:
          description: "{MCP_DESCRIPTION}"
trust:
  tools:
    {MCP_SERVER}:
      items:
        {MCP_TOOL}: "{digest}"
"#,
        url = server.url(),
        pin = server.pin,
        ca_pem =
            busbar_contract::json::to_string(&server.ca_pem).expect("a YAML-compatible PEM string"),
        digest = ping_digest(),
    )
}

fn tool_call(node: &Node, key: &Key, label: &str) {
    let authorization = bearer(&key.token);
    let name = format!("{MCP_SERVER}_{MCP_TOOL}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": { "label": label },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    })
    .to_string();
    let reply = send(
        node.data,
        "POST",
        "/mcp",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("mcp-method", "tools/call"),
            ("mcp-protocol-version", MCP_PROTOCOL),
            ("Mcp-Name", name.as_str()),
        ],
        body.as_bytes(),
    );
    assert_eq!(
        reply.status,
        200,
        "the tool call `{label}` is served: {}",
        reply.text()
    );
    assert!(
        reply.text().contains(&format!("ping: {label}")),
        "the tool call `{label}` carries the tool server's answer: {}",
        reply.text()
    );
}

// ------------------------------------------------------------------------------------------------
// Case 4: the A2A agent (as `e2e_a2a_served`), answering every message with a new task.
// ------------------------------------------------------------------------------------------------

const AGENT: &str = "ledger";

fn agent_card() -> busbar_contract::json::Value {
    signed_card::sign_card(
        json!({
            "name": "ledger agent",
            "description": "posts ledger entries",
            "version": "1",
            "protocolVersion": "1.0",
            "capabilities": {},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [],
            "supportedInterfaces": [
                { "url": "http://agent.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
            ],
        }),
        &signed_card::key(1),
    )
}

struct Agent {
    port: u16,
    tasks: Arc<AtomicUsize>,
}

impl Agent {
    fn start() -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let tasks = Arc::new(AtomicUsize::new(0));
        let made = Arc::clone(&tasks);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let made = Arc::clone(&made);
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        common::upstream::respond(&mut conn, 200, &agent_card());
                    } else if line.starts_with("POST ") {
                        let n = made.fetch_add(1, Ordering::SeqCst) + 1;
                        let id = busbar_contract::json::parse_value(&body)
                            .map(|request| request["id"].clone())
                            .unwrap_or_default();
                        let answer = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "task": {
                                "id": format!("task-{n}"),
                                "contextId": format!("context-{n}"),
                                "status": { "state": "TASK_STATE_COMPLETED" },
                            }},
                        });
                        common::upstream::respond(&mut conn, 200, &answer);
                    } else {
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent { port, tasks }
    }
}

fn a2a_message(node: &Node, key: &Key, text: &str) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": text,
            "role": "ROLE_USER",
            "parts": [{ "text": text }],
        }},
    });
    let reply = post_json(
        node.data,
        &format!("/a2a/agents/{AGENT}"),
        &key.token,
        body.to_string().as_bytes(),
    );
    assert_eq!(
        reply.status,
        200,
        "the message `{text}` is served: {}",
        reply.text()
    );
    // A fresh task id is Busbar's own (22-char unpadded base64url); the far end's never crosses.
    let answer = busbar_contract::json::parse_value(&reply.body).unwrap_or_else(|why| {
        panic!(
            "the message `{text}` answers JSON ({why}): {}",
            reply.text()
        )
    });
    let task_id = answer["result"]["task"]["id"].as_str().unwrap_or_default();
    assert!(
        task_id.len() == 22
            && task_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "the message `{text}` is answered with Busbar's own task id: {}",
        reply.text()
    );
    // The fixture agent names every task `task-<n>` (`Agent::start`).
    assert!(
        !reply.text().contains("\"task-"),
        "the message `{text}` is answered without the agent's own task id: {}",
        reply.text()
    );
}

// ------------------------------------------------------------------------------------------------
// The cases, under the file's own name so the card's filter selects them.
// ------------------------------------------------------------------------------------------------

mod e2e_plane_facts_wire {
    use super::*;

    /// Case 1, the money: per member, per provider and per key, exact and integer.
    #[test]
    fn case1_usage_is_reported_per_member_and_sums_exactly_to_the_key() {
        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let node = priced_duo("facts-money", &east, &west).boot();
        let key = node.mint(&json!({ "name": "facts-money", "allowed_pools": ["*"] }));
        send_traffic(&node, &key);
        let (east_calls, west_calls) = served(&east, &west);
        let calls = east_calls + west_calls;
        let usage = usage_after(&node, &key, calls);

        let want = [expected(&EAST, east_calls), expected(&WEST, west_calls)];
        assert_eq!(
            members_match(&usage, &want),
            Ok(()),
            "the member rows are the exact per-member usage"
        );
        // The check is able to fail: the two members' spends (and classes) swapped are refused.
        let swapped = [
            Expected {
                member: EAST.model,
                provider: EAST.provider,
                ..want[1].clone()
            },
            Expected {
                member: WEST.model,
                provider: WEST.provider,
                ..want[0].clone()
            },
        ];
        assert_ne!(
            want[0].spend, want[1].spend,
            "the fixture prices the members apart"
        );
        assert!(
            members_match(&usage, &swapped).is_err(),
            "the member check accepts the two members' spends swapped: {usage}"
        );

        // A reader totals spend by model and by provider from the member rows alone.
        let mut by_model: BTreeMap<String, u128> = BTreeMap::new();
        let mut by_provider: BTreeMap<String, u128> = BTreeMap::new();
        for row in usage["by_member"].as_array().expect("member rows") {
            let spend = whole(&row["spend_micros"]).expect("a whole member spend");
            *by_model
                .entry(row["member"].as_str().expect("a member").to_owned())
                .or_default() += spend;
            *by_provider
                .entry(row["provider"].as_str().expect("a provider").to_owned())
                .or_default() += spend;
        }
        let member_sum: u128 = by_model.values().sum();
        assert_eq!(member_sum, by_provider.values().sum::<u128>(), "{usage}");
        assert_eq!(
            by_provider.get(EAST.provider),
            Some(&want[0].spend),
            "{usage}"
        );
        assert_eq!(
            by_provider.get(WEST.provider),
            Some(&want[1].spend),
            "{usage}"
        );

        // Sum over members = the key's spend = the total, each an integer of the ledger's unit.
        let key_row = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
            .expect("the key's row");
        let total = want[0].spend + want[1].spend;
        assert_eq!(whole(&key_row["spend_micros"]), Some(total), "{usage}");
        assert_eq!(
            member_sum, total,
            "the members sum to the key's spend: {usage}"
        );
        assert_eq!(
            whole(&usage["total"]["spend_micros"]),
            Some(total),
            "{usage}"
        );
        assert_eq!(
            whole(&usage["total"]["requests"]),
            Some(calls as u128),
            "{usage}"
        );
    }

    /// Case 1, the facts: each member row holds the plane's label facts that are constant over
    /// the row (those core fills from the serving member), as the plane declares them (its
    /// `/kinds` row's `record_attributes`), in a fact map core does not name (D394).
    #[test]
    fn case1_member_rows_hold_the_planes_label_facts() {
        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let node = priced_duo("facts-labels", &east, &west).boot();
        let key = node.mint(&json!({ "name": "facts-labels", "allowed_pools": ["*"] }));
        send_traffic(&node, &key);
        let (east_calls, west_calls) = served(&east, &west);
        let usage = usage_after(&node, &key, east_calls + west_calls);

        let (kind_row, _) = plane_of(&node, llm_root_term());
        let facts = declared_facts(&kind_row);
        assert!(
            !facts.is_empty(),
            "the llm plane declares its label facts at describe (D_FACT_KEY, FK_LABEL), yet its \
             `/kinds` row states none in `record_attributes` (ARCH-E14): {kind_row}"
        );
        // D394: a member row sums units, so it holds only the facts constant over it: those core
        // fills from the member that served the unit (`source: served`). A fact filled from what
        // the request named (`source: named`) is per unit and stays on `/records`.
        let served = facts_of_source(&kind_row, "served");
        let named = facts_of_source(&kind_row, "named");
        assert_eq!(
            served.union(&named).cloned().collect::<BTreeSet<_>>(),
            facts,
            "every declared fact states where core fills it from (`source`: served or named): \
             {kind_row}"
        );
        assert!(
            !served.is_empty(),
            "the llm plane declares a fact core fills from the serving member: {kind_row}"
        );
        for row in usage["by_member"].as_array().expect("member rows") {
            let attributes = row["attributes"].as_object().unwrap_or_else(|| {
                panic!(
                    "member row `{}` holds no plane facts (`attributes`) (ARCH-E09): {row}",
                    row["member"]
                )
            });
            let held: BTreeSet<String> =
                attributes.iter().map(|(name, _)| name.to_owned()).collect();
            assert_eq!(
                held, served,
                "member row `{}` holds exactly the plane's declared served facts: {row}",
                row["member"]
            );
            for fact in &named {
                assert!(
                    !attributes.contains_key(fact),
                    "member row `{}` holds per-unit fact `{fact}`, which no row sum has one \
                     value of (D394): {row}",
                    row["member"]
                );
            }
            for fact in &served {
                assert_eq!(
                    attributes[fact], row["member"],
                    "a served fact of a member row is the member that served it, copied opaque: \
                     {row}"
                );
            }
        }
    }

    /// Case 2: no plane word is a member core names in the usage answer.
    #[test]
    fn case2_no_plane_word_is_a_member_core_names_in_the_usage_answer() {
        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let node = priced_duo("facts-words", &east, &west).boot();
        let key = node.mint(&json!({ "name": "facts-words", "allowed_pools": ["*"] }));
        send_traffic(&node, &key);
        let (east_calls, west_calls) = served(&east, &west);
        let usage = usage_after(&node, &key, east_calls + west_calls);

        let (kind_row, describe) = plane_of(&node, llm_root_term());
        let words = vocabulary(&kind_row, &describe);
        assert!(
            !words.nouns.is_empty() && !words.names.is_empty(),
            "the plane's describe read states its words (root term, kinds, classes): {describe}"
        );
        let mut found = Vec::new();
        plane_words(&usage, &words, "", &mut found);
        assert!(
            found.is_empty(),
            "core names plane words in the usage answer, outside any plane-declared class or fact \
             map: {found:?}\nthe plane's words: nouns {:?}, names {:?}\n{usage}",
            words.nouns,
            words.names
        );
    }

    /// PLG-WEB-request-log-file ("Append every request line as JSONL"), through the real binary and the
    /// dropped-in file exporter: three served requests leave exactly three lines in requests.jsonl,
    /// each one JSON object; two more requests leave exactly five, the first three lines' bytes an
    /// unchanged prefix.
    #[test]
    fn case3_the_request_log_file_appends_one_json_line_per_request_and_keeps_the_earlier_lines() {
        const FILE_IMAGE: &str = "BUSBAR_TEST_EXPORT_FILE_CDYLIB";
        crate::common::needs_dropped_in_plugins(FILE_IMAGE);
        assert!(
            std::env::var_os(FILE_IMAGE).is_some(),
            "{FILE_IMAGE} names the dropped-in file exporter (busbar-ci-checks test-libs row export-file)"
        );
        let out = std::env::temp_dir().join(format!(
            "busbar-e2e-request-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        std::fs::create_dir_all(&out).expect("the export directory");
        let path = out.join("requests.jsonl");
        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let node = priced_duo("request-log-append", &east, &west)
            .staged_release_image("export", FILE_IMAGE)
            .section(&format!(
                "export:\n  req-file: {{ module: request-log-file, settings: {{ path: \"{}\" }} }}\n",
                path.display()
            ))
            .boot();
        let key = node.mint(&json!({ "name": "request-log-append", "allowed_pools": ["*"] }));
        let serve = |n: usize| {
            for _ in 0..n {
                let reply = post_json(
                    node.data,
                    "/v1/chat/completions",
                    &key.token,
                    &chat(EAST.model),
                );
                assert_eq!(reply.status, 200, "the call is served: {}", reply.text());
            }
        };
        // The file once it holds `lines` lines (and no more arrive within a short settle).
        let holding = |lines: usize| -> Vec<u8> {
            let deadline = Instant::now() + WAIT;
            loop {
                let bytes = std::fs::read(&path).unwrap_or_default();
                let count = bytes.iter().filter(|b| **b == b'\n').count();
                assert!(
                    count <= lines,
                    "more lines than requests ({count} > {lines}) in {}",
                    path.display()
                );
                if count == lines {
                    std::thread::sleep(Duration::from_millis(300));
                    let settled = std::fs::read(&path).unwrap_or_default();
                    assert_eq!(
                        settled, bytes,
                        "no further line arrives for {lines} requests"
                    );
                    return bytes;
                }
                assert!(
                    Instant::now() < deadline,
                    "the request-log-file exporter wrote {count} of {lines} lines to {}",
                    path.display()
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        serve(3);
        let first = holding(3);
        serve(2);
        let second = holding(5);
        let _ = std::fs::remove_dir_all(&out);
        assert!(
            second.starts_with(&first),
            "the first batch's lines are an unchanged prefix of the file"
        );
        let text = String::from_utf8(second).expect("the file is UTF-8");
        assert!(text.ends_with('\n'), "every record ends its line");
        for line in text.lines() {
            let record = busbar_contract::json::parse_value(line.as_bytes())
                .unwrap_or_else(|e| panic!("each line is one JSON value ({e:?}): {line}"));
            assert!(
                record.as_object().is_some(),
                "each line is one JSON object: {line}"
            );
        }
    }

    /// PLG-WEB-request-log-file ("Append every request line as JSONL") across two runs of the real
    /// binary with the dropped-in file exporter: three served requests leave exactly their three
    /// lines; the process stops (SIGTERM) and starts again on the same config, and two more served
    /// requests leave exactly five. The first run's bytes are an unchanged prefix, and the five
    /// lines' `correlation_id`s are the five answers' `x-request-id`s, in the order they were served:
    /// none dropped, none duplicated, none reordered.
    #[test]
    fn case3_the_request_log_file_keeps_the_earlier_runs_lines_and_appends_each_request_in_order() {
        const FILE_IMAGE: &str = "BUSBAR_TEST_EXPORT_FILE_CDYLIB";
        crate::common::needs_dropped_in_plugins(FILE_IMAGE);
        assert!(
            std::env::var_os(FILE_IMAGE).is_some(),
            "{FILE_IMAGE} names the dropped-in file exporter (busbar-ci-checks test-libs row export-file)"
        );
        let out = std::env::temp_dir().join(format!(
            "busbar-e2e-request-log-runs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        std::fs::create_dir_all(&out).expect("the export directory");
        let path = out.join("requests.jsonl");
        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let mut node = priced_duo("request-log-runs", &east, &west)
            .staged_release_image("export", FILE_IMAGE)
            .section(&format!(
                "export:\n  req-file: {{ module: request-log-file, settings: {{ path: \"{}\" }} }}\n",
                path.display()
            ))
            .boot();
        // Each served request's `x-request-id`, in the order served.
        let mut answered: Vec<String> = Vec::new();
        let mut serve = |node: &Node, token: &str, n: usize| {
            for _ in 0..n {
                let reply = post_json(node.data, "/v1/chat/completions", token, &chat(EAST.model));
                assert_eq!(reply.status, 200, "the call is served: {}", reply.text());
                let id = reply
                    .header("x-request-id")
                    .unwrap_or_else(|| panic!("a served answer carries x-request-id: {reply:?}"))
                    .to_owned();
                answered.push(id);
            }
        };
        // The file once it holds `lines` lines (and no more arrive within a short settle).
        let holding = |lines: usize| -> Vec<u8> {
            let deadline = Instant::now() + WAIT;
            loop {
                let bytes = std::fs::read(&path).unwrap_or_default();
                let count = bytes.iter().filter(|b| **b == b'\n').count();
                assert!(
                    count <= lines,
                    "more lines than requests ({count} > {lines}) in {}",
                    path.display()
                );
                if count == lines {
                    std::thread::sleep(Duration::from_millis(500));
                    let settled = std::fs::read(&path).unwrap_or_default();
                    assert_eq!(
                        settled, bytes,
                        "no further line arrives for {lines} requests"
                    );
                    return bytes;
                }
                assert!(
                    Instant::now() < deadline,
                    "the request-log-file exporter wrote {count} of {lines} lines to {}",
                    path.display()
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        };

        let first_key = node.mint(&json!({ "name": "request-log-run-1", "allowed_pools": ["*"] }));
        serve(&node, first_key.token.as_str(), 3);
        let first = holding(3);

        // The first run ends; the second starts on the same config and the same file. The
        // in-memory Store ends with the process, so the second run's caller holds a key minted there.
        node.terminate();
        assert!(
            node.exited_within(Duration::from_secs(30)).is_some(),
            "the first run stops on SIGTERM"
        );
        assert_eq!(
            std::fs::read(&path).unwrap_or_default(),
            first,
            "stopping the first run leaves its three lines as they were"
        );
        node.reboot();
        let second_key = node.mint(&json!({ "name": "request-log-run-2", "allowed_pools": ["*"] }));
        serve(&node, second_key.token.as_str(), 2);
        let second = holding(5);
        let _ = std::fs::remove_dir_all(&out);

        assert!(
            second.starts_with(&first),
            "the first run's lines are an unchanged prefix of the file after the second run"
        );
        let text = String::from_utf8(second).expect("the file is UTF-8");
        assert!(text.ends_with('\n'), "every record ends its line");
        let written: Vec<String> = text
            .lines()
            .map(|line| {
                let record = busbar_contract::json::parse_value(line.as_bytes())
                    .unwrap_or_else(|e| panic!("each line is one JSON value ({e:?}): {line}"));
                assert!(
                    record.as_object().is_some(),
                    "each line is one JSON object: {line}"
                );
                record["correlation_id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("each line carries its correlation_id: {line}"))
                    .to_owned()
            })
            .collect();
        assert_eq!(
            written, answered,
            "the file holds one line per served request, across both runs, in the order served \
             (correlation_id = the answer's x-request-id)"
        );
    }

    /// Case 3: the export record of a dropped-in file exporter carries the unit's facts and class
    /// counts, opaque, equal to its ledger line's.
    #[test]
    fn case3_a_file_export_record_carries_the_ledger_lines_facts_and_class_counts() {
        const FILE_IMAGE: &str = "BUSBAR_TEST_EXPORT_FILE_CDYLIB";
        crate::common::needs_dropped_in_plugins(FILE_IMAGE);
        assert!(
            std::env::var_os(FILE_IMAGE).is_some(),
            "{FILE_IMAGE} names the dropped-in file exporter (busbar-ci-checks test-libs row export-file); \
             the default distribution does not link it"
        );
        let out = std::env::temp_dir().join(format!(
            "busbar-e2e-facts-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        std::fs::create_dir_all(&out).expect("the export directory");
        let path = out.join("requests.jsonl");

        let east = Scripted::start(
            200,
            &chat_answer(EAST.prompt_tokens, EAST.completion_tokens),
        );
        let west = Scripted::start(
            200,
            &chat_answer(WEST.prompt_tokens, WEST.completion_tokens),
        );
        let node = priced_duo("facts-export", &east, &west)
            .staged_release_image("export", FILE_IMAGE)
            .section(&format!(
                "export:\n  req-file: {{ module: request-log-file, settings: {{ path: \"{}\" }} }}\n",
                path.display()
            ))
            .boot();
        let key = node.mint(&json!({ "name": "facts-export", "allowed_pools": ["*"] }));
        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat(EAST.model),
        );
        assert_eq!(reply.status, 200, "the call is served: {}", reply.text());

        // The ledger line: the unit's sealed record, its facts and its class counts.
        let deadline = Instant::now() + WAIT;
        let record = loop {
            let page = admin_json(
                &node,
                &format!("/api/v1/admin/records?key={}&limit=1000", key.id),
            );
            if let Some(record) = page["items"].as_array().and_then(|items| items.first()) {
                break record.clone();
            }
            assert!(Instant::now() < deadline, "the unit never settled: {page}");
            std::thread::sleep(Duration::from_millis(50));
        };
        // The export record the file exporter wrote for it.
        let line = loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if let Some(line) = text
                .lines()
                .find_map(|line| busbar_contract::json::parse_value(line.as_bytes()).ok())
            {
                break line;
            }
            assert!(
                Instant::now() < deadline,
                "the dropped-in `request-log-file` exporter (default streams: logs) wrote no record \
                 to {} for the served unit within the wait: the logs stream delivered nothing (ARCH-E13)",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        let _ = std::fs::remove_dir_all(&out);

        let (kind_row, _) = plane_of(&node, llm_root_term());
        let facts = declared_facts(&kind_row);
        let sealed: BTreeSet<String> = record["attributes"]
            .as_object()
            .map(|attributes| attributes.iter().map(|(name, _)| name.to_owned()).collect())
            .unwrap_or_default();
        assert!(
            !facts.is_empty() && sealed == facts,
            "the ledger line holds the plane's declared label facts as its attributes (declared \
             {facts:?}, sealed {sealed:?}; ARCH-E14 for the declaration, ARCH-E09 for the line): \
             {record}"
        );
        assert_eq!(
            line["attributes"], record["attributes"],
            "the export record carries the ledger line's facts, opaque (ARCH-E13): export {line}, \
             ledger {record}"
        );
        let ledger_classes = record["usage"]["classes"]
            .as_object()
            .unwrap_or_else(|| panic!("the ledger line states its class counts: {record}"));
        let exported = line["usage"]["classes"].as_object().unwrap_or_else(|| {
            panic!(
                "the export record carries no class counts (ARCH-E13): export {line}, ledger \
                 {record}"
            )
        });
        let as_counts = |classes: &busbar_contract::json::Map| -> BTreeMap<String, Option<u128>> {
            classes
                .iter()
                .map(|(class, count)| (class.to_owned(), whole(count)))
                .collect()
        };
        assert_eq!(
            as_counts(exported),
            as_counts(ledger_classes),
            "the export record's class counts are the ledger line's: export {line}, ledger {record}"
        );
    }

    /// Case 4, MCP: two callers' tool calls sit on the node's one audit chain, which verifies.
    #[test]
    fn case4_two_callers_tool_calls_sit_on_the_nodes_one_chain() {
        let server = ToolServer::start();
        let node = Deployment::new("facts-mcp")
            .section(&mcp_section(&server))
            .boot();
        let connected = node.operator(
            "POST",
            &format!("/api/v1/admin/tools/{MCP_SERVER}/connect"),
            None,
        );
        assert_eq!(
            connected.status,
            200,
            "the operator's connect answers: {}",
            connected.text()
        );
        let audience = format!("http://127.0.0.1:{}/mcp", node.data);
        let mint = |name: &str| {
            node.mint(&json!({ "name": name, "allowed_tools": ["*"], "audience": audience }))
        };
        let (a, b) = (mint("facts-mcp-a"), mint("facts-mcp-b"));
        for (key, label) in [(&a, "a1"), (&b, "b1"), (&a, "a2"), (&b, "b2")] {
            tool_call(&node, key, label);
        }
        assert_eq!(
            server.calls.load(Ordering::SeqCst),
            4,
            "each call reached the tool server once"
        );
        one_chain(&node, &a, &b, "MCP tool calls");
    }

    /// PLN-UpCarrier: the MCP plane's upstream exchange is really carried to its member. One caller's
    /// `tools/call` through the real binary reaches the HTTPS tool server as exactly one HTTP/1.1
    /// `POST /mcp` carrying that call (`tools/call`, the caller's argument), without the caller's
    /// key, and the member's answer reaches the caller. Nothing but the plane's carrier dials the
    /// member: the caller only ever spoke to the node.
    #[test]
    fn a_tool_call_reaches_the_member_over_the_planes_upstream_carrier() {
        let server = ToolServer::start();
        let node = Deployment::new("upcarrier-mcp")
            .section(&mcp_section(&server))
            .boot();
        let connected = node.operator(
            "POST",
            &format!("/api/v1/admin/tools/{MCP_SERVER}/connect"),
            None,
        );
        assert_eq!(
            connected.status,
            200,
            "the operator's connect answers: {}",
            connected.text()
        );
        let audience = format!("http://127.0.0.1:{}/mcp", node.data);
        let key = node.mint(
            &json!({ "name": "upcarrier-mcp", "allowed_tools": ["*"], "audience": audience }),
        );
        let before = server
            .seen
            .lock()
            .expect("the tool server's requests")
            .len();
        let label = "carried-through-the-plane";
        tool_call(&node, &key, label);
        assert_eq!(
            server.calls.load(Ordering::SeqCst),
            1,
            "the call reached the tool server once"
        );
        let after: Vec<(String, Vec<u8>)> =
            server.seen.lock().expect("the tool server's requests")[before..].to_vec();
        let carried: Vec<&(String, Vec<u8>)> = after
            .iter()
            .filter(|(_, body)| {
                busbar_contract::json::parse_value(body).is_ok_and(|request| {
                    request.get("method").and_then(Value::as_str) == Some("tools/call")
                })
            })
            .collect();
        assert_eq!(
            carried.len(),
            1,
            "exactly one tools/call reached the member: {after:?}"
        );
        let (head, body) = carried[0];
        assert!(
            head.starts_with("POST /mcp HTTP/1.1\r\n"),
            "the member was dialled over HTTP/1.1 at its registered path: {head}"
        );
        assert!(
            !head.contains(&key.token),
            "the caller's key never crosses to the member: {head}"
        );
        let request: Value =
            busbar_contract::json::parse_value(body).expect("the carried call is JSON");
        assert_eq!(
            busbar_contract::json::pointer(&request, "/params/arguments/label")
                .and_then(Value::as_str),
            Some(label),
            "the carried call is the caller's: {request}"
        );
    }

    /// Case 4, A2A: two callers' tasks sit on the node's one audit chain, which verifies.
    #[test]
    fn case4_two_callers_a2a_tasks_sit_on_the_nodes_one_chain() {
        let agent = Agent::start();
        let node = Deployment::new("facts-a2a")
            .section(&format!(
                "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
                 agents:\n    {AGENT}:\n      \
                 url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
                 pin: jws_issuer_key\n",
                port = agent.port,
            ))
            .section(&signed_card::trust_section(AGENT, &signed_card::root_of(&signed_card::key(1))))
            .boot();
        let connected = node.operator(
            "POST",
            &format!("/api/v1/admin/agents/{AGENT}/connect"),
            None,
        );
        assert_eq!(
            connected.status,
            200,
            "connect reports: {}",
            connected.text()
        );
        let report: Value =
            busbar_contract::json::parse_value(&connected.body).expect("connect's JSON");
        let fingerprint = report["fingerprint"]
            .as_str()
            .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"))
            .to_owned();
        let approved = node.operator(
            "POST",
            &format!("/api/v1/admin/agents/{AGENT}/approve"),
            Some(&json!({ "fingerprint": fingerprint })),
        );
        assert_eq!(
            approved.status,
            200,
            "the reported card is approved: {}",
            approved.text()
        );
        let audience = format!("http://127.0.0.1:{}/a2a", node.data);
        let mint = |name: &str| {
            node.mint(&json!({ "name": name, "allowed_agents": ["*"], "audience": audience }))
        };
        let (a, b) = (mint("facts-a2a-a"), mint("facts-a2a-b"));
        for (key, text) in [(&a, "a1"), (&b, "b1"), (&a, "a2"), (&b, "b2")] {
            a2a_message(&node, key, text);
        }
        assert_eq!(
            agent.tasks.load(Ordering::SeqCst),
            4,
            "each message made one task"
        );
        one_chain(&node, &a, &b, "A2A tasks");
    }

    /// Case 5: the admin document lists the audit and the records event streams the relay pulls.
    #[test]
    fn case5_openapi_lists_the_audit_and_records_event_streams() {
        let node = Deployment::new("facts-openapi").boot();
        let document = admin_json(&node, "/api/v1/admin/openapi.json");
        let paths = document["paths"]
            .as_object()
            .unwrap_or_else(|| panic!("the admin document lists its paths: {document}"));
        let streams = |base: &str| -> Vec<String> {
            paths
                .iter()
                .filter(|(path, _)| *path == base || path.starts_with(&format!("{base}/")))
                .filter(|(_, item)| {
                    item["get"]["responses"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .any(|(_, answer)| answer["content"].get("text/event-stream").is_some())
                })
                .map(|(path, _)| path.to_string())
                .collect()
        };
        let audit = streams("/api/v1/admin/audit");
        let records = streams("/api/v1/admin/records");
        assert!(
            !audit.is_empty() && !records.is_empty(),
            "the relay pulls the engine's `/audit` and `/records` event streams \
             (docs/console/relay.md:34), yet the admin document lists audit streams {audit:?} and \
             records streams {records:?} (ARCH-E14)"
        );
    }
}
