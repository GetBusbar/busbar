// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The mcp plane against the PUBLISHED Model Context Protocol documents, for the three surfaces no
//! third-party suite drives (rows M4, M7, M8 and M9 of the coverage matrix): the `2024-11-05` HTTP+SSE
//! server transport, the client link to an upstream `2024-11-05` server (`link.rs`), the stdio child link
//! (`transport: stdio`) and MCP Apps (`apps.rs`). These are our own tests, held to the publications; a
//! case states what the publication says and the plane is held to it, never the other way round.
//!
//! Every document is kept verbatim in `vendor_spec/` and pinned by its SHA-256 digest (the first case):
//!
//! - the official `schema.json` of each revision the plane implements (`2024-11-05`, `2025-06-18`,
//!   `2025-11-25`, `2026-07-28`) and the prose the cases rest on (`2024-11-05` Transports, `2025-11-25`
//!   Lifecycle and Transports), all from <https://github.com/modelcontextprotocol/modelcontextprotocol>
//!   at commit [`MCP_COMMIT`] (licence in `vendor_spec/MCP-LICENSE.txt`);
//! - the MCP Apps specification, revision `2026-01-26` (`specification/2026-01-26/apps.mdx`), from
//!   <https://github.com/modelcontextprotocol/ext-apps> at commit [`APPS_COMMIT`] (the same licence text).
//!
//! A JSON-RPC message is checked against the pinned schema of its revision by the fleet's JSON Schema
//! validator (`jsonschema`, the one the plane's argument guard uses), read from the pinned file; the checker
//! has its own refusal case. A case that rests on prose first asserts the pinned line it rests on.
//!
//! Everything is driven through the SDK's safe test host (`Harness`), the plane's port driven as core's
//! session task drives it; this file plays the rest of core (one store, the grants, the trust verdicts).

#[path = "support/connection_refusal.rs"]
mod connection_fixture;
use connection_fixture::{connection_refusal, CONNECT_URL};

#[path = "support/live_catalogue.rs"]
mod live_catalogue;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_plugin_sdk::fail::fact;
use busbar_plugin_sdk::json::{self, json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{
    commit, tag as generic, RecDelRec, RecPredRec, RecPutRec, Records, Reply, Writer,
};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::codec::plane::{
    encode_chan_attach, encode_committed, encode_entitle_answers, encode_judged,
    encode_lookup_hits, encode_trust_answers, encode_upstream_head,
};
use busbar_ports::plane::{PlaneIn, PlaneOut, PlanePort, PlaneSession, TargetIn, TrustAnswer};
use busbar_ports::{FactRef, PortError};

// ---- the pinned documents ----

/// The modelcontextprotocol/modelcontextprotocol commit every MCP document below is taken at (19 Nov 2026).
const MCP_COMMIT: &str = "8a18b4b3292b9f9b3aee73f6325f9f62f19a89f9";
/// The modelcontextprotocol/ext-apps commit the Apps specification is taken at (19 Nov 2026).
const APPS_COMMIT: &str = "ea3e9d0e624a20bc1c51310292f09d9b8ed17161";

/// One pinned document: where it came from, its bytes, and the SHA-256 taken when it was fetched.
struct Pinned {
    source: &'static str,
    bytes: &'static [u8],
    sha256: &'static str,
}

const SCHEMA_2024_11_05: Pinned = Pinned {
    source: "schema/2024-11-05/schema.json",
    bytes: include_bytes!("vendor_spec/schema-2024-11-05.json"),
    sha256: "61cea2392d4f284092d09bc84b9ac488c0d5618ac2b38a56942fc5b99fd960ce",
};
const SCHEMA_2025_06_18: Pinned = Pinned {
    source: "schema/2025-06-18/schema.json",
    bytes: include_bytes!("vendor_spec/schema-2025-06-18.json"),
    sha256: "af845e7e5b9d27107d1690f0936022546177a1403e63ffb11470135b296a2e01",
};
const SCHEMA_2025_11_25: Pinned = Pinned {
    source: "schema/2025-11-25/schema.json",
    bytes: include_bytes!("vendor_spec/schema-2025-11-25.json"),
    sha256: "268a5f82ba70fd7e4b6dc4aa1e64f116f74b4d0edcb69dc046829c79dd4e97e7",
};
const SCHEMA_2026_07_28: Pinned = Pinned {
    source: "schema/2026-07-28/schema.json",
    bytes: include_bytes!("vendor_spec/schema-2026-07-28.json"),
    sha256: "907dcebce6aaeb16c21421ffef8c207093d88b9442fee340658a99cacb06b551",
};
const TRANSPORTS_2024_11_05: Pinned = Pinned {
    source: "docs/specification/2024-11-05/basic/transports.mdx",
    bytes: include_bytes!("vendor_spec/spec-2024-11-05-transports.mdx.txt"),
    sha256: "d29a7b29faf7f67d25b7ad0262bb949a4a4caa6041214087ee71d0eb5d7de71f",
};
const LIFECYCLE_2025_11_25: Pinned = Pinned {
    source: "docs/specification/2025-11-25/basic/lifecycle.mdx",
    bytes: include_bytes!("vendor_spec/spec-2025-11-25-lifecycle.mdx.txt"),
    sha256: "45a6e8b7fb8c96e7b9ba1b0a3c727e8451c1e55bf56bb62f3ab63fddc365b919",
};
const TRANSPORTS_2025_11_25: Pinned = Pinned {
    source: "docs/specification/2025-11-25/basic/transports.mdx",
    bytes: include_bytes!("vendor_spec/spec-2025-11-25-transports.mdx.txt"),
    sha256: "a247fdbb3cc25c805ef43124db18d9b60a56669b3e65bd163dffb76f4129dfc0",
};
const APPS_2026_01_26: Pinned = Pinned {
    source: "ext-apps specification/2026-01-26/apps.mdx",
    bytes: include_bytes!("vendor_spec/ext-apps-2026-01-26-apps.mdx.txt"),
    sha256: "ee452a7d1b9b7fb900acfeb4d6932d3963375b0f3f37d196a4b93eb80312af0e",
};
const MCP_LICENSE: Pinned = Pinned {
    source: "LICENSE (both repositories, identical)",
    bytes: include_bytes!("vendor_spec/MCP-LICENSE.txt"),
    sha256: "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a",
};

/// The revisions the plane implements, each with its pinned schema, oldest first.
const REVISIONS: [(&str, &Pinned); 4] = [
    ("2024-11-05", &SCHEMA_2024_11_05),
    ("2025-06-18", &SCHEMA_2025_06_18),
    ("2025-11-25", &SCHEMA_2025_11_25),
    ("2026-07-28", &SCHEMA_2026_07_28),
];

fn sha256_hex(bytes: &[u8]) -> String {
    busbar_contract::crypto::sha256(bytes)
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn text(doc: &Pinned) -> &'static str {
    core::str::from_utf8(doc.bytes).expect("the pinned document is UTF-8")
}

/// The case rests on this line of the pinned prose: it is asserted to be there, verbatim.
fn rests_on(doc: &Pinned, line: &str) {
    assert!(
        text(doc).lines().any(|l| l == line),
        "the pinned {} no longer says: {line}",
        doc.source
    );
}

/// The pinned schema of `revision`.
fn schema(revision: &str) -> Value {
    let (_, doc) = REVISIONS
        .iter()
        .find(|(wire, _)| *wire == revision)
        .unwrap_or_else(|| panic!("no schema is pinned for revision {revision}"));
    json::parse(doc.bytes).expect("the pinned schema is JSON")
}

/// Where a schema keeps its definitions: `definitions` (draft-07) or `$defs` (2020-12).
fn defs_key(doc: &Value) -> &'static str {
    if doc.get("$defs").is_some() {
        "$defs"
    } else {
        "definitions"
    }
}

/// Whether the pinned schema of `revision` defines `def`.
fn defines(revision: &str, def: &str) -> bool {
    let doc = schema(revision);
    doc.get(defs_key(&doc))
        .and_then(|defs| defs.get(def))
        .is_some()
}

/// Whether `instance` is an instance of `def` in the pinned schema of `revision`. `Err` names why not.
fn check(revision: &str, def: &str, instance: &Value) -> Result<(), String> {
    assert!(
        defines(revision, def),
        "the pinned {revision} schema defines {def}"
    );
    let doc = schema(revision);
    let dialect = doc.get("$schema").cloned().unwrap_or_default();
    let defs = doc.get(defs_key(&doc)).cloned().unwrap_or_default();
    let reference = format!("#/{}/{def}", defs_key(&doc));
    let wrapper = if defs_key(&doc) == "$defs" {
        json!({"$schema": dialect, "$defs": defs, "allOf": [{"$ref": reference}]})
    } else {
        json!({"$schema": dialect, "definitions": defs, "allOf": [{"$ref": reference}]})
    };
    // jsonschema reads only its own tree: both documents enter it through the facade's foreign door.
    let wrapper = json::parse_foreign(&json::to_vec(&wrapper).expect("the schema is written"))
        .expect("the schema reads back");
    let validator = jsonschema::validator_for(&wrapper)
        .unwrap_or_else(|error| panic!("the pinned {revision} schema compiles: {error}"));
    let instance = json::parse_foreign(&json::to_vec(instance).expect("the instance is written"))
        .expect("the instance reads back");
    validator
        .validate(&instance)
        .map_err(|error| format!("{revision} {def}: {error}"))
}

/// `instance` is a JSON-RPC message of `revision` and its `part` (`/`-path, empty for the whole) is a `def`.
fn conforms(revision: &str, def: &str, message: &Value, part: &[&str]) {
    if let Err(why) = check(revision, "JSONRPCMessage", message) {
        panic!("not a {revision} JSON-RPC message: {why}\n{message}");
    }
    let mut at = message;
    for key in part {
        at = at
            .get(*key)
            .unwrap_or_else(|| panic!("the message has {key}: {message}"));
    }
    if let Err(why) = check(revision, def, at) {
        panic!("not a {revision} {def}: {why}\n{message}");
    }
}

/// The latest pinned revision whose schema defines `def`.
fn latest_defining(def: &str) -> &'static str {
    REVISIONS
        .iter()
        .rev()
        .map(|(wire, _)| *wire)
        .find(|wire| defines(wire, def))
        .unwrap_or_else(|| panic!("no pinned revision defines {def}"))
}

// ---- the core this file plays ----

/// The tools: `fs` over HTTP (core's upstream), `kid` a stdio child, `app` an MCP Apps member.
fn config() -> Vec<u8> {
    json::to_vec(&json!({"format": 2, "servers": {
      "fs": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
        "tools_allow": {"read_file": {"schema_hash": "sha256:aa", "input_schema": {"type": "object"}}}},
      "kid": {"core_upstream": true, "transport": "stdio", "pin": {"mechanism": "unpinned"},
        "tools_allow": {"work": {"schema_hash": "sha256:ff", "input_schema": {"type": "object"}}}},
      // A per-user connection member as core hands it over (format 2): its endpoint and its OAuth consent
      // registration are core's `upstreams:` config, so the plane sees only `core_upstream` and the mode.
      "app": {
        "core_upstream": true,
        "pin": {"mechanism": "unpinned"},
        "upstream_credentials": "connection",
        "apps": {"enabled": true, "resources": {"ui://dash/index.html": {"ui": {
          "csp": {"connectDomains": ["https://api.example.com"]}, "prefersBorder": true}}}},
        "tools_allow": {"view": {"schema_hash": apps_hash(), "input_schema": {"type": "object"},
          "meta": {"ui": {"resourceUri": "ui://dash/index.html"}}}}}}}))
    .expect("the configuration is written")
}

/// Core removes each member's endpoint, auth and credential override before binding the plane.
#[test]
fn apps_admission_uses_the_bindings_of_the_instance_being_checked_or_opened() {
    let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("MCP image");
    let caller = [Box::<str>::from("files")];
    for (instance, default, callers, expected) in [
        ("member-only", None, caller.as_slice(), true),
        ("own-default", Some("own"), &caller, true),
        ("connection-default", Some("connection"), &[][..], false),
        ("unbound", None, &[][..], false),
    ] {
        let mut visible = json!({"format": 2, "servers": {"files": {
            "pin": {"mechanism":"unpinned"}, "apps": {"enabled":true}
        }}});
        if let Some(default) = default {
            visible["upstream_credentials"] = json!(default);
        }
        let bytes = json::to_vec(&visible).unwrap();
        let mut spec = harness.spec(instance, &bytes);
        spec.caller_upstreams = callers;
        assert_eq!(
            harness.check_spec(&spec).is_ok(),
            expected,
            "{instance} check"
        );
        assert_eq!(
            harness.open_spec(&spec).is_ok(),
            expected,
            "{instance} open"
        );
    }
}

#[test]
fn a_resolved_caller_still_validates_the_authored_ownership_marker() {
    let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("MCP image");
    let bytes = br#"{"format":2,"servers":{"files":{"core_upstream":"invalid","pin":{"mechanism":"unpinned"}}}}"#;
    let callers = [Box::<str>::from("files")];
    let mut spec = harness.spec("malformed-marker", bytes);
    spec.caller_upstreams = &callers;
    assert!(harness.check_spec(&spec).is_err());
    assert!(harness.open_spec(&spec).is_err());
}

#[test]
fn a_saved_caller_list_must_agree_with_the_current_host_binding() {
    let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("MCP image");
    let bytes = br#"{"format":2,"caller_upstreams":["files"],"servers":{"files":{"core_upstream":true,"pin":{"mechanism":"unpinned"}}}}"#;
    // Even with Apps disabled, the loader refuses a stale nonempty list before the plane reads it.
    let spec = harness.spec("changed-binding", bytes);
    let check = harness
        .check_spec(&spec)
        .expect_err("conflicting core value");
    let open = harness
        .open_spec(&spec)
        .map(drop)
        .expect_err("conflicting core value");
    for error in [check, open] {
        assert!(
            format!("{error:?}").contains("core cannot write /caller_upstreams"),
            "{error:?}"
        );
    }
}

#[test]
fn the_loader_protects_both_binding_facts_at_the_existing_position() {
    let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("MCP image");
    let visible = json!({"format":2, "servers":{"files":{"pin":{"mechanism":"unpinned"}}}});
    // Both generations accept an exact old caller echo. Rich hosts replace it
    // with the current binding pair before either callback.
    let mut legacy = visible.clone();
    legacy["caller_upstreams"] = json!([]);
    let bytes = json::to_vec(&legacy).unwrap();
    let spec = harness.spec("legacy-echo", &bytes);
    assert!(harness.check_spec(&spec).is_ok());
    assert!(harness.open_spec(&spec).is_ok());

    let mut rich = visible.clone();
    rich["caller_upstreams"] = json!({"caller_upstreams":[], "token_exchange_upstreams":[]});
    let bytes = json::to_vec(&rich).unwrap();
    let spec = harness.spec("rich-echo", &bytes);
    // The old loader refuses the object as a collision. On a rich loader an
    // exact object echo passes both operations. A refusal must name this slot.
    match (
        harness.check_spec(&spec),
        harness.open_spec(&spec).map(drop),
    ) {
        (Ok(_), Ok(())) => {}
        (Err(check), Err(open)) => {
            for error in [check, open] {
                assert!(format!("{error:?}").contains("core cannot write /caller_upstreams"));
            }
        }
        _ => panic!("check and open must agree on a binding echo"),
    }
    let mut forged = visible.clone();
    forged["caller_upstreams"] =
        json!({"caller_upstreams":[], "token_exchange_upstreams":["files"]});
    let bytes = json::to_vec(&forged).unwrap();
    let spec = harness.spec("conflicting-scope", &bytes);
    for error in [
        harness.check_spec(&spec).expect_err("collision"),
        harness.open_spec(&spec).map(drop).expect_err("collision"),
    ] {
        assert!(
            format!("{error:?}").contains("core cannot write /caller_upstreams"),
            "{error:?}"
        );
    }
    let mut naked = visible;
    naked["token_exchange_upstreams"] = json!(["files"]);
    let bytes = json::to_vec(&naked).unwrap();
    let spec = harness.spec("unprotected-sibling", &bytes);
    assert!(harness.check_spec(&spec).is_err());
    assert!(harness.open_spec(&spec).is_err());
}

/// The UI resource the `app` member declares, as it spells it.
const ORIGINAL: &str = "ui://dash/index.html";
/// The one MIME type of an MCP Apps UI resource.
const APP_MIME: &str = "text/html;profile=mcp-app";

/// The approval digest the operator pins for `view` (docs/mcp.md, the Apps approval): the SHA-256 of the
/// canonical (sorted, compact) `busbar-mcp-apps-v1` body over its definition and normalized `_meta.ui`.
fn apps_hash() -> String {
    let ui = format!(r#"{{"resourceUri":"{ORIGINAL}","visibility":["app","model"]}}"#);
    let body = format!(
        r#"{{"description":"","inputSchema":{{"type":"object"}},"meta":{{"ui":{ui}}},"name":"view","ui":{ui},"version":"busbar-mcp-apps-v1"}}"#
    );
    format!("sha256:{}", sha256_hex(body.as_bytes()))
}

/// Every grant a caller of these cases holds.
const GRANTS: &[&str] = &[
    "mcp_server:fs",
    "mcp_tool:fs_read_file",
    "mcp_server:kid",
    "mcp_tool:kid_work",
    "mcp_server:app",
    "mcp_tool:app_view",
];

/// One COMMIT operation, owned.
enum Op {
    Pred {
        flags: u32,
        key: Vec<u8>,
        expected: Vec<u8>,
    },
    Put {
        flags: u32,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl_s: u64,
    },
    Del {
        flags: u32,
        key: Vec<u8>,
    },
}

fn ops_of(ops: Records<'_>) -> Vec<Op> {
    let mut owned = Vec::new();
    for rec in ops.flatten() {
        match rec.tag {
            generic::REC_PRED => {
                let (head, tail) = rec.pod_tail::<RecPredRec>().expect("a predicate");
                let (key, expected) = tail.split_at(head.key_len as usize);
                owned.push(Op::Pred {
                    flags: head.flags,
                    key: key.to_vec(),
                    expected: expected.to_vec(),
                });
            }
            generic::REC_PUT => {
                let (head, tail) = rec.pod_tail::<RecPutRec>().expect("a put");
                let (key, value) = tail.split_at(head.key_len as usize);
                owned.push(Op::Put {
                    flags: head.flags,
                    key: key.to_vec(),
                    value: value.to_vec(),
                    ttl_s: head.ttl_s,
                });
            }
            generic::REC_DEL => {
                let (head, tail) = rec.pod_tail::<RecDelRec>().expect("a delete");
                owned.push(Op::Del {
                    flags: head.flags,
                    key: tail.to_vec(),
                });
            }
            other => panic!("vendor_spec: a COMMIT carried record {other:#x}"),
        }
    }
    owned
}

/// One upstream exchange the plane asked core to carry (exchange 0 is the walk's own).
#[derive(Default)]
struct Up {
    exchange: u32,
    method: String,
    path: String,
    /// The scope its credential is asked for (`UP_SCOPE`), when the plane stated one.
    scope: Option<String>,
    body: Vec<u8>,
    /// The plane stated its path origin-relative (`UP_ORIGIN_PATH`, plane revision 2): core sends it to the
    /// member's own origin, not under the member's url.
    origin: bool,
}

struct ChildFrame {
    exchange: u32,
    flags: u32,
    stream: u64,
    bytes: Vec<u8>,
}

/// What the plane told core to do, owned.
#[derive(Default)]
struct Told {
    status: Option<u16>,
    body: Vec<u8>,
    forward: bool,
    member: Option<String>,
    facts: Vec<(u32, u64)>,
    conversations: Vec<Vec<u8>>,
    headers: Vec<(String, Vec<u8>)>,
    lookups: Vec<(u32, Vec<u8>)>,
    stores: Vec<(u32, Vec<u8>, Vec<u8>)>,
    deletes: Vec<(u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    judges: Vec<(u32, String)>,
    trusts: Vec<(u32, String, Option<String>)>,
    commits: Vec<(u32, Vec<Op>)>,
    detached: bool,
    detach_keys: Vec<Vec<u8>>,
    finished: bool,
    cut: bool,
    channel: Option<u32>,
    /// The last CHANNEL's framing and key.
    channel_framing: u32,
    channel_key: Option<String>,
    /// The messages written to a stdio child, in order.
    sent: Vec<ChildFrame>,
    /// The audit rows the plane wrote (verdict, action, resource), in order.
    audits: Vec<(u32, String, String)>,
    ups: Vec<Up>,
}

impl Told {
    /// The exchange the `Up*` items that come now belong to: the last one begun, or the walk's own.
    fn current(&mut self) -> &mut Up {
        if self.ups.is_empty() {
            self.ups.push(Up::default());
        }
        let last = self.ups.len() - 1;
        &mut self.ups[last]
    }

    fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Respond { status } => self.status = Some(status),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::Forward { .. } => self.forward = true,
            PlaneOut::Want(code, FactRef::Text(member))
            | PlaneOut::Fact(code, FactRef::Text(member))
                if code == p::W_UPSTREAM =>
            {
                self.member = Some(member.to_owned());
            }
            PlaneOut::Fact(code, FactRef::U(value)) => self.facts.push((code, value)),
            PlaneOut::Conversation(value) => self.conversations.push(value.to_vec()),
            PlaneOut::Lookup { flags, key, .. } => self.lookups.push((flags, key.to_vec())),
            PlaneOut::Store {
                flags, key, value, ..
            } => self.stores.push((flags, key.to_vec(), value.to_vec())),
            PlaneOut::Delete { flags, key } => self.deletes.push((flags, key.to_vec())),
            PlaneOut::Entitle { check, grant } => self.entitles.push((check, grant.to_owned())),
            PlaneOut::Judge { check, dest, .. } => self.judges.push((check, dest.to_owned())),
            PlaneOut::Trust {
                check, party, item, ..
            } => self.trusts.push((
                check,
                party.to_owned(),
                item.map(|(name, _)| name.to_owned()),
            )),
            PlaneOut::Commit { check, ops } => self.commits.push((check, ops_of(ops))),
            PlaneOut::Detach { key, .. } => {
                self.detach_keys.push(key.to_vec());
                self.detached = true;
            }
            PlaneOut::Finish => self.finished = true,
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            PlaneOut::UpCut => self.cut = true,
            PlaneOut::ExMsg {
                exchange,
                flags,
                stream,
                bytes,
            } => self.sent.push(ChildFrame {
                exchange,
                flags,
                stream,
                bytes: bytes.to_vec(),
            }),
            PlaneOut::Channel {
                exchange,
                framing,
                key,
                ..
            } => {
                self.channel = Some(exchange);
                self.channel_framing = framing;
                self.channel_key = Some(key.to_owned());
            }
            PlaneOut::UpNew { exchange, .. } => self.ups.push(Up {
                exchange,
                ..Up::default()
            }),
            PlaneOut::UpMethod(method) => self.current().method = String::from(method),
            PlaneOut::UpPath(path) => self.current().path = String::from(path),
            PlaneOut::UpOriginPath => self.current().origin = true,
            PlaneOut::UpScope(scope) => self.current().scope = Some(String::from(scope)),
            PlaneOut::UpBody(bytes) => self.current().body.extend_from_slice(bytes),
            _ => {}
        }
    }

    fn absorb(&mut self, next: Told) {
        self.status = next.status.or(self.status);
        self.body.extend(next.body);
        self.forward |= next.forward;
        self.member = next.member.or(self.member.take());
        self.facts.extend(next.facts);
        self.conversations.extend(next.conversations);
        self.headers.extend(next.headers);
        self.lookups.extend(next.lookups);
        self.stores.extend(next.stores);
        self.deletes.extend(next.deletes);
        self.entitles.extend(next.entitles);
        self.judges.extend(next.judges);
        self.trusts.extend(next.trusts);
        self.commits.extend(next.commits);
        self.detached |= next.detached;
        self.detach_keys.extend(next.detach_keys);
        self.finished |= next.finished;
        self.cut |= next.cut;
        if next.channel.is_some() {
            self.channel_framing = next.channel_framing;
            self.channel_key = next.channel_key;
        }
        self.channel = next.channel.or(self.channel);
        self.sent.extend(next.sent);
        self.audits.extend(next.audits);
        self.ups.extend(next.ups);
    }

    fn wants_core(&self) -> bool {
        !(self.lookups.is_empty()
            && self.entitles.is_empty()
            && self.judges.is_empty()
            && self.trusts.is_empty()
            && self.commits.is_empty())
    }

    /// The client's answer as JSON (the last `data:` of an event stream, or the body).
    fn json(&self) -> Value {
        let text = String::from_utf8_lossy(&self.body);
        let data = text
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .next_back()
            .map_or_else(|| text.clone().into_owned(), str::to_owned);
        json::parse_str(&data).unwrap_or_default()
    }

    /// The client response's `content-type`, if it was given one.
    fn content_type(&self) -> Option<String> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    }
}

/// The scope a record lives in: the verified subject's for LK_CALLER / REC_CALLER, the instance's otherwise.
fn scope(caller: bool, subject: &str) -> String {
    if caller {
        subject.to_owned()
    } else {
        String::new()
    }
}

/// The rest of core: one store, the grants, the trust book (every verdict DISTRUST_NONE).
struct Core {
    harness: Harness,
    config: Vec<u8>,
    records: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    grants: BTreeSet<(String, String)>,
}

impl Core {
    fn new() -> Core {
        let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new())
            .unwrap_or_else(|refusal| panic!("vendor_spec: the image was refused: {refusal:?}"));
        let mut core = Core {
            harness,
            config: config(),
            records: BTreeMap::new(),
            grants: BTreeSet::new(),
        };
        for grant in GRANTS {
            core.grants
                .insert((String::from("alice"), (*grant).to_owned()));
        }
        core
    }

    /// One plane instance.
    fn node(&self) -> Arc<dyn PlanePort> {
        // IF §12.7: caller bindings are core inputs: `app` spends each caller's own connection.
        let caller_upstreams = [Box::<str>::from("app")];
        let mut spec = self.harness.spec("node-a", &self.config);
        spec.caller_upstreams = &caller_upstreams;
        self.harness
            .block_on(self.harness.registry().open_plane(
                &spec,
                &self.harness.needs_arc(),
                &self.harness.refs_arc(),
            ))
            .unwrap_or_else(|error| panic!("vendor_spec: open: {error:?}"))
    }

    fn apply_writes(&mut self, subject: &str, told: &mut Told) {
        for (flags, key, value) in told.stores.drain(..) {
            if flags & p::LK_CHAIN != 0 {
                continue;
            }
            self.records
                .insert((scope(flags & p::LK_CALLER != 0, subject), key), value);
        }
        for (flags, key) in told.deletes.drain(..) {
            let at = scope(flags & p::LK_CALLER != 0, subject);
            if flags & p::LK_PREFIX != 0 {
                self.records
                    .retain(|(s, k), _| !(*s == at && k.starts_with(&key)));
            } else {
                self.records.remove(&(at, key));
            }
        }
    }

    fn commit(&mut self, subject: &str, ops: &[Op]) -> u32 {
        let at = |flags: u32| scope(flags & commit::REC_CALLER != 0, subject);
        for op in ops {
            if let Op::Pred {
                flags,
                key,
                expected,
            } = op
            {
                let held = self.records.get(&(at(*flags), key.clone()));
                let holds = match flags & commit::PRED_MASK {
                    commit::PRED_ABSENT => held.is_none(),
                    commit::PRED_PRESENT => held.is_some(),
                    commit::PRED_EQUALS => held.is_some_and(|v| v == expected),
                    other => panic!("vendor_spec: predicate {other}"),
                };
                if !holds {
                    return commit::CONFLICT;
                }
            }
        }
        for op in ops {
            match op {
                Op::Put {
                    flags, key, value, ..
                } => {
                    self.records
                        .insert((at(*flags), key.clone()), value.clone());
                }
                Op::Del { flags, key } => {
                    self.records.remove(&(at(*flags), key.clone()));
                }
                Op::Pred { .. } => {}
            }
        }
        commit::APPLIED
    }

    /// Answer every intent `told` holds with one FROM_CORE piece, after applying its writes.
    fn answer(
        &mut self,
        port: &dyn PlanePort,
        session: &mut PlaneSession,
        subject: &str,
        told: &mut Told,
    ) -> Told {
        self.apply_writes(subject, told);
        let mut flags = 0u32;
        let mut reply = Reply::new();
        if !told.lookups.is_empty() {
            flags |= p::P_LOOKUP;
            let mut hits: Vec<(u32, Vec<u8>, Vec<u8>)> = Vec::new();
            for (index, (lookup_flags, key)) in told.lookups.iter().enumerate() {
                let at = scope(lookup_flags & p::LK_CALLER != 0, subject);
                let index = index as u32;
                for ((s, k), v) in &self.records {
                    let hit = *s == at
                        && if lookup_flags & p::LK_PREFIX != 0 {
                            k.starts_with(key)
                        } else {
                            k == key
                        };
                    if hit {
                        hits.push((index, k.clone(), v.clone()));
                    }
                }
            }
            let borrowed: Vec<(u32, &[u8], &[u8])> = hits
                .iter()
                .map(|(i, k, v)| (*i, k.as_slice(), v.as_slice()))
                .collect();
            encode_lookup_hits(&mut reply, &borrowed).expect("hits fit");
        }
        if !told.entitles.is_empty() {
            flags |= p::P_ENTITLE;
            let answers: Vec<(u32, bool)> = told
                .entitles
                .iter()
                .map(|(check, grant)| {
                    (
                        *check,
                        self.grants.contains(&(subject.to_owned(), grant.clone())),
                    )
                })
                .collect();
            encode_entitle_answers(&mut reply, &answers).expect("answers fit");
        }
        if !told.judges.is_empty() {
            flags |= p::P_JUDGED;
            let answers: Vec<(u32, u32)> = told
                .judges
                .iter()
                .map(|(check, _)| (*check, p::DEST_ALLOWED))
                .collect();
            encode_judged(&mut reply, &answers).expect("verdicts fit");
        }
        if !told.trusts.is_empty() {
            flags |= p::P_TRUST;
            let answers: Vec<TrustAnswer<'_>> = told
                .trusts
                .iter()
                .map(|(check, _, _)| TrustAnswer {
                    check: *check,
                    verdict: p::DISTRUST_NONE,
                    catalog: None,
                    items: &[],
                    named: "",
                })
                .collect();
            encode_trust_answers(&mut reply, &answers).expect("verdicts fit");
        }
        if !told.commits.is_empty() {
            flags |= p::P_COMMITTED;
            let commits = std::mem::take(&mut told.commits);
            let answers: Vec<(u32, u32, u32, u32)> = commits
                .iter()
                .map(|(check, ops)| (*check, self.commit(subject, ops), 0, 0))
                .collect();
            encode_committed(&mut reply, &answers).expect("answers fit");
        }
        told.lookups.clear();
        told.entitles.clear();
        told.judges.clear();
        told.trusts.clear();
        let mut next = Told::default();
        port.piece(
            session,
            p::FROM_CORE,
            0,
            flags,
            reply.as_bytes(),
            &mut |out| next.take(out),
        )
        .unwrap_or_else(|error| panic!("vendor_spec: piece(FROM_CORE): {}", why(&error)));
        next
    }

    /// Serve core's intents until the plane asks for nothing more.
    fn settle(
        &mut self,
        port: &dyn PlanePort,
        session: &mut PlaneSession,
        subject: &str,
        told: &mut Told,
    ) {
        for _ in 0..64 {
            if !told.wants_core() {
                self.apply_writes(subject, told);
                return;
            }
            let next = self.answer(port, session, subject, told);
            told.absorb(next);
        }
        panic!("vendor_spec: the plane kept asking core after 64 rounds");
    }
}

fn why(error: &PortError) -> String {
    match error {
        PortError::Refused { code, text, .. } => format!("REFUSED {code}: {text}"),
        PortError::Failed { code, text, .. } => format!("FAILED {code}: {text}"),
        PortError::Call(error) => format!("call error: {error:?}"),
    }
}

// ---- requests ----

const SUBJECT: &str = "alice";
/// `describe::id`: the endpoint's route.
const ROUTE_MCP: u32 = 2;

/// The exchange a call goes out on after a look (the look's `tools/list` carried exchange 0).
const LOOK_CALL: u32 = 0x100;

/// Whether an attempt's answer is a look: its one request is the member's `tools/list`.
fn is_look(told: &Told) -> bool {
    matches!(told.ups.as_slice(), [up] if up.exchange == 0 && {
        let text = String::from_utf8_lossy(&up.body);
        text.contains("tools/list") && !text.contains("tools/call")
    })
}
/// The stateless revision's own marker, and the capabilities it declares.
const STATELESS: &str = "2026-07-28";

/// One request to the endpoint.
struct Req<'r> {
    method: &'r str,
    path: &'r str,
    query: &'r str,
    headers: &'r [(&'r str, &'r str)],
    body: &'r [u8],
}

/// A stateless request (`params._meta` carries the revision and `capabilities`).
fn stateless(method: &str, id: u64, mut params: Value, capabilities: Value) -> Vec<u8> {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": STATELESS,
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    });
    json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .expect("a document")
}

/// The head fields of a stateless POST.
const STATELESS_HEADERS: &[(&str, &str)] = &[
    ("content-type", "application/json"),
    ("mcp-protocol-version", STATELESS),
];

/// One session in flight on one node.
struct Flight {
    port: Arc<dyn PlanePort>,
    session: Option<PlaneSession>,
    told: Told,
}

impl Flight {
    fn open(core: &mut Core, port: &Arc<dyn PlanePort>, req: &Req<'_>) -> Flight {
        let mut flight = Self::begin(port, req);
        flight.settle_core(core);
        flight
    }

    fn begin(port: &Arc<dyn PlanePort>, req: &Req<'_>) -> Flight {
        Self::begin_with_flags(port, req, 0)
    }

    fn begin_with_flags(port: &Arc<dyn PlanePort>, req: &Req<'_>, flags: u32) -> Flight {
        let mut who = Reply::new();
        who.put_text(generic::ID_SUBJECT, SUBJECT)
            .expect("the identity fits");
        let heads: Vec<Pair<'_>> = req
            .headers
            .iter()
            .map(|(name, value)| Pair {
                name: Str::new(name),
                value: Bytes::new(value.as_bytes()),
            })
            .collect();
        let input = PlaneIn {
            route: ROUTE_MCP,
            flags,
            auth: p::CALLER_HOLDER,
            method: req.method,
            path: req.path,
            query: req.query,
            headers: &heads,
            identity: who.as_bytes(),
            request_id: 1,
            carrier: 0,
            work: "",
            ticket_record: &[],
        };
        let mut told = Told::default();
        let opened = port.request(&input, req.body, &mut |out| told.take(out));
        let session = match opened {
            Ok(session) => session,
            Err(error) => panic!(
                "vendor_spec: request refused with no session: {}",
                why(&error)
            ),
        };
        Flight {
            port: Arc::clone(port),
            session: Some(session),
            told,
        }
    }

    fn settle_core(&mut self, core: &mut Core) {
        let session = self.session.as_mut().expect("the session is open");
        core.settle(&*self.port, session, SUBJECT, &mut self.told);
    }

    fn answer_core(&mut self, core: &mut Core) {
        let session = self.session.as_mut().expect("the session is open");
        let next = core.answer(&*self.port, session, SUBJECT, &mut self.told);
        self.told.absorb(next);
    }

    /// One stateless POST to the endpoint.
    fn post(core: &mut Core, port: &Arc<dyn PlanePort>, body: &[u8]) -> Flight {
        Flight::open(
            core,
            port,
            &Req {
                method: "POST",
                path: "/mcp",
                query: "",
                headers: STATELESS_HEADERS,
                body,
            },
        )
    }

    fn session(&mut self) -> &mut PlaneSession {
        self.session.as_mut().expect("the session is open")
    }

    /// Core's walk reached the member the plane named: `upstream` (HTTP) or `channel` (stdio).
    fn reach(&mut self, core: &mut Core, channel: bool) {
        let told = self.member_request(core, channel);
        if !channel && is_look(&told) {
            // VERIFY-ON-CALL (docs/mcp.md): the attempt lists the member's tools before the call. The member
            // answers its live list (this core serves every tool), the look's own request is set aside, and what
            // follows it (the call, on its own exchange) is the attempt, read as the attempt's exchange 0.
            let member = self.told.member.as_deref().expect("FORWARD named a member");
            let listed = live_catalogue::listed(&config(), member, &told.ups[0].body);
            let mut head = Reply::new();
            encode_upstream_head(&mut head, 200, &[], None, None).expect("a head fits");
            let mut call = Told::default();
            for (flags, bytes) in [
                (p::P_HEAD, head.as_bytes()),
                (p::P_BODY, listed.as_slice()),
                (p::P_END, &[][..]),
            ] {
                let next = self.answered(core, p::FROM_UPSTREAM, 0, flags, bytes);
                call.absorb(next);
            }
            for up in &mut call.ups {
                if up.exchange == LOOK_CALL {
                    up.exchange = 0;
                }
            }
            self.told.absorb(call);
            return;
        }
        self.told.absorb(told);
    }

    fn member_request(&mut self, core: &mut Core, channel: bool) -> Told {
        let member = self.told.member.clone().expect("FORWARD named a member");
        let target = TargetIn {
            attempt: 0,
            flags: 0,
            protocol: "",
            member: "",
            base_path: "",
            upstream: &member,
            provider: "",
            params: &[],
            admission: &[],
        };
        let port = Arc::clone(&self.port);
        let mut told = Told::default();
        let reached = if channel {
            port.channel(self.session(), &target, &mut |out| told.take(out))
        } else {
            port.upstream(self.session(), &target, &mut |out| told.take(out))
        };
        reached.unwrap_or_else(|error| panic!("vendor_spec: reach: {}", why(&error)));
        core.settle(&*port, self.session(), SUBJECT, &mut told);
        told
    }

    /// One piece core hands the session (`from`, on `exchange`).
    fn piece(&mut self, core: &mut Core, from: u32, exchange: u32, flags: u32, bytes: &[u8]) {
        let told = self.answered(core, from, exchange, flags, bytes);
        self.told.absorb(told);
    }

    /// What the plane told core in answer to one piece ([`Self::piece`]).
    fn answered(
        &mut self,
        core: &mut Core,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
    ) -> Told {
        let mut told = self.unsettled(from, exchange, flags, bytes);
        let port = Arc::clone(&self.port);
        core.settle(&*port, self.session(), SUBJECT, &mut told);
        told
    }

    /// Capture one callback's output before the test host answers its intents.
    fn unsettled(&mut self, from: u32, exchange: u32, flags: u32, bytes: &[u8]) -> Told {
        let port = Arc::clone(&self.port);
        let mut told = Told::default();
        port.piece(self.session(), from, exchange, flags, bytes, &mut |out| {
            told.take(out)
        })
        .unwrap_or_else(|error| panic!("vendor_spec: piece: {}", why(&error)));
        told
    }

    /// The head of the member's answer on `exchange`.
    fn head(&mut self, core: &mut Core, exchange: u32, status: u16, content_type: Option<&str>) {
        let fields: Vec<Pair<'_>> = content_type
            .map(|value| Pair {
                name: Str::new("content-type"),
                value: Bytes::new(value.as_bytes()),
            })
            .into_iter()
            .collect();
        let mut head = Reply::new();
        encode_upstream_head(&mut head, status, &fields, None, None).expect("a head fits");
        self.piece(core, p::FROM_UPSTREAM, exchange, p::P_HEAD, head.as_bytes());
    }

    /// Bytes of the member's answer on `exchange`.
    fn body(&mut self, core: &mut Core, exchange: u32, bytes: &[u8]) {
        self.piece(core, p::FROM_UPSTREAM, exchange, p::P_BODY, bytes);
    }

    /// The end of the member's answer on `exchange`.
    fn finished(&mut self, core: &mut Core, exchange: u32) {
        self.piece(core, p::FROM_UPSTREAM, exchange, p::P_END, &[]);
    }

    /// Core attached the CHANNEL the plane asked for: a fresh child (generation 1) at `slot`, to be greeted.
    fn attach(&mut self, core: &mut Core, slot: u64) {
        let exchange = self.told.channel.expect("the plane asked for a channel");
        let mut attach = Reply::new();
        encode_chan_attach(&mut attach, 1, slot, true, &[]).expect("an attachment fits");
        self.piece(
            core,
            p::FROM_CORE,
            exchange,
            p::P_CHANNEL,
            attach.as_bytes(),
        );
    }

    /// One line the child wrote on the attached channel.
    fn child(&mut self, core: &mut Core, message: &[u8]) {
        let exchange = self.told.channel.expect("a channel is attached");
        self.piece(
            core,
            p::FROM_UPSTREAM,
            exchange,
            p::P_TEXT | p::P_FIN,
            message,
        );
    }

    /// The session's WAKE_AT time passed.
    fn timer(&mut self, core: &mut Core) {
        self.piece(core, p::FROM_CORE, 0, p::P_TIMER, &[]);
    }

    /// The request is over.
    fn end(mut self, core: &mut Core) -> Told {
        let session = self.session.take().expect("the session is open");
        let mut last = Told::default();
        self.port
            .end(session, &mut |out| last.take(out))
            .unwrap_or_else(|error| panic!("vendor_spec: end: {}", why(&error)));
        core.apply_writes(SUBJECT, &mut last);
        self.told.absorb(last);
        self.told
    }
}

/// The events of an event-stream body, in order: each one's `event:` name and its joined `data:` lines.
fn events(body: &[u8]) -> Vec<(Option<String>, String)> {
    let text = core::str::from_utf8(body).expect("an event stream is UTF-8");
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let complete = text
        .rsplit_once("\n\n")
        .map_or("", |(complete, _)| complete);
    complete
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let mut name = None;
            let mut data = Vec::new();
            for line in block.lines() {
                if let Some(value) = line.strip_prefix("event:") {
                    name = Some(value.trim_start().to_owned());
                } else if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value));
                }
            }
            (name, data.join("\n"))
        })
        .collect()
}

#[test]
fn events_require_a_blank_line_and_accept_the_stream_line_endings() {
    let body = b"data: one\r\n\r\ndata: two\r\rdata: pending\n";
    assert_eq!(
        events(body),
        [(None, "one".to_owned()), (None, "two".to_owned())]
    );
}

fn parsed(bytes: &[u8]) -> Value {
    json::parse(bytes)
        .unwrap_or_else(|_| panic!("not one JSON document: {}", String::from_utf8_lossy(bytes)))
}

// ---- the pinned documents and the checker ----

/// Every pinned document is the one published: its SHA-256 is the one taken when it was fetched.
#[test]
fn vendor_spec_the_pinned_documents_are_the_published_ones() {
    assert_eq!(MCP_COMMIT.len(), 40);
    assert_eq!(APPS_COMMIT.len(), 40);
    for doc in [
        &SCHEMA_2024_11_05,
        &SCHEMA_2025_06_18,
        &SCHEMA_2025_11_25,
        &SCHEMA_2026_07_28,
        &TRANSPORTS_2024_11_05,
        &LIFECYCLE_2025_11_25,
        &TRANSPORTS_2025_11_25,
        &APPS_2026_01_26,
        &MCP_LICENSE,
    ] {
        assert_eq!(
            sha256_hex(doc.bytes),
            doc.sha256,
            "{} is not the document pinned",
            doc.source
        );
    }
    for (wire, _) in REVISIONS {
        let doc = schema(wire);
        assert!(
            doc.get(defs_key(&doc))
                .is_some_and(|d| d.as_object().is_some()),
            "the {wire} schema keeps its definitions"
        );
    }
}

/// The checker refuses what a pinned schema refuses, and admits what it admits.
#[test]
fn vendor_spec_the_checker_refuses_what_the_schema_refuses() {
    let result = json!({"protocolVersion": "2024-11-05", "capabilities": {},
        "serverInfo": {"name": "s", "version": "1"}});
    assert_eq!(check("2024-11-05", "InitializeResult", &result), Ok(()));
    let nameless = json!({"protocolVersion": "2024-11-05", "capabilities": {}});
    assert!(check("2024-11-05", "InitializeResult", &nameless).is_err());
    let versionless = json!({"protocolVersion": "2024-11-05", "capabilities": {},
        "serverInfo": {"name": "s"}});
    assert!(check("2024-11-05", "InitializeResult", &versionless).is_err());
    assert!(check(
        "2024-11-05",
        "JSONRPCMessage",
        &json!({"jsonrpc": "1.0", "id": 1, "result": {}})
    )
    .is_err());
    assert!(check(
        "2024-11-05",
        "JSONRPCMessage",
        &json!({"jsonrpc": "2.0", "id": 1, "error": {"code": "x", "message": "m"}})
    )
    .is_err());
    let read = json!({"contents": [{"uri": ORIGINAL, "mimeType": APP_MIME, "text": "<p></p>"}],
        "cacheScope": "private", "resultType": "complete", "ttlMs": 0});
    assert_eq!(check(STATELESS, "ReadResourceResult", &read), Ok(()));
    let untyped = json!({"contents": [{"uri": ORIGINAL, "mimeType": APP_MIME, "text": "<p></p>"}],
        "cacheScope": "private", "ttlMs": 0});
    assert!(check(STATELESS, "ReadResourceResult", &untyped).is_err());
    let textless = json!({"contents": [{"uri": ORIGINAL, "mimeType": APP_MIME}],
        "cacheScope": "private", "resultType": "complete", "ttlMs": 0});
    assert!(check(STATELESS, "ReadResourceResult", &textless).is_err());
    assert!(!defines(STATELESS, "InitializeRequest"));
    assert_eq!(latest_defining("InitializeRequest"), "2025-11-25");
}

// ---- M4: the 2024-11-05 HTTP+SSE server transport ----

/// The `2024-11-05` client's GET: no session, no version header, an event stream accepted.
fn open_legacy_stream(core: &mut Core, node: &Arc<dyn PlanePort>, origin: Option<&str>) -> Flight {
    let mut headers = vec![("accept", "text/event-stream")];
    if let Some(origin) = origin {
        headers.push(("origin", origin));
    }
    Flight::open(
        core,
        node,
        &Req {
            method: "GET",
            path: "/mcp",
            query: "",
            headers: &headers,
            body: &[],
        },
    )
}

/// A paid route can screen the preparatory reads only while there are no held opaque writes.
fn assert_held_get_reads(told: &Told) {
    assert!(told.status.is_none() && told.body.is_empty() && !told.detached);
    assert!(told.commits.is_empty() && told.stores.is_empty() && told.deletes.is_empty());
}

/// Advance a notification only to the point at which the plane asks for its retention transaction.
fn staged_update(core: &mut Core, stream: &mut Flight, notice: &[u8]) -> Told {
    stream.piece(core, p::FROM_CORE, 0, p::P_SIGNAL | p::P_TEXT, notice);
    let mut refresh = stream.unsettled(p::FROM_CORE, 0, p::P_TIMER, &[]);
    let port = Arc::clone(&stream.port);
    let write = core.answer(&*port, stream.session(), SUBJECT, &mut refresh);
    assert!(write.body.is_empty() && write.commits.len() == 1);
    write
}

/// After event one, fill a writer's window and refuse its next atomic rotation.
fn failed_retention_keeps_the_live_stream_open(
    core: &mut Core,
    stream: &mut Flight,
    notice: &[u8],
    session: &str,
) {
    for _ in 2..=64 {
        stream.piece(core, p::FROM_CORE, 0, p::P_SIGNAL | p::P_TEXT, notice);
        stream.timer(core);
    }
    let pending = staged_update(core, stream, notice);
    let [(check, ops)] = pending.commits.as_slice() else {
        panic!("one retention commit")
    };
    let [Op::Put {
        key, ttl_s, flags, ..
    }, Op::Del {
        key: old,
        flags: old_flags,
    }] = ops.as_slice()
    else {
        panic!("atomic append and prune")
    };
    assert_eq!(
        (*ttl_s, *flags, *old_flags),
        (300, commit::REC_CALLER, commit::REC_CALLER)
    );
    let key_text = std::str::from_utf8(key).unwrap();
    let (prefix, seq) = key_text.rsplit_once('/').unwrap();
    assert_eq!(seq, format!("{:020}", 65));
    assert!(prefix.starts_with(&format!("sev/{session}/")));
    let prefix = format!("{prefix}/");
    assert_eq!(old.as_slice(), format!("{prefix}{:020}", 1).as_bytes());
    let mut reply = Reply::new();
    encode_committed(&mut reply, &[(*check, 0, 0, 1)]).unwrap();
    let first = stream.answered(core, p::FROM_CORE, 0, p::P_COMMITTED, reply.as_bytes());
    assert!(first.body.starts_with(b"event: message\ndata: "));
    assert_eq!(events(&first.body).len(), 1);
    assert!(!first.finished);

    stream.piece(core, p::FROM_CORE, 0, p::P_SIGNAL | p::P_TEXT, notice);
    let after = stream.answered(core, p::FROM_CORE, 0, p::P_TIMER, &[]);
    assert_eq!(
        after.body, first.body,
        "subsequent live frames also omit the ID"
    );
    assert!(!after.finished);
    let remaining = core
        .records
        .keys()
        .filter(|(owner, k)| owner == SUBJECT && k.starts_with(prefix.as_bytes()))
        .count();
    assert_eq!(remaining, 64);
    assert!(core
        .records
        .contains_key(&(SUBJECT.to_owned(), old.clone())));
    stream.told.body.clear();
}

/// Drive a real GET through its serialized replay lookup and separately delivered access answers.
#[test]
fn a_modern_get_replays_authorized_sources_and_rotates_its_writer() {
    const ID: &str = "abcdef0123456789abcdef0123456789";
    const OLD: &str = "123456789abcdef0123456789abcdef0";
    const URI: &str = "file:///readme";
    let mut core = Core::new();
    let mut config = parsed(&core.config);
    config["servers"]["kid"]["resources_allow"] =
        json!({"file:///readme":{"name":"readme","text":"hi"}});
    core.config = json::to_vec(&config).unwrap();
    let grant = (SUBJECT.to_owned(), format!("mcp_tool:kid_{URI}"));
    core.grants.insert(grant.clone());
    let session_key = (SUBJECT.to_owned(), format!("ses/{ID}").into_bytes());
    core.records.insert(
        session_key.clone(),
        json::to_vec(&json!({"v":"2025-11-25","subs":[URI]})).unwrap(),
    );
    let prefix = format!("sev/{ID}/{OLD}/");
    for (n, value) in [
        (2, &b"bare SSE"[..]),
        (3, b"\x01kid\nfile:///readme"),
        (4, b"\x01other\nfile:///readme"),
        (5, b"\x01kid\nfile:///other"),
        (6, b"\x01kid\nfile:///readme"),
    ] {
        core.records.insert(
            (SUBJECT.to_owned(), format!("{prefix}{n:020}").into_bytes()),
            value.to_vec(),
        );
    }
    let node = core.node();
    let cursor = format!("{OLD}-1");
    let req = Req {
        method: "GET",
        path: "/mcp",
        query: "",
        headers: &[
            ("accept", "text/event-stream"),
            ("mcp-session-id", ID),
            ("last-event-id", &cursor),
        ],
        body: &[],
    };
    let mut initial = Flight::begin(
        &node,
        &Req {
            headers: &[("accept", "text/event-stream"), ("mcp-session-id", ID)],
            ..req
        },
    );
    assert_held_get_reads(&initial.told);
    initial.answer_core(&mut core);
    assert_held_get_reads(&initial.told);
    assert!(!initial.told.lookups.is_empty() && !initial.told.entitles.is_empty());
    initial.answer_core(&mut core);
    assert_eq!(initial.told.status, Some(200));
    assert!(
        initial.told.detached
            && initial.told.lookups.is_empty()
            && initial.told.entitles.is_empty()
    );
    assert_idle_renewal(&initial.told, &session_key.1, &core.records[&session_key]);
    initial.settle_core(&mut core);
    initial.end(&mut core);

    let open = |core: &mut Core, grants_last: bool| {
        let mut stream = Flight::begin(&node, &req);
        assert_held_get_reads(&stream.told);
        stream.answer_core(core);
        assert_held_get_reads(&stream.told);
        assert_eq!(
            stream.told.lookups,
            [(p::LK_CALLER | p::LK_PREFIX, prefix.as_bytes().to_vec())]
        );
        stream.answer_core(core);
        assert_held_get_reads(&stream.told);
        assert!(!stream.told.lookups.is_empty() && !stream.told.entitles.is_empty());
        // A newer encoding of the same row must be the renewal's exact compare value.
        core.records.get_mut(&session_key).unwrap().push(b' ');
        if grants_last {
            let grants = std::mem::take(&mut stream.told.entitles);
            stream.answer_core(core);
            assert_held_get_reads(&stream.told);
            stream.told.entitles = grants;
        } else {
            let lookup = std::mem::take(&mut stream.told.lookups);
            stream.answer_core(core);
            assert_held_get_reads(&stream.told);
            stream.told.lookups = lookup;
        }
        stream.answer_core(core);
        assert_eq!(stream.told.status, Some(200));
        assert!(
            stream.told.detached
                && stream.told.lookups.is_empty()
                && stream.told.entitles.is_empty()
        );
        assert_idle_renewal(&stream.told, &session_key.1, &core.records[&session_key]);
        // The response has opened even if the renewal loses a race with another session request.
        let mut newer = core.records[&session_key].clone();
        newer.push(b'\n');
        core.records.insert(session_key.clone(), newer.clone());
        stream.settle_core(core);
        assert_eq!(core.records[&session_key], newer);
        assert_eq!(stream.told.status, Some(200));
        stream
    };
    let mut cancelled = Flight::begin(&node, &req);
    cancelled.answer_core(&mut core);
    let gone = cancelled.unsettled(p::FROM_CORE, 0, p::P_CLIENT_GONE, &[]);
    assert!(gone.finished && gone.body.is_empty());
    cancelled.settle_core(&mut core);
    assert!(!cancelled.told.detached && cancelled.told.body.is_empty());
    cancelled.end(&mut core);

    let mut first = open(&mut core, true);
    let mut second = open(&mut core, false);
    assert_eq!(first.told.status, Some(200));
    assert_eq!(first.told.detach_keys, [b"kid\nfile:///readme".to_vec()]);
    assert_eq!(first.told.body, second.told.body);
    let replay = std::str::from_utf8(&first.told.body).unwrap();
    let ids: Vec<_> = replay
        .lines()
        .filter_map(|s| s.strip_prefix("id: "))
        .collect();
    assert_eq!(ids, [format!("{OLD}-3"), format!("{OLD}-6")]);
    for (_, frame) in events(&first.told.body) {
        assert_eq!(parsed(frame.as_bytes())["params"]["uri"], URI);
    }

    let notice = br#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///readme"}}"#;
    // Use the plane's demux result as the test host's routing key.
    let mut broadcast = Vec::new();
    node.demux("kid", notice, &mut |out| {
        if let PlaneOut::Demux { flags, tail, .. } = out {
            assert_eq!(flags, p::DX_BROADCAST);
            broadcast.extend_from_slice(tail);
        }
    })
    .expect("demux");
    let mut fresh = BTreeSet::new();
    for stream in [&mut first, &mut second] {
        assert_eq!(
            stream.told.detach_keys.as_slice(),
            std::slice::from_ref(&broadcast)
        );
        stream.told.body.clear();
        let mut pending = staged_update(&mut core, stream, notice);
        // A wake and another notification can arrive before the commit. Neither starts a second write.
        let wake = stream.unsettled(p::FROM_CORE, 0, p::P_TIMER, &[]);
        assert!(wake.lookups.is_empty() && wake.commits.is_empty() && wake.body.is_empty());
        let heard = stream.unsettled(p::FROM_CORE, 0, p::P_SIGNAL | p::P_TEXT, notice);
        assert!(heard.body.is_empty() && heard.commits.is_empty());
        let mut applied = core.answer(&*node, stream.session(), SUBJECT, &mut pending);
        assert!(
            applied.body.is_empty() && !applied.lookups.is_empty() && !applied.entitles.is_empty()
        );
        let released = core.answer(&*node, stream.session(), SUBJECT, &mut applied);
        stream.told.absorb(released);
        let id = std::str::from_utf8(&stream.told.body)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .strip_prefix("id: ")
            .unwrap();
        let nonce = id.strip_suffix("-1").unwrap();
        assert_eq!(nonce.len(), 32);
        assert_ne!(nonce, OLD);
        assert!(fresh.insert(nonce.to_owned()));
        let key = (
            SUBJECT.to_owned(),
            format!("sev/{ID}/{nonce}/{:020}", 1).into_bytes(),
        );
        assert_eq!(&core.records[&key], b"\x01kid\nfile:///readme");
        stream.told.body.clear();
    }
    let mut closing = open(&mut core, true);
    closing.told.body.clear();
    let mut pending = staged_update(&mut core, &mut closing, notice);
    let gone = closing.unsettled(p::FROM_CORE, 0, p::P_CLIENT_GONE, &[]);
    assert!(gone.finished && gone.body.is_empty());
    let late = core.answer(&*node, closing.session(), SUBJECT, &mut pending);
    assert!(late.body.is_empty() && !late.wants_core());
    assert!(closing.end(&mut core).body.is_empty());

    failed_retention_keeps_the_live_stream_open(&mut core, &mut second, notice, ID);
    let mut pending = staged_update(&mut core, &mut first, notice);
    let mut applied = core.answer(&*node, first.session(), SUBJECT, &mut pending);
    core.grants.remove(&grant);
    let revoked = core.answer(&*node, first.session(), SUBJECT, &mut applied);
    assert!(
        revoked.body.is_empty(),
        "a committed update still requires current access"
    );
    let denied = open(&mut core, true);
    assert!(denied.told.body.is_empty());
    assert_eq!(denied.told.detach_keys, [ID.as_bytes().to_vec()]);
    denied.end(&mut core);

    let mut expired = Flight::begin(&node, &req);
    expired.answer_core(&mut core);
    expired.answer_core(&mut core);
    core.records.remove(&session_key);
    expired.settle_core(&mut core);
    assert_eq!(expired.told.status, Some(404));
    assert!(!expired.told.detached);
    expired.end(&mut core);
    first.timer(&mut core);
    assert!(first.told.finished && first.told.body.is_empty());
    first.end(&mut core);
    second.end(&mut core);
}

/// The stream opens with an `endpoint` event naming a same-origin address (a path on the endpoint's own
/// origin) for the client's messages.
#[test]
fn vendor_spec_m4_a_2024_11_05_stream_opens_with_an_endpoint_event_naming_a_same_origin_address() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "When a client connects, the server **MUST** send an `endpoint` event containing a URI for",
    );
    rests_on(
        &TRANSPORTS_2024_11_05,
        "the client to use for sending messages. All subsequent client messages **MUST** be sent",
    );
    let mut core = Core::new();
    let node = core.node();
    let stream = open_legacy_stream(&mut core, &node, None);
    assert_eq!(stream.told.status, Some(200));
    assert_eq!(
        stream.told.content_type().as_deref(),
        Some("text/event-stream")
    );
    assert!(stream.told.detached, "the stream stays open");
    let opened = events(&stream.told.body);
    let (name, address) = opened.first().expect("the stream wrote an event");
    assert_eq!(name.as_deref(), Some("endpoint"), "the first event");
    assert!(
        address.starts_with("/mcp?") && !address.starts_with("//"),
        "a path on the endpoint's own origin: {address}"
    );
    let (_, session) = address
        .split_once("sessionId=")
        .expect("the address names its session");
    assert_eq!(session.len(), 32, "{address}");
    stream.end(&mut core);
}

/// A browser origin the operator never listed is refused before any stream opens (the DNS-rebinding defence).
#[test]
fn vendor_spec_m4_a_foreign_origin_opens_no_stream() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "1. Servers **MUST** validate the `Origin` header on all incoming connections to prevent DNS rebinding attacks",
    );
    let mut core = Core::new();
    let node = core.node();
    let refused = open_legacy_stream(&mut core, &node, Some("https://rebinding.example"));
    assert_eq!(refused.told.status, Some(403));
    assert!(!refused.told.detached, "no stream is held");
    assert!(
        events(&refused.told.body)
            .iter()
            .all(|(name, _)| name.as_deref() != Some("endpoint")),
        "no address is handed out"
    );
    refused.end(&mut core);
}

/// A loopback `Origin` is never admitted implicitly, on any listener: with `allowed_origins` empty, a
/// `localhost` or `127.0.0.1` page (a tunnel or a rebound name reaches a public listener the same way) is
/// refused 403 and no stream opens. Operators list `http://localhost:PORT` to admit one.
#[test]
fn vendor_spec_m4_a_loopback_origin_not_listed_opens_no_stream() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "1. Servers **MUST** validate the `Origin` header on all incoming connections to prevent DNS rebinding attacks",
    );
    let mut core = Core::new();
    let node = core.node();
    for origin in [
        "http://localhost:6274",
        "http://127.0.0.1:6274",
        "http://[::1]:6274",
    ] {
        let refused = open_legacy_stream(&mut core, &node, Some(origin));
        assert_eq!(refused.told.status, Some(403), "{origin}");
        assert!(!refused.told.detached, "{origin}: no stream is held");
        refused.end(&mut core);
    }
}

/// Every message the plane writes on a `2024-11-05` stream after the address is a `message` event whose
/// data is a JSON-RPC message of that revision: the `initialize` answer, a `ping`'s, a `tools/list`'s, and an
/// unknown method's error, each an instance of the pinned schema's own definition.
#[test]
fn vendor_spec_m4_every_message_on_a_2024_11_05_stream_is_a_message_event_its_schema_admits() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "Server messages are sent as SSE `message` events, with the message content encoded as",
    );
    rests_on(&TRANSPORTS_2024_11_05, "JSON in the event data.");
    let mut core = Core::new();
    let mut cfg = parsed(&core.config);
    let tool = &mut cfg["servers"]["fs"]["tools_allow"]["read_file"];
    tool["input_schema"] = json!({"properties": {"path": true}});
    tool["output_schema"] = json!({"type": "object"});
    core.config = json::to_vec(&cfg).unwrap();
    let node = core.node();
    let mut stream = open_legacy_stream(&mut core, &node, None);
    let address = events(&stream.told.body)[0].1.clone();
    let query = address
        .split_once('?')
        .map(|(_, query)| query.to_owned())
        .expect("the address carries its session");
    let messages: [(Value, Option<&str>); 5] = [
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "vendor-spec", "version": "1"}}}),
            Some("InitializeResult"),
        ),
        (
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            None,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            Some("EmptyResult"),
        ),
        (
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            Some("ListToolsResult"),
        ),
        (
            json!({"jsonrpc": "2.0", "id": 4, "method": "no/such/method"}),
            Some("JSONRPCError"),
        ),
    ];
    let mut expected = Vec::new();
    for (message, answered_as) in &messages {
        // What this file sends is itself a 2024-11-05 message.
        if let Err(why) = check("2024-11-05", "JSONRPCMessage", message) {
            panic!("the case's own message: {why}");
        }
        let body = json::to_vec(message).expect("a document");
        let posted = Flight::open(
            &mut core,
            &node,
            &Req {
                method: "POST",
                path: "/mcp",
                query: &query,
                headers: &[("content-type", "application/json")],
                body: &body,
            },
        )
        .end(&mut core);
        assert_eq!(
            posted.status,
            Some(202),
            "a message POSTed to the address is accepted; its answer goes to the stream"
        );
        stream.timer(&mut core);
        if let Some(def) = answered_as {
            expected.push((message.get("id").cloned().unwrap_or_default(), *def));
        }
    }
    let written = events(&stream.told.body);
    assert_eq!(written[0].0.as_deref(), Some("endpoint"));
    let later = &written[1..];
    assert_eq!(
        later.len(),
        expected.len(),
        "one event per answer: {written:?}"
    );
    for ((name, data), (id, def)) in later.iter().zip(&expected) {
        assert_eq!(name.as_deref(), Some("message"), "{data}");
        let message = parsed(data.as_bytes());
        assert_eq!(message.get("id"), Some(id), "{data}");
        if *def == "JSONRPCError" {
            conforms("2024-11-05", def, &message, &[]);
            assert_eq!(message["error"]["code"], -32601, "{data}");
        } else {
            conforms("2024-11-05", def, &message, &["result"]);
        }
        if *def == "ListToolsResult" {
            let tool = message["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == "fs_read_file")
                .unwrap();
            assert_eq!(
                tool["inputSchema"],
                json!({"type":"object","properties":{"path":{}}})
            );
            assert!(tool.get("outputSchema").is_none());
        }
        if *def == "InitializeResult" {
            assert_eq!(message["result"]["protocolVersion"], "2024-11-05");
        }
    }
    stream.end(&mut core);
}

fn opened_session(answer: &Told) -> &str {
    answer
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| std::str::from_utf8(value).expect("valid session header"))
        .expect("initialize issued a session")
}

fn begin_session_post(
    node: &Arc<dyn PlanePort>,
    session: &str,
    message: &Value,
    flags: u32,
) -> Flight {
    let body = json::to_vec(message).expect("a request");
    Flight::begin_with_flags(
        node,
        &Req {
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &[
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", session),
                ("mcp-protocol-version", APPS_SESSION_REVISION),
            ],
            body: &body,
        },
        flags,
    )
}

#[test]
fn vendor_spec_modern_session_projects_a_marked_tool_once_before_lookup() {
    let mut core = Core::new();
    let node = core.node();
    let opened = initialize_with_caps(&mut core, &node, APPS_SESSION_REVISION, app_host());
    let session = opened_session(&opened);
    let key = (SUBJECT.to_owned(), format!("ses/{session}").into_bytes());
    let message = json!({"jsonrpc":"2.0","id":"tool","method":"tools/call",
        "params":{"name":"fs_read_file","arguments":{"path":"notes.txt"}}});
    for missing in [false, true] {
        if missing {
            core.records.remove(&key);
        }
        let mut flight = begin_session_post(&node, session, &message, p::RQ_PROJECT);
        assert_eq!(flight.told.lookups, [(p::LK_CALLER, key.1.clone())]);
        assert!(flight.told.commits.is_empty() && !flight.told.forward);
        assert!(flight.told.facts.contains(&(fact::PJ_TEXT_COMPLETE, 1)));
        let [conversation] = flight.told.conversations.as_slice() else {
            panic!("one tool conversation in the request callback");
        };
        let conversation = parsed(conversation);
        let arguments = conversation["messages"][0]["content"].as_str().unwrap();
        assert_eq!(parsed(arguments.as_bytes()), json!({"path":"notes.txt"}));
        flight.told.conversations.clear();
        flight.settle_core(&mut core);
        let told = flight.end(&mut core);
        assert!(told.conversations.is_empty());
        if missing {
            assert_eq!(told.status, Some(404));
            assert_eq!(told.json()["id"], "tool");
            assert!(!told.forward);
        } else {
            assert!(told.forward);
            assert_eq!(told.member.as_deref(), Some("fs"));
        }
    }
}

#[test]
fn vendor_spec_modern_session_state_noops_touch_exact_bytes_and_failed_edits_return_503() {
    let mut core = Core::new();
    let node = core.node();
    let opened = initialize_with_caps(&mut core, &node, APPS_SESSION_REVISION, app_host());
    let session = opened_session(&opened);
    let key = (SUBJECT.to_owned(), format!("ses/{session}").into_bytes());
    let row = br#" { "future" : 1, "v":"2025-11-25", "log":"info", "subs":["a"] } "#;
    core.records.insert(key.clone(), row.to_vec());
    for (method, params) in [
        ("resources/subscribe", json!({"uri":"a"})),
        ("resources/unsubscribe", json!({"uri":"b"})),
        ("logging/setLevel", json!({"level":"info"})),
    ] {
        let message = json!({"jsonrpc":"2.0","id":"noop","method":method,"params":params});
        let mut flight = begin_session_post(&node, session, &message, p::RQ_PROJECT);
        flight.answer_core(&mut core);
        assert_eq!(flight.told.status, Some(200));
        assert_eq!(
            flight.told.json(),
            json!({"jsonrpc":"2.0","id":"noop","result":{}})
        );
        assert_idle_renewal(&flight.told, &key.1, row);
        flight.settle_core(&mut core);
        flight.end(&mut core);
        assert_eq!(core.records[&key].as_slice(), row);
    }
    for exhausted in [false, true] {
        let message = json!({"jsonrpc":"2.0","id":"logging","method":"logging/setLevel","params":{"level":"debug"}});
        let mut flight = begin_session_post(&node, session, &message, 0);
        let attempts = if exhausted { 4 } else { 1 };
        for _ in 0..attempts {
            assert_eq!(flight.told.lookups, [(p::LK_CALLER, key.1.clone())]);
            flight.answer_core(&mut core);
            assert_eq!(flight.told.status, None);
            let [(1, _)] = flight.told.commits.as_slice() else {
                panic!("an awaited state edit");
            };
            let (outcome, status) = if exhausted {
                (commit::CONFLICT, 0)
            } else {
                (0, busbar_plugin_sdk::fail::refused::R_DENIED)
            };
            let mut reply = Reply::new();
            encode_committed(&mut reply, &[(1, outcome, 0, status)]).expect("storage receipt fits");
            flight.told.commits.clear();
            let next = flight.unsettled(p::FROM_CORE, 0, p::P_COMMITTED, reply.as_bytes());
            flight.told.absorb(next);
        }
        let told = flight.end(&mut core);
        assert_eq!(told.status, Some(503));
        assert_eq!(told.json()["id"], "logging");
        assert_eq!(told.json()["error"]["code"], -32603);
        assert!(!told.wants_core() && !told.forward);
        assert_eq!(core.records[&key].as_slice(), row);
    }
}

#[test]
fn vendor_spec_modern_session_edits_retry_and_stale_ping_cannot_restore_a_row() {
    let mut core = Core::new();
    let node = core.node();
    let opened = initialize_with_caps(&mut core, &node, APPS_SESSION_REVISION, app_host());
    let session = opened_session(&opened);
    let key = (SUBJECT.to_owned(), format!("ses/{session}").into_bytes());
    let post = |message: Value| begin_session_post(&node, session, &message, 0);
    let ping = || post(json!({"jsonrpc":"2.0","id":"ping","method":"ping"}));
    let subscribe = |id: &str, uri: &str| {
        post(json!({"jsonrpc":"2.0","id":id,
        "method":"resources/subscribe","params":{"uri":uri}}))
    };
    // An old row may have optional fields written in a different order or with unknown fields.
    let initial = br#"{ "v" : "2025-11-25", "future" : { "flag" : true } }"#;
    core.records.insert(key.clone(), initial.to_vec());
    let mut stale = ping();
    stale.answer_core(&mut core);
    assert_eq!(stale.told.status, Some(200));
    assert_eq!(stale.told.json()["id"], "ping");
    assert_idle_renewal(&stale.told, &key.1, initial);

    let mut first = subscribe("first", "file:///one");
    let mut second = subscribe("second", "file:///two");
    for request in [&mut first, &mut second] {
        request.answer_core(&mut core);
        assert_eq!(request.told.status, None);
        assert!(!request.told.forward && request.told.stores.is_empty());
        assert!(matches!(request.told.commits.as_slice(), [(1, ops)] if
            matches!(ops.as_slice(), [Op::Pred { key: at, expected, .. }, Op::Put { key: dest, .. }]
                if at == &key.1 && dest == &key.1 && expected.as_slice() == initial)));
    }
    first.settle_core(&mut core);
    second.answer_core(&mut core);
    assert_eq!(second.told.lookups, [(p::LK_CALLER, key.1.clone())]);
    assert_eq!(second.told.status, None);
    second.settle_core(&mut core);
    for (request, id) in [(first, "first"), (second, "second")] {
        assert_eq!(
            request.end(&mut core).json(),
            json!({"jsonrpc":"2.0","id":id,"result":{}})
        );
    }
    let edited = core.records[&key].clone();
    assert_eq!(parsed(&edited)["future"], json!({"flag":true}));
    assert!(parsed(&edited).get("legacy").is_none());
    assert!(parsed(&edited).get("apps_mime_types").is_none());
    assert_eq!(
        parsed(&edited)["subs"],
        json!(["file:///one", "file:///two"])
    );
    stale.settle_core(&mut core);
    stale.end(&mut core);
    assert_eq!(core.records[&key], edited);

    let mut old_ping = ping();
    old_ping.answer_core(&mut core);
    assert_idle_renewal(&old_ping.told, &key.1, &edited);
    core.records.remove(&key);
    old_ping.settle_core(&mut core);
    old_ping.end(&mut core);
    assert!(!core.records.contains_key(&key));
}

fn begin_legacy_post(
    node: &Arc<dyn PlanePort>,
    query: &str,
    message: &Value,
    flags: u32,
) -> Flight {
    let body = json::to_vec(message).expect("a document");
    Flight::begin_with_flags(
        node,
        &Req {
            method: "POST",
            path: "/mcp",
            query,
            headers: &[("content-type", "application/json")],
            body: &body,
        },
        flags,
    )
}

fn assert_idle_renewal(told: &Told, key: &[u8], row: &[u8]) -> u32 {
    let [(check, ops)] = told.commits.as_slice() else {
        panic!("one idle renewal");
    };
    assert_ne!(*check, 1, "the renewal has its own acknowledgement");
    let [Op::Pred {
        flags,
        key: at,
        expected,
    }, Op::Put {
        flags: put_flags,
        key: put_at,
        value,
        ttl_s,
    }] = ops.as_slice()
    else {
        panic!("one predicate followed by one put");
    };
    assert_eq!(*flags, commit::PRED_EQUALS | commit::REC_CALLER);
    assert_eq!(*put_flags, commit::REC_CALLER);
    assert_eq!(at.as_slice(), key);
    assert_eq!(put_at.as_slice(), key);
    assert_eq!(expected.as_slice(), row);
    assert_eq!(value.as_slice(), row);
    assert_eq!(*ttl_s, 1800);
    *check
}

#[test]
fn vendor_spec_m4_legacy_dispatch_renews_alongside_its_completed_route() {
    let mut core = Core::new();
    let node = core.node();
    let mut stream = open_legacy_stream(&mut core, &node, None);
    let address = events(&stream.told.body)[0].1.clone();
    let query = address.split_once('?').unwrap().1;
    let session_id = query.strip_prefix("sessionId=").unwrap();
    let key = (SUBJECT.to_owned(), format!("ses/{session_id}").into_bytes());
    let mut initialized = begin_legacy_post(
        &node,
        query,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":app_host(),
            "clientInfo":{"name":"vendor-spec","version":"1"}
        }}),
        0,
    );
    initialized.settle_core(&mut core);
    assert_eq!(initialized.end(&mut core).status, Some(202));
    stream.timer(&mut core);

    // Preserve the actual bytes of an older, noncanonical row.
    let mut row = b" ".to_vec();
    row.extend_from_slice(&core.records[&key]);
    row.push(b'\n');
    core.records.insert(key.clone(), row.clone());

    let mut list = begin_legacy_post(
        &node,
        query,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        0,
    );
    list.answer_core(&mut core);
    assert!(list.told.commits.is_empty() && list.told.wants_core());
    list.answer_core(&mut core);
    assert_eq!(list.told.status, Some(202));
    let touch_check = assert_idle_renewal(&list.told, &key.1, &row);
    list.settle_core(&mut core);
    assert_eq!(list.end(&mut core).status, Some(202));
    assert_eq!(core.records[&key], row);
    stream.timer(&mut core);
    let replies = events(&stream.told.body);
    assert_eq!(replies.len(), 3, "the address and two mailbox results");
    let listing = parsed(replies[2].1.as_bytes());
    assert_eq!(listing["id"], json!(2));
    let published = listing["result"]["tools"]
        .as_array()
        .expect("the tool list")
        .iter()
        .find(|tool| tool["name"] == "app_view")
        .and_then(|tool| tool["_meta"]["ui"]["resourceUri"].as_str())
        .expect("the published resource");

    for flags in [0, p::RQ_PROJECT] {
        let tool = json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"fs_read_file","arguments":{"path":"notes.txt"}}});
        let resource = json!({"jsonrpc":"2.0","id":4,"method":"resources/read",
            "params":{"uri":published}});
        for (message, member) in [(&tool, "fs"), (&resource, "app")] {
            let mut posted = begin_legacy_post(&node, query, message, flags);
            assert!(!posted.told.forward && posted.told.commits.is_empty());
            assert_eq!(
                posted.told.lookups.as_slice(),
                &[(p::LK_CALLER, key.1.clone())]
            );
            let conversations = std::mem::take(&mut posted.told.conversations);
            if flags == p::RQ_PROJECT && member == "fs" {
                let [conversation] = conversations.as_slice() else {
                    panic!("one conversation in request");
                };
                let conversation = parsed(conversation);
                assert_eq!(conversation["messages"][0]["role"], "user");
                let text = conversation["messages"][0]["content"]
                    .as_str()
                    .expect("arguments as JSON text");
                assert_eq!(parsed(text.as_bytes()), json!({"path":"notes.txt"}));
                assert!(!posted
                    .told
                    .facts
                    .iter()
                    .any(|(key, _)| *key == 0x12 || *key == 0x14));
                assert!(posted.told.facts.contains(&(fact::PJ_TEXT_COMPLETE, 1)));
            } else {
                assert!(conversations.is_empty());
            }

            for _ in 0..4 {
                if posted.told.forward {
                    break;
                }
                assert!(
                    posted.told.wants_core(),
                    "still waiting to dispatch {member}"
                );
                assert!(posted.told.commits.is_empty(), "no touch while gathering");
                posted.answer_core(&mut core);
            }
            assert!(posted.told.forward);
            assert_eq!(posted.told.member.as_deref(), Some(member));
            assert!(
                posted.told.conversations.is_empty(),
                "no conversation in piece"
            );
            assert_eq!(posted.told.status, None);
            assert_eq!(assert_idle_renewal(&posted.told, &key.1, &row), touch_check);
            // A failed optional renewal produces no follow-up work or replacement response.
            posted.told.commits.clear();
            let mut ack = Reply::new();
            encode_committed(&mut ack, &[(touch_check, commit::CONFLICT, 0, 0)])
                .expect("a renewal ack");
            let next = posted.unsettled(p::FROM_CORE, 0, p::P_COMMITTED, ack.as_bytes());
            assert!(!next.wants_core() && !next.forward && next.status.is_none());
            assert!(next.stores.is_empty());
            posted.end(&mut core);
        }
    }

    // A legacy read's reply travels through a durable mailbox. Even with the read authorized,
    // only the URL-free diagnostic may be queued for this stream.
    let mut read = begin_legacy_post(
        &node,
        query,
        &json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":published}}),
        0,
    );
    read.settle_core(&mut core);
    read.reach(&mut core, false);
    let refused = connection_refusal(Some(CONNECT_URL));
    read.piece(
        &mut core,
        p::FROM_UPSTREAM,
        0,
        p::P_ERROR,
        refused.as_bytes(),
    );
    assert_eq!(read.end(&mut core).status, Some(202));
    assert!(core
        .records
        .values()
        .all(|v| !String::from_utf8_lossy(v).contains(CONNECT_URL)));
    stream.timer(&mut core);
    let messages = events(&stream.told.body);
    let reply = parsed(messages.last().unwrap().1.as_bytes());
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["error"]["code"], -32000);
    assert!(reply["error"]["message"]
        .as_str()
        .unwrap()
        .contains("connection"));
    assert!(reply["error"].get("data").is_none());
    assert!(!String::from_utf8_lossy(&stream.told.body).contains(CONNECT_URL));

    // An optional renewal can arrive with a lookup or while an ordinary state write is pending.
    for (id, level, reverse) in [(5, "debug", false), (6, "info", true)] {
        let mut posted = begin_legacy_post(
            &node,
            query,
            &json!({"jsonrpc":"2.0","id":id,"method":"logging/setLevel","params":{"level":level}}),
            0,
        );
        let touch = (touch_check, commit::CONFLICT, 0, 0);
        let mut reply = Reply::new();
        let current = core.records[&key].as_slice();
        encode_lookup_hits(&mut reply, &[(0, key.1.as_slice(), current)]).expect("one lookup hit");
        encode_committed(&mut reply, &[touch]).expect("one renewal ack");
        let pending = posted.unsettled(
            p::FROM_CORE,
            0,
            p::P_LOOKUP | p::P_COMMITTED,
            reply.as_bytes(),
        );
        assert_eq!(pending.status, None);
        let [(check, ops)] = pending.commits.as_slice() else {
            panic!("the state change is waiting on an ordinary commit");
        };
        assert_ne!(*check, touch_check);
        let mut reply = Reply::new();
        encode_committed(&mut reply, &[touch]).expect("one renewal ack");
        let next = posted.unsettled(p::FROM_CORE, 0, p::P_COMMITTED, reply.as_bytes());
        assert!(next.status.is_none() && !next.wants_core());

        let done = (*check, core.commit(SUBJECT, ops), 0, 0);
        assert_eq!(done.1, commit::APPLIED);
        let mut outcomes = [done, touch];
        if reverse {
            outcomes.reverse();
        }
        let mut reply = Reply::new();
        encode_committed(&mut reply, &outcomes).expect("both acknowledgements");
        let mut next = posted.unsettled(p::FROM_CORE, 0, p::P_COMMITTED, reply.as_bytes());
        assert_eq!(next.status, Some(202));
        assert!(!next.wants_core());
        core.apply_writes(SUBJECT, &mut next);
        assert_eq!(parsed(&core.records[&key])["log"], json!(level));
        posted.end(&mut core);
    }
    stream.end(&mut core);
}

#[test]
fn vendor_spec_m4_legacy_initialization_and_idle_renewal_keep_the_accepted_mime_set() {
    let mut core = Core::new();
    let node = core.node();
    let mut stream = open_legacy_stream(&mut core, &node, None);
    let address = events(&stream.told.body)[0].1.clone();
    let query = address.split_once('?').unwrap().1;
    let session_id = query.strip_prefix("sessionId=").unwrap();
    let record_key = (SUBJECT.to_owned(), format!("ses/{session_id}").into_bytes());
    let begin = |message: Value| begin_legacy_post(&node, query, &message, 0);
    let initialize = |id, capabilities| {
        json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":capabilities,
            "clientInfo":{"name":"vendor-spec","version":"1"}
        }})
    };
    let mut accepted = begin(initialize(1, app_host()));
    let mut repeated = begin(initialize(2, json!({})));
    let mut renewal = begin(json!({"jsonrpc":"2.0","id":3,"method":"ping"}));

    // Each request loads the same row. Hold their commits until all three have read it.
    for flight in [&mut accepted, &mut repeated] {
        flight.answer_core(&mut core);
        flight.answer_core(&mut core);
        assert_eq!(flight.told.commits.len(), 1);
        assert_eq!(flight.told.status, None);
    }
    renewal.answer_core(&mut core);
    assert_eq!(renewal.told.commits.len(), 1);
    assert_eq!(renewal.told.status, None);

    accepted.settle_core(&mut core);
    assert_eq!(accepted.end(&mut core).status, Some(202));
    stream.timer(&mut core);
    for flight in [&mut repeated, &mut renewal] {
        flight.answer_core(&mut core);
        assert_eq!(
            flight.told.lookups.len(),
            1,
            "reread the current session row"
        );
        assert_eq!(flight.told.status, None);
    }
    for mut flight in [repeated, renewal] {
        flight.settle_core(&mut core);
        assert_eq!(flight.end(&mut core).status, Some(202));
        stream.timer(&mut core);
    }
    let record = parsed(core.records.get(&record_key).expect("session record"));
    assert_eq!(record["apps_mime_types"], json!([APP_MIME]));
    assert_eq!(record["caps"], app_host());
    let replies = events(&stream.told.body);
    for (id, reply) in (1..=3).zip(&replies[1..]) {
        let reply = parsed(reply.1.as_bytes());
        assert_eq!(reply["id"], json!(id));
        if id < 3 {
            assert_eq!(
                reply["result"]["capabilities"]["extensions"],
                app_host()["extensions"]
            );
        }
    }
    assert_eq!(replies.len(), 4);
    stream.end(&mut core);
}

/// Open an endpoint session with the requested revision and capabilities.
fn initialize_with_caps(
    core: &mut Core,
    node: &Arc<dyn PlanePort>,
    requested: &str,
    capabilities: Value,
) -> Told {
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": requested, "capabilities": capabilities,
        "clientInfo": {"name": "vendor-spec", "version": "1"}}});
    let body = json::to_vec(&message).expect("a document");
    let answered = Flight::open(
        core,
        node,
        &Req {
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &[
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
            ],
            body: &body,
        },
    )
    .end(core);
    assert_eq!(answered.status, Some(200), "initialize {requested}");
    answered
}

#[test]
fn an_invalid_opening_version_refuses_an_idless_notice_without_a_response_envelope() {
    let mut core = Core::new();
    let node = core.node();
    let reply = Flight::open(
        &mut core,
        &node,
        &Req {
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &[
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "unknown"),
            ],
            body: br#"{"jsonrpc":"2.0","method":"initialize","params":{}}"#,
        },
    )
    .end(&mut core);
    assert_eq!(reply.status, Some(400));
    assert!(reply.body.is_empty());
    assert!(!reply
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id")));
}

/// An endpoint `initialize` naming a Streamable HTTP revision is answered with that revision;
/// the 2024 transport is covered on its announced message address above. A request naming a revision it does not (`2025-03-26`) is answered with the latest it does, and each answer is an instance of
/// the answered revision's `InitializeResult`.
#[test]
fn vendor_spec_m4_initialize_is_answered_with_a_revision_the_plane_supports() {
    rests_on(
        &LIFECYCLE_2025_11_25,
        "If the server supports the requested protocol version, it **MUST** respond with the same",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "version. Otherwise, the server **MUST** respond with another protocol version it",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "supports. This **SHOULD** be the _latest_ version supported by the server.",
    );
    let mut core = Core::new();
    let node = core.node();
    for requested in ["2025-06-18", "2025-11-25"] {
        let answer = initialize_with_caps(&mut core, &node, requested, json!({})).json();
        assert_eq!(answer["result"]["protocolVersion"], requested, "{answer}");
        conforms(requested, "InitializeResult", &answer, &["result"]);
        if requested == "2025-06-18" {
            assert!(answer["result"]["capabilities"]["completions"].is_object());
        }
    }
    let latest = latest_defining("InitializeResult");
    let answer = initialize_with_caps(&mut core, &node, "2025-03-26", json!({})).json();
    assert_eq!(answer["result"]["protocolVersion"], latest, "{answer}");
    conforms(latest, "InitializeResult", &answer, &["result"]);
}

#[test]
fn vendor_spec_m4_an_endpoint_session_rejects_invalid_methodless_posts() {
    let mut core = Core::new();
    let node = core.node();
    let initialized = initialize_with_caps(&mut core, &node, APPS_SESSION_REVISION, json!({}));
    let session = initialized
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| std::str::from_utf8(value).expect("a session id"))
        .expect("initialize opens an HTTP session");
    let post = |core: &mut Core, body| app_post(core, &node, session, 0, body).end(core);
    for message in [
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":9,"result":{}}),
        parsed(br#"{"jsonrpc":"2.0","id":9e0,"result":{}}"#),
        parsed(br#"{"jsonrpc":"2.0","id":3,"error":{"code":-32601.0,"message":"Unavailable"}}"#),
        json!({"jsonrpc":"2.0","error":{"code":-32700,"message":"Invalid JSON"}}),
    ] {
        let answer = post(&mut core, message);
        assert_eq!(answer.status, Some(202));
        assert!(answer.body.is_empty());
    }
    for (message, id) in [
        (json!([]), None),
        (
            json!({"jsonrpc":"2.0","id":"lost-method","params":{}}),
            Some(json!("lost-method")),
        ),
    ] {
        let answer = post(&mut core, message);
        assert_eq!(answer.status, Some(400));
        let error = answer.json();
        assert_eq!(error["error"]["code"], json!(-32600));
        assert_eq!(error.get("id"), id.as_ref());
        conforms(APPS_SESSION_REVISION, "JSONRPCErrorResponse", &error, &[]);
    }
}

// ---- M8: the stdio child link ----

/// A child's link carries newline-delimited JSON-RPC: one message per line, none with an embedded newline.
fn one_line(message: &[u8]) -> Value {
    assert!(
        !message.contains(&b'\n') && !message.contains(&b'\r'),
        "a message embeds a newline: {}",
        String::from_utf8_lossy(message)
    );
    parsed(message)
}

/// The child link opens with `initialize` alone, naming a revision the plane supports that defines it (the
/// latest), and only after the child's answer writes `notifications/initialized`, then the verification list and approved call; every
/// message is one line and an instance of the agreed revision's schema.
#[test]
fn vendor_spec_m8_the_stdio_child_link_initializes_first_one_message_per_line() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "- Messages are delimited by newlines, and **MUST NOT** contain embedded newlines.",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "The initialization phase **MUST** be the first interaction between client and server.",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "In the `initialize` request, the client **MUST** send a protocol version it supports.",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "This **SHOULD** be the _latest_ version supported by the client.",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "After successful initialization, the client **MUST** send an `initialized` notification",
    );
    let mut core = Core::new();
    let node = core.node();
    let body = stateless(
        "tools/call",
        1,
        json!({"name": "kid_work", "arguments": {}}),
        json!({}),
    );
    let mut flight = Flight::post(&mut core, &node, &body);
    assert_eq!(flight.told.member.as_deref(), Some("kid"));
    flight.reach(&mut core, true);
    flight.attach(&mut core, 3);
    assert_eq!(
        flight.told.sent.len(),
        1,
        "initialize goes alone, before anything else"
    );
    let greeting = one_line(&flight.told.sent[0].bytes);
    assert_eq!(greeting["method"], "initialize", "{greeting}");
    let asked = greeting["params"]["protocolVersion"]
        .as_str()
        .map(str::to_owned)
        .expect("initialize names a revision");
    assert!(
        REVISIONS.iter().any(|(wire, _)| *wire == asked) && defines(&asked, "InitializeRequest"),
        "initialize names {asked}, a revision whose pinned schema has no initialize"
    );
    assert_eq!(
        asked,
        latest_defining("InitializeRequest"),
        "the latest revision the plane opens with initialize"
    );
    conforms(&asked, "InitializeRequest", &greeting, &[]);
    let answer = json!({"jsonrpc": "2.0", "id": greeting["id"].clone(), "result": {
        "protocolVersion": asked.as_str(), "capabilities": {"tools": {}},
        "serverInfo": {"name": "child", "version": "1"}}});
    conforms(&asked, "InitializeResult", &answer, &["result"]);
    flight.child(&mut core, &json::to_vec(&answer).expect("a document"));
    assert_eq!(flight.told.sent.len(), 3);
    let ping = one_line(&flight.told.sent[2].bytes);
    conforms(&asked, "PingRequest", &ping, &[]);
    let pong = json!({"jsonrpc":"2.0","id":ping["id"].clone(),"result":{}});
    flight.child(&mut core, &json::to_vec(&pong).unwrap());
    flight.timer(&mut core);
    assert_eq!(
        flight.told.sent.len(),
        4,
        "initialization is followed by the catalogue request"
    );
    let initialized = one_line(&flight.told.sent[1].bytes);
    conforms(&asked, "InitializedNotification", &initialized, &[]);
    let listing = one_line(&flight.told.sent[3].bytes);
    conforms(&asked, "ListToolsRequest", &listing, &[]);
    let listed = json!({"jsonrpc": "2.0", "id": listing["id"].clone(), "result": {
        "tools": [{"name": "work", "inputSchema": {"type": "object"}}]
    }});
    conforms(&asked, "ListToolsResult", &listed, &["result"]);
    flight.child(&mut core, &json::to_vec(&listed).expect("a catalogue"));
    assert_eq!(flight.told.sent.len(), 5);
    let exchange = flight.told.channel.expect("attached exchange");
    for (index, frame) in flight.told.sent.iter().enumerate() {
        let flags = if index == 1 {
            p::MSG_TEXT
        } else {
            p::MSG_TEXT | p::MSG_ASK
        };
        assert_eq!(
            (frame.exchange, frame.stream, frame.flags),
            (exchange, 0, flags),
            "child frame {index} must use the attached exchange and correct request flags"
        );
    }
    let call = one_line(&flight.told.sent[4].bytes);
    conforms(&asked, "CallToolRequest", &call, &[]);
    assert_eq!(call["params"]["name"], "work", "{call}");
    let reply = json!({"jsonrpc": "2.0", "id": call["id"].clone(),
        "result": {"content": [{"type": "text", "text": "worked"}]}});
    flight.child(&mut core, &json::to_vec(&reply).expect("a document"));
    assert_eq!(flight.told.status, Some(200));
    assert_eq!(flight.told.json()["result"]["content"][0]["text"], "worked");
    flight.end(&mut core);
}

// ---- M7: the client link to an upstream 2024-11-05 server ----

/// The call to `fs` refused by the member on the stateless revision and on `initialize` (405 both), so the
/// plane holds the member's `2024-11-05` event stream: a GET core keeps open as the session's channel on the
/// link's exchange (SSE framing, a key minted for this call), attached. Returns the flight and that exchange.
fn linked_call(
    core: &mut Core,
    node: &Arc<dyn PlanePort>,
    verify_over_link: bool,
) -> (Flight, u32) {
    let mut flight = refused_twice(core, node, verify_over_link);
    let link = flight
        .told
        .channel
        .expect("a refused initialize holds the event stream");
    assert_eq!(flight.told.channel_framing, p::CH_FRAME_SSE);
    assert!(
        flight
            .told
            .channel_key
            .as_deref()
            .is_some_and(|key| key.starts_with("busbar-2024-11-05:")),
        "a key of the link's own: {:?}",
        flight.told.channel_key
    );
    flight.attach(core, 1);
    (flight, link)
}

/// The call to `fs` (or, `verify_over_link`, the look before it) refused by the member on the stateless
/// revision and on `initialize` (405 both): the point at which the ladder turns to the `2024-11-05` link.
fn refused_twice(core: &mut Core, node: &Arc<dyn PlanePort>, verify_over_link: bool) -> Flight {
    let body = stateless(
        "tools/call",
        7,
        json!({"name": "fs_read_file", "arguments": {}}),
        json!({}),
    );
    let mut flight = Flight::post(core, node, &body);
    assert_eq!(flight.told.member.as_deref(), Some("fs"));
    let exchange = if verify_over_link {
        let first = flight.member_request(core, false);
        assert!(is_look(&first), "first use verifies the member catalogue");
        let exchange = first.ups[0].exchange;
        flight.told.absorb(first);
        exchange
    } else {
        flight.reach(core, false);
        0
    };
    flight.head(core, exchange, 405, None);
    flight.finished(core, exchange);
    let initialize = flight.told.ups.last().expect("the ladder's initialize");
    assert_eq!(initialize.method, "POST");
    let exchange = initialize.exchange;
    let before = flight.told.ups.len();
    flight.head(core, exchange, 405, None);
    flight.finished(core, exchange);
    assert_eq!(
        flight.told.ups.len(),
        before,
        "a refused initialize opens the event stream as a channel, not as an exchange"
    );
    flight
}

/// [`config`] with `fs` bound to the token exchange (`exchanges_token`, a per-caller binding): every request to
/// it states the scope its credential is asked for (`UP_SCOPE`).
fn scoped_config() -> Vec<u8> {
    let mut doc: Value = json::parse(&config()).expect("the configuration is JSON");
    doc["servers"]["fs"]["exchanges_token"] = json!(true);
    json::to_vec(&doc).expect("the configuration is written")
}

/// The published reason word of a call refused because its member speaks only `2024-11-05` and its credential is
/// asked for a per-caller scope (`data.reason`, the call log's reason; docs/mcp.md, Known limits).
const LEGACY_TRANSPORT_UNSCOPABLE: &str = "legacy_transport_unscopable";

/// The stated reason a scoped call or look on a `2024-11-05`-only member is refused with.
const UNSCOPABLE_WHY: &str =
    "this member's 2024-11-05 transport cannot carry a per-caller credential scope";

/// A call (or the look before it) whose credential is asked for a per-caller scope never has the member's
/// `2024-11-05` event stream held for it: core's held CHANNEL head carries no `UP_SCOPE`, so the GET would reach
/// the member under a credential the call was not asked under. Every exchange that went out carried the scope;
/// no channel is asked for and no GET goes out as an exchange either (zero requests to the stream endpoint);
/// the caller is refused under the published reason word, naming why. A look fails its sighting with that
/// reason: the call is refused as unverified, nothing of it sent. The refusal names the operator's server name
/// and nothing of the caller's scope; the audit row is the refused call's own (its tool, rejected). (Without a
/// scope the GET and the POSTs ride the one shared credential:
/// [`vendor_spec_m7_an_unscoped_call_still_holds_the_2024_11_05_stream`].)
#[test]
fn vendor_spec_m7_a_scoped_call_never_holds_an_unscoped_2024_11_05_stream() {
    for verify_over_link in [false, true] {
        let mut core = Core::new();
        core.config = scoped_config();
        let node = core.node();
        let mut flight = refused_twice(&mut core, &node, verify_over_link);
        assert!(
            !flight.told.ups.is_empty()
                && flight.told.ups.iter().all(|up| up
                    .scope
                    .as_deref()
                    .is_some_and(|scope| scope.split(' ').any(|s| s == "fs_read_file"))),
            "verify_over_link={verify_over_link}: every exchange carries the call's scope: {:?}",
            flight
                .told
                .ups
                .iter()
                .map(|up| (up.exchange, up.scope.clone()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            flight.told.channel, None,
            "verify_over_link={verify_over_link}: no unscoped GET is held"
        );
        assert!(
            !flight
                .told
                .ups
                .iter()
                .any(|up| up.method.eq_ignore_ascii_case("GET")),
            "verify_over_link={verify_over_link}: zero requests to the member's stream endpoint: {:?}",
            flight
                .told
                .ups
                .iter()
                .map(|up| (up.exchange, up.method.clone(), up.path.clone()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            flight.told.status,
            Some(502),
            "verify_over_link={verify_over_link}: {}",
            String::from_utf8_lossy(&flight.told.body)
        );
        let answer = flight.told.json();
        assert_eq!(
            answer["error"]["data"]["reason"], LEGACY_TRANSPORT_UNSCOPABLE,
            "verify_over_link={verify_over_link}: the refusal carries the published reason word: {answer}"
        );
        let message = answer["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.starts_with("MCP server `fs`") && message.contains(UNSCOPABLE_WHY),
            "verify_over_link={verify_over_link}: the refusal names the server and why: {message}"
        );
        if verify_over_link {
            assert!(
                message.contains("could not be verified before the call"),
                "the look fails its sighting with the stated reason: {message}"
            );
        }
        for scope in flight.told.ups.iter().filter_map(|up| up.scope.as_deref()) {
            assert!(
                !String::from_utf8_lossy(&flight.told.body).contains(scope),
                "verify_over_link={verify_over_link}: nothing of the caller's scope reaches the refusal: {scope}"
            );
        }
        let rows: Vec<&(u32, String, String)> = flight
            .told
            .audits
            .iter()
            .filter(|(_, action, _)| action.starts_with("mcp_tool."))
            .collect();
        // The admission's row (written beside the FORWARD, before the member's transport is known),
        // then the refusal's one row: the refused call's own, its tool, rejected.
        assert_eq!(
            rows,
            [
                &(
                    p::AUDIT_APPLIED,
                    String::from("mcp_tool.call"),
                    String::from("mcp_tool:fs_read_file")
                ),
                &(
                    p::AUDIT_REJECTED,
                    String::from("mcp_tool.call"),
                    String::from("mcp_tool:fs_read_file")
                )
            ],
            "verify_over_link={verify_over_link}: the one refusal row is the refused call's own"
        );
        flight.end(&mut core);
    }
}

/// The same refused `initialize` without a per-caller scope still holds the member's event stream: the GET is the
/// session's CHANNEL (SSE, a key of the link's own), never an exchange, and nothing states a scope.
#[test]
fn vendor_spec_m7_an_unscoped_call_still_holds_the_2024_11_05_stream() {
    for verify_over_link in [false, true] {
        let mut core = Core::new();
        let node = core.node();
        let (flight, link) = linked_call(&mut core, &node, verify_over_link);
        assert_eq!(flight.told.channel, Some(link));
        assert!(
            !flight
                .told
                .ups
                .iter()
                .any(|up| up.method.eq_ignore_ascii_case("GET") || up.scope.is_some()),
            "verify_over_link={verify_over_link}: the GET is the held channel, and nothing is scoped"
        );
        assert_eq!(
            flight.told.status, None,
            "verify_over_link={verify_over_link}: not refused"
        );
        flight.end(&mut core);
    }
}

/// One event core's SSE framing hands the plane: a `message` event's data alone, any other as
/// `event: <name>\ndata: <data>`.
fn framed(name: &str, data: &str) -> Vec<u8> {
    if name == "message" {
        data.as_bytes().to_vec()
    } else {
        format!("event: {name}\ndata: {data}").into_bytes()
    }
}

/// An upstream `2024-11-05` server is reached as its stream says: every message to the address its first
/// event, `endpoint`, names (a path on the member's own origin); `initialize` first, naming `2024-11-05`;
/// `notifications/initialized` only after its answer arrived as a `message` event; then the call; and the
/// call's answer read from the stream. Each message is an instance of the `2024-11-05` schema. All three go out
/// as ordinary exchanges, one at a time, while the GET stays held: the channel is never cut, and the session ends
/// (letting it go) only with the call's answer.
#[test]
fn vendor_spec_m7_an_upstream_2024_11_05_server_is_reached_at_the_address_its_stream_names() {
    rests_on(
        &TRANSPORTS_2025_11_25,
        "       and return an `endpoint` event as the first event.",
    );
    rests_on(
        &TRANSPORTS_2024_11_05,
        "the client to use for sending messages. All subsequent client messages **MUST** be sent",
    );
    rests_on(
        &LIFECYCLE_2025_11_25,
        "After successful initialization, the client **MUST** send an `initialized` notification",
    );
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, _link) = linked_call(&mut core, &node, true);
    let before = flight.told.ups.len();
    flight.child(&mut core, &framed("endpoint", "/messages?sessionId=up-1"));
    assert_eq!(flight.told.ups.len(), before + 1, "initialize, alone");
    let (exchange, path, initialize) = {
        let up = &flight.told.ups[before];
        assert_eq!(up.method, "POST");
        (up.exchange, up.path.clone(), parsed(&up.body))
    };
    assert_eq!(
        path, "/messages?sessionId=up-1",
        "the address the stream named"
    );
    assert_eq!(initialize["method"], "initialize", "{initialize}");
    assert_eq!(initialize["params"]["protocolVersion"], "2024-11-05");
    conforms("2024-11-05", "InitializeRequest", &initialize, &[]);
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    assert_eq!(
        flight.told.ups.len(),
        before + 1,
        "nothing more is sent before initialize is answered"
    );
    let answer = json!({"jsonrpc": "2.0", "id": initialize["id"].clone(), "result": {
        "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
        "serverInfo": {"name": "old", "version": "1"}}});
    conforms("2024-11-05", "InitializeResult", &answer, &["result"]);
    let event = String::from_utf8(json::to_vec(&answer).expect("a document")).expect("UTF-8");
    flight.child(&mut core, &framed("message", &event));
    assert_eq!(flight.told.ups.len(), before + 2, "the notification");
    let (exchange, path, initialized) = {
        let up = &flight.told.ups[before + 1];
        assert_eq!(up.method, "POST");
        (up.exchange, up.path.clone(), parsed(&up.body))
    };
    assert_eq!(path, "/messages?sessionId=up-1");
    conforms("2024-11-05", "InitializedNotification", &initialized, &[]);
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    assert_eq!(
        flight.told.ups.len(),
        before + 3,
        "then the verification listing"
    );
    let up = &flight.told.ups[before + 2];
    assert_eq!(up.method, "POST");
    assert_eq!(up.path, "/messages?sessionId=up-1");
    let listing = parsed(&up.body);
    conforms("2024-11-05", "ListToolsRequest", &listing, &[]);
    assert_eq!(listing["method"], "tools/list");
    let result = live_catalogue::listed(&config(), "fs", &up.body);
    let reply = parsed(&result);
    assert_eq!(reply["id"], listing["id"]);
    let tools = reply["result"]["tools"].as_array().expect("listed tools");
    assert!(tools.iter().any(|tool| tool["name"] == "read_file"));
    let exchange = up.exchange;
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    flight.child(
        &mut core,
        &framed("message", &String::from_utf8(result).expect("UTF-8")),
    );
    let (exchange, path, call) = {
        let up = flight.told.ups.last().expect("the verified call");
        assert_eq!(up.method, "POST");
        (up.exchange, up.path.clone(), parsed(&up.body))
    };
    assert_eq!(path, "/messages?sessionId=up-1");
    conforms("2024-11-05", "CallToolRequest", &call, &[]);
    assert_eq!(call["params"]["name"], "read_file", "{call}");
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    assert!(
        !flight.told.cut && !flight.told.finished && flight.told.status.is_none(),
        "initialize, initialized and the call all went out while the GET stayed held"
    );
    let reply = json!({"jsonrpc": "2.0", "id": call["id"].clone(),
        "result": {"content": [{"type": "text", "text": "read"}]}});
    conforms("2024-11-05", "CallToolResult", &reply, &["result"]);
    let event = String::from_utf8(json::to_vec(&reply).expect("a document")).expect("UTF-8");
    flight.child(&mut core, &framed("message", &event));
    assert!(!flight.told.cut, "a held channel is no exchange to cut");
    assert!(
        flight.told.finished,
        "the session ends with the call's answer, and core lets the channel go"
    );
    assert_eq!(flight.told.status, Some(200));
    assert_eq!(flight.told.json()["result"]["content"][0]["text"], "read");
    flight.end(&mut core);
}

/// The address a `2024-11-05` stream's `endpoint` event names as a path (`/messages?sessionId=...`) is a path on
/// the ENDPOINT'S ORIGIN, not under the member's configured url (a member at `https://h/mcp` takes its messages at
/// `https://h/messages?...`, not `https://h/mcp/messages?...`, which such a server answers 405). Every message of
/// the link is stated origin-relative (`UP_ORIGIN_PATH`, plane revision 2; 2A-sec DESIGN-RULING XD-MCP-4), so core
/// sends it to the member's own origin and nowhere else; the exchanges before the link, addressed to the member's
/// url itself, are not.
#[test]
fn vendor_spec_m7_every_message_to_the_address_the_stream_names_is_origin_relative() {
    rests_on(
        &TRANSPORTS_2024_11_05,
        "the client to use for sending messages. All subsequent client messages **MUST** be sent",
    );
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, _link) = linked_call(&mut core, &node, true);
    let before = flight.told.ups.len();
    assert!(
        flight.told.ups.iter().all(|up| !up.origin),
        "the exchanges to the member's own url are not origin-relative"
    );
    flight.child(&mut core, &framed("endpoint", "/messages?sessionId=up-1"));
    let (exchange, initialize) = {
        let up = &flight.told.ups[before];
        assert_eq!(up.path, "/messages?sessionId=up-1");
        assert!(up.origin, "initialize goes to the endpoint's origin");
        (up.exchange, parsed(&up.body))
    };
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    let answer = json!({"jsonrpc": "2.0", "id": initialize["id"].clone(), "result": {
        "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
        "serverInfo": {"name": "old", "version": "1"}}});
    let event = String::from_utf8(json::to_vec(&answer).expect("a document")).expect("UTF-8");
    flight.child(&mut core, &framed("message", &event));
    let exchange = {
        let up = &flight.told.ups[before + 1];
        assert!(
            up.origin,
            "notifications/initialized goes to the endpoint's origin"
        );
        up.exchange
    };
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    let (exchange, result) = {
        let up = &flight.told.ups[before + 2];
        assert_eq!(parsed(&up.body)["method"], "tools/list");
        assert!(up.origin, "the listing goes to the endpoint's origin");
        (
            up.exchange,
            live_catalogue::listed(&config(), "fs", &up.body),
        )
    };
    flight.head(&mut core, exchange, 202, None);
    flight.finished(&mut core, exchange);
    flight.child(
        &mut core,
        &framed("message", &String::from_utf8(result).expect("UTF-8")),
    );
    let up = flight.told.ups.last().expect("the verified call");
    assert_eq!(parsed(&up.body)["method"], "tools/call");
    assert_eq!(up.path, "/messages?sessionId=up-1");
    assert!(up.origin, "the call goes to the endpoint's origin");
}

/// An `endpoint` event naming another origin is never followed: no message is posted, the caller is answered
/// with the stateless refusal and the session ends, letting the channel go.
#[test]
fn vendor_spec_m7_an_endpoint_on_another_origin_is_never_posted_to() {
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, _link) = linked_call(&mut core, &node, false);
    let before = flight.told.ups.len();
    flight.child(
        &mut core,
        &framed(
            "endpoint",
            "https://elsewhere.example/messages?sessionId=up-1",
        ),
    );
    assert_eq!(
        flight.told.ups.len(),
        before,
        "busbar's credential never follows an address on another origin"
    );
    assert!(
        flight.told.finished,
        "the session ends and the channel goes"
    );
    assert!(flight.told.status.is_some(), "the caller is answered");
    flight.end(&mut core);
}

/// The held stream failing before the call is answered (core's `P_ERROR` on the channel's exchange) leaves the
/// stateless answer standing: the caller is answered and the session ends.
#[test]
fn vendor_spec_m7_a_channel_that_fails_answers_the_caller() {
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, link) = linked_call(&mut core, &node, false);
    flight.piece(&mut core, p::FROM_CORE, link, p::P_ERROR, &[]);
    assert!(flight.told.status.is_some(), "the caller is answered");
    assert!(flight.told.finished);
    flight.end(&mut core);
}

// ---- M9: MCP Apps UI resources ----

const APPS_SESSION_REVISION: &str = "2025-11-25";

/// The capabilities of a caller whose host renders MCP Apps.
fn app_host() -> Value {
    json!({"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [APP_MIME]}}})
}

/// List the member's published URI in a negotiated Apps session.
fn publish_app(core: &mut Core, node: &Arc<dyn PlanePort>, flags: u32) -> (String, String) {
    let initialized = initialize_with_caps(core, node, APPS_SESSION_REVISION, app_host());
    assert_eq!(
        initialized.json()["result"]["capabilities"]["extensions"],
        app_host()["extensions"]
    );
    let session = initialized
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| std::str::from_utf8(value).expect("a session id"))
        .expect("initialize opens an HTTP session");
    let notice = app_post(
        core,
        node,
        session,
        flags,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .end(core);
    assert_eq!(notice.status, Some(202));
    let listed = app_post(
        core,
        node,
        session,
        flags,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .end(core);
    assert_eq!(listed.status, Some(200));
    let listing = listed.json();
    conforms(
        APPS_SESSION_REVISION,
        "ListToolsResult",
        &listing,
        &["result"],
    );
    let tools = listing["result"]["tools"].as_array().expect("a tool list");
    let view = tools
        .iter()
        .find(|tool| tool["name"] == "app_view")
        .unwrap_or_else(|| panic!("app_view is listed: {listing}"));
    let published = view["_meta"]["ui"]["resourceUri"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("app_view names its UI resource: {view}"));
    assert!(published.starts_with("ui://"), "{published}");
    (session.to_owned(), published)
}

fn app_post(
    core: &mut Core,
    node: &Arc<dyn PlanePort>,
    session: &str,
    flags: u32,
    message: Value,
) -> Flight {
    let body = json::to_vec(&message).expect("a document");
    let mut flight = Flight::begin_with_flags(
        node,
        &Req {
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &[
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", session),
                ("mcp-protocol-version", APPS_SESSION_REVISION),
            ],
            body: &body,
        },
        flags,
    );
    flight.settle_core(core);
    flight
}

fn open_app_read(
    core: &mut Core,
    node: &Arc<dyn PlanePort>,
    session: &str,
    published: &str,
    id: u64,
    flags: u32,
) -> Flight {
    let flight = app_post(
        core,
        node,
        session,
        flags,
        json!({
            "jsonrpc":"2.0","id":id,"method":"resources/read","params":{"uri":published}
        }),
    );
    assert_eq!(flight.told.member.as_deref(), Some("app"));
    flight
}

fn app_read(core: &mut Core, node: &Arc<dyn PlanePort>) -> (Flight, String) {
    let (session, published) = publish_app(core, node, 0);
    let mut flight = open_app_read(core, node, &session, &published, 2, 0);
    flight.reach(core, false);
    (flight, published)
}

/// The member's whole answer to the relayed read, its `contents[0]` being `content`.
fn answer_read(core: &mut Core, flight: &mut Flight, content: &Value) {
    send_read_content(core, flight, content);
    flight.finished(core, 0);
}

fn send_read_content(core: &mut Core, flight: &mut Flight, content: &Value) {
    let up = flight.told.ups.last().expect("the read went to the member");
    let request = parsed(&up.body);
    conforms(STATELESS, "ReadResourceRequest", &request, &[]);
    assert_eq!(request["params"]["uri"], ORIGINAL, "{request}");
    let answer = json!({"jsonrpc": "2.0", "id": request["id"].clone(),
        "result": {"contents": [content.clone()], "cacheScope": "private", "resultType": "complete", "ttlMs": 0}});
    flight.head(core, 0, 200, Some("application/json"));
    flight.body(core, 0, &json::to_vec(&answer).expect("a document"));
}

const RELEASE_HTML: &str = "<p>Release decisions</p>";

fn apps_release_round(core: &mut Core, node: &Arc<dyn PlanePort>) -> (Flight, Told) {
    let (mut flight, _) = app_read(core, node);
    assert!(flight.told.forward);
    assert_eq!(flight.told.ups.len(), 1);
    send_read_content(
        core,
        &mut flight,
        &json!({
            "uri": ORIGINAL, "mimeType": APP_MIME, "text": RELEASE_HTML,
            "_meta": {"ui": {"csp": {"connectDomains": ["https://api.example.com"]}, "prefersBorder": true}}
        }),
    );
    let pending = flight.unsettled(p::FROM_UPSTREAM, 0, p::P_END, &[]);
    assert!(pending.status.is_none() && pending.body.is_empty());
    assert!(!pending.forward && pending.ups.is_empty());
    assert_eq!(
        pending
            .entitles
            .iter()
            .map(|(_, grant)| grant.as_str())
            .collect::<Vec<_>>(),
        ["mcp_server:app", "mcp_tool:app_view"]
    );
    assert!(
        matches!(pending.trusts.as_slice(), [(_, party, Some(item))] if party == "app" && item == "view")
    );
    (flight, pending)
}

fn apps_verdict(check: u32, verdict: u32) -> Reply {
    let mut trust = Reply::new();
    encode_trust_answers(
        &mut trust,
        &[TrustAnswer {
            check,
            verdict,
            catalog: None,
            items: &[],
            named: "",
        }],
    )
    .expect("trust fits");
    trust
}

fn apps_release_answers(
    pending: &Told,
    denied_grant: Option<&str>,
    verdict: u32,
) -> (Reply, Reply) {
    let mut grants = Reply::new();
    let answers: Vec<_> = pending
        .entitles
        .iter()
        .map(|(id, grant)| (*id, denied_grant != Some(grant.as_str())))
        .collect();
    encode_entitle_answers(&mut grants, &answers).expect("grants fit");
    (grants, apps_verdict(pending.trusts[0].0, verdict))
}

fn upstream_ui_result(id: &Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":{"contents":[{
        "uri": ORIGINAL, "mimeType": APP_MIME, "text": RELEASE_HTML,
        "_meta": {"ui": {"csp": {"connectDomains": ["https://api.example.com"]}, "prefersBorder": true}}
    }]}})
}

fn initialized_app_member(core: &mut Core, flight: &mut Flight, request: &Value, upstream: &str) {
    let reply = json!({"jsonrpc":"2.0","id":request["id"],"result":{
        "protocolVersion": APPS_SESSION_REVISION, "capabilities": {"tools":{}, "resources":{}},
        "serverInfo":{"name":"app","version":"1"}
    }});
    conforms(
        APPS_SESSION_REVISION,
        "InitializeResult",
        &reply,
        &["result"],
    );
    let mut head = Reply::new();
    encode_upstream_head(
        &mut head,
        200,
        &[Pair {
            name: Str::new("mcp-session-id"),
            value: Bytes::new(upstream.as_bytes()),
        }],
        None,
        None,
    )
    .unwrap();
    flight.piece(core, p::FROM_UPSTREAM, 1, p::P_HEAD, head.as_bytes());
    flight.body(core, 1, &json::to_vec(&reply).unwrap());
    flight.finished(core, 1);
    assert_eq!(
        parsed(&flight.told.ups[2].body)["method"],
        "notifications/initialized"
    );
    flight.head(core, 2, 202, None);
    flight.finished(core, 2);
}

fn ordinary_app_member_session(core: &mut Core, node: &Arc<dyn PlanePort>, session: &str) {
    let mut call = app_post(
        core,
        node,
        session,
        0,
        json!({
            "jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"app_view","arguments":{}}
        }),
    );
    let first = call.member_request(core, false);
    assert!(is_look(&first));
    call.told.absorb(first);
    call.head(core, 0, 405, None);
    call.finished(core, 0);
    let init = parsed(&call.told.ups[1].body);
    assert_eq!(init["params"]["capabilities"], json!({}));
    initialized_app_member(core, &mut call, &init, "ordinary-app");
    let req = &call.told.ups.last().expect("negotiated listing").body;
    let listing = live_catalogue::listed(&config(), "app", req);
    call.head(core, 3, 200, Some("application/json"));
    call.body(core, 3, &listing);
    call.finished(core, 3);
    let up = call.told.ups.last().expect("verified tool call");
    let request = parsed(&up.body);
    assert_eq!(request["method"], "tools/call");
    let reply = json!({"jsonrpc":"2.0","id":request["id"],"result":{"content":[]}});
    let exchange = up.exchange;
    call.head(core, exchange, 200, Some("application/json"));
    call.body(core, exchange, &json::to_vec(&reply).unwrap());
    call.finished(core, exchange);
    call.end(core);
    assert_eq!(
        core.records
            .get(&(SUBJECT.to_owned(), b"ups/app".to_vec()))
            .map(Vec::as_slice),
        Some(&b"2025-11-25 ordinary-app"[..])
    );
}

#[test]
fn apps_reads_negotiate_then_reuse_the_session_and_recheck_access() {
    let mut core = Core::new();
    let node = core.node();
    let (session, published) = publish_app(&mut core, &node, 0);
    ordinary_app_member_session(&mut core, &node, &session);
    let mut flight = open_app_read(&mut core, &node, &session, &published, 2, 0);
    flight.reach(&mut core, false);
    assert!(!flight
        .told
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id")));
    flight.head(&mut core, 0, 405, None);
    flight.finished(&mut core, 0);
    let init = &flight.told.ups[1];
    assert_eq!(init.exchange, 1);
    let request = parsed(&init.body);
    assert_eq!(request["method"], "initialize");
    assert_eq!(request["params"]["capabilities"], app_host());
    initialized_app_member(&mut core, &mut flight, &request, "up-app");
    let read = parsed(&flight.told.ups[3].body);
    assert_eq!(read["method"], "resources/read");
    assert_eq!(read["params"], json!({"uri": ORIGINAL}));
    let first_id = read["id"].clone();
    assert!(first_id.as_str().is_some());
    let reply = upstream_ui_result(&read["id"]);
    flight.head(&mut core, 3, 200, Some("application/json"));
    flight.body(&mut core, 3, &json::to_vec(&reply).unwrap());
    flight.finished(&mut core, 3);
    let delivered = flight.end(&mut core).json();
    assert_eq!(
        delivered["result"]["contents"][0]["uri"],
        published.as_str()
    );
    assert_eq!(delivered["result"]["contents"][0]["text"], RELEASE_HTML);

    assert_eq!(delivered["id"], 2);
    // These two readers saw the old row. Another request replaces it before either answers.
    let mut slow = open_app_read(&mut core, &node, &session, &published, 3, 0);
    slow.reach(&mut core, false);
    let mut stale = open_app_read(&mut core, &node, &session, &published, 4, 0);
    stale.reach(&mut core, false);
    let cache_key = core
        .records
        .keys()
        .find(|(owner, key)| owner == SUBJECT && key.starts_with(b"app-ups/v1/"))
        .expect("the capability-bound row was published")
        .clone();
    let newer = b"2025-11-25 newer-up-app".to_vec();
    core.records.insert(cache_key.clone(), newer.clone());
    let read = parsed(&slow.told.ups[0].body);
    assert_ne!(read["id"], first_id);
    assert_ne!(read["id"], parsed(&stale.told.ups[0].body)["id"]);
    slow.head(&mut core, 0, 200, Some("application/json"));
    slow.body(
        &mut core,
        0,
        &json::to_vec(&upstream_ui_result(&read["id"])).unwrap(),
    );
    slow.finished(&mut core, 0);
    assert_eq!(slow.end(&mut core).json()["id"], 3);
    assert_eq!(core.records.get(&cache_key), Some(&newer));
    stale.head(&mut core, 0, 404, None);
    stale.finished(&mut core, 0);
    assert_eq!(parsed(&stale.told.ups[1].body)["method"], "initialize");
    assert_eq!(core.records.get(&cache_key), Some(&newer));
    stale.head(&mut core, 1, 405, None);
    stale.finished(&mut core, 1);
    assert!(stale.end(&mut core).json().get("error").is_some());

    let mut recover = open_app_read(&mut core, &node, &session, &published, 5, 0);
    recover.reach(&mut core, false);
    recover.head(&mut core, 0, 404, None);
    recover.finished(&mut core, 0);
    assert!(!core.records.contains_key(&cache_key));
    let init = parsed(&recover.told.ups[1].body);
    assert_eq!(init["params"]["capabilities"], app_host());
    initialized_app_member(&mut core, &mut recover, &init, "recovered-app");
    let read = parsed(&recover.told.ups[3].body);
    assert_eq!(read["params"], json!({"uri": ORIGINAL}));
    recover.head(&mut core, 3, 200, Some("application/json"));
    recover.body(
        &mut core,
        3,
        &json::to_vec(&upstream_ui_result(&read["id"])).unwrap(),
    );
    recover.finished(&mut core, 3);
    assert_eq!(recover.end(&mut core).json()["id"], 5);
    assert_eq!(
        core.records.get(&cache_key).map(Vec::as_slice),
        Some(&b"2025-11-25 recovered-app"[..])
    );

    // Independent downstream sessions of the same principal may reuse their caller request ID.
    let (session, published) = publish_app(&mut core, &node, 0);
    let mut resumed = open_app_read(&mut core, &node, &session, &published, 2, 0);
    resumed.reach(&mut core, false);
    let read = parsed(&resumed.told.ups[0].body);
    assert_ne!(read["id"], first_id);
    assert_eq!(read["method"], "resources/read");
    assert_eq!(read["params"], json!({"uri": ORIGINAL}));
    assert!(resumed
        .told
        .headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("mcp-session-id")
            && value == b"recovered-app"));
    core.grants
        .remove(&(SUBJECT.to_owned(), "mcp_tool:app_view".to_owned()));
    resumed.head(&mut core, 0, 200, Some("application/json"));
    resumed.body(
        &mut core,
        0,
        &json::to_vec(&upstream_ui_result(&read["id"])).unwrap(),
    );
    resumed.finished(&mut core, 0);
    let denied = resumed.end(&mut core);
    assert_eq!(denied.ups.len(), 1);
    assert!(denied.json().get("error").is_some());
    assert!(denied.json().get("result").is_none());
}

#[test]
fn legacy_only_apps_member_is_refused_before_the_persistent_get() {
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, _) = app_read(&mut core, &node);
    for exchange in [0, 1] {
        flight.head(&mut core, exchange, 405, None);
        flight.finished(&mut core, exchange);
    }
    let done = flight.end(&mut core);
    assert_eq!(done.ups.len(), 2);
    assert!(done.ups.iter().all(|up| up.method == "POST"));
    assert_eq!(done.status, Some(200));
    assert_eq!(done.json()["error"]["code"], -32030);
    assert!(done.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("legacy upstream transport"));
    assert!(done.json().get("result").is_none());
}

#[test]
fn apps_consent_and_member_errors_wait_for_current_access() {
    let refused_open = Some((p::FROM_UPSTREAM, p::P_ERROR));
    let exhausted = Some((p::FROM_CORE, p::P_EXHAUSTED));
    // None means that the walk refused before the upstream encoder. Exchanges 0, 1 and 3 are
    // the first read, initialize, and the read sent after the initialized notification was accepted.
    for (core_refusal, url, denied, exchange) in [
        (refused_open, Some(CONNECT_URL), false, None),
        (refused_open, Some(CONNECT_URL), false, Some(0)),
        (refused_open, Some(CONNECT_URL), true, Some(0)),
        (exhausted, Some(CONNECT_URL), false, Some(0)),
        (refused_open, None, false, Some(0)),
        (exhausted, None, false, Some(0)),
        (exhausted, None, true, Some(0)),
        (None, None, false, Some(0)),
        (None, None, true, Some(0)),
        (refused_open, Some(CONNECT_URL), false, Some(1)),
        (refused_open, None, false, Some(3)),
        (refused_open, Some(CONNECT_URL), true, Some(3)),
        (refused_open, Some(CONNECT_URL), false, Some(3)),
        (None, None, false, Some(3)),
    ] {
        let mut core = Core::new();
        let node = core.node();
        let (session, published) = publish_app(&mut core, &node, p::RQ_PROJECT);
        let mut flight = open_app_read(&mut core, &node, &session, &published, 2, p::RQ_PROJECT);
        if exchange.is_some() {
            flight.reach(&mut core, false);
        }
        let exchange = exchange.unwrap_or(0);
        if exchange != 0 {
            flight.head(&mut core, 0, 405, None);
            flight.finished(&mut core, 0);
            let marker = connection_refusal(Some(CONNECT_URL));
            let late = flight.unsettled(p::FROM_UPSTREAM, 0, p::P_ERROR, marker.as_bytes());
            assert!(!late.wants_core() && late.status.is_none() && late.ups.is_empty());
            if exchange == 3 {
                let init = parsed(&flight.told.ups[1].body);
                initialized_app_member(&mut core, &mut flight, &init, "app-with-error");
            }
        }
        let pending = if let Some((from, flags)) = core_refusal {
            let bytes = connection_refusal(url);
            flight.unsettled(from, exchange, flags, bytes.as_bytes())
        } else {
            let id = parsed(&flight.told.ups.last().unwrap().body)["id"].clone();
            let error = json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32042, "message": "member-only detail",
                "data": {"elicitations":[{"mode":"url","url":CONNECT_URL}]}
            }});
            flight.head(&mut core, exchange, 200, Some("application/json"));
            flight.body(&mut core, exchange, &json::to_vec(&error).unwrap());
            flight.unsettled(p::FROM_UPSTREAM, exchange, p::P_END, &[])
        };
        assert!(pending.status.is_none() && pending.body.is_empty() && pending.stores.is_empty());
        let (grants, trust) = apps_release_answers(
            &pending,
            denied.then_some("mcp_tool:app_view"),
            p::DISTRUST_NONE,
        );
        let half = flight.unsettled(p::FROM_CORE, 0, p::P_ENTITLE, grants.as_bytes());
        assert!(half.body.is_empty() && half.status.is_none());
        let done = flight.unsettled(p::FROM_CORE, 0, p::P_TRUST, trust.as_bytes());
        assert!(
            pending.conversations.is_empty()
                && half.conversations.is_empty()
                && done.conversations.is_empty()
        );
        assert!(!done.commits.iter().any(|(check, _)| *check == 5));
        let reply = done.json();
        assert_eq!(done.status, Some(200));
        assert_eq!(reply["id"], 2);
        assert!(!String::from_utf8_lossy(&done.body).contains("member-only detail"));
        if denied {
            assert_eq!(reply["error"]["code"], -32000);
            assert!(!String::from_utf8_lossy(&done.body).contains(CONNECT_URL));
            assert!(reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not currently authorized"));
        } else if core_refusal.is_some() && url.is_none() {
            assert_eq!(reply["error"]["code"], -32000);
            assert!(reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("consent address is unavailable"));
            assert!(reply["error"].get("data").is_none());
        } else if core_refusal.is_some() {
            assert_eq!(reply["error"]["code"], -32042);
            assert_eq!(
                reply["error"]["data"]["elicitations"][0]["url"],
                CONNECT_URL
            );
        } else {
            assert_eq!(reply["error"]["code"], -32603);
            assert!(reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("-32042"));
            assert!(reply["error"].get("data").is_none());
            assert!(!String::from_utf8_lossy(&done.body).contains(CONNECT_URL));
        }
        flight.end(&mut core);
    }
}

#[test]
fn apps_read_releases_once_after_both_current_answer_classes() {
    for trust_first in [false, true] {
        let mut core = Core::new();
        let node = core.node();
        let (mut flight, pending) = apps_release_round(&mut core, &node);
        let (grants, trust) = apps_release_answers(&pending, None, p::DISTRUST_NONE);
        let mut replies = [
            (p::P_ENTITLE, grants.as_bytes()),
            (p::P_TRUST, trust.as_bytes()),
        ];
        if trust_first {
            replies.reverse();
        }
        let first = flight.unsettled(p::FROM_CORE, 0, replies[0].0, replies[0].1);
        assert!(first.status.is_none() && first.body.is_empty() && !first.forward);
        flight.reach(&mut core, false);
        assert_eq!(flight.told.ups.len(), 1);
        let late = flight.unsettled(p::FROM_UPSTREAM, 0, p::P_END, &[]);
        assert!(late.status.is_none() && late.body.is_empty() && !late.wants_core());
        let delivered = flight.unsettled(p::FROM_CORE, 0, replies[1].0, replies[1].1);
        assert_eq!(delivered.status, Some(200));
        assert_eq!(
            delivered.json()["result"]["contents"][0]["text"],
            RELEASE_HTML
        );
        assert!(!delivered.forward);
        let duplicate = flight.unsettled(p::FROM_CORE, 0, replies[1].0, replies[1].1);
        assert!(duplicate.status.is_none() && duplicate.body.is_empty() && !duplicate.forward);
        let exhausted = flight.unsettled(p::FROM_CORE, 0, p::P_EXHAUSTED, &[]);
        assert!(exhausted.status.is_none() && exhausted.body.is_empty());
        flight.end(&mut core);
    }
}

#[test]
fn apps_read_discards_pending_content_on_refusal_or_departure() {
    for (reason, denied_grant) in [
        ("server grant denied", Some("mcp_server:app")),
        ("public tool grant denied", Some("mcp_tool:app_view")),
        ("untrusted", None),
        ("missing", None),
        ("stale", None),
        ("exhausted", None),
        ("departed", None),
    ] {
        let mut core = Core::new();
        let node = core.node();
        let (mut flight, pending) = apps_release_round(&mut core, &node);
        let (grants, trust) = apps_release_answers(
            &pending,
            denied_grant,
            if reason == "untrusted" {
                p::DISTRUST_CHANGED
            } else {
                p::DISTRUST_NONE
            },
        );
        let refused = match reason {
            "exhausted" => flight.unsettled(p::FROM_CORE, 0, p::P_EXHAUSTED, &[]),
            "departed" => flight.unsettled(p::FROM_CORE, 0, p::P_CLIENT_GONE, &[]),
            _ => {
                let first = flight.unsettled(p::FROM_CORE, 0, p::P_ENTITLE, grants.as_bytes());
                assert!(first.status.is_none() && first.body.is_empty());
                let admission_trust = apps_verdict(0, p::DISTRUST_NONE);
                let verdict = match reason {
                    "missing" => &[][..],
                    "stale" => admission_trust.as_bytes(),
                    _ => trust.as_bytes(),
                };
                flight.unsettled(p::FROM_CORE, 0, p::P_TRUST, verdict)
            }
        };
        if reason == "departed" {
            assert!(refused.status.is_none() && refused.body.is_empty());
        } else {
            assert_eq!(refused.status, Some(200), "{reason}");
            let answer = refused.json();
            assert!(answer.get("error").is_some(), "{reason}: {answer}");
            assert!(answer.get("result").is_none(), "{reason}: {answer}");
        }
        let (grants, trust) = apps_release_answers(&pending, None, p::DISTRUST_NONE);
        for (flag, bytes) in [
            (p::P_ENTITLE, grants.as_bytes()),
            (p::P_TRUST, trust.as_bytes()),
        ] {
            let late = flight.unsettled(p::FROM_CORE, 0, flag, bytes);
            assert!(late.status.is_none() && late.body.is_empty() && !late.forward);
        }
        flight.end(&mut core);
    }
}

/// A `ui://` resource is answered with the MIME type the Apps document requires, its HTML as `text`, its
/// `_meta.ui` the approved metadata, under the URI it was published as; the answer is an instance of the
/// negotiated session revision's `ReadResourceResult`.
#[test]
fn vendor_spec_m9_an_apps_ui_resource_is_answered_with_the_mime_type_and_meta_the_apps_document_requires(
) {
    rests_on(
        &APPS_2026_01_26,
        "    mimeType: \"text/html;profile=mcp-app\";  // MUST be \"text/html;profile=mcp-app\"",
    );
    rests_on(&APPS_2026_01_26, "- URI MUST start with `ui://` scheme");
    rests_on(
        &APPS_2026_01_26,
        "- Content MUST be provided via either `text` (string) or `blob` (base64-encoded)",
    );
    rests_on(&APPS_2026_01_26, "    _meta?: {");
    rests_on(&APPS_2026_01_26, "      ui?: {");
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, published) = app_read(&mut core, &node);
    let html = "<!DOCTYPE html><html><body>dash</body></html>";
    let ui = json!({"csp": {"connectDomains": ["https://api.example.com"]}, "prefersBorder": true});
    answer_read(
        &mut core,
        &mut flight,
        &json!({"uri": ORIGINAL, "mimeType": APP_MIME, "text": html, "_meta": {"ui": ui.clone()}}),
    );
    let told = flight.end(&mut core);
    assert_eq!(told.status, Some(200));
    let answer = told.json();
    conforms(
        APPS_SESSION_REVISION,
        "ReadResourceResult",
        &answer,
        &["result"],
    );
    let contents = answer["result"]["contents"].as_array().expect("contents");
    assert_eq!(contents.len(), 1, "{answer}");
    let content = &contents[0];
    assert_eq!(content["uri"], published.as_str(), "{answer}");
    assert_eq!(content["mimeType"], APP_MIME, "{answer}");
    assert_eq!(content["text"], html, "{answer}");
    assert_eq!(content["_meta"]["ui"], ui, "{answer}");
}

/// A member answering a `ui://` read with another MIME type is refused: the caller never receives its HTML.
#[test]
fn vendor_spec_m9_a_ui_resource_of_another_mime_type_is_refused() {
    rests_on(
        &APPS_2026_01_26,
        "- `mimeType` MUST be `text/html;profile=mcp-app` (other types reserved for future extensions)",
    );
    let mut core = Core::new();
    let node = core.node();
    let (mut flight, _) = app_read(&mut core, &node);
    let html = "<!DOCTYPE html><html><body>not an app</body></html>";
    answer_read(
        &mut core,
        &mut flight,
        &json!({"uri": ORIGINAL, "mimeType": "text/html", "text": html, "_meta": {"ui": {
            "csp": {"connectDomains": ["https://api.example.com"]}, "prefersBorder": true}}}),
    );
    let told = flight.end(&mut core);
    let answer = told.json();
    assert!(answer.get("result").is_none(), "{answer}");
    assert!(answer.get("error").is_some(), "{answer}");
    conforms(APPS_SESSION_REVISION, "JSONRPCErrorResponse", &answer, &[]);
    assert!(
        !String::from_utf8_lossy(&told.body).contains("not an app"),
        "the HTML never reaches the caller"
    );
}
