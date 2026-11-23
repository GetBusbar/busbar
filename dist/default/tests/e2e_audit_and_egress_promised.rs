// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT THE SITE PROMISES ABOUT THE AUDIT CHAIN, LEDGER VERIFICATION, REDIRECTS AND HOOK PAYLOADS,
//! proved on the real binary (card PROOF-CORE-AUDIT). The website is the spec: marketing
//! `website/src` at 6faa57f (`docs/` = `content/docs/docs/`). ONE-PATH step 6: every governed action
//! is "audited into a record you can read back later". Every fact asserted here crossed a socket.
//!
//! C19, `docs/security.md:308`: "Admin mutations and governed outcomes are recorded to hash-chained
//! audit records, and since 1.6.0 each record, and each ledger checkpoint, carries an **ed25519
//! signature the node makes at seal time**. The public key is served at `GET
//! /api/v1/admin/audit/keys`, the chain's tip at `GET /api/v1/admin/audit/head`, and records with
//! every digest input at `GET /api/v1/admin/audit/range?from=&to=`, so a third party can verify a
//! chain without the Busbar binary." `docs/guides/governance.mdx:498-515`: "Since 1.6.0 every audit
//! record, and every ledger checkpoint, also carries an ed25519 signature the node makes at seal
//! time, so a third party can check the chain without the Busbar binary."
//! PROOF: `e2e_audit_and_egress_promised::c19_a_third_party_verifies_every_audit_record_from_the_three_reads`. The verifier here
//! is the test's own: the link fingerprint framed from the published field table
//! (`docs/audit-link-v1.md`, read as the page it is), SHA-256 and Ed25519 from the TLS library
//! (rustls over AWS-LC), never the engine's audit code. What the binary seals: a unit's line is a
//! link line (`busbar.audit.link.v1`) whose own `signature` is null; its authorship is the
//! deployment key's signature over a page stamp whose fingerprint the line's link walk reaches. The
//! test verifies exactly that for every record, and that one changed byte (a record field, a stamp
//! signature) fails. The per-record wording and the ledger checkpoint (this node seals none:
//! `GET /ledger/checkpoints` is always empty, money is recomputed on every read) are a NEEDS row on
//! the site's text (PROOF-CORE-AUDIT, D/pass1/NEEDS.tsv).
//!
//! C57, `data/product-map.mjs:25`: "Verify checkpoint hashes, node sequence, book state and posting
//! reconciliation through the admin API." Limitation: "Verification reports this node’s findings;
//! inspect ok and findings even when the HTTP response is 200."
//! PROOF: `e2e_audit_and_egress_promised::c57_ledger_verification_answers_ok_on_an_untouched_store_and_after_traffic`. A
//! checkpoint out of sequence cannot be produced without touching store internals, and this node
//! seals no ledger checkpoint at all, so that branch is not reachable from outside: the test states
//! the count `verify` reports equals what `/ledger/checkpoints` lists.
//!
//! C31, `docs/security.md:288-290`: "**Redirects are refused, never followed, on every surface but
//! one.** A redirect is a fresh destination chosen by the remote side after the check has already
//! run, so a provider call, an MCP connection, an OAuth token exchange and an outbound A2A relay all
//! treat the response as a failure rather than re-entering the guard on the redirect target." and
//! "**The exception is the A2A agent-card fetch** [...] this one fetch follows up to three
//! redirects." PROOF: `e2e_audit_and_egress_promised::c31_a_provider_redirect_is_a_failure_and_its_target_is_never_dialled`,
//! `e2e_audit_and_egress_promised::c31_a_hook_redirect_is_a_failure_and_its_target_is_never_dialled`. The export delivery: the
//! one HTTP export sink (`busbar-export-webhook`, a dropped-in image) dials in the loopback-allowed
//! class (a loopback receiver is admitted, 1.5.5 parity), so a private far end is refused by the guard
//! before any answer is read and the refused dial is audited (`tests/bind_refusal_audited.rs`); its 3xx rule is proved in its own repository
//! (`export-webhook/src/tests.rs` `the_verdict_table`: a 301 is dropped, never resent), and the host
//! fetch never follows (`tests/plugins_fetch_download.rs`
//! `the_plugins_fetch_download_refuses_to_follow_a_redirect`). The card-fetch exception is
//! PROOF-A2A-SEC's (`crates/busbar-plugin-test/tests/c_a2a_card_redirect.rs`).
//!
//! C32, `docs/routing.md:252`: "By default the payload contains only this projection: shapes, not
//! content, no prompt text, no message bodies, no caller identity." `docs/routing.md:260`: "**The
//! caller's secret/token is never in the payload, under any configuration**: the identity projection
//! is built from the resolved key record, not the credential." `pages/usecases/guardrails.astro:25`:
//! "Hooks receive request shape by default. Grant access to additional fields deliberately; caller
//! secrets are excluded from the hook payload." PROOF:
//! `e2e_audit_and_egress_promised::c32_a_hook_payload_holds_no_secret_and_no_prompt_without_its_grant`.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use std::io::Write as _;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    chat_answer, post_json, Deployment, Node, Scripted, WAIT, WEBREQUEST_HOOK_IMAGE,
};

/// The pool every call here names.
const POOL: &str = "e2e";

/// A loopback provider over plaintext needs the operator's stated acceptance (a key of the llm
/// plane's `pools:` block).
const LLM_PLAINTEXT: &str =
    "  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";

/// The pool `e2e` over the keyless `test-model`, with no hook (an entry of the `pools:` block).
const PLAIN_POOL: &str = "  e2e:\n    members:\n      - { model: test-model }\n";

/// A text no deployment holds but the caller's prompt.
const PROMPT_WITNESS: &str = "c32-prompt-witness-5be1d07a93f4";

/// The provider credential the keyed provider is given: distinctive, so its absence is exact.
const PROVIDER_CREDENTIAL: &str = "sk-c32-provider-credential-4f1e9a7b2c6d0e85";

/// A secret counts as present in a payload if any run of this many of its bytes is there.
const SECRET_RUN: usize = 12;

/// The deployment every test starts from: one keyless OpenAI provider at `upstream`, the model
/// `test-model` over it, plaintext to loopback accepted, and `pools` (entries of the same
/// `pools:` block).
fn served_llm(tag: &str, upstream: &str, pools: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", upstream)
        .section(&format!(
            "pools:\n  models:\n    test-model:\n      provider: mock\n{LLM_PLAINTEXT}{pools}"
        ))
}

/// One OpenAI chat request for `pool` carrying `text` as the user's message.
fn chat(pool: &str, text: &str) -> Vec<u8> {
    format!(r#"{{"model":"{pool}","messages":[{{"role":"user","content":"{text}"}}]}}"#)
        .into_bytes()
}

/// A webrequest gate hook definition (one entry of `hooks:`) asking `url`, with these grant lines.
fn webrequest_gate(name: &str, url: &str, grants: &str) -> String {
    format!(
        "  {name}:\n    module: webrequest\n    kind: gate\n{grants}    timeout_ms: 2000\n    \
         on_error: reject\n    settings: {{ url: \"{url}\" }}\n    \
         insecure_transport: {{ accept: plaintext, reason: \"loopback test hook\" }}\n"
    )
}

/// One complete HTTP/1.1 JSON answer.
fn json_answer(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A redirect to `location`.
fn redirect_to(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
}

/// A loopback far end that answers every request with one fixed raw answer, counts every
/// connection it accepts and keeps every request it reads, head and body, as raw bytes.
struct FarEnd {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl FarEnd {
    fn start(answer: String) -> FarEnd {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a far end");
        let port = listener.local_addr().expect("its address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (seen, kept) = (Arc::clone(&connections), Arc::clone(&requests));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                seen.fetch_add(1, Ordering::SeqCst);
                let (kept, answer) = (Arc::clone(&kept), answer.clone());
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let mut raw = head.into_bytes();
                    raw.extend_from_slice(&body);
                    kept.lock().expect("the requests").push(raw);
                    let _ = conn.write_all(answer.as_bytes());
                    let _ = conn.flush();
                });
            }
        });
        FarEnd {
            port,
            connections,
            requests,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().expect("the requests").clone()
    }
}

/// Where in `haystack` the secret shows: the whole of it, or any run of [`SECRET_RUN`] of its bytes.
fn secret_run_in(haystack: &[u8], secret: &[u8]) -> Option<String> {
    let run = SECRET_RUN.min(secret.len());
    secret
        .windows(run)
        .find(|piece| haystack.windows(piece.len()).any(|w| w == *piece))
        .map(|piece| String::from_utf8_lossy(piece).into_owned())
}

/// One operator read on the admin listener, answered 200 with JSON.
fn admin_json(node: &Node, path: &str) -> Value {
    let reply = node.operator("GET", path, None);
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    busbar_contract::json::parse_value(&reply.body)
        .unwrap_or_else(|why| panic!("GET {path} answers JSON ({why}): {}", reply.text()))
}

/// The operator mints a key granted these pools.
fn mint(node: &Node, name: &str, pools: &[&str]) -> e2e_support::Key {
    node.mint(&json!({ "name": name, "allowed_pools": pools }))
}

// ------------------------------------------------------------------------------------------------
// C19: the test's own verifier for the published audit contract.
// ------------------------------------------------------------------------------------------------

/// A third party's verifier for the audit reads, built only from the published pages and a TLS
/// library's SHA-256 and Ed25519: nothing of the engine's audit code.
mod verifier {
    use std::collections::BTreeMap;

    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

    /// The link line's recipe name (`docs/audit-link-v1.md`).
    pub const LINK_V1: &str = "busbar.audit.link.v1";
    /// The certificate line's record domain (`docs/audit-link-v1.md`, "Certificate line").
    pub const NOTARY_RECORD: &str = "busbar.audit.notary_key.record.v2";
    /// What a certificate's signature is over.
    const NOTARY_SIGNED: &str = "busbar.audit.notary_key.v2";
    /// What a page stamp's signature is over.
    const STAMP_SIGNED: &str = "busbar.audit.stamp.v1";

    /// SHA-256, streamed, from the TLS library's provider.
    pub struct Sha256(Box<dyn rustls::crypto::hash::Context>);

    impl Sha256 {
        pub fn new() -> Sha256 {
            let rustls::SupportedCipherSuite::Tls13(suite) =
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            else {
                panic!("TLS13_AES_128_GCM_SHA256 is a TLS 1.3 suite");
            };
            assert_eq!(
                suite.common.hash_provider.output_len(),
                32,
                "the suite's hash is SHA-256"
            );
            Sha256(suite.common.hash_provider.start())
        }

        /// One field, framed by its big-endian u64 byte length.
        pub fn frame(&mut self, bytes: &[u8]) {
            self.0.update(&(bytes.len() as u64).to_be_bytes());
            self.0.update(bytes);
        }

        pub fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }

        pub fn finish(self) -> [u8; 32] {
            let out = self.0.finish();
            let mut digest = [0u8; 32];
            digest.copy_from_slice(out.as_ref());
            digest
        }
    }

    /// SHA-256 of `bytes`.
    pub fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finish()
    }

    /// Strict Ed25519 verification by the TLS library's verifier (webpki's `ED25519`).
    pub fn ed25519_verifies(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let algorithms: Vec<_> = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| *scheme == rustls::SignatureScheme::ED25519)
            .flat_map(|(_, algorithms)| algorithms.iter())
            .collect();
        assert!(!algorithms.is_empty(), "the TLS provider verifies Ed25519");
        algorithms.iter().any(|algorithm| {
            algorithm
                .verify_signature(public_key, message, signature)
                .is_ok()
        })
    }

    /// A field's framing, as the page's kind column states it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kind {
        Text,
        Number,
        Bytes32,
    }

    /// One row of the published field table.
    #[derive(Debug, Clone)]
    pub struct Field {
        pub name: String,
        pub kind: Kind,
        /// The tail the row belongs to (`records tail`, `delivery tail`), framed only when present.
        pub tail: Option<String>,
    }

    /// The link line's field table, in position order, read from the published page itself.
    pub fn link_v1_fields() -> Vec<Field> {
        let page = include_str!("../../../docs/audit-link-v1.md");
        let mut fields = Vec::new();
        for line in page.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() < 5 {
                continue;
            }
            let Ok(position) = cells[1].parse::<usize>() else {
                continue;
            };
            let Some(name) = cells[2]
                .strip_prefix('`')
                .and_then(|name| name.strip_suffix('`'))
            else {
                continue;
            };
            let kind = match cells[3] {
                "text" => Kind::Text,
                "number" => Kind::Number,
                "bytes32" => Kind::Bytes32,
                other => panic!("the page states an unknown kind `{other}` for `{name}`"),
            };
            let tail = (cells.len() > 5 && !cells[4].is_empty()).then(|| cells[4].to_owned());
            assert_eq!(
                position,
                fields.len() + 1,
                "the page's positions run from one without a gap (at `{name}`)"
            );
            fields.push(Field {
                name: name.to_owned(),
                kind,
                tail,
            });
        }
        assert_eq!(
            fields.last().map(|field| field.name.as_str()),
            Some("prev_hash"),
            "the page's table ends with the link: {fields:?}"
        );
        fields
    }

    fn text<'v>(value: &'v Value, name: &str) -> Result<&'v str, String> {
        value
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("`{name}` is absent or not a JSON string: {value}"))
    }

    /// A JSON integer (stamps, `node_seq`).
    fn integer(value: &Value, name: &str) -> Result<u64, String> {
        value
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("`{name}` is absent or not an unsigned JSON integer: {value}"))
    }

    /// Canonical decimal text: ASCII digits, no sign, no leading zero but `0` itself, within u64.
    fn canonical(text: &str, name: &str) -> Result<u64, String> {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        if !digits || (text.len() > 1 && text.starts_with('0')) {
            return Err(format!("`{name}` is not canonical decimal text: {text:?}"));
        }
        text.parse()
            .map_err(|_| format!("`{name}` exceeds an unsigned 64-bit integer: {text}"))
    }

    /// A number published as canonical decimal text.
    fn decimal(value: &Value, name: &str) -> Result<u64, String> {
        canonical(text(value, name)?, name)
    }

    fn lower_hex(text: &str, name: &str) -> Result<Vec<u8>, String> {
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(format!("`{name}` is not lowercase hex: {text}"));
        }
        hex::decode(text).map_err(|why| format!("`{name}` is not hex ({why}): {text}"))
    }

    /// 32 bytes: 64 lowercase hex digits, or the empty text for 32 zero bytes.
    fn bytes32(text: &str, name: &str) -> Result<[u8; 32], String> {
        if text.is_empty() {
            return Ok([0; 32]);
        }
        let raw = lower_hex(text, name)?;
        raw.try_into()
            .map_err(|raw: Vec<u8>| format!("`{name}` is {} bytes, not 32", raw.len()))
    }

    fn frame_value(h: &mut Sha256, kind: Kind, value: &Value, name: &str) -> Result<(), String> {
        let text = value
            .as_str()
            .ok_or_else(|| format!("`{name}` is not published as a JSON string: {value}"))?;
        match kind {
            Kind::Text => h.frame(text.as_bytes()),
            Kind::Number => h.frame(&canonical(text, name)?.to_be_bytes()),
            Kind::Bytes32 => h.frame(&bytes32(text, name)?),
        }
        Ok(())
    }

    /// A link line's fingerprint, framed field by field as the page's table states.
    pub fn link_v1_fingerprint(fields: &[Field], line: &Value) -> Result<[u8; 32], String> {
        let mut h = Sha256::new();
        let mut at = 0;
        while at < fields.len() {
            let field = &fields[at];
            if let Some(tail) = &field.tail {
                let first = fields
                    .iter()
                    .find(|other| other.tail.as_ref() == Some(tail))
                    .expect("a tail has a first field");
                if line.get(&first.name).is_none() {
                    at += 1;
                    continue;
                }
            }
            if let Some((group, _)) = field.name.split_once("[]") {
                let block: Vec<&Field> = fields[at..]
                    .iter()
                    .take_while(|other| other.name.split_once("[]").map(|(g, _)| g) == Some(group))
                    .collect();
                let count = decimal(line, &format!("{group}_count"))?;
                let elements = line
                    .get(group)
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("the group `{group}` is not published as an array"))?;
                if elements.len() as u64 != count {
                    return Err(format!(
                        "`{group}_count` is {count} but the array holds {}",
                        elements.len()
                    ));
                }
                for element in elements {
                    for member in &block {
                        let rest = &member.name[group.len() + 2..];
                        let value = match rest.strip_prefix('.') {
                            None => element,
                            Some(name) => element.get(name).ok_or_else(|| {
                                format!("an element of `{group}` has no `{name}`: {element}")
                            })?,
                        };
                        frame_value(&mut h, member.kind, value, &member.name)?;
                    }
                }
                at += block.len();
                continue;
            }
            let value = line
                .get(&field.name)
                .ok_or_else(|| format!("the line has no `{}`: {line}", field.name))?;
            frame_value(&mut h, field.kind, value, &field.name)?;
            at += 1;
        }
        Ok(h.finish())
    }

    /// A number a certificate line publishes: canonical decimal text (or a JSON integer).
    fn cert_number(value: &Value, name: &str) -> Result<u64, String> {
        match value.get(name).and_then(Value::as_u64) {
            Some(n) => Ok(n),
            None => decimal(value, name),
        }
    }

    /// A certificate line's fingerprint (`docs/audit-link-v1.md`, "Certificate line").
    pub fn notary_fingerprint(line: &Value) -> Result<[u8; 32], String> {
        let mut h = Sha256::new();
        h.frame(NOTARY_RECORD.as_bytes());
        h.frame(&cert_number(line, "node")?.to_be_bytes());
        h.frame(text(line, "key_id")?.as_bytes());
        h.frame(text(line, "sig_alg")?.as_bytes());
        h.frame(&lower_hex(text(line, "public_key")?, "public_key")?);
        h.frame(text(line, "signed_by")?.as_bytes());
        h.frame(&lower_hex(text(line, "signature")?, "signature")?);
        h.frame(&cert_number(line, "linked_ms")?.to_be_bytes());
        h.frame(&cert_number(line, "seq")?.to_be_bytes());
        h.frame(&bytes32(text(line, "prev_hash")?, "prev_hash")?);
        Ok(h.finish())
    }

    /// The bytes a signature is over: the domain, a NUL, then every field length-framed.
    struct Preimage(Vec<u8>);

    impl Preimage {
        fn new(domain: &str) -> Preimage {
            let mut out = domain.as_bytes().to_vec();
            out.push(0);
            Preimage(out)
        }

        fn bytes(&mut self, bytes: &[u8]) {
            self.0
                .extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            self.0.extend_from_slice(bytes);
        }

        fn num(&mut self, n: u64) {
            self.bytes(&n.to_be_bytes());
        }
    }

    /// What a page stamp's signature is over (`docs/audit-link-v1.md`, "Page stamp").
    fn stamp_preimage(stamp: &Value) -> Result<Vec<u8>, String> {
        let mut p = Preimage::new(STAMP_SIGNED);
        p.num(integer(stamp, "node")?);
        p.num(integer(stamp, "from")?);
        p.num(integer(stamp, "to")?);
        let fingerprint = text(stamp, "fingerprint")?;
        if fingerprint.is_empty() {
            return Err("a stamp names no fingerprint".to_owned());
        }
        p.bytes(&bytes32(fingerprint, "fingerprint")?);
        p.bytes(text(stamp, "kind")?.as_bytes());
        p.num(integer(stamp, "sealer")?);
        p.bytes(text(stamp, "host")?.as_bytes());
        p.num(integer(stamp, "every")?);
        p.num(integer(stamp, "stamped_ms")?);
        p.num(integer(stamp, "down_from_ms")?);
        p.num(integer(stamp, "down_to_ms")?);
        p.bytes(text(stamp, "crypto")?.as_bytes());
        p.bytes(text(stamp, "sig_alg")?.as_bytes());
        p.bytes(text(stamp, "key_id")?.as_bytes());
        p.num(integer(stamp, "key_cert")?);
        Ok(p.0)
    }

    /// The published verifying keys, by key id (`GET /audit/keys`).
    pub fn published_keys(page: &Value) -> Result<BTreeMap<String, Vec<u8>>, String> {
        if !page["next_cursor"].is_null() {
            return Err(format!("the key page is one of several: {page}"));
        }
        let items = page["items"]
            .as_array()
            .ok_or_else(|| format!("the key page lists no items: {page}"))?;
        let mut keys = BTreeMap::new();
        for item in items {
            if text(item, "algorithm")? != "ed25519" {
                return Err(format!("a published key is not ed25519: {item}"));
            }
            let public = lower_hex(text(item, "public_key")?, "public_key")?;
            if public.len() != 32 {
                return Err(format!("an ed25519 public key is 32 bytes: {item}"));
            }
            keys.insert(text(item, "key_id")?.to_owned(), public);
        }
        if keys.is_empty() {
            return Err("the node publishes no verifying key".to_owned());
        }
        Ok(keys)
    }

    /// The key a stamp must verify under: a published key (`key_cert` 0), or the notary key the
    /// certificate line at WAL position `key_cert` carries, itself certified by a published key.
    fn stamp_key(
        stamp: &Value,
        keys: &BTreeMap<String, Vec<u8>>,
        certs: &[Value],
    ) -> Result<Vec<u8>, String> {
        if text(stamp, "sig_alg")? != "ed25519" {
            return Err(format!("a stamp is not ed25519: {stamp}"));
        }
        let key_id = text(stamp, "key_id")?;
        let key_cert = integer(stamp, "key_cert")?;
        if key_cert == 0 {
            return keys
                .get(key_id)
                .cloned()
                .ok_or_else(|| format!("a stamp names a key the node does not publish: {stamp}"));
        }
        let cert = certs
            .iter()
            .find(|cert| cert.get("node_seq").and_then(Value::as_u64) == Some(key_cert))
            .ok_or_else(|| format!("no certificate at WAL position {key_cert}: {stamp}"))?;
        if text(cert, "key_id")? != key_id || text(cert, "sig_alg")? != "ed25519" {
            return Err(format!("the certificate names another key: {cert}"));
        }
        let public = lower_hex(text(cert, "public_key")?, "public_key")?;
        if hex::encode(&sha256(&public)[..8]) != key_id {
            return Err(format!("a notary key id is not its key's digest: {cert}"));
        }
        let signer = keys
            .get(text(cert, "signed_by")?)
            .ok_or_else(|| format!("a certificate is signed by an unpublished key: {cert}"))?;
        let mut p = Preimage::new(NOTARY_SIGNED);
        p.num(cert_number(cert, "node")?);
        p.num(cert_number(cert, "seq")?);
        p.bytes(&bytes32(text(cert, "prev_hash")?, "prev_hash")?);
        p.bytes(key_id.as_bytes());
        p.bytes(b"ed25519");
        p.bytes(&public);
        let signature = lower_hex(text(cert, "signature")?, "signature")?;
        if !ed25519_verifies(signer, &p.0, &signature) {
            return Err(format!("a certificate's signature does not verify: {cert}"));
        }
        Ok(public)
    }

    /// Everything one range read served, every page of it.
    #[derive(Debug, Clone, Default)]
    pub struct Window {
        pub records: Vec<Value>,
        pub cover: Vec<Value>,
        pub stamps: Vec<Value>,
        pub certs: Vec<Value>,
    }

    /// Verify `from..=to` of a window: every line's fingerprint recomputes, the lines link, and
    /// every requested line is vouched for by a page stamp signed by a published (or certified)
    /// key whose fingerprint the line's walk reaches. Answers the lines by position.
    pub fn verify(
        fields: &[Field],
        keys: &BTreeMap<String, Vec<u8>>,
        window: &Window,
        from: u64,
        to: u64,
    ) -> Result<BTreeMap<u64, Value>, String> {
        let mut lines: BTreeMap<u64, Value> = BTreeMap::new();
        for line in window.records.iter().chain(&window.cover) {
            let seq = decimal(line, "seq").or_else(|_| integer(line, "seq"))?;
            lines.insert(seq, line.clone());
        }
        for seq in from..=to {
            if !window.records.iter().any(|line| {
                decimal(line, "seq").or_else(|_| integer(line, "seq")).ok() == Some(seq)
            }) {
                return Err(format!("the window lacks requested line {seq}"));
            }
        }
        let mut previous: Option<(u64, String)> = None;
        for (seq, line) in &lines {
            let recipe = text(line, "recipe")?;
            let computed = match recipe {
                LINK_V1 => link_v1_fingerprint(fields, line)?,
                NOTARY_RECORD => notary_fingerprint(line)?,
                other => {
                    return Err(format!(
                        "line {seq} names a recipe this verifier does not hold: {other}"
                    ))
                }
            };
            let published = text(line, "hash")?;
            if hex::encode(computed) != published {
                return Err(format!(
                    "line {seq}'s fingerprint does not recompute: published {published}, framed {}",
                    hex::encode(computed)
                ));
            }
            let prev_hash = text(line, "prev_hash")?;
            match &previous {
                Some((at, hash)) => {
                    if *seq != at + 1 {
                        return Err(format!(
                            "line {seq} follows line {at}: positions are not contiguous"
                        ));
                    }
                    if prev_hash != hash {
                        return Err(format!("line {seq} does not link to line {at}"));
                    }
                }
                None if *seq == 1 && !prev_hash.is_empty() => {
                    return Err("the chain's first line names a predecessor".to_owned());
                }
                None => {}
            }
            previous = Some((*seq, published.to_owned()));
        }
        let mut vouched: Vec<(u64, u64, u64)> = Vec::new();
        for stamp in &window.stamps {
            if stamp["kind"] == "break" {
                continue;
            }
            let key = stamp_key(stamp, keys, &window.certs)?;
            let signature = lower_hex(text(stamp, "signature")?, "signature")?;
            if !ed25519_verifies(&key, &stamp_preimage(stamp)?, &signature) {
                return Err(format!("a page stamp's signature does not verify: {stamp}"));
            }
            let (node, from, to) = (
                integer(stamp, "node")?,
                integer(stamp, "from")?,
                integer(stamp, "to")?,
            );
            if let Some(end) = lines.get(&to) {
                if text(end, "hash")? != text(stamp, "fingerprint")? {
                    return Err(format!("a stamp's fingerprint is not line {to}'s: {stamp}"));
                }
                vouched.push((node, from, to));
            }
        }
        for seq in from..=to {
            let line = &lines[&seq];
            let node = decimal(line, "node").or_else(|_| integer(line, "node"))?;
            if !vouched
                .iter()
                .any(|(by, first, last)| *by == node && *first <= seq && seq <= *last)
            {
                return Err(format!(
                    "line {seq} is not yet vouched for by a signed page stamp"
                ));
            }
        }
        Ok(lines)
    }
}

/// Every page of `GET /audit/range?from=&to=`, gathered.
fn read_window(node: &Node, from: u64, to: u64) -> verifier::Window {
    let mut window = verifier::Window::default();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            None => format!("/api/v1/admin/audit/range?from={from}&to={to}"),
            Some(at) => format!("/api/v1/admin/audit/range?from={from}&to={to}&cursor={at}"),
        };
        let page = admin_json(node, &path);
        for (name, into) in [
            ("records", &mut window.records),
            ("cover", &mut window.cover),
            ("stamps", &mut window.stamps),
            ("certs", &mut window.certs),
        ] {
            if let Some(items) = page[name].as_array() {
                into.extend(items.iter().cloned());
            }
        }
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return window,
        }
    }
}

/// The claims, one test each, under the file's own name so the card's filter selects them.
mod e2e_audit_and_egress_promised {
    use super::*;

    #[test]
    fn c19_a_third_party_verifies_every_audit_record_from_the_three_reads() {
        let upstream = Scripted::start(200, &chat_answer(3, 2));
        let node = served_llm("c19-audit", &upstream.url(""), PLAIN_POOL).boot();
        let served_key = mint(&node, "c19-served", &[POOL]);
        let refused_key = mint(&node, "c19-refused", &["a-pool-no-request-names"]);

        let served = post_json(
            node.data,
            "/v1/chat/completions",
            &served_key.token,
            &chat(POOL, "hi"),
        );
        assert_eq!(served.status, 200, "the served call: {}", served.text());
        let refused = post_json(
            node.data,
            "/v1/chat/completions",
            &refused_key.token,
            &chat(POOL, "hi"),
        );
        assert_eq!(refused.status, 403, "the refused call: {}", refused.text());

        let fields = verifier::link_v1_fields();
        let keys = verifier::published_keys(&admin_json(&node, "/api/v1/admin/audit/keys"))
            .unwrap_or_else(|why| panic!("the published keys: {why}"));

        // A unit's line is sealed after its answer, and a line is vouched for once a page stamp
        // covers it; the node stamps on its own cadence, so the reads are repeated until every line
        // up to the tip verifies and the served unit's line is among them, or the wait runs out.
        let deadline = Instant::now() + WAIT;
        let (tip, window, lines) = loop {
            let head = admin_json(&node, "/api/v1/admin/audit/head");
            let attempt = match head["head"]["seq"].as_u64() {
                None => Err(format!("the chain has no tip yet: {head}")),
                Some(tip) => {
                    let window = read_window(&node, 1, tip);
                    verifier::verify(&fields, &keys, &window, 1, tip).and_then(|lines| {
                        // The served unit is on the verified chain (ONE-PATH step 6): the data
                        // line whose subject is the served key.
                        if lines.values().any(|line| served_line(line, &served_key)) {
                            Ok((head, window, lines))
                        } else {
                            Err(format!(
                                "the chain verifies but the served unit's line is not on it: {:?}",
                                lines.values().collect::<Vec<_>>()
                            ))
                        }
                    })
                }
            };
            match attempt {
                Ok(verified) => break verified,
                Err(why) => {
                    assert!(
                        Instant::now() < deadline,
                        "a third party cannot verify the audit chain from the three reads: {why}"
                    );
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };

        // The tip the head read names is the last verified line, and the next position follows it.
        let tip_seq = tip["head"]["seq"].as_u64().expect("the tip's position");
        assert_eq!(
            tip["next_seq"].as_u64(),
            Some(tip_seq + 1),
            "the head names the next position after its tip: {tip}"
        );
        assert_eq!(
            lines[&tip_seq]["hash"], tip["head"]["hash"],
            "the head read's tip is the chain's last line"
        );
        // ONE BYTE CHANGED IN A RECORD fails: the fingerprint no longer recomputes.
        let mut tampered = window.clone();
        let at = tampered
            .records
            .iter()
            .position(|line| line["recipe"] == verifier::LINK_V1)
            .expect("a link line to change");
        let mut op_class = tampered.records[at]["op_class"]
            .as_str()
            .expect("a line's op_class")
            .as_bytes()
            .to_vec();
        assert!(!op_class.is_empty(), "a line's op_class is not empty");
        op_class[0] ^= 0x01;
        tampered.records[at]["op_class"] =
            Value::from(String::from_utf8(op_class).expect("still text").as_str());
        let why = verifier::verify(&fields, &keys, &tampered, 1, tip_seq)
            .expect_err("a record with one byte changed is refused");
        assert!(why.contains("does not recompute"), "{why}");

        // ONE BYTE CHANGED IN A STAMP'S SIGNATURE fails: the page is no longer vouched for.
        let mut forged = window.clone();
        let at = forged
            .stamps
            .iter()
            .position(|stamp| stamp["kind"] != "break")
            .expect("a page stamp to change");
        let mut signature = forged.stamps[at]["signature"]
            .as_str()
            .expect("a stamp's signature")
            .as_bytes()
            .to_vec();
        signature[0] = if signature[0] == b'0' { b'1' } else { b'0' };
        forged.stamps[at]["signature"] =
            Value::from(String::from_utf8(signature).expect("still hex").as_str());
        let why = verifier::verify(&fields, &keys, &forged, 1, tip_seq)
            .expect_err("a stamp with one byte of its signature changed is refused");
        assert!(why.contains("does not verify"), "{why}");

        // THE LEDGER CHECKPOINT half: every checkpoint the node serves states it is signed and that
        // its body re-hashes (the signature's bytes are never served).
        let checkpoints = admin_json(&node, "/api/v1/admin/ledger/checkpoints");
        for checkpoint in checkpoints["checkpoints"]
            .as_array()
            .unwrap_or_else(|| panic!("the checkpoint read lists checkpoints: {checkpoints}"))
        {
            assert_eq!(
                checkpoint["signed"], true,
                "a sealed checkpoint is signed: {checkpoint}"
            );
            assert_eq!(
                checkpoint["body_hash_verifies"], true,
                "a sealed checkpoint re-hashes: {checkpoint}"
            );
        }

        // THE RECORD READ BACK states what was answered: `status` is the answer's HTTP status
        // (`docs/audit-link-v1.md`: "`status`, `ttft_us` and `total_us` are the answer's HTTP status
        // and timing in microseconds; 0 means none or not measured"). The served call was answered
        // 200, so its verified line says 200.
        let line = lines
            .values()
            .find(|line| served_line(line, &served_key))
            .expect("the served unit's verified line");
        assert_eq!(
            line["status"], "200",
            "the served unit's audit line states the 200 it was answered: {line}"
        );
    }

    /// The served unit's line: a link line of the data class whose subject is the served key.
    fn served_line(line: &Value, key: &e2e_support::Key) -> bool {
        line["recipe"] == verifier::LINK_V1
            && line["op_class"] == "data"
            && line["subject_value"] == key.id.as_str()
    }

    // ------------------------------------------------------------------------------------------------
    // C57
    // ------------------------------------------------------------------------------------------------

    /// `GET /verify`: 200, and `ok` with no finding, the identity holding, no discrepancy, and the
    /// checkpoint count `/ledger/checkpoints` lists.
    fn verifies_clean(node: &Node, when: &str) {
        let verified = admin_json(node, "/api/v1/admin/verify");
        assert_eq!(
            verified["ok"], true,
            "{when}: ledger verification: {verified}"
        );
        assert_eq!(
            verified["findings"]
                .as_array()
                .map(|findings| findings.len()),
            Some(0),
            "{when}: no finding: {verified}"
        );
        assert_eq!(verified["identity_holds"], true, "{when}: {verified}");
        assert_eq!(
            verified["discrepancies"].as_u64(),
            Some(0),
            "{when}: {verified}"
        );
        let listed = admin_json(node, "/api/v1/admin/ledger/checkpoints");
        let count = listed["checkpoints"]
            .as_array()
            .unwrap_or_else(|| panic!("{when}: the checkpoint read lists checkpoints: {listed}"))
            .len() as u64;
        assert_eq!(
            verified["checkpoints"].as_u64(),
            Some(count),
            "{when}: verification counts the checkpoints the node lists: {verified} / {listed}"
        );
        if count == 0 {
            assert!(
                verified["since"].is_null(),
                "{when}: with no checkpoint nothing is measured against one: {verified}"
            );
        }
    }

    #[test]
    fn c57_ledger_verification_answers_ok_on_an_untouched_store_and_after_traffic() {
        let upstream = Scripted::start(200, &chat_answer(3, 2));
        let node = served_llm("c57-verify", &upstream.url(""), PLAIN_POOL).boot();

        verifies_clean(&node, "an untouched store");

        let key = mint(&node, "c57-served", &[POOL]);
        let served = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat(POOL, "hi"),
        );
        assert_eq!(served.status, 200, "the served call: {}", served.text());
        node.settled(&key, 1);

        verifies_clean(&node, "after one served call");
    }

    // ------------------------------------------------------------------------------------------------
    // C31
    // ------------------------------------------------------------------------------------------------

    #[test]
    fn c31_a_provider_redirect_is_a_failure_and_its_target_is_never_dialled() {
        let target = FarEnd::start(json_answer(200, &chat_answer(3, 2).to_string()));
        let provider = FarEnd::start(redirect_to(&target.url("/v1/chat/completions")));
        let node = served_llm("c31-provider", &provider.url(""), PLAIN_POOL).boot();
        let key = mint(&node, "c31-provider", &[POOL]);

        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat(POOL, "hi"),
        );

        assert!(
            !provider.requests().is_empty(),
            "the provider was dialled and answered the redirect"
        );
        assert_eq!(
            target.connections(),
            0,
            "the redirect target was dialled: the redirect was followed"
        );
        // "treat the response as a failure": the caller is answered a failure, not the redirect.
        assert!(
            reply.status >= 400,
            "a provider's redirect is a failure, never relayed as the answer: {} (location: {:?}) {}",
            reply.status,
            reply.header("location"),
            reply.text()
        );
        assert_eq!(
            reply.header("location"),
            None,
            "the redirect target is not handed to the caller either"
        );
    }

    #[test]
    fn c31_a_hook_redirect_is_a_failure_and_its_target_is_never_dialled() {
        let upstream = Scripted::start(200, &chat_answer(3, 2));
        let target = FarEnd::start(json_answer(200, r#"{"abstain":true}"#));
        let hook = FarEnd::start(redirect_to(&target.url("/decide")));
        let node = served_llm(
            "c31-hook",
            &upstream.url(""),
            &format!("  hooks: [gate]\n{PLAIN_POOL}"),
        )
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&format!(
            "hooks:\n{}",
            webrequest_gate("gate", &hook.url("/decide"), "")
        ))
        .boot();
        let key = mint(&node, "c31-hook", &[POOL]);

        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat(POOL, "hi"),
        );

        assert!(
            !hook.requests().is_empty(),
            "the hook was asked and answered the redirect"
        );
        assert!(
            !(200..400).contains(&reply.status),
            "a hook's redirect is a failure (on_error: reject refuses the call): {} {}",
            reply.status,
            reply.text()
        );
        assert_eq!(
            upstream.posts("chat/completions"),
            0,
            "a call whose gate failed reached the provider"
        );
        assert_eq!(
            target.connections(),
            0,
            "the redirect target was dialled: the hook's redirect was followed"
        );
    }

    // ------------------------------------------------------------------------------------------------
    // C32
    // ------------------------------------------------------------------------------------------------

    #[test]
    fn c32_a_hook_payload_holds_no_secret_and_no_prompt_without_its_grant() {
        let upstream = Scripted::start(200, &chat_answer(3, 2));
        let abstain = json_answer(200, r#"{"abstain":true}"#);
        let open = FarEnd::start(abstain.clone());
        let granted = FarEnd::start(abstain);
        let node = Deployment::new("c32-hook-payload")
            .keyless_provider("mock", "openai", &upstream.url(""))
            // Keyed, over loopback plaintext under the `pools:` acceptance: its credential is
            // resolved and, as docs/configuration.md:2124 admits, presented in clear only under
            // that acceptance.
            .provider("shut", "openai", &upstream.url(""))
            .env("MOCK_KEY", PROVIDER_CREDENTIAL)
            .section(&format!(
                "pools:\n  models:\n    test-model:\n      provider: mock\n    locked-model:\n      \
                 provider: shut\n{LLM_PLAINTEXT}  hooks: [open, granted]\n{PLAIN_POOL}  \
                 locked:\n    members:\n      - {{ model: locked-model }}\n",
            ))
            .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
            .section(&format!(
                "hooks:\n{}{}",
                webrequest_gate("open", &open.url("/decide"), ""),
                webrequest_gate(
                    "granted",
                    &granted.url("/decide"),
                    "    prompt: ro\n    user: ro\n"
                )
            ))
            .boot();
        let key = mint(&node, "c32-caller", &[POOL, "locked"]);

        let served = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat(POOL, PROMPT_WITNESS),
        );
        assert_eq!(served.status, 200, "the served call: {}", served.text());
        // The keyed member's unit, so a provider credential is resolved while its hooks are asked.
        // docs/configuration.md:2124: "A credential sent in clear to a loopback address is admitted
        // only under that acceptance (`accept: plaintext`)": this deployment carries it, so it serves.
        let locked = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            &chat("locked", PROMPT_WITNESS),
        );
        assert_eq!(
            locked.status,
            200,
            "a keyed loopback member under `accept: plaintext` is admitted: {}",
            locked.text()
        );

        let (open_sent, granted_sent) = (open.requests(), granted.requests());
        assert!(!open_sent.is_empty(), "the ungranted hook was asked");
        assert!(!granted_sent.is_empty(), "the granted hook was asked");

        for (hook, sent) in [("open", &open_sent), ("granted", &granted_sent)] {
            for payload in sent {
                let shown = String::from_utf8_lossy(payload);
                assert_eq!(
                    secret_run_in(payload, key.token.as_bytes()),
                    None,
                    "the caller's key is in the {hook} hook's payload:\n{shown}"
                );
                assert_eq!(
                    secret_run_in(payload, PROVIDER_CREDENTIAL.as_bytes()),
                    None,
                    "the provider credential is in the {hook} hook's payload:\n{shown}"
                );
            }
        }
        for payload in &open_sent {
            assert!(
                !payload
                    .windows(PROMPT_WITNESS.len())
                    .any(|w| w == PROMPT_WITNESS.as_bytes()),
                "a hook without the prompt grant was sent the prompt:\n{}",
                String::from_utf8_lossy(payload)
            );
            // docs/hooks.md:234-239: "never caller identity" unless `user: ro` (the key's id/name).
            for witness in [key.id.as_bytes(), b"c32-caller".as_slice()] {
                assert_eq!(
                    secret_run_in(payload, witness),
                    None,
                    "a hook without the user grant was sent the caller's identity:\n{}",
                    String::from_utf8_lossy(payload)
                );
            }
        }
        // The control: the same far end reads a whole payload, and the grant is what adds the prompt.
        assert!(
            granted_sent.iter().any(|payload| payload
                .windows(PROMPT_WITNESS.len())
                .any(|w| w == PROMPT_WITNESS.as_bytes())),
            "the hook granted `prompt: ro` was never sent the prompt: {:?}",
            granted_sent
                .iter()
                .map(|payload| String::from_utf8_lossy(payload).into_owned())
                .collect::<Vec<_>>()
        );
    }
}
