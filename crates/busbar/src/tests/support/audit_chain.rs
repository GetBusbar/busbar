// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORED AUDIT CHAIN, VERIFIED AS A THIRD PARTY WOULD (test support): what a served
//! deployment publishes at `GET /api/v1/admin/audit/keys`, `/audit/head` and `/audit/range`, read
//! in full and checked end to end without the node's help: every line's fingerprint recomputes
//! from its published fields (`docs/audit-link-v1.md`, the field table read from the page itself),
//! the lines link by `prev_hash` without a gap, every page stamp's Ed25519 signature verifies
//! under a published key (or a notary key a published key certified), and each stamp's fingerprint
//! is the line it ends at. A test asserts "the chain verifies after a restart" with
//! [`verify_served_chain`].
//!
//! The rules are the third-party verifier of `dist/default/tests/e2e_audit_and_egress_promised.rs`
//! (C19), carried here so a `crates/busbar` test reaches them: that one lives inline in an
//! integration test and cannot be shared. Crypto is the TLS library's (SHA-256, webpki Ed25519),
//! not the node's. The offline tool (`busbar-kernel-audit`, bin `busbar-audit-verify`, rules in
//! `busbar_kernel_audit::linked_walk`) is a binary whose module tests name its own crate root, so
//! it cannot be compiled into this crate.
//!
//! Lines no signed page stamp covers yet are not an error here: they are listed in
//! [`Verified::unvouched`] (the node stamps on its own cadence; a dead predecessor's tail is
//! stamped by the next process's predecessor sealer, which the served fixture does not run). A
//! test that needs every line vouched for asks [`Verified::fully_vouched`].

use std::collections::BTreeMap;
use std::net::SocketAddr;

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

/// The link line's recipe name (`docs/audit-link-v1.md`).
pub(crate) const LINK_V1: &str = "busbar.audit.link.v1";
/// The certificate line's record domain (`docs/audit-link-v1.md`, "Certificate line").
const NOTARY_RECORD: &str = "busbar.audit.notary_delegation.record.v1";
/// What a certificate's signature is over.
const NOTARY_SIGNED: &str = "busbar.audit.notary_delegation.v1";
/// What a page stamp's signature is over.
const STAMP_SIGNED: &str = "busbar.audit.stamp.v1";

/// SHA-256, streamed, from the TLS library's provider.
struct Sha256(Box<dyn rustls::crypto::hash::Context>);

impl Sha256 {
    fn new() -> Sha256 {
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
    fn frame(&mut self, bytes: &[u8]) {
        self.0.update(&(bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }

    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn finish(self) -> [u8; 32] {
        let out = self.0.finish();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(out.as_ref());
        digest
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finish()
}

/// Strict Ed25519 verification by the TLS library's verifier (webpki's `ED25519`).
fn ed25519_verifies(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .filter(|(scheme, _)| *scheme == rustls::SignatureScheme::ED25519)
        .flat_map(|(_, algorithms)| algorithms.iter())
        .any(|algorithm| {
            algorithm
                .verify_signature(public_key, message, signature)
                .is_ok()
        })
}

/// A field's framing, as the page's kind column states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Number,
    Bytes32,
}

/// One row of the published field table.
#[derive(Debug, Clone)]
struct Field {
    name: String,
    kind: Kind,
    /// The tail the row belongs to, framed only when the line carries the tail's first field.
    tail: Option<String>,
}

/// The link line's field table, in position order, read from the published page itself.
fn link_v1_fields() -> Result<Vec<Field>, String> {
    let page = include_str!("../../../../../docs/audit-link-v1.md");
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
            other => {
                return Err(format!(
                    "the page states an unknown kind `{other}` for `{name}`"
                ))
            }
        };
        let tail = (cells.len() > 5 && !cells[4].is_empty()).then(|| cells[4].to_owned());
        if position != fields.len() + 1 {
            return Err(format!("the page's positions have a gap at `{name}`"));
        }
        fields.push(Field {
            name: name.to_owned(),
            kind,
            tail,
        });
    }
    if fields.last().map(|field| field.name.as_str()) != Some("prev_hash") {
        return Err(format!(
            "the page's table does not end with the link: {fields:?}"
        ));
    }
    Ok(fields)
}

fn text<'v>(value: &'v Value, name: &str) -> Result<&'v str, String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{name}` is not published as text: {value}"))
}

fn integer(value: &Value, name: &str) -> Result<u64, String> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{name}` is not published as an integer: {value}"))
}

/// Canonical decimal text: digits only, no leading zero.
fn canonical(text: &str, name: &str) -> Result<u64, String> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!("`{name}` is not canonical decimal: {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("`{name}` exceeds u64: {text}"))
}

fn decimal(value: &Value, name: &str) -> Result<u64, String> {
    canonical(text(value, name)?, name)
}

/// A position published as decimal text (a line) or a JSON integer.
fn position(value: &Value, name: &str) -> Result<u64, String> {
    decimal(value, name).or_else(|_| integer(value, name))
}

fn lower_hex(text: &str, name: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("`{name}` is not lowercase hex: {text:?}"));
    }
    hex::decode(text).map_err(|e| format!("`{name}`: {e}"))
}

/// 32 bytes of lowercase hex, or 32 zero bytes for the empty text (genesis).
fn bytes32(text: &str, name: &str) -> Result<[u8; 32], String> {
    if text.is_empty() {
        return Ok([0u8; 32]);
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
fn link_v1_fingerprint(fields: &[Field], line: &Value) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    let mut at = 0;
    while at < fields.len() {
        let field = &fields[at];
        if let Some(tail) = &field.tail {
            let first = fields
                .iter()
                .find(|other| other.tail.as_ref() == Some(tail))
                .ok_or_else(|| format!("the tail `{tail}` has no first field"))?;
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

/// A number a certificate line publishes: a JSON integer or canonical decimal text.
fn cert_number(value: &Value, name: &str) -> Result<u64, String> {
    match value.get(name).and_then(Value::as_u64) {
        Some(n) => Ok(n),
        None => decimal(value, name),
    }
}

/// A certificate line's fingerprint (`docs/audit-link-v1.md`, "Certificate line").
fn notary_fingerprint(line: &Value) -> Result<[u8; 32], String> {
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
pub(crate) fn published_keys(page: &Value) -> Result<BTreeMap<String, Vec<u8>>, String> {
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
pub(crate) struct Window {
    pub(crate) records: Vec<Value>,
    pub(crate) cover: Vec<Value>,
    pub(crate) stamps: Vec<Value>,
    pub(crate) certs: Vec<Value>,
}

/// A verified chain window.
#[derive(Debug)]
pub(crate) struct Verified {
    /// Every walked line (requested and cover), by position: each recomputes and links.
    pub(crate) lines: BTreeMap<u64, Value>,
    /// Requested positions no signed page stamp covers yet.
    pub(crate) unvouched: Vec<u64>,
}

impl Verified {
    /// This window, if a signed page stamp covers every requested line.
    pub(crate) fn fully_vouched(self) -> Result<Self, String> {
        match self.unvouched.first() {
            None => Ok(self),
            Some(seq) => Err(format!(
                "line {seq} is not yet vouched for by a signed page stamp ({} unvouched)",
                self.unvouched.len()
            )),
        }
    }
}

/// Verify `from..=to` of `window` under the published `keys`: every walked line's fingerprint
/// recomputes, the lines are contiguous and link, every non-break page stamp is signed by a
/// published (or certified) key and names the fingerprint of the line it ends at. Requested lines
/// no stamp covers are reported, not refused.
pub(crate) fn verify_window(
    keys: &BTreeMap<String, Vec<u8>>,
    window: &Window,
    from: u64,
    to: u64,
) -> Result<Verified, String> {
    let fields = link_v1_fields()?;
    let mut lines: BTreeMap<u64, Value> = BTreeMap::new();
    for line in window.records.iter().chain(&window.cover) {
        lines.insert(position(line, "seq")?, line.clone());
    }
    for seq in from..=to {
        if !window
            .records
            .iter()
            .any(|line| position(line, "seq").ok() == Some(seq))
        {
            return Err(format!("the window lacks requested line {seq}"));
        }
    }
    let mut previous: Option<(u64, String)> = None;
    for (seq, line) in &lines {
        let computed = match text(line, "recipe")? {
            LINK_V1 => link_v1_fingerprint(&fields, line)?,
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
        let (node, first, last) = (
            integer(stamp, "node")?,
            integer(stamp, "from")?,
            integer(stamp, "to")?,
        );
        if let Some(end) = lines.get(&last) {
            if text(end, "hash")? != text(stamp, "fingerprint")? {
                return Err(format!(
                    "a stamp's fingerprint is not line {last}'s: {stamp}"
                ));
            }
            vouched.push((node, first, last));
        }
    }
    let mut unvouched = Vec::new();
    for seq in from..=to {
        let node = position(&lines[&seq], "node")?;
        if !vouched
            .iter()
            .any(|(by, first, last)| *by == node && *first <= seq && seq <= *last)
        {
            unvouched.push(seq);
        }
    }
    Ok(Verified { lines, unvouched })
}

/// One admin read of the deployment at `admin`, as JSON.
async fn admin_json(
    client: &reqwest::Client,
    admin: SocketAddr,
    operator: &str,
    path: &str,
) -> Result<Value, String> {
    let response = client
        .get(format!("http://{admin}{path}"))
        .bearer_auth(operator)
        .send()
        .await
        .map_err(|e| format!("GET {path}: {e}"))?;
    let status = response.status().as_u16();
    let body = response
        .bytes()
        .await
        .map_err(|e| format!("GET {path} body: {e}"))?;
    if status != 200 {
        return Err(format!(
            "GET {path} answered {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    busbar_contract::json::parse_value(&body[..]).map_err(|e| format!("GET {path}: {e:?}"))
}

/// The three reads of the chain: the published keys, the tip's position (0 for an empty chain),
/// and every page of the range `1..=tip`.
pub(crate) async fn read_chain(
    admin: SocketAddr,
    operator: &str,
) -> Result<(BTreeMap<String, Vec<u8>>, u64, Window), String> {
    let client = reqwest::Client::new();
    let keys =
        published_keys(&admin_json(&client, admin, operator, "/api/v1/admin/audit/keys").await?)?;
    let head = admin_json(&client, admin, operator, "/api/v1/admin/audit/head").await?;
    let Some(tip) = head["head"]["seq"].as_u64() else {
        return Ok((keys, 0, Window::default()));
    };
    let mut window = Window::default();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            None => format!("/api/v1/admin/audit/range?from=1&to={tip}"),
            Some(at) => format!("/api/v1/admin/audit/range?from=1&to={tip}&cursor={at}"),
        };
        let page = admin_json(&client, admin, operator, &path).await?;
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
            None => return Ok((keys, tip, window)),
        }
    }
}

/// THE STORED CHAIN OF THE DEPLOYMENT AT `admin`, verified end to end from genesis to its tip
/// (see the module doc). `operator` is the admin bearer token.
pub(crate) async fn verify_served_chain(
    admin: SocketAddr,
    operator: &str,
) -> Result<Verified, String> {
    let (keys, tip, window) = read_chain(admin, operator).await?;
    if tip == 0 {
        return Err("the chain has no tip yet".to_owned());
    }
    verify_window(&keys, &window, 1, tip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distribution::rig::native_admin::graceful_stop_tests as priced;
    use std::time::{Duration, Instant};

    /// A small served chain (one billable call's lines) verifies end to end once a page stamp
    /// covers it; a record with one byte changed, a broken link and a forged stamp are each
    /// refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_small_served_chain_verifies_and_a_tampered_row_does_not() {
        let store = crate::root::test_plugins::scratch("audit-chain-verify");
        let served = priced::deploy(&store).await;
        let client = reqwest::Client::new();
        let bearer = priced::mint(&client, &served).await;
        priced::chat_ok(&client, &served, &bearer).await;

        // The node stamps pages on its own cadence: read again until a stamp covers the tip.
        let deadline = Instant::now() + Duration::from_secs(30);
        let (keys, tip, window) = loop {
            #[allow(clippy::type_complexity)] // a one-off attempt result
            let attempt: Result<(BTreeMap<String, Vec<u8>>, u64, Window), String> = async {
                let (keys, tip, window) = read_chain(served.addr, priced::OPERATOR).await?;
                if tip == 0 {
                    return Err("the chain has no tip yet".to_owned());
                }
                verify_window(&keys, &window, 1, tip)?.fully_vouched()?;
                Ok((keys, tip, window))
            }
            .await;
            match attempt {
                Ok(read) => break read,
                Err(why) => {
                    assert!(
                        Instant::now() < deadline,
                        "the served chain does not verify: {why}"
                    );
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        let verified = verify_served_chain(served.addr, priced::OPERATOR)
            .await
            .expect("the whole stored chain verifies through the helper");
        assert!(
            verified.lines.contains_key(&tip),
            "the verified lines reach the tip {tip}"
        );

        // ONE BYTE CHANGED IN A RECORD: its fingerprint no longer recomputes.
        let at = window
            .records
            .iter()
            .position(|line| line["recipe"] == LINK_V1)
            .expect("a link line to change");
        let mut tampered = window.clone();
        let mut op_class = tampered.records[at]["op_class"]
            .as_str()
            .expect("a line's op_class")
            .as_bytes()
            .to_vec();
        op_class[0] ^= 0x01;
        tampered.records[at]["op_class"] =
            Value::from(String::from_utf8(op_class).expect("still text").as_str());
        let why = verify_window(&keys, &tampered, 1, tip)
            .expect_err("a record with one byte changed is refused");
        assert!(why.contains("does not recompute"), "{why}");

        // A LINE THAT NAMES ANOTHER PREDECESSOR: its own fingerprint covers `prev_hash`, so the
        // tamper is refused whichever check meets it first.
        let mut relinked = window.clone();
        let zero = "0".repeat(64);
        relinked.records[at]["prev_hash"] = Value::from(zero.as_str());
        assert!(
            verify_window(&keys, &relinked, 1, tip).is_err(),
            "a line relinked to another predecessor is refused"
        );

        // ONE BYTE CHANGED IN A STAMP'S SIGNATURE: the page is no longer vouched for.
        let mut forged = window.clone();
        let stamp = forged
            .stamps
            .iter()
            .position(|stamp| stamp["kind"] != "break")
            .expect("a page stamp to change");
        let mut signature = forged.stamps[stamp]["signature"]
            .as_str()
            .expect("a stamp's signature")
            .as_bytes()
            .to_vec();
        signature[0] = if signature[0] == b'0' { b'1' } else { b'0' };
        forged.stamps[stamp]["signature"] =
            Value::from(String::from_utf8(signature).expect("still hex").as_str());
        let why = verify_window(&keys, &forged, 1, tip)
            .expect_err("a stamp with one byte of its signature changed is refused");
        assert!(why.contains("does not verify"), "{why}");

        served.stop().await;
        let _ = std::fs::remove_dir_all(&store);
    }
}
