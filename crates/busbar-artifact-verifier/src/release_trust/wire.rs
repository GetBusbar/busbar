// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{Attest, KeysDoc, ReleaseKey, Role, Signed, Target, TargetsDoc};
use crate::verification::Verifier;
use busbar_plugin_sdk::json::{self as json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const SPEC_VERSION: &str = "0.1-provisional";

const KEYS_TYPE: &str = "busbar-keys";

const TARGETS_TYPE: &str = "targets";

/// Prefix-free ASCII domain tag (NUL-terminated) for ML-DSA-65 signatures on TUF `KeysDoc`.
pub const KEYS_MLDSA65_DOMAIN: &[u8] = b"busbar.plugin.keys.mldsa65.v1\0";

/// Prefix-free ASCII domain tag (NUL-terminated) for ML-DSA-65 signatures on TUF `TargetsDoc`.
pub const TARGETS_MLDSA65_DOMAIN: &[u8] = b"busbar.plugin.targets.mldsa65.v1\0";

/// Domain-separated message bytes signed by ML-DSA-65 for a `KeysDoc`.
#[must_use]
pub fn mldsa65_keys_preimage(signed_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(KEYS_MLDSA65_DOMAIN.len() + signed_bytes.len());
    msg.extend_from_slice(KEYS_MLDSA65_DOMAIN);
    msg.extend_from_slice(signed_bytes);
    msg
}

/// Domain-separated message bytes signed by ML-DSA-65 for a `TargetsDoc`.
#[must_use]
pub fn mldsa65_targets_preimage(signed_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TARGETS_MLDSA65_DOMAIN.len() + signed_bytes.len());
    msg.extend_from_slice(TARGETS_MLDSA65_DOMAIN);
    msg.extend_from_slice(signed_bytes);
    msg
}

/// The canonical (OLPC) bytes of a release document over the subset both sides sign: non-negative
/// integers and printable ASCII. Objects are written with keys in byte order; `\` and `"` are the
/// only escapes the subset needs. Keys holding a space, `!` or `"` are refused by
/// `in_canonical_subset`, so raw byte order equals the Python (securesystemslib) order.
/// Array and object nesting is bounded by [`json::MAX_JSON_DEPTH`], as on read.
pub fn canonical(v: &Value) -> Result<Vec<u8>, String> {
    in_canonical_subset(v, 0)?;
    let mut out = Vec::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    if let Some(items) = v.as_array() {
        out.push(b'[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_canonical(item, out)?;
        }
        out.push(b']');
    } else if let Some(map) = v.as_object() {
        let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
        out.push(b'{');
        for (i, (k, v)) in sorted.into_iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_string(k, out);
            out.push(b':');
            write_canonical(v, out)?;
        }
        out.push(b'}');
    } else if let Some(s) = v.as_str() {
        write_string(s, out);
    } else if let Some(b) = v.as_bool() {
        out.extend_from_slice(if b { b"true" } else { b"false" });
    } else if v.is_null() {
        out.extend_from_slice(b"null");
    } else {
        let n = whole(v).ok_or_else(|| format!("number {v} is not a non-negative integer"))?;
        out.extend_from_slice(n.to_string().as_bytes());
    }
    Ok(())
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        if b == b'\\' || b == b'"' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

fn in_canonical_subset(v: &Value, enclosing_containers: usize) -> Result<(), String> {
    if enclosing_containers >= json::MAX_JSON_DEPTH && (v.is_array() || v.is_object()) {
        return Err(format!("JSON nesting exceeds {}", json::MAX_JSON_DEPTH));
    }
    if let Some(items) = v.as_array() {
        for item in items {
            in_canonical_subset(item, enclosing_containers + 1)?;
        }
        return Ok(());
    }
    if let Some(map) = v.as_object() {
        for (k, member) in map {
            printable_ascii(k)?;
            // Keys are written in raw byte order; these are the only keys for which escaped-byte order
            // would differ from the Python (securesystemslib) order.
            if k.contains([' ', '!', '"']) {
                return Err(format!(
                    "key {k:?} holds a space, '!' or '\"', outside the canonical key set"
                ));
            }
            in_canonical_subset(member, enclosing_containers + 1)?;
        }
        return Ok(());
    }
    if let Some(s) = v.as_str() {
        return printable_ascii(s);
    }
    if v.is_number() && whole(v).is_none() {
        return Err(format!("number {v} is not a non-negative integer"));
    }
    Ok(())
}

/// A non-negative integer. A number read from a document keeps its lexeme, and it counts only
/// when that lexeme is a `u64` (as exact numbers always read here: `1.0`, `1e2` and `-0` are
/// not); a number built in code is read as its value.
fn whole(v: &Value) -> Option<u64> {
    match v.as_number() {
        Some(num) => num.as_str().parse().ok(),
        None => None,
    }
}

fn printable_ascii(s: &str) -> Result<(), String> {
    match s.chars().find(|c| !(' '..='~').contains(c)) {
        Some(c) => Err(format!(
            "string {s:?} holds {c:?}, outside printable ASCII (the canonical subset)"
        )),
        None => Ok(()),
    }
}

pub fn key_object(key: &ReleaseKey) -> Value {
    let (keytype, scheme, public) = match key {
        ReleaseKey::Ed25519(k) => ("ed25519", "ed25519", hex::encode(k.as_bytes())),
        ReleaseKey::P256(point) => ("ecdsa", "ecdsa-sha2-nistp256", hex::encode(point)),
        ReleaseKey::MlDsa65(pk) => ("mldsa65", "mldsa-65", hex::encode(pk.as_slice())),
    };
    json::json!({"keytype": keytype, "scheme": scheme, "keyval": {"public": public}})
}

pub fn key_id(key: &ReleaseKey) -> String {
    let bytes = canonical(&key_object(key)).expect("a key object is in the canonical subset");
    crate::sign::sha256_hex(&bytes)
}

#[doc(hidden)]
pub fn read_key_object(
    verifier: &Verifier<'_>,
    v: &Value,
) -> crate::verification::Result<ReleaseKey> {
    let obj = v.as_object().ok_or("a key is not an object")?;
    only_fields(obj, &["keytype", "scheme", "keyval"], "key")?;
    let keytype = str_field(obj, "keytype")?;
    let scheme = str_field(obj, "scheme")?;
    let keyval = obj
        .get("keyval")
        .and_then(Value::as_object)
        .ok_or("a key has no keyval object")?;
    only_fields(keyval, &["public"], "keyval")?;
    let public = str_field(keyval, "public")?;
    match (keytype, scheme) {
        ("ed25519", "ed25519") => verifier.public_key_from_hex(public).map(ReleaseKey::Ed25519),
        ("ecdsa", "ecdsa-sha2-nistp256") => p256_from_hex_guarded(verifier, public),
        ("mldsa65", "mldsa-65") => mldsa65_from_hex_guarded(verifier, public),
        _ => Err(format!("key type '{keytype}' with scheme '{scheme}' is not one this build verifies (ed25519/ed25519, ecdsa/ecdsa-sha2-nistp256, mldsa65/mldsa-65)").into()),
    }
}

pub(crate) fn mldsa65_from_hex_guarded(
    verifier: &Verifier<'_>,
    s: &str,
) -> crate::verification::Result<ReleaseKey> {
    let trimmed = s.trim();
    let expected_hex_len = busbar_crypto::mldsa65::PUBLIC_KEY_LEN * 2;
    if trimmed.len() != expected_hex_len
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "mldsa65 public key must be {expected_hex_len} lowercase hex digits ({} bytes)",
            busbar_crypto::mldsa65::PUBLIC_KEY_LEN
        )
        .into());
    }
    let bytes =
        hex::decode(trimmed).map_err(|e| format!("mldsa65 public key not valid hex: {e}"))?;
    let key: Box<[u8; busbar_crypto::mldsa65::PUBLIC_KEY_LEN]> = bytes
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "mldsa65 public key length mismatch")?;
    Verifier::primitive(verifier.crypto.validate_mldsa65(&key))?;
    Ok(ReleaseKey::MlDsa65(key))
}

pub(crate) fn p256_from_hex_guarded(
    verifier: &Verifier<'_>,
    s: &str,
) -> crate::verification::Result<ReleaseKey> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("p256 public key not valid hex: {e}"))?;
    let point: [u8; 65] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "p256 public key must be the 65-byte uncompressed SEC1 point, got {} bytes",
            bytes.len()
        )
    })?;
    if point[0] != 4 {
        return Err("p256 public key is not an uncompressed SEC1 point (04 || x || y)".into());
    }
    Verifier::primitive(verifier.crypto.validate_p256(&point))?;
    Ok(ReleaseKey::P256(point))
}

/// Strict verification; provider failures remain distinct from invalid signatures.
pub fn verify(
    key: &ReleaseKey,
    msg: &[u8],
    sig: &[u8],
) -> Result<bool, busbar_crypto::verification::Failure> {
    Verifier::unrestricted().verify(key, msg, sig)
}

type KeyedSigs = Vec<(String, Vec<u8>)>;

pub type SealBytes = (Vec<u8>, Vec<u8>);

fn read_envelope(bytes: &[u8], what: &str) -> Result<(Value, Vec<u8>, KeyedSigs), String> {
    let mut v = json::parse_value(bytes).map_err(|e| format!("the {what} is not JSON: {e}"))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| format!("the {what} is not an object"))?;
    if let Some(k) = obj
        .iter()
        .map(|(k, _)| k)
        .find(|k| *k != "signed" && *k != "signatures")
    {
        return Err(format!(
            "the {what} envelope has an unknown field '{}'",
            crate::refusal::diagnostic_label(k)
        ));
    }
    let signed = obj
        .remove("signed")
        .ok_or_else(|| format!("the {what} has no `signed`"))?;
    let signed_bytes = canonical(&signed).map_err(|e| format!("the {what}: {e}"))?;
    let mut sigs = Vec::new();
    for s in obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the {what} has no `signatures` list"))?
    {
        let signature = s
            .as_object()
            .ok_or_else(|| format!("a {what} signature is not an object"))?;
        only_fields(signature, &["keyid", "sig"], "signature")?;
        let keyid = str_field(signature, "keyid")?;
        let sig = str_field(signature, "sig")?;
        let sig = hex::decode(sig).map_err(|e| format!("a {what} signature is not hex: {e}"))?;
        sigs.push((keyid.to_string(), sig));
    }
    Ok((signed, signed_bytes, sigs))
}

pub fn write_envelope(signed: &Value, sigs: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    // Count the envelope's object before cloning the signed value.
    in_canonical_subset(signed, 1)?;
    let signatures: Vec<Value> = sigs
        .iter()
        .map(|(id, s)| json::json!({"keyid": id, "sig": hex::encode(s)}))
        .collect();
    let mut envelope = Map::new();
    envelope.insert("signed".to_owned(), signed.clone());
    envelope.insert("signatures".to_owned(), Value::Array(signatures));
    canonical(&Value::Object(envelope))
}

fn str_field<'v>(obj: &'v Map, k: &str) -> Result<&'v str, String> {
    obj.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{k}` is missing or not a string"))
}

fn u64_field(obj: &Map, k: &str) -> Result<u64, String> {
    obj.get(k)
        .and_then(whole)
        .ok_or_else(|| format!("`{k}` is missing or not a non-negative integer"))
}

fn only_fields(obj: &Map, known: &[&str], what: &str) -> Result<(), String> {
    match obj
        .iter()
        .map(|(k, _)| k.as_str())
        .find(|k| !known.contains(k))
    {
        Some(k) => Err(format!(
            "the {what} has an unknown field '{}'",
            crate::refusal::diagnostic_label(k)
        )),
        None => Ok(()),
    }
}

fn header(obj: &Map, ty: &str) -> Result<(u64, u64), String> {
    if str_field(obj, "_type")? != ty {
        return Err(format!("`_type` is not '{ty}'"));
    }
    let spec = str_field(obj, "spec_version")?;
    if spec != SPEC_VERSION {
        return Err(format!(
            "`spec_version` is '{spec}'; this build reads '{SPEC_VERSION}'"
        ));
    }
    Ok((
        u64_field(obj, "version")?,
        parse_time(str_field(obj, "expires")?)?,
    ))
}

pub fn read_keys(bytes: &[u8]) -> Result<Signed<KeysDoc>, String> {
    Verifier::unrestricted()
        .read_keys(bytes)
        .map_err(|error| error.to_string())
}

pub(crate) fn read_keys_guarded(
    verifier: &Verifier<'_>,
    bytes: &[u8],
) -> crate::verification::Result<Signed<KeysDoc>> {
    let (signed, signed_bytes, signatures) = read_envelope(bytes, "keys document")?;
    let obj = signed.as_object().ok_or("`signed` is not an object")?;
    only_fields(
        obj,
        &[
            "_type",
            "spec_version",
            "version",
            "expires",
            "keys",
            "roles",
            "revocations",
        ],
        "keys document",
    )?;
    let (version, expires) = header(obj, KEYS_TYPE)?;
    let mut keys = BTreeMap::new();
    for (id, k) in obj
        .get("keys")
        .and_then(Value::as_object)
        .ok_or("`keys` is not an object")?
    {
        let key = read_key_object(verifier, k)
            .map_err(|e| e.map_refused(|e| format!("key {id}: {e}")))?;
        if verifier.key_id(&key)? != *id {
            return Err(format!("key {id} is listed under an id that is not its own").into());
        }
        keys.insert(id.to_string(), key);
    }
    let mut roles = BTreeMap::new();
    for (name, r) in obj
        .get("roles")
        .and_then(Value::as_object)
        .ok_or("`roles` is not an object")?
    {
        let r = r
            .as_object()
            .ok_or_else(|| format!("role {name} is not an object"))?;
        only_fields(r, &["keyids", "threshold"], "role")?;
        let keyids: Vec<String> = r
            .get("keyids")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("role {name} has no keyids list"))?
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or_else(|| format!("role {name} has a keyid that is not a string"))?;
        let threshold = u64_field(r, "threshold")?;
        roles.insert(name.to_string(), Role { keyids, threshold });
    }
    let (mut revoked_keyids, mut revoked_digests) = (BTreeSet::new(), BTreeMap::new());
    if let Some(rev) = obj.get("revocations") {
        let rev = rev.as_object().ok_or("`revocations` is not an object")?;
        only_fields(rev, &["keyids", "digests"], "revocations")?;
        if let Some(ids) = rev.get("keyids") {
            for id in ids.as_array().ok_or("revocations.keyids is not a list")? {
                revoked_keyids.insert(
                    id.as_str()
                        .ok_or("a revoked keyid is not a string")?
                        .to_string(),
                );
            }
        }
        if let Some(digests) = rev.get("digests") {
            for (d, why) in digests
                .as_object()
                .ok_or("revocations.digests is not an object")?
            {
                let why = why.as_str().ok_or("a revocation reason is not a string")?;
                revoked_digests.insert(d.to_ascii_lowercase(), why.to_string());
            }
        }
    }
    Ok(Signed {
        doc: KeysDoc {
            version,
            expires,
            keys,
            roles,
            revoked_keyids,
            revoked_digests,
        },
        signed_bytes,
        signatures,
    })
}

pub fn read_targets(bytes: &[u8]) -> Result<Signed<TargetsDoc>, String> {
    let (signed, signed_bytes, signatures) = read_envelope(bytes, "release manifest")?;
    let obj = signed.as_object().ok_or("`signed` is not an object")?;
    only_fields(
        obj,
        &[
            "_type",
            "spec_version",
            "version",
            "expires",
            "role",
            "targets",
        ],
        "release manifest",
    )?;
    let (version, expires) = header(obj, TARGETS_TYPE)?;
    let role = str_field(obj, "role")?.to_string();
    let mut targets = Vec::new();
    // In path order, as the document's own order is not signed (the canonical form sorts it).
    let by_path: BTreeMap<&str, &Value> = obj
        .get("targets")
        .and_then(Value::as_object)
        .ok_or("`targets` is not an object")?
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    for (path, t) in by_path {
        let t = t
            .as_object()
            .ok_or_else(|| format!("target {path} is not an object"))?;
        only_fields(t, &["length", "hashes", "custom"], "target")?;
        let custom = t
            .get("custom")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("target {path} has no custom"))?;
        only_fields(
            custom,
            &["name", "version", "target", "attest"],
            "target custom",
        )?;
        let (name, version, target) = (
            str_field(custom, "name")?,
            str_field(custom, "version")?,
            str_field(custom, "target")?,
        );
        if *path != format!("{name}/{version}/{target}") {
            return Err(format!(
                "target {path} is not named <name>/<version>/<target> of its custom"
            ));
        }
        let hashes = t
            .get("hashes")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("target {path} has no hashes object"))?;
        only_fields(hashes, &["sha256"], "target hashes")?;
        let sha256 = str_field(hashes, "sha256")?;
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!(
                "target {path}'s sha256 is not 64 lowercase hex digits"
            ));
        }
        targets.push(Target {
            name: name.to_string(),
            version: version.to_string(),
            target: target.to_string(),
            sha256: sha256.to_string(),
            length: u64_field(t, "length")?,
            attest: custom
                .get("attest")
                .map(read_attest)
                .transpose()
                .map_err(|e| format!("target {path}: {e}"))?,
        });
    }
    Ok(Signed {
        doc: TargetsDoc {
            role,
            version,
            expires,
            targets,
        },
        signed_bytes,
        signatures,
    })
}

pub fn keys_signed(doc: &KeysDoc) -> Value {
    let mut keys = Map::new();
    for (id, k) in &doc.keys {
        keys.insert(id.clone(), key_object(k));
    }
    let mut roles = Map::new();
    for (n, r) in &doc.roles {
        roles.insert(
            n.clone(),
            json::json!({"keyids": r.keyids, "threshold": r.threshold}),
        );
    }
    json::json!({
        "_type": KEYS_TYPE,
        "spec_version": SPEC_VERSION,
        "version": doc.version,
        "expires": format_time(doc.expires),
        "keys": keys,
        "roles": roles,
        "revocations": {"keyids": doc.revoked_keyids, "digests": doc.revoked_digests},
    })
}

pub fn targets_signed(doc: &TargetsDoc) -> Value {
    let mut targets = Map::new();
    for t in &doc.targets {
        targets.insert(
            format!("{}/{}/{}", t.name, t.version, t.target),
            json::json!({
                "length": t.length,
                "hashes": {"sha256": t.sha256},
                "custom": target_custom(t),
            }),
        );
    }
    json::json!({
        "_type": TARGETS_TYPE,
        "spec_version": SPEC_VERSION,
        "version": doc.version,
        "expires": format_time(doc.expires),
        "role": doc.role,
        "targets": targets,
    })
}

/// The release-document time grammar, `YYYY-MM-DDTHH:MM:SSZ` (DEPENDENCY-LADDER C10, on `time`).
const RELEASE_TIME: time::format_description::StaticFormatDescription =
    time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");

pub fn parse_time(s: &str) -> Result<u64, String> {
    let bad = || format!("time '{s}' is not YYYY-MM-DDTHH:MM:SSZ");
    // `[year]` also takes a leading sign; the grammar is exactly twenty bytes, which refuses it.
    if s.len() != 20 {
        return Err(bad());
    }
    let at = time::PrimitiveDateTime::parse(s, RELEASE_TIME).map_err(|_| bad())?;
    u64::try_from(at.assume_utc().unix_timestamp()).map_err(|_| bad())
}

pub fn format_time(t: u64) -> String {
    crate::metadata::civil::rfc3339_from_secs(t)
}

pub const SEAL_PREFIX: &str = "seal:";

pub fn write_seal(keys: &[u8], targets: &[u8]) -> Result<String, String> {
    let keys = json::parse_value(keys).map_err(|e| format!("keys document: {e}"))?;
    let targets = json::parse_value(targets).map_err(|e| format!("release manifest: {e}"))?;
    let mut seal = Map::new();
    seal.insert("keys".to_owned(), keys);
    seal.insert("targets".to_owned(), targets);
    let body = canonical(&Value::Object(seal))?;
    Ok(format!(
        "{SEAL_PREFIX}{}",
        String::from_utf8(body).expect("canonical bytes are ASCII")
    ))
}

pub fn read_seal(signature: &str) -> Option<Result<SealBytes, String>> {
    let body = signature.trim().strip_prefix(SEAL_PREFIX)?;
    Some((|| {
        let v =
            json::parse_value(body.as_bytes()).map_err(|e| format!("the seal is not JSON: {e}"))?;
        let obj = v.as_object().ok_or("the seal is not an object")?;
        only_fields(obj, &["keys", "targets"], "seal")?;
        let doc = |k: &str| -> Result<Vec<u8>, String> {
            let d = obj.get(k).ok_or_else(|| format!("the seal has no `{k}`"))?;
            json::to_vec(d).map_err(|e| e.to_string())
        };
        Ok((doc("keys")?, doc("targets")?))
    })())
}

#[cfg(any(test, feature = "test-support"))]
pub fn sealed_keys_version(signature: &str) -> Option<u64> {
    let (keys, _) = read_seal(signature)?.ok()?;
    let v = json::parse_value(&keys).ok()?;
    whole(v.get("signed")?.get("version")?)
}

fn target_custom(t: &Target) -> Value {
    let mut custom = Map::new();
    custom.insert("name".to_owned(), Value::from(t.name.as_str()));
    custom.insert("version".to_owned(), Value::from(t.version.as_str()));
    custom.insert("target".to_owned(), Value::from(t.target.as_str()));
    if let Some(attest) = &t.attest {
        custom.insert("attest".to_owned(), attest_value(attest));
    }
    Value::Object(custom)
}

/// The `attest` object of a target's `custom`, as [`read_attest`] reads it.
pub fn attest_value(attest: &Attest) -> Value {
    let mut gates = Map::new();
    for (gate, commit) in &attest.gates {
        gates.insert(gate.clone(), Value::from(commit.as_str()));
    }
    json::json!({"backend": attest.backend, "gates": gates})
}

/// A target's `attest` object: `{"backend": <name>, "gates": {<gate>: <commit>, ...}}`. The
/// backend is `[a-z0-9-]`, 1..=8 bytes (`busbar_crypto::BACKEND` spelling); a gate name is
/// `[a-z0-9-]`, 1..=32 bytes; a commit is exactly 40 lowercase hex digits; the gate map is not
/// empty. Any other field is refused, as everywhere in the format.
pub fn read_attest(v: &Value) -> Result<Attest, String> {
    let obj = v.as_object().ok_or("`attest` is not an object")?;
    only_fields(obj, &["backend", "gates"], "attest")?;
    let backend = str_field(obj, "backend")?;
    if !word(backend, 8) {
        return Err(format!(
            "attest backend '{backend}' is not 1-8 bytes of [a-z0-9-]"
        ));
    }
    let mut gates = BTreeMap::new();
    for (gate, commit) in obj
        .get("gates")
        .and_then(Value::as_object)
        .ok_or("attest `gates` is not an object")?
    {
        if !word(gate, 32) {
            return Err(format!(
                "attest gate '{gate}' is not 1-32 bytes of [a-z0-9-]"
            ));
        }
        let commit = commit
            .as_str()
            .ok_or_else(|| format!("attest gate '{gate}' commit is not a string"))?;
        if commit.len() != 40
            || !commit
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!(
                "attest gate '{gate}' commit is not 40 lowercase hex digits"
            ));
        }
        gates.insert(gate.to_string(), commit.to_string());
    }
    if gates.is_empty() {
        return Err("attest `gates` names no gate".to_string());
    }
    Ok(Attest {
        backend: backend.to_string(),
        gates,
    })
}

fn word(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(wrappers: usize, mut value: Value) -> Value {
        for index in 0..wrappers {
            value = if index % 2 == 0 {
                Value::Array(vec![value])
            } else {
                let mut object = Map::new();
                object.insert("value".to_owned(), value);
                Value::Object(object)
            };
        }
        value
    }

    #[test]
    fn canonical_counts_arrays_and_objects_but_not_scalars() {
        let limit = json::MAX_JSON_DEPTH;
        assert_eq!(canonical(&json::json!(null)).unwrap(), b"null");

        for leaf in [json::json!(true), json::json!([]), json::json!({})] {
            let leaf_depth = usize::from(leaf.is_array() || leaf.is_object());
            let at_limit = nested(limit - leaf_depth, leaf.clone());
            let bytes = canonical(&at_limit).unwrap();
            assert!(json::exceeds_max_depth(&bytes, limit - 1));
            assert!(!json::exceeds_max_depth(&bytes, limit));

            let over_limit = nested(limit + 1 - leaf_depth, leaf);
            assert_eq!(
                canonical(&over_limit).unwrap_err(),
                format!("JSON nesting exceeds {limit}")
            );
        }
    }

    #[test]
    fn write_envelope_reserves_one_container_for_the_envelope() {
        let limit = json::MAX_JSON_DEPTH;
        let signed = nested(limit - 1, json::json!(true));
        let signatures = [("key".to_owned(), vec![0])];
        let bytes = write_envelope(&signed, &signatures).unwrap();
        assert!(json::exceeds_max_depth(&bytes, limit - 1));
        assert!(!json::exceeds_max_depth(&bytes, limit));
        let signed_bytes = canonical(&signed).unwrap();
        assert_eq!(
            bytes,
            [
                br#"{"signatures":[{"keyid":"key","sig":"00"}],"signed":"#.as_slice(),
                &signed_bytes,
                b"}",
            ]
            .concat()
        );

        let at_limit = nested(limit, json::json!(true));
        assert_eq!(
            write_envelope(&at_limit, &[]).unwrap_err(),
            format!("JSON nesting exceeds {limit}")
        );
    }
}
