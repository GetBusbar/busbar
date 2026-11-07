// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Signed Ed25519 credentials: stored-key tokens (`bbk_`) and stateless delegated tokens (`bbd_`).
//!
//! Signature verification always runs before claim checks; verification failures never reveal which check failed.
//! `auth.signing_key` signs and verifies. A key of `auth.signing_keys_verify_only` signs nothing: during a rotation it
//! verifies delegates, opens what the Store holds sealed under it and reads the audit cursors made with it.

use std::fmt::Write as _;

use busbar_crypto::ed25519::{SigningKey, VerifyingKey};
use busbar_crypto::HmacSha256Key;
use busbar_host::errors::quote_into;
use busbar_plugin_sdk::codec::{base64url_decode, hex_lower, push_base64url};
use busbar_plugin_sdk::yaml::{self, prelude::*};

pub const TOO_LARGE: &str = "delegated token too large";
pub const UNSIGNED: &str = "delegate signer unavailable";
pub const KEY_PREFIX: &str = "bbk_";
pub const DELEGATE_PREFIX: &str = "bbd_";
const KID: &str = "k1";
const DELEGATE_LABEL: &[u8] = b"busbar/delegate/v1";
const DELEGATE_ID_LABEL: &[u8] = b"busbar/delegate-id/v1";
const ENGINE_IDENTITY_LABEL: &[u8] = b"busbar/engine-identity/v1";
const DELEGATE_VERSION: u64 = 1;
// Verified before decode; token id layout: exp (8) ‖ random (12) ‖ root_tag (10) ‖ lineage_tag (10).
const DELEGATE_MAX: usize = 4096;
const DELEGATE_CHAIN_MAX: usize = 2;
const DELEGATE_ID_PREFIX: &str = "dt_";
const ID_BODY: usize = 20;
const ID_TAG: usize = 10;
const DELEGATE_ID_LEN: usize = ID_BODY + 2 * ID_TAG;
// Unknown claims fail closed.
const DELEGATE_CLAIMS: [&str; 12] = [
    "v", "sub", "g", "j", "ch", "sc", "a", "iat", "exp", "c", "kid", "via",
];

/// Verified claims from a stored-key (`bbk_`) token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyClaims {
    pub sub: String,
    pub g: Option<String>,
    pub exp: u64,
    pub audience: Option<String>,
}

/// Verified claims from a delegated (`bbd_`) token (`ids` starts with `j`, followed by ancestors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegate {
    pub sub: String,
    pub g: Option<String>,
    pub scopes: Vec<(String, Vec<String>)>,
    pub exp: u64,
    pub ids: Vec<String>,
}

struct Keyset {
    verifying: VerifyingKey,
    delegate: VerifyingKey,
    delegate_kid: String,
    id_mac: HmacSha256Key,
}

/// Signing and verification key material derived from `auth.signing_key` and `auth.signing_keys_verify_only`.
pub struct Signer {
    key: SigningKey,
    delegate_key: SigningKey,
    identity_key: SigningKey,
    sets: Vec<Keyset>,
    sealers: Vec<crate::atrest::Sealer>,
    cursor_keys: Vec<[u8; 32]>,
}

impl Drop for Signer {
    fn drop(&mut self) {
        for key in &mut self.cursor_keys {
            wipe(key);
        }
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(<redacted>)")
    }
}

impl_one! {
    fn seed(label: &[u8], secret: &[u8; 32]) -> [u8; 32] { busbar_crypto::sha256_parts(&[label, secret.as_slice()]) }
    fn wipe(bytes: &mut [u8]) { busbar_plugin_sdk::secure::wipe_bytes(bytes); }
}

impl Keyset {
    fn of(secret: &[u8; 32]) -> Result<Self, String> {
        let refused = |e: busbar_crypto::Error| format!("the signing key does not load: {e:?}");
        let verifying = SigningKey::from_seed(secret)
            .map_err(refused)?
            .verifying_key();
        let mut delegate_seed = seed(DELEGATE_LABEL, secret);
        let delegate = SigningKey::from_seed(&delegate_seed).map_err(refused);
        wipe(&mut delegate_seed);
        let delegate = delegate?.verifying_key();
        let mut id_seed = seed(DELEGATE_ID_LABEL, secret);
        let id_mac = HmacSha256Key::new(&id_seed).map_err(refused);
        wipe(&mut id_seed);
        let digest = busbar_crypto::sha256(&delegate.to_bytes());
        let delegate_kid = format!("d{}", hex_lower(digest.get(..8).unwrap_or_default()));
        Ok(Self {
            verifying,
            delegate,
            delegate_kid,
            id_mac: id_mac?,
        })
    }

    /// The root tag's MAC (`"r" || len(sub) || sub || exp || random`) and the lineage tag's (`"m" || len(sub) ||
    /// sub || len(minter) || minter || exp || random`, the minter empty for a stored key), each cut to its tag.
    fn tags(&self, sub: &str, minter: Option<&str>, body: &[u8]) -> ([u8; 32], [u8; 32]) {
        let minter = minter.unwrap_or("");
        let sub_len = (sub.len() as u64).to_be_bytes();
        let minter_len = (minter.len() as u64).to_be_bytes();
        let root = self
            .id_mac
            .sign_parts(&[b"r", &sub_len, sub.as_bytes(), body]);
        let lineage = self.id_mac.sign_parts(&[
            b"m",
            &sub_len,
            sub.as_bytes(),
            &minter_len,
            minter.as_bytes(),
            body,
        ]);
        (root, lineage)
    }
}

impl Signer {
    /// Builds a signer from the active 32-byte secret and deduplicated verify-only secrets.
    pub fn of_secrets(current: &[u8; 32], verify_only: &[[u8; 32]]) -> Result<Self, String> {
        let refused = |e: busbar_crypto::Error| format!("the signing key does not load: {e:?}");
        let key = SigningKey::from_seed(current).map_err(refused)?;
        let mut delegate_seed = seed(DELEGATE_LABEL, current);
        let delegate_key = SigningKey::from_seed(&delegate_seed).map_err(refused);
        wipe(&mut delegate_seed);
        let delegate_key = delegate_key?;
        let mut identity_seed = seed(ENGINE_IDENTITY_LABEL, current);
        let identity_key = SigningKey::from_seed(&identity_seed).map_err(refused);
        wipe(&mut identity_seed);
        let identity_key = identity_key?;
        let mut sets = vec![Keyset::of(current)?];
        let mut sealers = vec![crate::atrest::Sealer::of_material(current)?];
        let mut cursor_keys = vec![seed(b"busbar.audit.cursor.v2\0", current)];
        for secret in verify_only {
            let set = Keyset::of(secret)?;
            if !sets.iter().any(|known| known.verifying == set.verifying) {
                sets.push(set);
                sealers.push(crate::atrest::Sealer::of_material(secret)?);
                cursor_keys.push(seed(b"busbar.audit.cursor.v2\0", secret));
            }
        }
        Ok(Self {
            key,
            delegate_key,
            identity_key,
            sets,
            sealers,
            cursor_keys,
        })
    }

    /// Signs `statement` under the engine identity key, returning `(identity_hex, public_key_hex, signature_hex)`.
    pub fn sign_engine_identity(&self, statement: &[u8]) -> (String, String, String) {
        let pk = self.identity_key.verifying_key().to_bytes();
        let identity = busbar_crypto::sha256(&pk);
        let sig = self.identity_key.sign(statement);
        (hex_lower(&identity), hex_lower(&pk), hex_lower(&sig))
    }

    impl_one! {
        pub(crate) fn sealers(&self) -> &[crate::atrest::Sealer] { &self.sealers }
        /// HMAC-SHA256 keys for authenticating `/audit` `k2.audit` pagination cursors.
        pub fn cursor_keys(&self) -> &[[u8; 32]] { &self.cursor_keys }
        pub fn of_secret(secret: &[u8; 32]) -> Result<Self, String> { Self::of_secrets(secret, &[]) }
    }

    impl_one! {
        /// Resolves the configured [`Signer`], or `Ok(None)` when `auth.signing_key` is unset.
        pub fn configured(settled: &busbar_config::Settled) -> Result<Option<Self>, String> { Self::configured_with(settled, None) }
        /// The refusal of each signing key `judged` lets be judged offline: every one of them is read, checked and wiped.
        pub fn check(settled: &busbar_config::Settled, judged: impl Fn(&busbar_config::Key) -> bool) -> Vec<String> { let Some(current) = settled.signing_key() else { return Vec::new(); }; let older = settled.signing_keys_verify_only().into_iter().enumerate().map(|(n, key)| (format!("auth.signing_keys_verify_only[{n}]"), key)); std::iter::once(("auth.signing_key".to_owned(), current)).chain(older).filter(|(_, key)| judged(key)).filter_map(|(field, key)| match secret_of_with(&key, &field, None) { Ok(mut secret) => { wipe(&mut secret); None } Err(why) => Some(why) }).collect() }
        /// Like [`Self::configured`], resolving `{ module: ... }` secret references through `custody` when provided.
        pub fn configured_with(settled: &busbar_config::Settled, custody: Option<&crate::secrets::SecretCustody>) -> Result<Option<Self>, String> { settled.signing_key().map(|key| Self::from_keys_with(&key, &settled.signing_keys_verify_only(), custody)).transpose() }
    }

    /// Resolves `auth.signing_key` and `auth.signing_keys_verify_only`, a `{ module: ... }` reference through `custody` when
    /// provided, and wipes the secret buffers before it returns.
    pub fn from_keys_with(
        current: &busbar_config::Key,
        verify_only: &[busbar_config::Key],
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<Self, String> {
        let mut secrets = Vec::with_capacity(1 + verify_only.len());
        let mut read = Ok(());
        for (n, key) in std::iter::once(current).chain(verify_only).enumerate() {
            let field = if n == 0 {
                "auth.signing_key".to_owned()
            } else {
                format!("auth.signing_keys_verify_only[{}]", n - 1)
            };
            match secret_of_with(key, &field, custody) {
                Ok(secret) => secrets.push(secret),
                Err(why) => {
                    read = Err(why);
                    break;
                }
            }
        }
        let signer = read.and_then(|()| match secrets.split_first() {
            Some((current, rest)) => Self::of_secrets(current, rest),
            None => Err("auth.signing_key did not resolve".to_owned()),
        });
        for secret in &mut secrets {
            wipe(secret);
        }
        signer
    }

    /// Mints a stored-key (`bbk_`) token for `sub` with expiry `exp` and generation `g`.
    pub fn mint(&self, sub: &str, exp: u64, g: &str) -> String {
        self.mint_for(sub, exp, g, None)
    }

    /// [`Self::mint`], optionally bound to RFC 8707 resource `audience` (`a`).
    pub fn mint_for(&self, sub: &str, exp: u64, g: &str, audience: Option<&str>) -> String {
        let payload = match audience {
            Some(aud) => format!(
                r#"{{"sub":"{sub}","exp":{exp},"kid":"{KID}","g":"{g}","a":{}}}"#,
                busbar_host::errors::quote(aud)
            ),
            None => format!(r#"{{"sub":"{sub}","exp":{exp},"kid":"{KID}","g":"{g}"}}"#),
        };
        let signature = self.key.sign(payload.as_bytes());
        let mut token = String::from(KEY_PREFIX);
        push_base64url(&mut token, payload.as_bytes());
        token.push('.');
        push_base64url(&mut token, &signature);
        token
    }

    impl_one! {
        /// The claims of a stored key's token this signer's current secret signed, unexpired at `now`, carrying whatever
        /// resource audience (`a`) the token was minted for (tickets `t` are always refused).
        pub fn key_claims_any(&self, token: &str, now: u64) -> Option<KeyClaims> { self.signed_key_claims(token, now) .and_then(|(claims, expired)| (!expired).then_some(claims)) }
    }

    /// Claims of a stored-key token (`bbk_`) signed by the current secret (ignoring expiry) plus whether `exp <= now`. A
    /// verify-only secret verifies no stored key's token: rotating `auth.signing_key` revokes every stored key.
    pub fn signed_key_claims(&self, token: &str, now: u64) -> Option<(KeyClaims, bool)> {
        let body = token.strip_prefix(KEY_PREFIX)?;
        let payload = signed_bytes(body, &self.sets.first()?.verifying)?;
        let claims = parse_key_claims_json(&payload)?;
        let expired = claims.exp <= now;
        Some((claims, expired))
    }

    /// Verifies a delegated (`bbd_`) token: signature, kid, format, non-wildcard scopes, chain depth <= 2, no spend ceiling, and timestamps.
    pub fn delegate(&self, token: &str, now: u64) -> Option<Delegate> {
        if token.len() > DELEGATE_MAX {
            return None;
        }
        let body = token.strip_prefix(DELEGATE_PREFIX)?;
        let (doc, kid) = self.sets.iter().find_map(|set| {
            signed(body, &set.delegate).map(|doc| (doc, set.delegate_kid.as_str()))
        })?;
        let claims = doc.as_mapping()?;
        let known = claims.iter().all(|(name, _)| {
            name.as_str()
                .is_some_and(|name| DELEGATE_CLAIMS.contains(&name))
        });
        let num = |name: &str| doc.get(name).and_then(Value::as_u64);
        let text = |name: &str| doc.get(name).and_then(Value::as_str);
        let (iat, exp) = (num("iat")?, num("exp")?);
        let chain = doc
            .get("ch")
            .map_or(Some(&[][..]), |ch| ch.as_sequence().map(Vec::as_slice))?;
        let mut ids = vec![text("j")?.to_owned()];
        for link in chain {
            // No ceiling on an ancestor either.
            if link.get("c").is_some() {
                return None;
            }
            let id = link.get("j").and_then(Value::as_str)?;
            if id_exp(id).is_none_or(|ancestor| ancestor < exp) {
                return None;
            }
            ids.push(id.to_owned());
        }
        let scopes = scopes(doc.get("sc")?)?;
        let valid = known
            && num("v") == Some(DELEGATE_VERSION)
            && text("kid") == Some(kid)
            && exp > iat
            && chain.len() <= DELEGATE_CHAIN_MAX
            && doc.get("c").is_none()
            && text("j").and_then(id_exp) == Some(exp)
            && exp > now
            && iat <= now
            && doc.get("a").is_none();
        valid.then_some(())?;
        Some(Delegate {
            sub: text("sub")?.to_owned(),
            g: text("g").map(str::to_owned),
            scopes,
            exp,
            ids,
        })
    }

    /// Mints a MAC-tagged delegated token (`bbd_`) under the active delegate key.
    pub fn mint_delegate(
        &self,
        sub: &str,
        g: &str,
        ch: &[String],
        sc: &[(String, Vec<String>)],
        times: (u64, u64),
    ) -> Result<(String, String), &'static str> {
        self.mint_delegate_via(sub, g, ch, sc, times, None)
    }

    /// [`Self::mint_delegate`] with an optional `via` claim (e.g. `plugin:<instance>`).
    pub fn mint_delegate_via(
        &self,
        sub: &str,
        g: &str,
        ch: &[String],
        sc: &[(String, Vec<String>)],
        (iat, exp): (u64, u64),
        via: Option<&str>,
    ) -> Result<(String, String), &'static str> {
        let current = self.sets.first().ok_or(UNSIGNED)?;
        let mut raw = exp.to_be_bytes().to_vec();
        raw.extend_from_slice(&busbar_crypto::random::<12>().map_err(|_| UNSIGNED)?);
        let (root, lineage) = current.tags(sub, ch.last().map(String::as_str), &raw);
        raw.extend_from_slice(root.get(..ID_TAG).unwrap_or_default());
        raw.extend_from_slice(lineage.get(..ID_TAG).unwrap_or_default());
        let mut id = String::from(DELEGATE_ID_PREFIX);
        push_base64url(&mut id, &raw);
        let mut payload = String::with_capacity(256);
        let _ = write!(payload, "{{\"v\":{DELEGATE_VERSION},\"sub\":");
        quote_into(&mut payload, sub);
        payload.push_str(",\"g\":");
        quote_into(&mut payload, g);
        payload.push_str(",\"j\":");
        quote_into(&mut payload, &id);
        if let Some(via) = via {
            payload.push_str(",\"via\":");
            quote_into(&mut payload, via);
        }
        if !ch.is_empty() {
            payload.push_str(",\"ch\":[");
            for (n, link) in ch.iter().enumerate() {
                payload.push_str(if n == 0 { "{\"j\":" } else { ",{\"j\":" });
                quote_into(&mut payload, link);
                payload.push('}');
            }
            payload.push(']');
        }
        let mut kinds: Vec<&(String, Vec<String>)> = sc.iter().collect();
        kinds.sort_by(|a, b| a.0.cmp(&b.0));
        payload.push_str(",\"sc\":{");
        for (n, (kind, items)) in kinds.into_iter().enumerate() {
            if n > 0 {
                payload.push(',');
            }
            quote_into(&mut payload, kind);
            payload.push_str(":[");
            for (m, item) in items.iter().enumerate() {
                if m > 0 {
                    payload.push(',');
                }
                quote_into(&mut payload, item);
            }
            payload.push(']');
        }
        let _ = write!(
            payload,
            "}},\"iat\":{iat},\"exp\":{exp},\"kid\":\"{}\"}}",
            current.delegate_kid
        );
        let signature = self.delegate_key.sign(payload.as_bytes());
        let len = DELEGATE_PREFIX.len() + (payload.len() + signature.len()) * 4 / 3 + 8;
        let mut token = String::with_capacity(len);
        token.push_str(DELEGATE_PREFIX);
        push_base64url(&mut token, payload.as_bytes());
        token.push('.');
        push_base64url(&mut token, &signature);
        if token.len() > DELEGATE_MAX {
            drop(crate::snapshot::Secret(token));
            return Err(TOO_LARGE);
        }
        Ok((id, token))
    }

    impl_one! {
        /// Constant-time check that token `id` was MACed for root `sub` (any minter in its tree).
        pub fn id_belongs_to(&self, id: &str, sub: &str) -> bool { self.id_tagged(id, sub, None, false) }
        /// Constant-time check that token `id` was MACed for root `sub` and `minter` (`None` = root key).
        pub fn id_minted_by(&self, id: &str, sub: &str, minter: Option<&str>) -> bool { self.id_tagged(id, sub, minter, true) }
    }

    fn id_tagged(&self, id: &str, sub: &str, minter: Option<&str>, lineage: bool) -> bool {
        let Some(raw) = id
            .strip_prefix(DELEGATE_ID_PREFIX)
            .and_then(strict)
            .filter(|raw| raw.len() == DELEGATE_ID_LEN)
        else {
            return false;
        };
        let (body, tags) = raw.split_at(ID_BODY);
        let (root_tag, lineage_tag) = tags.split_at(ID_TAG);
        let mut any = false;
        for set in &self.sets {
            let (root, minted) = set.tags(sub, minter, body);
            let (mac, tag) = if lineage {
                (minted, lineage_tag)
            } else {
                (root, root_tag)
            };
            any |= busbar_crypto::ct_eq(mac.get(..ID_TAG).unwrap_or_default(), tag);
        }
        any
    }
}

/// Parses a 32-byte signing secret (raw 32 bytes or 64 ASCII hex digits, surrounding whitespace ignored).
fn parse_secret_bytes(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() == 32 {
        return bytes.try_into().ok();
    }
    let hex = bytes.trim_ascii();
    (hex.len() == 64)
        .then(|| busbar_plugin_sdk::codec::hex_decode(hex))?
        .and_then(|v| v.as_slice().try_into().ok())
}

/// Resolves `auth.signing_key` (`env`, `file`, or `module`) into a wiping 32-byte buffer for at-rest sealing.
pub fn at_rest_signing_key(
    key: &busbar_config::Key,
    custody: &crate::secrets::SecretCustody,
) -> Result<busbar_plugin_sdk::secure::SecureVec, String> {
    let raw = custody
        .resolve_key_sync(key)?
        .ok_or_else(|| "auth.signing_key did not resolve".to_owned())?;
    let mut decoded = parse_secret_bytes(raw.as_slice()).ok_or_else(|| {
        "auth.signing_key must resolve to a 32-byte ed25519 secret key (raw 32 bytes or 64 hex characters)"
            .to_owned()
    })?;
    let out = busbar_plugin_sdk::secure::SecureVec::from(decoded.as_slice());
    wipe(&mut decoded);
    Ok(out)
}

/// Resolves a 32-byte secret (raw or 64 hex chars) from `env`, `file`, or `module` (via `custody`).
pub fn secret_of_with(
    key: &busbar_config::Key,
    field: &str,
    custody: Option<&crate::secrets::SecretCustody>,
) -> Result<[u8; 32], String> {
    use busbar_config::Key;
    if matches!(key, Key::Module { .. }) {
        if let Some(custody) = custody {
            let raw = custody
                .resolve_key_sync(key)
                .map_err(|why| format!("{field} did not resolve: {why}"))?
                .filter(|bytes| !bytes.as_slice().trim_ascii().is_empty())
                .ok_or_else(|| format!("{field} did not resolve: secret module returned empty"))?;
            return parse_secret_bytes(raw.as_slice()).ok_or_else(|| {
                format!(
                    "{field} must resolve to a 32-byte ed25519 secret key (raw 32 bytes or 64 hex characters)"
                )
            });
        }
    }
    let read = match key {
        Key::Env(name) => std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes),
        Key::File(path) => std::fs::read(path).ok(),
        // Inline literals are refused; module references are resolved through SecretCustody.
        Key::Module { .. } | Key::Text(_) | Key::None => None,
    };
    let Some(mut bytes) = read.filter(|bytes| !bytes.trim_ascii().is_empty()) else {
        let named = match key {
            Key::Env(_) | Key::File(_) => {
                format!("{} is unset, empty or unreadable", key.reference())
            }
            Key::Module { .. } | Key::Text(_) | Key::None => {
                "no admitted secret source serves its reference".to_owned()
            }
        };
        return Err(format!(
            "{field} did not resolve: {named}. auth.signing_key is a reference to an EXISTING secret \
             (env/file/plugin) - it does NOT generate a key. Provide the key first (a 32-byte raw or 64-hex-char \
             ed25519 secret: `busbar --generate-signing-key`, or `openssl rand -hex 32`), or OMIT auth.signing_key \
             entirely if this deployment never issues busbar-signed keys."
        ));
    };
    let parsed = parse_secret_bytes(&bytes);
    wipe(&mut bytes);
    parsed.ok_or_else(|| {
        format!(
            "{field} must resolve to a 32-byte ed25519 secret key (raw 32 bytes or 64 hex characters)"
        )
    })
}

/// Verifies `<payload>.<signature>` (strict unpadded base64url + Ed25519) and returns raw payload bytes.
fn signed_bytes(body: &str, key: &VerifyingKey) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    let (payload, signature) = body.split_once('.')?;
    let payload = strict(payload)?;
    let signature: [u8; 64] = strict(signature)?.get(..)?.try_into().ok()?;
    key.verify_strict(&payload, &signature).ok()?;
    Some(payload)
}

impl_one! {
    /// Strict L17-04-safe JSON claim parser for `bbk_` tokens (rejects YAML, trailing bytes, invalid
    /// escapes, depth > 64, duplicate decoded keys at any depth, any `"t"` ticket key, and wrong `kid`).
    fn parse_key_claims_json(raw: &[u8]) -> Option<KeyClaims> { use std::borrow::Cow; struct Cur<'a>(&'a [u8], usize); impl<'a> Cur<'a> { fn ws(&mut self) { while self.1 < self.0.len() && matches!(self.0[self.1], b' ' | b'\t' | b'\n' | b'\r') { self.1 += 1; } } fn peek(&self) -> Option<u8> { self.0.get(self.1).copied() } fn bump(&mut self, b: u8) -> bool { if self.peek() == Some(b) { self.1 += 1; true } else { false } } fn str_val(&mut self) -> Option<Cow<'a, str>> { if !self.bump(b'"') { return None; } let (start, mut esc) = (self.1, false); while self.1 < self.0.len() { let b = self.0[self.1]; if b < 0x20 { return None; }; if b == b'\\' { esc = true; self.1 += 2; continue; }; if b == b'"' { let slice = self.0.get(start - 1..=self.1)?; self.1 += 1; return if esc { busbar_plugin_sdk::json::parse_str::<String>(std::str::from_utf8(slice).ok()?).ok().map(Cow::Owned) } else { std::str::from_utf8(&self.0[start..self.1 - 1]).ok().map(Cow::Borrowed) }; } self.1 += 1; } None } fn u64_val(&mut self) -> Option<u64> { let start = self.1; if self.peek() == Some(b'0') { self.1 += 1; return (!self.peek().is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))).then_some(0); } while self.peek().is_some_and(|b| b.is_ascii_digit()) { self.1 += 1; }; if self.1 == start || self.peek().is_some_and(|b| matches!(b, b'.' | b'e' | b'E')) { return None; } std::str::from_utf8(&self.0[start..self.1]).ok()?.parse().ok() } fn skip_val(&mut self, depth: u8) -> Option<()> { if depth > 64 { return None; } self.ws(); match self.peek()? { b'"' => self.str_val().map(|_| ()), b'{' => { self.1 += 1; self.ws(); if self.bump(b'}') { return Some(()); } let mut seen: Vec<Cow<'a, str>> = Vec::new(); loop { self.ws(); let k = self.str_val()?; if seen.contains(&k) { return None; } seen.push(k); self.ws(); if !self.bump(b':') { return None; } self.skip_val(depth + 1)?; self.ws(); if self.bump(b',') { continue; } return self.bump(b'}').then_some(()); } } b'[' => { self.1 += 1; self.ws(); if self.bump(b']') { return Some(()); } loop { self.skip_val(depth + 1)?; self.ws(); if self.bump(b',') { continue; } return self.bump(b']').then_some(()); } } b't' => self.0.get(self.1..)?.starts_with(b"true").then(|| self.1 += 4), b'f' => self.0.get(self.1..)?.starts_with(b"false").then(|| self.1 += 5), b'n' => self.0.get(self.1..)?.starts_with(b"null").then(|| self.1 += 4), b'-' | b'0'..=b'9' => { let start = self.1; while self.peek().is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')) { self.1 += 1; } busbar_plugin_sdk::json::parse_str::<busbar_plugin_sdk::json::Value>(std::str::from_utf8(&self.0[start..self.1]).ok()?).ok().map(|_| ()) } _ => None } } } let mut c = Cur(raw, 0); c.ws(); if !c.bump(b'{') { return None; } c.ws(); if c.bump(b'}') { return None; } let (mut kid_ok, mut sub, mut g, mut exp, mut audience) = (false, None, None, None, None); let mut seen: Vec<Cow<'_, str>> = Vec::with_capacity(8); loop { c.ws(); let k = c.str_val()?; if seen.contains(&k) { return None; } c.ws(); if !c.bump(b':') { return None; } c.ws(); match k.as_ref() { "t" => return None, "kid" => kid_ok = c.str_val()?.as_ref() == KID, "sub" => sub = Some(c.str_val()?.into_owned()), "g" => if c.peek() == Some(b'"') { g = Some(c.str_val()?.into_owned()); } else { c.skip_val(1)?; }, "a" => if c.peek() == Some(b'"') { audience = Some(c.str_val()?.into_owned()); } else { c.skip_val(1)?; }, "exp" => exp = Some(c.u64_val()?), _ => c.skip_val(1)? } seen.push(k); c.ws(); if c.bump(b',') { continue; }; if !c.bump(b'}') { return None; } break; } c.ws(); (c.1 == raw.len() && kid_ok).then_some(())?; Some(KeyClaims { sub: sub?, g, exp: exp?, audience }) }
}

/// The JSON payload of `body` (`<payload>.<signature>`, both base64url) when `key`'s signature over it verifies.
fn signed(body: &str, key: &VerifyingKey) -> Option<Value> {
    let payload = signed_bytes(body, key)?;
    let doc = yaml::from_str::<Value>(std::str::from_utf8(&payload).ok()?).ok()?;
    doc.is_mapping().then_some(doc)
}

/// The expiry a delegated token id states (its first 8 bytes, big-endian).
pub(crate) fn id_exp(id: &str) -> Option<u64> {
    let raw = strict(id.strip_prefix(DELEGATE_ID_PREFIX)?)?;
    let exp: [u8; 8] = raw.get(..8)?.try_into().ok()?;
    (raw.len() == DELEGATE_ID_LEN).then(|| u64::from_be_bytes(exp))
}

/// A token's scopes: at least one kind, each named with a non-empty list of named items, none `*`.
fn scopes(sc: &Value) -> Option<Vec<(String, Vec<String>)>> {
    let mut out = Vec::new();
    for (kind, list) in sc.as_mapping()? {
        let kind = kind.as_str().filter(|k| !k.is_empty())?;
        let mut items = Vec::new();
        for item in list.as_sequence()? {
            let item = item.as_str().filter(|i| !i.is_empty() && *i != "*")?;
            items.push(item.to_owned());
        }
        if items.is_empty() {
            return None;
        }
        out.push((kind.to_owned(), items));
    }
    (!out.is_empty()).then_some(out)
}

// Strict unpadded base64url; padded segments fail closed.
fn strict(segment: &str) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    if segment.contains('=') {
        return None;
    }
    base64url_decode(segment.as_bytes())
}

#[cfg(test)]
pub(crate) mod testing {
    //! Independent test oracle for delegated token minting.
    use super::{push_base64url, seed, DELEGATE_ID_LABEL, DELEGATE_LABEL};
    use busbar_crypto::ed25519::SigningKey;
    use busbar_crypto::HmacSha256Key;
    use std::fmt::Write as _;

    /// A token id for root `sub`, minted by `minter`, expiring at `exp`.
    pub(crate) fn id(secret: &[u8; 32], sub: &str, minter: Option<&str>, exp: u64) -> String {
        let key = HmacSha256Key::new(&seed(DELEGATE_ID_LABEL, secret)).expect("an id key");
        let mut raw = exp.to_be_bytes().to_vec();
        raw.extend_from_slice(&[7u8; 12]);
        let minter = minter.unwrap_or("");
        let sub_len = (sub.len() as u64).to_be_bytes();
        let minter_len = (minter.len() as u64).to_be_bytes();
        let root = key.sign_parts(&[b"r", &sub_len, sub.as_bytes(), &raw]);
        let lineage = key.sign_parts(&[
            b"m",
            &sub_len,
            sub.as_bytes(),
            &minter_len,
            minter.as_bytes(),
            &raw[..20],
        ]);
        raw.extend_from_slice(&root[..10]);
        raw.extend_from_slice(&lineage[..10]);
        let mut id = String::from("dt_");
        push_base64url(&mut id, &raw);
        id
    }

    /// A `bbd_` token over `claims` (a JSON object's members, `kid` added), signed by `secret`'s delegate key.
    pub(crate) fn delegate(secret: &[u8; 32], claims: &str) -> String {
        let key = SigningKey::from_seed(&seed(DELEGATE_LABEL, secret)).expect("a delegate key");
        let digest = busbar_crypto::sha256(&key.verifying_key().to_bytes());
        let mut kid = String::from("d");
        for byte in &digest[..8] {
            let _ = write!(kid, "{byte:02x}");
        }
        let payload = format!(r#"{{{claims},"kid":"{kid}"}}"#);
        let mut token = String::from("bbd_");
        push_base64url(&mut token, payload.as_bytes());
        token.push('.');
        push_base64url(&mut token, &key.sign(payload.as_bytes()));
        token
    }
}

#[cfg(test)]
mod review_tests {
    use super::testing::{delegate, id};
    use super::*;

    const ROOT: &str = "vk_00";

    fn claims(secret: &[u8; 32], now: u64, extra: &str) -> String {
        let exp = now + 600;
        let j = id(secret, ROOT, None, exp);
        format!(
            r#""v":1,"sub":"{ROOT}","g":"g1","j":"{j}","sc":{{"pool":["e2e"]}},"iat":{now},"exp":{exp}{extra}"#
        )
    }

    #[test]
    fn a_delegate_carrying_a_spend_ceiling_on_it_or_an_ancestor_is_refused() {
        let secret = [5u8; 32];
        let signer = Signer::of_secret(&secret).expect("a signer");
        let now = 1_000;
        let plain = delegate(&secret, &claims(&secret, now, ""));
        let verified = signer
            .delegate(&plain, now)
            .expect("a plain delegate verifies");
        assert_eq!(verified.sub, ROOT);
        assert_eq!(verified.ids.len(), 1);
        let ceiling = delegate(&secret, &claims(&secret, now, r#","c":5"#));
        assert_eq!(signer.delegate(&ceiling, now), None);
        let parent = id(&secret, ROOT, None, now + 900);
        let linked = delegate(
            &secret,
            &claims(
                &secret,
                now,
                &format!(r#","ch":[{{"j":"{parent}","c":5}}]"#),
            ),
        );
        assert_eq!(signer.delegate(&linked, now), None);
        let unlinked = delegate(
            &secret,
            &claims(&secret, now, &format!(r#","ch":[{{"j":"{parent}"}}]"#)),
        );
        assert_eq!(
            signer.delegate(&unlinked, now).map(|d| d.ids),
            Some(vec![id(&secret, ROOT, None, now + 600), parent.clone()])
        );
    }

    #[test]
    fn a_verify_only_secret_verifies_delegates_alone_and_never_signs() {
        let (old, new) = ([1u8; 32], [2u8; 32]);
        let before = Signer::of_secret(&old).expect("the old signer");
        let token = before.mint(ROOT, 2_000, "g1");
        let rotated = Signer::of_secrets(&new, &[old]).expect("the rotated signer");
        assert_eq!(
            rotated.key_claims_any(&token, 1_000),
            None,
            "a rotated signing key revokes every stored key"
        );
        let now = 1_000;
        let by_old = delegate(&old, &claims(&old, now, ""));
        assert!(rotated.delegate(&by_old, now).is_some());
        let fresh = Signer::of_secret(&new).expect("the new signer alone");
        assert_eq!(fresh.key_claims_any(&token, 1_000), None);
        assert!(fresh.delegate(&by_old, now).is_none());
        assert_ne!(rotated.mint(ROOT, 2_000, "g1"), token);
    }

    #[test]
    fn a_token_id_belongs_to_its_root_and_names_its_minter() {
        let secret = [3u8; 32];
        let signer = Signer::of_secret(&secret).expect("a signer");
        let by_key = id(&secret, ROOT, None, 5_000);
        assert!(signer.id_belongs_to(&by_key, ROOT));
        assert!(!signer.id_belongs_to(&by_key, "vk_01"));
        assert!(signer.id_minted_by(&by_key, ROOT, None));
        let by_delegate = id(&secret, ROOT, Some("dt_parent"), 5_000);
        assert!(signer.id_minted_by(&by_delegate, ROOT, Some("dt_parent")));
        assert!(!signer.id_minted_by(&by_delegate, ROOT, Some("dt_other")));
        assert!(!Signer::of_secret(&[4u8; 32])
            .expect("another signer")
            .id_belongs_to(&by_key, ROOT));
    }
}

#[cfg(test)]
mod delegate_mint_tests {
    use super::*;

    #[test]
    fn a_minted_delegate_verifies_with_its_chain_and_scopes() {
        let signer = Signer::of_secret(&[9u8; 32]).expect("a signer");
        let now = 1_000;
        let scopes = vec![("pool".to_owned(), vec!["e2e".to_owned()])];
        let (id, token) = signer
            .mint_delegate("vk_00", "g1", &[], &scopes, (now, now + 60))
            .expect("mints");
        let delegate = signer.delegate(&token, now).expect("verifies");
        assert_eq!(delegate.ids, vec![id.clone()]);
        assert_eq!(delegate.scopes, scopes);
        assert_eq!(delegate.g.as_deref(), Some("g1"));
        assert!(signer.id_belongs_to(&id, "vk_00"));
        assert!(signer.id_minted_by(&id, "vk_00", None));
        let (child, nested) = signer
            .mint_delegate(
                "vk_00",
                "g1",
                std::slice::from_ref(&id),
                &scopes,
                (now, now + 30),
            )
            .expect("mints a child");
        let verified = signer.delegate(&nested, now).expect("the child verifies");
        assert_eq!(verified.ids, vec![child.clone(), id.clone()]);
        assert!(signer.id_minted_by(&child, "vk_00", Some(&id)));
        let huge = vec![("pool".to_owned(), vec!["x".repeat(4_000)])];
        assert_eq!(
            signer.mint_delegate("vk_00", "g1", &[], &huge, (now, now + 60)),
            Err(TOO_LARGE)
        );
    }

    #[test]
    fn signed_key_claims_rejects_non_json_yaml_and_duplicate_keys() {
        let secret = [7u8; 32];
        let signer = Signer::of_secret(&secret).expect("signer");
        let raw_key = SigningKey::from_seed(&secret).expect("key");
        let sign_raw = |payload: &[u8]| {
            let sig = raw_key.sign(payload);
            let mut tok = String::from(KEY_PREFIX);
            push_base64url(&mut tok, payload);
            tok.push('.');
            push_base64url(&mut tok, &sig);
            tok
        };
        let yaml_only = sign_raw(b"kid: k1\nsub: key_1\nexp: 9999999999\n");
        assert_eq!(
            signer.signed_key_claims(&yaml_only, 1_000),
            None,
            "bbk_ token claims must require strict JSON, never YAML"
        );
        let dup_escaped =
            sign_raw(br#"{"kid":"k1","sub":"key_1","exp":9999999999,"ex\u0070":9999999999}"#);
        assert_eq!(
            signer.signed_key_claims(&dup_escaped, 1_000),
            None,
            "bbk_ token claims must reject escaped duplicate keys (L17-04)"
        );
    }
}
