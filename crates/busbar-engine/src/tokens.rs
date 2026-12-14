// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's signed credentials, in rc1's wire forms (its `governance::signing` and `governance::delegate_token`):
//!
//! - a stored key's token: `bbk_` + base64url(JSON `{"sub","exp","kid","g"}`) + `.` + base64url(Ed25519 signature),
//!   signed by the `auth.signing_key` secret itself under kid `k1`. `g` is the key row's generation: a rotation
//!   stamps a new one, so every earlier token stops verifying at once.
//! - a delegated token: `bbd_` + the same shape over rc1's delegate claims, signed by the Ed25519 key of
//!   `sha256("busbar/delegate/v1" || secret)` under kid `d` + the first 16 hex of the public key's SHA-256. It names
//!   its root key (`sub`, `g`) and narrows it (`sc`); it is never a row. Its id (`j`, `dt_...`) states its expiry and
//!   carries two MAC tags under `sha256("busbar/delegate-id/v1" || secret)`: the root it was minted for, and its
//!   minter (rc1's revoke-by-id proof).
//!
//! The current secret signs; the `auth.signing_keys_verify_only` secrets (a rotation in progress) only verify.
//! Every check fails closed: a token is believed only after its signature verifies, and only then are its claims
//! judged (expiry, audience, format). Which check refused is never told to the caller.

use std::fmt::Write as _;

use busbar_crypto::{
    ed25519::{SigningKey, VerifyingKey},
    HmacSha256Key,
};
use busbar_errors::quote_into;
use busbar_plugin_sdk::codec::{base64url_decode, hex_lower, push_base64url};
use busbar_plugin_sdk::yaml::{self, prelude::*};

/// Why a delegate mint signed nothing: the token would be longer than rc1 hands out, or no signer answered.
pub const TOO_LARGE: &str = "delegated token too large";
pub const UNSIGNED: &str = "delegate signer unavailable";
/// A stored key's token prefix, and a delegated token's.
pub const KEY_PREFIX: &str = "bbk_";
pub const DELEGATE_PREFIX: &str = "bbd_";
/// rc1's one stored-key signing kid.
const KID: &str = "k1";
/// The delegate signing key's and token id MAC key's derivation labels, and the claims version this build reads.
const DELEGATE_LABEL: &[u8] = b"busbar/delegate/v1";
const DELEGATE_ID_LABEL: &[u8] = b"busbar/delegate-id/v1";
const ENGINE_IDENTITY_LABEL: &[u8] = b"busbar/engine-identity/v1";
const DELEGATE_VERSION: u64 = 1;
/// The largest delegated token verified (refused before any decode), the most ancestors it names, and its id's
/// prefix and layout: expiry (8) and random (12), then the root tag (10) and the lineage tag (10).
const DELEGATE_MAX: usize = 4096;
const DELEGATE_CHAIN_MAX: usize = 2;
const DELEGATE_ID_PREFIX: &str = "dt_";
const ID_BODY: usize = 20;
const ID_TAG: usize = 10;
const DELEGATE_ID_LEN: usize = ID_BODY + 2 * ID_TAG;
/// The claims a delegated token may carry: any other refuses it (rc1 decodes them `deny_unknown_fields`).
const DELEGATE_CLAIMS: [&str; 12] = [
    "v", "sub", "g", "j", "ch", "sc", "a", "iat", "exp", "c", "kid", "via",
];

/// What a verified stored-key token names: its key, the generation it was minted against and its expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyClaims {
    pub sub: String,
    pub g: Option<String>,
    pub exp: u64,
    pub audience: Option<String>,
}

/// What a verified delegated token names: its root key, the root's generation at mint, per grant kind the names it
/// narrows the root to (never `*`), its expiry, and its own id and its ancestors' (any revoked revokes it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegate {
    pub sub: String,
    pub g: Option<String>,
    pub scopes: Vec<(String, Vec<String>)>,
    /// The token's own expiry (Unix seconds).
    pub exp: u64,
    /// `j`, then each ancestor's `j`.
    pub ids: Vec<String>,
}

/// One secret's verifying keys: the stored-key key, the delegate key under its kid, and the token id MAC key.
struct Keyset {
    verifying: VerifyingKey,
    delegate: VerifyingKey,
    delegate_kid: String,
    id_mac: HmacSha256Key,
}

/// The signing keys of the `auth.signing_key` secret, and the verifying keys of it and each verify-only secret.
pub struct Signer {
    key: SigningKey,
    /// The current secret's delegate signing key: the only one that mints a delegated token.
    delegate_key: SigningKey,
    /// The Ed25519 engine identity key derived from `auth.signing_key` (`busbar/engine-identity/v1`).
    identity_key: SigningKey,
    /// The current secret's first, then each verify-only secret's.
    sets: Vec<Keyset>,
    /// At-rest AES-256-GCM sealers derived from the current and verify-only secrets.
    sealers: Vec<crate::atrest::Sealer>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(<redacted>)")
    }
}

/// `sha256(label || secret)`, a seed derived under its own label.
fn seed(label: &[u8], secret: &[u8; 32]) -> [u8; 32] {
    busbar_crypto::sha256_parts(&[label, secret.as_slice()])
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    let _ = std::hint::black_box(&bytes);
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
    /// The keys of the current secret, and the verify-only secrets (one equal to another adds nothing).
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
        for secret in verify_only {
            let set = Keyset::of(secret)?;
            if !sets.iter().any(|known| known.verifying == set.verifying) {
                sets.push(set);
                sealers.push(crate::atrest::Sealer::of_material(secret)?);
            }
        }
        Ok(Self {
            key,
            delegate_key,
            identity_key,
            sets,
            sealers,
        })
    }

    /// Signs `statement` under the engine identity key, returning `(identity_hex, public_key_hex, signature_hex)`.
    pub fn sign_engine_identity(&self, statement: &[u8]) -> (String, String, String) {
        let pk = self.identity_key.verifying_key().to_bytes();
        let identity = busbar_crypto::sha256(&pk);
        let sig = self.identity_key.sign(statement);
        (hex_lower(&identity), hex_lower(&pk), hex_lower(&sig))
    }

    /// The at-rest AES-256-GCM sealers derived from `auth.signing_key` (current first, then verify-only).
    pub(crate) fn sealers(&self) -> &[crate::atrest::Sealer] {
        &self.sealers
    }

    /// The keys of one secret alone.
    pub fn of_secret(secret: &[u8; 32]) -> Result<Self, String> {
        Self::of_secrets(secret, &[])
    }

    /// The keys of `auth.signing_key` and `auth.signing_keys_verify_only` as the configuration names them (rc1's
    /// `resolve_signing_keys`): each read from the environment or the file, as the 32 raw bytes or 64 hex
    /// characters. A reference that does not resolve (a secret module this core does not serve included) refuses.
    /// Every copy of a secret read here is wiped before this returns.
    pub fn from_keys(
        current: &busbar_config::Key,
        verify_only: &[busbar_config::Key],
    ) -> Result<Self, String> {
        let mut secrets = Vec::with_capacity(1 + verify_only.len());
        let mut read = Ok(());
        for (n, key) in std::iter::once(current).chain(verify_only).enumerate() {
            let field = if n == 0 {
                "auth.signing_key".to_owned()
            } else {
                format!("auth.signing_keys_verify_only[{}]", n - 1)
            };
            match secret_of(key, &field) {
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

    /// The signer `settled` configures (`auth.signing_key`, `auth.signing_keys_verify_only`): none when it names no
    /// signing key; refused when one does not resolve.
    pub fn configured(settled: &busbar_config::Settled) -> Result<Option<Self>, String> {
        settled
            .signing_key()
            .map(|key| Self::from_keys(&key, &settled.signing_keys_verify_only()))
            .transpose()
    }

    /// A stored key's token for the key `sub`, expiring at `exp`, minted against generation `g`.
    pub fn mint(&self, sub: &str, exp: u64, g: &str) -> String {
        self.mint_for(sub, exp, g, None)
    }

    /// [`Self::mint`], optionally bound to RFC 8707 resource `audience` (`a`).
    pub fn mint_for(&self, sub: &str, exp: u64, g: &str, audience: Option<&str>) -> String {
        let payload = match audience {
            Some(aud) => format!(
                r#"{{"sub":"{sub}","exp":{exp},"kid":"{KID}","g":"{g}","a":{}}}"#,
                busbar_errors::quote(aud)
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

    /// The claims of a stored key's token one of this signer's secrets signed, unexpired at `now` and bound to no
    /// audience.
    pub fn key_claims(&self, token: &str, now: u64) -> Option<KeyClaims> {
        self.key_claims_any(token, now)
            .filter(|claims| claims.audience.is_none())
    }

    /// The claims of a stored key's token one of this signer's secrets signed, unexpired at `now`, carrying whatever
    /// resource audience (`a`) the token was minted for (tickets `t` are always refused).
    pub fn key_claims_any(&self, token: &str, now: u64) -> Option<KeyClaims> {
        let body = token.strip_prefix(KEY_PREFIX)?;
        let doc = self
            .sets
            .iter()
            .find_map(|set| signed(body, &set.verifying))?;
        let text = |name: &str| doc.get(name).and_then(Value::as_str).map(str::to_owned);
        let exp = doc.get("exp").and_then(Value::as_u64)?;
        let fresh = exp > now && text("kid").as_deref() == Some(KID);
        // A ticket (`t`) is never a data-plane key.
        let not_ticket = doc.get("t").is_none();
        (fresh && not_ticket).then_some(())?;
        Some(KeyClaims {
            sub: text("sub")?,
            g: text("g"),
            exp,
            audience: text("a"),
        })
    }

    /// Whether `token` is a stored-key token this signer signed whose `exp` is at or before `now` (expired, not
    /// forged or malformed).
    pub fn is_expired_key(&self, token: &str, now: u64) -> bool {
        self.signed_key_claims(token, now)
            .is_some_and(|(_, expired)| expired)
    }

    /// Claims of a stored-key token (`bbk_`) signed by this signer (ignoring expiry) plus whether `exp <= now`.
    pub fn signed_key_claims(&self, token: &str, now: u64) -> Option<(KeyClaims, bool)> {
        let body = token.strip_prefix(KEY_PREFIX)?;
        let doc = self
            .sets
            .iter()
            .find_map(|set| signed(body, &set.verifying))?;
        let text = |name: &str| doc.get(name).and_then(Value::as_str).map(str::to_owned);
        let exp = doc.get("exp").and_then(Value::as_u64)?;
        let valid = text("kid").as_deref() == Some(KID) && doc.get("t").is_none();
        valid.then_some(())?;
        let claims = KeyClaims {
            sub: text("sub")?,
            g: text("g"),
            exp,
            audience: text("a"),
        };
        Some((claims, exp <= now))
    }

    /// The claims of a delegated token one of this signer's delegate keys signed, judged as rc1 judges them:
    /// version, the kid of the key that verified it, format (scopes named and never `*`, at most two ancestors none
    /// of which expires first, an id stating the token's own expiry), no spend ceiling on it or any ancestor (rc1
    /// admits none until a ceiling is enforced, A2-CEILING), unexpired and issued by `now`, and no audience.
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

    /// rc1's delegate mint over checked claims: a fresh token id for root `sub` (minted by the last of `ch`, or the
    /// stored key itself), MACed under the current secret, and the token over rc1's claims in their order (`v`,
    /// `sub`, `g`, `j`, `ch`, `sc`, `iat`, `exp`, `kid`), signed by the current delegate key. Its id and token;
    /// refused [`TOO_LARGE`] when the token is longer than rc1 hands out, [`UNSIGNED`] when no random source answers.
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
        let mut token = String::from(DELEGATE_PREFIX);
        push_base64url(&mut token, payload.as_bytes());
        token.push('.');
        push_base64url(&mut token, &signature);
        if token.len() > DELEGATE_MAX {
            return Err(TOO_LARGE);
        }
        Ok((id, token))
    }

    /// Whether `id` is a token id one of these secrets made for root `sub`, by any minter in its tree (rc1's
    /// `token_id_belongs_to`: what a stored key's revoke runs). The tag is compared in constant time.
    pub fn id_belongs_to(&self, id: &str, sub: &str) -> bool {
        self.id_tagged(id, sub, None, false)
    }

    /// Whether `id` is a token id one of these secrets made for root `sub` and minted by `minter` (a delegate's `j`;
    /// `None` = the stored key itself): rc1's `token_id_minted_by`, what a delegate's revoke runs.
    pub fn id_minted_by(&self, id: &str, sub: &str, minter: Option<&str>) -> bool {
        self.id_tagged(id, sub, minter, true)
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
    let mut secret = [0u8; 32];
    if bytes.len() == 32 {
        secret.copy_from_slice(bytes);
        return Some(secret);
    }
    let hex = bytes.trim_ascii();
    let nibble = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let ok = hex.len() == 64
        && secret.iter_mut().zip(hex.chunks(2)).all(|(out, pair)| {
            match (
                pair.first().and_then(|c| nibble(*c)),
                pair.get(1).and_then(|c| nibble(*c)),
            ) {
                (Some(high), Some(low)) => {
                    *out = (high << 4) | low;
                    true
                }
                _ => false,
            }
        });
    if ok {
        Some(secret)
    } else {
        wipe(&mut secret);
        None
    }
}

/// Resolves and decodes `auth.signing_key` into a wiping 32-byte [`busbar_plugin_sdk::secure::SecureVec`]
/// for at-rest keyset sealing (rc1's `keyset_seal`), handling `env`, `file`, and `module` sources.
///
/// # Errors
/// Returns an error string when the configured key cannot resolve or is not a valid 32-byte / 64-hex secret.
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

/// The 32-byte secret `key` resolves to (raw, or 64 hex digits), or rc1's refusal naming `field`.
///
/// # Errors
/// Returns an error string when `key` is unset/unreadable or not 32 raw bytes / 64 hex digits.
pub fn secret_of(key: &busbar_config::Key, field: &str) -> Result<[u8; 32], String> {
    use busbar_config::Key;
    let read = match key {
        Key::Env(name) => std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes),
        Key::File(path) => std::fs::read(path).ok(),
        // An inline value is refused at load (rc1's inline-literal rule); a secret module form is resolved by custody.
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

/// The JSON payload of `body` (`<payload>.<signature>`, both base64url) when `key`'s signature over it verifies.
fn signed(body: &str, key: &VerifyingKey) -> Option<Value> {
    let (payload, signature) = body.split_once('.')?;
    let payload = strict(payload)?;
    let signature: [u8; 64] = strict(signature)?.get(..)?.try_into().ok()?;
    key.verify_strict(&payload, &signature).ok()?;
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

/// base64url as rc1 reads a token segment: strict, no padding (a padded segment is refused).
fn strict(segment: &str) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    if segment.contains('=') {
        return None;
    }
    base64url_decode(segment.as_bytes())
}

#[cfg(test)]
pub(crate) mod testing {
    //! rc1's delegate mint, re-written for the tests from its `delegate_token` (an oracle independent of the
    //! verifier above).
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
    fn a_verify_only_secret_verifies_and_never_signs() {
        let (old, new) = ([1u8; 32], [2u8; 32]);
        let before = Signer::of_secret(&old).expect("the old signer");
        let token = before.mint(ROOT, 2_000, "g1");
        let rotated = Signer::of_secrets(&new, &[old]).expect("the rotated signer");
        assert_eq!(
            rotated.key_claims(&token, 1_000).map(|c| c.sub),
            Some(ROOT.to_owned())
        );
        let now = 1_000;
        let by_old = delegate(&old, &claims(&old, now, ""));
        assert!(rotated.delegate(&by_old, now).is_some());
        let fresh = Signer::of_secret(&new).expect("the new signer alone");
        assert_eq!(fresh.key_claims(&token, 1_000), None);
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
}
