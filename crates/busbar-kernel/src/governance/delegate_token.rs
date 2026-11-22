// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The DELEGATED credential (A2 v2): a Busbar-signed, short-lived, self-contained token
//! (`bbd_...`) that narrows a stored root key. It is never a key row: mint writes nothing, and
//! verify is a signature plus strict claims. This module owns the token format, the delegate
//! signing keyset and the token id; admission, mint policy and revocation live elsewhere.
//!
//! Wire form: `bbd_` + base64url(JSON payload) + `.` + base64url(Ed25519 signature). The payload
//! decodes with `deny_unknown_fields`, so a claim this build does not know refuses the token
//! instead of being ignored, and `v` other than 1 is refused. A `bbk_` verifier answers
//! `Malformed` for a `bbd_` token (wrong prefix) and this verifier refuses `bbk_`.
//!
//! Keys: the delegate signing key is the Ed25519 key of
//! `sha256("busbar/delegate/v1" || signing secret)`, a derivation of its own (as the engine
//! identity key's), never a plane signing-domain subkey, so no declared domain can sign a
//! delegate. Its kid is `d` + the first 16 hex of `sha256(public key)`: a new signing secret has a
//! new kid by construction. A keyset holds the current key (the only one that mints) and the
//! verify-only keys of a signing-key rotation (`auth.signing_keys_verify_only`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use busbar_contract::crypto::ed25519::{SigningKey, VerifyingKey};
use busbar_contract::crypto::{self, HmacSha256Key, RngError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The prefix of a delegated token. Distinct from the stored key's `bbk_`.
pub const DELEGATE_TOKEN_PREFIX: &str = "bbd_";

/// The prefix of a delegated token id (`j`).
pub const DELEGATE_ID_PREFIX: &str = "dt_";

/// The one claims version this build understands.
pub const DELEGATE_TOKEN_VERSION: u64 = 1;

/// The most ancestors a token names in `ch` (depth cap 3 = the token plus 2 ancestors).
pub const MAX_DELEGATE_CHAIN: usize = 2;

/// The largest encoded token a mint hands out, in bytes; a larger one is refused (fewer scopes).
pub const MAX_DELEGATE_TOKEN_BYTES: usize = 4096;

/// Derivation label of the delegate signing key's seed.
const DELEGATE_SIGNING_LABEL: &[u8] = b"busbar/delegate/v1";

/// Derivation label of the token id MAC key.
const DELEGATE_ID_LABEL: &[u8] = b"busbar/delegate-id/v1";

/// Token id layout: expiry (8 bytes, big-endian) || random (12) || truncated MAC (10).
const ID_EXP_LEN: usize = 8;
const ID_RANDOM_LEN: usize = 12;
const ID_MAC_LEN: usize = 10;
const ID_LEN: usize = ID_EXP_LEN + ID_RANDOM_LEN + ID_MAC_LEN;

/// Scopes a token grants: per plane-declared grant kind, an explicit non-empty list. Core names
/// no kind.
pub type DelegateScopes = BTreeMap<String, Vec<String>>;

/// One ancestor delegate in `ch`, outermost first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainLink {
    /// The ancestor's token id.
    pub j: String,
    /// The ancestor's spend ceiling in micros, when it had one (never 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c: Option<u64>,
}

/// The verified claims of a delegated token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateClaims {
    /// Claims version; only [`DELEGATE_TOKEN_VERSION`] verifies.
    pub v: u64,
    /// The root STORED key id. Every delegate in a chain names the same root.
    pub sub: String,
    /// The root key's binding generation at mint (`None` when the root carries none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<String>,
    /// This token's id ([`DELEGATE_ID_PREFIX`]); it states the token's expiry.
    pub j: String,
    /// Ancestor delegates, outermost first, at most [`MAX_DELEGATE_CHAIN`]. Empty when a stored
    /// key minted this token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ch: Vec<ChainLink>,
    /// Granted scopes per kind.
    pub sc: DelegateScopes,
    /// Audience, when bound to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a: Option<String>,
    /// Mint time, Unix seconds.
    pub iat: u64,
    /// Expiry, Unix seconds.
    pub exp: u64,
    /// Spend ceiling in micros (never 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c: Option<u64>,
    /// The delegate signing key id.
    pub kid: String,
    /// `plugin:<instance>` when a plane minted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// What a mint signs, borrowed from the caller. The signer adds `v`, `j` and `kid`.
#[derive(Debug, Clone, Copy)]
pub struct DelegateMint<'a> {
    pub sub: &'a str,
    pub g: Option<&'a str>,
    pub ch: &'a [ChainLink],
    pub sc: &'a DelegateScopes,
    pub a: Option<&'a str>,
    pub iat: u64,
    pub exp: u64,
    pub c: Option<u64>,
    pub via: Option<&'a str>,
}

/// A minted delegate: the id (the revocation handle), the token (returned once, never logged)
/// and its expiry.
pub struct MintedDelegate {
    pub id: String,
    pub token: String,
    pub exp: u64,
}

impl std::fmt::Debug for MintedDelegate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedDelegate")
            .field("id", &self.id)
            .field("token", &"<redacted delegated token>")
            .field("exp", &self.exp)
            .finish()
    }
}

/// A mint refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum DelegateMintError {
    /// The claims break a format rule: empty scopes or an empty kind, more than
    /// [`MAX_DELEGATE_CHAIN`] ancestors, a ceiling of 0, an ancestor id that is not a token id, or
    /// `exp` not after `iat`.
    InvalidClaims,
    /// The encoded token is longer than [`MAX_DELEGATE_TOKEN_BYTES`].
    TooLarge,
    /// The random source did not answer, so no token id can be made.
    Rng,
}

impl std::fmt::Display for DelegateMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DelegateMintError::InvalidClaims => "delegated token claims break the format",
            DelegateMintError::TooLarge => "delegated token too large",
            DelegateMintError::Rng => "random source unavailable",
        })
    }
}

impl From<RngError> for DelegateMintError {
    fn from(_: RngError) -> Self {
        DelegateMintError::Rng
    }
}

/// A verify refusal. Every arm refuses fail-closed; the distinctions are for audit and tests.
#[derive(Debug, PartialEq, Eq)]
pub enum DelegateVerifyError {
    /// Not a delegated token shape: wrong prefix (a `bbk_` token too), not two base64url
    /// segments, or a payload that does not decode strictly (an unknown claim included).
    Malformed,
    /// `v` is not [`DELEGATE_TOKEN_VERSION`].
    UnsupportedVersion,
    /// The `kid` names no key of this keyset (a key no longer current nor verify-only).
    UnknownKid,
    /// The Ed25519 signature did not verify under the selected key.
    BadSignature,
    /// Signed claims that break a format rule (see [`DelegateMintError::InvalidClaims`]), or a
    /// `j` whose stated expiry is not the token's.
    InvalidClaims,
    /// The token is past its `exp`.
    Expired,
    /// The audience claim does not match the boundary it was presented on.
    AudienceMismatch,
}

impl std::fmt::Display for DelegateVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DelegateVerifyError::Malformed => "malformed delegated token",
            DelegateVerifyError::UnsupportedVersion => "unsupported delegated token version",
            DelegateVerifyError::UnknownKid => "unknown delegate signing-key id",
            DelegateVerifyError::BadSignature => "bad signature",
            DelegateVerifyError::InvalidClaims => "invalid delegated token claims",
            DelegateVerifyError::Expired => "token expired",
            DelegateVerifyError::AudienceMismatch => "audience mismatch",
        })
    }
}

/// One signing secret's delegate keys: the verifying key under its kid, and the id MAC key.
#[derive(Clone)]
struct KeyEntry {
    kid: String,
    verifying: VerifyingKey,
    id_mac: HmacSha256Key,
}

/// The delegate keyset: the current signing secret's keys (the only ones that mint) and the
/// verify-only secrets' keys (a rotation in progress). At most 1 + 2 entries, so a kid is found by
/// a short walk.
pub struct DelegateKeyset {
    signing: SigningKey,
    /// `keys[0]` is the current key; the rest are verify-only.
    keys: Vec<KeyEntry>,
}

impl std::fmt::Debug for DelegateKeyset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        for entry in &self.keys {
            list.entry(&entry.kid);
        }
        list.finish()
    }
}

impl DelegateKeyset {
    /// The keyset of the current `auth.signing_key` secret and the `auth.signing_keys_verify_only`
    /// secrets. A verify-only secret equal to the current one (or to another) adds nothing.
    pub fn new(current: &[u8; 32], verify_only: &[[u8; 32]]) -> Result<Self, crypto::Error> {
        let signing = delegate_signing_key(current);
        let mut keys = Vec::with_capacity(1 + verify_only.len());
        keys.push(key_entry(current, signing.verifying_key())?);
        for secret in verify_only {
            let verifying = delegate_signing_key(secret).verifying_key();
            if keys.iter().any(|k| k.verifying == verifying) {
                continue;
            }
            keys.push(key_entry(secret, verifying)?);
        }
        Ok(Self { signing, keys })
    }

    /// The current (minting) key's kid.
    #[must_use]
    pub fn current_kid(&self) -> &str {
        &self.keys[0].kid
    }

    /// Mints a delegated token with the current key: makes its id, signs, and refuses a token
    /// longer than [`MAX_DELEGATE_TOKEN_BYTES`]. Writes nothing anywhere.
    pub fn mint(&self, m: &DelegateMint<'_>) -> Result<MintedDelegate, DelegateMintError> {
        let _ = (&self.signing, &self.keys[0].id_mac, m);
        todo!("A2-TOKEN red: mint is not built yet")
    }

    /// Verifies a `bbd_` token: strict decode, version, kid in this keyset, strict signature,
    /// claim format, `exp > now`, and the audience against `expected_aud` (`None` = a plain data
    /// route: the token must carry none; `Some(x)` = it must carry exactly `x`). Nothing is
    /// looked up beyond the keyset: the root row, deny entries and revoked ids are the caller's.
    pub fn verify(
        &self,
        token: &str,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Result<DelegateClaims, DelegateVerifyError> {
        let _ = (self, token, now, expected_aud);
        todo!("A2-TOKEN red: verify is not built yet")
    }

    /// A fresh token id for root `sub` expiring at `exp`, MACed under the current key:
    /// `dt_` + base64url(exp (8, big-endian) || random (12) || HMAC-SHA256(sub || exp || random)
    /// truncated to 10). It states its own expiry and proves, with no lookup, that this fleet
    /// minted it for this root.
    pub fn new_token_id(&self, sub: &str, exp: u64) -> Result<String, RngError> {
        let _ = (self, sub, exp);
        todo!("A2-TOKEN red: token ids are not built yet")
    }

    /// Whether `id` is a token id this keyset (current or verify-only) made for root `sub`. The
    /// MAC is compared in constant time; a changed expiry, random part or root fails it.
    #[must_use]
    pub fn token_id_belongs_to(&self, id: &str, sub: &str) -> bool {
        let _ = (self, id, sub);
        todo!("A2-TOKEN red: the id check is not built yet")
    }
}

/// The expiry a token id states (Unix seconds), or `None` when `id` is not a token id. Says
/// nothing about who minted it: see [`DelegateKeyset::token_id_belongs_to`].
#[must_use]
pub fn token_id_exp(id: &str) -> Option<u64> {
    let _ = id;
    todo!("A2-TOKEN red: token ids are not built yet")
}

fn decode_token_id(id: &str) -> Option<[u8; ID_LEN]> {
    let body = id.strip_prefix(DELEGATE_ID_PREFIX)?;
    // Slack for decode_slice's length estimate; exactly ID_LEN decoded bytes are an id.
    let mut buf = [0u8; ID_LEN + 3];
    match URL_SAFE_NO_PAD.decode_slice(body, &mut buf) {
        Ok(ID_LEN) => {
            let mut raw = [0u8; ID_LEN];
            raw.copy_from_slice(&buf[..ID_LEN]);
            Some(raw)
        }
        _ => None,
    }
}

/// sha256(label || secret): a seed derived from the signing secret under its own label, hashed as
/// a stream so no heap copy of the secret is left behind.
fn labelled_seed(label: &[u8], secret: &[u8; 32]) -> busbar_contract::secure::SecureArray<32> {
    let mut digest = crate::hashing::Sha256::new();
    digest.update(label);
    digest.update(secret);
    busbar_contract::secure::SecureArray::from(digest.finalize())
}

/// The delegate signing key: Ed25519 of `sha256("busbar/delegate/v1" || secret)`. PANIC: every
/// 32-byte seed is a valid RFC 8032 seed, so this fails only if the crypto backend refuses
/// Ed25519 outright, and a node without its signing keys cannot run.
fn delegate_signing_key(secret: &[u8; 32]) -> SigningKey {
    let seed = labelled_seed(DELEGATE_SIGNING_LABEL, secret);
    SigningKey::from_seed(&seed)
        .unwrap_or_else(|e| panic!("crypto backend refused an Ed25519 seed: {e}"))
}

fn key_entry(secret: &[u8; 32], verifying: VerifyingKey) -> Result<KeyEntry, crypto::Error> {
    let id_seed = labelled_seed(DELEGATE_ID_LABEL, secret);
    let id_mac = HmacSha256Key::new(&*id_seed)?;
    Ok(KeyEntry {
        kid: delegate_kid(&verifying),
        verifying,
        id_mac,
    })
}

/// `d` + the first 16 hex of sha256(public key).
fn delegate_kid(key: &VerifyingKey) -> String {
    let digest = crate::hashing::Sha256::digest(key.to_bytes());
    let mut kid = String::with_capacity(17);
    kid.push('d');
    kid.push_str(&hex::encode(&digest[..8]));
    kid
}

#[cfg(test)]
#[path = "tests/delegate_token_tests.rs"]
mod tests;
