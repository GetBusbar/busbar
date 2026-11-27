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

/// Whether `token` is one of core's own signed credentials: a stored key's `bbk_` token or a
/// delegated `bbd_` token. Every carrier and bearer classifier asks this one question, so a
/// delegate is judged by the `keys` member exactly where a stored key is, and never handed to
/// another verifier or exchanged.
#[must_use]
pub fn is_core_signed(token: &str) -> bool {
    token.starts_with(super::signing::TOKEN_PREFIX) || token.starts_with(DELEGATE_TOKEN_PREFIX)
}

/// The prefix of a delegated token. Distinct from the stored key's `bbk_`.
pub const DELEGATE_TOKEN_PREFIX: &str = "bbd_";

/// The prefix of a delegated token id (`j`).
pub const DELEGATE_ID_PREFIX: &str = "dt_";

/// The one claims version this build understands.
const DELEGATE_TOKEN_VERSION: u64 = 1;

/// The most ancestors a token names in `ch` (depth cap 3 = the token plus 2 ancestors).
pub const MAX_DELEGATE_CHAIN: usize = 2;

/// The largest encoded token a mint hands out, in bytes; a larger one is refused (fewer scopes).
pub const MAX_DELEGATE_TOKEN_BYTES: usize = 4096;

/// Derivation label of the delegate signing key's seed.
const DELEGATE_SIGNING_LABEL: &[u8] = b"busbar/delegate/v1";

/// Derivation label of the token id MAC key.
const DELEGATE_ID_LABEL: &[u8] = b"busbar/delegate-id/v1";

/// Token id layout: expiry (8 bytes, big-endian) || random (12) || root tag (10) || lineage tag
/// (10). The root tag proves the id was minted for a root `sub` (a stored key revokes any id of its
/// tree); the lineage tag also binds the minter (the minting delegate's `j`, empty for a stored
/// key), so a delegate proves it minted an id without being able to claim its parent's or a
/// sibling's, which it reads in its own `ch`.
const ID_EXP_LEN: usize = 8;
const ID_RANDOM_LEN: usize = 12;
const ID_MAC_LEN: usize = 10;
const ID_BODY_LEN: usize = ID_EXP_LEN + ID_RANDOM_LEN;
const ID_ROOT_TAG: std::ops::Range<usize> = ID_BODY_LEN..ID_BODY_LEN + ID_MAC_LEN;
const ID_LINEAGE_TAG: std::ops::Range<usize> = ID_BODY_LEN + ID_MAC_LEN..ID_LEN;
const ID_LEN: usize = ID_BODY_LEN + 2 * ID_MAC_LEN;

/// Domain bytes that keep the two id tags' MAC inputs apart under the one id key.
const ID_ROOT_DOMAIN: &[u8] = b"r";
const ID_LINEAGE_DOMAIN: &[u8] = b"m";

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

/// The claims as signed: the same names and order as [`DelegateClaims`], borrowed, so the signed
/// payload is what serializing `DelegateClaims` writes.
#[derive(Serialize)]
struct WireClaims<'a> {
    v: u64,
    sub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    g: Option<&'a str>,
    j: &'a str,
    #[serde(skip_serializing_if = "no_ancestors")]
    ch: &'a [ChainLink],
    sc: &'a DelegateScopes,
    #[serde(skip_serializing_if = "Option::is_none")]
    a: Option<&'a str>,
    iat: u64,
    exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    c: Option<u64>,
    kid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<&'a str>,
}

/// A minted delegate: the id (the revocation handle), the token (returned once, never logged)
/// and its expiry.
pub struct MintedDelegate {
    pub id: String,
    pub token: busbar_contract::secure::SecureString,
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
    /// The claims break a format rule: empty scopes, an empty kind name or list, an empty or `*`
    /// scope item, more than [`MAX_DELEGATE_CHAIN`] ancestors, a ceiling of 0, an ancestor id that
    /// is not a token id or that expires before this token, or `exp` not after `iat`.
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
    /// The encoded token is longer than [`MAX_DELEGATE_TOKEN_BYTES`] (refused before any decode).
    TooLarge,
    /// `iat` is later than this node's now.
    NotYetIssued,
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
            DelegateVerifyError::TooLarge => "delegated token too large",
            DelegateVerifyError::NotYetIssued => "delegated token issued in the future",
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
        Self::of_secrets(current, verify_only.iter())
    }

    /// [`DelegateKeyset::new`] over borrowed secrets: the verify-only secrets stay where their owner
    /// holds them (wiped on drop, `SigningKeys::verify_only`), and no copy of one is collected.
    pub(crate) fn of_secrets<'a>(
        current: &[u8; 32],
        verify_only: impl ExactSizeIterator<Item = &'a [u8; 32]>,
    ) -> Result<Self, crypto::Error> {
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
        if m.exp <= m.iat || !chain_ok(m.ch, m.exp) || !scopes_ok(m.sc) || m.c == Some(0) {
            return Err(DelegateMintError::InvalidClaims);
        }
        // The minter is the delegate whose link the mint appended last to `ch`; none for a stored key.
        let minter = m.ch.last().map(|link| link.j.as_str());
        let id = self.new_token_id(m.sub, minter, m.exp)?;
        let token = crate::cold::governance::state::signing_token(
            &self.signing,
            DELEGATE_TOKEN_PREFIX,
            &WireClaims {
                v: DELEGATE_TOKEN_VERSION,
                sub: m.sub,
                g: m.g,
                j: &id,
                ch: m.ch,
                sc: m.sc,
                a: m.a,
                iat: m.iat,
                exp: m.exp,
                c: m.c,
                kid: self.current_kid(),
                via: m.via,
            },
        );
        if token.len() > MAX_DELEGATE_TOKEN_BYTES {
            return Err(DelegateMintError::TooLarge);
        }
        Ok(MintedDelegate {
            id,
            token: busbar_contract::secure::SecureString::from(token),
            exp: m.exp,
        })
    }

    /// Verifies a `bbd_` token: length (at most [`MAX_DELEGATE_TOKEN_BYTES`], before any
    /// decode), strict decode, version, kid in this keyset, strict signature, claim format,
    /// `exp > now`, `iat <= now` (no skew: the stored-key verifier allows none either), and the audience against `expected_aud` (`None` = a plain data
    /// route: the token must carry none; `Some(x)` = it must carry exactly `x`). Nothing is
    /// looked up beyond the keyset: the root row, deny entries and revoked ids are the caller's.
    pub fn verify(
        &self,
        token: &str,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Result<DelegateClaims, DelegateVerifyError> {
        self.verify_for(
            token,
            now,
            super::signing::AudienceRule::Exact(expected_aud),
        )
    }

    /// [`Self::verify`] under an audience rule: the delegate surface verifies with
    /// [`super::signing::AudienceRule::Protected`], every other route with `Exact`.
    pub fn verify_for(
        &self,
        token: &str,
        now: u64,
        rule: super::signing::AudienceRule<'_>,
    ) -> Result<DelegateClaims, DelegateVerifyError> {
        if token.len() > MAX_DELEGATE_TOKEN_BYTES {
            return Err(DelegateVerifyError::TooLarge);
        }
        let body = token
            .strip_prefix(DELEGATE_TOKEN_PREFIX)
            .ok_or(DelegateVerifyError::Malformed)?;
        let (payload_b64, sig_b64) = body.split_once('.').ok_or(DelegateVerifyError::Malformed)?;
        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| DelegateVerifyError::Malformed)?;
        // decode_slice checks room against its length estimate (66 for 86 characters), so the
        // stack buffer has that slack; exactly 64 decoded bytes are a signature.
        let mut sig_buf = [0u8; 66];
        let mut sig = [0u8; 64];
        match URL_SAFE_NO_PAD.decode_slice(sig_b64, &mut sig_buf) {
            Ok(64) => sig.copy_from_slice(&sig_buf[..64]),
            _ => return Err(DelegateVerifyError::Malformed),
        }
        let claims: DelegateClaims =
            busbar_contract::json::parse(&payload).map_err(|_| DelegateVerifyError::Malformed)?;
        if claims.v != DELEGATE_TOKEN_VERSION {
            return Err(DelegateVerifyError::UnsupportedVersion);
        }
        let key = self
            .entry(&claims.kid)
            .ok_or(DelegateVerifyError::UnknownKid)?;
        key.verifying
            .verify_strict(&payload, &sig)
            .map_err(|_| DelegateVerifyError::BadSignature)?;
        if claims.exp <= claims.iat
            || !chain_ok(&claims.ch, claims.exp)
            || !scopes_ok(&claims.sc)
            || claims.c == Some(0)
            || token_id_exp(&claims.j) != Some(claims.exp)
        {
            return Err(DelegateVerifyError::InvalidClaims);
        }
        if claims.exp <= now {
            return Err(DelegateVerifyError::Expired);
        }
        if claims.iat > now {
            return Err(DelegateVerifyError::NotYetIssued);
        }
        if !rule.admits(claims.a.as_deref()) {
            return Err(DelegateVerifyError::AudienceMismatch);
        }
        Ok(claims)
    }

    /// The verifying key `kid` names in this keyset, as bytes: what a retained proof compares to
    /// learn that the key which verified it is still trusted after a keyset change.
    #[must_use]
    pub(crate) fn verifying_key_bytes(&self, kid: &str) -> Option<[u8; 32]> {
        self.entry(kid).map(|entry| entry.verifying.to_bytes())
    }

    /// A fresh token id for root `sub`, minted by `minter` (the minting delegate's `j`; `None` for
    /// a stored key), expiring at `exp`, MACed under the current key:
    /// `dt_` + base64url(exp (8, big-endian) || random (12) || root tag (10) || lineage tag (10)).
    /// It states its own expiry and proves, with no lookup, that this fleet minted it for this
    /// root ([`Self::token_id_belongs_to`]) and by this minter ([`Self::token_id_minted_by`]).
    pub fn new_token_id(
        &self,
        sub: &str,
        minter: Option<&str>,
        exp: u64,
    ) -> Result<String, RngError> {
        let mut raw = [0u8; ID_LEN];
        raw[..ID_EXP_LEN].copy_from_slice(&exp.to_be_bytes());
        crypto::fill(&mut raw[ID_EXP_LEN..ID_BODY_LEN])?;
        let key = &self.keys[0].id_mac;
        let root = id_root_mac(key, sub, &raw);
        let lineage = id_lineage_mac(key, sub, minter, &raw);
        raw[ID_ROOT_TAG].copy_from_slice(&root[..ID_MAC_LEN]);
        raw[ID_LINEAGE_TAG].copy_from_slice(&lineage[..ID_MAC_LEN]);
        let mut id = String::with_capacity(DELEGATE_ID_PREFIX.len() + ID_LEN.div_ceil(3) * 4);
        id.push_str(DELEGATE_ID_PREFIX);
        URL_SAFE_NO_PAD.encode_string(raw, &mut id);
        Ok(id)
    }

    /// Whether `id` is a token id this keyset (current or verify-only) made for root `sub`, by
    /// any minter in its tree: the check a stored key's revoke runs. The tag is compared in
    /// constant time; a changed expiry, random part or root fails it.
    #[must_use]
    pub fn token_id_belongs_to(&self, id: &str, sub: &str) -> bool {
        let Some(raw) = decode_token_id(id) else {
            return false;
        };
        let mut any = false;
        for key in &self.keys {
            let mac = id_root_mac(&key.id_mac, sub, &raw);
            any |=
                busbar_contract::redacted::constant_time_eq(&mac[..ID_MAC_LEN], &raw[ID_ROOT_TAG]);
        }
        any
    }

    /// Whether `id` is a token id this keyset made for root `sub` and minted by `minter` (a
    /// delegate's `j`; `None` = the stored key itself): the check a delegate's revoke runs, so it
    /// reaches only what it minted, never its parent's or a sibling's id. Constant time, as
    /// [`Self::token_id_belongs_to`].
    #[must_use]
    pub fn token_id_minted_by(&self, id: &str, sub: &str, minter: Option<&str>) -> bool {
        let Some(raw) = decode_token_id(id) else {
            return false;
        };
        let mut any = false;
        for key in &self.keys {
            let mac = id_lineage_mac(&key.id_mac, sub, minter, &raw);
            any |= busbar_contract::redacted::constant_time_eq(
                &mac[..ID_MAC_LEN],
                &raw[ID_LINEAGE_TAG],
            );
        }
        any
    }

    fn entry(&self, kid: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

/// The expiry a token id states (Unix seconds), or `None` when `id` is not a token id. Says
/// nothing about who minted it: see [`DelegateKeyset::token_id_belongs_to`].
#[must_use]
pub fn token_id_exp(id: &str) -> Option<u64> {
    let raw = decode_token_id(id)?;
    let mut exp = [0u8; ID_EXP_LEN];
    exp.copy_from_slice(&raw[..ID_EXP_LEN]);
    Some(u64::from_be_bytes(exp))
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

/// The root tag's MAC: HMAC-SHA256 over `"r" || len(sub) || sub || exp || random` (the id's first
/// 20 bytes). The length prefix and the fixed-length tail keep the concatenation unambiguous.
fn id_root_mac(key: &HmacSha256Key, sub: &str, raw: &[u8; ID_LEN]) -> [u8; 32] {
    let sub_len = (sub.len() as u64).to_be_bytes();
    key.sign_parts(&[
        ID_ROOT_DOMAIN,
        &sub_len,
        sub.as_bytes(),
        &raw[..ID_BODY_LEN],
    ])
}

/// The lineage tag's MAC: HMAC-SHA256 over
/// `"m" || len(sub) || sub || len(minter) || minter || exp || random`, the minter empty for a
/// stored key (a delegate's `j` is never empty).
fn id_lineage_mac(
    key: &HmacSha256Key,
    sub: &str,
    minter: Option<&str>,
    raw: &[u8; ID_LEN],
) -> [u8; 32] {
    let minter = minter.unwrap_or("");
    let sub_len = (sub.len() as u64).to_be_bytes();
    let minter_len = (minter.len() as u64).to_be_bytes();
    key.sign_parts(&[
        ID_LINEAGE_DOMAIN,
        &sub_len,
        sub.as_bytes(),
        &minter_len,
        minter.as_bytes(),
        &raw[..ID_BODY_LEN],
    ])
}

/// `skip_serializing_if` for the borrowed `ch`: a token a stored key minted carries no `ch`.
fn no_ancestors(ch: &&[ChainLink]) -> bool {
    ch.is_empty()
}

/// At most [`MAX_DELEGATE_CHAIN`] ancestors, each a token id with no ceiling of 0 that lives at
/// least as long as the token (`exp`): a child never outlives an ancestor.
fn chain_ok(ch: &[ChainLink], exp: u64) -> bool {
    ch.len() <= MAX_DELEGATE_CHAIN
        && ch.iter().all(|link| {
            link.c != Some(0) && token_id_exp(&link.j).is_some_and(|ancestor| ancestor >= exp)
        })
}

/// The domain label the scope digest is framed under, so no other SHA-256 in the engine can stand
/// for it.
const DELEGATE_SCOPE_DIGEST_LABEL: &[u8] = b"busbar/delegate-sc/v1";

/// SHA-256 OF A TOKEN'S CANONICAL SCOPES (design section 9): what the `credential.delegate` mint
/// row and every audit record of a unit admitted on the token carry, so the scope lists are not
/// repeated per record. Canonical is the order the token signs: kinds in key order (`sc` is a
/// `BTreeMap`), each kind's scopes in the token's own order. Framed under its label, then the kind
/// count and, per kind, its length-prefixed name, its scope count and each length-prefixed scope
/// (lengths and counts as eight big-endian bytes), so no two scope sets frame alike.
#[must_use]
pub fn scope_digest(sc: &DelegateScopes) -> [u8; 32] {
    let mut digest = crate::hashing::Sha256::new();
    let mut frame = |bytes: &[u8]| {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    };
    frame(DELEGATE_SCOPE_DIGEST_LABEL);
    frame(&(sc.len() as u64).to_be_bytes());
    for (kind, scopes) in sc {
        frame(kind.as_bytes());
        frame(&(scopes.len() as u64).to_be_bytes());
        for scope in scopes {
            frame(scope.as_bytes());
        }
    }
    digest.finalize()
}

impl DelegateClaims {
    /// The delegate tail every audit record of a unit admitted on this token seals (design
    /// section 9): the token id, the ancestor ids, `exp`, the audience, the token's own ceiling
    /// and [`scope_digest`]. Built once per unit, off the verified claims; no key row is read.
    #[must_use]
    pub fn audit_facts(&self) -> busbar_kernel_audit::DelegateFacts {
        busbar_kernel_audit::DelegateFacts {
            id: self.j.clone(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "bounded by MAX_DELEGATE_CHAIN (ancestor ids, refused above it at verify): DelegateFacts owns the ids it seals, once per admitted unit"
                )
            )]
            chain: self.ch.iter().map(|link| link.j.clone()).collect(),
            exp: self.exp,
            audience: self.a.clone(),
            ceiling: self.c,
            scope_digest: scope_digest(&self.sc),
        }
    }
}

/// At least one kind; each kind named and its list non-empty; each item named and never `*`, so
/// no token ever reads as "all".
fn scopes_ok(sc: &DelegateScopes) -> bool {
    !sc.is_empty()
        && sc.iter().all(|(kind, list)| {
            !kind.is_empty()
                && !list.is_empty()
                && list.iter().all(|item| !item.is_empty() && item != "*")
        })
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
pub(super) fn delegate_signing_key(secret: &[u8; 32]) -> SigningKey {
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
#[cfg(not(busbar_loom_models))]
#[path = "tests/delegate_token_tests.rs"]
mod tests;
