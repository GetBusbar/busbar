// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The deployment keyset (rc1's `root::keyset::bind_split` over `BootIdentity::stored_keyset` and `keep_keyset`): the
//! one Ed25519 seed that signs the audit chain's certificate lines, kept by the configured store in rc1's own row,
//! so a store rc1 kept reads here and this one reads on rc1: core's host-private namespace, instance `busbar.boot`,
//! schema `busbar.keyset.v1`, key `deployment`, its value the seed as 64 lower-case hex digits (rc1's plain row), or
//! rc1's at-rest envelope (`v1:aead:...`) when the row is sealed under the at-rest key `auth.signing_key` derives.
//! The first node to ask mints the seed and keeps it with one conditional commit (absent, then put); every other node
//! and every restart reads the one kept. The seed is held only in wiping buffers and the backend's key.

use busbar_crypto::{ed25519, LocalSigner, Signer};
use busbar_host::store::Durability;
use busbar_plugin_sdk::secure::SecureVec;

use super::{absent, exact, put};
use crate::{
    journal::{Body, Class, Frame, Journal, Reader},
    store::{CoreStore, Outcome, Scope},
};

/// rc1's `boot_identity::INSTANCE`, `KEYSET_SCHEMA` and `KEYSET_KEY`.
const INSTANCE: &str = "busbar.boot";
const KEYSET_SCHEMA: &str = "busbar.keyset.v1";
const KEYSET_KEY: &[u8] = b"deployment";
/// rc1's at-rest envelope head.
const SEALED: &[u8] = b"v1:aead:";
/// How often a commit that lost to another node's is read again before the bind gives up.
const ATTEMPTS: usize = 8;
const DIGITS: &[u8; 16] = b"0123456789abcdef";
/// rc1's `KEYSET_NO_AT_REST_KEY` and `KEYSET_UNOPENABLE`.
const NO_AT_REST_KEY: &str = "the deployment keyset is sealed under the at-rest key derived from auth.signing_key, and this node has no auth.signing_key: set the same auth.signing_key on every node that shares the store";
const KEYSET_UNOPENABLE: &str = "the deployment keyset does not open under the at-rest key derived from this node's auth.signing_key: it was sealed under a different auth.signing_key. Every node that shares the store must use the same auth.signing_key";
const KEYSET_META: [&str; 4] = ["deployment", "", KEYSET_SCHEMA, ""];

fn store_error(error: crate::store::StoreError) -> String {
    format!("the deployment keyset: the store answered {error:?}")
}

/// Seals `plain` under `at_rest_key` (`v1:aead:`) when configured on a durable store.
fn seal(
    plain: SecureVec,
    at_rest_key: Option<&[u8]>,
    durability: Durability,
) -> Result<SecureVec, String> {
    if let Some(material) = at_rest_key.filter(|_| durability != Durability::Ephemeral) {
        let env = crate::atrest::Sealer::of_material(material)?
            .seal_credential(KEYSET_META, plain.as_slice())?;
        return Ok(SecureVec::from(env.into_bytes()));
    }
    Ok(plain)
}

/// The seed as rc1 keeps it: 64 lower-case hex digits, in a wiping buffer.
fn hex_of(seed: &[u8; 32]) -> Result<SecureVec, String> {
    let full = |_| "the deployment keyset buffer is full".to_owned();
    let mut out = SecureVec::with_capacity(64).map_err(full)?;
    for byte in seed {
        out.push(DIGITS[usize::from(byte >> 4)]).map_err(full)?;
        out.push(DIGITS[usize::from(byte & 0x0f)]).map_err(full)?;
    }
    Ok(out)
}

/// The signer of a kept row: opens `v1:aead:` under `at_rest_key`, or decodes a plain seed row
/// (refused once the store's at-rest marker fences plaintext rows).
fn opened(
    row: &SecureVec,
    at_rest_key: Option<&[u8]>,
    fenced: bool,
) -> Result<LocalSigner, String> {
    let owned;
    let text = if row.as_slice().starts_with(SEALED) {
        let material = at_rest_key.ok_or_else(|| NO_AT_REST_KEY.to_owned())?;
        let env = std::str::from_utf8(row.as_slice())
            .map_err(|_| "the deployment keyset row is malformed".to_owned())?;
        owned = crate::atrest::Sealer::of_material(material)?
            .open_credential(KEYSET_META, env)
            .ok_or_else(|| KEYSET_UNOPENABLE.to_owned())?;
        owned.as_slice()
    } else if fenced {
        return Err(
            "the deployment keyset row is plaintext after at-rest sealing fence".to_owned(),
        );
    } else {
        row.as_slice()
    };
    let invalid = || "the stored deployment keyset is invalid".to_owned();
    if text.len() != 64 || text.iter().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid());
    }
    let seed = busbar_plugin_sdk::codec::hex_decode(text).ok_or_else(invalid)?;
    let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| invalid())?;
    LocalSigner::from_seed(seed).map_err(|_| invalid())
}

/// The deployment key `store` keeps (rc1's `bind_key` with a store and no sealed Bootstrap record yet): the kept
/// seed, or one minted from the backend's CSPRNG and kept with one conditional commit; another node's that won the
/// commit is read and used. `at_rest_key`: `auth.signing_key` bytes (rc1's `keyset_seal`).
pub(super) async fn deployment(
    store: &CoreStore,
    at_rest_key: Option<&[u8]>,
) -> Result<LocalSigner, String> {
    use crate::atrest::{self, AT_REST_KIDS_KEY as KK, AT_REST_KID_SCHEMA as KS};
    let scope = Scope::host_private(INSTANCE).map_err(store_error)?;
    let durability = store.store().info().durability;
    let sealer = at_rest_key
        .filter(|_| durability != Durability::Ephemeral)
        .map(atrest::Sealer::of_material)
        .transpose()?;
    for _ in 0..ATTEMPTS {
        let marker = store.get(&scope, KS, KK).await.map_err(store_error)?;
        let fenced = marker
            .as_ref()
            .map(|b| atrest::decode_marker(b.as_slice()))
            .transpose()?
            .is_some_and(|m| !m.is_empty());
        if fenced && at_rest_key.is_none() {
            return Err(atrest::SIGNING_KEY_IN_USE.to_owned());
        }
        let mark = |ops: &mut Vec<_>, s: &atrest::Sealer| {
            ops.push(absent(&scope, KS, KK));
            ops.push(put(&scope, KS, KK, s.kid().as_bytes()));
        };
        if let Some(row) = store
            .get(&scope, KEYSET_SCHEMA, KEYSET_KEY)
            .await
            .map_err(store_error)?
        {
            let signer = opened(&row, at_rest_key, fenced)?;
            if let Some(ref s) = sealer {
                if !row.as_slice().starts_with(SEALED) {
                    let sealed = seal(row.clone(), at_rest_key, durability)?;
                    let mut ops = vec![
                        exact(&scope, KEYSET_SCHEMA, KEYSET_KEY, row.as_slice()),
                        put(&scope, KEYSET_SCHEMA, KEYSET_KEY, sealed.as_slice()),
                    ];
                    if !fenced {
                        mark(&mut ops, s);
                    }
                    if matches!(
                        store.commit(&ops).await.map_err(store_error)?,
                        Outcome::Conflict
                    ) {
                        continue;
                    }
                } else if !fenced {
                    let mut ops = Vec::with_capacity(2);
                    mark(&mut ops, s);
                    if matches!(
                        store.commit(&ops).await.map_err(store_error)?,
                        Outcome::Conflict
                    ) {
                        continue;
                    }
                }
            }
            return Ok(signer);
        }
        let minted = ed25519::SigningKey::generate().map_err(|_| {
            "the operating system's random source gave no bytes, so the deployment keyset could not be minted"
                .to_owned()
        })?;
        let value = seal(hex_of(minted.seed())?, at_rest_key, durability)?;
        let mut ops = vec![
            absent(&scope, KEYSET_SCHEMA, KEYSET_KEY),
            put(&scope, KEYSET_SCHEMA, KEYSET_KEY, value.as_slice()),
        ];
        if let (false, Some(s)) = (fenced, sealer.as_ref()) {
            mark(&mut ops, s);
        }
        if matches!(
            store.commit(&ops).await.map_err(store_error)?,
            Outcome::Applied
        ) {
            return LocalSigner::from_seed(minted.seed())
                .map_err(|_| "the deployment keyset could not be bound".to_owned());
        }
    }
    Err("the deployment keyset row kept changing under its bind".to_owned())
}

/// The deployment key of a node with no store (rc1's helper with no Store): minted for this process, kept nowhere.
pub(super) fn ephemeral() -> Result<LocalSigner, String> {
    let minted = ed25519::SigningKey::generate().map_err(|_| {
        "the operating system's random source gave no bytes, so the deployment keyset could not be minted"
            .to_owned()
    })?;
    LocalSigner::from_seed(minted.seed())
        .map_err(|_| "the deployment keyset could not be bound".to_owned())
}

/// rc1's KeysetMissing: the journal holds a Bootstrap sealing another keyset fingerprint.
fn missing(fingerprint: &[u8; 32]) -> String {
    let hex = busbar_plugin_sdk::codec::hex_lower(fingerprint);
    format!("KeysetMissing: the journal the configured store keeps holds a Bootstrap sealing keyset fingerprint {hex}, and the store does not yield that fingerprint. Restore the store's deployment keyset, or boot against a store that holds it")
}

/// rc1's Bootstrap verdict over the node's `journal` (its verified `frames`) for the bound deployment `key` (`registry::bootstrap`): the
/// newest Bootstrap frame's keyset fingerprint (SHA-256 of the public key) is this key's, or the bind is refused
/// (KeysetMissing); with none, one is written (rc1's `bootstrap_body`: the fingerprint as bytes, the key id as text)
/// at `wall` seconds.
pub(super) async fn bootstrap(
    journal: &Journal,
    frames: &[Frame],
    key: &LocalSigner,
    wall: u64,
) -> Result<(), String> {
    let prior = frames
        .iter()
        .filter(|frame| frame.class == Class::Bootstrap)
        .max_by_key(|frame| frame.node_seq)
        .map(|frame| {
            Reader::new(&frame.body)
                .bytes()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| {
                    "the deployment keyset: the persisted Bootstrap has no valid keyset fingerprint"
                        .to_owned()
                })
        })
        .transpose()?;
    let public = key.public_key();
    let ours = busbar_crypto::sha256(&public.bytes);
    match prior {
        Some(sealed) if sealed == ours => Ok(()),
        Some(sealed) => Err(missing(&sealed)),
        None => {
            let mut body = Body::default();
            body.bytes(&ours).text(&public.key_id);
            journal
                .append(&[(Class::Bootstrap, wall, body.finish())], &[])
                .await
                .map(drop)
        }
    }
}
