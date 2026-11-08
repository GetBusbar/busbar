// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Deployment Ed25519 keyset (`busbar.boot` / `busbar.keyset.v1` / `deployment`) signing audit notary
//! certificates. Stored as 64 hex chars or `v1:aead:` sealed under `auth.signing_key`; seed stays in wiping buffers.

use busbar_crypto::{ed25519, LocalSigner, Signer};
use busbar_host::store::Durability;
use busbar_plugin_sdk::secure::SecureVec;

use super::{absent, exact, put};
use crate::journal::{Body, Class, Frame, Journal, Reader};
use crate::store::{CoreStore, Outcome, Scope};

const INSTANCE: &str = "busbar.boot";
const KEYSET_SCHEMA: &str = "busbar.keyset.v1";
const KEYSET_KEY: &[u8] = b"deployment";
const SEALED: &[u8] = b"v1:aead:";
const ATTEMPTS: usize = 8;
const DIGITS: &[u8; 16] = b"0123456789abcdef";
const NO_AT_REST_KEY: &str = "the deployment keyset is sealed under the at-rest key derived from auth.signing_key, and this node has no auth.signing_key: set the same auth.signing_key on every node that shares the store";
const KEYSET_UNOPENABLE: &str = "the deployment keyset does not open under the at-rest key derived from this node's auth.signing_key: it was sealed under a different auth.signing_key. Every node that shares the store must use the same auth.signing_key, or name the earlier one in auth.signing_keys_verify_only while it is rotated";
const KEYSET_META: [&str; 4] = ["deployment", "", KEYSET_SCHEMA, ""];

fn store_error(error: crate::store::StoreError) -> String {
    format!("the deployment keyset: the store answered {error:?}")
}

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

fn hex_of(seed: &[u8; 32]) -> Result<SecureVec, String> {
    let full = |_| "the deployment keyset buffer is full".to_owned();
    let mut out = SecureVec::with_capacity(64).map_err(full)?;
    for byte in seed {
        out.push(DIGITS[usize::from(byte >> 4)]).map_err(full)?;
        out.push(DIGITS[usize::from(byte & 0x0f)]).map_err(full)?;
    }
    Ok(out)
}

// Opens a `v1:aead:` envelope or plaintext seed row; refuses plaintext once the at-rest fence is active.
fn opened(
    row: &SecureVec,
    at_rest_key: Option<&[u8]>,
    keys: &crate::authn::Keys,
    fenced: bool,
) -> Result<(LocalSigner, SecureVec), String> {
    let text = if row.as_slice().starts_with(SEALED) {
        let material = at_rest_key.ok_or_else(|| NO_AT_REST_KEY.to_owned())?;
        let env = std::str::from_utf8(row.as_slice())
            .map_err(|_| "the deployment keyset row is malformed".to_owned())?;
        // An earlier signing key opens it too while `auth.signing_keys_verify_only` names it.
        crate::atrest::Sealer::of_material(material)?
            .open_credential(KEYSET_META, env)
            .or_else(|| keys.open_sealed(KEYSET_META, env))
            .ok_or_else(|| KEYSET_UNOPENABLE.to_owned())?
    } else if fenced {
        return Err(
            "the deployment keyset row is plaintext after at-rest sealing fence".to_owned(),
        );
    } else {
        row.clone()
    };
    let invalid = || "the stored deployment keyset is invalid".to_owned();
    if text.len() != 64 || text.iter().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid());
    }
    let seed = busbar_plugin_sdk::codec::hex_decode(text.as_slice()).ok_or_else(invalid)?;
    let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| invalid())?;
    let signer = LocalSigner::from_seed(seed).map_err(|_| invalid())?;
    Ok((signer, text))
}

// Loads or CAS-mints the shared deployment keyset row; when `at_rest_key` is active, a plaintext row or one sealed
// under an earlier signing key is sealed under it.
pub(super) async fn deployment(
    store: &CoreStore,
    at_rest_key: Option<&[u8]>,
    keys: &crate::authn::Keys,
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
        fn mark<'a>(sc: &'a Scope, s: &'a crate::atrest::Sealer) -> [crate::store::Op<'a>; 2] {
            use crate::atrest::{AT_REST_KIDS_KEY as K, AT_REST_KID_SCHEMA as S};
            [absent(sc, S, K), put(sc, S, K, s.kid().as_bytes())]
        }
        if let Some(row) = store
            .get(&scope, KEYSET_SCHEMA, KEYSET_KEY)
            .await
            .map_err(store_error)?
        {
            let (signer, plain) = opened(&row, at_rest_key, keys, fenced)?;
            if let Some(ref s) = sealer {
                let current = [SEALED, s.kid().as_bytes(), b":"].concat();
                let sealed = (!row.as_slice().starts_with(&current))
                    .then(|| seal(plain, at_rest_key, durability))
                    .transpose()?;
                let mut ops = Vec::new();
                if let Some(ref sb) = sealed {
                    ops.push(exact(&scope, KEYSET_SCHEMA, KEYSET_KEY, row.as_slice()));
                    ops.push(put(&scope, KEYSET_SCHEMA, KEYSET_KEY, sb.as_slice()));
                }
                if !fenced {
                    ops.extend(mark(&scope, s));
                }
                if !ops.is_empty()
                    && matches!(
                        store.commit(&ops).await.map_err(store_error)?,
                        Outcome::Conflict
                    )
                {
                    continue;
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
            ops.extend(mark(&scope, s));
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

pub(super) fn ephemeral() -> Result<LocalSigner, String> {
    let minted = ed25519::SigningKey::generate().map_err(|_| {
        "the operating system's random source gave no bytes, so the deployment keyset could not be minted"
            .to_owned()
    })?;
    LocalSigner::from_seed(minted.seed())
        .map_err(|_| "the deployment keyset could not be bound".to_owned())
}

fn missing(fingerprint: &[u8; 32]) -> String {
    let hex = busbar_plugin_sdk::codec::hex_lower(fingerprint);
    format!("KeysetMissing: the journal the configured store keeps holds a Bootstrap sealing keyset fingerprint {hex}, and the store does not yield that fingerprint. Restore the store's deployment keyset, or boot against a store that holds it")
}

// Verifies the newest Bootstrap frame matches `key`'s SHA-256 fingerprint, or appends one if absent.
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
