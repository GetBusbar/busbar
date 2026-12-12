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

use super::{absent, put};
use crate::journal::{Body, Class, Frame, Journal, Reader};
use crate::store::{CoreStore, Outcome, Scope};

/// rc1's `boot_identity::INSTANCE`, `KEYSET_SCHEMA` and `KEYSET_KEY`.
const INSTANCE: &str = "busbar.boot";
const KEYSET_SCHEMA: &str = "busbar.keyset.v1";
const KEYSET_KEY: &[u8] = b"deployment";
/// rc1's at-rest envelope head.
const SEALED: &[u8] = b"v1:aead:";
/// How often a commit that lost to another node's is read again before the bind gives up.
const ATTEMPTS: usize = 8;
const DIGITS: &[u8; 16] = b"0123456789abcdef";
/// rc1's `KEYSET_NO_AT_REST_KEY`.
const NO_AT_REST_KEY: &str = "the deployment keyset is sealed under the at-rest key derived from auth.signing_key, \
     and this node has no auth.signing_key: set the same auth.signing_key on every node that shares the store";

fn store_error(error: crate::store::StoreError) -> String {
    format!("the deployment keyset: the store answered {error:?}")
}

/// THE ONE PLACE A KEYSET ROW IS SEALED (rc1's `AtRestKeys::seal` under the key `auth.signing_key` derives). Until
/// the store's row seal lands this refuses, fail closed, on a store that outlives the process while an at-rest key
/// is configured, rather than keep the seed plain there; the memory store (`Ephemeral`) keeps the row plain in the
/// process, where rc1's sealed row lives for the same span.
fn seal(plain: SecureVec, at_rest: bool, durability: Durability) -> Result<SecureVec, String> {
    if at_rest && durability != Durability::Ephemeral {
        return Err("the deployment keyset must be kept sealed under the at-rest key auth.signing_key derives, \
                    and this build cannot seal a store row yet: nothing was written"
            .to_owned());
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

/// The signer of a kept row: rc1's plain seed, re-sealed through [`seal`] when an at-rest key is configured; a
/// sealed row is refused (fail closed) until the store's row seal can open it.
fn opened(row: &SecureVec, at_rest: bool, durability: Durability) -> Result<LocalSigner, String> {
    let text = row.as_slice();
    if text.starts_with(SEALED) {
        return Err(if at_rest {
            "the deployment keyset is sealed under the at-rest key, and this build cannot open a sealed store row \
             yet: boot refused, nothing was changed"
                .to_owned()
        } else {
            NO_AT_REST_KEY.to_owned()
        });
    }
    // rc1 re-writes a plain row sealed on its first read once an at-rest key is configured: the same one seal.
    if at_rest {
        let mut plain = SecureVec::default();
        plain.extend_from_slice(text);
        seal(plain, at_rest, durability)?;
    }
    let invalid = || "the stored deployment keyset is invalid".to_owned();
    if text.len() != 64 {
        return Err(invalid());
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut seed = SecureVec::with_capacity(32).map_err(|_| invalid())?;
    for pair in text.chunks(2) {
        let (high, low) = (pair.first().copied(), pair.get(1).copied());
        let byte = high
            .and_then(nibble)
            .zip(low.and_then(nibble))
            .map(|(high, low)| (high << 4) | low)
            .ok_or_else(invalid)?;
        seed.push(byte).map_err(|_| invalid())?;
    }
    let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| invalid())?;
    LocalSigner::from_seed(seed).map_err(|_| invalid())
}

/// The deployment key `store` keeps (rc1's `bind_key` with a store and no sealed Bootstrap record yet): the kept
/// seed, or one minted from the backend's CSPRNG and kept with one conditional commit; another node's that won the
/// commit is read and used. `at_rest`: the node has an `auth.signing_key` (rc1's `keyset_seal`).
pub(super) async fn deployment(store: &CoreStore, at_rest: bool) -> Result<LocalSigner, String> {
    let scope = Scope::host_private(INSTANCE).map_err(store_error)?;
    let durability = store.store().info().durability;
    for _ in 0..ATTEMPTS {
        if let Some(row) = store
            .get(&scope, KEYSET_SCHEMA, KEYSET_KEY)
            .await
            .map_err(store_error)?
        {
            return opened(&row, at_rest, durability);
        }
        let minted = ed25519::SigningKey::generate().map_err(|_| {
            "the operating system's random source gave no bytes, so the deployment keyset could not be minted"
                .to_owned()
        })?;
        let value = seal(hex_of(minted.seed())?, at_rest, durability)?;
        let ops = [
            absent(&scope, KEYSET_SCHEMA, KEYSET_KEY),
            put(&scope, KEYSET_SCHEMA, KEYSET_KEY, value.as_slice()),
        ];
        match store.commit(&ops).await.map_err(store_error)? {
            Outcome::Applied => {
                return LocalSigner::from_seed(minted.seed())
                    .map_err(|_| "the deployment keyset could not be bound".to_owned());
            }
            // Another node kept its keyset first: the next read takes that one.
            Outcome::Conflict => {}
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
    let mut hex = String::with_capacity(64);
    for byte in fingerprint {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    format!(
        "KeysetMissing: the journal the configured store keeps holds a Bootstrap sealing keyset fingerprint {hex}, \
         and the store does not yield that fingerprint. Restore the store's deployment keyset, or boot against a \
         store that holds it"
    )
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
