// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer's state in the core store, as rc1 keeps it: the host-private scope `oauth-as`, each kind under
//! `\u{1}oauth_as\u{1}<kind>`, an authoritative record under `<kind>.atomic.v1`. Today: the deployment's generated
//! signing key (kind `key`, id `signing`), its value the at-rest envelope (`v1:aead:...`, rc1's credential seal
//! under the key derived from `auth.signing_key`, associated data `oauth-as`, `signing`, `issuer-signing-key`) of
//! the PKCS#8 DER in standard base64. Two nodes minting at once keep one: the loser reads the winner's.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use busbar_engine::atrest::Sealer;
use busbar_engine::store::{CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;

use super::sign::Es256Key;

/// The issuer's scope (rc1 `Carried::over`).
const INSTANCE: &str = "oauth-as";
/// rc1's authoritative schema of kind `key`.
const KEY_SCHEMA: &str = "\u{1}oauth_as\u{1}key.atomic.v1";
const KEY_ID: &[u8] = b"signing";
/// rc1's `signing_key_meta`: id, key id, kind, public id.
const META: [&str; 4] = ["oauth-as", "signing", "issuer-signing-key", ""];

/// `future`'s answer when it has one at once: boot has no runtime yet, and the linked stores answer without waiting.
/// One that would wait is the store unavailable (fail closed).
fn now<T>(future: impl Future<Output = T>) -> Option<T> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn unavailable(what: &str) -> String {
    format!("oauth_as store: {what}")
}

/// The kept key opened from its row: `Ok(None)` for no live row (absent, or retired: `-` and a 32-byte nonce).
fn opened(row: &[u8], sealer: &Sealer) -> Result<Option<Vec<u8>>, String> {
    if let Some((b'-', nonce)) = row.split_first() {
        return if nonce.len() == 32 {
            Ok(None)
        } else {
            Err(unavailable("invalid authoritative record"))
        };
    }
    let text =
        std::str::from_utf8(row).map_err(|_| unavailable("the kept signing key did not decode"))?;
    let undecodable = || unavailable("the kept signing key did not decode");
    if let Some(plain) = sealer.open_credential(META, text) {
        let der = codec::base64_decode(plain.as_slice()).ok_or_else(undecodable)?;
        return Ok(Some(der.to_vec()));
    }
    if text.starts_with("v1:aead:") {
        return Err(
            "oauth_as store: the kept signing key is sealed under an at-rest key core no longer holds \
             (auth.signing_key was rotated). Set issuer.signing_key, or restore the previous auth.signing_key."
                .to_owned(),
        );
    }
    // Written in the clear by an earlier build (rc1's `stored_key`): read once; the caller seals it where it lies.
    let der = codec::base64_decode(text.as_bytes()).ok_or_else(undecodable)?;
    Ok(Some(der.to_vec()))
}

/// A row written in the clear by an earlier build, sealed where it lies: whoever wins the swap, the row ends sealed
/// and holds the same key.
fn reseal(store: &CoreStore, scope: &Scope, row: &[u8], sealer: &Sealer) -> Result<(), String> {
    let sealed = sealer.seal_credential(META, row)?;
    let ops = [
        Op::Exact {
            scope,
            schema: KEY_SCHEMA,
            key: KEY_ID,
            value: row,
        },
        Op::Put {
            scope,
            schema: KEY_SCHEMA,
            key: KEY_ID,
            value: sealed.as_bytes(),
        },
    ];
    match now(Box::pin(store.commit(&ops))) {
        Some(Ok(_)) => Ok(()),
        Some(Err(e)) => Err(unavailable(&format!("{e:?}"))),
        None => Err(unavailable("the store did not answer at once")),
    }
}

/// The deployment's signing key (PKCS#8 DER): the kept one, else one generated now and kept.
pub(super) fn signing_key(store: &CoreStore, sealer: &Sealer) -> Result<Vec<u8>, String> {
    let scope = Scope::host_private(INSTANCE).map_err(|e| unavailable(&format!("{e:?}")))?;
    let read = || -> Result<Option<Vec<u8>>, String> {
        let row = now(Box::pin(store.get(&scope, KEY_SCHEMA, KEY_ID)))
            .ok_or_else(|| unavailable("the store did not answer at once"))?
            .map_err(|e| unavailable(&format!("{e:?}")))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kept = opened(&row, sealer)?;
        let plain = kept.is_some() && !row.starts_with(b"v1:aead:") && row.first() != Some(&b'-');
        if plain {
            reseal(store, &scope, &row, sealer)?;
        }
        Ok(kept)
    };
    if let Some(kept) = read()? {
        return Ok(kept);
    }
    let der = Es256Key::generate_pkcs8()?;
    let mut plain = codec::base64_encode(&der).into_bytes();
    let sealed = sealer.seal_credential(META, &plain);
    plain.fill(0);
    let sealed = sealed?;
    let ops = [
        Op::Absent {
            scope: &scope,
            schema: KEY_SCHEMA,
            key: KEY_ID,
        },
        Op::Put {
            scope: &scope,
            schema: KEY_SCHEMA,
            key: KEY_ID,
            value: sealed.as_bytes(),
        },
    ];
    match now(Box::pin(store.commit(&ops))) {
        Some(Ok(Outcome::Applied)) => Ok(der),
        Some(Ok(Outcome::Conflict)) => {
            read()?.ok_or_else(|| "the store did not keep the signing key".to_owned())
        }
        Some(Err(e)) => Err(unavailable(&format!("{e:?}"))),
        None => Err(unavailable("the store did not answer at once")),
    }
}
