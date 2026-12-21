// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Persistent issuer signing key in `CoreStore` under host-private scope `oauth-as`.
//!
//! Sealed at rest (`v1:aead:...`) using the key derived from `auth.signing_key`. Concurrent
//! mints race via CAS so one key wins and losing nodes load the winner's key.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use busbar_engine::atrest::Sealer;
use busbar_engine::store::{CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;

use super::sign::Es256Key;

const INSTANCE: &str = "oauth-as";
const KEY_SCHEMA: &str = "\u{1}oauth_as\u{1}key.atomic.v1";
const KEY_ID: &[u8] = b"signing";
/// Associated data fields `(id, key_id, kind, public_id)` for signing-key AEAD sealing.
const META: [&str; 4] = ["oauth-as", "signing", "issuer-signing-key", ""];

/// Polls `future` once synchronously; boot has no async runtime yet, so a pending store fails closed.
fn now<T>(future: impl Future<Output = T>) -> Option<T> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn unavailable(what: &str) -> String {
    format!("oauth_as store: {what}")
}

/// Opens a persisted signing-key row; returns `Ok(None)` if absent or retired (`-` + 32-byte nonce).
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
    // Legacy unsealed base64 row: read once so the caller seals it in place.
    let der = codec::base64_decode(text.as_bytes()).ok_or_else(undecodable)?;
    Ok(Some(der.to_vec()))
}

fn commit_key(
    store: &CoreStore,
    scope: &Scope,
    guard: Op<'_>,
    sealed: &[u8],
) -> Result<Outcome, String> {
    let ops = [
        guard,
        Op::Put {
            scope,
            schema: KEY_SCHEMA,
            key: KEY_ID,
            value: sealed,
        },
    ];
    now(Box::pin(store.commit(&ops)))
        .ok_or_else(|| unavailable("the store did not answer at once"))?
        .map_err(|e| unavailable(&format!("{e:?}")))
}

/// Loads the deployment's PKCS#8 DER signing key, generating and persisting one if absent.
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
        if kept.is_some() && !row.starts_with(b"v1:aead:") && row.first() != Some(&b'-') {
            let sealed = sealer.seal_credential(META, &row)?;
            let guard = Op::Exact {
                scope: &scope,
                schema: KEY_SCHEMA,
                key: KEY_ID,
                value: &row,
            };
            commit_key(store, &scope, guard, sealed.as_bytes())?;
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
    let guard = Op::Absent {
        scope: &scope,
        schema: KEY_SCHEMA,
        key: KEY_ID,
    };
    match commit_key(store, &scope, guard, sealed.as_bytes())? {
        Outcome::Applied => Ok(der),
        Outcome::Conflict => {
            read()?.ok_or_else(|| "the store did not keep the signing key".to_owned())
        }
    }
}
