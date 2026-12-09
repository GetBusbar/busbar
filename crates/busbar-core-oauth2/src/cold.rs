// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The crate's one cold module: refusal and failure text the request path (`routes`, `shared`,
//! `issuer::serve`) needs only when something went wrong. Out of line and rare.

use busbar_contract::json::{self, JsonValueTrait as _};
use oauth_as::store::StorageError;

/// A store operation that failed, named with what it was doing.
#[cold]
#[inline(never)]
pub(crate) fn store_failed(what: &str, f: impl std::fmt::Debug) -> StorageError {
    StorageError::new(format!("oauth_as store: {what}: {f:?}"))
}

/// A store record that could not be encoded, named with what it was.
#[cold]
#[inline(never)]
pub(crate) fn store_encode_failed(what: &str, e: &dyn std::fmt::Display) -> StorageError {
    StorageError::new(format!("oauth_as store: {what} did not encode: {e}"))
}

/// A store record that did not decode, named with what it was.
#[cold]
#[inline(never)]
pub(crate) fn store_decode_failed(what: &str, e: &dyn std::fmt::Display) -> StorageError {
    StorageError::new(format!("oauth_as store: {what} did not decode: {e}"))
}

/// `shared::kind` and `shared::atomic_schema`: the stored name of a kind outside the issuer's
/// fixed set (the store names none today), composed and leaked once per name on its first sight,
/// then shared from the table it is kept in.
#[cold]
#[inline(never)]
pub(crate) fn stored_name_first(name: &str, atomic: bool) -> &'static str {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};
    static KINDS: Mutex<BTreeMap<Box<str>, &'static str>> = Mutex::new(BTreeMap::new());
    static ATOMIC: Mutex<BTreeMap<Box<str>, &'static str>> = Mutex::new(BTreeMap::new());
    let table = if atomic { &ATOMIC } else { &KINDS };
    let mut names = table.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(&stored) = names.get(name) {
        return stored;
    }
    let label = super::shared::LABEL;
    let stored: &'static str = if atomic {
        format!("{label}{name}.atomic.v1")
    } else {
        format!("{label}{name}")
    }
    .leak();
    names.insert(name.into(), stored);
    stored
}

/// `shared`: a name keyed into one of the store's maps (a claim's gate, a subject's client) on its
/// first sight. A name already keyed is updated where it lies, by its caller.
#[cold]
#[inline(never)]
pub(crate) fn first_keyed<K, V>(map: &mut std::collections::BTreeMap<K, V>, key: &str, value: V)
where
    K: Ord + for<'k> From<&'k str>,
{
    map.insert(K::from(key), value);
}

/// The page that shows an authorization refusal the server answered as JSON: its error code (or
/// the HTTP status when it names none) and its description, escaped.
#[cold]
#[inline(never)]
pub(crate) fn authorization_error_page(status: http::StatusCode, body: &[u8]) -> String {
    let error = json::parse_value(body).unwrap_or_default();
    let code = error["error"]
        .as_str()
        .map_or_else(|| format!("HTTP {}", status.as_u16()), str::to_string);
    let description = error["error_description"].as_str().unwrap_or_default();
    format!(
        "<!doctype html><meta charset=utf-8><title>busbar — authorization error</title>\
         <h1>Authorization error</h1>\
         <p>error: <code>{code}</code></p>\
         <p>{description}</p>",
        code = super::routes::Escaped(&code),
        description = super::routes::Escaped(description),
    )
}

/// A swap that lost every one of its attempts to a concurrent writer.
#[cold]
#[inline(never)]
pub(crate) fn no_version_won(kind_name: &str, attempts: u32) -> StorageError {
    StorageError::new(format!(
        "oauth_as store: {kind_name}: no version won in {attempts} attempts"
    ))
}

/// A signing key the store lost between the write and the read that follows it.
#[cold]
#[inline(never)]
pub(crate) fn signing_key_not_kept() -> String {
    "the store did not keep the signing key".to_string()
}

/// A kept signing key row that is neither an envelope core opens nor a base64 PKCS#8 document.
#[cold]
#[inline(never)]
pub(crate) fn signing_key_undecodable() -> String {
    "oauth_as store: the kept signing key did not decode".to_string()
}

/// A kept signing key sealed under an at-rest key core no longer holds.
#[cold]
#[inline(never)]
pub(crate) fn signing_key_sealed_elsewhere() -> String {
    "oauth_as store: the kept signing key is sealed under an at-rest key core no longer holds \
     (auth.signing_key was rotated). Set issuer.signing_key, or restore the previous \
     auth.signing_key."
        .to_string()
}

/// A kept signing key stored in the clear once core's at-rest boot pass decided to refuse plain
/// (SA-16, F3 SECAUDIT U1).
#[cold]
#[inline(never)]
pub(crate) fn signing_key_plain_refused() -> String {
    "oauth_as store: the kept signing key is stored in the clear, but the at-rest re-seal pass has \
     completed over this store, so it is refused (BUSBAR-8039). Treat it as written by someone with \
     write access to the store: restore the row from a backup, or set issuer.signing_key."
        .to_string()
}

/// Why the authorization endpoint refuses every request while busbar cannot know the admin
/// listener's address: RFC 6749 section 4.1.2.1 `access_denied`, the server denying the request.
/// Answered directly, never to the request's `redirect_uri`, which nothing has validated.
pub(crate) const NO_APPROVAL_PAGE_AUTHORIZE: &[u8] = br#"{"error":"access_denied","error_description":"this server has no operator approval page a browser can reach (admin_listen is not a loopback address)"}"#;

/// The device authorization endpoint's refusal for the same reason: RFC 8628 section 3.2 answers
/// with an RFC 6749 section 5.2 error, and `unauthorized_client` is the one that says this grant
/// is not available to the client here.
pub(crate) const NO_APPROVAL_PAGE_DEVICE: &str = r#"{"error":"unauthorized_client","error_description":"this server has no operator approval page a browser can reach (admin_listen is not a loopback address)"}"#;
