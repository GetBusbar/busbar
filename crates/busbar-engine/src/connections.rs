// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-caller upstream consent connections (IF §12.12, CONNECT-EMIT).
//!
//! - Grants live in the node's `PluginRecords` store under core's namespace, in the caller's subject scope, sealed
//!   under `RowSeal` derived from core's at-rest key (`auth.signing_key`), bound to `(plugin, instance, subject,
//!   upstream)`, so grants survive restart and stay isolated per caller.
//! - Connect addresses (`<public_url>/auth/connect?id=<opaque>`) and pending login state rows are single-use sealed
//!   rows in core's namespace, taken atomically (get + commit(Equals + Del)) before checking caller identity.

use std::{collections::BTreeSet, sync::Arc};

use busbar_host::mint::Minter;
use busbar_plugin_sdk::auth::{FB_LOGIN_REDIRECT, LOGIN_BEGIN, LOGIN_COMPLETE, SECURITY_CHECK};
use busbar_plugin_sdk::codec::base64url_encode;
use busbar_plugin_sdk::host_side::codec::auth::{LoginIn, LoginRead};
use busbar_plugin_sdk::secure::SecureVec;

use crate::store::{framed_fields, subject_scope, PluginRecords, RecOp, RecOutcome, RowSeal};

/// The core path a caller is sent to for consent.
pub const CONNECT_PATH: &str = "/auth/connect";
/// Maximum length of `RF_CONNECT_URL`.
pub const CONNECT_URL_MAX: usize = 2048;
/// Lifetime of a minted connect address and pending login state (seconds).
const LOGIN_TTL_S: u64 = 600;
const CORE_STAMP: &str = "\0busbar";
const URL_NS: &str = "connect-url";
const LOGIN_NS: &str = "connect-login";
const SEAL_INFO: &[u8] = b"busbar.connections.v1";

/// HTTP response produced by `/auth/connect` or a callback path.
pub struct BrowserAnswer {
    pub status: u16,
    pub location: Option<String>,
    pub body: &'static str,
}

impl BrowserAnswer {
    fn redirect(location: String) -> Self {
        Self {
            status: 303,
            location: Some(location),
            body: "",
        }
    }

    fn security_check() -> Self {
        Self {
            status: 400,
            location: None,
            body: "The connection couldn't be verified (the security check didn't match). Start the connection again.",
        }
    }

    fn failed() -> Self {
        Self {
            status: 502,
            location: None,
            body: "The connection couldn't be completed. Start the connection again.",
        }
    }
}

/// One caller-connection binding on a mounted plane instance.
#[derive(Clone, Debug)]
pub struct Seat {
    pub plugin: Box<str>,
    pub instance: Box<str>,
    pub upstream: Box<str>,
    pub callback: Box<str>,
    pub minter: Arc<Minter>,
}

/// Node-level caller-connection registry and store custody.
pub struct Connections {
    records: Arc<PluginRecords>,
    seal: RowSeal,
    public_url: Box<str>,
    seats: Vec<Seat>,
    callbacks: BTreeSet<Box<str>>,
    audiences: BTreeSet<Box<str>>,
}

impl std::fmt::Debug for Connections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connections")
            .field("seats", &self.seats.len())
            .field("callbacks", &self.callbacks.len())
            .finish_non_exhaustive()
    }
}

impl Connections {
    /// Builds caller-connection custody over `records` and `at_rest_key` for `seats` and `audiences`.
    pub fn new(
        records: Arc<PluginRecords>,
        at_rest_key: &[u8],
        public_url: &str,
        seats: Vec<Seat>,
        audiences: BTreeSet<Box<str>>,
    ) -> Option<Self> {
        let seal = RowSeal::new(SEAL_INFO, at_rest_key)?;
        let mut callbacks = BTreeSet::new();
        for seat in &seats {
            callbacks.insert(seat.callback.clone());
        }
        Some(Self {
            records,
            seal,
            public_url: public_url.trim_end_matches('/').into(),
            seats,
            callbacks,
            audiences,
        })
    }

    /// Whether `path` is a mounted caller-connection callback path.
    #[must_use]
    pub fn has_callback(&self, path: &str) -> bool {
        self.callbacks.contains(path)
    }

    /// Whether a key with `key_aud` may visit [`CONNECT_PATH`].
    #[must_use]
    pub fn admits_audience(&self, key_aud: Option<&str>) -> bool {
        match key_aud {
            None => true,
            Some(aud) => self.audiences.contains(aud),
        }
    }

    fn seat(&self, plugin: &str, instance: &str, upstream: &str) -> Option<&Seat> {
        self.seats
            .iter()
            .find(|s| &*s.plugin == plugin && &*s.instance == instance && &*s.upstream == upstream)
            .filter(|s| s.minter.facts() & FB_LOGIN_REDIRECT != 0)
    }

    /// Reads the stored grant for `(plugin, instance, subject, upstream)`.
    pub async fn read_grant(
        &self,
        plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
    ) -> Option<SecureVec> {
        let ns = format!("{instance}:connect");
        let scope = subject_scope(subject);
        let key = grant_key(upstream);
        let raw = self
            .records
            .get((CORE_STAMP, &ns), Some(&scope), &key, false)
            .await
            .ok()??;
        let binding = grant_binding(plugin, instance, subject, upstream)?;
        self.seal.open(&binding, &raw)
    }

    /// Stores (or deletes if empty) the grant for `(plugin, instance, subject, upstream)`.
    pub async fn put_grant(
        &self,
        plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
        grant: &[u8],
    ) -> bool {
        if grant.is_empty() {
            return self.delete_grant(plugin, instance, subject, upstream).await;
        }
        let Some(binding) = grant_binding(plugin, instance, subject, upstream) else {
            return false;
        };
        let Some(sealed) = self.seal.seal(&binding, grant) else {
            return false;
        };
        let ns = format!("{instance}:connect");
        let scope = subject_scope(subject);
        let key = grant_key(upstream);
        self.records
            .write(
                (CORE_STAMP, &ns),
                Some(&scope),
                &key,
                Some((&sealed, 0, false)),
            )
            .await
            .is_ok()
    }

    /// Deletes any stored grant for `(plugin, instance, subject, upstream)`.
    pub async fn delete_grant(
        &self,
        _plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
    ) -> bool {
        let ns = format!("{instance}:connect");
        let scope = subject_scope(subject);
        let key = grant_key(upstream);
        self.records
            .write((CORE_STAMP, &ns), Some(&scope), &key, None)
            .await
            .is_ok()
    }

    /// Mints an opaque, single-use `<public_url>/auth/connect?id=<opaque>` consent URL for `(plugin, instance,
    /// subject, upstream)`.
    pub async fn mint_connect_url(
        &self,
        plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
    ) -> Option<String> {
        if self.public_url.is_empty() || subject.is_empty() {
            return None;
        }
        let _ = self.seat(plugin, instance, upstream)?;
        let id = random_token::<24>()?;
        let url = format!("{}{CONNECT_PATH}?id={id}", self.public_url);
        if url.len() > CONNECT_URL_MAX {
            return None;
        }
        let plain = framed_fields(&[
            plugin.as_bytes(),
            instance.as_bytes(),
            subject.as_bytes(),
            upstream.as_bytes(),
        ])?;
        let binding = url_binding(&id)?;
        let sealed = self.seal.seal(&binding, &plain)?;
        self.records
            .write(
                (CORE_STAMP, URL_NS),
                None,
                id.as_bytes(),
                Some((&sealed, LOGIN_TTL_S, false)),
            )
            .await
            .ok()?;
        Some(url)
    }

    /// Handles a verified caller visiting `GET /auth/connect?id=...`.
    pub async fn visit(&self, query: &str, visitor: &str) -> BrowserAnswer {
        self.visit_inner(query, visitor).await.unwrap_or_else(|e| e)
    }

    async fn visit_inner(
        &self,
        query: &str,
        visitor: &str,
    ) -> Result<BrowserAnswer, BrowserAnswer> {
        let sc = BrowserAnswer::security_check;
        let fail = BrowserAnswer::failed;
        let id = query_field(query, "id")
            .filter(|s| !s.is_empty())
            .ok_or_else(sc)?;
        let binding = url_binding(&id).ok_or_else(sc)?;
        // Spend the row BEFORE comparing the visitor so another caller's visit invalidates the URL.
        let plain = self
            .take_sealed(URL_NS, &id, &binding)
            .await
            .ok_or_else(sc)?;
        let [plugin, instance, subject, upstream] = unframed_utf8::<4>(&plain).ok_or_else(sc)?;
        if visitor.is_empty() || visitor != subject {
            return Err(sc());
        }
        let seat = self.seat(&plugin, &instance, &upstream).ok_or_else(fail)?;
        let (state_key, nonce) = (
            random_token::<32>().ok_or_else(fail)?,
            random_token::<24>().ok_or_else(fail)?,
        );
        let redirect_uri = format!("{}{}", self.public_url, seat.callback);
        let input = LoginIn::Begin {
            return_to: "/",
            redirect_uri: &redirect_uri,
            state_key: &state_key,
            nonce: &nonce,
            connect: Some(&upstream),
            scope: None,
            challenge: None,
            prior_grant: None,
        };
        let (url, state) = match seat.minter.login(LOGIN_BEGIN, &input).await {
            Ok(LoginRead::Redirect { url, state }) => (url, state),
            Err(code) if code == SECURITY_CHECK => return Err(sc()),
            _ => return Err(fail()),
        };
        let row = framed_fields(&[
            plugin.as_bytes(),
            instance.as_bytes(),
            subject.as_bytes(),
            upstream.as_bytes(),
            b"/",
            nonce.as_bytes(),
            state.as_slice(),
        ])
        .ok_or_else(fail)?;
        let sealed = self
            .seal
            .seal(&login_binding(&state_key).ok_or_else(fail)?, &row)
            .ok_or_else(fail)?;
        self.records
            .write(
                (CORE_STAMP, LOGIN_NS),
                None,
                state_key.as_bytes(),
                Some((&sealed, LOGIN_TTL_S, false)),
            )
            .await
            .map_err(|_| fail())?;
        Ok(BrowserAnswer::redirect(url.into_string()))
    }

    /// Handles the public consent callback `GET <callback_path>?state=...&code=...`.
    pub async fn callback(&self, path: &str, query: &str) -> BrowserAnswer {
        self.callback_inner(path, query).await.unwrap_or_else(|e| e)
    }

    async fn callback_inner(
        &self,
        path: &str,
        query: &str,
    ) -> Result<BrowserAnswer, BrowserAnswer> {
        let sc = BrowserAnswer::security_check;
        let fail = BrowserAnswer::failed;
        let state_key = query_field(query, "state")
            .filter(|s| !s.is_empty())
            .ok_or_else(sc)?;
        let binding = login_binding(&state_key).ok_or_else(sc)?;
        let plain = self
            .take_sealed(LOGIN_NS, &state_key, &binding)
            .await
            .ok_or_else(sc)?;
        let [p, i, s, u, r, n, state] = unframed::<7>(&plain).ok_or_else(sc)?;
        let [plugin, instance, subject, upstream, return_to, nonce] =
            arr_utf8([p, i, s, u, r, n]).ok_or_else(sc)?;
        let seat = self.seat(&plugin, &instance, &upstream).ok_or_else(fail)?;
        if &*seat.callback != path {
            return Err(sc());
        }
        let redirect_uri = format!("{}{path}", self.public_url);
        let input = LoginIn::Complete {
            callback_query: query,
            state: &state,
            redirect_uri: &redirect_uri,
            nonce: &nonce,
            connect: Some(&upstream),
        };
        let grant = match seat.minter.login(LOGIN_COMPLETE, &input).await {
            Ok(LoginRead::Grant(grant)) => grant,
            Err(code) if code == SECURITY_CHECK => return Err(sc()),
            _ => return Err(fail()),
        };
        if !self
            .put_grant(&plugin, &instance, &subject, &upstream, &grant)
            .await
        {
            return Err(fail());
        }
        Ok(BrowserAnswer::redirect(return_to))
    }

    /// Atomically reads and deletes `key` in core namespace `ns`, opening it with `binding`.
    async fn take_sealed(&self, ns: &str, key: &str, binding: &[u8]) -> Option<SecureVec> {
        let key = key.as_bytes();
        let row = self
            .records
            .get((CORE_STAMP, ns), None, key, false)
            .await
            .ok()??;
        let ops = [
            RecOp::Equals {
                key,
                value: &row,
                caller: false,
            },
            RecOp::Del { key, caller: false },
        ];
        match self.records.commit((CORE_STAMP, ns), None, &ops).await {
            Ok(RecOutcome::Applied) => self.seal.open(binding, &row),
            _ => None,
        }
    }
}

fn random_token<const N: usize>() -> Option<String> {
    let raw = busbar_crypto::random::<N>().ok()?;
    Some(base64url_encode(&raw))
}

fn grant_key(upstream: &str) -> Vec<u8> {
    [b"grant/".as_slice(), upstream.as_bytes()].concat()
}

fn grant_binding(plugin: &str, instance: &str, subject: &str, upstream: &str) -> Option<Vec<u8>> {
    framed_fields(&[
        b"grant",
        plugin.as_bytes(),
        instance.as_bytes(),
        subject.as_bytes(),
        upstream.as_bytes(),
    ])
}

fn url_binding(id: &str) -> Option<Vec<u8>> {
    framed_fields(&[b"connect-url", id.as_bytes()])
}

fn login_binding(state_key: &str) -> Option<Vec<u8>> {
    framed_fields(&[b"login", state_key.as_bytes()])
}

fn arr_utf8<const N: usize>(parts: [Vec<u8>; N]) -> Option<[String; N]> {
    parts
        .into_iter()
        .map(String::from_utf8)
        .collect::<Result<Vec<_>, _>>()
        .ok()?
        .try_into()
        .ok()
}

fn unframed_utf8<const N: usize>(bytes: &[u8]) -> Option<[String; N]> {
    arr_utf8(unframed::<N>(bytes)?)
}

fn unframed<const N: usize>(mut bytes: &[u8]) -> Option<[Vec<u8>; N]> {
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(N);
    for _ in 0..N {
        let (head, rest) = bytes.split_at_checked(4)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let (part, tail) = rest.split_at_checked(len)?;
        out.push(part.to_vec());
        bytes = tail;
    }
    if !bytes.is_empty() {
        return None;
    }
    out.try_into().ok()
}

/// Decodes the first occurrence of query parameter `name` from a raw query string (RFC 3986 / x-www-form-urlencoded).
fn query_field(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k).as_deref() == Some(name) {
            return percent_decode(v);
        }
    }
    None
}

fn percent_decode(input: &str) -> Option<String> {
    let (bytes, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            out.push(u8::from_str_radix(input.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(if b == b'+' { b' ' } else { b });
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::{bearer_step_up, challenged, connect_fields, connect_row, framed_fields};

    #[test]
    fn a_bearer_challenge_and_connect_row_follow_rc1s_rules() {
        let step_up = "Bearer error=\"insufficient_scope\", scope=\"mcp:write mcp:basic\", resource_metadata=\"https://m/.well-known/oauth-protected-resource\"";
        assert_eq!(bearer_step_up(step_up), Some(true));
        assert_eq!(bearer_step_up("bearer scope=mcp:basic"), Some(false));
        assert_eq!(
            bearer_step_up("Bearer resource_metadata=\"https://m/x\", error=invalid_token"),
            Some(false)
        );
        assert_eq!(
            bearer_step_up("Bearer error=\"a\\\"insufficient_scope\""),
            Some(false)
        );
        assert_eq!(bearer_step_up("Basic realm=\"x\""), None);
        assert_eq!(bearer_step_up("Bearerx error=insufficient_scope"), None);
        let long = format!("Bearer scope=\"{}\"", "a".repeat(1100));
        assert_eq!(bearer_step_up(&long), None);

        // No fact (a plane below revision 4): uncredentialed first contact connects; presented grant failure stands.
        assert_eq!(challenged("", false), Some(false));
        assert_eq!(challenged("", true), None);
        // C1: nothing presented, the caller connects with the challenge.
        assert_eq!(challenged("Bearer scope=\"mcp:basic\"", false), Some(false));
        // C2: a 403 step-up keeps the grant (L_PRIOR_GRANT); a 401 on a presented grant drops it.
        assert_eq!(
            challenged(
                "Bearer error=\"insufficient_scope\", scope=\"mcp:write\"",
                true
            ),
            Some(false)
        );
        assert_eq!(
            challenged("Bearer error=\"invalid_token\"", true),
            Some(true)
        );
        assert_eq!(challenged("Basic realm=\"x\"", false), None);

        let row = connect_row(["p", "i", "s", "u", "Bearer scope=x"]).expect("row");
        let fields = connect_fields(&row).expect("fields");
        assert_eq!(
            fields,
            ["p", "i", "s", "u", "Bearer scope=x"].map(String::from)
        );
        let plain = framed_fields(&["p", "i", "s", "u"].map(str::as_bytes)).expect("plain row");
        let fields = connect_fields(&plain).expect("a plain row");
        assert_eq!(fields, ["p", "i", "s", "u", ""].map(String::from));
        assert!(connect_fields(b"\0\0\0\x09short").is_none());
        let long = "a".repeat(1025);
        assert!(connect_row(["p", "i", "s", "u", &long]).is_none());
    }
}
