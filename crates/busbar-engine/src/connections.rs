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
use busbar_plugin_sdk::auth::SECURITY_CHECK;
use busbar_plugin_sdk::auth::{FB_LOGIN_REDIRECT, LOGIN_BEGIN, LOGIN_COMPLETE, L_CHALLENGE_MAX};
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
/// rc1's C3 cap: the challenged re-authorizations one caller makes for one upstream and one demanded scope set within
/// [`CHALLENGED_TTL_S`] (a core constant), and how long both they and a C2 forced refresh stand.
const CHALLENGED_MAX: u8 = 3;
const CHALLENGED_TTL_S: u64 = 900;
/// Short in-flight TTL for a C2 `p…` refresh claim so a cancelled request does not block recovery for 15 minutes.
const REFRESH_CLAIM_TTL_S: u64 = 30;
/// IF §12.12 C5: the v2 connect row's TLV tag of the member's challenge.
const TLV_CHALLENGE: u16 = 1;

/// HTTP response produced by `/auth/connect` or a callback path.
pub struct BrowserAnswer {
    pub status: u16,
    pub location: Option<String>,
    pub body: &'static str,
    /// 93-auth H1: the `Set-Cookie` binding (or clearing) the connect login to the browser that began it.
    pub cookie: Option<String>,
}

impl BrowserAnswer {
    fn new(status: u16, location: Option<String>, body: &'static str) -> Self {
        let cookie = None;
        Self {
            status,
            location,
            body,
            cookie,
        }
    }

    impl_one! {
        fn redirect(location: String) -> Self { Self::new(303, Some(location), "") }
        fn security_check() -> Self { Self::new(400, None, "The connection couldn't be verified (the security check didn't match). Start the connection again.") }
    }

    fn failed() -> Self {
        let body = "The connection couldn't be completed. Start the connection again.";
        Self::new(502, None, body)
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

    /// Reads the stored grant for `(plugin, instance, subject, upstream)`: `Some(None)` when there is none or its row
    /// does not open (kept until a callback's write replaces it), `None` when the store did not answer.
    pub async fn read_grant(
        &self,
        plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
    ) -> Option<Option<SecureVec>> {
        let row = self
            .grant_row((plugin, instance, subject, upstream))
            .await?;
        Some(row.map(|(_, grant)| grant))
    }

    /// The stored grant of a caller's connection: its row as read and the grant it opens to (as [`Self::read_grant`]).
    /// `None` only on store failure; an unopenable row (a rolling deploy's other seal key, a renamed plugin) reads as no
    /// grant, so the caller can reconnect, but is never deleted here: only a completed callback's write replaces it.
    async fn grant_row(&self, ids: Ids<'_>) -> Option<Option<(SecureVec, SecureVec)>> {
        let (plugin, instance, subject, upstream) = ids;
        let (ns, scope) = (format!("{instance}:connect"), subject_scope(subject));
        let (at, key) = ((CORE_STAMP, ns.as_str()), grant_key(upstream));
        let Some(raw) = self.records.get(at, Some(&scope), &key, false).await.ok()? else {
            return Some(None);
        };
        let grant = grant_binding(plugin, instance, subject, upstream);
        Some(
            grant
                .and_then(|b| self.seal.open(&b, &raw))
                .map(|grant| (raw, grant)),
        )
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
        let sealed = if grant.is_empty() {
            None
        } else {
            let binding = grant_binding(plugin, instance, subject, upstream);
            let Some(sealed) = binding.and_then(|b| self.seal.seal(&b, grant)) else {
                return false;
            };
            Some(sealed)
        };
        let (ns, scope) = (format!("{instance}:connect"), subject_scope(subject));
        let row = sealed.as_deref().map(|sealed| (sealed, 0, false));
        let key = grant_key(upstream);
        let written = self
            .records
            .write((CORE_STAMP, &ns), Some(&scope), &key, row);
        written.await.is_ok()
    }

    /// Deletes any stored grant for `(plugin, instance, subject, upstream)`.
    pub async fn delete_grant(
        &self,
        plugin: &str,
        instance: &str,
        subject: &str,
        upstream: &str,
    ) -> bool {
        // C3: one commit with a fresh epoch, so the counts are never left standing past the revoke.
        let ids = (plugin, instance, subject, upstream);
        let (ns, scope) = (format!("{instance}:connect"), subject_scope(subject));
        let (key, Some((ekey, epoch))) = (grant_key(upstream), new_epoch(ids)) else {
            return false;
        };
        let ops = [
            RecOp::Del {
                key: &key,
                caller: true,
            },
            epoch_op(&ekey, &epoch),
        ];
        let done = self
            .records
            .commit((CORE_STAMP, ns.as_str()), Some(&scope), &ops)
            .await;
        matches!(done, Ok(RecOutcome::Applied))
    }

    /// IF §12.12 C2: replaces the stored grant with `to` (empty: deletes it) only while it is still `from`, in one
    /// commit on the row read; `false` when a concurrent refresh or callback replaced it first or the store did not
    /// answer, so a settlement never overwrites or deletes a grant it did not see refused.
    pub async fn swap_grant(&self, ids: Ids<'_>, from: &[u8], to: &[u8]) -> bool {
        let (plugin, instance, subject, upstream) = ids;
        let Some((raw, _)) = self
            .grant_row(ids)
            .await
            .flatten()
            .filter(|(_, g)| **g == *from)
        else {
            return false;
        };
        let binding = grant_binding(plugin, instance, subject, upstream).unwrap_or_default();
        // Empty `to`: a delete; a grant that does not seal is never a delete.
        let sealed = (!to.is_empty()).then(|| self.seal.seal(&binding, to));
        let Some(sealed) = sealed.map_or(Some(None), |s| s.map(Some)) else {
            return false;
        };
        let (ns, scope) = (format!("{instance}:connect"), subject_scope(subject));
        let (at, key) = ((CORE_STAMP, ns.as_str()), grant_key(upstream));
        let Some((ekey, epoch)) = new_epoch(ids) else {
            return false;
        };
        // C3: a delete is REVOKE's, its fresh epoch in the same commit.
        let also = to.is_empty().then(|| epoch_op(&ekey, &epoch));
        let then = sealed.as_deref().map(|s| (s, 0));
        self.swap_row(at, Some(&scope), (&key[..], &*raw), then, also)
            .await
    }

    /// C2: claims the forced refresh after a member 401 on the caller's connection to `upstream` (one atomic claim,
    /// standing [`CHALLENGED_TTL_S`]): `Ok(token)` when this caller is to refresh, the marker its [`Self::refresh_swap`]
    /// must find; `Err(marker)` when one already stands: `p`-prefixed while it is in flight, else `d` and the SHA-256
    /// of the grant it completed with. `None`: the store did not answer.
    pub async fn refresh_claim(&self, ids: Ids<'_>) -> Option<Result<Vec<u8>, Vec<u8>>> {
        let (ns, key) = challenge_row(ids, b"refreshed", &[])?;
        let (at, recs) = ((CORE_STAMP, ns.as_str()), &self.records);
        let token = [&b"p"[..], &busbar_crypto::random::<16>().ok()?].concat();
        if recs
            .claim(at, &key, &token, REFRESH_CLAIM_TTL_S, false)
            .await
            .ok()?
        {
            return Some(Ok(token));
        }
        let row = recs.get(at, None, &key, false).await.ok()?;
        Some(Err(row.map_or_else(|| b"p".to_vec(), |r| r.to_vec())))
    }

    /// C2: replaces the refresh marker `from` with `to` (the SHA-256 of the grant the refresh completed with; `None`:
    /// drops it) only while it is still `from`, so no stale settlement releases or overwrites another's claim.
    pub async fn refresh_swap(&self, ids: Ids<'_>, from: &[u8], to: Option<&[u8; 32]>) -> bool {
        let Some((ns, key)) = challenge_row(ids, b"refreshed", &[]) else {
            return false;
        };
        let done = to.map(|d| [&b"d"[..], d].concat());
        let to = done.as_deref().map(|d| (d, CHALLENGED_TTL_S));
        self.swap_row(
            (CORE_STAMP, ns.as_str()),
            None,
            (key.as_slice(), from),
            to,
            None,
        )
        .await
    }

    /// C3: the epoch the caller's challenged re-authorization counts for `upstream` are keyed under (REVOKE's deletion
    /// replaces it, so every scope set's count is cleared at once). `None`: the store did not answer.
    async fn epoch(&self, ids: Ids<'_>) -> Option<Vec<u8>> {
        let (ns, key) = challenge_row(ids, b"epoch", &[])?;
        let row = self
            .records
            .get((CORE_STAMP, &ns), None, &key, true)
            .await
            .ok()?;
        Some(row.map(|r| r.to_vec()).unwrap_or_default())
    }

    /// C3: whether the caller's challenged re-authorizations for `upstream` and the scope set `challenge` demands are
    /// at [`CHALLENGED_MAX`] within [`CHALLENGED_TTL_S`]; with `claim`, one more is counted when they are not (one
    /// atomic claim per slot, exact across replicas). `None`: the store did not answer.
    pub async fn challenges_spent(
        &self,
        ids: Ids<'_>,
        challenge: &str,
        claim: bool,
    ) -> Option<bool> {
        let (digest, recs) = (scope_digest(challenge), &self.records);
        let epoch = self.epoch(ids).await?;
        for slot in 0..CHALLENGED_MAX {
            let extra = [&epoch[..], &digest[..], &[slot]].concat();
            let (ns, key) = challenge_row(ids, b"challenged", &extra)?;
            let at = (CORE_STAMP, ns.as_str());
            let free = match claim {
                true => recs.claim(at, &key, b"1", CHALLENGED_TTL_S, true).await,
                false => recs.get(at, None, &key, true).await.map(|r| r.is_none()),
            };
            if free.ok()? {
                return Some(false);
            }
        }
        Some(true)
    }

    /// Mints an opaque, single-use `<public_url>/auth/connect?id=<opaque>` consent URL for `(plugin, instance,
    /// subject, upstream)`, its row carrying the member's `challenge` to the visit's BEGIN (IF §12.12 C5).
    pub async fn mint_connect_url(
        &self,
        (plugin, instance): (&str, &str),
        subject: &str,
        upstream: &str,
        challenge: Option<&str>,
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
        let challenge = challenge.unwrap_or_default();
        let plain = connect_row([plugin, instance, subject, upstream, challenge])?;
        // C5: a challenged row is a v2 row under `v2/<id>`, which a replica predating the tail never looks up.
        let key = [if challenge.is_empty() { "" } else { "v2/" }, &id].concat();
        let binding = url_binding(&key)?;
        let sealed = self.seal.seal(&binding, &plain)?;
        self.records
            .write(
                (CORE_STAMP, URL_NS),
                None,
                key.as_bytes(),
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
        // Spend the row BEFORE comparing the visitor so another caller's visit invalidates the URL; each row is sealed
        // to its own key, so a v2 row never opens as v1.
        let v2 = format!("v2/{id}");
        let sealed_to = |key: &str| url_binding(key).ok_or_else(sc);
        let mut plain = self.take_sealed(URL_NS, &v2, &sealed_to(&v2)?).await;
        let v1 = plain.is_none();
        if v1 {
            plain = self.take_sealed(URL_NS, &id, &sealed_to(&id)?).await;
        }
        let plain = plain.ok_or_else(sc)?;
        let [plugin, instance, subject, upstream, challenge] =
            connect_fields(&plain).ok_or_else(sc)?;
        // A v1 row never carries a challenge tail.
        if visitor.is_empty() || visitor != subject || (v1 && !challenge.is_empty()) {
            return Err(sc());
        }
        let seat = self.seat(&plugin, &instance, &upstream).ok_or_else(fail)?;
        // rc1's `begin_connect`: only a STYLE_CHALLENGE style is handed the challenge and the caller's stored grant.
        let challenged = seat.minter.challenge();
        let prior = self.read_grant(&plugin, &instance, &subject, &upstream);
        let prior = prior.await;
        // A challenged visit never begins without the stored grant it would carry because the store did not answer.
        if challenged && prior.is_none() {
            return Err(fail());
        }
        let prior = prior.flatten().filter(|_| challenged);
        let (state_key, nonce, bind) = (
            random_token::<32>().ok_or_else(fail)?,
            random_token::<24>().ok_or_else(fail)?,
            random_token::<32>().ok_or_else(fail)?,
        );
        let redirect_uri = format!("{}{}", self.public_url, seat.callback);
        let input = LoginIn::Begin {
            return_to: "/",
            redirect_uri: &redirect_uri,
            state_key: &state_key,
            nonce: &nonce,
            connect: Some(&upstream),
            scope: None,
            challenge: Some(challenge.as_str()).filter(|c| challenged && !c.is_empty()),
            prior_grant: prior.as_deref(),
        };
        let (url, state) = match seat.minter.login(LOGIN_BEGIN, &input).await {
            Ok(LoginRead::Redirect { url, state }) => (url, state),
            Err(code) if code == SECURITY_CHECK => return Err(sc()),
            _ => return Err(fail()),
        };
        // C3: claim one challenged re-authorization slot only after LOGIN_BEGIN returns Redirect.
        if challenged && !challenge.is_empty() {
            let ids = (&*plugin, &*instance, &*subject, &*upstream);
            if self.challenges_spent(ids, &challenge, true).await != Some(false) {
                return Err(fail());
            }
        }
        let row = framed_fields(&[
            plugin.as_bytes(),
            instance.as_bytes(),
            subject.as_bytes(),
            upstream.as_bytes(),
            b"/",
            nonce.as_bytes(),
            state.as_slice(),
            &busbar_crypto::sha256(bind.as_bytes()),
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
        let cookie = bind_cookie(&self.public_url, &state_key, &bind, LOGIN_TTL_S);
        let answer = BrowserAnswer::redirect(url.into_string());
        Ok(BrowserAnswer { cookie, ..answer })
    }

    /// Handles the public consent callback `GET <callback_path>?state=...&code=...` from the browser sending
    /// `cookies` (its `Cookie` header), clearing that login's binding cookie on every outcome.
    pub async fn callback(&self, path: &str, query: &str, cookies: &str) -> BrowserAnswer {
        let answer = self.callback_inner(path, query, cookies).await;
        let state_key = query_field(query, "state").unwrap_or_default();
        let cookie = bind_cookie(&self.public_url, &state_key, "", 0);
        let answer = answer.unwrap_or_else(|e| e);
        BrowserAnswer { cookie, ..answer }
    }

    async fn callback_inner(
        &self,
        path: &str,
        query: &str,
        cookies: &str,
    ) -> Result<BrowserAnswer, BrowserAnswer> {
        let sc = BrowserAnswer::security_check;
        let fail = BrowserAnswer::failed;
        let state_key = query_field(query, "state")
            .filter(|s| !s.is_empty())
            .ok_or_else(sc)?;
        let binding = login_binding(&state_key).ok_or_else(sc)?;
        // 93-auth H1: only the browser that began the login completes it. The row is read, not spent, until its
        // cookie and callback path match, so a forged callback from another browser never burns the caller's login.
        let (at, key) = ((CORE_STAMP, LOGIN_NS), state_key.as_bytes());
        let row = self.records.get(at, None, key, false).await;
        let row = row.ok().flatten().ok_or_else(sc)?;
        let plain = self.seal.open(&binding, &row).ok_or_else(sc)?;
        let [p, i, s, u, r, n, state, bound] = unframed::<8>(&plain).ok_or_else(sc)?;
        let presented = presented_cookie(&self.public_url, &state_key, cookies);
        if !busbar_crypto::ct_eq(&busbar_crypto::sha256(presented.as_bytes()), &bound) {
            return Err(sc());
        }
        let [plugin, instance, subject, upstream, return_to, nonce] =
            arr_utf8([p, i, s, u, r, n]).ok_or_else(sc)?;
        let seat = self.seat(&plugin, &instance, &upstream).ok_or_else(fail)?;
        // Then spent atomically: one callback alone ever reaches LOGIN_COMPLETE.
        if &*seat.callback != path || !self.swap_row(at, None, (key, &*row), None, None).await {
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
        let row = self.records.get((CORE_STAMP, ns), None, key, false);
        let row = row.await.ok()??;
        self.swap_row((CORE_STAMP, ns), None, (key, &*row), None, None)
            .await
            .then_some(())?;
        self.seal.open(binding, &row)
    }

    /// One commit replacing the row `value` read at `key` (in `scope`) with `then` and its TTL (`None`: deleting it),
    /// and applying `also`, only while it is still `value`.
    async fn swap_row(
        &self,
        at: (&str, &str),
        scope: Option<&[u8; 32]>,
        (key, value): (&[u8], &[u8]),
        then: Option<(&[u8], u64)>,
        also: Option<RecOp<'_>>,
    ) -> bool {
        let caller = scope.is_some();
        let then = match then {
            Some((value, ttl_s)) => RecOp::Put {
                key,
                value,
                ttl_s,
                caller,
                sealed: false,
            },
            None => RecOp::Del { key, caller },
        };
        let held = RecOp::Equals { key, value, caller };
        let ops: Vec<RecOp<'_>> = [held, then].into_iter().chain(also).collect();
        let done = self.records.commit(at, scope, &ops).await;
        matches!(done, Ok(RecOutcome::Applied))
    }
}

/// 93-auth H1: login `state_key`'s binding cookie, `__Host-busbar_connect_<tag>` (`Secure`) under an `https://`
/// public URL, else `busbar_connect_<tag>`; `max_age` 0 clears it. `None` for a state naming no cookie.
fn bind_cookie(public_url: &str, state_key: &str, value: &str, max_age: u64) -> Option<String> {
    let (name, secure) = cookie_name(public_url, state_key)?;
    Some(format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
}

/// The cookie's name, tagged with `state_key`'s first 16 (base64url) characters so concurrent connect logins in one
/// browser never overwrite each other's binding.
fn cookie_name(public_url: &str, state_key: &str) -> Option<(String, &'static str)> {
    let url_safe = |t: &&str| {
        t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let tag = state_key.get(..16).filter(url_safe)?;
    Some(match public_url.starts_with("https://") {
        true => (format!("__Host-busbar_connect_{tag}"), "; Secure"),
        false => (format!("busbar_connect_{tag}"), ""),
    })
}

/// Login `state_key`'s binding cookie value in a `Cookie` header (empty when absent).
fn presented_cookie<'c>(public_url: &str, state_key: &str, cookies: &'c str) -> &'c str {
    let Some((name, _)) = cookie_name(public_url, state_key) else {
        return "";
    };
    let mut pairs = cookies.split(';').filter_map(|c| c.trim().split_once('='));
    pairs.find(|(k, _)| *k == name).map_or("", |(_, v)| v)
}

/// 88-multi-tenant M1: the caller a connection is kept for, a verified identity's `(provider, subject)` length-framed
/// so two providers naming one subject never share a grant or a connect URL; a key's id as it is.
#[must_use]
pub fn caller_id(provider: Option<&str>, subject: &str) -> String {
    provider.map_or_else(|| subject.into(), |p| format!("{}:{p}:{subject}", p.len()))
}

fn random_token<const N: usize>() -> Option<String> {
    let raw = busbar_crypto::random::<N>().ok()?;
    Some(base64url_encode(&raw))
}

/// The plane plugin, plane instance, subject and upstream of a caller's connection.
pub type Ids<'a> = (&'a str, &'a str, &'a str, &'a str);

/// A C2/C3 row of the caller's connection (sealed): its namespace and, framed, `word`, the plane plugin, the subject's
/// scope and the upstream as its key, then the fixed-length `extra` (so the connection's rows share one prefix).
fn challenge_row(ids: Ids<'_>, word: &[u8], extra: &[u8]) -> Option<(String, Vec<u8>)> {
    let (plugin, instance, subject, upstream) = ids;
    let scope = subject_scope(subject);
    let mut key = framed_fields(&[word, plugin.as_bytes(), &scope, upstream.as_bytes()])?;
    key.extend_from_slice(extra);
    Some((format!("{instance}:connect"), key))
}

/// C3: a fresh epoch for a caller's connection: its row key and value.
fn new_epoch(ids: Ids<'_>) -> Option<(Vec<u8>, [u8; 16])> {
    Some((
        challenge_row(ids, b"epoch", &[])?.1,
        busbar_crypto::random::<16>().ok()?,
    ))
}

/// C3: the sealed instance-scoped PUT of a fresh epoch, for a grant deletion's own commit.
fn epoch_op<'a>(key: &'a [u8], epoch: &'a [u8]) -> RecOp<'a> {
    RecOp::Put {
        key,
        value: epoch,
        ttl_s: 0,
        caller: false,
        sealed: true,
    }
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

impl_one! {
    fn url_binding(id: &str) -> Option<Vec<u8>> { framed_fields(&[b"connect-url", id.as_bytes()]) }
    fn login_binding(state_key: &str) -> Option<Vec<u8>> { framed_fields(&[b"login", state_key.as_bytes()]) }
    /// rc1's `Bearer::parse`: whether a member's `Bearer` challenge names `error="insufficient_scope"` (the 403 step-up);
    /// `None` for any other scheme or past `L_CHALLENGE_MAX`. Core reads only its `error` (RFC 9110 s11.2 auth-params,
    /// a malformed tail ends the walk); the plugin's BEGIN reads the rest (L_CHALLENGE). Never logged.
    #[must_use]
    pub fn bearer_step_up(challenge: &str) -> Option<bool> { Some(bearer_param(challenge, "error")?.as_deref() == Some("insufficient_scope")) }
}

/// The first value of auth-param `name` in a member's `Bearer` challenge, a quoted one with its quoted-pairs undone
/// (`Some(None)`: absent); `None` for any other scheme or past `L_CHALLENGE_MAX`. A malformed tail (an unterminated
/// quoted value) ends the walk.
fn bearer_param(challenge: &str, want: &str) -> Option<Option<String>> {
    let text = challenge.trim_start();
    let (scheme, mut rest) = text.split_at(text.find(char::is_whitespace).unwrap_or(text.len()));
    if challenge.len() > L_CHALLENGE_MAX || !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let stop = |c: char| c == ',' || c.is_ascii_whitespace();
    while let Some((name, tail)) = rest.trim_start_matches(stop).split_once('=') {
        let (tail, mut escaped) = (tail.trim_start(), false);
        let (value, next) = match tail.strip_prefix('"') {
            Some(quoted) => {
                let close = |c: char| (c == '"' && !escaped, escaped = c == '\\' && !escaped).0;
                let Some(end) = quoted.find(close) else {
                    return Some(None);
                };
                let mut pair = false;
                let unquoted = quoted[..end].chars().filter(|&c| {
                    let keep = pair || c != '\\';
                    pair = !pair && c == '\\';
                    keep
                });
                (unquoted.collect(), &quoted[end + 1..])
            }
            None => {
                let (value, next) = tail.split_at(tail.find(stop).unwrap_or(tail.len()));
                (value.to_owned(), next)
            }
        };
        if name.trim().eq_ignore_ascii_case(want) {
            return Some(Some(value));
        }
        rest = next;
    }
    Some(None)
}

/// C3's key: SHA-256 of the scope set a challenge demands, its tokens sorted and de-duplicated, space-joined.
fn scope_digest(challenge: &str) -> [u8; 32] {
    let scope = bearer_param(challenge, "scope")
        .flatten()
        .unwrap_or_default();
    let set: BTreeSet<&str> = scope.split_ascii_whitespace().collect();
    busbar_crypto::sha256(set.into_iter().collect::<Vec<_>>().join(" ").as_bytes())
}

/// IF §12.12 C1, C2 (rc1's `challenged`, less its forced refresh and C3 cap): what a member's FC_AUTH refusal and its
/// `challenge` (F_MEMBER_REFUSAL; empty when its plane stated none) settle for a STYLE_CHALLENGE caller binding that
/// `presented` the caller's grant. `None`: the member's failure stands. `Some(drop)`: the caller is sent to connect
/// with the challenge, the stored grant dropped first when `drop` (a 401 on it; a 403 step-up keeps it).
#[must_use]
pub fn challenged(challenge: &str, presented: bool) -> Option<bool> {
    if challenge.is_empty() {
        return (!presented).then_some(false);
    }
    bearer_step_up(challenge).map(|step_up| presented && !step_up)
}

/// A connect row (IF §12.12 C5): plugin, instance, subject and upstream framed (rc1's four-field v1 row), the member's
/// challenge, when there is one, as a TLV tail (`tag u16 | len u32 | bytes`, big endian; tag [`TLV_CHALLENGE`]).
fn connect_row(fields: [&str; 5]) -> Option<Vec<u8>> {
    let [plugin, instance, subject, upstream, challenge] = fields.map(str::as_bytes);
    let mut row = framed_fields(&[plugin, instance, subject, upstream])?;
    if !challenge.is_empty() {
        (challenge.len() <= L_CHALLENGE_MAX).then_some(())?;
        let len = u32::try_from(challenge.len()).ok()?;
        row.extend(TLV_CHALLENGE.to_be_bytes());
        row.extend(len.to_be_bytes());
        row.extend(challenge);
    }
    Some(row)
}

/// A connect row's four fields and the challenge its TLV tail carries (none for a v1 row; unknown tags skipped).
fn connect_fields(row: &[u8]) -> Option<[String; 5]> {
    let (head, mut tail) = framed_head::<4>(row)?;
    let [plugin, instance, subject, upstream] = arr_utf8(head)?;
    let mut challenge = String::new();
    while let Some((tag, rest)) = tail.split_at_checked(2) {
        let (len, rest) = rest.split_at_checked(4)?;
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let (value, rest) = rest.split_at_checked(len)?;
        if tag == TLV_CHALLENGE.to_be_bytes() {
            challenge = String::from_utf8(value.to_vec()).ok()?;
        }
        tail = rest;
    }
    tail.is_empty()
        .then_some([plugin, instance, subject, upstream, challenge])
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

fn unframed<const N: usize>(bytes: &[u8]) -> Option<[Vec<u8>; N]> {
    let (out, rest) = framed_head::<N>(bytes)?;
    rest.is_empty().then_some(out)
}

/// The first `N` length-framed fields of `bytes` and what follows them.
fn framed_head<const N: usize>(mut bytes: &[u8]) -> Option<([Vec<u8>; N], &[u8])> {
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(N);
    for _ in 0..N {
        let (head, rest) = bytes.split_at_checked(4)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let (part, tail) = rest.split_at_checked(len)?;
        out.push(part.to_vec());
        bytes = tail;
    }
    Some((out.try_into().ok()?, bytes))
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
    use super::{bearer_step_up, bind_cookie, caller_id, challenged, connect_fields, connect_row};
    use super::{framed_fields, presented_cookie};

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

    use std::{collections::BTreeSet, sync::Arc};

    use super::{Connections, Ids};
    use crate::journal::fixture::{run, store, Held};
    use crate::store::{opened, CoreStore, PluginRecords};

    const IDS: Ids<'static> = ("plane", "inst", "alice", "up");

    /// Connection custody over the fixture store `id`, its grants sealed under `seal_key`.
    fn custody(id: &str, seal_key: u8) -> (Connections, Arc<PluginRecords>, Arc<CoreStore>, Held) {
        let (core, held) = store(id);
        let records = Arc::new(PluginRecords::new(Arc::clone(&core), Some(&[7; 32])));
        let c = Connections::new(
            Arc::clone(&records),
            &[seal_key; 32],
            "https://busbar.example",
            Vec::new(),
            BTreeSet::new(),
        );
        (c.expect("custody"), records, core, held)
    }

    async fn grant(c: &Connections) -> Option<Option<Vec<u8>>> {
        let (plugin, instance, subject, upstream) = IDS;
        let read = c.read_grant(plugin, instance, subject, upstream).await;
        read.map(|g| g.map(|g| g.to_vec()))
    }

    #[test]
    fn a_forced_refresh_is_claimed_for_30_s_and_settles_to_a_d_marker_a_stale_one_drops() {
        let (c, _, core, held) = custody("conn-refresh-claim", 9);
        run(async {
            let token = c.refresh_claim(IDS).await.expect("store").expect("claimed");
            assert_eq!((token.first(), token.len()), (Some(&b'p'), 17));
            // A second replica finds the in-flight `p…` claim, which stands 30 s (not the 15 min of a `d` marker).
            assert_eq!(c.refresh_claim(IDS).await, Some(Err(token.clone())));
            let now = core.now().await.expect("clock");
            let rows: Vec<u64> = crate::audit::lock(&held)
                .rows
                .values()
                .filter_map(|raw| opened(raw).filter(|(_, _, body)| *body == &token[..]))
                .map(|(at, _, _)| at)
                .collect();
            assert_eq!(rows, [now + 30]);
            // The refresh completed with grant `digest`: a second 401 on that grant finds `d<sha256>`.
            let digest = busbar_crypto::sha256(b"grant-after-refresh");
            assert!(c.refresh_swap(IDS, &token, Some(&digest)).await);
            let marker = [&b"d"[..], &digest[..]].concat();
            assert_eq!(c.refresh_claim(IDS).await, Some(Err(marker.clone())));
            // A settlement holding the spent `p…` token neither releases nor overwrites the `d` marker.
            assert!(!c.refresh_swap(IDS, &token, None).await);
            assert_eq!(c.refresh_claim(IDS).await, Some(Err(marker.clone())));
            // A stale `d` (another grant's) is dropped, so the next 401 refreshes again.
            assert!(c.refresh_swap(IDS, &marker, None).await);
            let again = c
                .refresh_claim(IDS)
                .await
                .expect("store")
                .expect("claimed again");
            assert_ne!(again, token);
        });
    }

    #[test]
    fn a_grant_swap_holds_only_on_the_grant_it_saw_and_an_unopenable_row_is_kept() {
        let (c, records, _, held) = custody("conn-swap-grant", 9);
        let (plugin, instance, subject, upstream) = IDS;
        run(async {
            assert_eq!(grant(&c).await, Some(None));
            assert!(
                c.put_grant(plugin, instance, subject, upstream, b"g1")
                    .await
            );
            // A settlement that saw another grant (a concurrent refresh or callback stored g1) changes nothing.
            assert!(!c.swap_grant(IDS, b"other", b"g2").await);
            assert!(!c.swap_grant(IDS, b"other", b"").await);
            assert_eq!(grant(&c).await, Some(Some(b"g1".to_vec())));
            assert!(c.swap_grant(IDS, b"g1", b"g2").await);
            assert_eq!(grant(&c).await, Some(Some(b"g2".to_vec())));
            // The stale settlement still holding g1 neither deletes nor overwrites g2.
            assert!(!c.swap_grant(IDS, b"g1", b"").await);
            assert!(!c.swap_grant(IDS, b"g1", b"g3").await);
            assert_eq!(grant(&c).await, Some(Some(b"g2".to_vec())));

            // A replica on the other side of a rolling deploy (another seal key) reads no grant, and neither deletes
            // the row nor lets a swap touch it.
            let rows = crate::audit::lock(&held).rows.clone();
            let other = Connections::new(
                records,
                &[8; 32],
                "https://busbar.example",
                Vec::new(),
                BTreeSet::new(),
            );
            let other = other.expect("custody");
            assert_eq!(grant(&other).await, Some(None));
            assert!(!other.swap_grant(IDS, b"g2", b"").await);
            assert_eq!(crate::audit::lock(&held).rows, rows);
            assert_eq!(grant(&c).await, Some(Some(b"g2".to_vec())));
        });
    }

    #[test]
    fn a_challenged_reauthorization_is_counted_three_times_and_the_fourth_is_capped() {
        let (c, _, _, _) = custody("conn-challenges-spent", 9);
        let challenge = "Bearer error=\"insufficient_scope\", scope=\"tools:write\"";
        run(async {
            assert_eq!(c.challenges_spent(IDS, challenge, false).await, Some(false));
            for _ in 0..3 {
                assert_eq!(c.challenges_spent(IDS, challenge, true).await, Some(false));
            }
            assert_eq!(c.challenges_spent(IDS, challenge, true).await, Some(true));
            assert_eq!(c.challenges_spent(IDS, challenge, false).await, Some(true));
            // Another scope set is counted apart.
            let other = "Bearer error=\"insufficient_scope\", scope=\"tools:admin\"";
            assert_eq!(c.challenges_spent(IDS, other, false).await, Some(false));
        });
    }

    const STATE: &str = "AbCdEfGh-_123456rest-of-the-state-key";

    #[test]
    fn a_connect_login_is_bound_to_its_browser_by_a_cookie() {
        assert_eq!(
            bind_cookie("https://gw.example", STATE, "v", 600).as_deref(),
            Some("__Host-busbar_connect_AbCdEfGh-_123456=v; Path=/; HttpOnly; SameSite=Lax; Max-Age=600; Secure")
        );
        assert_eq!(
            bind_cookie("http://127.0.0.1:8080", STATE, "", 0).as_deref(),
            Some("busbar_connect_AbCdEfGh-_123456=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
        );
        let jar = "a=1; __Host-busbar_connect_AbCdEfGh-_123456=tok; b=2";
        assert_eq!(presented_cookie("https://gw.example", STATE, jar), "tok");
        assert_eq!(
            presented_cookie(
                "https://gw.example",
                STATE,
                "busbar_connect_AbCdEfGh-_123456=tok"
            ),
            ""
        );
        assert_eq!(
            presented_cookie(
                "http://127.0.0.1",
                STATE,
                "busbar_connect_AbCdEfGh-_123456=tok"
            ),
            "tok"
        );
        assert_eq!(presented_cookie("http://127.0.0.1", STATE, ""), "");
    }

    #[test]
    fn concurrent_connect_logins_in_one_browser_keep_their_own_cookies() {
        let other = "ZyXwVuTs98765432rest";
        let jar = "busbar_connect_AbCdEfGh-_123456=one; busbar_connect_ZyXwVuTs98765432=two";
        assert_eq!(presented_cookie("http://127.0.0.1", STATE, jar), "one");
        assert_eq!(presented_cookie("http://127.0.0.1", other, jar), "two");
        // A state too short or carrying characters outside base64url names no cookie (nothing reaches Set-Cookie).
        for bad in ["short", "AbCdEfGh;Path=/x", "AbCdEfGh\r\n123456"] {
            assert_eq!(bind_cookie("http://127.0.0.1", bad, "", 0), None, "{bad:?}");
            assert_eq!(presented_cookie("http://127.0.0.1", bad, jar), "");
        }
    }

    #[test]
    fn a_callers_connection_is_kept_under_its_provider_framed_identity() {
        assert_eq!(caller_id(None, "vk_1"), "vk_1");
        assert_eq!(caller_id(Some("corp"), "alice"), "4:corp:alice");
        assert_ne!(
            caller_id(Some("corp"), "alice"),
            caller_id(Some("okta"), "alice")
        );
        assert_ne!(caller_id(Some("a:b"), "c"), caller_id(Some("a"), "b:c"));
        assert_ne!(caller_id(Some("corp"), "vk_1"), caller_id(None, "vk_1"));
        for reserved in ["vk_1", "user:bob", "group:eng"] {
            assert!(
                crate::token_exchange::reserved_subject(reserved),
                "{reserved}"
            );
        }
        assert!(!crate::token_exchange::reserved_subject("alice"));
    }
}
