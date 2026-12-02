// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A member's challenge to a caller-mode binding (IF §12.12 rules C1-C6, H-OUTBOUND-AUTHZ): the walk hands the
//! F_AUTH_CHALLENGE a plane stated with FC_AUTH to [`StoreConnections::challenged`], which settles that member's
//! binding alone.
//!
//! - **C6:** a binding that is not STYLE_CALLER | STYLE_CHALLENGE ignores it ([`Challenged::Ignored`]).
//! - **No fact:** an FC_AUTH refusal with no F_AUTH_CHALLENGE (a plane below revision 4) arrives as an empty
//!   challenge: the uncredentialed first contact connects with a plain v1 row (not counted); on a presented grant
//!   the failure stands.
//! - **C1:** no grant was presented (the uncredentialed first contact): the caller is sent to connect with the
//!   challenge ([`Challenged::Connect`], a v2 connect row, C5).
//! - **C2:** a grant was presented. `error="insufficient_scope"` (403 step-up) keeps the grant and sends the
//!   caller to connect with the challenge; the callback replaces the grant atomically when the stepped-up one
//!   lands. Any other challenge (401) re-presents once with a forced refresh: `outbound` with
//!   `min_valid_s = u32::MAX` through [`settle_outbound`] ([`Challenged::Refreshed`]; an R_CONNECT_REQUIRED there
//!   deletes the grant and the caller is sent to connect). A 401 again while that refresh stands (the refreshed
//!   row, [`REFRESHED_TTL_S`]) deletes the grant through REVOKE's deletion (N7) and sends the caller to connect.
//! - **C3:** every visit of a challenged connect row counts one challenged re-authorization in a core-only sealed
//!   row keyed by (plane plugin, plane instance, subject, upstream, SHA-256 of the sorted challenge scope set),
//!   TTL [`CHALLENGED_TTL_S`], incremented by compare-and-swap (`commit` + `Equals`) so it is exact across
//!   replicas. A grant never resets it; only its TTL or REVOKE clears it. At
//!   [`CHALLENGED_AUTHORIZATIONS_MAX`] the visit is the failed page and the exchange is denied
//!   ([`Challenged::Denied`], R_DENIED).
//!
//! Core reads only the challenge's scheme (`Bearer`) and its `error` and `scope` parameters; the plugin's BEGIN
//! reads the rest (L_CHALLENGE). Never logged.

use std::collections::BTreeSet;

use busbar_contract::crypto;
use busbar_plugin_sdk::auth::L_CHALLENGE_MAX;
use busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_ports::auth::{AuthPort, Head, UpstreamIn};
use busbar_ports::{CallCx, PortError};

use super::{framed, named_caller, settle_outbound, subject_scope, StoreConnections, LOGIN_PLUGIN};
use crate::plugin_records::{CommitOp, CommitOutcome, PluginRecords, RecordsDenied};

/// The most challenged re-authorizations (connect visits from a challenged row) one caller makes for one
/// upstream and one demanded scope set within [`CHALLENGED_TTL_S`] (C3). A core constant: no plugin setting.
pub const CHALLENGED_AUTHORIZATIONS_MAX: u32 = 3;
/// How long a challenged re-authorization counts (C3), seconds.
pub const CHALLENGED_TTL_S: u64 = 900;
/// How long a forced refresh after a member 401 stands (C2): a 401 again within it drops the grant.
pub const REFRESHED_TTL_S: u64 = 900;
/// The core-only namespace of the challenged counters and the refreshed rows.
const CHALLENGED_NAME: &str = "connect-challenged";
/// The fourth key field of the refreshed row (a counter's is a 32-byte digest, so the two never meet).
const REFRESHED: &[u8] = b"refreshed";
/// Compare-and-swap rounds before an increment gives up (the store stays the judge of every one).
const CAS_ROUNDS: usize = 8;

/// What a member's challenge settled for its caller-mode binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Challenged {
    /// C6 (not a STYLE_CALLER | STYLE_CHALLENGE binding), no named subject, no `Bearer` challenge, or the store
    /// could not answer: nothing changes, and the member's failure stands as the walk read it.
    Ignored,
    /// The caller is sent to connect with the challenge: the `RF_CONNECT_URL` (`None` = none could be minted).
    Connect(Option<Box<str>>),
    /// C2: a 401 on a presented grant; the grant was refreshed once (forced). The member's failure stands; the
    /// caller's next exchange presents the refreshed grant.
    Refreshed,
    /// C3: the caller's challenged re-authorizations for this scope set are at their cap: R_DENIED.
    Denied,
}

/// The parts of a member's `Bearer` challenge core reads.
struct Bearer {
    /// `error="insufficient_scope"`: the 403 step-up (C2 keeps the grant).
    insufficient_scope: bool,
    /// SHA-256 of the demanded scope set, sorted and de-duplicated, space-joined (the C3 key, N6).
    scopes: [u8; 32],
}

impl Bearer {
    /// `None` = not a `Bearer` challenge, or longer than `L_CHALLENGE_MAX` (never stated by a plane).
    fn parse(challenge: &str) -> Option<Self> {
        if challenge.len() > L_CHALLENGE_MAX {
            return None;
        }
        let text = challenge.trim_start();
        let scheme_end = text
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(text.len());
        if !text[..scheme_end].eq_ignore_ascii_case("bearer") {
            return None;
        }
        let mut error = None;
        let mut scope = None;
        for (name, value) in params(&text[scheme_end..]) {
            if name.eq_ignore_ascii_case("error") && error.is_none() {
                error = Some(value);
            } else if name.eq_ignore_ascii_case("scope") && scope.is_none() {
                scope = Some(value);
            }
        }
        Some(Self {
            insufficient_scope: error.as_deref() == Some("insufficient_scope"),
            scopes: scope_digest(scope.as_deref().unwrap_or_default()),
        })
    }
}

/// SHA-256 of a scope set: its tokens sorted and de-duplicated, joined by one space.
fn scope_digest(scope: &str) -> [u8; 32] {
    let set: BTreeSet<&str> = scope.split_ascii_whitespace().collect();
    let joined = set.into_iter().collect::<Vec<_>>().join(" ");
    crypto::sha256(joined.as_bytes())
}

/// The auth-params of a challenge (RFC 9110 §11.2): `name = token | quoted-string`, comma separated. A malformed
/// tail ends the walk; what was read before it stands.
fn params(mut rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || c.is_ascii_whitespace());
        let Some(eq) = rest.find('=') else {
            return out;
        };
        let name = rest[..eq].trim();
        if name.is_empty() || name.contains(|c: char| c.is_ascii_whitespace() || c == ',') {
            return out;
        }
        rest = rest[eq + 1..].trim_start();
        let value = if let Some(quoted) = rest.strip_prefix('"') {
            let mut value = String::new();
            let mut escaped = false;
            let mut end = None;
            for (at, c) in quoted.char_indices() {
                if escaped {
                    value.push(c);
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    end = Some(at + 1);
                    break;
                } else {
                    value.push(c);
                }
            }
            let Some(end) = end else {
                return out;
            };
            rest = &quoted[end..];
            value
        } else {
            let end = rest
                .find(|c: char| c == ',' || c.is_ascii_whitespace())
                .unwrap_or(rest.len());
            let value = rest[..end].to_owned();
            rest = &rest[end..];
            value
        };
        out.push((name.to_owned(), value));
    }
}

/// The key of one row in the challenged namespace: (plane plugin, plane instance, upstream, `last`), framed, so
/// the first three fields alone are a prefix of every row of the caller's connection (REVOKE clears them).
fn row_key(plane: &Caller<'_>, upstream: &str, last: &[u8]) -> Option<Vec<u8>> {
    framed(&[
        plane.plugin.as_bytes(),
        plane.name.as_bytes(),
        upstream.as_bytes(),
        last,
    ])
}

fn row_prefix(plane: &Caller<'_>, upstream: &str) -> Option<Vec<u8>> {
    framed(&[
        plane.plugin.as_bytes(),
        plane.name.as_bytes(),
        upstream.as_bytes(),
    ])
}

/// The seal binding of a challenged row: its namespace word and its whole key.
fn row_binding(key: &[u8]) -> Option<Vec<u8>> {
    framed(&[b"challenged".as_slice(), key])
}

/// What the forced refresh of C2 did.
enum Refresh {
    /// `outbound` answered: the refreshed grant (if any) is stored.
    Refreshed,
    /// The grant is gone (R_CONNECT_REQUIRED deleted it, or none was held): the caller connects.
    Gone,
    /// It could not run or its answer could not be settled.
    Failed,
}

impl<R: PluginRecords> StoreConnections<R> {
    /// IF §12.12 C1-C6: what the member's `challenge` (F_AUTH_CHALLENGE, stated with FC_AUTH) settles for
    /// `subject`'s caller-mode binding to `upstream`, on an attempt that `presented` the caller's stored grant
    /// (`false` = the C1 uncredentialed first contact). The module doc states the rules.
    pub fn challenged<'a>(
        &'a self,
        cx: CallCx,
        plane: &'a Caller<'_>,
        subject: &'a str,
        upstream: &'a str,
        challenge: &'a str,
        presented: bool,
    ) -> BoxFut<'a, Challenged> {
        Box::pin(async move {
            // C6: only a caller-mode binding whose style connects after the member's challenge acts on it.
            let Some((auth, port)) = self.binding(upstream) else {
                return Challenged::Ignored;
            };
            if !(auth.caller && auth.challenge) {
                return Challenged::Ignored;
            }
            // The member refused FC_AUTH and its plane stated no challenge (a plane below revision 4): the
            // uncredentialed first contact connects as it did before any challenge existed (a plain v1 row, not
            // counted); a presented grant's failure stands as the walk read it.
            if challenge.is_empty() {
                if presented {
                    return Challenged::Ignored;
                }
                return Challenged::Connect(self.connect_url(plane, subject, upstream).await.ok());
            }
            let Some(bearer) = Bearer::parse(challenge) else {
                return Challenged::Ignored;
            };
            // C3: at the cap the exchange is denied; no URL is minted.
            match self
                .challenged_count(plane, subject, upstream, &bearer.scopes)
                .await
            {
                Ok(count) if count >= CHALLENGED_AUTHORIZATIONS_MAX => return Challenged::Denied,
                Ok(_) => {}
                Err(_) => return Challenged::Ignored,
            }
            // C2: a 401 on a presented grant refreshes once; a 401 again while that refresh stands drops it.
            if presented && !bearer.insufficient_scope {
                match self.refreshed(plane, subject, upstream).await {
                    Ok(true) => {
                        // N7: through REVOKE's deletion; the C3 counters stay (only REVOKE clears them).
                        if self.delete_grant(plane, subject, upstream).await.is_err() {
                            return Challenged::Ignored;
                        }
                        // Best effort: the row expires on its own.
                        let _ = self.clear_refreshed(plane, subject, upstream).await;
                    }
                    Ok(false) => match self
                        .force_refresh(cx, plane, subject, upstream, &*port)
                        .await
                    {
                        Refresh::Refreshed => return Challenged::Refreshed,
                        Refresh::Gone => {}
                        Refresh::Failed => return Challenged::Ignored,
                    },
                    Err(_) => return Challenged::Ignored,
                }
            }
            // C1, C2 (403, or the grant gone): the caller connects with the challenge (a v2 row, C5).
            Challenged::Connect(
                self.connect_url_challenged(plane, subject, upstream, challenge)
                    .await
                    .ok(),
            )
        })
    }

    /// The challenged re-authorizations `subject` made for `upstream` and the scope set `scopes` (C3): 0 when no
    /// row is held (none made, or expired).
    async fn challenged_count(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
        scopes: &[u8; 32],
    ) -> Result<u32, RecordsDenied> {
        let key = row_key(plane, upstream, scopes).ok_or(RecordsDenied::TooLarge)?;
        Ok(self
            .read_row(plane, subject, &key)
            .await?
            .map_or(0, |(count, _)| count))
    }

    /// C3, a visit of a challenged connect row: counts one challenged re-authorization of `subject` for
    /// `upstream` and the scope set `challenge` demands, by compare-and-swap. `Ok(false)` = the count is at
    /// [`CHALLENGED_AUTHORIZATIONS_MAX`] (nothing is counted, nothing may be begun).
    pub(super) async fn count_challenged(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
        challenge: &str,
    ) -> Result<bool, RecordsDenied> {
        let scopes = Bearer::parse(challenge).map_or_else(|| scope_digest(""), |b| b.scopes);
        let key = row_key(plane, upstream, &scopes).ok_or(RecordsDenied::TooLarge)?;
        let binding = row_binding(&key).ok_or(RecordsDenied::TooLarge)?;
        let ns = named_caller(LOGIN_PLUGIN, CHALLENGED_NAME, plane.deadline);
        let scope = subject_scope(subject);
        for _ in 0..CAS_ROUNDS {
            let held = self.read_row(plane, subject, &key).await?;
            let count = held.as_ref().map_or(0, |(count, _)| *count);
            if count >= CHALLENGED_AUTHORIZATIONS_MAX {
                return Ok(false);
            }
            let next = self
                .seal
                .seal(&binding, &(count + 1).to_be_bytes())
                .ok_or(RecordsDenied::Unavailable)?;
            let put = CommitOp::Put {
                key: &key,
                value: &next,
                ttl_s: CHALLENGED_TTL_S,
                caller: false,
            };
            let outcome = match &held {
                Some((_, raw)) => {
                    let ops = [
                        CommitOp::Equals {
                            key: &key,
                            value: raw,
                            caller: false,
                        },
                        put,
                    ];
                    self.records.commit(&ns, scope, &ops).await?
                }
                None => {
                    let ops = [
                        CommitOp::Absent {
                            key: &key,
                            caller: false,
                        },
                        put,
                    ];
                    self.records.commit(&ns, scope, &ops).await?
                }
            };
            if outcome == CommitOutcome::Applied {
                return Ok(true);
            }
        }
        Err(RecordsDenied::Unavailable)
    }

    /// One challenged row: its count (a refreshed row reads 0) and its stored bytes. A row that does not open
    /// under its binding is no row.
    async fn read_row(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        key: &[u8],
    ) -> Result<Option<(u32, Vec<u8>)>, RecordsDenied> {
        let ns = named_caller(LOGIN_PLUGIN, CHALLENGED_NAME, plane.deadline);
        let mut row = None::<Vec<u8>>;
        let found = self
            .records
            .get(&ns, subject_scope(subject), key, &mut |v| {
                row = Some(v.to_vec());
            })
            .await?;
        let (true, Some(raw)) = (found, row) else {
            return Ok(None);
        };
        let binding = row_binding(key).ok_or(RecordsDenied::TooLarge)?;
        let Some(plain) = self.seal.open(&binding, &raw) else {
            return Ok(None);
        };
        let count = <[u8; 4]>::try_from(plain.as_slice()).map_or(0, u32::from_be_bytes);
        Ok(Some((count, raw)))
    }

    /// Whether a forced refresh after a member 401 stands for `subject`'s connection to `upstream` (C2).
    async fn refreshed(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
    ) -> Result<bool, RecordsDenied> {
        let key = row_key(plane, upstream, REFRESHED).ok_or(RecordsDenied::TooLarge)?;
        Ok(self.read_row(plane, subject, &key).await?.is_some())
    }

    async fn mark_refreshed(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
    ) -> Result<(), RecordsDenied> {
        let key = row_key(plane, upstream, REFRESHED).ok_or(RecordsDenied::TooLarge)?;
        let binding = row_binding(&key).ok_or(RecordsDenied::TooLarge)?;
        let sealed = self
            .seal
            .seal(&binding, &0u32.to_be_bytes())
            .ok_or(RecordsDenied::Unavailable)?;
        let ns = named_caller(LOGIN_PLUGIN, CHALLENGED_NAME, plane.deadline);
        self.records
            .put(&ns, subject_scope(subject), &key, &sealed, REFRESHED_TTL_S)
            .await
    }

    /// Drops the refreshed row (a new grant landed, or the old one was dropped).
    pub(super) async fn clear_refreshed(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
    ) -> Result<(), RecordsDenied> {
        let key = row_key(plane, upstream, REFRESHED).ok_or(RecordsDenied::TooLarge)?;
        let ns = named_caller(LOGIN_PLUGIN, CHALLENGED_NAME, plane.deadline);
        self.records.del(&ns, subject_scope(subject), &key).await
    }

    /// REVOKE (C3): every challenged counter and the refreshed row of `subject`'s connection to `upstream`.
    pub(super) async fn clear_challenged(
        &self,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
    ) -> Result<(), RecordsDenied> {
        let prefix = row_prefix(plane, upstream).ok_or(RecordsDenied::TooLarge)?;
        let ns = named_caller(LOGIN_PLUGIN, CHALLENGED_NAME, plane.deadline);
        let scope = subject_scope(subject);
        let mut keys: Vec<Vec<u8>> = Vec::new();
        // One row per demanded scope set, plus the refreshed row: a caller holds a handful at most.
        self.records
            .list(&ns, scope, &prefix, 256, &mut |key, _| {
                keys.push(key.to_vec())
            })
            .await?;
        for key in keys {
            self.records.del(&ns, scope, &key).await?;
        }
        Ok(())
    }

    /// C2: re-presents the stored grant once with a forced refresh (`min_valid_s = u32::MAX`) and settles the
    /// answer exactly as a presentation's ([`settle_outbound`]): a GRANT_UPDATE replaces the grant, an
    /// R_CONNECT_REQUIRED deletes it. The credential it answers is not used: the member's failure stands, and
    /// the caller's next exchange presents the refreshed grant.
    async fn force_refresh(
        &self,
        cx: CallCx,
        plane: &Caller<'_>,
        subject: &str,
        upstream: &str,
        port: &dyn AuthPort,
    ) -> Refresh {
        let grant = match self.read_grant(plane, subject, upstream).await {
            Ok(Some(grant)) => grant,
            Ok(None) => return Refresh::Gone,
            Err(_) => return Refresh::Failed,
        };
        let url = self
            .upstreams
            .get(upstream)
            .and_then(|def| def.url.clone())
            .unwrap_or_default();
        let input = UpstreamIn {
            method: "GET",
            url: &url,
            headers: Head::default(),
            body_sha256: None,
            caller_cred: &[],
            scope: None,
            caller_grant: Some(grant.as_slice()),
            min_valid_s: u32::MAX,
            framed: false,
        };
        let answer = port.outbound(cx, &input).await;
        if settle_outbound(self, plane, subject, upstream, true, &answer)
            .await
            .is_err()
        {
            return Refresh::Failed;
        }
        match answer {
            Ok(_) => {
                if self.mark_refreshed(plane, subject, upstream).await.is_err() {
                    return Refresh::Failed;
                }
                Refresh::Refreshed
            }
            Err(PortError::Refused { code, .. }) if code == R_CONNECT_REQUIRED => Refresh::Gone,
            Err(_) => Refresh::Failed,
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::{params, scope_digest, Bearer};

    #[test]
    fn a_bearer_challenge_reads_its_error_and_its_scope_set() {
        let step_up = Bearer::parse(
            "Bearer error=\"insufficient_scope\", scope=\"mcp:write  mcp:basic mcp:write\", resource_metadata=\"https://m/.well-known/oauth-protected-resource\"",
        )
        .expect("a Bearer challenge");
        assert!(step_up.insufficient_scope);
        assert_eq!(step_up.scopes, scope_digest("mcp:basic mcp:write"));
        let first = Bearer::parse("bearer scope=mcp:basic").expect("any case");
        assert!(!first.insufficient_scope);
        assert_eq!(first.scopes, scope_digest("mcp:basic"));
        assert_ne!(first.scopes, step_up.scopes);
        assert!(Bearer::parse("Basic realm=\"x\"").is_none());
        assert!(Bearer::parse(&format!("Bearer scope=\"{}\"", "a".repeat(1100))).is_none());
        assert_eq!(
            params(" a=\"x\\\"y\", b=z"),
            vec![
                (String::from("a"), String::from("x\"y")),
                (String::from("b"), String::from("z"))
            ]
        );
    }
}
