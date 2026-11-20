// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `RF_CONNECT_URL` (E01, D7 second half): the opaque core address where a caller consents to an upstream
//! connection. A plane never builds it and never reads anything in it: when a caller-mode outbound binding has
//! no grant for the verified subject, core fails the exchange with `REFUSAL R_CONNECT_REQUIRED` followed by this
//! URL ([`connect_required`]), and the plane only renders it.
//!
//! - **Mint** ([`StoreConnections::connect_url`]): `<public_url>/auth/connect?id=<id>`, `id` = 24 random bytes,
//!   base64url. The id names one sealed, single-use row in a core-only namespace, TTL `LOGIN_TTL_S`, holding
//!   the plane plugin, the plane instance name, the subject and the upstream; the URL carries none of them. No
//!   URL for the anonymous subject, without `public_url`, or for an upstream that takes no caller connection.
//! - **Visit** ([`StoreConnections::visit`]): [`CONNECT_PATH`] is a core keyed route on the data listener, so
//!   the visitor is verified by the listener's data chain like any caller. The row is taken once on any replica
//!   before anything is compared; a visitor who is not the subject it was minted for (or the anonymous one), and
//!   an unknown, spent or expired id, get [`VisitAnswer::SecurityCheck`] and no login is begun: a browser
//!   other than the caller's never binds its upstream account to the caller's subject. The subject itself runs
//!   BEGIN and is sent to the upstream's login; the callback stores the grant.

use busbar_plugin_abi::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::plane::tag;
use busbar_plugin_abi::records::{Full, Writer};
use busbar_ports::codec::plane::encode_refusal;

use super::{browser_deadline, framed, named_caller, query_field, unframed, StoreConnections};
use crate::auth::native_chain::ANONYMOUS;
use crate::connections::pkce;
use crate::plugin_records::{PluginRecords, RecordsDenied};
use crate::refusal::ClientRefusal;

/// The core path a caller is sent to for consent (exact; core reserves it).
pub const CONNECT_PATH: &str = "/auth/connect";
/// The longest `RF_CONNECT_URL` (E01-NAMES: TEXT absolute URL ≤ 2048).
pub const CONNECT_URL_MAX: usize = 2048;
/// The core-only namespace name of minted connect URLs.
const URL_NAME: &str = "connect-url";
/// The query field that carries the id.
const ID_FIELD: &str = "id";

/// What a visit to [`CONNECT_PATH`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisitAnswer {
    /// Send the browser here (303): the upstream's login, begun for the subject the URL was minted for.
    Redirect { location: Box<str> },
    /// An unknown, spent or expired id, or a visitor who is not the subject it was minted for: nothing begun.
    SecurityCheck,
    /// The upstream's login could not be begun.
    Failed,
}

fn url_binding(id: &str) -> Option<Vec<u8>> {
    framed(&[URL_NAME.as_bytes(), id.as_bytes()])
}

/// Every field as UTF-8 text, or `None`.
fn texts<const N: usize>(fields: [Vec<u8>; N]) -> Option<[String; N]> {
    let mut out: [String; N] = std::array::from_fn(|_| String::new());
    for (slot, field) in out.iter_mut().zip(fields) {
        *slot = String::from_utf8(field).ok()?;
    }
    Some(out)
}

/// A subject a connection can belong to: verified and not the one every open-chain caller shares.
fn named(subject: &str) -> bool {
    !subject.is_empty() && subject != ANONYMOUS
}

impl<R: PluginRecords> StoreConnections<R> {
    /// The `RF_CONNECT_URL` for `subject`'s connection to `upstream`, through the plane instance `plane`.
    ///
    /// # Errors
    /// `Invalid` for the anonymous subject, without `public_url`, or for an upstream with no caller-connection
    /// binding; `TooLarge` past [`CONNECT_URL_MAX`]; the store's refusal when the row cannot be kept.
    pub fn connect_url<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        subject: &'a str,
        upstream: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, RecordsDenied>> {
        Box::pin(async move {
            if !named(subject) || self.public_url.is_empty() || self.binding(upstream).is_none() {
                return Err(RecordsDenied::Invalid);
            }
            let id = pkce::random_b64url(pkce::STATE_BYTES).ok_or(RecordsDenied::Unavailable)?;
            let url = format!("{}{CONNECT_PATH}?{ID_FIELD}={id}", self.public_url);
            if url.len() > CONNECT_URL_MAX {
                return Err(RecordsDenied::TooLarge);
            }
            let row = framed(&[
                plane.plugin.as_bytes(),
                plane.name.as_bytes(),
                subject.as_bytes(),
                upstream.as_bytes(),
            ])
            .ok_or(RecordsDenied::TooLarge)?;
            let binding = url_binding(&id).ok_or(RecordsDenied::TooLarge)?;
            self.put_sealed(URL_NAME, &id, &binding, &row, plane.deadline)
                .await?;
            Ok(url.into())
        })
    }

    /// A visit to [`CONNECT_PATH`]: `query` is the request's raw query, `visitor` the ID_SUBJECT text the
    /// listener's data chain verified for this request (never a value the request names).
    pub async fn visit(&self, query: &str, visitor: &str) -> VisitAnswer {
        let (_, deadline) = browser_deadline();
        let Some(id) = query_field(query, ID_FIELD) else {
            return VisitAnswer::SecurityCheck;
        };
        let Some(binding) = url_binding(&id) else {
            return VisitAnswer::SecurityCheck;
        };
        // Taken once, before the visitor is compared: a link opened by anyone else is spent.
        let Some(plain) = self.take_sealed(URL_NAME, &id, &binding, deadline).await else {
            return VisitAnswer::SecurityCheck;
        };
        let Some([plugin, name, subject, upstream]) =
            unframed::<4>(plain.as_slice()).and_then(texts)
        else {
            return VisitAnswer::SecurityCheck;
        };
        if !named(visitor) || visitor != subject {
            return VisitAnswer::SecurityCheck;
        }
        let plane = named_caller(&plugin, &name, deadline);
        match self.begin(&plane, &subject, &upstream, None).await {
            Ok(location) => VisitAnswer::Redirect { location },
            Err(_) => VisitAnswer::Failed,
        }
    }
}

/// The `P_ERROR` bytes of an exchange a caller-mode binding refused for want of a connection: the REFUSAL as
/// core's refusal map states it for the route, then `RF_CONNECT_URL`. Only `R_CONNECT_REQUIRED` carries the URL,
/// and only one within [`CONNECT_URL_MAX`]; otherwise the REFUSAL goes alone.
///
/// # Errors
/// `Full` when the writer has no room.
pub fn connect_required(
    w: &mut impl Writer,
    refusal: &ClientRefusal,
    url: &str,
) -> Result<(), Full> {
    encode_refusal(w, refusal.status, refusal.code, &refusal.text)?;
    if refusal.code == R_CONNECT_REQUIRED && !url.is_empty() && url.len() <= CONNECT_URL_MAX {
        w.put_text(tag::RF_CONNECT_URL, url)?;
    }
    Ok(())
}
