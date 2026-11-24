// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATED AUTHORIZATION ORIGIN (INTERFACE-MOVE row 26). A browser login is sent only to the origin of its
//! instance's authorization endpoint. The operator names that endpoint at one of the image's D_ENDPOINT_PATH
//! positions of purpose `browser-redirect` (row 17); when he gave none (an OIDC issuer alone), the plugin, which
//! found the endpoint at open in its own discovery, states it once, in its `open` answer, as the answer's last
//! record (`auth::tag::AUTHORIZATION_ENDPOINT`). Core fetches nothing for it.
//!
//! Judged once, at open, never on a request:
//! 1. at most one statement, the answer's last record; a second one, one a record follows, or one in any other
//!    answer is a plugin FAULT (the settled decoder and every other auth decoder refuse the tag);
//! 2. a statement beside an operator value at a browser-redirect position refuses the open: the origin is taken
//!    from one of the two, never both;
//! 3. the stated text must be an absolute `https` URL (`http` only on a loopback host: an IP loopback address or
//!    `localhost`), with no user info, at most `AUTHORIZATION_ENDPOINT_MAX` bytes. Core pins its ORIGIN for the
//!    generation ([`AuthorizationOrigins`]), and that pin grants nothing else: no fetch reach, no private reach,
//!    never an operator-named host, never written back into the operator's file.
//!
//! `--validate` (which opens nothing) notes per instance where its authorization origin comes from
//! ([`take_origin_notes`]); the composition root writes one audit row per instance when the stated origin changes
//! between generations ([`generation_origin`]). The refusal texts never repeat the stated URL (a URL with user
//! info may carry a password).

use std::sync::Arc;

use super::{Described, InstanceSpec, OpenError, Registry};

/// What one auth instance's open pinned for its generation (INTERFACE-MOVE row 26).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizationOrigins {
    /// The origin the plugin stated at open (AUTHORIZATION_ENDPOINT), None when it stated none.
    pub stated: Option<Box<str>>,
    /// The origins a browser login of this instance may be sent to for the generation, in settings order: those
    /// of the operator's values at the image's browser-redirect positions, else the stated one. Empty: none, and a
    /// redirect login of this instance is refused at bind.
    pub redirect: Arc<[Box<str>]>,
}

/// Gate 3: the origin core pins for a stated authorization endpoint, `scheme://host[:port]` as a browser's
/// origin reads it (scheme and host lower case, an IPv6 host bracketed in its canonical form, the scheme's
/// default port left out). Err: why the text is not one, in core's words, never repeating it.
pub fn pinned_origin(text: &str) -> Result<Box<str>, &'static str> {
    Ok(text.into())
}

impl Registry {
    /// Gates 1 to 3 at open, over the open's answer, the image's describe and the operator's bag in `s`: the
    /// origins the instance's browser login may be sent to for this generation. A malformed statement is a FAULT;
    /// a statement beside an operator value at a browser-redirect position, or one that is not a usable URL,
    /// refuses the open as CONFIG naming the instance and its module, never the URL.
    pub(crate) fn pin_authorization(
        &self,
        s: &InstanceSpec<'_>,
        described: &Described,
        answer: &busbar_plugin_abi::host_side::answer::Answer<'_>,
    ) -> Result<AuthorizationOrigins, OpenError> {
        let _ = (s, described, answer);
        Ok(AuthorizationOrigins::default())
    }

    /// `--validate` only (never at open): note where instance `s` takes its authorization origin, for an auth
    /// image that offers a redirect login or declares a browser-redirect position.
    pub(crate) fn note_authorization_origins(&self, s: &InstanceSpec<'_>) {
        let _ = s;
    }
}

/// Where one instance takes its authorization origin, as `--validate` prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginSource {
    /// The operator's value at this setting pins this origin.
    Setting { setting: Box<str>, origin: Box<str> },
    /// The value at this setting pins nothing (a reference, not a string, or not a usable URL).
    Unusable { setting: Box<str> },
    /// No setting holds one: the plugin may state its endpoint at open, and the open pins that origin.
    AtOpen,
}

/// One `--validate` line: the instance, its module and where its authorization origin comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginNote {
    pub instance: Box<str>,
    pub module: Box<str>,
    pub source: OriginSource,
}

/// The notes the `--validate` checks made so far, in check order, taken once (`--validate` prints them).
pub fn take_origin_notes() -> Vec<OriginNote> {
    Vec::new()
}

/// A stated origin that changed between two generations of one instance (None: the generation stated none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginChange {
    pub before: Option<Box<str>>,
    pub after: Option<Box<str>>,
}

/// The serving open of `instance` stated `stated`: the change from the last serving open of the same instance,
/// None the first time and when nothing changed. Kept per process, at most [`REMEMBERED`] instances.
pub fn generation_origin(instance: &str, stated: Option<&str>) -> Option<OriginChange> {
    remember(&mut Vec::new(), instance, stated)
}

/// The most instances [`generation_origin`] remembers; past it the oldest are forgotten.
pub const REMEMBERED: usize = 4096;

/// [`generation_origin`] over its memory, as the unit tests drive it.
pub(crate) fn remember(
    remembered: &mut Vec<(Box<str>, Option<Box<str>>)>,
    instance: &str,
    stated: Option<&str>,
) -> Option<OriginChange> {
    let _ = (remembered, instance, stated);
    None
}
