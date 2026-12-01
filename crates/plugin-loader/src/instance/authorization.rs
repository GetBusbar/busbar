// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATED AUTHORIZATION ORIGIN (INTERFACE-MOVE row 26). A browser login is sent only to the origin of its
//! instance's authorization endpoint. The operator names that endpoint at one of the image's D_ENDPOINT_PATH
//! positions of purpose `browser-redirect` (row 17); when he gave none (an issuer URL alone), the plugin, which
//! found the endpoint at open in its own discovery, states it once, in its `open` answer, as the answer's last
//! record (`auth::tag::AUTHORIZATION_ENDPOINT`). Core fetches nothing for it.
//!
//! Judged once, at open, never on a request:
//! 1. at most one statement, the answer's last record; a second one, one a record follows, or one in any other
//!    answer is a plugin FAULT (the settled decoder and every other auth decoder refuse the tag);
//! 2. a statement beside an operator value at a browser-redirect position refuses the open: the origin is taken
//!    from one of the two, never both;
//! 3. a usable statement is an absolute `https` URL (`http` only on a loopback host by the GRANT reading,
//!    `busbar_contract::net::host_is_loopback`: 127/8, `::1`, IPv4-mapped, exactly `localhost`), with no user
//!    info, a host and a port other than 0, at most `AUTHORIZATION_ENDPOINT_MAX` bytes. Core pins its ORIGIN for the generation ([`AuthorizationOrigins`]), and that pin grants nothing else:
//!    no fetch reach, no private reach, never an operator-named host, never written back into the operator's file
//!    (the settle check refuses a write-back that introduces one). A statement that is not usable is IdP data:
//!    the open proceeds with no pin and one warn. The pin has no reader yet: g4's Location check (2A R9) is its one
//!    reader.
//!
//! `--validate` (which opens nothing) notes per instance where its authorization origin comes from
//! ([`take_origin_notes`]); the composition root writes one audit row per instance when the stated origin changes
//! between installed generations ([`StagedOrigins`], published at install). The refusal and warn texts never
//! repeat the stated URL (a URL with user info may carry a password).

use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::net::{self, IpAddr, Ipv6Addr};
use busbar_contract::secure::{SecureJson, SecureJsonView, SecureString};
use busbar_plugin_sdk::auth::{AUTHORIZATION_ENDPOINT_MAX, FB_LOGIN_REDIRECT};
use busbar_plugin_sdk::fail::{refused, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::codec::auth::decode_authorization_statement;
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::codec::endpoint_paths::{EndpointPath, Purpose};

use super::operator_hosts::at_browser_redirect_positions;
use super::{Described, InstanceSpec, OpenError, Registry};

/// What one auth instance's open pinned for its generation (INTERFACE-MOVE row 26).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizationOrigins {
    /// The origin the plugin stated at open (AUTHORIZATION_ENDPOINT), None when it stated none.
    pub stated: Option<Box<str>>,
    /// The origins a browser login of this instance may be sent to for the generation, in settings order: those
    /// of the operator's values at the image's browser-redirect positions, else the stated one. Empty: no pin.
    /// NO READER YET: g4's Location check (designer 2A R9, core-only) is this pin's one reader; it answers a
    /// login redirect only on this origin and refuses the browser login of an instance with no pin.
    pub redirect: Arc<[Box<str>]>,
}

/// The longest stated text, in bytes.
const STATEMENT_MAX: usize = AUTHORIZATION_ENDPOINT_MAX as usize;

/// Gate 3: the origin core pins for a stated authorization endpoint, `scheme://host[:port]` as a browser's
/// origin reads it (scheme and host lower case, an IPv6 host bracketed in its canonical form, the scheme's
/// default port left out). Err: why the text is not one, in core's words, never repeating it.
pub fn pinned_origin(text: &str) -> Result<Box<str>, &'static str> {
    if text.is_empty() || text.len() > STATEMENT_MAX {
        return Err("is empty or longer than 2048 bytes");
    }
    if text
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("holds whitespace, a control character or a backslash");
    }
    let parts = net::parse_url(text).map_err(|_| "is not an absolute URL")?;
    // Absolute: the scheme as written, then `://` and the authority (no WHATWG slash repair).
    if !text
        .get(parts.scheme.len()..)
        .is_some_and(|rest| rest.starts_with("://") && !rest[3..].starts_with('/'))
    {
        return Err("is not an absolute URL with a host");
    }
    if parts.userinfo {
        return Err("carries user info");
    }
    let host = parts.host.to_ascii_lowercase();
    let (shown, loopback) = if host.contains(':') {
        let ip: Ipv6Addr = host.parse().map_err(|_| "names no usable host")?;
        (format!("[{ip}]"), net::ip_is_loopback(IpAddr::V6(ip)))
    } else {
        match net::url_host_ipv4(&host) {
            Ok(None) => {
                let loopback = net::host_is_loopback(&host);
                (host, loopback)
            }
            Ok(Some(ip)) if ip.to_string() == host => (host, net::ip_is_loopback(IpAddr::V4(ip))),
            Ok(Some(_)) | Err(_) => {
                return Err("names its host in a spelling that is not canonical")
            }
        }
    };
    let default = match (parts.scheme.as_str(), loopback) {
        ("https", _) => 443,
        ("http", true) => 80,
        _ => return Err("is not https (http only on a loopback host)"),
    };
    let port = match parts.port {
        // 2A R3: port 0 names no listening endpoint a browser can reach.
        Some(0) => return Err("names port 0"),
        Some(port) if port != default => format!(":{port}"),
        _ => String::new(),
    };
    Ok(format!("{}://{shown}{port}", parts.scheme).into())
}

/// Every operator value at a browser-redirect position of `paths` in the bag `config` (a JSON null is no value),
/// as (concrete pointer, the plain string when the value is one, in custody), in document order. Err: the image
/// declares a browser-redirect position and the bag is not JSON (2A R4: gate 2 cannot be judged, the open is
/// refused).
pub(crate) fn held_values(
    config: &[u8],
    paths: &[EndpointPath],
) -> Result<Vec<(String, Option<SecureString>)>, ()> {
    if !paths.iter().any(|p| p.purpose == Purpose::BrowserRedirect) {
        return Ok(Vec::new());
    }
    let Ok(doc) = SecureJson::parse(config) else {
        return Err(());
    };
    Ok(at_browser_redirect_positions(doc.view(), paths)
        .into_iter()
        .filter(|(_, node)| !node.is_null())
        .map(|(at, node)| {
            let text = node.as_text().map(|text| SecureString::from(text.expose()));
            (at, text)
        })
        .collect())
}

/// 2A R4: the refusal of an open whose bag is not JSON while its image declares a browser-redirect position.
fn not_json(name: &str, module: &str) -> OpenError {
    OpenError::Config {
        code: refused::R_CONFIG,
        text: format!(
            "{name} (module {module}): the instance's settings are not a JSON document, so its browser-redirect \
             settings cannot be read; fix the settings"
        ),
        error: None,
    }
}

/// 2A R1, the settle check at browser-redirect positions: a settled bag written back is the operator's bag on
/// the next boot, where a value at a browser-redirect position pins a login origin. So the settled bag may hold
/// there only what the operator's own bag holds at one (moved, never new): a string whose ORIGIN the origin of
/// one of the operator's strings there is (or, pinning none, the same string), a reference object equal to one
/// he wrote there. The first offending pointer; None when every value is his. `operator` None (not JSON) holds
/// nothing.
pub(crate) fn settled_unwritten_origin(
    operator: Option<&SecureJson>,
    settled: &SecureJson,
    paths: &[EndpointPath],
) -> Option<String> {
    if !paths.iter().any(|p| p.purpose == Purpose::BrowserRedirect) {
        return None;
    }
    let written: Vec<SecureJsonView<'_>> = operator
        .map(|doc| at_browser_redirect_positions(doc.view(), paths))
        .unwrap_or_default()
        .into_iter()
        .map(|(_, node)| node)
        .filter(|node| !node.is_null())
        .collect();
    let written_origins: Vec<Box<str>> = written
        .iter()
        .filter_map(|node| {
            node.as_text()
                .and_then(|text| pinned_origin(text.expose()).ok())
        })
        .collect();
    // R11: every value the bag holds. A settled bag holds one per position: one that repeats a member name was
    // refused when it was read (`SecureJson::parse_settled`).
    at_browser_redirect_positions(settled.view(), paths)
        .into_iter()
        .find(|(_, node)| {
            if node.is_null() {
                return false;
            }
            let moved = match node.as_text().map(|text| pinned_origin(text.expose())) {
                Some(Ok(origin)) => written_origins.contains(&origin),
                // A string that pins nothing, or a reference object: only the same value he wrote there.
                _ => written.iter().any(|held| held.same(*node)),
            };
            !moved
        })
        .map(|(at, _)| at)
}

/// The origins the operator's values pin, deduplicated in order: each plain string that pins one.
fn declared_origins(held: &[(String, Option<SecureString>)]) -> Vec<Box<str>> {
    let mut origins: Vec<Box<str>> = Vec::new();
    for origin in held
        .iter()
        .filter_map(|(_, text)| text.as_deref().and_then(|t| pinned_origin(t).ok()))
    {
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    origins
}

/// Gate 2's refusal: a statement beside an operator value at a browser-redirect position (one form).
fn stated_beside(name: &str, module: &str, setting: &str) -> OpenError {
    OpenError::Config {
        code: refused::R_CONFIG,
        text: format!(
            "{name} (module {module}): the plugin stated its authorization endpoint at open, and the setting at \
             {setting} names one; a browser login takes its origin from one of the two, never both: remove the \
             setting to use the endpoint the plugin found, or keep it and use a plugin version that does not state \
             one beside it"
        ),
        error: None,
    }
}

/// Gate 3: the warn for a stated text that is not a usable authorization URL (designer 2A R8): the open
/// proceeds with no pin. Never repeats the URL.
fn unusable(name: &str, module: &str, why: &str) -> String {
    format!(
            "{name} (module {module}): the authorization endpoint the plugin stated at open {why}; a browser login \
             is sent only to an absolute https URL (http only on a loopback host) with no user info, at most \
             {STATEMENT_MAX} bytes. The instance opens and verifies; no browser-login origin is pinned for it. Set the \
             endpoint in the instance's settings, or fix the provider's metadata"
    )
}

impl Registry {
    /// The admitted image `module:` resolves to: its identity (the module word core shows) and its describe.
    fn image_of<'a>(&'a self, module: &'a str) -> (&'a str, Option<&'a Described>) {
        let identity = self
            .resolve_module(module)
            .map_or(module, |(identity, _, _)| identity);
        let described = self
            .images
            .entries
            .iter()
            .find(|e| &*e.identity == identity)
            .map(|e| &e.described);
        (identity, described)
    }

    /// Gates 1 to 3 at open, over the open's answer, the image's describe and the operator's bag in `s`: the
    /// origins the instance's browser login may be sent to for this generation. A malformed statement is a FAULT;
    /// a statement beside an operator value at a browser-redirect position (or a non-JSON bag under one) refuses
    /// the open as CONFIG naming the instance and its module. A statement that is not a usable URL is IdP data
    /// (2A R8): the open proceeds with no pin and one warn, never the URL. Nothing reads the pin yet (R9).
    pub(crate) fn pin_authorization(
        &self,
        s: &InstanceSpec<'_>,
        described: &Described,
        answer: &Answer<'_>,
    ) -> Result<AuthorizationOrigins, OpenError> {
        let stated = decode_authorization_statement(answer)
            .map_err(|e| OpenError::Call(CallError::Fault(FaultReason::BadRecords(e))))?;
        let (module, _) = self.image_of(s.identity);
        let held = held_values(s.config_json, described.endpoint_paths())
            .map_err(|()| not_json(s.name, module))?;
        let Some(text) = stated else {
            return Ok(AuthorizationOrigins {
                stated: None,
                redirect: Arc::from(declared_origins(&held)),
            });
        };
        if let Some((setting, _)) = held.first() {
            return Err(stated_beside(s.name, module, setting));
        }
        let origin = match pinned_origin(text) {
            Ok(origin) => origin,
            Err(why) => {
                tracing::warn!("{}", unusable(s.name, module, why));
                return Ok(AuthorizationOrigins::default());
            }
        };
        Ok(AuthorizationOrigins {
            redirect: Arc::from(vec![origin.clone()]),
            stated: Some(origin),
        })
    }

    /// `--validate` only (never at open): note where instance `s` takes its authorization origin, for an auth
    /// image that offers a redirect login or declares a browser-redirect position.
    pub(crate) fn note_authorization_origins(&self, s: &InstanceSpec<'_>) {
        let (module, Some(described)) = self.image_of(s.identity) else {
            return;
        };
        let paths = described.endpoint_paths();
        let browser = paths.iter().any(|p| p.purpose == Purpose::BrowserRedirect);
        if described.kind != KindCode::Auth
            || ((described.facts & FB_LOGIN_REDIRECT) == 0 && !browser)
        {
            return;
        }
        // A bag that is not JSON: the open refuses it (R4); --validate notes nothing for it.
        let held = held_values(s.config_json, paths).unwrap_or_default();
        let note = |source| {
            keep(OriginNote {
                instance: s.name.into(),
                module: module.into(),
                source,
            });
        };
        if held.is_empty() {
            note(OriginSource::AtOpen);
        }
        for (setting, text) in held {
            note(match text.as_deref().map(pinned_origin) {
                Some(Ok(origin)) => OriginSource::Setting {
                    setting: setting.into(),
                    origin,
                },
                _ => OriginSource::Unusable {
                    setting: setting.into(),
                },
            });
        }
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

/// The most notes kept until `--validate` takes them.
const NOTES_KEPT: usize = 1024;

static NOTES: Mutex<Vec<OriginNote>> = Mutex::new(Vec::new());

fn keep(n: OriginNote) {
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    if notes.len() < NOTES_KEPT && !notes.contains(&n) {
        notes.push(n);
    }
}

/// The notes the `--validate` checks made so far, in check order, taken once (`--validate` prints them).
pub fn take_origin_notes() -> Vec<OriginNote> {
    core::mem::take(&mut *NOTES.lock().unwrap_or_else(PoisonError::into_inner))
}

/// A stated origin that changed between two generations of one instance (None: the generation stated none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginChange {
    pub before: Option<Box<str>>,
    pub after: Option<Box<str>>,
}

/// One remembered origin: the instance name and the origin it last served (`None`: none).
type Remembered = (Box<str>, Option<Box<str>>);
/// One staged origin change: the instance name, the new origin and the one it replaces.
type Staged = (Box<str>, Box<str>, Option<Box<str>>);

static GENERATIONS: Mutex<Vec<Remembered>> = Mutex::new(Vec::new());

/// The most instances [`StagedOrigins`] remembers; past it the oldest are forgotten.
pub const REMEMBERED: usize = 4096;

/// One installed generation's `stated` for `instance` against `remembered`: the change from the last installed
/// generation of the same instance, None the first time and when nothing changed.
pub(crate) fn remember(
    remembered: &mut Vec<(Box<str>, Option<Box<str>>)>,
    instance: &str,
    stated: Option<&str>,
) -> Option<OriginChange> {
    if let Some((_, held)) = remembered.iter_mut().find(|(i, _)| &**i == instance) {
        if held.as_deref() == stated {
            return None;
        }
        let after: Option<Box<str>> = stated.map(Box::from);
        let before = core::mem::replace(held, after.clone());
        return Some(OriginChange { before, after });
    }
    if remembered.len() == REMEMBERED {
        remembered.remove(0);
    }
    remembered.push((instance.into(), stated.map(Box::from)));
    None
}

/// The memory [`StagedOrigins`] publishes into: per instance, the origin its last installed generation stated.
pub(crate) type OriginMemory = Mutex<Vec<(Box<str>, Option<Box<str>>)>>;

/// One generation's stated origins, staged at open and published only when that generation is installed (it
/// serves): a candidate refused at any later step publishes nothing, so it neither writes the change row nor
/// moves the memory the next generation is compared with.
pub struct StagedOrigins {
    memory: &'static OriginMemory,
    staged: Mutex<Vec<Staged>>,
}

impl Default for StagedOrigins {
    fn default() -> Self {
        Self::over(&GENERATIONS)
    }
}

impl StagedOrigins {
    /// Staging over `memory` (the process memory in production; a test's own).
    pub(crate) fn over(memory: &'static OriginMemory) -> Self {
        StagedOrigins {
            memory,
            staged: Mutex::new(Vec::new()),
        }
    }

    /// At open: instance `instance` of module `module` stated `stated` (None: it stated none).
    pub fn stage(&self, instance: &str, module: &str, stated: Option<&str>) {
        self.staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((instance.into(), module.into(), stated.map(Box::from)));
    }

    /// At install, once: every staged instance whose stated origin differs from its last installed generation's
    /// is handed to `sink` (instance, module, change) and remembered. A second call publishes nothing.
    pub fn publish(&self, sink: &mut dyn FnMut(&str, &str, &OriginChange)) {
        let staged =
            core::mem::take(&mut *self.staged.lock().unwrap_or_else(PoisonError::into_inner));
        let mut memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        for (instance, module, stated) in staged {
            if let Some(change) = remember(&mut memory, &instance, stated.as_deref()) {
                sink(&instance, &module, &change);
            }
        }
    }
}
