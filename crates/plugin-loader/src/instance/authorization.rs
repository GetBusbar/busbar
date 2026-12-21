// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authorization redirect origin pinning for auth plugin instances.
//!
//! Origins come exclusively from either operator-configured `browser-redirect` settings or a
//! single `AUTHORIZATION_ENDPOINT` record stated by the plugin at `open` (never both). Stated
//! URLs must be absolute `https` (or loopback `http`) with no userinfo; warnings and refusals
//! never echo the raw URL.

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

/// Authorization redirect origins pinned at open for an auth instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizationOrigins {
    pub stated: Option<Box<str>>,
    pub redirect: Arc<[Box<str>]>,
}

const STATEMENT_MAX: usize = AUTHORIZATION_ENDPOINT_MAX as usize;

/// Parse and normalize an authorization endpoint URL into `scheme://host[:port]`.
/// Rejects non-https (except loopback http), userinfo, port 0, and non-canonical hosts without echoing the input.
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
    // Require explicit `://` with a non-slash authority (reject WHATWG slash repair).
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
        Some(0) => return Err("names port 0"),
        Some(port) if port != default => format!(":{port}"),
        _ => String::new(),
    };
    Ok(format!("{}://{shown}{port}", parts.scheme).into())
}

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

/// Reject any settled `browser-redirect` origin or value not already present in the operator's bag.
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
    at_browser_redirect_positions(settled.view(), paths)
        .into_iter()
        .find(|(_, node)| {
            if node.is_null() {
                return false;
            }
            let moved = match node.as_text().map(|text| pinned_origin(text.expose())) {
                Some(Ok(origin)) => written_origins.contains(&origin),
                _ => written.iter().any(|held| held.same(*node)),
            };
            !moved
        })
        .map(|(at, _)| at)
}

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

fn unusable(name: &str, module: &str, why: &str) -> String {
    format!(
            "{name} (module {module}): the authorization endpoint the plugin stated at open {why}; a browser login \
             is sent only to an absolute https URL (http only on a loopback host) with no user info, at most \
             {STATEMENT_MAX} bytes. The instance opens and verifies; no browser-login origin is pinned for it. Set the \
             endpoint in the instance's settings, or fix the provider's metadata"
    )
}

impl Registry {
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

    /// Pin browser-redirect origins from either operator settings or the plugin's `open` statement
    /// (refusing if both are present; warning with no pin if the stated URL is unusable).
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

/// Source of an auth instance's redirect origin for `--validate` reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginSource {
    Setting { setting: Box<str>, origin: Box<str> },
    Unusable { setting: Box<str> },
    AtOpen,
}

/// Per-instance authorization origin summary emitted by `--validate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginNote {
    pub instance: Box<str>,
    pub module: Box<str>,
    pub source: OriginSource,
}

const NOTES_KEPT: usize = 1024;

static NOTES: Mutex<Vec<OriginNote>> = Mutex::new(Vec::new());

fn keep(n: OriginNote) {
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    if notes.len() < NOTES_KEPT && !notes.contains(&n) {
        notes.push(n);
    }
}

/// Drain authorization origin notes accumulated during `--validate`.
pub fn take_origin_notes() -> Vec<OriginNote> {
    core::mem::take(&mut *NOTES.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Stated origin delta between two installed generations of an auth instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginChange {
    pub before: Option<Box<str>>,
    pub after: Option<Box<str>>,
}

type Remembered = (Box<str>, Option<Box<str>>);
type Staged = (Box<str>, Box<str>, Option<Box<str>>);

static GENERATIONS: Mutex<Vec<Remembered>> = Mutex::new(Vec::new());

/// Maximum instances tracked in [`StagedOrigins`] generation memory.
pub const REMEMBERED: usize = 4096;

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

pub(crate) type OriginMemory = Mutex<Vec<(Box<str>, Option<Box<str>>)>>;

/// Buffers stated origins during candidate open and commits diffs only on generation install.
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
    pub(crate) fn over(memory: &'static OriginMemory) -> Self {
        StagedOrigins {
            memory,
            staged: Mutex::new(Vec::new()),
        }
    }

    pub fn stage(&self, instance: &str, module: &str, stated: Option<&str>) {
        self.staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((instance.into(), module.into(), stated.map(Box::from)));
    }

    /// Commit staged origins and invoke `sink` for each instance whose stated origin changed.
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
