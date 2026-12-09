// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `private-reach` (owner ruling, 1.6.0 destination guard): 1.5.5 dialled a private or loopback address with
//! no setting; 1.6.0 refuses one on every outbound path unless the operator allowlisted it, a provider by
//! `providers.<p>.allow_private` ([`crate::outbound_1_6::carry_private_reach`]) and a plugin instance by the
//! origins its `private_reach` names (here). A host is private when it is an address literal or `localhost`
//! that is, or a name the boot's name service ([`Resolver`]) answers with such an address; never when it is,
//! or any answer is, cloud metadata or link-local, which stay refused whatever is written.
//!
//! For each instance block 1.6.0 reads `private_reach` in (`store`, `secrets.<n>`, `identity-providers.<n>`,
//! `hooks.<n>`, `export.<n>`) whose `module:` an installed module with declared `fetch` positions answers to
//! ([`FetchPaths`]), each plain string at those positions is read as a URL: `https` gives the origin
//! `https://host:port`, `http` gives `http://host:port` on loopback only (plaintext private reach is to
//! loopback only: any other host is reported), and any other scheme gives `tcp://host:port` per listed host
//! (an OPEN at that authority, any TLS mode; the port stated). Each origin a private host needs is appended
//! to the block's `private_reach` list, in `ReachOrigin`'s canonical form, one report line and one audit row
//! ([`carried_instance_audit`]) each. A `${VAR}` value is not read. No line prints a userinfo or a path.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::net;
use busbar_contract::yaml::{MappingExt as _, Pairs, Value, ValueExt as _};

use crate::migrate_1_6::escape_control;
use crate::operator_url_ports::{
    instance_of, non_web_scheme, pointer_tokens, states_port, FetchPaths,
};

/// The boot's name service, asked once per name: the plan and the re-run at the write share the answers
/// (the facts are cloned with the memo), so both decide alike. A failed look-up is no answer.
#[derive(Clone)]
pub struct Resolver {
    lookup: fn(&str) -> Vec<IpAddr>,
    memo: Arc<Mutex<BTreeMap<String, Vec<IpAddr>>>>,
}

/// How long the upgrade waits for one name's answers.
const LOOKUP_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

impl Resolver {
    /// A resolver answering through `lookup`.
    #[must_use]
    pub fn new(lookup: fn(&str) -> Vec<IpAddr>) -> Self {
        Self {
            lookup,
            memo: Arc::default(),
        }
    }

    /// This host's own name service, each lookup bounded by [`LOOKUP_WITHIN`]: a name that does not answer in
    /// time has no answers (the upgrade writes nothing for it), so a slow resolver never holds the first boot.
    #[must_use]
    pub fn system() -> Self {
        Self::new(|name| {
            let (tx, rx) = std::sync::mpsc::channel();
            let name = name.to_owned();
            std::thread::spawn(move || {
                use std::net::ToSocketAddrs as _;
                let found = (name.as_str(), 0)
                    .to_socket_addrs()
                    .map(|found| found.map(|at| at.ip()).collect::<Vec<_>>())
                    .unwrap_or_default();
                let _ = tx.send(found);
            });
            rx.recv_timeout(LOOKUP_WITHIN).unwrap_or_default()
        })
    }

    /// How `host` (normalized; a v6 literal bare or bracketed) is a private host 1.6.0 reaches only under
    /// consent; `None` for a public host, cloud metadata and link-local.
    pub(crate) fn private(&self, host: &str) -> Option<Private> {
        let host = host
            .strip_prefix('[')
            .and_then(|v6| v6.strip_suffix(']'))
            .unwrap_or(host);
        let refused = |ip: &IpAddr| {
            net::ip_is_cloud_metadata(ip)
                || match ip {
                    IpAddr::V4(v4) => v4.is_link_local(),
                    IpAddr::V6(v6) => net::is_link_local_v6(v6),
                }
        };
        let private =
            |ip: &IpAddr| net::host_is_private_or_loopback(&ip.to_string()) && !refused(ip);
        if net::host_is_cloud_metadata(host) {
            return None;
        }
        if let Some(ip) = net::host_ip(host) {
            return private(&ip).then_some(Private::Literal);
        }
        if net::dns_name_is_internal(host) {
            return Some(Private::Literal);
        }
        if net::is_alternate_ipv4_encoding(host) {
            return None;
        }
        let answers = {
            let mut memo = self.memo.lock().unwrap_or_else(PoisonError::into_inner);
            memo.entry(host.to_ascii_lowercase())
                .or_insert_with(|| (self.lookup)(host))
                .clone()
        };
        (answers.iter().any(private) && !answers.iter().any(refused)).then_some(Private::Resolves)
    }
}

/// How a host is private ([`Resolver::private`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Private {
    /// A private or loopback address literal, or `localhost`.
    Literal,
    /// A name the name service answers with a private or loopback address.
    Resolves,
}

impl Private {
    /// The words a report line gives it.
    pub(crate) fn reads(self) -> &'static str {
        match self {
            Self::Literal => "a private or loopback address",
            Self::Resolves => "a name that resolves to a private or loopback address",
        }
    }
}

/// The report line of a written `private_reach` entry reads `<instance path>` then this.
const INSTANCE_REACH_MARK: &str = ".private_reach was written by the migration";

/// The 1.6 `private_reach` origin scheme of a non-web dial (`tcp://host:port`, `ReachOrigin`'s raw form):
/// an origin scheme the upgrade writes, never a transport carrier word.
const RAW_REACH_SCHEME: &str = "tcp://";

/// The scheme word of [`RAW_REACH_SCHEME`], as an origin's scheme is compared once split at `://`.
fn raw_reach_scheme() -> &'static str {
    RAW_REACH_SCHEME.trim_end_matches("://")
}

/// The sections whose `<name>` blocks carry `private_reach` beside `module` (the kernel's instance blocks;
/// `store` is the one store's own block).
const SECTIONS: [&str; 4] = ["secrets", "identity-providers", "hooks", "export"];

/// Write the `private_reach` entries 1.5.5's private dials need into every instance block of `root` (the
/// template tree, its ports already stated), one report line per entry. `declared` empty: nothing is read.
pub(crate) fn carry_instance_reach(
    root: &mut Pairs,
    declared: &[FetchPaths],
    resolver: &Resolver,
    report: &mut Vec<String>,
) {
    if declared.is_empty() {
        return;
    }
    for (key, value) in root.iter_mut() {
        let (Some(section), Value::Map(block)) = (key.as_str(), value) else {
            continue;
        };
        if section == "store" {
            place(block, section, declared, resolver, report);
        } else if SECTIONS.contains(&section) {
            for (name, block) in block.iter_mut() {
                if let (Some(name), Value::Map(block)) = (name.as_str(), block) {
                    let path = format!("{section}.{name}");
                    place(block, &path, declared, resolver, report);
                }
            }
        }
    }
}

/// One instance block at `path`: the origins its declared `fetch` values need, appended to its list.
fn place(
    block: &mut Pairs,
    path: &str,
    declared: &[FetchPaths],
    resolver: &Resolver,
    report: &mut Vec<String>,
) {
    let Some(module) = instance_of(block, declared) else {
        return;
    };
    let path = escape_control(path);
    let mut wanted: Vec<(String, String)> = Vec::new();
    if let Some(settings) = block.get_key("settings") {
        let mut found = Vec::new();
        for tokens in module.pointers.iter().filter_map(|p| pointer_tokens(p)) {
            strings_at(settings, &tokens, "settings", &mut found);
        }
        for (setting, text) in found {
            let setting = format!("{path}.{}", escape_control(&setting));
            origins(text, &setting, &path, resolver, &mut wanted, report);
        }
    }
    if wanted.is_empty() {
        return;
    }
    let slot = block.entry_or_insert_with("private_reach", || Value::Null);
    if slot.is_null() {
        *slot = Value::Array(Vec::new());
    }
    let Value::Array(items) = slot else {
        let listed: Vec<&str> = wanted.iter().map(|(origin, _)| origin.as_str()).collect();
        report.push(format!(
            "`{path}.private_reach` is not a list, so the upgrade added nothing to it: 1.5.5 dialled {} with \
             no setting, and 1.6.0 reaches them only when `{path}.private_reach` lists them",
            listed.join(", ")
        ));
        return;
    };
    for (origin, line) in wanted {
        if items
            .iter()
            .any(|item| item.as_str().and_then(canonical).as_deref() == Some(origin.as_str()))
        {
            continue;
        }
        items.push(Value::from(origin.as_str()));
        report.push(line);
    }
}

/// Every string `tokens` reaches under `value` (`*` = every member or element), with its dotted position `at`.
fn strings_at<'v>(value: &'v Value, tokens: &[String], at: &str, out: &mut Vec<(String, &'v str)>) {
    let Some((token, rest)) = tokens.split_first() else {
        if let Value::Text(text) = value {
            out.push((at.to_owned(), text.as_str()));
        }
        return;
    };
    let hit = |name: &str| token == "*" || name == token;
    match value {
        Value::Map(pairs) => {
            for (name, child) in pairs
                .iter()
                .filter_map(|(key, child)| Some((key.as_str()?, child)))
            {
                if hit(name) {
                    strings_at(child, rest, &format!("{at}.{name}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                if hit(&index.to_string()) {
                    strings_at(child, rest, &format!("{at}.{index}"), out);
                }
            }
        }
        _ => {}
    }
}

/// The written entry `entry` in `ReachOrigin`'s canonical form (`https`/`http` with their default port,
/// `tcp` with its own), as `ReachOrigin::parse` reads it; `None` for any other.
fn canonical(entry: &str) -> Option<String> {
    let (scheme, authority) = entry.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let port = match scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        raw if raw == raw_reach_scheme() => None,
        _ => return None,
    };
    Some(format!(
        "{scheme}://{}",
        net::canonical_network_authority(authority, port)?
    ))
}

/// The host of a canonical `host:port` (a v6 literal bare).
fn bare(authority: &str) -> &str {
    match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    }
}

/// The origins the URL `text` at `setting` needs, with their report lines, into `wanted`; a private host
/// that cannot be carried is reported.
fn origins(
    text: &str,
    setting: &str,
    path: &str,
    resolver: &Resolver,
    wanted: &mut Vec<(String, String)>,
    report: &mut Vec<String>,
) {
    let text = text.trim();
    if text.contains("${") {
        return;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return;
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let hosts = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hosts)| hosts);
    let scheme = scheme.to_ascii_lowercase();
    let entries: Vec<(&str, &str)> = match scheme.as_str() {
        "https" | "wss" => vec![("https", hosts)],
        "http" | "ws" => vec![("http", hosts)],
        _ if non_web_scheme(text).is_some() => hosts
            .split(',')
            .map(|host| (raw_reach_scheme(), host))
            .collect(),
        _ => return,
    };
    for (kind, host) in entries {
        let default = match kind {
            "https" => 443,
            "http" => 80,
            _ => 1,
        };
        let Some(authority) = net::canonical_network_authority(host, Some(default)) else {
            continue;
        };
        let Some(how) = resolver.private(bare(&authority)) else {
            continue;
        };
        let reads = how.reads();
        if kind == raw_reach_scheme() && states_port(host) == Some(false) {
            report.push(format!(
                "{setting}: a {scheme} URL to {host}, {reads}, with no port, so the upgrade cannot name its \
                 origin in `{path}.private_reach` and 1.6.0 refuses the dial: write its port after its host, \
                 then add `tcp://<host>:<port>` to `{path}.private_reach`",
                scheme = escape_control(&scheme),
                host = bare(&authority),
            ));
            continue;
        }
        if kind == "http" && !net::host_is_loopback(bare(&authority)) {
            report.push(format!(
                "{setting}: an http URL to {authority}, {reads}, which 1.5.5 dialled in plaintext with no \
                 setting. 1.6.0 reaches a private address over http only on loopback, so the upgrade cannot \
                 carry it in `{path}.private_reach` and the dial is refused: serve it over https:// and add \
                 its https origin to `{path}.private_reach`"
            ));
            continue;
        }
        let origin = format!("{kind}://{authority}");
        let line = format!(
            "{path}{INSTANCE_REACH_MARK} to keep 1.5.5's reach: {setting} dials {authority}, {reads}, which \
             1.5.5 dialled with no setting and 1.6.0 reaches only at an origin the instance's private_reach \
             names, so the upgrade added `{origin}`. Cloud metadata and link-local addresses stay refused \
             whatever is written: remove it when the instance no longer needs a private address"
        );
        wanted.push((origin, line));
    }
}

/// The audit row a completed write owes for one report line of [`carry_instance_reach`]: the action
/// [`crate::outbound_1_6::PRIVATE_REACH_ACTION`] and the resource `instance:<path>:private_reach=<origin>`;
/// `None` for any other line.
#[must_use]
pub fn carried_instance_audit(line: &str) -> Option<(&'static str, String)> {
    let (path, rest) = line.split_once(INSTANCE_REACH_MARK)?;
    let origin = rest.split_once("the upgrade added `")?.1.split_once('`')?.0;
    Some((
        crate::outbound_1_6::PRIVATE_REACH_ACTION,
        format!("instance:{path}:private_reach={origin}"),
    ))
}
