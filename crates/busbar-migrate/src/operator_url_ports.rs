// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `operator-url-port` (BND-OPERATOR-HOSTS (b), designer 2A-sec 20:27): 1.6.0 judges a plugin instance's
//! private-reach endpoint by the value the operator wrote at one of its module's declared `fetch` endpoint
//! positions (`D_ENDPOINT_PATH`), and that value must state its port. A URL states its scheme's default port
//! only for http, https, ws and wss; any other URL with no port is refused (BUSBAR-3164, "state the port").
//! A 1.5.5 module dialled such a URL (`redis://cache.internal/0`, `ldaps://[fd00::9]/`) at its scheme's
//! default port, so a 1.5.5 configuration must keep booting: the upgrade writes that port into it, right
//! after the host, and keeps every other byte as written (the userinfo, an IPv6 literal's brackets, the
//! path, the query).
//!
//! Only a plain string at a position an installed module declares ([`FetchPaths`], from the admitted
//! images) is rewritten, inside an instance block (`{module: <word>, settings: {...}}`, the pointer read
//! from its `settings`), and only for a scheme [`DEFAULT_PORTS`] names. A value written with `${VAR}` is
//! not decided (nothing here reads an interpolated value): one report line names its position. A URL
//! whose authority lists more than one host (`postgres://a,b:5433/db`, a mongodb seed list) gets the
//! port after each listed host that states none (`postgres://a:5432,b:5433/db`), as 1.6.0 reads each
//! listed host as one host; a list with an entry the upgrade cannot read is left byte-identical, never
//! one host of it rewritten. Either way one report line names its position (none when every listed
//! host states its port). The URL is never printed: a report line names the position, the scheme and
//! the port only.

use busbar_contract::yaml::{Pairs, Value, ValueExt as _};

use crate::migrate_1_6::escape_control;

/// One installed module's declared `fetch` endpoint positions (`D_ENDPOINT_PATH` of purpose `fetch`),
/// as the boot hands them in from the admitted images: every `module:` word the image answers to (its
/// identity and its `former_names`) and each RFC 6901 pointer into an instance's `settings` (`*` = every
/// array element or object member). Core names no module here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchPaths {
    /// The `module:` words the image answers to.
    pub words: Vec<String>,
    /// The declared `fetch` pointers, as the image wrote them.
    pub pointers: Vec<String>,
}

/// One URL scheme a plugin's distribution entry states the default port of, as migration data
/// (`[package.metadata.busbar.scheme-ports]`, as the boot hands it in): the port a 1.5.5 module dialled
/// when a URL of that scheme stated none. Core names no scheme here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemePort {
    /// The scheme, as the entry states it (matched in any case).
    pub scheme: String,
    /// Its default port.
    pub port: u16,
}

/// The default port of each non-web URL scheme a 1.5.5 module dialled with no port written (the port
/// its driver took when the URL stated none). busbar-migrate reads 1.5.5 configuration, so it may spell
/// these (boundary G08, S2-exempt); core's private-reach check states a default only for http, https,
/// ws and wss and refuses the rest.
const DEFAULT_PORTS: &[(&str, u16)] = &[
    ("postgres", 5432),
    ("postgresql", 5432),
    ("mysql", 3306),
    ("mariadb", 3306),
    ("redis", 6379),
    ("rediss", 6379),
    ("valkey", 6379),
    ("valkeys", 6379),
    ("mongodb", 27017),
    ("amqp", 5672),
    ("amqps", 5671),
    ("nats", 4222),
    ("ldap", 389),
    ("ldaps", 636),
];

/// The deepest mapping or sequence nesting the walk enters looking for instance blocks.
const NESTING_MAX: usize = 32;

/// The longest value the private-reach check reads as an address (the loader's own bound).
const VALUE_MAX: usize = 2048;

/// Write the scheme's default port into every portless non-web URL at a declared `fetch` position of
/// `root` (the template tree), one report line per rewrite. `declared` empty: nothing is read.
pub(crate) fn state_ports(
    root: &mut Pairs,
    declared: &[FetchPaths],
    ports: &[SchemePort],
    report: &mut Vec<String>,
) {
    let _ = ports;
    if declared.is_empty() {
        return;
    }
    let mut at = Vec::new();
    walk_pairs(root, declared, &mut at, report, 0);
}

/// The declared positions of the instance block `pairs` is, when its `module:` word is one an
/// installed module with `fetch` positions answers to.
fn instance_of<'d>(pairs: &Pairs, declared: &'d [FetchPaths]) -> Option<&'d FetchPaths> {
    let word = pairs
        .iter()
        .find(|(key, _)| key.as_str() == Some("module"))
        .and_then(|(_, value)| value.as_str())?;
    declared
        .iter()
        .find(|module| module.words.iter().any(|known| known == word))
}

fn walk_pairs(
    pairs: &mut Pairs,
    declared: &[FetchPaths],
    at: &mut Vec<String>,
    report: &mut Vec<String>,
    depth: usize,
) {
    if depth > NESTING_MAX {
        return;
    }
    if let Some(module) = instance_of(pairs, declared) {
        let settings = pairs
            .iter_mut()
            .find(|(key, _)| key.as_str() == Some("settings"))
            .map(|(_, value)| value);
        if let Some(settings) = settings {
            at.push("settings".to_owned());
            for pointer in &module.pointers {
                if let Some(tokens) = pointer_tokens(pointer) {
                    at_pointer(settings, &tokens, at, report);
                }
            }
            at.pop();
        }
        return;
    }
    for (key, value) in pairs.iter_mut() {
        at.push(key.as_str().map_or_else(|| "?".to_owned(), str::to_owned));
        walk_value(value, declared, at, report, depth + 1);
        at.pop();
    }
}

fn walk_value(
    value: &mut Value,
    declared: &[FetchPaths],
    at: &mut Vec<String>,
    report: &mut Vec<String>,
    depth: usize,
) {
    match value {
        Value::Map(pairs) => walk_pairs(pairs, declared, at, report, depth),
        Value::Array(items) if depth <= NESTING_MAX => {
            for (index, item) in items.iter_mut().enumerate() {
                at.push(index.to_string());
                walk_value(item, declared, at, report, depth + 1);
                at.pop();
            }
        }
        _ => {}
    }
}

/// The decoded tokens of the RFC 6901 pointer `text` (`~0`, `~1`); `None` for `""` or a malformed one.
fn pointer_tokens(text: &str) -> Option<Vec<String>> {
    let rest = text.strip_prefix('/')?;
    rest.split('/')
        .map(|token| {
            let mut decoded = String::with_capacity(token.len());
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    decoded.push(c);
                    continue;
                }
                match chars.next()? {
                    '0' => decoded.push('~'),
                    '1' => decoded.push('/'),
                    _ => return None,
                }
            }
            Some(decoded)
        })
        .collect()
}

/// Every string `tokens` reaches under `value` (`*` = every member or element), rewritten.
fn at_pointer(
    value: &mut Value,
    tokens: &[String],
    at: &mut Vec<String>,
    report: &mut Vec<String>,
) {
    let Some((token, rest)) = tokens.split_first() else {
        if let Value::Text(text) = value {
            rewrite(text, at, report);
        }
        return;
    };
    match value {
        Value::Map(pairs) => {
            for (key, child) in pairs.iter_mut() {
                let Some(name) = key.as_str() else { continue };
                if token == "*" || name == token {
                    at.push(name.to_owned());
                    at_pointer(child, rest, at, report);
                    at.pop();
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                if token == "*" || token.parse::<usize>().ok() == Some(index) {
                    at.push(index.to_string());
                    at_pointer(item, rest, at, report);
                    at.pop();
                }
            }
        }
        _ => {}
    }
}

/// The table's default port of `scheme` (any case).
fn default_port(scheme: &str) -> Option<(&'static str, u16)> {
    DEFAULT_PORTS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
        .copied()
}

/// Where in `text` the port of a portless URL of a [`DEFAULT_PORTS`] scheme goes (the end of its
/// authority), with the scheme's name and port: read as the private-reach check reads a `fetch` value
/// (trimmed; the authority ends at `/`, `\`, `?` or `#`; the host after the last `@`). `None` when the
/// URL states a port, its scheme is not in the table, or its host is not one the check reads.
fn portless(text: &str) -> Option<(usize, &'static str, u16)> {
    let lead = text.len() - text.trim_start().len();
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > VALUE_MAX {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let (name, port) = default_port(scheme)?;
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let reads = match host.strip_prefix('[') {
        // `[v6]` with nothing after its bracket: no port.
        Some(inner) => inner.strip_suffix(']').is_some_and(|literal| {
            !literal.is_empty()
                && literal
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        }),
        None => {
            !host.is_empty()
                && !host.contains(':')
                && !host
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        }
    };
    reads.then_some((
        lead + scheme.len() + "://".len() + authority.len(),
        name,
        port,
    ))
}

/// A URL of a [`DEFAULT_PORTS`] scheme whose authority lists more than one host (a comma after the last
/// `@`, as `postgres://a,b:5433/db` or a mongodb seed list): its scheme's name and port, and where in
/// `text` that port goes, after each listed host that states none. `Some((name, port, None))` when an
/// entry of the list is not one the upgrade reads (then nothing of it is rewritten: designer 2A-sec
/// 21:46, h1). PT1 MULTIHOST (doctor DECIDED-UNATTENDED on 2A-sec h3 21:53): 1.6 reads each listed host
/// as one host, so each gets its port as one host does.
fn host_list(text: &str) -> Option<(&'static str, u16, Option<Vec<usize>>)> {
    let lead = text.len() - text.trim_start().len();
    let trimmed = text.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let (name, port) = default_port(scheme)?;
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let hosts = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if !hosts.contains(',') {
        return None;
    }
    if trimmed.len() > VALUE_MAX {
        return Some((name, port, None));
    }
    let mut at = lead + scheme.len() + "://".len() + authority.len() - hosts.len();
    let mut inserts = Vec::new();
    for entry in hosts.split(',') {
        match states_port(entry) {
            Some(true) => {}
            Some(false) => inserts.push(at + entry.len()),
            None => return Some((name, port, None)),
        }
        at += entry.len() + ",".len();
    }
    Some((name, port, Some(inserts)))
}

/// One entry of a host list as the private-reach check reads it: `Some(true)` when it states a port
/// (`host:port`, `[v6]:port`, the port 1-65535 in decimal digits), `Some(false)` when it is a host with
/// none (`host`, `[v6]`), `None` when it is neither.
fn states_port(entry: &str) -> Option<bool> {
    let valid_port = |p: &str| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|p| p != 0)
    };
    let (host, port) = match entry.strip_prefix('[') {
        Some(inner) => {
            let (literal, rest) = inner.split_once(']')?;
            if literal.is_empty()
                || !literal
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            {
                return None;
            }
            match rest {
                "" => (literal, None),
                rest => (literal, Some(rest.strip_prefix(':')?)),
            }
        }
        None => match entry.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (entry, None),
        },
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    match port {
        None => Some(false),
        Some(port) => valid_port(port).then_some(true),
    }
}

/// One value at a declared `fetch` position: its port written in when it is a portless URL of a table
/// scheme. A `${VAR}` value is never decided; when it starts with a table scheme, a line names it.
fn rewrite(text: &mut String, at: &[String], report: &mut Vec<String>) {
    let path = escape_control(&at.join("."));
    if text.contains("${") {
        let scheme = text
            .trim_start()
            .split_once("://")
            .map(|(scheme, _)| scheme);
        if let Some((name, port)) = scheme.and_then(default_port) {
            report.push(format!(
                "{path}: a {name} URL written with `${{VAR}}`, so the upgrade does not read it. 1.6.0 \
                 states a default port only for an http, https, ws or wss URL and refuses a {name} URL \
                 with no port at this endpoint setting (BUSBAR-3164): if it states none, write :{port} \
                 after its host"
            ));
        }
        return;
    }
    if let Some((name, port, inserts)) = host_list(text) {
        match inserts {
            Some(inserts) if inserts.is_empty() => {}
            Some(inserts) => {
                for insert in inserts.into_iter().rev() {
                    text.insert_str(insert, &format!(":{port}"));
                }
                report.push(format!(
                    "{path}: a {name} URL listing more than one host, some with no port, which the \
                     module dialled at the scheme's default port {port}; 1.6.0 reads each listed host \
                     and its port at this endpoint setting and states a default port only for an http, \
                     https, ws or wss URL (BUSBAR-3164), so the upgrade wrote :{port} after each listed \
                     host with no port and kept the rest of the URL as written"
                ));
            }
            None => report.push(format!(
                "{path}: a {name} URL listing more than one host, one of which the upgrade cannot \
                 read as a host or host:port, so it left the URL as written and wrote no port into \
                 it. 1.6.0 reads each listed host and its port at this endpoint setting and states a \
                 default port only for an http, https, ws or wss URL (BUSBAR-3164): check this \
                 setting before 1.6.0 starts"
            )),
        }
        return;
    }
    let Some((insert, name, port)) = portless(text) else {
        return;
    };
    text.insert_str(insert, &format!(":{port}"));
    report.push(format!(
        "{path}: a {name} URL with no port, which the module dialled at the scheme's default port \
         {port}; 1.6.0 states a default port only for an http, https, ws or wss URL and refuses this \
         one at its endpoint setting (BUSBAR-3164), so the upgrade wrote :{port} after its host and \
         kept the rest of the URL as written"
    ));
}

#[cfg(test)]
#[path = "tests/operator_url_ports_tests.rs"]
mod tests;
