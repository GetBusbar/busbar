// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `operator-url-port` (BND-OPERATOR-HOSTS (b), designer 2A-sec 20:27): 1.6.0 judges a plugin instance's
//! private-reach endpoint by the value the operator wrote at one of its module's declared `fetch` endpoint
//! positions (`D_ENDPOINT_PATH`), and that value must state its port. A URL states its scheme's default port
//! only for http, https, ws and wss; any other URL with no port is refused (BUSBAR-3164, "state the port").
//! A 1.5.5 module dialled such a URL (`<scheme>://cache.internal/0`, `<scheme>://[fd00::9]/`) at its
//! scheme's default port, so a 1.5.5 configuration must keep booting: the upgrade writes that port into it,
//! right after the host, and keeps every other byte as written (the userinfo, an IPv6 literal's brackets,
//! the path, the query).
//!
//! The port is the one a plugin's distribution entry states for the scheme as migration data
//! ([`SchemePort`], `[package.metadata.busbar.scheme-ports]`, handed in by the boot; DEFAULT-PORTS, 2A-move
//! 22:38): the upgrade reads only that, and core names no scheme and keeps no table of its own. A portless
//! non-web URL of a scheme no entry states is left as written, and one report line names its position and
//! its scheme.
//!
//! Only a plain string at a position an installed module declares ([`FetchPaths`], from the admitted
//! images) is read, inside an instance block (`{module: <word>, settings: {...}}`, the pointer read from
//! its `settings`). A value written with `${VAR}` is not decided (nothing here reads an interpolated
//! value): one report line names its position. A URL whose authority lists more than one host
//! (`<scheme>://a,b:5433/db`, a seed list) gets the port after each listed host that states none
//! (`<scheme>://a:5432,b:5433/db`), as 1.6.0 reads each listed host as one host; a list with an entry
//! the upgrade cannot read is left byte-identical, never one host of it rewritten. Either way one report
//! line names its position (none when every listed host states its port). The URL is never printed: a
//! report line names the position, the scheme and the port only.

use busbar_contract::net::UrlFamily;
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

/// The deepest mapping or sequence nesting the walk enters looking for instance blocks.
const NESTING_MAX: usize = 32;

/// The longest value the private-reach check reads as an address (the loader's own bound).
const VALUE_MAX: usize = 2048;

/// The longest scheme the upgrade reads (and a report line names).
const SCHEME_MAX: usize = 32;

/// Write the default port a plugin's distribution entry states for the scheme ([`SchemePort`]) into
/// every portless non-web URL at a declared `fetch` position of `root` (the template tree), one report
/// line per rewrite; a URL of a scheme no entry states is left as written, one report line naming it.
/// `declared` empty: nothing is read.
pub(crate) fn state_ports(
    root: &mut Pairs,
    declared: &[FetchPaths],
    ports: &[SchemePort],
    report: &mut Vec<String>,
) {
    if declared.is_empty() {
        return;
    }
    let mut at = Vec::new();
    walk_pairs(root, declared, ports, &mut at, report, 0);
}

/// The declared positions of the instance block `pairs` is, when its `module:` word is one an
/// installed module with `fetch` positions answers to.
pub(crate) fn instance_of<'d>(pairs: &Pairs, declared: &'d [FetchPaths]) -> Option<&'d FetchPaths> {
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
    ports: &[SchemePort],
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
                    at_pointer(settings, &tokens, ports, at, report);
                }
            }
            at.pop();
        }
        return;
    }
    for (key, value) in pairs.iter_mut() {
        at.push(key.as_str().map_or_else(|| "?".to_owned(), str::to_owned));
        walk_value(value, declared, ports, at, report, depth + 1);
        at.pop();
    }
}

fn walk_value(
    value: &mut Value,
    declared: &[FetchPaths],
    ports: &[SchemePort],
    at: &mut Vec<String>,
    report: &mut Vec<String>,
    depth: usize,
) {
    match value {
        Value::Map(pairs) => walk_pairs(pairs, declared, ports, at, report, depth),
        Value::Array(items) if depth <= NESTING_MAX => {
            for (index, item) in items.iter_mut().enumerate() {
                at.push(index.to_string());
                walk_value(item, declared, ports, at, report, depth + 1);
                at.pop();
            }
        }
        _ => {}
    }
}

/// The decoded tokens of the RFC 6901 pointer `text` (`~0`, `~1`); `None` for `""` or a malformed one.
pub(crate) fn pointer_tokens(text: &str) -> Option<Vec<String>> {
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
    ports: &[SchemePort],
    at: &mut Vec<String>,
    report: &mut Vec<String>,
) {
    let Some((token, rest)) = tokens.split_first() else {
        if let Value::Text(text) = value {
            rewrite(text, ports, at, report);
        }
        return;
    };
    match value {
        Value::Map(pairs) => {
            for (key, child) in pairs.iter_mut() {
                let Some(name) = key.as_str() else { continue };
                if token == "*" || name == token {
                    at.push(name.to_owned());
                    at_pointer(child, rest, ports, at, report);
                    at.pop();
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                if token == "*" || token.parse::<usize>().ok() == Some(index) {
                    at.push(index.to_string());
                    at_pointer(item, rest, ports, at, report);
                    at.pop();
                }
            }
        }
        _ => {}
    }
}

/// The scheme of the URL `trimmed` and the text after its `://`, when the upgrade reads it: a scheme
/// as RFC 3986 spells one (at most [`SCHEME_MAX`] bytes) that is not a web one (core states the web
/// schemes' ports itself, `UrlFamily::Web`).
pub(crate) fn non_web_scheme(trimmed: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = trimmed.split_once("://")?;
    let spelled = scheme.len() <= SCHEME_MAX
        && scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let web = UrlFamily::of(&scheme.to_ascii_lowercase()) == UrlFamily::Web;
    (spelled && !web).then_some((scheme, rest))
}

/// `scheme` in lower case (the name a report line gives it), and the default port a plugin's
/// distribution entry states for it (any case); `None` when no entry states it.
fn stated_port(scheme: &str, ports: &[SchemePort]) -> (String, Option<u16>) {
    let port = ports
        .iter()
        .find(|stated| stated.scheme.eq_ignore_ascii_case(scheme))
        .map(|stated| stated.port);
    (scheme.to_ascii_lowercase(), port)
}

/// Where in `text` the port of a portless non-web URL goes (the end of its authority), with the
/// scheme's name and the port its distribution entry states (`None`: no entry states one): read as the
/// private-reach check reads a `fetch` value (trimmed; the authority ends at `/`, `\`, `?` or `#`; the
/// host after the last `@`). `None` when the URL states a port, is a web URL, or its host is not one
/// the check reads.
fn portless(text: &str, ports: &[SchemePort]) -> Option<(usize, String, Option<u16>)> {
    let lead = text.len() - text.trim_start().len();
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > VALUE_MAX {
        return None;
    }
    let (scheme, rest) = non_web_scheme(trimmed)?;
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
    if !reads {
        return None;
    }
    let (name, port) = stated_port(scheme, ports);
    Some((
        lead + scheme.len() + "://".len() + authority.len(),
        name,
        port,
    ))
}

/// A non-web URL whose authority lists more than one host (a comma after the last `@`, as
/// `<scheme>://a,b:5433/db` or a seed list): its scheme's name and the port its distribution entry
/// states (`None`: no entry states one), and where in `text` that port goes, after each listed host
/// that states none. The positions are `None` when an entry of the list is not one the upgrade reads
/// (then nothing of it is rewritten: designer 2A-sec 21:46, h1). PT1 MULTIHOST (doctor
/// DECIDED-UNATTENDED on 2A-sec h3 21:53): 1.6 reads each listed host as one host, so each gets its
/// port as one host does.
fn host_list(
    text: &str,
    ports: &[SchemePort],
) -> Option<(String, Option<u16>, Option<Vec<usize>>)> {
    let lead = text.len() - text.trim_start().len();
    let trimmed = text.trim();
    let (scheme, rest) = non_web_scheme(trimmed)?;
    let (name, port) = stated_port(scheme, ports);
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
pub(crate) fn states_port(entry: &str) -> Option<bool> {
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

/// One value at a declared `fetch` position: the port its scheme's distribution entry states written
/// in when it is a portless non-web URL; left as written, and named, when no entry states one. A
/// `${VAR}` value is never decided; when it starts with a non-web scheme, a line names it.
fn rewrite(text: &mut String, ports: &[SchemePort], at: &[String], report: &mut Vec<String>) {
    let path = escape_control(&at.join("."));
    if text.contains("${") {
        if let Some((scheme, _)) = non_web_scheme(text.trim()) {
            report.push(match stated_port(scheme, ports) {
                (name, Some(port)) => format!(
                    "{path}: a {name} URL written with `${{VAR}}`, so the upgrade does not read it. \
                     1.6.0 states a default port only for an http, https, ws or wss URL and refuses a \
                     {name} URL with no port at this endpoint setting (BUSBAR-3164): if it states none, \
                     write :{port} after its host"
                ),
                (name, None) => format!(
                    "{path}: a {name} URL written with `${{VAR}}`, so the upgrade does not read it, and \
                     no plugin's distribution entry states the default port of its scheme. 1.6.0 states \
                     a default port only for an http, https, ws or wss URL and refuses a {name} URL with \
                     no port at this endpoint setting (BUSBAR-3164): if it states none, write its port \
                     after its host"
                ),
            });
        }
        return;
    }
    if let Some((name, port, inserts)) = host_list(text, ports) {
        match (inserts, port) {
            (Some(inserts), _) if inserts.is_empty() => {}
            (Some(inserts), Some(port)) => {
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
            (Some(_), None) => report.push(format!(
                "{path}: a {name} URL listing more than one host, some with no port, and no plugin's \
                 distribution entry states the default port of its scheme, so the upgrade left it as \
                 written. 1.6.0 reads each listed host and its port at this endpoint setting and states \
                 a default port only for an http, https, ws or wss URL (BUSBAR-3164): write the port \
                 after each listed host with no port before 1.6.0 starts"
            )),
            (None, _) => report.push(format!(
                "{path}: a {name} URL listing more than one host, one of which the upgrade cannot \
                 read as a host or host:port, so it left the URL as written and wrote no port into \
                 it. 1.6.0 reads each listed host and its port at this endpoint setting and states a \
                 default port only for an http, https, ws or wss URL (BUSBAR-3164): check this \
                 setting before 1.6.0 starts"
            )),
        }
        return;
    }
    let Some((insert, name, port)) = portless(text, ports) else {
        return;
    };
    let Some(port) = port else {
        report.push(format!(
            "{path}: a {name} URL with no port, and no plugin's distribution entry states the default \
             port of its scheme, so the upgrade left it as written. 1.6.0 states a default port only \
             for an http, https, ws or wss URL and refuses this one at its endpoint setting \
             (BUSBAR-3164): write its port after its host before 1.6.0 starts"
        ));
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
