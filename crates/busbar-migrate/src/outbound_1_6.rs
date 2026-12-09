// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OUTBOUND SETTINGS CONVERSION, 1.5.5 to 1.6.0: one logic.
//!
//! The engine behaves one way for every install; nothing in it branches on the age of an install.
//! The upgrade brings an old settings file to the 1.6.0 standard, and where the standard asks
//! something of the deployment that a file cannot give (a name service, a proxy's allow list), the
//! upgrade says so, once, naming exactly what it found.
//!
//! [`TABLE`] is the whole conversion: every outbound behaviour of v1.5.5 that a settings file or
//! the process environment selected, what 1.6.0 does, and what the upgrade does about it. A row
//! whose upgrade is [`Does::Nothing`] is there so that "nothing" is a decision that can be read,
//! not an omission.

use std::net::IpAddr;

use busbar_contract::yaml::{MappingExt as _, Pairs, Value, ValueExt};

use crate::legacy_credentials::routed_entries;
use crate::{patch, Facts, Moves};

/// What the upgrade does for one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Does {
    /// The setting means the same and is read as written.
    Nothing,
    /// The upgrade writes no setting and reports a line when the row applies to this install.
    Reports,
    /// The upgrade writes the setting 1.6.0 needs to keep the 1.5.5 behaviour, with one warning line
    /// and one audit row each time it does.
    Writes,
}

/// One row of the conversion (each row's `was`/`now` is a comment beside it).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Row {
    /// The row's name in reports and tests.
    pub(crate) id: &'static str,
    /// What the upgrade does.
    pub(crate) does: Does,
}

/// One row of [`TABLE`].
const fn entry(id: &'static str, does: Does) -> Row {
    Row { id, does }
}

/// THE CONVERSION TABLE.
pub(crate) const TABLE: &[Row] = &[
    // was: "behind HTTPS_PROXY / HTTP_PROXY / ALL_PROXY the proxy looked up the provider's name",
    // now: "the engine looks the name up, checks every address, and asks the proxy to connect \
    //   to the checked address; `outbound.proxy_resolution: proxy` is an operator's \
    //   deliberate choice and is never written by the upgrade",
    entry("proxy-name-lookup", Does::Reports),
    // was: "a proxy address written https:// was reached over TLS",
    // now: "the same: the engine runs its own TLS session to the proxy",
    entry("proxy-over-tls", Does::Nothing),
    // was: "NO_PROXY exempted the hosts it listed",
    // now: "the same list; a host that does not read back unchanged is never exempt",
    entry("proxy-exemptions", Does::Nothing),
    // was: "a provider whose base_url is http:// on a private or loopback host was sent to in \
    //   the clear, credential included, with no setting",
    // now: "no address is exempt: plaintext to a provider needs the dialling plane's \
    //   `insecure_transport: { accept: plaintext, reason: \"...\" }`; the upgrade writes it \
    //   on each plane that serves a 1.5.5 http:// provider (owner, UD-60), with a warning \
    //   and an audit row per provider, except for a credential to a host that is not \
    //   loopback, which 1.6.0 never sends in clear: that provider is reported",
    entry("plaintext-provider", Does::Writes),
    // was: "the 1.5.5 idle-per-host connection limit was divided across the worker threads",
    // now: "the same figure, divided across the cores, at least one per core",
    entry("idle-connections", Does::Nothing),
    // was: "the 1.5.5 idle connection timeout closed an idle connection",
    // now: "the same",
    entry("idle-timeout", Does::Nothing),
    // was: "`advanced.upstream_h2_prior_knowledge` and `advanced.upstream_http1_only` chose the \
    //   upstream protocol",
    // now: "the same two settings, read by the HTTP transport",
    entry("upstream-protocol", Does::Nothing),
    // was: "`limits.upstream_request_timeout_secs` bounded a whole upstream request",
    // now: "the same",
    entry("request-timeout", Does::Nothing),
];

/// The proxy variables v1.5.5's client honoured, in both spellings.
const PROXY_VARIABLES: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// A name as a report prints it: control characters never reach an operator's terminal.
fn printable(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The row `id`.
fn row(id: &str) -> Option<&'static Row> {
    TABLE.iter().find(|row| row.id == id)
}

/// The proxy variables set in the upgrading process's environment, by name (never by value: a
/// proxy address can carry a password).
pub(crate) fn proxy_variables_set(facts: &Facts) -> Vec<&'static str> {
    PROXY_VARIABLES
        .into_iter()
        .filter(|name| (facts.env)(name).is_some_and(|value| !value.trim().is_empty()))
        .collect()
}

/// `proxy-name-lookup`: the line an install behind a proxy reads.
pub(crate) fn proxy_lines(facts: &Facts, resolved: &Value) -> Vec<String> {
    let set = proxy_variables_set(facts);
    if set.is_empty() || row("proxy-name-lookup").is_none() {
        return Vec::new();
    }
    // An operator who already stated the choice has decided: nothing to say.
    let stated = resolved
        .at("outbound")
        .at("proxy_resolution")
        .as_str()
        .or_else(|| resolved.at("advanced").at("proxy_resolution").as_str())
        .is_some();
    if stated {
        return Vec::new();
    }
    vec![format!(
        "outbound proxy ({vars} set): 1.5.5 sent a provider's name to the proxy; 1.6.0 looks the \
         name up on this host, checks every address, and asks the proxy to connect to the checked \
         address. This host must be able to look up provider names, and a proxy that allows by \
         host name must allow those addresses. To have the proxy look names up instead (the \
         address check is then the proxy's), set `outbound.proxy_resolution: proxy` deliberately; \
         the upgrade does not write it",
        vars = set.join(", "),
    )]
}

/// The host and port of a URL, with any userinfo, path and query left out of the report.
fn host_of(url: &str) -> String {
    printable(authority_host(url))
}

/// The authority of a URL without its userinfo (`host[:port]`).
fn authority_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

/// Whether `url`'s host is a loopback address literal or `localhost`: the hosts 1.6.0 may send a
/// credential to in clear under an acceptance (it judges the resolved addresses at the dial).
fn loopback_host(url: &str) -> bool {
    let authority = authority_host(url);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    };
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        || host
            .strip_suffix('.')
            .unwrap_or(host)
            .eq_ignore_ascii_case("localhost")
}

/// Whether `url` names plaintext HTTP.
fn is_plaintext(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

/// The reason the upgrade writes in each plane acceptance it carries for 1.5.5's plaintext providers
/// (UD-60): one printable line, well under the acceptance's 256 characters, that says who wrote it
/// and why. Each provider it covers is named by its own warning line and audit row.
pub const CARRIED_PROVIDER_REASON: &str =
    "1.5.5 sent to its http:// providers in plaintext, carried by the 1.6.0 upgrade";

/// The acceptance key of a plane block.
const ACCEPTANCE: &str = "insecure_transport";

/// The warning line of a carried provider acceptance reads `BUSBAR-3162: <term>` then this, then the
/// provider's name and a backtick.
const CARRIED_PROVIDER_MARK: &str =
    ".insecure_transport was written by the migration for `providers.";

/// One deployed 1.5.5 provider whose effective `base_url` is plaintext.
struct Plain<'a> {
    /// Its name under `providers:`.
    name: &'a str,
    /// `host[:port]`, printable.
    host: String,
    /// It is sent a credential (an `api_key` other than `none`).
    credential: bool,
    /// Its host is a loopback literal or `localhost`.
    loopback: bool,
}

/// The providers config.yaml deploys whose effective `base_url` (the entry's own over the catalog
/// 1.5.5 read) is http://, in the file's order.
fn plaintext_deployed<'a>(resolved: &'a Value, catalog: &'a Value) -> Vec<Plain<'a>> {
    let Some(providers) = resolved.at("providers").as_mapping() else {
        return Vec::new();
    };
    providers
        .iter()
        .filter_map(|(name, entry)| {
            let name = name.as_str()?;
            let url = entry
                .at("base_url")
                .as_str()
                .or_else(|| catalog.at(name).at("base_url").as_str())?;
            if !is_plaintext(url) {
                return None;
            }
            let credential = match entry.get("api_key") {
                None => false,
                Some(key) if key.is_null() => false,
                Some(key) => key.as_str() != Some("none"),
            };
            Some(Plain {
                name,
                host: host_of(url),
                credential,
                loopback: loopback_host(url),
            })
        })
        .collect()
}

/// Whether `entries` (a mapping or a list of registrations) has one whose `provider` is `name`.
fn names_provider(entries: &Value, name: &str) -> bool {
    let uses = |entry: &Value| entry.at("provider").as_str() == Some(name);
    match entries {
        Value::Map(pairs) => pairs.iter().any(|(_, entry)| uses(entry)),
        Value::Array(items) => items.iter().any(uses),
        _ => false,
    }
}

/// The value a `D_UPSTREAM_PATH` pointer (relative to the block, ending in its only `*`) names the
/// registrations of.
fn at_pointer<'v>(block: &'v Value, pointer: &str) -> &'v Value {
    pointer
        .strip_suffix("/*")
        .unwrap_or(pointer)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .fold(block, |value, segment| {
            value.at(segment.replace("~1", "/").replace("~0", "~").as_str())
        })
}

/// The root terms of the installed planes that dial provider `name`, as their declarations say: the
/// plane that declares the 1.5.5 names (`D_LEGACY_CLASS`) for a 1.5.5 routed entry ([`routed_entries`]), and each
/// plane whose own registrations (`D_UPSTREAM_PATH`) name it.
fn dialling_planes(resolved: &Value, moves: &Moves, name: &str) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    if let Some(legacy) = &moves.legacy {
        if routed_entries(resolved, moves)
            .into_iter()
            .any(|section| names_provider(section, name))
        {
            terms.push(legacy.term.clone());
        }
    }
    for group in &moves.groups {
        let block = resolved.at(group.term.as_str());
        let dials = group
            .upstreams
            .iter()
            .any(|pointer| names_provider(at_pointer(block, pointer), name));
        if dials && !terms.contains(&group.term) {
            terms.push(group.term.clone());
        }
    }
    terms
}

/// How the acceptance on one plane block stands.
enum Placed {
    /// The upgrade wrote it (this provider's or an earlier one's in this pass).
    Carried,
    /// The operator wrote one: their decision, nothing is written or said.
    Operator,
    /// The block is not a mapping the upgrade can write into (a template, a scalar).
    Unwritable,
}

/// Write [`CARRIED_PROVIDER_REASON`]'s acceptance on the block `term` unless one is there.
fn place_acceptance(root: &mut Pairs, resolved: &Value, term: &str) -> Placed {
    if resolved
        .at(term)
        .get(ACCEPTANCE)
        .is_some_and(|written| !written.is_null())
    {
        return Placed::Operator;
    }
    let acceptance = || {
        Value::Map(vec![
            (Value::from("accept"), Value::from("plaintext")),
            (Value::from("reason"), Value::from(CARRIED_PROVIDER_REASON)),
        ])
    };
    let Some(block) = root.get_key_mut(term) else {
        patch::schema_insert(
            root,
            term,
            Value::Map(vec![(Value::from(ACCEPTANCE), acceptance())]),
        );
        return Placed::Carried;
    };
    if block.is_null() {
        *block = Value::Map(Pairs::new());
    }
    let Value::Map(block) = block else {
        return Placed::Unwritable;
    };
    if !block.contains_key(ACCEPTANCE) {
        block.insert_key(ACCEPTANCE, acceptance());
    }
    Placed::Carried
}

/// `plaintext-provider` (UD-60, owner YES 19 Nov 20:09): for each provider config.yaml deploys whose
/// effective `base_url` is http://, the upgrade WRITES `<term>.insecure_transport: { accept: plaintext,
/// reason: CARRIED_PROVIDER_REASON }` on each plane that dials it, and reports one BUSBAR-3162 warning
/// per provider and plane; the boot that completes the write records one audit row per line
/// ([`carried_provider_audit`]). Nothing is written for an https:// provider, a plane whose
/// acceptance the operator wrote, or into a catalog file; no provider key is renamed and no credential
/// moved. A credential to a host that is not loopback cannot be carried (1.6.0 never sends one in
/// clear): that provider, and one no installed plane declares it dials, is reported (BUSBAR-3160)
/// with the fixes, and nothing is written for it.
pub(crate) fn carry_plaintext_providers(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    moves: &Moves,
    report: &mut Vec<String>,
) {
    if row("plaintext-provider").is_none_or(|row| row.does != Does::Writes) {
        return;
    }
    let accepted = busbar_kernel::diagnostics::CONFIG_INSECURE_TRANSPORT_ACCEPTED.banner();
    let refused = busbar_kernel::diagnostics::CONFIG_PLAINTEXT_ENDPOINT_REFUSED.banner();
    for plain in plaintext_deployed(resolved, catalog) {
        let name = printable(plain.name);
        let host = &plain.host;
        if plain.credential && !plain.loopback {
            report.push(format!(
                "{refused}: `providers.{name}.base_url` is plaintext (http://{host}) and the provider \
                 is sent a credential. 1.5.5 sent it in the clear; 1.6.0 never sends a credential in \
                 clear to a host that is not loopback, so the upgrade wrote no plaintext acceptance \
                 for it and calls to it are refused. Serve it over https://, or set \
                 `providers.{name}.api_key: none` if it takes no credential"
            ));
            continue;
        }
        let terms = dialling_planes(resolved, moves, plain.name);
        if terms.is_empty() {
            report.push(format!(
                "{refused}: `providers.{name}.base_url` is plaintext (http://{host}): 1.5.5 sent to \
                 it in the clear with no setting, and no installed plane declares that it dials this \
                 provider, so the upgrade wrote no plaintext acceptance and calls to it are refused \
                 until you use https://, or accept the plaintext on the instance that serves it: \
                 `insecure_transport: {{ accept: plaintext, reason: \"<why>\" }}` with your real \
                 reason"
            ));
            continue;
        }
        for term in terms {
            let shown_term = printable(&term);
            match place_acceptance(root, resolved, &term) {
                Placed::Operator => {}
                Placed::Carried => report.push(format!(
                    "{accepted}: {shown_term}{CARRIED_PROVIDER_MARK}{name}`: its base_url is \
                     plaintext (http://{host}), which 1.5.5 sent to in the clear with no setting and \
                     1.6.0 refuses without an acceptance, so the upgrade wrote \
                     `{shown_term}.insecure_transport: {{ accept: plaintext, reason: \
                     \"{CARRIED_PROVIDER_REASON}\" }}` to keep it answering. It admits plaintext on \
                     every dial of `{shown_term}`, and anything sent, credentials included, can be \
                     read and altered on the network path: serve the provider over https:// and \
                     remove the acceptance"
                )),
                Placed::Unwritable => report.push(format!(
                    "{refused}: `providers.{name}.base_url` is plaintext (http://{host}) and 1.5.5 \
                     sent to it in the clear, but `{shown_term}` is not a mapping the upgrade can \
                     write `insecure_transport` into, so calls to it are refused until you use \
                     https://, or add `insecure_transport: {{ accept: plaintext, reason: \
                     \"<why>\" }}` to `{shown_term}` with your real reason"
                )),
            }
        }
    }
}

/// The reason the upgrade writes in a provider's own acceptance for its 1.5.5 plaintext token endpoint on
/// loopback (UD-60 shape): one printable line that says who wrote it and why.
const CARRIED_TOKEN_URL_REASON: &str =
    "1.5.5 fetched this provider's tokens from its loopback http:// token_url, carried by the 1.6.0 upgrade";

/// The warning line of a carried token-endpoint acceptance reads `BUSBAR-3162: providers.<name>` then this.
const CARRIED_TOKEN_URL_MARK: &str =
    ".insecure_transport was written by the migration for its plaintext token_url";

/// The effective `token_url` of provider `name` (the entry's own over the catalog 1.5.5 read).
fn token_url_of<'a>(entry: &'a Value, catalog: &'a Value, name: &str) -> Option<&'a str> {
    entry
        .at("token_url")
        .as_str()
        .or_else(|| catalog.at(name).at("token_url").as_str())
}

/// Whether provider `name`'s `auth` (the entry's own over the catalog's) is an outbound style core binds
/// for it, the binding that reads its `token_url`: set, and naming no `identity-providers:` instance.
fn styled_auth(resolved: &Value, entry: &Value, catalog: &Value, name: &str) -> bool {
    entry
        .at("auth")
        .as_str()
        .or_else(|| catalog.at(name).at("auth").as_str())
        .is_some_and(|word| resolved.at("identity-providers").get(word).is_none())
}

/// `plaintext-provider`, the token endpoint half (UPG-FIX-5): 1.5.5 fetched a provider's tokens from its
/// `token_url` over http:// with no setting. For a provider config.yaml deploys whose effective `token_url`
/// is http:// on a loopback host, whose `auth` is a style core binds for it, and which an installed plane
/// dials, the upgrade WRITES `providers.<name>.insecure_transport: { accept: plaintext, reason:
/// CARRIED_TOKEN_URL_REASON }` (the acceptance of the outbound binding core opens for the provider) and
/// reports one BUSBAR-3162 line; the boot that completes the write records one audit row
/// ([`carried_provider_audit`]). A plaintext `token_url` on any other host is never accepted (the credential
/// goes to it): it is reported (BUSBAR-3160) and nothing is written. An acceptance the operator wrote is theirs.
pub(crate) fn carry_plaintext_token_urls(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    moves: &Moves,
    report: &mut Vec<String>,
) {
    if row("plaintext-provider").is_none_or(|row| row.does != Does::Writes) {
        return;
    }
    let Some(providers) = resolved.at("providers").as_mapping() else {
        return;
    };
    let accepted = busbar_kernel::diagnostics::CONFIG_INSECURE_TRANSPORT_ACCEPTED.banner();
    let refused = busbar_kernel::diagnostics::CONFIG_PLAINTEXT_ENDPOINT_REFUSED.banner();
    for (key, entry) in providers {
        let Some(raw) = key.as_str() else { continue };
        let Some(url) = token_url_of(entry, catalog, raw).filter(|url| is_plaintext(url)) else {
            continue;
        };
        if entry
            .get(ACCEPTANCE)
            .is_some_and(|written| !written.is_null())
            || !styled_auth(resolved, entry, catalog, raw)
        {
            continue;
        }
        let name = printable(raw);
        let host = host_of(url);
        if !loopback_host(url) {
            report.push(format!(
                "{refused}: `providers.{name}.token_url` is plaintext (http://{host}) and the provider's \
                 credential is sent to it. 1.5.5 fetched tokens from it in the clear; 1.6.0 accepts \
                 plaintext for a token endpoint on loopback only, so the upgrade wrote no acceptance for it \
                 and its token fetches are refused. Serve the token endpoint over https://"
            ));
            continue;
        }
        if dialling_planes(resolved, moves, raw).is_empty() {
            continue;
        }
        let acceptance = Value::Map(vec![
            (Value::from("accept"), Value::from("plaintext")),
            (Value::from("reason"), Value::from(CARRIED_TOKEN_URL_REASON)),
        ]);
        let written = if let Some(Value::Map(block)) = provider_slot(root, raw) {
            block.insert_key(ACCEPTANCE, acceptance);
            true
        } else {
            false
        };
        report.push(if written {
            format!(
                "{accepted}: providers.{name}{CARRIED_TOKEN_URL_MARK} (http://{host}), which 1.5.5 fetched \
                 tokens from in the clear with no setting and 1.6.0 refuses without an acceptance, so the \
                 upgrade wrote `providers.{name}.insecure_transport: {{ accept: plaintext, reason: \
                 \"{CARRIED_TOKEN_URL_REASON}\" }}` to keep it answering. The provider's credential is sent \
                 to it in the clear on loopback: serve the token endpoint over https:// and remove the \
                 acceptance"
            )
        } else {
            format!(
                "{refused}: `providers.{name}.token_url` is plaintext (http://{host}) and 1.5.5 fetched \
                 tokens from it in the clear, but `providers.{name}` is not a mapping the upgrade can write \
                 `insecure_transport` into, so its token fetches are refused until you use https://, or add \
                 `insecure_transport: {{ accept: plaintext, reason: \"<why>\" }}` to it with your real reason"
            )
        });
    }
}

/// The entry of provider `name` under the root's `providers`, as the upgrade writes it.
fn provider_slot<'a>(root: &'a mut Pairs, name: &str) -> Option<&'a mut Value> {
    match root.get_key_mut("providers")? {
        Value::Map(pairs) => pairs.get_key_mut(name),
        _ => None,
    }
}

/// The audit action of an `allow_private` the upgrade wrote ([`carry_private_reach`]).
pub const PRIVATE_REACH_ACTION: &str = "migrate.private_reach_added";

/// The report line of a written `allow_private` reads `providers.<name>` then this.
const PRIVATE_REACH_MARK: &str = ".allow_private was written by the migration";

/// Whether `url`'s host is a private or loopback address or name 1.6.0 may reach under `allow_private`: not
/// cloud metadata and not link-local, which stay refused whatever is written.
fn private_host(url: &str) -> bool {
    use busbar_contract::net::{
        extract_normalized_host, host_is_cloud_metadata, host_is_link_local_v6,
        host_is_private_or_loopback,
    };
    extract_normalized_host(url).is_some_and(|host| {
        host_is_private_or_loopback(&host)
            && !host_is_cloud_metadata(&host)
            && !host_is_link_local_v6(&host)
            && !host
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.is_link_local())
    })
}

/// 1.5.5 dialled a provider whose `base_url` came only from the providers catalog at a private or loopback
/// address with no setting; 1.6.0 reaches it only when config.yaml's entry sets `allow_private`. For each
/// provider config.yaml deploys whose catalog `base_url` host is private or loopback ([`private_host`]), and
/// whose entry states neither `allow_private` nor its own `base_url` (that one keeps its reach), the upgrade
/// WRITES `providers.<name>.allow_private: true` and reports one line; the boot that completes the write
/// records one audit row per line ([`carried_provider_audit`]).
pub(crate) fn carry_private_reach(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    report: &mut Vec<String>,
) {
    let Some(providers) = resolved.at("providers").as_mapping() else {
        return;
    };
    let stated = |entry: &Value, key: &str| entry.get(key).is_some_and(|value| !value.is_null());
    for (key, entry) in providers {
        let Some(raw) = key.as_str() else { continue };
        if stated(entry, "base_url") || stated(entry, "allow_private") {
            continue;
        }
        let hit = ["base_url", "token_url"]
            .into_iter()
            .filter(|field| !stated(entry, field))
            .find_map(|field| {
                let url = catalog.at(raw).at(field).as_str()?;
                private_host(url).then_some((field, url))
            });
        let Some((field, url)) = hit else {
            continue;
        };
        let Some(slot) = provider_slot(root, raw) else {
            continue;
        };
        if slot.is_null() {
            *slot = Value::Map(Pairs::new());
        }
        let Value::Map(block) = slot else { continue };
        block.insert_key("allow_private", Value::Bool(true));
        report.push(format!(
            "providers.{name}{PRIVATE_REACH_MARK} to keep 1.5.5's reach: its catalog {field} ({host}) is a \
             private or loopback address, which 1.5.5 dialled with no setting and 1.6.0 reaches only for a \
             provider that sets allow_private. Cloud metadata and link-local addresses stay refused whatever \
             is written: remove it when the provider no longer needs a private address",
            name = printable(raw),
            host = host_of(url),
        ));
    }
}

/// The audit row a completed write owes for one report line of [`carry_plaintext_providers`] or
/// [`carry_plaintext_token_urls`]: the action [`crate::LISTENER_ACCEPTED_ACTION`] (the one action of an
/// acceptance the upgrade wrote) and the resource `plane:<term>:provider:<name>:accept=plaintext`, or
/// `provider:<name>:token_url:accept=plaintext` for a provider's own; `None` for any other line. The row
/// names the plane and the provider, never the address or the reason.
///
/// A line of [`carry_private_reach`] owes the action [`PRIVATE_REACH_ACTION`] and the resource
/// `provider:<name>:allow_private=true:<origin>` (`base_url` or `token_url`, the catalog field that triggered it).
#[must_use]
pub fn carried_provider_audit(line: &str) -> Option<(&'static str, String)> {
    if let Some((name, rest)) = line
        .strip_prefix("providers.")
        .and_then(|rest| rest.split_once(PRIVATE_REACH_MARK))
    {
        let field = rest.split_once("its catalog ")?.1.split(' ').next()?;
        return Some((
            PRIVATE_REACH_ACTION,
            format!("provider:{name}:allow_private=true:{field}"),
        ));
    }
    let banner = format!(
        "{}: ",
        busbar_kernel::diagnostics::CONFIG_INSECURE_TRANSPORT_ACCEPTED.banner()
    );
    let rest = line.strip_prefix(banner.as_str())?;
    if let Some((name, _)) = rest
        .strip_prefix("providers.")
        .and_then(|rest| rest.split_once(CARRIED_TOKEN_URL_MARK))
    {
        return Some((
            crate::LISTENER_ACCEPTED_ACTION,
            format!("provider:{name}:token_url:accept=plaintext"),
        ));
    }
    let (term, rest) = rest.split_once(CARRIED_PROVIDER_MARK)?;
    let (name, _) = rest.split_once("`: ")?;
    Some((
        crate::LISTENER_ACCEPTED_ACTION,
        format!("plane:{term}:provider:{name}:accept=plaintext"),
    ))
}

/// The pass: every reporting row, in the table's order. Writes nothing.
pub(crate) fn run(resolved: &Value, facts: &Facts, report: &mut Vec<String>) {
    report.extend(proxy_lines(facts, resolved));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Value {
        busbar_contract::yaml::from_str::<Value>(text).expect("yaml")
    }

    fn facts(env: crate::Env) -> Facts {
        let mut facts = Facts::of_process(Vec::new(), Vec::new(), "BUSBAR_PROVIDERS");
        facts.env = env;
        facts
    }

    fn empty_env(_: &str) -> Option<String> {
        None
    }

    fn behind_proxy(name: &str) -> Option<String> {
        (name == "HTTPS_PROXY").then(|| "http://user:hunter2@proxy.corp:3128".to_owned())
    }

    fn blank_proxy(name: &str) -> Option<String> {
        (name == "ALL_PROXY").then(|| "  ".to_owned())
    }

    const LOCAL_MODEL: &str = "providers:\n  ollama:\n    base_url: http://localhost:11434\n    \
                               api_key: none\n  cloud:\n    base_url: https://api.example.com\n  \
                               lan:\n    base_url: HTTP://user:pw@10.0.0.5:8080/v1?x=1\n    \
                               api_key: none\n\
                               models:\n  a: { provider: ollama }\n  b: { provider: cloud }\n  \
                               c: { provider: lan }\n";

    /// Moves naming the stand-in plane `xyz` as the one 1.5.5 lanes belong to.
    fn legacy_moves() -> Moves {
        Moves {
            legacy: Some(crate::LegacyPlane {
                term: "xyz".to_owned(),
                classes: Vec::new(),
            }),
            reach: Some(crate::LegacyReach {
                term: "xyz".to_owned(),
                kind: "xy".to_owned(),
                routed: vec![vec!["models".to_owned()]],
            }),
            ..Moves::default()
        }
    }

    fn carried(text: &str, catalog: &str, moves: &Moves) -> (Value, Vec<String>) {
        let resolved = doc(text);
        let Value::Map(mut root) = resolved.clone() else {
            panic!("a mapping");
        };
        let mut report = Vec::new();
        carry_plaintext_providers(&mut root, &resolved, &doc(catalog), moves, &mut report);
        (Value::Map(root), report)
    }

    #[test]
    fn an_install_with_an_empty_env_and_no_plaintext_provider_reads_nothing() {
        let mut report = Vec::new();
        run(
            &doc("providers:\n  cloud:\n    base_url: https://api.example.com\n"),
            &facts(empty_env),
            &mut report,
        );
        assert!(report.is_empty(), "{report:?}");
        let (after, report) = carried(
            "providers:\n  cloud:\n    base_url: https://api.example.com\n",
            "{}",
            &legacy_moves(),
        );
        assert!(
            after.get("xyz").is_none() && report.is_empty(),
            "{report:?}"
        );
    }

    #[test]
    fn behind_a_proxy_the_upgrade_says_the_engine_now_looks_names_up_and_writes_no_setting() {
        let lines = proxy_lines(&facts(behind_proxy), &doc("{}"));
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("HTTPS_PROXY"));
        assert!(lines[0].contains("look up provider names"));
        assert!(lines[0].contains("outbound.proxy_resolution: proxy"));
        assert!(
            !lines[0].contains("hunter2") && !lines[0].contains("proxy.corp"),
            "the proxy's address and password are never printed"
        );
    }

    #[test]
    fn a_blank_proxy_variable_is_not_a_proxy() {
        assert!(proxy_lines(&facts(blank_proxy), &doc("{}")).is_empty());
    }

    #[test]
    fn an_operator_who_stated_the_choice_is_told_nothing() {
        for stated in [
            "outbound:\n  proxy_resolution: proxy\n",
            "outbound:\n  proxy_resolution: local\n",
            "advanced:\n  proxy_resolution: proxy\n",
        ] {
            assert!(
                proxy_lines(&facts(behind_proxy), &doc(stated)).is_empty(),
                "{stated}"
            );
        }
    }

    #[test]
    fn each_plaintext_provider_is_carried_on_its_plane_named_with_its_host_and_no_secret() {
        let (after, lines) = carried(LOCAL_MODEL, "{}", &legacy_moves());
        assert_eq!(
            after.at("xyz").at("insecure_transport"),
            &doc(&format!(
                "{{accept: plaintext, reason: \"{CARRIED_PROVIDER_REASON}\"}}"
            ))
        );
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("BUSBAR-3162: xyz.insecure_transport was written"));
        assert!(
            lines[0].contains("`providers.ollama`") && lines[0].contains("http://localhost:11434")
        );
        assert!(lines[1].contains("`providers.lan`") && lines[1].contains("10.0.0.5:8080"));
        assert!(
            !lines[1].contains("pw") && !lines[1].contains("/v1"),
            "userinfo, path and query are left out: {}",
            lines[1]
        );
        assert_eq!(
            lines
                .iter()
                .filter_map(|line| carried_provider_audit(line))
                .collect::<Vec<_>>(),
            [
                (
                    crate::LISTENER_ACCEPTED_ACTION,
                    "plane:xyz:provider:ollama:accept=plaintext".to_owned()
                ),
                (
                    crate::LISTENER_ACCEPTED_ACTION,
                    "plane:xyz:provider:lan:accept=plaintext".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_catalog_base_url_counts_and_the_entry_wins_over_it() {
        let (after, lines) = carried(
            "providers:\n  ollama: { api_key: none }\n  gw: { api_key: none, base_url: \
             https://gw.internal }\nmodels:\n  a: { provider: ollama }\n  b: { provider: gw }\n",
            "ollama: { base_url: \"http://127.0.0.1:11434/v1\" }\ngw: { base_url: \"http://gw.internal\" }\n",
            &legacy_moves(),
        );
        assert!(after.at("xyz").get("insecure_transport").is_some());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("`providers.ollama`"));
    }

    #[test]
    fn a_plane_that_registers_the_provider_in_its_own_block_carries_it() {
        let moves = Moves {
            groups: vec![crate::GroupPaths {
                term: "deci".to_owned(),
                groups: Vec::new(),
                upstreams: vec!["/models/*".to_owned()],
                legacy_member_key: None,
            }],
            ..Moves::default()
        };
        let (after, lines) = carried(
            "providers:\n  local: { api_key: none, base_url: \"http://127.0.0.1:8000\" }\n\
             deci:\n  models:\n    d: { provider: local }\n",
            "{}",
            &moves,
        );
        assert!(after.at("deci").get("insecure_transport").is_some());
        assert!(
            after.at("deci").at("models").get("d").is_some(),
            "the block is kept"
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("BUSBAR-3162: deci.insecure_transport"));
    }

    #[test]
    fn a_credential_off_loopback_or_an_unknown_plane_is_reported_and_nothing_written() {
        let (after, lines) = carried(
            "providers:\n  lan: { api_key: { env: K }, base_url: \"http://10.0.0.5:8000\" }\n\
             models:\n  a: { provider: lan }\n",
            "{}",
            &legacy_moves(),
        );
        assert!(after.get("xyz").is_none(), "{after:?}");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("BUSBAR-3160: ") && lines[0].contains("api_key: none"));
        assert!(carried_provider_audit(&lines[0]).is_none());
        // A loopback literal takes its credential under the acceptance, judged again at the dial.
        let (after, lines) = carried(
            "providers:\n  lo: { api_key: { env: K }, base_url: \"http://[::1]:8000\" }\n\
             models:\n  a: { provider: lo }\n",
            "{}",
            &legacy_moves(),
        );
        assert!(after.at("xyz").get("insecure_transport").is_some());
        assert!(lines[0].starts_with("BUSBAR-3162: "));
        // No installed plane declares it dials the provider: reported, nothing written.
        let (after, lines) = carried(LOCAL_MODEL, "{}", &Moves::default());
        assert!(after.get("xyz").is_none());
        assert_eq!(lines.len(), 2);
        assert!(lines
            .iter()
            .all(|line| line.starts_with("BUSBAR-3160: ") && line.contains("wrote no")));
    }

    fn carried_tokens(text: &str, catalog: &str, moves: &Moves) -> (Value, Vec<String>) {
        let resolved = doc(text);
        let Value::Map(mut root) = resolved.clone() else {
            panic!("a mapping");
        };
        let mut report = Vec::new();
        carry_plaintext_token_urls(&mut root, &resolved, &doc(catalog), moves, &mut report);
        (Value::Map(root), report)
    }

    /// UPG-FIX-5 (cell egress.auth|oauth-cc|mint-refresh): a 1.5.5 provider's loopback http:// token_url (here
    /// the catalog's) gets the provider's own acceptance, with one BUSBAR-3162 line and its audit row.
    #[test]
    fn a_loopback_http_token_url_is_carried_on_the_provider() {
        let (after, lines) = carried_tokens(
            "providers:\n  p:\n    api_key: { env: CAP_KEY }\nmodels:\n  m: { provider: p }\n",
            "p: { protocol: openai, base_url: \"http://127.0.0.1:7/v1\", auth: oauth-client-credentials, \
             token_url: \"http://127.0.0.1:7/token\" }\n",
            &legacy_moves(),
        );
        assert_eq!(
            after.at("providers").at("p").at("insecure_transport"),
            &doc(&format!(
                "{{accept: plaintext, reason: \"{CARRIED_TOKEN_URL_REASON}\"}}"
            ))
        );
        assert_eq!(
            after.at("providers").at("p").at("api_key"),
            &doc("{env: CAP_KEY}"),
            "the entry is kept"
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(
            "BUSBAR-3162: providers.p.insecure_transport was written by the migration for its plaintext \
             token_url (http://127.0.0.1:7)"
        ));
        assert_eq!(
            carried_provider_audit(&lines[0]),
            Some((
                crate::LISTENER_ACCEPTED_ACTION,
                "provider:p:token_url:accept=plaintext".to_owned()
            ))
        );
        // The entry's own token_url wins over the catalog's.
        let (after, lines) = carried_tokens(
            "providers:\n  p:\n    api_key: { env: CAP_KEY }\n    auth: oauth-client-credentials\n    \
             token_url: \"http://[::1]:7/token\"\nmodels:\n  m: { provider: p }\n",
            "p: { token_url: \"https://login.example.com/token\" }\n",
            &legacy_moves(),
        );
        assert!(after
            .at("providers")
            .at("p")
            .get("insecure_transport")
            .is_some());
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    /// A plaintext token_url on a host that is not loopback is never accepted: reported (BUSBAR-3160), nothing
    /// written. Nothing is written for https, for a provider no plane dials, for an `auth` naming an
    /// identity-providers instance, or over the operator's own acceptance.
    #[test]
    fn a_token_url_off_loopback_is_reported_and_nothing_else_is_written() {
        for host in [
            "10.0.0.5:8000",
            "token.example.com",
            "127.0.0.1.example.com",
        ] {
            let (after, lines) = carried_tokens(
                &format!(
                    "providers:\n  p:\n    api_key: {{ env: K }}\n    auth: oauth-client-credentials\n    \
                     token_url: \"http://user:pw@{host}/token\"\nmodels:\n  m: {{ provider: p }}\n"
                ),
                "{}",
                &legacy_moves(),
            );
            assert!(
                after
                    .at("providers")
                    .at("p")
                    .get("insecure_transport")
                    .is_none(),
                "{host}"
            );
            assert_eq!(lines.len(), 1, "{host}: {lines:?}");
            assert!(
                lines[0].starts_with("BUSBAR-3160: `providers.p.token_url` is plaintext"),
                "{lines:?}"
            );
            assert!(
                !lines[0].contains("pw@"),
                "userinfo is left out: {}",
                lines[0]
            );
            assert!(carried_provider_audit(&lines[0]).is_none());
        }
        let quiet = |text: &str, moves: &Moves| {
            let (after, lines) = carried_tokens(text, "{}", moves);
            assert!(lines.is_empty(), "{text}: {lines:?}");
            after
        };
        let loopback =
            "providers:\n  p:\n    api_key: { env: K }\n    auth: oauth-client-credentials\n    \
                        token_url: \"http://127.0.0.1:7/token\"\n";
        let after = quiet(
            &format!("{loopback}models:\n  m: {{ provider: p }}\n"),
            &Moves::default(),
        );
        assert!(after
            .at("providers")
            .at("p")
            .get("insecure_transport")
            .is_none());
        let after = quiet(
            &format!(
                "{}models:\n  m: {{ provider: p }}\n",
                loopback.replace("http://", "https://")
            ),
            &legacy_moves(),
        );
        assert!(after
            .at("providers")
            .at("p")
            .get("insecure_transport")
            .is_none());
        let after = quiet(
            &format!(
                "{loopback}identity-providers:\n  oauth-client-credentials: {{ module: oauth }}\nmodels:\n  m: {{ provider: p }}\n"
            ),
            &legacy_moves(),
        );
        assert!(after
            .at("providers")
            .at("p")
            .get("insecure_transport")
            .is_none());
        let after = quiet(
            &format!(
                "{loopback}    insecure_transport: {{ accept: plaintext, reason: \"lab\" }}\nmodels:\n  m: {{ provider: p }}\n"
            ),
            &legacy_moves(),
        );
        assert_eq!(
            after
                .at("providers")
                .at("p")
                .at("insecure_transport")
                .at("reason")
                .as_str(),
            Some("lab")
        );
    }

    #[test]
    fn an_operator_acceptance_is_theirs() {
        let text = format!(
            "{LOCAL_MODEL}xyz:\n  insecure_transport: {{ accept: plaintext, reason: \"lab\" }}\n"
        );
        let (after, lines) = carried(&text, "{}", &legacy_moves());
        assert_eq!(
            after
                .at("xyz")
                .at("insecure_transport")
                .at("reason")
                .as_str(),
            Some("lab")
        );
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn a_control_character_in_a_provider_name_never_reaches_the_terminal() {
        let (_, lines) = carried(
            "providers:\n  \"bad\\u001bname\":\n    base_url: http://127.0.0.1:1\n    api_key: none\n",
            "{}",
            &Moves::default(),
        );
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains('\u{1b}'));
        assert!(lines[0].contains("bad?name"));
    }

    #[test]
    fn every_row_is_named_once_and_states_what_the_upgrade_does() {
        let mut ids: Vec<&str> = TABLE.iter().map(|row| row.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), TABLE.len(), "row names are distinct");
        let acting = |does: Does| -> Vec<&str> {
            TABLE
                .iter()
                .filter(|row| row.does == does)
                .map(|row| row.id)
                .collect()
        };
        assert_eq!(
            acting(Does::Reports),
            ["proxy-name-lookup"],
            "each reporting row has its pass in `run`"
        );
        assert_eq!(
            acting(Does::Writes),
            ["plaintext-provider"],
            "each writing row has its pass in the 1.5.5 step"
        );
    }

    #[test]
    fn the_pass_reports_in_the_tables_order() {
        let mut report = Vec::new();
        run(&doc(LOCAL_MODEL), &facts(behind_proxy), &mut report);
        assert_eq!(report.len(), 1);
        assert!(report[0].starts_with("outbound proxy"));
    }
}
