// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Client ID metadata documents (rc1's `cimd`): a client may name itself by the `https` URL of a JSON document
//! describing it. The first request naming such a client fetches the document (core's own FETCH: the open web only,
//! never a private address, through the operator's proxy, at most 5 KiB, never a redirect), judges it as rc1 does
//! (its `client_id` is the URL, it is public, its redirects are safe, its scope is within `default_grant`, its name
//! does not read as the deployment) and keeps the client for five minutes before it is fetched again. A document
//! that does not fetch or does not judge leaves the client unknown: the library refuses it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_host::kinds::Transport;
use busbar_host::needs::{fetch, Fetch};
use busbar_host::tls::Outbound;
use busbar_plugin_sdk::records::Records;
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::grant::GrantType;
use oauth_as::scope::ScopeSet;

const MAX_DOCUMENT_BYTES: u64 = 5 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const DOCUMENT_TTL: Duration = Duration::from_secs(300);
const MAX_CACHED_DOCUMENTS: usize = 1024;
const MAX_CONCURRENT_FETCHES: usize = 16;
const MAX_FETCHES_PER_SITE: usize = 2;
const MAX_CLIENT_ID_URL_BYTES: usize = 2048;

/// The documents fetched (URL: until when the client stands) and the fetches in flight (by host).
#[derive(Default)]
pub(super) struct Documents {
    held: Mutex<HashMap<String, Instant>>,
    flying: Mutex<HashMap<String, usize>>,
}

/// One fetch's places, freed when it ends.
struct Flight<'d> {
    flying: &'d Mutex<HashMap<String, usize>>,
    site: String,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut flying = self.flying.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = flying.get_mut(&self.site) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                flying.remove(&self.site);
            }
        }
    }
}

impl Documents {
    /// Whether `url`'s client stands (fetched and judged within [`DOCUMENT_TTL`]).
    fn stands(&self, url: &str) -> bool {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.get(url).is_some_and(|until| *until > Instant::now())
    }

    /// A place for one fetch from `site`, within the totals; `None` when they are spent.
    fn fly(&self, site: &str) -> Option<Flight<'_>> {
        let mut flying = self.flying.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = flying.values().sum();
        let here = flying.get(site).copied().unwrap_or(0);
        if total >= MAX_CONCURRENT_FETCHES || here >= MAX_FETCHES_PER_SITE {
            return None;
        }
        *flying.entry(site.to_owned()).or_insert(0) += 1;
        Some(Flight {
            flying: &self.flying,
            site: site.to_owned(),
        })
    }

    /// `url`'s client stands for [`DOCUMENT_TTL`] when `commit` is true; `false` when the held set is full.
    fn hold(&self, url: &str, commit: bool) -> bool {
        let now = Instant::now();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.len() >= MAX_CACHED_DOCUMENTS && !held.contains_key(url) {
            held.retain(|_, until| *until > now);
            if held.len() >= MAX_CACHED_DOCUMENTS {
                return false;
            }
        }
        if commit {
            held.insert(url.to_owned(), now + DOCUMENT_TTL);
        }
        true
    }
}

/// Whether `client_id` names a metadata document (rc1's `is_cimd_client_id`): an `https` URL of visible ASCII, no
/// fragment, query, userinfo, percent-escape or dot segment, a path, and a host that is not a number unless an IPv4
/// address.
pub(super) fn is_document_url(client_id: &str) -> bool {
    if client_id.len() > MAX_CLIENT_ID_URL_BYTES
        || !client_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || client_id.contains('#')
    {
        return false;
    }
    let Some(rest) = client_id.strip_prefix("https://") else {
        return false;
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.is_empty()
        || authority.contains(['@', '\\', '%'])
        || !path.starts_with('/')
        || path.contains('?')
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    !host.is_empty()
        && (host.contains(':')
            || !ends_in_a_number(host)
            || host.parse::<std::net::Ipv4Addr>().is_ok())
}

fn ends_in_a_number(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    match host.rsplit('.').next() {
        None | Some("") => false,
        Some(last) => match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
            Some(hex) => hex.chars().all(|c| c.is_ascii_hexdigit()),
            None => last.chars().all(|c| c.is_ascii_digit()),
        },
    }
}

fn is_absolute_uri(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else {
        return false;
    };
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && value
            .bytes()
            .all(|b| b != b'#' && (0x21..=0x7e).contains(&b))
}

/// The client a fetched document describes, judged in rc1's words.
fn materialize(url: &str, body: &[u8], ceiling: &ScopeSet) -> Result<Client, String> {
    use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};
    let doc = json::parse_value(body).map_err(|e| format!("not JSON: {e}"))?;
    if doc.as_object().is_none() {
        return Err("the document is not a JSON object".to_owned());
    }
    match doc.get("client_id").and_then(Value::as_str) {
        Some(id) if id == url => {}
        Some(id) => {
            return Err(format!(
                "the document's client_id `{id}` is not the URL it was fetched from"
            ))
        }
        None => return Err("the document carries no client_id member".to_owned()),
    }
    for member in [
        "client_secret",
        "client_secret_expires_at",
        "jwks",
        "jwks_uri",
    ] {
        if doc.get(member).is_some() {
            return Err(format!(
                "the document carries `{member}`; a metadata-document client is public by construction"
            ));
        }
    }
    let listed = doc.get("redirect_uris").and_then(Value::as_array);
    let listed = listed
        .filter(|list| !list.is_empty())
        .ok_or("the document carries no redirect_uris")?;
    if listed.len() > oauth_as::registration::MAX_REGISTERED_REDIRECT_URIS {
        return Err(format!(
            "the document carries more than {} redirect_uris",
            oauth_as::registration::MAX_REGISTERED_REDIRECT_URIS
        ));
    }
    let mut redirect_uris = Vec::with_capacity(listed.len());
    for uri in listed.iter() {
        let uri = uri
            .as_str()
            .filter(|s| is_absolute_uri(s))
            .ok_or("redirect_uris entries must be absolute, fragment-free URIs")?;
        let authority = uri
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or_default());
        if uri.contains('\\') || authority.is_some_and(|a| a.contains('@')) {
            return Err("redirect_uris entries carry no backslash and no userinfo".to_owned());
        }
        if !super::policy::safe_redirect(uri) {
            return Err(
                "redirect_uris entries must use HTTPS, loopback HTTP, or a reverse-domain private-use scheme"
                    .to_owned(),
            );
        }
        redirect_uris.push(uri.to_owned());
    }
    match doc.get("token_endpoint_auth_method").and_then(Value::as_str) {
        None | Some("none") => {}
        Some(other) => {
            return Err(format!(
                "token_endpoint_auth_method `{other}` is not `none`; a metadata-document client is public by \
                 construction"
            ))
        }
    }
    let grant_types = match doc.get("grant_types") {
        None => vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        Some(value) => {
            let Some(list) = value.as_array() else {
                return Err("grant_types is not an array".to_owned());
            };
            let mut grants = Vec::new();
            for grant in list.iter() {
                match grant.as_str() {
                    Some("authorization_code") => grants.push(GrantType::AuthorizationCode),
                    Some("refresh_token") => grants.push(GrantType::RefreshToken),
                    Some(other) => {
                        return Err(format!(
                            "grant_type `{other}` is not available to a self-identified client"
                        ))
                    }
                    None => return Err("grant_types entries must be strings".to_owned()),
                }
            }
            grants
        }
    };
    let name = doc.get("client_name").and_then(Value::as_str);
    if name.is_some_and(super::policy::impersonates) {
        return Err("the document's client_name impersonates this deployment".to_owned());
    }
    let default_scopes = match doc.get("scope") {
        None => ceiling.clone(),
        Some(v) => {
            let scope = v.as_str().ok_or("the document's scope must be a string")?;
            let requested = ScopeSet::from_tokens(scope.split_ascii_whitespace())
                .map_err(|e| format!("the document's scope is not a scope list: {e}"))?;
            if !requested.is_subset(ceiling) {
                return Err(format!(
                    "the document requests scope `{scope}` outside the operator's default_grant ceiling"
                ));
            }
            requested
        }
    };
    Ok(Client {
        client_id: ClientId::new(url),
        auth: ClientAuth::Public,
        grant_types,
        redirect_uris,
        allowed_scopes: ceiling.clone(),
        default_scopes,
        name: name.map(str::to_owned),
        registration: None,
    })
}

/// Makes `url`'s client known to `server` when it names a metadata document that is not standing: fetched over
/// `egress` within [`FETCH_TIMEOUT`], judged, then kept. Says why it did not, at debug only (`debug`).
pub(super) async fn resolve(
    documents: &Documents,
    egress: Option<&(Arc<Transport>, Arc<Outbound>)>,
    server: &super::Server,
    ceiling: &ScopeSet,
    url: &str,
    debug: bool,
) {
    let say = |why: &str| {
        if debug {
            eprintln!(
                "DEBUG busbar: core issuer: the client metadata document was not taken; the client is unknown: {why}"
            );
        }
    };
    if !is_document_url(url) || documents.stands(url) {
        return;
    }
    let Some((transport, outbound)) = egress else {
        return say("no client transport is open to fetch it");
    };
    let site = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', ':']).next())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let Some(_flight) = documents.fly(&site) else {
        return say("every fetch allowed for this site or in total is in flight");
    };
    let asked = Fetch {
        method: "GET",
        url,
        headers: Records::new(&[]),
        body: &[],
        max_body: MAX_DOCUMENT_BYTES,
        status_only: false,
        reach: busbar_host::egress::Reach::Public,
        plaintext: false,
    };
    let fetched = tokio::time::timeout(FETCH_TIMEOUT, fetch(transport, outbound, asked)).await;
    let fetched = match fetched {
        Ok(Ok(fetched)) => fetched,
        Ok(Err(e)) => return say(&format!("the fetch was refused or failed ({e:?})")),
        Err(_) => return say("the fetch's deadline passed"),
    };
    match fetched.status {
        200..=299 => {}
        s @ 300..=399 => return say(&format!("it answered HTTP {s}, a redirect; a client metadata document is served at its client_id and is never followed elsewhere")),
        s => return say(&format!("it answered HTTP {s}")),
    }
    let client = match materialize(url, &fetched.body, ceiling) {
        Ok(client) => client,
        Err(why) => return say(&why),
    };
    if !documents.hold(url, false) {
        return say("the held documents are full");
    }
    if let Err(e) = server.register_client(client).await {
        return say(&format!("the client was not kept: {e}"));
    }
    let _ = documents.hold(url, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_string_scope_is_rejected_instead_of_granting_full_ceiling() {
        let ceiling = ScopeSet::from_tokens(["read", "write"]).expect("valid ceiling");
        let url = "https://client.example/meta.json";
        for body in [
            br#"{"client_id":"https://client.example/meta.json","redirect_uris":["https://client.example/cb"],"scope":123}"#.as_slice(),
            br#"{"client_id":"https://client.example/meta.json","redirect_uris":["https://client.example/cb"],"scope":null}"#.as_slice(),
        ] {
            assert!(materialize(url, body, &ceiling).is_err());
        }
    }
}
