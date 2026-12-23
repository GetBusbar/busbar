// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Client ID metadata documents (CIMD): fetches, validates, and caches HTTPS JSON client descriptors.
//!
//! Fetches use public egress only (no private addresses, no redirects, 5 KiB max) and hold valid
//! clients in memory for 5 minutes, never in the store; fetch or validation failures leave the client unknown.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use busbar_host::kinds::Transport;
use busbar_host::needs::{fetch, Fetch};
use busbar_host::tls::Outbound;
use busbar_plugin_sdk::records::Records;
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::grant::GrantType;
use oauth_as::scope::ScopeSet;
use tokio::sync::OnceCell;

const MAX_DOCUMENT_BYTES: u64 = 5 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const DOCUMENT_TTL: Duration = Duration::from_secs(300);
const MAX_CACHED_DOCUMENTS: usize = 1024;
const MAX_CONCURRENT_FETCHES: usize = 16;
const MAX_FETCHES_PER_SITE: usize = 2;
const MAX_CLIENT_ID_URL_BYTES: usize = 2048;

/// What came of asking for a client by its id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Found {
    /// Its document stands, or its id names no document.
    Known,
    /// Its document did not stand, so the client is unknown.
    Unknown,
    /// The document was not asked for: a fetch or registration limit is reached. The caller may ask again.
    Busy,
}

/// Clients held by document URL (until when), in-flight fetch counts by host, and the fetch running for each URL.
#[derive(Default)]
pub(super) struct Documents {
    held: Mutex<HashMap<String, (Instant, Arc<Client>)>>,
    flying: Mutex<HashMap<String, usize>>,
    asked: Mutex<HashMap<String, Weak<OnceCell<Found>>>>,
}

/// RAII guard releasing an in-flight fetch slot on drop.
pub(super) struct Flight<'d> {
    flying: &'d Mutex<HashMap<String, usize>>,
    site: String,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut flying = crate::lock_of(self.flying);
        if let Some(n) = flying.get_mut(&self.site) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                flying.remove(&self.site);
            }
        }
    }
}

impl Documents {
    fn stands(&self, url: &str) -> bool {
        let held = crate::lock_of(&self.held);
        held.get(url)
            .is_some_and(|(until, _)| *until > Instant::now())
    }

    /// The client held for `url`, due for another fetch or not: each request has its document judged first.
    pub(super) fn client(&self, url: &str) -> Option<Arc<Client>> {
        let held = crate::lock_of(&self.held);
        held.get(url).map(|(_, client)| Arc::clone(client))
    }

    busbar_engine::impl_one! {
        /// Runs `fetch` for `url`, or waits for the one already running and shares its answer.
        pub(super) async fn once(&self, url: &str, fetch: impl Future<Output = Found>) -> Found { let running = { let mut asked = crate::lock_of(&self.asked); match asked.get(url).and_then(Weak::upgrade) { Some(running) => running, None => { asked.retain(|_, fetch| fetch.strong_count() > 0); let running = Arc::new(OnceCell::new()); asked.insert(url.to_owned(), Arc::downgrade(&running)); running } } }; *running.get_or_init(|| fetch).await }
    }

    /// Reserves an in-flight fetch slot for `site`; returns `None` when global or per-host caps are reached.
    pub(super) fn fly(&self, site: &str) -> Option<Flight<'_>> {
        let mut flying = crate::lock_of(&self.flying);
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

    /// Holds `client` for [`DOCUMENT_TTL`]; a full table drops its expired entries, else the one expiring first.
    pub(super) fn hold(&self, url: &str, client: Arc<Client>) {
        let now = Instant::now();
        let mut held = crate::lock_of(&self.held);
        if held.len() >= MAX_CACHED_DOCUMENTS && !held.contains_key(url) {
            let first = held.iter().min_by_key(|(_, (until, _))| *until);
            let first = first.map(|(url, _)| url.clone()).unwrap_or_default();
            held.remove(&first);
            held.retain(|_, (until, _)| *until > now);
        }
        held.insert(url.to_owned(), (now + DOCUMENT_TTL, client));
    }
}

/// The lowercased host of an `https` URL without its port; a bracketed IPv6 literal is kept whole.
fn site_of(url: &str) -> String {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, _) = match authority.split_once(']') {
        Some(v6) => v6,
        None => authority.split_once(':').unwrap_or((authority, "")),
    };
    host.to_ascii_lowercase()
}

/// Returns whether `client_id` is a valid CIMD `https` URL (visible ASCII, path required,
/// no query/fragment/userinfo/percent-escapes/dot-segments, non-numeric host unless IPv4).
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
        || path.contains(['?', '%'])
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

fn materialize(url: &str, body: &[u8], ceiling: &ScopeSet) -> Result<Client, String> {
    use busbar_plugin_sdk::json::{self, Value};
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
    let max = oauth_as::registration::MAX_REGISTERED_REDIRECT_URIS;
    if listed.len() > max {
        let why = format!("the document carries more than {max} redirect_uris");
        return Err(why);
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

/// The debug line saying why a document was not taken. The reason may quote the document, so it is escaped.
pub(super) fn refusal(why: &str) -> String {
    format!(
        "DEBUG busbar: core issuer: the client metadata document was not taken: {}",
        why.escape_debug()
    )
}

busbar_engine::impl_one! {
    /// Fetches, validates, and holds a CIMD client if `url` is a document URL not currently held. `admitted` is asked
    /// before the first fetch of a URL. A document that does not stand leaves the client unknown even when an earlier
    /// one is held.
    pub(super) async fn resolve(documents: &Documents, egress: Option<&(Arc<Transport>, Arc<Outbound>)>, ceiling: &ScopeSet, url: &str, admitted: impl FnOnce() -> bool, debug: bool) -> Found { if !is_document_url(url) || documents.stands(url) { return Found::Known; } let judged = async { let (found, why) = match fetched(documents, egress, ceiling, url, admitted).await { Ok(client) => { documents.hold(url, Arc::new(client)); return Found::Known; } Err(refused) => refused, }; if debug { busbar_host::say!(0, "{}", refusal(&why)); } found }; documents.once(url, Box::pin(judged)).await }
    async fn fetched(documents: &Documents, egress: Option<&(Arc<Transport>, Arc<Outbound>)>, ceiling: &ScopeSet, url: &str, admitted: impl FnOnce() -> bool) -> Result<Client, (Found, String)> { let unknown = |why: String| (Found::Unknown, why); let busy = |why: &str| (Found::Busy, why.to_owned()); let Some((transport, outbound)) = egress else { return Err(unknown("no client transport is open to fetch it".to_owned())); }; let Some(_flight) = documents.fly(&site_of(url)) else { return Err(busy("every fetch allowed for this site or in total is in flight")); }; if documents.client(url).is_none() && !admitted() { return Err(busy("its source named too many new clients")); } let asked = Fetch { method: "GET", url, headers: Records::new(&[]), body: &[], max_body: MAX_DOCUMENT_BYTES, status_only: false, reach: busbar_host::egress::Reach::Public, plaintext: false, }; let fetched = tokio::time::timeout(FETCH_TIMEOUT, fetch(transport, outbound, asked)).await; let fetched = fetched.map_err(|_| unknown("the fetch's deadline passed".to_owned()))?.map_err(|e| unknown(format!("the fetch was refused or failed ({e:?})")))?; match fetched.status { 200..=299 => materialize(url, &fetched.body, ceiling).map_err(unknown), s @ 300..=399 => Err(unknown(format!("it answered HTTP {s}, a redirect; a client metadata document is served at its client_id and is never followed elsewhere"))), s => Err(unknown(format!("it answered HTTP {s}"))), } }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Arc<Client> {
        let url = "https://client.example/meta.json";
        let body = br#"{"client_id":"https://client.example/meta.json","redirect_uris":["https://client.example/cb"]}"#;
        Arc::new(materialize(url, body, &ScopeSet::empty()).expect("a client"))
    }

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

    #[test]
    fn a_full_document_table_drops_the_entry_expiring_first() {
        let documents = Documents::default();
        let soon = Instant::now() + Duration::from_secs(60);
        let id = |n: usize| format!("https://host.example/{n}");
        for n in 0..MAX_CACHED_DOCUMENTS {
            let until = soon + Duration::from_secs(u64::try_from(n).expect("small"));
            crate::lock_of(&documents.held).insert(id(n), (until, client()));
        }
        documents.hold("https://host.example/new", client());
        assert!(documents.stands("https://host.example/new"));
        assert!(!documents.stands(&id(0)));
        assert!(documents.stands(&id(1)));
        assert_eq!(crate::lock_of(&documents.held).len(), MAX_CACHED_DOCUMENTS);
    }

    #[test]
    fn a_fetch_site_is_the_host_without_its_port() {
        let v6 = |tail: &str| site_of(&format!("https://[2001:db8::{tail}"));
        assert_ne!(v6("1]/a"), v6("2]/a"));
        assert_eq!(v6("1]:8443/a"), v6("1]/b"));
        assert_eq!(site_of("https://Host.example:8443/a"), "host.example");
        assert_eq!(site_of("https://host.example/a:b"), "host.example");
    }

    #[test]
    fn fix1_a_percent_escape_is_never_part_of_a_document_url() {
        assert!(!is_document_url("https://host.example/a/%2e%2e/doc"));
        assert!(!is_document_url("https://host.example/%2E/doc"));
        assert!(is_document_url("https://host.example/a/doc.json"));
    }
}
