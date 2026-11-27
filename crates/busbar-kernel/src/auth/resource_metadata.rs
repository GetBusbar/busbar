// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PROTECTED-RESOURCE METADATA CORE SERVES (RFC 9728) for a plane seat bound to an audience
//! under its public URL (D6: the operator's written audience, or `<public_url><mount>` for a plane
//! that states D_MOUNT). The resource is core's binding, never the plane's, so its discovery
//! document and the 401 challenge naming it are core's too: no plane states a route or a challenge
//! for them.
//!
//! The document is published where the plane's own challenges always named it: under the seat's
//! public URL, at the well-known string followed by the resource's path below that URL
//! (`{public_url}/.well-known/<declared name><path>`, RFC 9728 section 3.1 for a public URL that
//! is an origin), which is also the URL `min3_boot::declared_audience` reads a resource
//! from. An audience that is not under the seat's public URL is published by whoever serves that
//! origin: core serves no document for it and writes no challenge naming one.
//!
//! The well-known name itself (the RFC 8615 suffix after `/.well-known/`) is the protocol's word,
//! not core's: the issuer crate that serves the protocol declares it once at the composition root
//! ([`declare`]; the issuer entry's `resource_paths:`). Until one is declared core serves no
//! document and writes no challenge naming one.

use std::sync::OnceLock;

/// RFC 8615: the path prefix every well-known URI string starts with.
const WELL_KNOWN_PREFIX: &str = "/.well-known/";

/// The declared well-known string (`/.well-known/<name>`), set once by [`declare`].
static WELL_KNOWN: OnceLock<Box<str>> = OnceLock::new();

/// Declare the RFC 9728 section 3.1 well-known name a protected resource's metadata is published
/// under (the suffix after `/.well-known/`), once, at the composition root, by the issuer crate
/// that serves the protocol. Declaring the same name again is a no-op; `false` when another name
/// was already declared, or `name` is empty or holds a byte a path segment cannot carry.
pub fn declare(name: &str) -> bool {
    if name.is_empty() || !quotable(name) || name.contains('/') {
        return false;
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once, at the composition root (OnceLock), not per request: bounded by the declared well-known name"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "once, at the composition root (OnceLock), not per request: bounded by the declared well-known name"
        )
    )]
    let declared = WELL_KNOWN.get_or_init(|| format!("{WELL_KNOWN_PREFIX}{name}").into_boxed_str());
    declared.strip_prefix(WELL_KNOWN_PREFIX) == Some(name)
}

/// The declared well-known URI string (`/.well-known/<name>`, RFC 9728 section 3.1) a protected
/// resource's metadata is published under. `None` until [`declare`] named one.
pub fn well_known() -> Option<&'static str> {
    WELL_KNOWN.get().map(|declared| &**declared)
}

/// The listener path of the document for the resource `audience` of a seat whose public URL is
/// `public_url`: [`well_known`] followed by the audience's path below that URL. `None` when no
/// well-known name is declared, or the audience is not that URL or a path below it, or holds a
/// byte that is neither a path byte nor quotable in a challenge (a query, a fragment, a quote, a
/// backslash, a space or a control).
pub fn path(audience: &str, public_url: &str) -> Option<String> {
    let base = public_url.trim_end_matches('/');
    let authority = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))?;
    if authority.is_empty() || authority.starts_with('/') || !quotable(base) {
        return None;
    }
    let rest = audience.strip_prefix(base)?;
    let rest = if rest == "/" { "" } else { rest };
    if !(rest.is_empty() || rest.starts_with('/')) || !quotable(rest) {
        return None;
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "at route bind (NativeDataRoute::bind, listener plan or reload) and the root metadata mount, not per request: bounded by the configured public URL and the seat's configured audience"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "at route bind (NativeDataRoute::bind, listener plan or reload) and the root metadata mount, not per request: bounded by the configured public URL and the seat's configured audience"
        )
    )]
    Some(format!("{}{rest}", well_known()?))
}

/// The origin (`scheme://authority`) of the http(s) resource identifier `resource`: what a seat
/// bound to that resource and given no public URL publishes under, so the document's URL is the
/// resource's own with [`well_known`] inserted between its authority and its path (RFC 9728
/// section 3.1). `None` for a resource that is not http(s) or names no authority.
pub fn origin(resource: &str) -> Option<&str> {
    let scheme = ["https://", "http://"]
        .into_iter()
        .find(|scheme| resource.starts_with(scheme))?
        .len();
    let end = resource[scheme..]
        .find(['/', '?', '#'])
        .map_or(resource.len(), |at| scheme + at);
    (end > scheme).then(|| &resource[..end])
}

/// Whether every byte of `text` is a visible ASCII byte a quoted header parameter carries and a
/// URL path keeps: no space, control, quote, backslash, query or fragment.
fn quotable(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'?' | b'#'))
}

/// The `WWW-Authenticate` text of a 401 on a route bound to `audience`, naming the document core
/// serves for it (RFC 6750 section 3, RFC 9728 section 5.1): `Bearer resource_metadata="<url>"`.
/// `None` where core serves none ([`path`]): no public URL, no audience, or an audience under
/// another URL.
pub fn challenge(public_url: Option<&str>, audience: Option<&str>) -> Option<Box<str>> {
    let public_url = public_url?;
    let path = path(audience?, public_url)?;
    let base = public_url.trim_end_matches('/');
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "at route bind (NativeDataRoute::bind, listener plan or reload), not per request: the challenge is built once per route, bounded by the configured public URL and audience"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "at route bind (NativeDataRoute::bind, listener plan or reload), not per request: the challenge is built once per route, bounded by the configured public URL and audience"
        )
    )]
    Some(format!("Bearer resource_metadata=\"{base}{path}\"").into_boxed_str())
}

/// The document's JSON (RFC 9728 section 2): `resource`, exactly the audience the seat is bound to
/// (section 3.3); `authorization_servers`, the issuers core knows mint credentials for it, omitted
/// when there are none (OPTIONAL); `bearer_methods_supported`, the `Authorization` header alone,
/// the only place core reads a bearer.
pub fn document(resource: &str, authorization_servers: &[&str]) -> Option<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Document<'a> {
        resource: &'a str,
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        authorization_servers: &'a [&'a str],
        bearer_methods_supported: [&'static str; 1],
    }
    busbar_contract::json::to_vec(&Document {
        resource,
        authorization_servers,
        bearer_methods_supported: ["header"],
    })
    .ok()
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/resource_metadata_tests.rs"]
mod tests;
