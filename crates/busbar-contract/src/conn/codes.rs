// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Connection and egress numbers and field predicates.
//!
//! These names are core's own. The egress classes, direction, keep-mode, dial-pin and failure-cause
//! numbers and the response-field predicates are defined here, moved out of the old plugin
//! interface folder `abi/` (`abi::host::conn::connector`). Nothing here is part of the plugin
//! interface.

/// A need's `egress_class`: the connector's default class.
pub const EGRESS_DEFAULT: u32 = busbar_plugin_sdk::need::egress::DEFAULT;
/// A need's `egress_class` `provider`: upstreams a plane reaches — the allow-list, and cloud
pub const EGRESS_PROVIDER: u32 = busbar_plugin_sdk::need::egress::PROVIDER;
/// A need's `egress_class` `operator-infrastructure`: databases, secret services, directories —
///
/// The class is a property of a CONFIG-DECLARED target, never a plugin's choice: a plane's JUDGE
/// refuses it (BUSBAR-6014), and a need over a FRAMED transport in this class must
/// name its target from config (`target_from`) or it is refused at declaration (BUSBAR-6017). A
/// CARRIER need (`tcp`, `unix`) in this class without `target_from` is DEPRECATED: honoured in
/// 1.6.x, refused from 1.7.0.
pub const EGRESS_OPERATOR_INFRASTRUCTURE: u32 =
    busbar_plugin_sdk::need::egress::OPERATOR_INFRASTRUCTURE;
/// A need's `egress_class` `open-web`: public destinations over a secure connection only.
pub const EGRESS_OPEN_WEB: u32 = busbar_plugin_sdk::need::egress::OPEN_WEB;
/// A need's `egress_class` `loopback-allowed`: a secure connection, or plaintext to loopback; the
pub const EGRESS_LOOPBACK_ALLOWED: u32 = busbar_plugin_sdk::need::egress::LOOPBACK_ALLOWED;

/// A need's `direction`: the plugin is reached (it listens).
pub const DIRECTION_INBOUND: u32 = 1;
/// A need's `direction`: the plugin reaches out (it dials).
pub const DIRECTION_OUTBOUND: u32 = 2;

/// A need's `keep_mode`: only the fields its `keep_response_headers` names cross.
pub const KEEP_NAMED: u32 = 0;

/// A need's `keep_mode`: every response head field crosses but the kernel's [`ALWAYS_DENIED`] and
pub const KEEP_ALL_EXCEPT_DENIED: u32 = 1;

/// What [`KEEP_ALL_EXCEPT_DENIED`] always strips, the kernel's list: every hop-by-hop field
pub const ALWAYS_DENIED: &[&str] = &["content-length", "content-encoding"];

/// `keeps_response_field` over the lists as the caller holds them (`String`s or `&str`s).
#[must_use]
pub fn keeps_response_field_of<'a>(
    mode: u32,
    kept: &[impl AsRef<str>],
    denied: &[impl AsRef<str>],
    name: &str,
    nominated: impl IntoIterator<Item = &'a [u8]>,
) -> bool {
    let allowed = match mode {
        KEEP_NAMED => {
            kept.iter().any(|k| k.as_ref() == name)
                && !NEVER_KEPT.contains(&name)
                && !is_stated_credential_field(name)
        }
        KEEP_ALL_EXCEPT_DENIED => {
            !ALWAYS_DENIED.contains(&name)
                && !NEVER_KEPT.contains(&name)
                && !is_stated_credential_field(name)
                && !denied.iter().any(|d| d.as_ref() == name)
        }
        _ => false,
    };
    allowed && !crate::transport::fields::hop_by_hop(name, nominated)
}

/// The response head fields no `KEEP_NAMED` keep list may name: hop-by-hop fields (the connection's, not the
/// message's) and core's own credential fields. Core names no other credential field: the fields a client of the
/// distribution presents a credential in are its packaging data, stated once per process by the composition root
/// before any configuration is read ([`state_credential_fields`]), and refused a keep list beside these
/// ([`is_stated_credential_field`]) in every build, whatever planes it links.
/// `KEEP_ALL_EXCEPT_DENIED` strips these and the stated fields too (busbar#481: a credential field never crosses to a
/// plugin in either mode, no opt-in), beside hop-by-hop fields, `ALWAYS_DENIED` and the plugin's deny list.
pub const NEVER_KEPT: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "authorization",
    "proxy-authorization",
    "proxy-authenticate",
    "cookie",
    "set-cookie",
];

/// The client credential fields the distribution states ([`state_credential_fields`]): one list per process,
/// set once, never withdrawn, never empty once stated.
static STATED_CREDENTIAL_FIELDS: std::sync::OnceLock<Box<[Box<str>]>> = std::sync::OnceLock::new();

/// No field stated yet.
const NONE_STATED: &[Box<str>] = &[];

/// State the request head fields, beyond core's own, a client of this distribution presents a credential in:
/// the composition root's packaging data, stated once at assembly, before any configuration is read or any
/// listener serves, in every build whatever planes it links. Stating the same list again is a no-op.
///
/// # Errors
/// Refused (the process does not start): an empty list (never an empty set), a name that is not a lowercase
/// header field name, a list that differs from the one already stated.
pub fn state_credential_fields<'a>(
    fields: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut stated: Vec<Box<str>> = Vec::new();
    for field in fields {
        let legal = !field.is_empty()
            && field
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !legal {
            return Err(format!(
                "the stated client credential field `{field}` is not a lowercase header field name"
            ));
        }
        if !stated.iter().any(|known| &**known == field) {
            stated.push(Box::from(field));
        }
    }
    if stated.is_empty() {
        return Err(
            "this build states no client credential field: a build withholds the list its packaging \
             states, never an empty one"
                .to_owned(),
        );
    }
    let stated: Box<[Box<str>]> = stated.into_boxed_slice();
    let held = STATED_CREDENTIAL_FIELDS.get_or_init(|| stated.clone());
    if *held == stated {
        Ok(())
    } else {
        Err("the client credential fields were stated already, as a different list".to_owned())
    }
}

/// The client credential fields the distribution stated ([`state_credential_fields`]); none before it states them.
#[must_use]
pub fn stated_credential_fields() -> &'static [Box<str>] {
    STATED_CREDENTIAL_FIELDS
        .get()
        .map_or(NONE_STATED, |fields| &**fields)
}

/// Whether `name` is one of the client credential fields the distribution stated, in any case.
#[must_use]
pub fn is_stated_credential_field(name: &str) -> bool {
    stated_credential_fields()
        .iter()
        .any(|field| field.eq_ignore_ascii_case(name))
}

/// The separator between the addresses of [`EstablishIn::within`].
pub const WITHIN_SEPARATOR: &str = ",";

/// THE REQUEST FIELD BY WHICH A PLUGIN PINS A REQUEST'S DIAL (SEC-8F1), the request-path twin of
pub const WITHIN_REQUEST_FIELD: &str = "busbar-dial-within";

/// Whether the request field `name` is [`WITHIN_REQUEST_FIELD`] (a field name compares
#[must_use]
pub fn is_within_field(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(WITHIN_REQUEST_FIELD.as_bytes())
}

/// The address set a [`WITHIN_REQUEST_FIELD`] value states: `None` when an entry is not an IP
/// literal (an empty entry included); an empty value is `Some` of an empty set (no pin).
#[must_use]
pub fn within_of(value: &[u8]) -> Option<Vec<std::net::IpAddr>> {
    let text = std::str::from_utf8(value).ok()?;
    if text.trim().is_empty() {
        return Some(Vec::new());
    }
    text.split(WITHIN_SEPARATOR)
        .map(str::trim)
        .map(|a| a.parse().ok())
        .collect()
}

/// `ServiceOut::value` on a failure: the socket's open failed; `error` is the socket's error.
pub const CAUSE_CONNECT: u64 = 1;
/// `ServiceOut::value` on a failure: connection security failed; `error` is its own error.
pub const CAUSE_SECURITY: u64 = 2;
/// `ServiceOut::value` on a failure: the open connection failed; `error` is the socket's error.
pub const CAUSE_EXCHANGE: u64 = 3;
/// `ServiceOut::value` on a failure: a deadline the host keeps passed.
pub const CAUSE_DEADLINE: u64 = 4;
/// `ServiceOut::value` on a failure: the open connection's framer failed it; `error` is its own.
pub const CAUSE_FRAMER: u64 = 5;
/// On a failure: the operator's egress proxy failed or refused the tunnel (its host unreachable, its
/// own TLS, its answer to CONNECT). The proxy's, never a provider's: no breaker is charged for it.
/// Core's own numbering, never lowered to the plugin interface.
pub const CAUSE_PROXY: u64 = 9;
