// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A 1.5.5 server registration's upstream credential, carried into core's own form (IF §12.18
//! upstream bindings). 1.5.5 wrote it on the registration in its plane's words:
//!
//! - `token_exchange: {token_url, subject_token, subject_token_type?}` with `aud:` as the RFC 8707
//!   resource the exchanged token is bound to, which is `auth: {token_exchange: {token_url,
//!   subject_token, subject_token_type?, resource: <aud>}}`;
//! - the delegated-login block `<DELEGATED>: {issuer, resource, client_id, redirect_uri,
//!   authorization_endpoint, token_endpoint,
//!   scopes?}` under an effective `upstream_credentials: connection`, which is `auth: {connection:
//!   <that block>}` (its `aud:`, when written, is the same resource and goes with it).
//!
//! Core keeps the credential, its cache and the caller's grants, so core converts these keys and
//! carries every refusal 1.5.5's plane made of them; the plane is handed a registration that already
//! holds core's `auth` and judges only its protocol policy. Each refusal names its place and never a
//! value (URLs and references stay out of the text). Decided on the resolved document, as 1.5.5
//! decided it; written from the template tree, so a reference stays a reference. A current section
//! (`format:` written) is the plane's and is left as written.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::{escape_control, remove_kept, SERVER_SECTION_MEMBERS};
use crate::Refusal;

/// The 1.5.5 section of server registrations.
const SECTION: &str = "tools";
/// The registration keys this step converts, and core's key they become.
const EXCHANGE: &str = "token_exchange";
const DELEGATED: &str = "oauth";
const AUD: &str = "aud";
const AUTH: &str = "auth";
/// The outbound credential mode, on a registration and as the section default.
const CREDENTIALS: &str = "upstream_credentials";
/// The keys of a 1.5.5 `token_exchange:`, in the order core's form writes them.
const EXCHANGE_KEYS: [&str; 3] = ["token_url", "subject_token", "subject_token_type"];
/// The required text keys of a 1.5.5 delegated-login block, and its one optional list.
const DELEGATED_TEXT: [&str; 6] = [
    "issuer",
    "resource",
    "client_id",
    "redirect_uri",
    "authorization_endpoint",
    "token_endpoint",
];
const DELEGATED_SCOPES: &str = "scopes";

/// A 1.5.5 `upstream_credentials` word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Own,
    Passthrough,
    Connection,
}

/// The mode `value` states; `None` when absent, null or not a word of the grammar (the strict parse
/// that reads the section refuses that one).
fn mode(value: Option<&Value>) -> Option<Mode> {
    match value?.as_str()? {
        "own" => Some(Mode::Own),
        "passthrough" => Some(Mode::Passthrough),
        "connection" => Some(Mode::Connection),
        _ => None,
    }
}

/// `value` unless it is null.
fn stated(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null())
}

/// Convert every 1.5.5 registration's `token_exchange:`/`aud:` and delegated-login block into core's `auth`.
/// The whole section is judged before anything is written, so a refusal leaves the input intact.
///
/// # Errors
/// [`Refusal::Config`] with the refusal 1.5.5's plane made of the same registration.
pub(crate) fn carry(
    root: &mut Pairs,
    resolved: &Value,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let section = resolved.at(SECTION);
    let Some(members) = section.as_mapping() else {
        return Ok(());
    };
    if members.contains_key("format") {
        return Ok(());
    }
    let registrations: Vec<(&str, &Value)> = members
        .iter()
        .filter_map(|(name, def)| {
            let name = name.as_str()?;
            (!SERVER_SECTION_MEMBERS.contains(&name) && def.is_mapping()).then_some((name, def))
        })
        .collect();
    let default = mode(stated(section.get(CREDENTIALS)));

    for (name, def) in &registrations {
        judge_registration(name, def).map_err(Refusal::Config)?;
    }
    if default == Some(Mode::Passthrough) {
        fn own(def: &Value) -> bool {
            stated(def.get(CREDENTIALS)).is_some()
        }
        let lent: Vec<&str> = registrations
            .iter()
            .filter(|(_, def)| !own(def))
            .map(|(name, _)| *name)
            .collect();
        let exchanging: Vec<&str> = registrations
            .iter()
            .filter(|(_, def)| !own(def) && stated(def.get(EXCHANGE)).is_some())
            .map(|(name, _)| *name)
            .collect();
        return Err(Refusal::Config(refuse_section_passthrough(
            &lent,
            &exchanging,
        )));
    }
    for (name, def) in &registrations {
        let effective = mode(stated(def.get(CREDENTIALS))).or(default);
        judge_connection(name, def, effective).map_err(Refusal::Config)?;
    }

    let converting: Vec<&str> = registrations
        .iter()
        .filter(|(_, def)| {
            stated(def.get(EXCHANGE)).is_some() || stated(def.get(DELEGATED)).is_some()
        })
        .map(|(name, _)| *name)
        .collect();
    for name in converting {
        convert(root, name, report)?;
    }
    Ok(())
}

/// The registration's own refusals: `passthrough`, the credential written twice, and its exchange.
fn judge_registration(name: &str, def: &Value) -> Result<(), String> {
    let at = format!("{SECTION}.{}", escape_control(name));
    let exchange = stated(def.get(EXCHANGE));
    let delegated = stated(def.get(DELEGATED));
    if mode(stated(def.get(CREDENTIALS))) == Some(Mode::Passthrough) {
        return Err(refuse_passthrough(&at, exchange.is_some()));
    }
    if (exchange.is_some() || delegated.is_some()) && stated(def.get(AUTH)).is_some() {
        return Err(format!(
            "{at}: `auth:` is written beside the 1.5.x `{EXCHANGE}:`/`{DELEGATED}:`, which 1.6.0 \
             reads as that same `auth:`; the upstream credential is written once: keep one"
        ));
    }
    let Some(exchange) = exchange else {
        return Ok(());
    };
    if spawns_child(def) {
        return Err(format!(
            "{at}: `token_exchange:` has no carrier on `transport: stdio` — a pipe has no header \
             block to put a bearer token in. Give the child its credential through `env:`, which \
             is the channel a child process actually reads one from."
        ));
    }
    let Some(fields) = exchange.as_mapping() else {
        return Err(format!(
            "{at}.token_exchange must be a mapping of `token_url`, `subject_token` and \
             `subject_token_type`"
        ));
    };
    if let Some(key) = fields
        .keys()
        .find(|key| !key.as_str().is_some_and(|key| EXCHANGE_KEYS.contains(&key)))
    {
        return Err(format!(
            "{at}.token_exchange.{} is not a key of `token_exchange`; the keys are `token_url`, \
             `subject_token` and `subject_token_type`",
            escape_control(key.as_str().unwrap_or("?"))
        ));
    }
    let Some(token_url) = exchange.get("token_url").and_then(Value::as_str) else {
        return Err(format!(
            "{at}: `token_exchange.token_url:` must name the authorization server's token endpoint"
        ));
    };
    if !(token_url.starts_with("https://") || http_to_loopback(token_url)) {
        return Err(format!(
            "{at}: `token_exchange.token_url:` must be https (it receives busbar's own subject \
             token); plaintext http is permitted only to a loopback host (`localhost`, \
             `127.0.0.1`, `[::1]`)"
        ));
    }
    if stated(exchange.get("subject_token")).is_none() {
        return Err(format!(
            "{at}: `token_exchange.subject_token:` must reference busbar's own token, the subject \
             of the exchange"
        ));
    }
    if stated(exchange.get("subject_token_type")).is_some_and(|kind| kind.as_str().is_none()) {
        return Err(format!(
            "{at}: `token_exchange.subject_token_type:` must be a token type URI"
        ));
    }
    let Some(aud) = stated(def.get(AUD)) else {
        return Err(format!(
            "{at}: `token_exchange:` requires `aud:` — the RFC 8707 resource indicator the \
             exchanged token is audience-bound to. A token minted for one upstream must not be \
             spendable at another."
        ));
    };
    if !aud.as_str().is_some_and(resource_indicator) {
        return Err(format!(
            "{at}: `aud:` is an RFC 8707 resource indicator and must be an absolute http(s) URI \
             without a fragment or userinfo"
        ));
    }
    Ok(())
}

/// The connection refusals under the registration's effective mode: the delegated-login block only with
/// `connection`, and `connection` only over HTTPS, without an exchange, with a valid delegated-login block whose
/// resource is the `aud:`.
fn judge_connection(name: &str, def: &Value, effective: Option<Mode>) -> Result<(), String> {
    let at = format!("{SECTION}.{}", escape_control(name));
    let delegated = stated(def.get(DELEGATED));
    if effective != Some(Mode::Connection) {
        return match delegated {
            Some(_) => Err(format!(
                "{at}: `{DELEGATED}:` requires effective `upstream_credentials: connection`"
            )),
            None => Ok(()),
        };
    }
    let url = def.get("url").and_then(Value::as_str).unwrap_or_default();
    if spawns_child(def) || !secure_url(url, false) {
        return Err(format!(
            "{at}: `upstream_credentials: connection` requires an HTTPS endpoint"
        ));
    }
    if stated(def.get(EXCHANGE)).is_some() {
        return Err(format!(
            "{at}: `upstream_credentials: connection` cannot be combined with `token_exchange:`"
        ));
    }
    let Some(delegated) = delegated else {
        return Err(format!(
            "{at}: `upstream_credentials: connection` requires `{DELEGATED}:` public registration metadata"
        ));
    };
    if !valid_delegated(delegated) {
        return Err(format!(
            "{at}: invalid `{DELEGATED}:` issuer, resource, redirect, client, endpoints or scope tokens"
        ));
    }
    if let Some(aud) = stated(def.get(AUD)) {
        if aud.as_str() != delegated.get("resource").and_then(Value::as_str) {
            return Err(format!(
                "{at}: `aud:` must exactly match `{DELEGATED}.resource:`"
            ));
        }
    }
    Ok(())
}

/// A 1.5.5 delegated-login block the plane accepted: exactly its keys, a nonempty client, a secure issuer
/// (no query), resource, redirect (https, or http to loopback) and both endpoints, and RFC 6749
/// scope tokens.
fn valid_delegated(delegated: &Value) -> bool {
    let Some(fields) = delegated.as_mapping() else {
        return false;
    };
    let known = |key: &str| DELEGATED_TEXT.contains(&key) || key == DELEGATED_SCOPES;
    if !fields.keys().all(|key| key.as_str().is_some_and(known)) {
        return false;
    }
    let text = |key: &str| delegated.get(key).and_then(Value::as_str);
    let (
        Some(issuer),
        Some(resource),
        Some(client_id),
        Some(redirect_uri),
        Some(authorization_endpoint),
        Some(token_endpoint),
    ) = (
        text("issuer"),
        text("resource"),
        text("client_id"),
        text("redirect_uri"),
        text("authorization_endpoint"),
        text("token_endpoint"),
    )
    else {
        return false;
    };
    let scopes = match stated(delegated.get(DELEGATED_SCOPES)) {
        None => true,
        Some(scopes) => scopes.as_sequence().is_some_and(|scopes| {
            scopes
                .iter()
                .all(|scope| scope.as_str().is_some_and(valid_scope))
        }),
    };
    !client_id.is_empty()
        && secure_url(issuer, false)
        && !has_query(issuer)
        && secure_url(resource, false)
        && secure_url(redirect_uri, true)
        && secure_url(authorization_endpoint, false)
        && secure_url(token_endpoint, false)
        && scopes
}

/// Move the registration's `token_exchange:` (with `aud:`) or delegated-login block into `auth`, where the
/// converted key stood, written from the template tree.
fn convert(root: &mut Pairs, name: &str, report: &mut Vec<String>) -> Result<(), Refusal> {
    let Some(Value::Map(section)) = root.get_key_mut(SECTION) else {
        return Ok(());
    };
    let Some(Value::Map(def)) = section.get_key_mut(name) else {
        return Ok(());
    };
    let at = format!("{SECTION}.{}", escape_control(name));
    let aud = def.get_key(AUD).filter(|aud| !aud.is_null()).cloned();
    let (key, auth, line) = if let Some(exchange) =
        def.get_key(EXCHANGE).filter(|value| !value.is_null())
    {
        let Some(fields) = exchange.as_mapping() else {
            return Err(crate::templates::computed(&format!("{at}.{EXCHANGE}")));
        };
        let mut form = Pairs::new();
        for member in EXCHANGE_KEYS {
            if let Some(value) = fields.get_key(member) {
                form.push((Value::from(member), value.clone()));
            }
        }
        if let Some(aud) = aud {
            form.push((Value::from("resource"), aud));
        }
        (
            EXCHANGE,
            vec![(Value::from(EXCHANGE), Value::Map(form))],
            format!(
                "{at}.token_exchange and {at}.aud moved to {at}.auth.token_exchange (`aud` is its \
                 `resource`): 1.6.0 keeps the upstream credential in core"
            ),
        )
    } else {
        let Some(delegated) = def.get_key(DELEGATED).cloned() else {
            return Ok(());
        };
        (
                DELEGATED,
                vec![(Value::from("connection"), delegated)],
                format!(
                "{at}.{DELEGATED} moved to {at}.auth.connection (its `aud`, the same resource, goes with \
                 it): 1.6.0 keeps the per-user connection in core"
            ),
            )
    };
    let Some(slot) = def.iter().position(|(k, _)| k.as_str() == Some(key)) else {
        return Ok(());
    };
    def[slot] = (Value::from(AUTH), Value::Map(auth));
    remove_kept(def, AUD);
    report.push(line);
    Ok(())
}

/// Whether the registration is reached by spawning a child (1.5.5 `transport: stdio`): it names the
/// `command:` core spawns, the one rule core reads a child upstream by (busbar-kernel
/// `upstreams::declared`), so this step refuses exactly the registrations core would.
fn spawns_child(def: &Value) -> bool {
    stated(def.get("command")).is_some()
}

/// A URL the plane called secure: https (or, for a redirect, plaintext http to a loopback host),
/// with a host, no userinfo and no fragment.
fn secure_url(value: &str, redirect: bool) -> bool {
    let Ok(parts) = busbar_contract::net::parse_url(value) else {
        return false;
    };
    let loopback = || {
        parts.host.eq_ignore_ascii_case("localhost")
            || matches!(parts.host.as_str(), "127.0.0.1" | "::1")
    };
    !parts.host.is_empty()
        && !parts.userinfo
        && !parts.path.contains('#')
        && (parts.scheme == "https" || (redirect && parts.scheme == "http" && loopback()))
}

/// Whether the URL carries a query.
fn has_query(value: &str) -> bool {
    busbar_contract::net::parse_url(value).is_ok_and(|parts| {
        parts
            .path
            .split('#')
            .next()
            .is_some_and(|p| p.contains('?'))
    })
}

/// An RFC 8707 resource indicator as the plane admitted one: an absolute http(s) URI with a host,
/// no fragment, no userinfo, and no whitespace, control or backslash.
fn resource_indicator(aud: &str) -> bool {
    (aud.starts_with("https://") || aud.starts_with("http://"))
        && !aud
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        && busbar_contract::net::parse_url(aud).is_ok_and(|parts| {
            matches!(parts.scheme.as_str(), "https" | "http")
                && !parts.host.is_empty()
                && !parts.userinfo
                && !parts.path.contains('#')
        })
}

/// An RFC 6749 scope token: no whitespace, quote, backslash or non-ASCII byte.
fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

/// Plaintext `http://` to a loopback host (`localhost`, `*.localhost`, `127/8`, `::1`).
fn http_to_loopback(url: &str) -> bool {
    let Ok(parts) = busbar_contract::net::parse_url(url) else {
        return false;
    };
    if !parts.scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let host = parts
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match busbar_contract::net::host_ip(&host) {
        Some(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Some(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => host == "localhost" || host.ends_with(".localhost"),
    }
}

/// The refusal of a registration's own `passthrough` (at `at`), naming the exchange it sits beside.
fn refuse_passthrough(at: &str, exchanged: bool) -> String {
    let beside = if exchanged {
        " It also contradicts this registration's `token_exchange:`, which mints busbar's own \
         down-scoped credential: the two are never combined, and neither is silently dropped."
    } else {
        ""
    };
    format!(
        "{at}: `upstream_credentials: passthrough` is refused: it would present the caller's own \
         busbar credential (the virtual key or busbar-audience token they authenticated to busbar \
         with) to this server, and a caller's busbar credential never travels upstream.{beside} \
         Use `token_exchange:` (busbar exchanges its own subject token for a down-scoped token \
         bound to this server's `aud:`), or `own` (the default: busbar presents no caller \
         credential)."
    )
}

/// The refusal of the section-level `passthrough` default, naming every registration it would lend
/// the caller's credential to, and every `token_exchange:` it would have overridden.
fn refuse_section_passthrough(lent: &[&str], exchanging: &[&str]) -> String {
    let named = |names: &[&str]| {
        names
            .iter()
            .map(|name| format!("`{SECTION}.{}`", escape_control(name)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut text = format!(
        "`{SECTION}.upstream_credentials: passthrough` is refused: it would present each caller's own \
         busbar credential (the virtual key or busbar-audience token they authenticated to busbar \
         with) to every server that does not spell its own mode, and a caller's busbar \
         credential never travels upstream. Use `token_exchange:` on a registration (busbar \
         exchanges its own subject token for a down-scoped token bound to that server's `aud:`), \
         or `own` (the default: busbar presents no caller credential).",
    );
    if !lent.is_empty() {
        text.push_str(&format!(" It would apply to {}.", named(lent)));
    }
    if !exchanging.is_empty() {
        text.push_str(&format!(
            " It would also override the `token_exchange:` of {}: a section default never \
             silently drops a registration's exchange.",
            named(exchanging)
        ));
    }
    text
}
