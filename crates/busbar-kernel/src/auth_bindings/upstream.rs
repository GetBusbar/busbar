// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream bindings (IF §12.18 rounds 21-22): `upstreams.<name>.auth` forms mapped by `CORE_UPSTREAM_STYLES`
//! into in-memory `auth.upstream-<name>-outbound` instances, the credential mode derived from the style flags and
//! the three `upstream_credentials` refusals. Pure over what K1 and K7 parsed; the binder opens the instances.

use busbar_contract::config::outbound_styles::{self as styles, Settings, UpstreamForm};
use busbar_contract::config::{outbound_owner, UpstreamCreds};
use busbar_plugin_sdk::auth::{
    STYLE_CALLER, STYLE_CHALLENGE, STYLE_FRAME, STYLE_PER_REQUEST, STYLE_SCOPE,
};

use super::{check_style, squat_text, CredentialFrom, ImplicitInstance, OperatorAuth};
use crate::config::min3::{UpstreamAuthCfg, UpstreamAuthForm};
use crate::upstreams::UpstreamAuth;

/// One upstream's auth, resolved: its instance, module and style, the implicit instance it adds (if
/// any), and its connect callback (if any).
type Resolved = (
    Box<str>,
    Box<str>,
    Box<str>,
    Option<ImplicitInstance>,
    Option<Box<str>>,
);

/// One configured upstream, as far as bindings read it. No `Debug`: the form carries URLs.
pub struct UpstreamView<'a> {
    pub name: &'a str,
    pub auth: Option<&'a UpstreamAuthCfg>,
    /// `upstreams.<name>.upstream_credentials`; None = derived from the binding.
    pub upstream_credentials: Option<UpstreamCreds>,
    /// `command` is set (CARRIER_STDIO): a form has no carrier there.
    pub stdio: bool,
    /// The registration's own URL: a `connection` form's `resource` when the form states none (F13).
    pub url: Option<&'a str>,
}

/// What one upstream's binding answers.
pub struct UpstreamBinding {
    pub name: Box<str>,
    /// The in-memory instance a core-vocabulary form needs; None for the operator form and for no `auth`.
    pub implicit: Option<ImplicitInstance>,
    /// `UpstreamDef.auth`; None when the upstream has no `auth`.
    pub auth: Option<UpstreamAuth>,
    /// The shared native RFC 8693 binding consumes the plane's per-exchange scope.
    pub scoped_token_exchange: bool,
}

/// The auth instance name core gives an upstream's implicit binding.
#[must_use]
pub(crate) fn implicit_name(upstream: &str) -> String {
    format!("upstream-{upstream}-outbound")
}

/// The path of an absolute URL (no query, no fragment); None when it has none.
fn url_path(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let at = rest.find('/')?;
    let path = &rest[at..];
    let end = path.find(['?', '#']).unwrap_or(path.len());
    Some(&path[..end])
}

/// One core-vocabulary form's style class, credential source and settings. `url` = the registration's own URL,
/// the `connection` form's `resource` when it states none.
fn form_parts(
    form: &UpstreamAuthForm,
    url: Option<&str>,
) -> Option<(UpstreamForm, CredentialFrom, Settings)> {
    Some(match form {
        UpstreamAuthForm::Instance(_) => return None,
        UpstreamAuthForm::Bearer(_) => (
            UpstreamForm::Bearer,
            CredentialFrom::UpstreamForm("bearer".into()),
            Settings::Empty,
        ),
        UpstreamAuthForm::ApiKey { header, .. } => (
            UpstreamForm::ApiKey,
            CredentialFrom::UpstreamForm("api_key".into()),
            Settings::ApiKey {
                header: header.clone(),
            },
        ),
        UpstreamAuthForm::TokenExchange {
            token_url,
            resource,
            subject_token_type,
            ..
        } => (
            UpstreamForm::TokenExchange,
            CredentialFrom::UpstreamForm("token_exchange".into()),
            Settings::TokenExchange {
                token_url: token_url.clone(),
                resource: resource.clone(),
                subject_token_type: subject_token_type.clone(),
            },
        ),
        UpstreamAuthForm::Connection {
            credential,
            settings,
            ..
        } => {
            let stated = Settings::Stated(settings.clone());
            (
                UpstreamForm::Connection,
                if credential.is_some() {
                    CredentialFrom::UpstreamForm("connection".into())
                } else {
                    CredentialFrom::None
                },
                match url {
                    Some(url) => stated.with_default("resource", url),
                    None => stated,
                },
            )
        }
    })
}

/// The three `upstream_credentials` refusals (IF §12.18 round 22), the hook K7's config load calls. `binding` =
/// `Some(caller)` when the upstream has an `auth` binding (caller = its style declared STYLE_CALLER), `form` =
/// whether that binding is a core-vocabulary form.
pub fn check_upstream_credentials(
    name: &str,
    creds: Option<UpstreamCreds>,
    binding: Option<bool>,
    form: bool,
) -> Result<(), String> {
    match (creds, binding) {
        (Some(UpstreamCreds::Connection), None | Some(false)) => Err(format!(
            "`upstreams.{name}.upstream_credentials` is `connection`, but its `auth` presents its own credential; \
             use the `connection` form or drop `upstream_credentials`"
        )),
        (Some(UpstreamCreds::Own | UpstreamCreds::Passthrough), Some(true)) => Err(format!(
            "`upstreams.{name}.auth` is a per-caller connection; set `upstream_credentials: connection` or drop it"
        )),
        (Some(UpstreamCreds::Passthrough), Some(false)) if form => Err(format!(
            "`upstreams.{name}.upstream_credentials` is `passthrough`, but `auth` is a core-vocabulary form that \
             presents its own credential; name an auth instance or drop `upstream_credentials`"
        )),
        _ => Ok(()),
    }
}

/// Resolve every upstream's binding. `flags(module, style)` = `Registry::style_flags`. Err = every refusal text.
pub fn bind_upstreams(
    upstreams: &[UpstreamView<'_>],
    styles_of: &[(&str, Vec<&str>)],
    operator: &[OperatorAuth<'_>],
    flags: &dyn Fn(&str, &str) -> u64,
) -> Result<Vec<UpstreamBinding>, Vec<String>> {
    resolve_upstreams(None, upstreams, styles_of, operator, flags)
}

/// Resolve one plane instance's registration bindings. Implicit identities occupy a reserved internal
/// namespace and encode both UTF-8 components by byte length; explicit operator bindings remain unchanged.
pub fn bind_upstreams_for(
    instance: &str,
    upstreams: &[UpstreamView<'_>],
    styles_of: &[(&str, Vec<&str>)],
    operator: &[OperatorAuth<'_>],
    flags: &dyn Fn(&str, &str) -> u64,
) -> Result<Vec<UpstreamBinding>, Vec<String>> {
    resolve_upstreams(Some(instance), upstreams, styles_of, operator, flags)
}

fn resolve_upstreams(
    instance: Option<&str>,
    upstreams: &[UpstreamView<'_>],
    styles_of: &[(&str, Vec<&str>)],
    operator: &[OperatorAuth<'_>],
    flags: &dyn Fn(&str, &str) -> u64,
) -> Result<Vec<UpstreamBinding>, Vec<String>> {
    if instance.is_some() && operator.iter().any(|op| op.name.starts_with('\0')) {
        return Err(vec![
            "auth instance names beginning with NUL occupy a reserved internal namespace".into(),
        ]);
    }
    let mut refused = Vec::new();
    let mut out = Vec::new();
    for u in upstreams {
        let Some(cfg) = u.auth else {
            if let Err(why) =
                check_upstream_credentials(u.name, u.upstream_credentials, None, false)
            {
                refused.push(why);
            }
            out.push(UpstreamBinding {
                name: u.name.into(),
                implicit: None,
                auth: None,
                scoped_token_exchange: false,
            });
            continue;
        };
        if u.stdio && !matches!(cfg.form, UpstreamAuthForm::Instance(_)) {
            refused.push(format!(
                "`upstreams.{}.auth` has no carrier on `transport: stdio`",
                u.name
            ));
            continue;
        }
        let (instance, module, style, implicit, connect_callback): Resolved = match &cfg.form {
            UpstreamAuthForm::Instance(named) => {
                if instance.is_some() && named.starts_with('\0') {
                    refused.push("auth instance names beginning with NUL occupy a reserved internal namespace".into());
                    continue;
                }

                let Some(op) = operator.iter().find(|o| o.name == &**named) else {
                    refused.push(format!(
                        "`upstreams.{}.auth` names `{named}`, which is not configured under `auth:`",
                        u.name
                    ));
                    continue;
                };
                if let Some(why) = check_style(op, styles_of) {
                    refused.push(why);
                    continue;
                }
                (
                    named.clone(),
                    op.module.into(),
                    op.style.unwrap_or_default().into(),
                    None,
                    None,
                )
            }
            form => {
                let Some((kind, credential, settings)) = form_parts(form, u.url) else {
                    continue;
                };
                let name = match instance {
                    Some(instance) => {
                        let name = u.name;
                        format!(
                            "\0upstream:{}:{instance}{}:{name}",
                            instance.len(),
                            name.len()
                        )
                    }
                    None => implicit_name(u.name),
                };

                if instance.is_none() && operator.iter().any(|o| o.name == name) {
                    refused.push(squat_text(&name, &format!("upstreams.{}", u.name)));
                    continue;
                }
                let word = styles::upstream_style(kind);
                let owner = match outbound_owner(styles_of, word) {
                    Ok(owner) => owner,
                    Err(why) => {
                        // Internal identity is never a display name (it includes the reserved NUL prefix).
                        let display = match instance {
                            Some(instance) => format!("{instance}/{}", u.name),
                            None => name.clone(),
                        };
                        refused.push(why.text(&format!("auth.{display}"), word));

                        continue;
                    }
                };
                let callback = match form {
                    UpstreamAuthForm::Connection { redirect_uri, .. } => {
                        url_path(redirect_uri).map(Box::from)
                    }
                    _ => None,
                };
                let implicit = ImplicitInstance {
                    name: name.clone().into(),
                    module: owner.into(),
                    style: word.into(),
                    credential,
                    settings,
                    provider_acceptance: None,
                };
                (
                    name.into(),
                    owner.into(),
                    word.into(),
                    Some(implicit),
                    callback,
                )
            }
        };
        let mask = flags(&module, &style);
        if mask & STYLE_FRAME != 0
            && (u
                .upstream_credentials
                .is_some_and(|mode| mode != UpstreamCreds::Own)
                || mask & STYLE_CALLER != 0)
        {
            refused.push(format!(
                "`upstreams.{}.auth` names the frame style `{style}` (STYLE_FRAME); a frame style requires own member credentials",
                u.name
            ));
            continue;
        }
        let caller = mask & STYLE_CALLER != 0;
        let is_form = implicit.is_some();
        if let Err(why) =
            check_upstream_credentials(u.name, u.upstream_credentials, Some(caller), is_form)
        {
            refused.push(why);
            continue;
        }
        out.push(UpstreamBinding {
            name: u.name.into(),
            implicit,
            scoped_token_exchange: style.as_ref() == styles::TOKEN_EXCHANGE
                && mask & STYLE_SCOPE != 0
                && !caller
                && u.upstream_credentials.unwrap_or(UpstreamCreds::Own) == UpstreamCreds::Own,
            auth: Some(UpstreamAuth {
                instance,
                cache_max_s: cfg.cache_max_s,
                connect_callback,
                caller,
                scoped: mask & STYLE_SCOPE != 0,
                per_request: mask & STYLE_PER_REQUEST != 0,
                framed: mask & STYLE_FRAME != 0,
                // §12.12 C1-C6: only a caller-mode style may connect after the member's challenge.
                challenge: caller && mask & STYLE_CHALLENGE != 0,
            }),
        });
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}
