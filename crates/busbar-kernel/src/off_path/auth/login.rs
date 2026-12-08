// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for `auth::login` and `auth::login_limits`: the hosted-login map's build (boot
//! and reload), its configuration refusals, and the login limiter's policy and trusted-proxy parsing.

use std::sync::Arc;

use indexmap::IndexMap;

use crate::auth::login::{BoundLogins, LoginMethod, LoginMethods, NativeDoor};
use crate::config::AuthCfg;

fn login_module_refusal(name: &str, module: &str, reason: &str) -> String {
    format!(
        "identity-providers.{name} (module '{module}') could not be loaded as a `kind: auth` login plugin: {reason}"
    )
}

pub(crate) fn missing_login_axis(name: &str, module: &str) -> String {
    let reason = format!("no `kind: auth` plugin answers to '{module}'");
    login_module_refusal(name, module, &reason)
}

/// A refusal of `identity-providers.<name>.browser_login`, under its published code `diag`
/// (BUSBAR-3179..3178): `BUSBAR-NNNN: identity-providers.<name>.browser_login: <reason>. See
/// <its page>`.
fn browser_login_refusal(
    diag: &crate::diagnostics::Diagnostic,
    name: &str,
    reason: &str,
) -> String {
    crate::diagnostics::coded(
        diag,
        format_args!("identity-providers.{name}.browser_login: {reason}"),
    )
}

/// `public_url` as a hosted login's redirect can carry it, or why it cannot: it must be an
/// absolute URL with no user info, `https`, or `http` only for a loopback host (127.0.0.0/8, ::1,
/// `localhost`: [`crate::auth::login::loopback_http_host`], the rule the `Location` check reads).
/// The identity provider sends the browser back to `<public_url>/auth/token` with the login's code,
/// so an insecure origin would hand the code to the network. The refusal never echoes the URL (it
/// may carry user info). The checked URL is what a bound method carries.
pub(crate) fn checked_public_url<'u>(
    name: &str,
    public_url: Option<&'u str>,
) -> Result<&'u str, String> {
    const RULE: &str =
        "an absolute `https` URL (`http` only for a loopback host) with no user info";
    let refused = |why: &str| {
        browser_login_refusal(
            &crate::diagnostics::CONFIG_BROWSER_LOGIN_PUBLIC_URL,
            name,
            &format!("{why}; set it to {RULE}"),
        )
    };
    let Some(text) = public_url else {
        return Err(refused(
            "hosted login needs top-level `public_url:`, which is unset",
        ));
    };
    let why = match url::Url::parse(text) {
        Err(_) => "hosted login needs top-level `public_url:` to be an absolute URL",
        Ok(parsed) if !parsed.username().is_empty() || parsed.password().is_some() => {
            "top-level `public_url:` carries user info; hosted login refuses it"
        }
        Ok(parsed) => match (parsed.scheme(), parsed.host_str()) {
            ("https", Some(_)) => return Ok(text),
            ("http", Some(host)) if crate::auth::login::loopback_http_host(host) => {
                return Ok(text)
            }
            _ => "top-level `public_url:` is not `https` (and not `http` on a loopback host)",
        },
    };
    Err(refused(why))
}

/// The provider settings that configure where a redirect login sends the browser to sign in:
/// `authorize_base`, `authorization_endpoint` and `authorize_url`, whichever of them a provider's plugin
/// reads. No other URL setting ever declares a redirect origin: not an `issuer` (an issuer is not an
/// authorization endpoint; the one its discovery document names may sit on another origin, and
/// every sign-in would then be refused 502), an `api_base`, a `token_endpoint`, a
/// `jwks_url` or a plugin's `answer_url`. INTERIM: core names these plugin setting names only
/// until the plugin states its own authorization-URL settings at check time (INTERFACE-MOVE rows
/// 13/17); that move deletes this list.
const AUTHORIZATION_KEYS: [&str; 3] = ["authorize_base", "authorization_endpoint", "authorize_url"];

/// The only origins a redirect login of a provider may send the browser to: those of its
/// authorization endpoint, the absolute `https` URLs (`http` only on a loopback host, [`crate::auth::login::loopback_http_host`]) with no user
/// info among the top-level text settings of [`AUTHORIZATION_KEYS`], deduplicated in settings
/// order. No other setting is read, nor is any nested value. A redirect login whose settings give
/// none is refused at bind.
pub(crate) fn declared_origins(
    settings: &busbar_contract::plugin_settings::Settings,
) -> Arc<[Box<str>]> {
    use busbar_contract::json::JsonValueTrait as _;
    let public: std::collections::BTreeSet<String> = settings
        .key_names()
        .into_iter()
        .filter(|key| {
            AUTHORIZATION_KEYS.contains(&key.as_str())
                && !busbar_contract::settings_public::credential_name(key)
        })
        .collect();
    let view = settings.public_view(&crate::seal::acquire(), &public);
    let Some(map) = busbar_contract::json::to_value(&view)
        .ok()
        .and_then(busbar_contract::json::Value::into_object)
    else {
        return Arc::from(Vec::new());
    };
    let mut origins: Vec<Box<str>> = Vec::new();
    for (key, value) in &map {
        if !AUTHORIZATION_KEYS.contains(&key) {
            continue;
        }
        let Some(text) = value.as_str() else {
            continue;
        };
        // The one origin function the begin's `Location` check reads (2B-features 19:02 J2).
        let Some(origin) = crate::auth::login::redirect_origin(text) else {
            continue;
        };
        let origin: Box<str> = origin.into();
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Arc::from(origins)
}

/// Why a redirect login of `name` is left unserved: its provider's settings name no authorization
/// endpoint, so it has no pinned origin (BUSBAR-3177). The bind warns this line and `--validate`
/// prints it; it never refuses the generation.
fn no_authorization_origin(name: &str) -> String {
    browser_login_refusal(
        &crate::diagnostics::CONFIG_BROWSER_LOGIN_NO_AUTHORIZE_ORIGIN,
        name,
        &format!(
            "this login is left unserved (the generation's other logins serve): hosted login for \
             provider {name} needs its authorization endpoint set explicitly in the setting its plugin \
             reads it from, even where that equals the plugin's default or discovery would find \
             it: a redirect login sends the browser only to the origin of \
             the absolute `https` URL in `identity-providers.{name}.settings` that configures its \
             authorization endpoint, and these name none"
        ),
    )
}

/// THE ONE ORIGIN FUNCTION of hosted login (designer 2B-features 16:10/16:16, 2A-move R9): the
/// origins `method`'s redirect login may send a browser to, decided ONCE, at bind, and pinned on
/// its door ([`NativeDoor::redirect_origins`]). The begin's `Location` check reads only that pin
/// and never parses a setting again. An empty pin leaves a redirect login unserved (fail closed);
/// it never refuses the generation.
///
/// Today its one source is the provider's own settings, read at build ([`declared_origins`], on
/// [`LoginMethod::authorize_origins`]). JOIN (INTERFACE-MOVE row 26): the opened instance's stated
/// authorization redirect (`AuthOpening.authorization.redirect`, on `instance`) feeds this same set
/// here, and no other site changes.
fn pinned_redirect_origins(
    method: &LoginMethod,
    instance: &crate::auth::native_chain::OpenedAuth,
) -> Arc<[Box<str>]> {
    let _ = instance;
    Arc::clone(&method.authorize_origins)
}

/// [`crate::auth::login::bind_native_logins`]: every method of `methods` is checked against
/// `public_url` and its opened instance first, and only when no check refuses the generation is
/// each bindable one bound, so a refused generation binds nothing. A redirect login with no pinned
/// origin ([`pinned_redirect_origins`]) is left unserved, warned once under BUSBAR-3177 naming it,
/// and the others bind. A method already bound to the same port stays bound; one bound to another
/// port refuses. A credential (form) login refuses unless `offer_credential`
/// ([`crate::auth::login::CREDENTIAL_LOGIN_OFFERED`], `true`). An unserved login is marked so
/// (`LoginMethod::unserved`): its begin answers BUSBAR-3177 (2B-features 19:02 J3).
///
/// ORDER (J3, intended): the `public_url` check (BUSBAR-3179) comes first, for every login, an
/// unservable one included. `public_url` is one node-wide setting every hosted login's redirect
/// and page is built on, so a bad one is a configuration error of the deployment (1.5.5 refused it
/// beside any `browser_login` too), not a fact about one provider: it refuses the generation.
pub(crate) fn bind<'a>(
    methods: &LoginMethods,
    public_url: Option<&str>,
    opened: impl Iterator<Item = (&'a str, &'a crate::auth::native_chain::OpenedAuth)>,
    offer_credential: bool,
) -> Result<BoundLogins, String> {
    use busbar_plugin_sdk::auth::M_LOGIN;

    let opened: BTreeMap<&str, &crate::auth::native_chain::OpenedAuth> = opened.collect();
    let mut doors = Vec::with_capacity(methods.methods.len());
    let mut unserved = Vec::new();
    let mut unserved_methods = Vec::new();
    for (name, method) in &methods.methods {
        let checked = checked_public_url(name, public_url)?;
        let Some(instance) = opened.get(name.as_str()) else {
            return Err(browser_login_refusal(
                &crate::diagnostics::CONFIG_BROWSER_LOGIN_PLUGIN,
                name,
                "no auth instance was opened for this identity provider; hosted login has no plugin \
                 to sign in through",
            ));
        };
        let kind = match crate::auth::login_facts::login_kind(
            instance.port.facts(),
            instance.methods & M_LOGIN != 0,
        ) {
            Ok(Some(kind)) => kind,
            Ok(None) => {
                return Err(browser_login_refusal(
                    &crate::diagnostics::CONFIG_BROWSER_LOGIN_PLUGIN,
                    name,
                    &format!(
                        "the `kind: auth` image '{}' declares no login (M_LOGIN with \
                         FB_LOGIN_REDIRECT or FB_LOGIN_CREDENTIAL); remove `browser_login` to use \
                         '{name}' as a verifier only",
                        instance.who.plugin
                    ),
                ));
            }
            Err(invalid) => {
                return Err(browser_login_refusal(
                    &crate::diagnostics::CONFIG_BROWSER_LOGIN_PLUGIN,
                    name,
                    &format!(
                        "the `kind: auth` image '{}' cannot serve hosted login: {}",
                        instance.who.plugin,
                        invalid.text()
                    ),
                ));
            }
        };
        if kind == busbar_contract::auth::LoginKind::Credential && !offer_credential {
            return Err(browser_login_refusal(
                &crate::diagnostics::CONFIG_BROWSER_LOGIN_PLUGIN,
                name,
                &format!(
                    "the `kind: auth` image '{}' offers a credential (form) login, and this \
                     build does not serve hosted credential sign-in; remove \
                     `browser_login` to use '{name}' as a verifier only",
                    instance.who.plugin
                ),
            ));
        }
        let redirect_origins = pinned_redirect_origins(method, instance);
        if kind == busbar_contract::auth::LoginKind::Redirect && redirect_origins.is_empty() {
            unserved.push((name.clone(), no_authorization_origin(name)));
            unserved_methods.push(method);
            continue;
        }
        if let Some(bound) = method.door.get() {
            if !std::ptr::addr_eq(Arc::as_ptr(&bound.port), Arc::as_ptr(&instance.port)) {
                return Err(browser_login_refusal(
                    &crate::diagnostics::CONFIG_BROWSER_LOGIN_PLUGIN,
                    name,
                    "this generation's hosted login is already bound to another auth instance",
                ));
            }
        }
        doors.push((
            method,
            Arc::clone(&instance.port),
            kind,
            checked,
            redirect_origins,
        ));
    }
    for (method, port, kind, public_url, redirect_origins) in doors {
        let _ = method.door.set(NativeDoor {
            port,
            kind,
            public_url: Arc::from(public_url),
            redirect_origins,
        });
    }
    // Marked only once nothing refused the generation, as the doors are set.
    for method in unserved_methods {
        let _ = method.unserved.set(());
    }
    for (name, line) in &unserved {
        crate::diag_warn!(
            crate::diagnostics::CONFIG_BROWSER_LOGIN_NO_AUTHORIZE_ORIGIN,
            method = %name,
            "{line}"
        );
    }
    Ok(BoundLogins { unserved })
}

/// [`crate::auth::login::unserved_at_validate`]: per provider with a `browser_login` block whose
/// settings pin no origin, judged by its image's describe (`described(module)`: D_METHODS and
/// describe facts, read without opening an instance) as the bind judges the opened instance's:
/// a redirect login gets the bind's [`no_authorization_origin`] line; a credential login needs no
/// authorization endpoint and gets none; an image with invalid or no login facts is the bind's
/// BUSBAR-3178 refusal, not an origin question, and gets none here; a module `--validate` cannot
/// describe gets "origin decided at open (not known to --validate)", never a guessed line.
pub(crate) fn unserved_at_validate(
    auth: Option<&AuthCfg>,
    described: &dyn Fn(&str) -> Option<(u64, u64)>,
) -> Vec<String> {
    use busbar_plugin_sdk::auth::M_LOGIN;

    let Some(auth) = auth else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for (name, mc) in &auth.methods {
        if mc.browser_login.is_none() || !declared_origins(&mc.settings).is_empty() {
            continue;
        }
        let Some((methods, facts)) = described(&mc.module) else {
            lines.push(format!(
                "identity-providers.{name}.browser_login: origin decided at open (not known to \
                 --validate)"
            ));
            continue;
        };
        if let Ok(Some(busbar_contract::auth::LoginKind::Redirect)) =
            crate::auth::login_facts::login_kind(facts, methods & M_LOGIN != 0)
        {
            lines.push(no_authorization_origin(name));
        }
    }
    lines
}

impl LoginMethods {
    /// The hosted login methods. A `browser_login` block needs `auth.signing_key` (refused without
    /// it). A provider whose module an admitted native auth image answers is
    /// a method when it has a `browser_login` block (a button whose door the root binds to the
    /// generation's opened instance: [`bind`]), and no hosted-login ask without one (its instance
    /// is the root's native chain's). Any other provider is refused once its settings resolve (no
    /// `kind: auth` plugin answers it).
    pub(crate) fn build_on(
        cfg: &AuthCfg,
        registry: &dyn busbar_contract::plugin_rows::PluginRows,
        secret_resolver: &crate::config::secret::SecretResolver,
    ) -> Result<Self, String> {
        let mut methods = IndexMap::new();
        for (name, mc) in &cfg.methods {
            if crate::preflight::native_auth_answers(&mc.module) {
                if mc.browser_login.is_some() {
                    if !cfg.signing_key.as_ref().is_some_and(|key| !key.is_none()) {
                        return Err(browser_login_refusal(
                            &crate::diagnostics::CONFIG_BROWSER_LOGIN_SIGNING_KEY,
                            name,
                            "hosted login needs `auth.signing_key`, which is unset: the login \
                             cookie, the sealed plugin state and the attempt limiter are keyed from \
                             it (without it every node keys them on its own, so a callback that \
                             lands on another node fails, and no self-serve key can be issued); set \
                             `auth.signing_key` on every node, or remove `browser_login`",
                        ));
                    }
                    methods.insert(
                        name.clone(),
                        LoginMethod {
                            authorize_origins: declared_origins(&mc.settings),
                            ..LoginMethod::unbound()
                        },
                    );
                }
                continue;
            }
            crate::auth::instances::provider_settings(
                &mc.module,
                &mc.settings,
                registry,
                secret_resolver,
                |e| format!("identity-providers.{name} settings: {e}"),
            )?;
            return Err(missing_login_axis(name, &mc.module));
        }
        Ok(Self { methods })
    }
}

// ---- the login limiter's configuration (`auth.login_limits`, `advanced` client-address keys) ----

use std::collections::BTreeMap;

use crate::auth::login_limits::policy::{GlobalPolicy, Limit, LoginLimitsPolicy, SourcePolicy};
use crate::auth::login_limits::source::{ForwardedHeader, TrustedProxies};
use busbar_contract::net::IpNet;

/// The shortest window any login limit takes.
const WINDOW_MIN_SECS: u64 = 60;
/// The longest.
const WINDOW_MAX_SECS: u64 = 24 * 60 * 60;
/// The highest per-account ceiling (NIST 800-63B §5.2.2: no more than 100).
const ACCOUNT_MAX: u32 = 100;

/// A BUSBAR-3133 config refusal, rendered as the operator-error-codes registry renders a `text`
/// entry (`BUSBAR-NNNN: <text>. See <link>`); the registry's generated constructor replaces this
/// when that line lands on dev.
fn invalid(detail: &str) -> String {
    let code = crate::diagnostics::CONFIG_LOGIN_LIMITS_INVALID.banner();
    format!("{code}: {detail}. See https://getbusbar.com/docs/1.6/errors/{code}")
}

fn window(key: &str, raw: Option<&String>, default: u64, errors: &mut Vec<String>) -> u64 {
    let Some(raw) = raw else {
        return default;
    };
    match busbar_contract::duration::parse_duration_secs(raw) {
        Ok(secs) if (WINDOW_MIN_SECS..=WINDOW_MAX_SECS).contains(&secs) => secs,
        Ok(_) => {
            errors.push(invalid(&format!("{key}: `{raw}` is outside 1m..=24h")));
            default
        }
        Err(e) => {
            errors.push(invalid(&format!("{key}: `{raw}` is not a duration ({e})")));
            default
        }
    }
}

fn count(key: &str, raw: Option<u32>, default: u32, max: u32, errors: &mut Vec<String>) -> u32 {
    match raw {
        None => default,
        Some(n) if (1..=max).contains(&n) => n,
        Some(n) => {
            errors.push(invalid(&format!("{key}: {n} is outside 1..={max}")));
            default
        }
    }
}

/// Resolve `auth.login_limits`, the providers' `browser_login` overrides and `client_address`;
/// every refusal is a BUSBAR-3133 line.
pub(crate) fn resolve(
    cfg: Option<&crate::config::LoginLimitsCfg>,
    providers: &crate::config::IdentityProviders,
    client_address: &crate::config::ClientAddressCfg,
) -> Result<LoginLimitsPolicy, Vec<String>> {
    let default_cfg = crate::config::LoginLimitsCfg::default();
    let cfg = cfg.unwrap_or(&default_cfg);
    let mut errors = Vec::new();
    let d = LoginLimitsPolicy::default();
    let account = Limit {
        max: count(
            "auth.login_limits.per_account.max_failures",
            cfg.per_account.max_failures,
            d.account.max,
            ACCOUNT_MAX,
            &mut errors,
        ),
        window_secs: window(
            "auth.login_limits.per_account.window",
            cfg.per_account.window.as_ref(),
            d.account.window_secs,
            &mut errors,
        ),
    };
    let source = SourcePolicy {
        enabled: cfg.per_source.enabled.unwrap_or(true),
        failures: Limit {
            max: count(
                "auth.login_limits.per_source.max_failures",
                cfg.per_source.max_failures,
                d.source.failures.max,
                u32::MAX,
                &mut errors,
            ),
            window_secs: window(
                "auth.login_limits.per_source.window",
                cfg.per_source.window.as_ref(),
                d.source.failures.window_secs,
                &mut errors,
            ),
        },
        submissions_per_minute: count(
            "auth.login_limits.per_source.max_submissions_per_minute",
            cfg.per_source.max_submissions_per_minute,
            d.source.submissions_per_minute,
            u32::MAX,
            &mut errors,
        ),
        ..d.source
    };
    if source.enabled && account.max > source.failures.max {
        errors.push(invalid(&format!(
            "auth.login_limits.per_account.max_failures ({}) exceeds \
             auth.login_limits.per_source.max_failures ({})",
            account.max, source.failures.max
        )));
    }
    let global = GlobalPolicy {
        enabled: cfg.global.enabled.unwrap_or(true),
        failures_per_minute: count(
            "auth.login_limits.global.max_failures_per_minute",
            cfg.global.max_failures_per_minute,
            d.global.failures_per_minute,
            u32::MAX,
            &mut errors,
        ),
    };
    let admin = Limit {
        max: count(
            "auth.login_limits.admin.max_failures",
            cfg.admin.max_failures,
            d.admin.max,
            u32::MAX,
            &mut errors,
        ),
        window_secs: window(
            "auth.login_limits.admin.window",
            cfg.admin.window.as_ref(),
            d.admin.window_secs,
            &mut errors,
        ),
    };
    let mut per_method = BTreeMap::new();
    for (name, def) in providers {
        let Some(bl) = def.browser_login.as_ref() else {
            continue;
        };
        if bl.max_failures.is_none() && bl.failure_window.is_none() {
            continue;
        }
        let at = format!("identity-providers.{name}.browser_login");
        per_method.insert(
            name.clone(),
            Limit {
                max: count(
                    &format!("{at}.max_failures"),
                    bl.max_failures,
                    account.max,
                    ACCOUNT_MAX,
                    &mut errors,
                ),
                window_secs: window(
                    &format!("{at}.failure_window"),
                    bl.failure_window.as_ref(),
                    account.window_secs,
                    &mut errors,
                ),
            },
        );
    }
    let proxies = TrustedProxies::read(
        &client_address.trusted_proxies,
        client_address.header.as_deref(),
    )
    .unwrap_or_else(|e| {
        errors.push(invalid(&e));
        TrustedProxies::default()
    });
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(LoginLimitsPolicy {
        account,
        per_method,
        source,
        global,
        admin,
        proxies,
    })
}

impl TrustedProxies {
    /// Read the configured entries; the error names the first bad one.
    pub fn read(entries: &[String], header: Option<&str>) -> Result<Self, String> {
        let mut nets = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            match IpNet::parse(entry) {
                Ok(net) => nets.push(net),
                Err(busbar_contract::net::IpNetError::HostBitsSet) => {
                    return Err(format!(
                        "client_address.trusted_proxies[{i}]: `{entry}` sets address bits past its prefix \
                         length; write the network address"
                    ));
                }
                Err(busbar_contract::net::IpNetError::NotNetwork) => {
                    return Err(format!(
                        "client_address.trusted_proxies[{i}]: `{entry}` is not an IP address or a CIDR"
                    ));
                }
            }
        }
        let header = match header {
            None => ForwardedHeader::default(),
            Some(name) => ForwardedHeader::parse(name).ok_or_else(|| {
                format!("client_address.header: `{name}` is not `x-forwarded-for` or `forwarded`")
            })?,
        };
        Ok(Self { nets, header })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;
    use crate::config::{
        ClientAddressCfg, IdentityProviders, LoginLimitCfg, LoginLimitsCfg, SourceLimitCfg,
    };

    /// `auth.login_limits` naming only the per-account ceiling and window; the per-source ceiling
    /// is lifted so only the per-account bound is under test.
    fn resolved(
        max_failures: Option<u32>,
        window: Option<&str>,
    ) -> Result<LoginLimitsPolicy, Vec<String>> {
        let cfg = LoginLimitsCfg {
            per_account: LoginLimitCfg {
                max_failures,
                window: window.map(str::to_owned),
            },
            per_source: SourceLimitCfg {
                max_failures: Some(200),
                ..SourceLimitCfg::default()
            },
            ..LoginLimitsCfg::default()
        };
        resolve(
            Some(&cfg),
            &IdentityProviders::default(),
            &ClientAddressCfg::default(),
        )
    }

    #[test]
    fn account_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(ACCOUNT_MAX, 100);
        let admitted = resolved(Some(100), None).expect("100 failures per account is admitted");
        assert_eq!(admitted.account.max, 100);
        let refused = resolved(Some(101), None).expect_err("101 failures per account is refused");
        assert!(
            refused
                .iter()
                .any(|line| line.contains("BUSBAR-3133") && line.contains("101 is outside 1..=100")),
            "{refused:?}"
        );
    }

    #[test]
    fn window_min_secs_holds_at_its_boundary() {
        assert_eq!(WINDOW_MIN_SECS, 60);
        let admitted = resolved(None, Some("60s")).expect("a 60 s window is admitted");
        assert_eq!(admitted.account.window_secs, 60);
        let refused = resolved(None, Some("59s")).expect_err("a 59 s window is refused");
        assert!(
            refused
                .iter()
                .any(|line| line.contains("BUSBAR-3133") && line.contains("is outside 1m..=24h")),
            "{refused:?}"
        );
    }

    #[test]
    fn window_max_secs_holds_at_its_boundary() {
        assert_eq!(WINDOW_MAX_SECS, 86_400);
        let admitted = resolved(None, Some("86400s")).expect("a 24 h window is admitted");
        assert_eq!(admitted.account.window_secs, 86_400);
        let refused = resolved(None, Some("86401s")).expect_err("a 24 h + 1 s window is refused");
        assert!(
            refused
                .iter()
                .any(|line| line.contains("BUSBAR-3133") && line.contains("is outside 1m..=24h")),
            "{refused:?}"
        );
    }
}
