// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FINISH-g4-plugin-login T6: the engine docs say what the 1.6.0 binary does with a native auth
//! plugin's `browser_login`. A native image that declares login serves hosted sign-in at
//! `/auth/token` (redirect for GitHub and OIDC, a credential form for LDAP), behind an `https`
//! `public_url`. The pages may no longer say hosted login is not served.

const PLUGINS_MD: &str = include_str!("../../../../docs/plugins.md");
const CONFIGURATION_MD: &str = include_str!("../../../../docs/configuration.md");
const TOKEN_EXCHANGE_MD: &str = include_str!("../../../../docs/token-exchange.md");
const CHANGELOG_MD: &str = include_str!("../../../../CHANGELOG.md");
const PLUGINS_YAML: &str = include_str!("../../../../plugins.yaml");

/// Sentences of the build that served no native hosted login.
const UNSERVED: [&str; 8] = [
    "hosted login is not served",
    "serves neither browser sign-in nor credential forms",
    "Native plugins cannot serve hosted credential sign-in",
    "has no native hosted sign-in flow",
    "has no native hosted credential form",
    "requests hosted login and is refused at boot and reload",
    "does not serve for native auth plugins",
    "offers no sign-in methods for native auth plugins",
];

/// `text` with every run of whitespace one space, so a sentence wrapped across lines matches.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The body of the markdown section headed exactly `heading`, up to the next heading of the same
/// or a higher level.
fn section<'a>(page: &'a str, heading: &str) -> &'a str {
    let level = heading.chars().take_while(|c| *c == '#').count();
    let start = page
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no section `{heading}`"))
        + heading.len()
        + 2;
    let rest = &page[start..];
    let end = rest
        .lines()
        .scan(0usize, |at, line| {
            let here = *at;
            *at += line.len() + 1;
            Some((here, line))
        })
        .find(|(_, line)| {
            let hashes = line.chars().take_while(|c| *c == '#').count();
            hashes > 0 && hashes <= level && line[hashes..].starts_with(' ')
        })
        .map_or(rest.len(), |(at, _)| at);
    &rest[..end]
}

#[test]
fn no_page_says_native_hosted_login_is_unserved() {
    for (page, text) in [
        ("docs/plugins.md", PLUGINS_MD),
        ("docs/configuration.md", CONFIGURATION_MD),
        ("docs/token-exchange.md", TOKEN_EXCHANGE_MD),
        ("CHANGELOG.md", CHANGELOG_MD),
        ("plugins.yaml", PLUGINS_YAML),
    ] {
        let text = flat(text);
        for sentence in UNSERVED {
            assert!(
                !text.contains(sentence),
                "{page} still says {sentence:?}: native auth plugins that declare login serve \
                 hosted sign-in at /auth/token"
            );
        }
    }
}

#[test]
fn configuration_states_the_https_public_url_rule_for_browser_login() {
    let row = CONFIGURATION_MD
        .lines()
        .find(|line| line.starts_with("| `browser_login` |"))
        .expect("docs/configuration.md has the identity-providers `browser_login` row");
    for needed in ["`public_url`", "`https`", "loopback", "/auth/token"] {
        assert!(
            row.contains(needed),
            "docs/configuration.md's `browser_login` row does not state {needed:?}: {row}"
        );
    }
}

#[test]
fn plugins_md_names_redirect_and_credential_sign_in() {
    let login = flat(section(PLUGINS_MD, "### Login-capable auth plugins"));
    for needed in [
        "GitHub",
        "OIDC",
        "LDAP",
        "redirect",
        "credential form",
        "`public_url`",
        "`https`",
        "/auth/token",
    ] {
        assert!(
            login.contains(needed),
            "docs/plugins.md's login section does not name {needed:?}: {login}"
        );
    }
}

/// Review item 6 and design-review conditions (1), (5) and (7): the pages say what core checks and
/// what the plugin checks (core the state, the plugin the nonce), that the browser is sent only to
/// the origin of the authorization endpoint the provider's settings name (doctor ruling on R4: no
/// other setting qualifies, and a redirect provider whose settings name none is left unserved),
/// that redirect begins and form submissions share one per-source budget, and that hosted login
/// without `auth.signing_key` is refused.
#[test]
fn the_pages_state_who_checks_what_and_the_hosted_login_refusals() {
    for (page, text) in [
        ("CHANGELOG.md", CHANGELOG_MD),
        ("docs/plugins.md", PLUGINS_MD),
    ] {
        let text = flat(text);
        assert!(
            !text.contains("creates the state and nonce, checks both"),
            "{page} says core checks the nonce; the plugin checks it"
        );
        for needed in [
            "checks the state before the plugin is called",
            "the plugin checks the nonce",
            "only to the origin of the authorization endpoint the provider's settings name",
            "settings name no authorization endpoint",
        ] {
            assert!(text.contains(needed), "{page} does not say {needed:?}");
        }
    }
    let row = CONFIGURATION_MD
        .lines()
        .find(|line| line.starts_with("| `browser_login` |"))
        .expect("docs/configuration.md has the identity-providers `browser_login` row");
    for needed in [
        "refused without `auth.signing_key`",
        "only to the origin of the authorization endpoint the provider's settings name",
        "settings name no authorization endpoint",
    ] {
        assert!(
            row.contains(needed),
            "docs/configuration.md's `browser_login` row does not state {needed:?}: {row}"
        );
    }
    let limits = flat(section(CONFIGURATION_MD, "### Login attempt limits"));
    assert!(
        limits.contains(
            "Redirect sign-in starts (GitHub, OIDC) and credential form submissions draw from the \
             same per-source budget, `per_source.max_submissions_per_minute`"
        ),
        "docs/configuration.md's login limits do not say redirect starts and form submissions \
         share one per-source budget: {limits}"
    );
    assert!(
        !limits.contains("also limits redirect sign-in begins"),
        "docs/configuration.md's login limits still describe a separate begin limit: {limits}"
    );
}

/// FINISH-g4-plugin-login R4: a GitHub provider whose settings leave `authorize_base` to the
/// plugin's default declares no authorization origin, and boot leaves that login unserved with a
/// warning naming the key (FIX ROUND 6), so the identity-provider plugins section tells operators to
/// set it explicitly.
#[test]
fn configuration_says_to_set_authorize_base_for_github_hosted_login() {
    let plugins = flat(section(CONFIGURATION_MD, "#### identity-provider plugins"));
    for needed in [
        "For GitHub hosted login, set `authorize_base`",
        "explicitly, even to its default `https://github.com`",
        "without it that login is left unserved with a warning naming `authorize_base`",
    ] {
        assert!(
            plugins.contains(needed),
            "docs/configuration.md's identity-provider plugins section does not say {needed:?}: \
             {plugins}"
        );
    }
}

#[test]
fn token_exchange_says_a_headless_mint_is_audited_as_the_hosted_one() {
    let page = flat(TOKEN_EXCHANGE_MD);
    for needed in [
        "A key that a hosted sign-in (`GET /auth/token`) issues or rotates is recorded as \
         `self_serve.mint` / `applied` on `subject:<subject>`",
        "A key that a headless exchange (`POST /auth/token`) issues is recorded the same way",
    ] {
        assert!(
            page.contains(needed),
            "docs/token-exchange.md does not say {needed:?}"
        );
    }
}

const BUSBAR_3177_MD: &str = include_str!("../../../../docs/errors/1.6/BUSBAR-3177.md");

/// FINISH-g4 round 4 (5): the pages name the settings core reads as a redirect provider's
/// authorization endpoint, the same three keys as the code (`authorize_base`,
/// `authorization_endpoint`, `authorize_url`), and never an OIDC `issuer` (an issuer is not an
/// authorization endpoint): a provider sets its endpoint even where its issuer's discovery names it.
#[test]
fn the_pages_name_the_authorization_keys_the_code_reads_and_never_the_issuer() {
    let row = CONFIGURATION_MD
        .lines()
        .find(|line| line.starts_with("| `browser_login` |"))
        .expect("docs/configuration.md has the identity-providers `browser_login` row");
    assert!(
        row.contains("(`authorize_base`, `authorization_endpoint` or `authorize_url`;"),
        "docs/configuration.md's `browser_login` row names the three keys the code reads: {row}"
    );
    let plugins = flat(section(CONFIGURATION_MD, "#### identity-provider plugins"));
    assert!(
        plugins.contains("(`authorize_base`, `authorization_endpoint` or `authorize_url`)"),
        "docs/configuration.md's identity-provider plugins section names the three keys: {plugins}"
    );
    let login = flat(section(PLUGINS_MD, "### Login-capable auth plugins"));
    assert!(
        login.contains("`authorize_base`, `authorization_endpoint` or `authorize_url`"),
        "docs/plugins.md's login section names the three keys: {login}"
    );
    let page = flat(BUSBAR_3177_MD);
    assert!(
        page.contains(
            "even where the issuer's discovery document names it (an issuer is not an authorization endpoint)"
        ),
        "BUSBAR-3177 tells a provider whose issuer's discovery names its authorization endpoint to set it: {page}"
    );
    for (what, text) in [
        ("docs/configuration.md `browser_login` row", flat(row)),
        ("docs/configuration.md identity-provider plugins", plugins),
        ("docs/plugins.md login section", login),
        ("docs/errors/1.6/BUSBAR-3177.md", page),
    ] {
        assert!(
            !text.contains("or `issuer`") && !text.contains("`issuer` or "),
            "{what} still offers the issuer as an authorization endpoint: {text}"
        );
    }
}

/// Hosted credential (form) sign-in, LDAP's, is offered, so no page says it is held or not
/// offered, and the login sections, the `browser_login` row and the CHANGELOG say LDAP signs in
/// through the username and password form.
#[test]
fn the_pages_say_hosted_ldap_sign_in_is_offered() {
    let held = "Hosted LDAP sign-in is not offered in this release";
    for (page, text) in [
        ("docs/plugins.md", PLUGINS_MD),
        ("docs/configuration.md", CONFIGURATION_MD),
        ("docs/token-exchange.md", TOKEN_EXCHANGE_MD),
        ("CHANGELOG.md", CHANGELOG_MD),
        ("plugins.yaml", PLUGINS_YAML),
    ] {
        let text = flat(text);
        for stale in [
            held,
            "does not offer it as a sign-in form",
            "until the LDAP plugin version with its TLS-only bind",
            "which this release does not offer for LDAP",
        ] {
            assert!(!text.contains(stale), "{page} still says {stale:?}");
        }
    }
    let login = flat(section(PLUGINS_MD, "### Login-capable auth plugins"));
    assert!(
        login.contains("LDAP signs in through a credential form"),
        "docs/plugins.md's login section does not say LDAP signs in through a form: {login}"
    );
    let row = CONFIGURATION_MD
        .lines()
        .find(|line| line.starts_with("| `browser_login` |"))
        .expect("docs/configuration.md has the identity-providers `browser_login` row");
    assert!(
        row.contains("such as LDAP, gets that form at `/auth/token`"),
        "docs/configuration.md's `browser_login` row does not offer the LDAP form: {row}"
    );
    assert!(
        CHANGELOG_MD.contains("Hosted GitHub, OIDC and LDAP sign-in"),
        "CHANGELOG.md does not announce hosted LDAP sign-in"
    );
}

const BUSBAR_4033_MD: &str = include_str!("../../../../docs/errors/1.6/BUSBAR-4033.md");

/// FINISH-g4 round 4: BUSBAR-4033 is logged for a throttled redirect sign-in start as well as a
/// throttled credential form, so its title and page name both.
#[test]
fn busbar_4033_names_the_credential_form_and_the_redirect_start() {
    const TITLE: &str = "Sign-in throttled (credential form or redirect start)";
    assert_eq!(
        busbar_kernel::diagnostics::LOGIN_THROTTLED_SOURCE.title,
        TITLE
    );
    assert!(
        BUSBAR_4033_MD.starts_with(&format!("---\ntitle: \"BUSBAR-4033: {TITLE}\"\n")),
        "docs/errors/1.6/BUSBAR-4033.md carries the title: {BUSBAR_4033_MD}"
    );
    let page = flat(BUSBAR_4033_MD);
    assert!(
        page.contains("redirect sign-in start") && page.contains("credential form"),
        "docs/errors/1.6/BUSBAR-4033.md says a redirect start is throttled under it too: {page}"
    );
}

const BUSBAR_4045_MD: &str = include_str!("../../../../docs/errors/1.6/BUSBAR-4045.md");
const BUSBAR_4071_MD: &str = include_str!("../../../../docs/errors/1.6/BUSBAR-4071.md");

/// FIX ROUND 6 (c): after binding A a source's or an account's first refusal of a window latches
/// and warns whether or not its audit row fits its budget, so neither page may say that first
/// refusal is "logged at warn and audited"; each says its row is written within its budget and
/// otherwise counted in the suppressed summary. An account lockout's row spends no shared count
/// (2B-features 19:02 R2, `AuditBudget::Subject`): its latch writes one row per account and
/// window, so the 4045 page names that rule and no suppressed summary.
#[test]
fn the_4033_and_4045_pages_say_the_first_refusal_warns_and_its_row_is_written_within_its_budget() {
    for (page, text) in [
        ("BUSBAR-4033", BUSBAR_4033_MD),
        ("BUSBAR-4045", BUSBAR_4045_MD),
    ] {
        assert!(
            !flat(text).contains("is logged at warn and audited"),
            "{page} still says its first refusal is always audited: {text}"
        );
    }
    let text = flat(BUSBAR_4033_MD);
    assert!(
        text.contains("60 rejection rows a minute")
            && text.contains("`auth.login_throttled.suppressed`"),
        "BUSBAR-4033 names the budget its row is written within (60 rejection rows a minute) and the summary: {text}"
    );
    let text = flat(BUSBAR_4045_MD);
    assert!(
        text.contains("once per account and window")
            && text.contains("spends none of the node's budget of 60 rejection rows a minute"),
        "BUSBAR-4045 names the rule its row is written under (once per account and window, outside the shared budget): {text}"
    );
}

/// 2B-features 17:20 C4 and STATED: BUSBAR-4071 also answers a credential form submission, so its
/// title names it; its action says what an operator does (never "None for a single client"), and
/// configuration.md says once that a caller who knows a username can keep that account's hosted
/// sign-in refused, and the operator's remedy.
#[test]
fn busbar_4071_names_the_form_submission_and_the_account_lockout_is_stated() {
    const TITLE: &str = "Hosted sign-in callback or credential form submission throttled: the source or the node spent its budget";
    assert_eq!(
        busbar_kernel::diagnostics::LOGIN_CALLBACK_THROTTLED.title,
        TITLE
    );
    assert!(
        BUSBAR_4071_MD.starts_with(&format!("---\ntitle: \"BUSBAR-4071: {TITLE}\"\n")),
        "docs/errors/1.6/BUSBAR-4071.md carries the title: {BUSBAR_4071_MD}"
    );
    let fix = flat(
        BUSBAR_4071_MD
            .split("## How to fix it")
            .nth(1)
            .expect("BUSBAR-4071 has a How to fix it section"),
    );
    assert!(
        !fix.starts_with("None for a single client"),
        "BUSBAR-4071's action says what to do: {fix}"
    );
    assert!(
        fix.contains("per-source budget") && fix.contains("before the node ceiling"),
        "BUSBAR-4071's action says a source is charged before the node ceiling: {fix}"
    );
    let config = flat(CONFIGURATION_MD);
    assert!(
        config.contains(
            "A caller who knows a username can keep that account's hosted sign-in refused"
        ),
        "configuration.md states the account lockout a username alone allows"
    );
}
