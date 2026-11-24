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
