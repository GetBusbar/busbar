// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The configuration reference states what the 1.6.0 binary does (XC-F07, XC-F09).
//!
//! - The provider catalog path resolves `--providers`, then a nonempty `BUSBAR_PROVIDERS` launcher
//!   variable (`root/cli.rs` `argv_with_env`, `root/retired_env.rs` `providers_path`), then
//!   `providers_file:`, then `providers.yaml` beside config.yaml. The file table and the lookup order
//!   at the top of the page both name the launcher variable.
//! - `auth.signing_keys_verify_only` is optional with an empty list by default; its table row has
//!   the page's five columns and carries the rotation limits in Notes.

const CONFIGURATION_MD: &str = include_str!("../../../../docs/configuration.md");
const HOOKS_MD: &str = include_str!("../../../../docs/hooks.md");

/// The cells of the one table row whose first cell is `first`.
fn row<'a>(page: &'a str, first: &str) -> Vec<&'a str> {
    let rows: Vec<&str> = page
        .lines()
        .filter(|line| {
            line.trim_start()
                .strip_prefix('|')
                .and_then(|rest| rest.split('|').next())
                .is_some_and(|cell| cell.trim() == first)
        })
        .collect();
    assert_eq!(rows.len(), 1, "expected one `{first}` row: {rows:?}");
    let line = rows[0].trim();
    line[1..line.len() - 1].split('|').map(str::trim).collect()
}

/// `needles` appear in `text` in this order.
fn in_order(text: &str, needles: &[&str]) -> bool {
    let mut rest = text;
    needles.iter().all(|needle| match rest.find(needle) {
        Some(at) => {
            rest = &rest[at + needle.len()..];
            true
        }
        None => false,
    })
}

#[test]
fn the_provider_catalog_row_names_the_launcher_variable() {
    let cells = row(CONFIGURATION_MD, "Provider catalog");
    assert!(
        cells.iter().any(|cell| cell.contains("`BUSBAR_PROVIDERS`")),
        "the provider catalog override cell omits BUSBAR_PROVIDERS: {cells:?}"
    );
}

#[test]
fn the_lookup_order_puts_the_launcher_variable_between_the_flag_and_the_key() {
    let intro = CONFIGURATION_MD.split("\n## ").next().expect("page intro");
    let ordered = intro.split("\n\n").any(|paragraph| {
        in_order(
            paragraph,
            &[
                "`--providers`",
                ">",
                "`BUSBAR_PROVIDERS`",
                ">",
                "`providers_file:`",
                ">",
                "`providers.yaml`",
            ],
        )
    });
    assert!(
        ordered,
        "the catalog lookup order must read --providers > BUSBAR_PROVIDERS > providers_file: > \
         providers.yaml"
    );
}

#[test]
fn signing_keys_verify_only_is_optional_with_an_empty_default() {
    let cells = row(CONFIGURATION_MD, "`signing_keys_verify_only`");
    assert_eq!(
        cells.len(),
        5,
        "Field | Type | Required | Default | Notes: {cells:?}"
    );
    assert_eq!(cells[1], "list of secret references");
    assert_eq!(cells[2], "no", "Required: {cells:?}");
    assert_eq!(cells[3], "`[]`", "Default: {cells:?}");
    assert!(
        cells[4].contains("At most 2 older"),
        "the rotation limits are in Notes: {cells:?}"
    );
}

/// T13: an `insecure_transport` acceptance is audited once per instance when a configuration is
/// applied, a plaintext native dial that carries a credential is audited per connection, and every
/// other admission is counted in `busbar_insecure_transport_admitted_total`, not audited.
#[test]
fn t13_states_how_insecure_transport_acceptance_is_recorded() {
    const THREAT_MODEL_T13: &str = include_str!("../../../../THREAT_MODEL.md");
    assert!(
        !THREAT_MODEL_T13.contains("acceptance is explicit, scoped to the\ninstance and audited"),
        "THREAT_MODEL.md T13 still says every insecure_transport acceptance is audited"
    );
    for words in [
        "audited once per instance",
        "carries a credential is audited per connection",
        "busbar_insecure_transport_admitted_total",
    ] {
        assert!(
            THREAT_MODEL_T13.contains(words),
            "THREAT_MODEL.md T13 must state: {words}"
        );
    }
}

#[test]
fn the_failover_exclusions_example_says_the_member_is_excluded_from_selection() {
    let comment = CONFIGURATION_MD
        .lines()
        .find(|line| line.trim_start().starts_with("- gemini-1.5-pro   #"))
        .expect("the failover exclusions example names gemini-1.5-pro");
    assert!(
        !comment.contains("still receives primary traffic"),
        "an excluded member is never selected by the pool, primary or failover: {comment}"
    );
    assert!(
        comment.contains("excluded from selection"),
        "the exclusions example must say the member is excluded from selection: {comment}"
    );
}

/// The shipped config.yaml's failover example says the same as the reference: a member in
/// `exclusions` is out of the pool's selection, not kept for primary traffic.
#[test]
fn the_shipped_config_exclusions_comment_says_the_member_is_excluded_from_selection() {
    const CONFIG_YAML: &str = include_str!("../../../../config.yaml");
    let comment = CONFIG_YAML
        .lines()
        .find(|line| line.trim_start().starts_with("- glm-4.6        #"))
        .expect("the shipped failover exclusions example names glm-4.6");
    assert!(
        !comment.contains("kept in the pool for capacity"),
        "an excluded member is never selected by the pool: {comment}"
    );
    assert!(
        comment.contains("excluded from selection"),
        "the shipped exclusions example must say the member is excluded from selection: {comment}"
    );
}

#[test]
fn provider_health_secs_rows_say_zero_is_refused_not_floored() {
    for prefix in [
        "| `interval_secs` | integer | `30` |",
        "| `timeout_secs` | integer | `5` |",
    ] {
        let line = CONFIGURATION_MD
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("no health row starting {prefix}"));
        assert!(
            !line.contains("Floored at 1"),
            "the product refuses 0 rather than flooring it: {line}"
        );
        assert!(
            line.contains("BUSBAR-3123"),
            "the row must name the refusal code BUSBAR-3123: {line}"
        );
    }
}

#[test]
fn idp_max_admin_scope_is_checked_only_where_a_chain_names_the_provider() {
    let line = CONFIGURATION_MD
        .lines()
        .find(|line| line.starts_with("| `max_admin_scope` | string | no | `read-only` |"))
        .expect("the identity-providers max_admin_scope row");
    assert!(
        !line.contains("is an unknown scope token and fails `--validate`/boot"),
        "an unnamed provider's value is never checked, so it does not always fail: {line}"
    );
    assert!(
        line.contains(
            "checked only when an `auth.chain` or `auth.admin_auth` entry names this provider"
        ),
        "the row must say when the value is checked: {line}"
    );
}

const FAILOVER_MD: &str = include_str!("../../../../docs/failover.md");
const CIRCUIT_BREAKER_MD: &str = include_str!("../../../../docs/circuit-breaker.md");

/// The line of `page` that contains `needle`.
fn line_with<'a>(page: &'a str, needle: &str) -> &'a str {
    let lines: Vec<&str> = page.lines().filter(|line| line.contains(needle)).collect();
    assert_eq!(
        lines.len(),
        1,
        "expected one line with `{needle}`: {lines:?}"
    );
    lines[0]
}

/// Core reads no size from a context-length refusal (`far_end_tests`
/// `a_context_length_refusal_excludes_only_the_member_that_refused`): only the member that refused is
/// left out of the walk, so the failover page may not promise exclusion by `context_max`.
#[test]
fn failover_page_says_only_the_refusing_member_is_left_out() {
    assert!(
        !FAILOVER_MD.contains("whose declared `context_max`"),
        "the page promises context_max-based exclusion"
    );
    assert!(
        !FAILOVER_MD.contains("larger (or unknown-context)"),
        "the page promises a retry to a larger member"
    );
    assert!(
        FAILOVER_MD
            .contains("The member that refused is left out of the rest of this request's walk"),
        "the page states what is excluded"
    );
}

#[test]
fn no_page_claims_a_context_length_failover_to_a_larger_context_member() {
    for (name, page) in [
        ("circuit-breaker.md", CIRCUIT_BREAKER_MD),
        ("configuration.md", CONFIGURATION_MD),
        ("failover.md", FAILOVER_MD),
    ] {
        assert!(
            !page.to_ascii_lowercase().contains("larger-context member"),
            "{name} claims a failover to a larger-context member"
        );
    }
}

#[test]
fn the_context_max_row_does_not_promise_failover_by_size() {
    let row = line_with(CONFIGURATION_MD, "| `context_max` |");
    assert!(
        row.contains("core does not exclude members by it"),
        "context_max row: {row}"
    );
}

const MIGRATION_MD: &str = include_str!("../../../../docs/migration-1.6.md");

/// A refused 1.5.5 plugin is printed and not loaded; no audit record is written on a plugin
/// refusal. The ABI refusal carries no download link: `validate_abi` (busbar-artifact-verifier
/// sign.rs) names no plugin and the loader builds no `Refusal` for it; a link comes only from
/// `Refusal::named` on a stamped image. The note says what did not match and how to rebuild.
#[test]
fn migration_note_states_what_a_refused_155_plugin_gets() {
    let at = MIGRATION_MD
        .find("**1.5.5 plugins are refused.**")
        .expect("the 1.5.5 plugin refusal bullet");
    let end = MIGRATION_MD[at..]
        .find("\n- ")
        .map_or(MIGRATION_MD.len(), |n| at + n + 1);
    let bullet = MIGRATION_MD[at..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !bullet.contains("an audit record"),
        "a plugin refusal writes no audit record: {bullet}"
    );
    assert!(
        bullet.contains("an explanation"),
        "the explanation: {bullet}"
    );
    assert!(
        !bullet.contains("download link when"),
        "a refused 1.5.5 build carries no download link: {bullet}"
    );
    assert!(
        bullet.contains(
            "an explanation of what did not match and how to rebuild; it carries no download link"
        ),
        "the refusal explains the mismatch and the rebuild, and carries no link: {bullet}"
    );
    assert!(
        bullet.contains("The refusal is printed, not written to the audit log."),
        "printed, not audited: {bullet}"
    );
    assert!(
        bullet.contains("Rebuild or install the 1.6.0 release."),
        "the remedy: {bullet}"
    );
}

/// HOOKS-ATTACH (MAIN ruling 9 Dec 2026; CHANGELOG 1.6.0): a server's or agent's own `hooks:` list
/// attaches, additive to the section's, and the hooks page says so.
#[test]
fn the_hooks_page_states_a_registrations_own_hooks_add_to_the_section_list() {
    assert!(
        HOOKS_MD.contains("ADDS to the section list"),
        "a per-server or per-agent hooks list adds to the section list"
    );
    assert!(
        !HOOKS_MD.contains("accepted only at the section level"),
        "the hooks page no longer says hooks: is section-level only"
    );
}

const THREAT_MODEL_MD: &str = include_str!("../../../../THREAT_MODEL.md");

/// The threat model with every run of whitespace folded to one space, so a wrapped sentence matches.
fn guard_export_flat(page: &str) -> String {
    page.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// T1 states what a guard-refused export URL does: the check-time refusals name the instance
/// (BUSBAR-3132, BUSBAR-3160), the dial-time refusal is BUSBAR-5051 per delivery with the exporter
/// still enabled, and nothing "disables" the exporter.
#[test]
fn the_threat_model_states_what_a_guard_refused_export_url_does() {
    let flat = guard_export_flat(THREAT_MODEL_MD);
    assert!(
        !flat.contains("disables that exporter with a diagnostic"),
        "no code path disables an exporter for a refused URL"
    );
    for needle in [
        "BUSBAR-3132",
        "BUSBAR-3160",
        "BUSBAR-5051",
        "the exporter stays enabled",
    ] {
        assert!(flat.contains(needle), "T1 must state `{needle}`");
    }
}

/// The T1 connect-time bullet covers export and open-web destinations, not only provider dials.
#[test]
fn the_threat_model_connect_bullet_covers_export_and_open_web_destinations() {
    let flat = guard_export_flat(THREAT_MODEL_MD);
    let at = flat
        .find("**At connect**")
        .expect("T1 has an at-connect bullet");
    let bullet = &flat[at..];
    let end = bullet
        .find("- The connector never follows")
        .unwrap_or(bullet.len());
    assert!(
        bullet[..end].contains("export and open-web destinations"),
        "the connect-time bullet: {}",
        &bullet[..end]
    );
}

const SECURITY_SUPPORTED_MD: &str = include_str!("../../../../SECURITY.md");

/// The bullet of the supported-lines list that begins with `**<line>**`.
fn security_supported_line<'a>(page: &'a str, line: &str) -> &'a str {
    let marker = format!("- **{line}**");
    page.lines()
        .find(|l| l.starts_with(&marker))
        .unwrap_or_else(|| panic!("no supported-lines bullet for {line}"))
}

#[test]
fn security_md_lists_every_line_the_policy_still_supports() {
    for (line, marker) in [
        ("1.6.x", "from its release"),
        (
            "1.5.x",
            "until the later of 2027-08-01 and 6 months after `v1.6.0`",
        ),
    ] {
        let bullet = security_supported_line(SECURITY_SUPPORTED_MD, line);
        assert!(bullet.contains(marker), "{bullet}");
    }
    for (line, tag) in [
        ("1.4.x", "`v1.4.0`, 2026-07-19"),
        ("1.3.x", "`v1.3.0`, 2026-07-13"),
        ("1.2.x", "`v1.2.0`, 2026-07-10"),
        ("1.1.x", "`v1.1.0`, 2026-06-30"),
        ("1.0.x", "`v1.0.0`, 2026-06-21"),
    ] {
        let bullet = security_supported_line(SECURITY_SUPPORTED_MD, line);
        assert!(bullet.contains(tag), "{bullet}");
        assert!(bullet.contains("End of life"), "{bullet}");
        assert!(!bullet.contains("until 2027-"), "{bullet}");
    }
}

const SECURITY_SIGNING_MD: &str = include_str!("../../../../SECURITY.md");

/// The "Supported versions" section of SECURITY.md, up to the backport policy heading.
fn security_supported_section(page: &str) -> &str {
    let start = page
        .find("## Supported versions")
        .expect("Supported versions heading");
    let rest = &page[start..];
    &rest[..rest
        .find("## Security backport policy")
        .unwrap_or(rest.len())]
}

#[test]
fn security_md_does_not_claim_signed_version_tags() {
    let section = security_supported_section(SECURITY_SIGNING_MD);
    assert!(
        !section.contains("signed version tag"),
        "released tags are annotated but carry no signature: {section}"
    );
}

#[test]
fn security_md_names_what_is_signed_and_how_it_is_verified() {
    let section = security_supported_section(SECURITY_SIGNING_MD);
    assert!(
        in_order(
            section,
            &[
                "SHA256SUMS",
                "cosign",
                "release/engine-artifacts.pub",
                "docs/verify.md"
            ]
        ),
        "name the signed SHA256SUMS, cosign, the committed key and the verify guide: {section}"
    );
    assert!(
        section.contains("git tags are not signed"),
        "state that git tags are not signed: {section}"
    );
}

/// BUSBAR-3125 is not live in 1.6.0 (no admitted auth image declares the credential-endpoint flag), so
/// the reference and the changelog say `api_key: none` beside `jwt-bearer`/`oauth-client-credentials`
/// is not yet refused, instead of promising a refusal.
#[test]
fn keyless_signed_styles_are_documented_as_not_yet_refused() {
    const CHANGELOG_FOR_3125: &str = include_str!("../../../../CHANGELOG.md");
    assert!(
        !CONFIGURATION_MD.contains("`none` is rejected with `auth: jwt-bearer`"),
        "configuration.md still promises a refusal 1.6.0 does not make"
    );
    assert!(
        CONFIGURATION_MD
            .contains("1.6.0 does not yet refuse `api_key: none` with `auth: jwt-bearer`"),
        "configuration.md must say the combination is not yet refused"
    );
    assert!(
        !CHANGELOG_FOR_3125.contains("(not with `jwt-bearer` or `oauth-client-credentials`)"),
        "CHANGELOG.md still implies the combination is refused"
    );
    assert!(
        CHANGELOG_FOR_3125.contains("1.6.0 does not yet refuse that combination"),
        "CHANGELOG.md must say the combination is not yet refused"
    );
}

/// XC-F08 (PROM-f1cb579b9df54c6a, owner rule 42): an identified principal that earns no grant (no
/// roles, or unbound roles) is refused with HTTP 403 `insufficient_scope`, never 401: busbar-kernel
/// auth/mod.rs answers `IdentityRefusal::NoGrant` with `ChallengeError::InsufficientScope`, and
/// root/off_path/serve_lines.rs says the same over HTTP. The CHANGELOG's Upgrade notes and the
/// migration guide state that status, as the CHANGELOG's own Security entry and decisions table do.
#[test]
fn a_principal_with_no_grant_is_documented_as_403_insufficient_scope() {
    const CHANGELOG_FOR_NO_GRANT: &str = include_str!("../../../../CHANGELOG.md");
    const MIGRATION_FOR_NO_GRANT: &str = include_str!("../../../../docs/migration-1.6.md");
    for (page, text, marker) in [
        (
            "CHANGELOG.md",
            CHANGELOG_FOR_NO_GRANT,
            "An identified principal that earns no governance key",
        ),
        (
            "docs/migration-1.6.md",
            MIGRATION_FOR_NO_GRANT,
            "An identified principal that earns no grant",
        ),
    ] {
        let at = text
            .find(marker)
            .unwrap_or_else(|| panic!("{page} states the no-grant refusal ({marker})"));
        // The one bullet: its first line and the continuation lines up to the next bullet.
        let mut lines = text[at..].lines();
        let first = lines.next().unwrap_or_default();
        let entry: String = std::iter::once(first)
            .chain(lines.take_while(|line| !line.trim_start().starts_with("- ")))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            entry.contains("403") && entry.contains("insufficient_scope"),
            "{page}: the no-grant refusal is 403 insufficient_scope: {entry}"
        );
        assert!(
            !entry.contains("`401`"),
            "{page}: the no-grant refusal is not a 401: {entry}"
        );
    }
}

/// MIG-ldap-pin (PROM-a8df9e98fe3c3d97): the migration guide names the LDAP plugin revision this
/// Engine pins. The commit docs/migration-1.6.md tells an LDAP operator to install is the prefix of
/// the `busbar-auth-ldap` commit `scripts/ci-product-pins.json` pins.
#[test]
fn the_migration_guide_names_the_pinned_ldap_plugin_commit() {
    const MIGRATION_FOR_LDAP: &str = include_str!("../../../../docs/migration-1.6.md");
    const PINS: &str = include_str!("../../../../scripts/ci-product-pins.json");
    let at = PINS
        .find("\"repo\": \"busbar-auth-ldap\"")
        .expect("the product pins name busbar-auth-ldap");
    let after = &PINS[at..];
    let commit_at = after
        .find("\"commit\": \"")
        .expect("the LDAP pin states its commit")
        + 11;
    let pinned = &after[commit_at..commit_at + 40];
    assert!(
        pinned.bytes().all(|b| b.is_ascii_hexdigit()),
        "a full commit id: {pinned}"
    );
    let named = MIGRATION_FOR_LDAP
        .split("built from `busbar-auth-ldap` commit `")
        .nth(1)
        .and_then(|rest| rest.split('`').next())
        .expect("the migration guide names the LDAP plugin commit");
    assert!(
        named.len() >= 10 && pinned.starts_with(named),
        "the guide's LDAP commit {named} is the pinned {pinned}"
    );
}

/// MIG-sdk-package (PROM-369c6160a9bdcbfc): the migration guide names the SDK package that exists at
/// this Engine revision: "rebuild it against the 1.6.0 SDK, `busbar-plugin-sdk`", the package
/// crates/busbar-plugin-sdk/Cargo.toml declares.
#[test]
fn the_migration_guide_names_the_sdk_package_this_engine_builds() {
    const MIGRATION_FOR_SDK: &str = include_str!("../../../../docs/migration-1.6.md");
    const SDK_MANIFEST: &str = include_str!("../../../../crates/busbar-plugin-sdk/Cargo.toml");
    assert!(
        SDK_MANIFEST
            .lines()
            .any(|line| line.trim() == "name = \"busbar-plugin-sdk\""),
        "the SDK package is busbar-plugin-sdk"
    );
    assert!(
        MIGRATION_FOR_SDK.contains("rebuild it against the 1.6.0 SDK, `busbar-plugin-sdk`"),
        "the migration guide names the SDK package"
    );
}

/// MAIN ruling (PROM-18c3143b3e2caa70; owner design: planes write the ledger and core bills rate
/// card x ledger, with no balance checkpoints): `GET /api/v1/admin/verify` keeps `checkpoints`,
/// `since`, `book_verified` and `discrepancies` for API stability, and answers them as constants
/// (root/units_admin/bound.rs verify_effect: 0, null, false, 0). The admin API page and the published
/// `VerifyView` say so, consistently: neither claims a sealed checkpoint is re-hashed or a book is
/// measured, and each of the four members is documented as not applicable on this release.
#[test]
fn the_verify_answer_documents_its_checkpoint_fields_as_not_applicable() {
    use busbar_contract::json::{self, JsonValueTrait as _};
    const ADMIN_API_FOR_VERIFY: &str = include_str!("../../../../docs/admin-api.md");
    const OPENAPI_FOR_VERIFY: &str = include_str!("../../../../dist/default/openapi.json");

    let row = ADMIN_API_FOR_VERIFY
        .lines()
        .find(|line| line.starts_with("| `verify` |"))
        .expect("the admin API page has the verify row");
    assert!(
        !row.contains("every sealed checkpoint re-hashes")
            && !row.contains("measured against the last checkpoint"),
        "the verify row claims checkpoint and book checks the node does not run: {row}"
    );
    assert!(
        row.contains("no balance checkpoints are sealed"),
        "the verify row says no balance checkpoints are sealed: {row}"
    );

    let document =
        json::parse_value(OPENAPI_FOR_VERIFY.as_bytes()).expect("the admin document parses");
    let view = &document["components"]["schemas"]["VerifyView"]["properties"];
    for member in ["checkpoints", "since", "book_verified", "discrepancies"] {
        let said = view[member]["description"].as_str().unwrap_or_default();
        assert!(
            said.starts_with("Not applicable on this release"),
            "VerifyView.{member} is documented as not applicable on this release: {said}"
        );
    }
    let findings = view["findings"]["description"].as_str().unwrap_or_default();
    assert!(
        !findings.contains("a checkpoint edited after it was sealed"),
        "VerifyView.findings names only what verify can find: {findings}"
    );
}
