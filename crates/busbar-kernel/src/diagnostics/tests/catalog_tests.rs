// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn local_framer_catalog_names_the_emitted_context_and_health_disposition() {
    let diagnostic = Catalogue::NEUTRAL
        .by_code(5052)
        .expect("the local framing refusal is catalogued");
    assert_eq!(diagnostic.class, Class::Proxy);
    assert!(
        !diagnostic.retired,
        "{} is still emitted",
        diagnostic.banner()
    );
    assert!(
        diagnostic.summary.contains("member set")
            && diagnostic.summary.contains("member and framing fault")
    );
    assert!(diagnostic.summary.contains("before any answer"));
    assert!(diagnostic
        .summary
        .contains("without charging member health"));
}

#[test]
fn codes_are_unique() {
    let mut seen = std::collections::BTreeSet::new();
    for d in REGISTRY {
        assert!(
            seen.insert(d.code),
            "duplicate diagnostic code {} ({})",
            d.code,
            d.slug
        );
    }
}

/// BUSBAR-4058: only the mint and the revoke report it (auth/delegate.rs), also when the keyset could
/// not sign the claims or the random source failed; verifying a delegated token never reports it.
#[test]
fn the_delegate_signer_refusal_names_mint_and_revoke_and_never_verify() {
    let entry = Catalogue::NEUTRAL
        .by_code(4058)
        .expect("BUSBAR-4058 is catalogued");
    assert!(
        entry.summary.contains("refused its claims")
            && entry.summary.contains("random source failed")
            && entry.summary.contains("`DELETE /auth/delegate/<id>`")
            && entry
                .summary
                .contains("Verifying a delegated token never reports this code"),
        "4058 states what it refuses and what it does not: {}",
        entry.summary
    );
    assert!(
        !entry.summary.contains("minted or verified"),
        "4058 never claims to refuse verification: {}",
        entry.summary
    );
}

#[test]
fn code_thousands_digit_matches_class() {
    for d in REGISTRY {
        assert_eq!(
            d.code / 1000,
            d.class.ordinal(),
            "{} ({}) is in class {:?} (ordinal {}) but its code's thousands digit is {}",
            d.banner(),
            d.slug,
            d.class,
            d.class.ordinal(),
            d.code / 1000,
        );
        assert!(
            !d.code.is_multiple_of(1000),
            "{} ({}): the x000 slot is reserved for the class itself, not a member",
            d.banner(),
            d.slug
        );
    }
}

/// BUSBAR-4056: a full per-node rate table (RateTableFull, governance/delegate_mint.rs) refuses a root
/// not yet tracked under this code too, so its page names that case beside the spent window.
#[test]
fn the_delegate_rate_refusal_names_the_full_rate_table() {
    let entry = Catalogue::NEUTRAL
        .by_code(4056)
        .expect("BUSBAR-4056 is catalogued");
    assert!(
        entry.summary.contains("the window is spent")
            && entry.summary.contains("65,536 root keys")
            && entry.summary.contains("a root key it does not yet track"),
        "4056 names both refusals it reports: {}",
        entry.summary
    );
}

#[test]
fn slugs_are_unique_and_kebab_case() {
    let mut seen = std::collections::BTreeSet::new();
    for d in REGISTRY {
        assert!(
            seen.insert(d.slug),
            "duplicate slug {:?} (code {})",
            d.slug,
            d.code
        );
        assert!(!d.slug.is_empty(), "{} has an empty slug", d.banner());
        assert!(
            d.slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "slug {:?} (code {}) is not kebab-case (lowercase/digits/hyphen only)",
            d.slug,
            d.code
        );
        assert!(
            !d.slug.starts_with('-') && !d.slug.ends_with('-') && !d.slug.contains("--"),
            "slug {:?} (code {}) has a leading/trailing/double hyphen",
            d.slug,
            d.code
        );
    }
}

#[test]
fn banner_is_zero_padded() {
    assert_eq!(
        DURABLE_WRITETHROUGH_BELOW_FLOOR.banner().to_string(),
        "BUSBAR-1001"
    );
    assert_eq!(Banner(42).to_string(), "BUSBAR-0042");
}

#[test]
fn every_live_entry_documents_meaning_and_action() {
    for d in REGISTRY {
        if d.retired {
            continue;
        }
        assert!(
            d.summary.len() > 20,
            "{} ({}) has no real summary",
            d.banner(),
            d.slug
        );
        assert!(
            d.action.len() > 3,
            "{} ({}) has no action (use \"None — self-heals.\" if truly none)",
            d.banner(),
            d.slug
        );
    }
}

/// BUSBAR-5021/5024: an empty fail-closed restrict refuses the request with HTTP 503 in core's own
/// words: the required-gate refusal at the hook stage (plane_driver/port_hooks/stage.rs
/// `unavailable`), or the spill's (busbar-kernel-egress wire.rs `DETAIL_RESTRICT_NO_LANE`) when a
/// spill lands in a member set the restriction leaves empty. Each page names both.
#[test]
fn an_empty_rejecting_restrict_names_the_503_the_caller_receives() {
    for code in [5021, 5024] {
        let entry = Catalogue::NEUTRAL
            .by_code(code)
            .expect("the empty rejecting restrict is catalogued");
        for words in [
            "HTTP 503",
            "A required gate could not complete. Please retry shortly.",
            "No upstream satisfies a required gate's restriction. Please retry shortly.",
        ] {
            assert!(
                entry.summary.contains(words),
                "BUSBAR-{code} names the refusal the caller receives ({words}): {}",
                entry.summary
            );
        }
    }
}

#[test]
fn lookup_by_code_works() {
    assert_eq!(
        Catalogue::NEUTRAL.by_code(1001).map(|d| d.slug),
        Some("durable-writethrough-below-floor")
    );
    assert!(Catalogue::NEUTRAL.by_code(9999).is_none());
}

/// BUSBAR-4025: the generated issuer key is kept sealed in the core store and reused across restarts
/// and nodes (generated_key_is_store_kept_and_never_read_back), so its page never calls it ephemeral.
#[test]
fn the_generated_issuer_key_is_described_as_kept_in_the_core_store() {
    let entry = Catalogue::NEUTRAL
        .by_code(4025)
        .expect("BUSBAR-4025 is catalogued");
    assert!(
        entry.summary.contains("keeps it in the core store")
            && entry.summary.contains("It is generated once")
            && entry
                .summary
                .contains("serves no issuer rather than generate a second key"),
        "4025 states where the generated key is kept: {}",
        entry.summary
    );
    for text in [entry.title, entry.summary, entry.action] {
        assert!(
            !text.to_lowercase().contains("ephemeral") && !text.contains("restart invalidates"),
            "4025 never says the kept key dies on restart: {text}"
        );
    }
}

#[test]
fn the_ephemeral_store_diagnostic_covers_admin_config_changes() {
    let entry = Catalogue::NEUTRAL
        .by_code(8016)
        .expect("BUSBAR-8016 is catalogued");
    assert!(
        entry.summary.contains("Admin-API config changes")
            && entry.summary.contains("restart-only ones")
            && entry.summary.contains("are refused"),
        "8016 tells the operator what an in-memory Store does to admin config changes: {}",
        entry.summary
    );
    assert!(
        entry.action.contains("edit config.yaml and restart"),
        "8016 names the route for a restart-only change: {}",
        entry.action
    );
}

/// BUSBAR-4036: an unknown source shares one bucket for sign-ins only; the admin door never buckets
/// it (admin_door_counts_only_presented_and_refused_credentials_per_source, B2).
#[test]
fn the_unknown_client_address_page_says_the_admin_door_does_not_bucket_it() {
    let entry = Catalogue::NEUTRAL
        .by_code(4036)
        .expect("BUSBAR-4036 is catalogued");
    assert!(
        entry.summary.contains("Every such sign-in request")
            && entry
                .summary
                .contains("never counted or throttled by the admin door"),
        "4036 scopes the shared bucket to sign-ins: {}",
        entry.summary
    );
}

#[test]
fn the_error_map_class_code_no_release_emitted_is_not_catalogued() {
    assert!(
        Catalogue::NEUTRAL.by_code(3022).is_none(),
        "BUSBAR-3022 has no emitter"
    );
    assert!(
        REGISTRY
            .iter()
            .all(|d| d.slug != "config-error-map-class-unrecognized"),
        "config-error-map-class-unrecognized has no emitter"
    );
}

#[test]
fn config_overlay_rejected_is_registered() {
    assert_eq!(CONFIG_OVERLAY_REJECTED.code, 3023);
    assert_eq!(CONFIG_OVERLAY_REJECTED.severity, Severity::Actionable);
    assert_eq!(
        Catalogue::NEUTRAL.by_code(3023).map(|d| d.slug),
        Some("config-overlay-rejected"),
        "CONFIG_OVERLAY_REJECTED must be in REGISTRY and resolvable by code"
    );
}

const fn lent_entry(code: u16, slug: &'static str) -> Diagnostic {
    Diagnostic {
        code,
        class: Class::Plane,
        slug,
        title: "A plane-contributed condition",
        severity: Severity::Actionable,
        summary: "A test plane's own condition, folded into one root's catalogue only.",
        action: "None: a test entry.",
        since: "1.6.0",
        retired: false,
    }
}

static ONE: Diagnostic = lent_entry(7996, "lent-catalogue-one");
static TWO: Diagnostic = lent_entry(7997, "lent-catalogue-two");

#[test]
fn two_catalogues_lent_in_one_process_each_resolve_only_their_own_codes() {
    let one = Catalogue::lent(Box::leak(Box::new([&ONE])));
    let two = Catalogue::lent(Box::leak(Box::new([&TWO])));
    assert_eq!(
        one.by_code(7996).map(|d| d.slug),
        Some("lent-catalogue-one")
    );
    assert!(
        one.by_code(7997).is_none(),
        "the first catalogue holds no second-root code"
    );
    assert_eq!(
        two.by_code(7997).map(|d| d.slug),
        Some("lent-catalogue-two")
    );
    assert!(
        two.by_code(7996).is_none(),
        "the second catalogue holds no first-root code"
    );
    assert!(
        Catalogue::NEUTRAL.by_code(7996).is_none() && Catalogue::NEUTRAL.by_code(7997).is_none()
    );
    for (catalogue, own) in [(one, 7996u16), (two, 7997)] {
        let all = catalogue.all();
        assert_eq!(
            all.len(),
            REGISTRY.len() + 1,
            "the built-ins and the one lent entry"
        );
        assert!(all.iter().any(|d| d.code == own));
        assert!(
            catalogue.by_code(1001).is_some(),
            "the built-ins stay in every catalogue"
        );
        assert_eq!(catalogue.installed().len(), 1);
    }
}

#[test]
fn retired_env_var_diagnostics_match_published_docs() {
    let published: Vec<busbar_contract::json::Value> =
        busbar_contract::json::parse_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/diagnostics.json"
        )))
        .unwrap();
    let page = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/diagnostics.md"
    ));
    for diagnostic in [&RETIRED_ENV_VAR_IGNORED, &DEPRECATED_ENV_VAR_HONORED] {
        let rendered: Vec<busbar_contract::json::Value> =
            busbar_contract::json::parse_str(&render_json_for(&[diagnostic])).unwrap();
        assert_eq!(
            published
                .iter()
                .find(|entry| entry["number"] == diagnostic.code)
                .unwrap_or_else(|| panic!("{} is not published", diagnostic.banner())),
            &rendered[0],
            "docs/diagnostics.json drifted from the catalog for {}",
            diagnostic.banner()
        );
        let rendered = render_markdown_for(&[diagnostic]);
        let entry = &rendered[rendered.find("<a id=").unwrap()..];
        assert!(
            page.contains(entry),
            "docs/diagnostics.md drifted from the catalog for {}",
            diagnostic.banner()
        );
    }
    assert!(
        DEPRECATED_ENV_VAR_HONORED
            .action
            .contains(&RETIRED_ENV_VAR_IGNORED.banner().to_string()),
        "the retired {} must point operators at {}",
        DEPRECATED_ENV_VAR_HONORED.banner(),
        RETIRED_ENV_VAR_IGNORED.banner()
    );
}

#[test]
fn plane_judge_unavailable_is_a_registered_diagnostic() {
    assert_eq!(PLANE_JUDGE_UNAVAILABLE.code, 7108);
    assert_eq!(PLANE_JUDGE_UNAVAILABLE.slug, "plane-judge-unavailable");
    assert!(!std::hint::black_box(PLANE_JUDGE_UNAVAILABLE.retired));
    assert!(
        REGISTRY.iter().any(|d| d.code == 7108),
        "the code is in the built-in registry, so its docs page is generated"
    );
}

#[test]
fn the_page_intro_names_the_plugin_error_code_form_in_page_and_generator() {
    let page = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/diagnostics.md"
    ));
    let rendered = render_markdown_for(&[]);
    let line = rendered
        .lines()
        .find(|l| l.contains("BUSBAR-<plugin>-NNNN"))
        .expect("the generated intro names the plugin error-code form");
    assert!(
        page.lines().any(|l| l == line),
        "docs/diagnostics.md intro drifted from the generator"
    );
}

/// BUSBAR-4005 and BUSBAR-4006 were emitted by the deleted kernel router chain (a blocking-offload
/// permit wait and a join of its blocking task). The native data chain runs on the async path with
/// neither, so nothing can emit them: they are retired, never reused, and not live orphan codes.
#[test]
fn the_deleted_router_chain_offload_codes_are_retired() {
    for (code, slug) in [
        (4005, "auth-offload-saturated"),
        (4006, "auth-chain-panicked"),
    ] {
        let d = Catalogue::NEUTRAL
            .by_code(code)
            .unwrap_or_else(|| panic!("{code} keeps its number in the registry"));
        assert_eq!(d.slug, slug);
        assert!(d.retired, "{code} has no emitter and must be retired");
        assert!(d.title.ends_with("— RETIRED"), "{code} title: {}", d.title);
    }
}

/// BUSBAR-6011 and BUSBAR-6012 reported the data-directory file floor (`plugin-highwater.json`).
/// The automatic first-party floor belongs to the configured Store (docs/plugins.md: busbar does not
/// read or write that file, even with `BUSBAR_DATA_DIR` set), so neither condition can occur: both
/// are retired, never reused, and their pages send the operator to the Store.
#[test]
fn the_data_directory_floor_file_codes_are_retired() {
    for (code, slug) in [
        (6011, "plugin-firstparty-floor-unreadable"),
        (6012, "plugin-firstparty-floor-unwritable"),
    ] {
        let d = Catalogue::NEUTRAL
            .by_code(code)
            .unwrap_or_else(|| panic!("{code} keeps its number in the registry"));
        assert_eq!(d.slug, slug);
        assert!(
            d.retired,
            "{code} has no reachable emitter and must be retired"
        );
        assert!(d.title.ends_with("— RETIRED"), "{code} title: {}", d.title);
        assert!(
            d.summary.starts_with("RETIRED. Nothing emits this code")
                && d.summary.contains("Store"),
            "{code} summary: {}",
            d.summary
        );
    }
}

/// 1.6.0 removed `--ignore-overlay` (it is a usage error naming `--config-only`), so no catalogue
/// entry may tell an operator to use it and 8012 must name the flag that causes it.
#[test]
fn no_diagnostic_names_the_removed_ignore_overlay_flag() {
    for diagnostic in REGISTRY {
        for (field, text) in [
            ("title", diagnostic.title),
            ("summary", diagnostic.summary),
            ("action", diagnostic.action),
        ] {
            assert!(
                !text.contains("ignore-overlay"),
                "{} {field} names the removed --ignore-overlay flag: {text}",
                diagnostic.banner()
            );
        }
    }
    let ignored = &OVERLAY_IGNORED;
    assert!(
        ignored.summary.contains("--config-only") && ignored.action.contains("--config-only"),
        "8012 names the flag that causes it"
    );
}

/// THE CATALOG ADVERTISES ONLY WHAT IS EMITTED. Every live (not retired) built-in code must have an
/// emitter in the shipped source: its const named (`diag_warn!(NAME, ..)`, `NAME.coded(..)`), its
/// typed constructor called (`coded::name(..)`), or its `BUSBAR-NNNN` spelled in code. A live code
/// nothing emits sends an operator to a page for a condition busbar never reports: emit it where
/// the condition occurs, or retire it (`retired: true`, the number kept). Test code, comments, the
/// catalog table itself and a contract-owned code's own definition do not count.
#[test]
fn every_live_catalog_code_has_an_emitter() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    };

    // The const name of every built-in code: the table's own entries, then the contract-owned ones
    // it re-exports (named by their definition in busbar-contract).
    let catalog = root.join("crates/busbar-kernel/src/diagnostics/mod.rs");
    let source = read(&catalog);
    let (outside_head, rest) = source
        .split_once("\ndiagnostics! {\n")
        .expect("the catalog table opens with `diagnostics! {`");
    let (table, outside_tail) = rest
        .split_once("\n}\n")
        .expect("the catalog table closes with `}` at column 0");
    let mut names: std::collections::BTreeMap<u16, String> = std::collections::BTreeMap::new();
    let mut reexported = Vec::new();
    for line in table.lines() {
        let line = line.trim();
        if let Some((name, after)) = line.split_once(" = ") {
            if name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                if let Some(Ok(code)) = after.split(',').next().map(str::parse::<u16>) {
                    names.insert(code, name.to_owned());
                }
            }
        } else if let Some((name, _)) = line.split_once(" in busbar_contract::diagnostic;") {
            reexported.push(name.to_owned());
        }
    }
    // busbar_contract::diagnostic re-exports the shapes, and the section split's CONFIG_RESERVED_NAME, from
    // busbar-plugin-sdk (shared helpers live once, there): a re-exported row is defined in either file.
    let contract = read(&root.join("crates/busbar-contract/src/diagnostic.rs"))
        + &read(&root.join("crates/busbar-plugin-sdk/src/diagnostic.rs"));
    for name in &reexported {
        let head = format!("pub const {name}: Diagnostic = Diagnostic {{");
        let (_, body) = contract
            .split_once(&head)
            .unwrap_or_else(|| panic!("{name} is defined in busbar_contract::diagnostic"));
        let code = body
            .lines()
            .find_map(|l| l.trim().strip_prefix("code: "))
            .and_then(|c| c.trim_end_matches(',').parse::<u16>().ok())
            .unwrap_or_else(|| panic!("{name}'s definition states its code"));
        names.insert(code, name.clone());
    }

    // The shipped lines of one file: comment lines, a contract-owned code's own definition and an
    // inline `#[cfg(test)] mod .. { .. }` (skipped to its closing brace) are not emitters.
    fn shipped(text: &str, corpus: &mut String) {
        let mut lines = text.lines().peekable();
        let mut test_depth: Option<usize> = None;
        while let Some(line) = lines.next() {
            if let Some(depth) = test_depth.as_mut() {
                let opens = line.matches('{').count();
                let closes = line.matches('}').count();
                *depth = (*depth + opens).saturating_sub(closes);
                if *depth == 0 {
                    test_depth = None;
                }
                continue;
            }
            let trimmed = line.trim_start();
            let test_mod = lines.peek().is_some_and(|next| {
                next.trim_start().starts_with("mod ") && next.trim_end().ends_with('{')
            });
            if trimmed == "#[cfg(test)]" && test_mod {
                // The `mod .. {` line comes next and opens the depth this skips to its close.
                test_depth = Some(0);
                continue;
            }
            if trimmed.starts_with("//")
                || (trimmed.starts_with("pub const ")
                    && trimmed.ends_with(": Diagnostic = Diagnostic {"))
            {
                continue;
            }
            corpus.push_str(line);
            corpus.push('\n');
        }
    }
    let mut corpus = String::new();
    shipped(outside_head, &mut corpus);
    shipped(outside_tail, &mut corpus);
    // The shipped source: every .rs under crates/ and dist/ that is not a test, a bench, the test
    // harness crates or a build output.
    let mut dirs = vec![root.join("crates"), root.join("dist")];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let file = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if path.is_dir() {
                if !matches!(
                    file.as_str(),
                    "tests"
                        | "benches"
                        | "target"
                        | "fixtures"
                        | "busbar-plugin-test"
                        | "busbar-plugin-bench"
                        | "busbar-plugin-conformance"
                ) {
                    dirs.push(path);
                }
                continue;
            }
            if !file.ends_with(".rs")
                || file.ends_with("_tests.rs")
                || file == "tests.rs"
                || path == catalog
            {
                continue;
            }
            shipped(&read(&path), &mut corpus);
        }
    }

    // One pass: every identifier the source names, and every `BUSBAR-NNNN` it spells.
    let words: std::collections::HashSet<&str> = corpus
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    let spelled: std::collections::HashSet<u16> = corpus
        .split("BUSBAR-")
        .skip(1)
        .filter_map(|after| {
            let digits = after.get(..4)?;
            let more = after[4..].starts_with(|c: char| c.is_ascii_digit());
            if more || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            digits.parse().ok()
        })
        .collect();
    let mut unemitted = Vec::new();
    for d in REGISTRY.iter().filter(|d| !d.retired) {
        let name = names
            .get(&d.code)
            .unwrap_or_else(|| panic!("{} has a const name in the catalog table", d.banner()));
        let constructor = name.to_ascii_lowercase();
        if !(words.contains(name.as_str())
            || words.contains(constructor.as_str())
            || spelled.contains(&d.code))
        {
            unemitted.push(format!("{} {name}", d.banner()));
        }
    }
    assert!(
        unemitted.is_empty(),
        "{} live catalog code(s) have no emitter in the shipped source; emit each where its \
         condition occurs, or retire it:\n{}",
        unemitted.len(),
        unemitted.join("\n")
    );
}

/// BND-OPERATOR-HOSTS (designer 2A-sec 20:27, the :3164 text): the private-reach remedy states that only an
/// http, https, ws or wss URL may leave its port to the scheme's default (any other URL states its port), and
/// the published pages say the same.
#[test]
fn the_private_reach_remedy_states_that_only_a_web_url_may_leave_its_default_port() {
    let entry = Catalogue::NEUTRAL
        .by_code(3164)
        .expect("BUSBAR-3164 is catalogued");
    assert!(
        entry.action.contains("state the port")
            && entry
                .action
                .contains("only an http, https, ws or wss URL may leave its default port"),
        "3164 names the remedy and the four web schemes: {}",
        entry.action
    );
    assert!(
        !entry.action.contains("or its scheme's default port"),
        "3164 no longer offers any scheme's default port: {}",
        entry.action
    );
    let published: Vec<busbar_contract::json::Value> =
        busbar_contract::json::parse_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/diagnostics.json"
        )))
        .unwrap();
    let rendered: Vec<busbar_contract::json::Value> =
        busbar_contract::json::parse_str(&render_json_for(&[entry])).unwrap();
    assert_eq!(
        published
            .iter()
            .find(|published| published["number"] == entry.code)
            .expect("BUSBAR-3164 is published"),
        &rendered[0],
        "docs/diagnostics.json drifted from the catalog for {}",
        entry.banner()
    );
    let page = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/errors/1.6/BUSBAR-3164.md"
    ));
    assert!(
        page.contains(entry.action),
        "docs/errors/1.6/BUSBAR-3164.md drifted"
    );
}

/// RC3 (designer 2A-sec 19:43): the two caller-key refusals are runtime 401s, filed Auth in the auth range
/// (key refused BUSBAR-4073, key absent BUSBAR-4074: byok-resit, g4 holds 4070/4071 on dev c1eac6b932); their
/// config-range numbers 3187 and 3190 stay in the catalogue retired, never reused.
#[test]
fn the_caller_key_refusals_are_filed_auth_and_their_config_numbers_are_retired() {
    assert_eq!(
        (CALLER_KEY_REFUSED.code, CALLER_KEY_REFUSED.class),
        (4073, Class::Auth)
    );
    assert_eq!(
        (CALLER_KEY_ABSENT.code, CALLER_KEY_ABSENT.class),
        (4074, Class::Auth)
    );
    for old in [3187, 3190] {
        assert!(
            Catalogue::NEUTRAL.by_code(old).is_some_and(|d| d.retired),
            "BUSBAR-{old} stays catalogued, retired"
        );
    }
}

/// PD-ERR2B: BUSBAR-9019's page names every `cause` the shutdown drain exits with, so an operator
/// reading `cause=` on the line finds it: the export producers and observations, the final batch
/// (`final_flush`), the deadline (a retirement still unconfirmed included), an undrained cut and a
/// refused retirement.
#[test]
fn the_shutdown_drain_page_names_every_cause_it_exits_with() {
    let d = &SHUTDOWN_DRAIN_INCOMPLETE;
    for cause in [
        "cause=export_producers",
        "cause=export_observations",
        "cause=final_flush",
        "cause=deadline",
        "cause=undrained",
        "cause=retire_refused",
    ] {
        assert!(
            d.summary.contains(cause),
            "BUSBAR-9019 says when it exits with {cause}: {}",
            d.summary
        );
    }
    assert!(
        d.summary.contains("retirement was still unconfirmed"),
        "BUSBAR-9019 says a held retirement exits as cause=deadline: {}",
        d.summary
    );
    for cause in ["final_flush", "export_producers", "export_observations"] {
        assert!(
            d.action.contains(cause),
            "BUSBAR-9019 says what to do for {cause}: {}",
            d.action
        );
    }
}

/// BUSBAR-3132's worked example is the line the product prints for a plaintext public `base_url`
/// (config_validate/destinations.rs): `provider '<name>' base_url claim '<scheme>' must use ...`.
#[test]
fn the_3132_example_line_names_the_claim_the_product_prints() {
    let want = "provider 'remote' base_url claim 'http' must use a secure connection for a public host; plaintext is permitted only for a private/loopback local upstream";
    let text = TEXTS
        .iter()
        .find(|text| text.code == 3132)
        .expect("BUSBAR-3132 has page text");
    assert_eq!(text.example_detail, want, "registry example drifted");
    let page = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/errors/1.6/BUSBAR-3132.md"
    ));
    assert!(
        page.contains(want),
        "docs/errors/1.6/BUSBAR-3132.md drifted from the product's message"
    );
}
