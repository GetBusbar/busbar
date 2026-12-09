// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::diagnostic::Diagnostic;

fn installed() -> Vec<&'static Diagnostic> {
    crate::root::linked::register_diagnostics().all()
}

#[test]
fn every_diagnostic_code_is_unique_across_the_neutral_and_plane_catalogues() {
    let all = installed();
    assert!(
        !all.is_empty(),
        "the catalog must not be empty — the walk would assert nothing"
    );

    let mut by_code: std::collections::HashMap<u16, Vec<&str>> = std::collections::HashMap::new();
    let mut by_slug: std::collections::HashMap<&str, Vec<u16>> = std::collections::HashMap::new();
    for d in &all {
        by_code.entry(d.code).or_default().push(d.slug);
        by_slug.entry(d.slug).or_default().push(d.code);
    }

    let dup_codes: Vec<_> = by_code.iter().filter(|(_, v)| v.len() > 1).collect();
    assert!(
        dup_codes.is_empty(),
        "diagnostic CODES collide across the neutral and plane catalogues: {dup_codes:?}"
    );

    let dup_slugs: Vec<_> = by_slug.iter().filter(|(_, v)| v.len() > 1).collect();
    assert!(
        dup_slugs.is_empty(),
        "diagnostic SLUGS collide across the neutral and plane catalogues: {dup_slugs:?}"
    );
}

mod page {
    use super::*;
    use busbar_contract::json;
    use busbar_contract::json::JsonValueTrait as _;
    use busbar_kernel::diagnostics::{render_json_for, render_markdown_for, REGISTRY};

    const COMMITTED_MD: &str = concat!(env!("BUSBAR_CORE_DIR"), "/../../docs/diagnostics.md");

    const COMMITTED_JSON: &str = concat!(env!("BUSBAR_CORE_DIR"), "/../../docs/diagnostics.json");

    fn published_numbers() -> std::collections::BTreeSet<u64> {
        let text = std::fs::read_to_string(COMMITTED_JSON)
            .unwrap_or_else(|e| panic!("read {COMMITTED_JSON}: {e}"));
        let entries: Vec<json::Value> =
            json::parse_str(&text).expect("docs/diagnostics.json is a JSON array");
        entries
            .iter()
            .map(|e| e["number"].as_u64().expect("every entry has a number"))
            .collect()
    }

    fn host_page() -> Vec<&'static Diagnostic> {
        let published = published_numbers();
        let in_registry = |d: &Diagnostic| REGISTRY.iter().any(|r| r.code == d.code);
        let mut page: Vec<&'static Diagnostic> = REGISTRY.to_vec();
        page.extend(
            installed()
                .into_iter()
                .filter(|d| !in_registry(d) && published.contains(&u64::from(d.code))),
        );
        page
    }

    fn committed_matches(path: &str, fresh: &str) {
        if std::env::var("UPDATE_DIAGNOSTICS").is_ok_and(|v| v == "1") {
            std::fs::write(path, fresh).unwrap_or_else(|e| panic!("write {path}: {e}"));
            return;
        }
        let committed = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {path}: {e} — generate it with UPDATE_DIAGNOSTICS=1"));
        assert_eq!(
            committed, fresh,
            "{path} is stale — regenerate with `UPDATE_DIAGNOSTICS=1 cargo test -p busbar catalogue_tests`"
        );
    }

    #[test]
    fn committed_markdown_matches_registry() {
        committed_matches(COMMITTED_MD, &render_markdown_for(&host_page()));
    }

    #[test]
    fn committed_json_matches_registry() {
        committed_matches(COMMITTED_JSON, &render_json_for(&host_page()));
    }

    /// The error-page tree (`docs/errors/<major.minor>/`, synced to the site's
    /// `/docs/<major.minor>/errors/`) and the append-only code ledger beside it.
    const ERRORS_DIR: &str = concat!(env!("BUSBAR_CORE_DIR"), "/../../docs/errors");

    fn update() -> bool {
        std::env::var("UPDATE_DIAGNOSTICS").is_ok_and(|v| v == "1")
    }

    const REGENERATE: &str = "regenerate with UPDATE_DIAGNOSTICS=1 and the busbar catalogue_tests";

    /// DOCS160-GUARD: every page under `docs/errors/<major.minor>/` is exactly what the catalogue
    /// renders for the codes `docs/diagnostics.md` publishes, and no other page is there. A failure
    /// prints each missing or stale page's fresh text between `<<<<< name` and `>>>>> name`.
    #[test]
    fn committed_error_pages_match_the_catalogue() {
        let pages = error_pages::render_all(&host_page(), &busbar_kernel::diagnostics::all_texts());
        let dir = std::path::PathBuf::from(ERRORS_DIR).join(error_pages::docs_version());
        let committed: std::collections::BTreeSet<String> = std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let fresh: std::collections::BTreeSet<String> =
            pages.iter().map(|(name, _)| name.clone()).collect();
        if update() {
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {dir:?}: {e}"));
            for extra in committed.difference(&fresh) {
                std::fs::remove_file(dir.join(extra))
                    .unwrap_or_else(|e| panic!("remove {extra}: {e}"));
            }
            for (name, body) in &pages {
                std::fs::write(dir.join(name), body)
                    .unwrap_or_else(|e| panic!("write {name}: {e}"));
            }
            return;
        }
        let mut report = String::new();
        for extra in committed.difference(&fresh) {
            report.push_str(&format!(
                "extra page {extra}: no published code renders it\n"
            ));
        }
        for (name, body) in &pages {
            let state = match std::fs::read_to_string(dir.join(name)) {
                Ok(on_disk) if on_disk == *body => continue,
                Ok(_) => "stale",
                Err(_) => "missing",
            };
            report.push_str(&format!(
                "{state} page {name}; fresh text:\n<<<<< {name}\n{body}>>>>> {name}\n"
            ));
        }
        assert!(
            report.is_empty(),
            "docs/errors/{} differs from a fresh generation; {REGENERATE}:\n{report}",
            error_pages::docs_version()
        );
    }

    /// THE LEDGER: `docs/errors/LEDGER.tsv` lists every code ever published
    /// (`BUSBAR-NNNN<TAB>slug<TAB>since`), once, append-only. A row whose code left the catalogue
    /// (deleted instead of retired) or now names another slug or version (a reused number) fails
    /// even under UPDATE_DIAGNOSTICS=1; a published code missing from it is appended under it.
    #[test]
    fn error_ledger_lists_every_published_code_once_and_never_reuses_one() {
        let path = std::path::PathBuf::from(ERRORS_DIR).join("LEDGER.tsv");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let catalogue: std::collections::BTreeMap<String, &Diagnostic> = installed()
            .into_iter()
            .map(|d| (d.banner().to_string(), d))
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                cols.len(),
                3,
                "LEDGER.tsv row is not code<TAB>slug<TAB>since: {line}"
            );
            assert!(
                seen.insert(cols[0].to_owned()),
                "LEDGER.tsv lists {} twice",
                cols[0]
            );
            let d = catalogue.get(cols[0]).unwrap_or_else(|| {
                panic!(
                    "{} was published but left the catalogue: retire it, never delete it",
                    cols[0]
                )
            });
            assert_eq!(
                (d.slug, d.since),
                (cols[1], cols[2]),
                "{} was published as {}/{} and now names {}/{}: a code is never reused",
                cols[0],
                cols[1],
                cols[2],
                d.slug,
                d.since
            );
        }
        let mut missing: Vec<&Diagnostic> = host_page()
            .into_iter()
            .filter(|d| !seen.contains(&d.banner().to_string()))
            .collect();
        if missing.is_empty() {
            return;
        }
        missing.sort_by_key(|d| d.code);
        let rows: String = missing
            .iter()
            .map(|d| format!("{}\t{}\t{}\n", d.banner(), d.slug, d.since))
            .collect();
        if update() {
            let head = if text.is_empty() {
                "# Every BUSBAR-NNNN code ever published: code, slug, version introduced. Append-only.\n"
            } else {
                ""
            };
            std::fs::write(&path, format!("{head}{text}{rows}"))
                .unwrap_or_else(|e| panic!("append to {path:?}: {e}"));
            return;
        }
        panic!("published code(s) missing from docs/errors/LEDGER.tsv; {REGENERATE} (rows to append):\n{rows}");
    }

    /// The error pages, rendered from the catalogue alone (the renderer `busbar-kernel` carried as
    /// `diagnostics::pages` until 0ae9df50a7). Format: Starlight Markdown; the frontmatter `slug`
    /// pins the route to `docs/<major.minor>/errors/BUSBAR-NNNN`, the path every message links.
    mod error_pages {
        use busbar_contract::diagnostic::{Class, Diagnostic, ErrorText, ERROR_DOCS_BASE};

        /// `1.6` from `https://getbusbar.com/docs/1.6/errors/`.
        pub(super) fn docs_version() -> &'static str {
            ERROR_DOCS_BASE
                .trim_end_matches('/')
                .trim_end_matches("/errors")
                .rsplit('/')
                .next()
                .expect("ERROR_DOCS_BASE ends <major.minor>/errors/")
        }

        fn yaml_str(s: &str) -> String {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        }

        /// `{name}` placeholders shown as `<name>` for the page's message template.
        fn shown_template(text: &str) -> String {
            let mut out = String::with_capacity(text.len());
            let mut chars = text.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '{' if chars.peek() == Some(&'{') => {
                        chars.next();
                        out.push('{');
                    }
                    '}' if chars.peek() == Some(&'}') => {
                        chars.next();
                        out.push('}');
                    }
                    '{' => out.push('<'),
                    '}' => out.push('>'),
                    c => out.push(c),
                }
            }
            out
        }

        fn render_page(d: &Diagnostic, text: Option<&ErrorText>) -> String {
            let version = docs_version();
            let mut out = String::new();
            out.push_str("---\n");
            out.push_str(&format!(
                "title: {}\n",
                yaml_str(&format!("{}: {}", d.banner(), d.title))
            ));
            out.push_str(&format!(
                "description: {}\n",
                yaml_str(&format!(
                    "What Busbar error {} means, why it happens, and how to fix it.",
                    d.banner()
                ))
            ));
            out.push_str(&format!("slug: docs/{version}/errors/{}\n", d.banner()));
            out.push_str("---\n\n");
            out.push_str(&format!(
                "**Area:** {} ({}xxx) · **Severity:** {} · **Since:** {}\n\n",
                d.class.title(),
                d.class.ordinal(),
                d.severity.as_str(),
                d.since
            ));
            if d.retired {
                out.push_str(
                    "> **Retired.** Busbar no longer reports this code. The page stays so an old log \
                     line still resolves; the code is never reused.\n\n",
                );
            }
            if let Some(t) = text {
                out.push_str("## Message\n\n```text\n");
                out.push_str(&d.coded(shown_template(t.text)).to_string());
                out.push_str("\n```\n\n");
            }
            out.push_str("## What it means\n\n");
            out.push_str(d.summary);
            out.push_str("\n\n## How to fix it\n\n");
            out.push_str(d.action);
            out.push('\n');
            if let Some(t) = text.filter(|t| !t.example.is_empty() || !t.example_detail.is_empty())
            {
                out.push_str("\n## Example\n\n");
                if !t.example.is_empty() {
                    out.push_str("```text\n");
                    out.push_str(t.example);
                    out.push_str("\n```\n\n");
                }
                if !t.example_detail.is_empty() {
                    out.push_str("Busbar reports:\n\n```text\n");
                    out.push_str(&d.coded(t.example_detail).to_string());
                    out.push_str("\n```\n");
                }
            }
            out.push_str(&format!(
                "\n---\n\n[All error codes](/docs/{version}/errors/) · This page is generated from \
                 the Busbar source; do not edit it by hand.\n"
            ));
            out
        }

        fn cell(s: &str) -> String {
            s.replace('|', "\\|")
        }

        /// The index page: every code, grouped by class, linking each page.
        fn render_index(catalog: &[&Diagnostic]) -> String {
            let version = docs_version();
            let mut out = String::new();
            out.push_str("---\n");
            out.push_str("title: \"Error codes\"\n");
            out.push_str(&format!(
                "description: {}\n",
                yaml_str(&format!(
                    "Every Busbar {version} error and warning code: what it means and how to fix it."
                ))
            ));
            out.push_str(&format!("slug: docs/{version}/errors\n"));
            out.push_str("---\n\n");
            out.push_str(
                "Every operator-facing error and warning Busbar prints carries a permanent \
                 `BUSBAR-NNNN` code: config refusals at `--validate` and startup (the one-time \
                 upgrade included), CLI errors, admin API error responses (the `code` field) and \
                 warn/error log lines (the `diag` field). A message reads `BUSBAR-NNNN: <what is \
                 wrong>. See <link>`; the link is the code's page below. Codes are never reused: a \
                 retired code keeps its page.\n\n",
            );
            out.push_str("The thousands digit is the area.\n\n");
            for class in Class::ALL {
                let mut rows: Vec<&Diagnostic> = catalog
                    .iter()
                    .copied()
                    .filter(|d| d.class == class)
                    .collect();
                if rows.is_empty() {
                    continue;
                }
                rows.sort_by_key(|d| d.code);
                out.push_str(&format!(
                    "## {}xxx: {}\n\n| Code | What it reports | Since |\n|---|---|---|\n",
                    class.ordinal(),
                    class.title()
                ));
                for d in rows {
                    out.push_str(&format!(
                        "| [{b}](/docs/{version}/errors/{b}/) | {title}{retired} | {since} |\n",
                        b = d.banner(),
                        title = cell(d.title),
                        retired = if d.retired { " *(retired)*" } else { "" },
                        since = d.since,
                    ));
                }
                out.push('\n');
            }
            out.push_str(
                "This page is generated from the Busbar source; do not edit it by hand.\n",
            );
            out
        }

        /// Every page of `catalog` as `(file name, contents)`, the index (`index.md`) first.
        pub(super) fn render_all(
            catalog: &[&'static Diagnostic],
            texts: &[ErrorText],
        ) -> Vec<(String, String)> {
            let mut out = vec![("index.md".to_owned(), render_index(catalog))];
            let mut sorted = catalog.to_vec();
            sorted.sort_by_key(|d| d.code);
            for d in sorted {
                let text = texts.iter().find(|t| t.code == d.code);
                out.push((format!("{}.md", d.banner()), render_page(d, text)));
            }
            out
        }
    }
}

/// DES-337 §3.3: the generated metrics table in docs/observability.md, between its markers.
mod metric_table {
    use busbar_kernel::snapshot::catalogue::{MetricDecl, HOST_METRICS};

    const DOC: &str = concat!(env!("BUSBAR_CORE_DIR"), "/../../docs/observability.md");
    const COMMITTED: &str = include_str!(concat!(
        env!("BUSBAR_CORE_DIR"),
        "/../../docs/observability.md"
    ));
    const BEGIN: &str = "<!-- metric-catalogue:begin (generated from busbar_kernel::snapshot::catalogue::HOST_METRICS; regenerate with UPDATE_DIAGNOSTICS=1 and the busbar catalogue_tests) -->\n";
    const END: &str = "<!-- metric-catalogue:end -->\n";

    /// One row per catalogued family, sorted by name: name, type, label keys, unit, help.
    fn render() -> String {
        let mut rows: Vec<&MetricDecl> = HOST_METRICS.iter().collect();
        rows.sort_by_key(|d| d.name);
        let mut out =
            String::from("| Metric | Type | Labels | Unit | Help |\n|---|---|---|---|---|\n");
        for d in rows {
            // The label keys and help words a plane states are resolved as the release image states them.
            let stated = busbar_kernel::test_hooks::metric_words::FALLBACK;
            let keys = d.label_keys_in(stated);
            let labels = if keys.is_empty() {
                "none".to_owned()
            } else {
                keys.iter()
                    .map(|l| format!("`{l}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                d.name,
                d.kind.as_str(),
                labels,
                d.unit.map_or("none", |u| u.as_str()),
                d.help_in(
                    busbar_kernel::test_hooks::metric_words::stated(
                        busbar_contract::plane::metric_labels::MEMBER_SET_LABEL
                    ),
                    busbar_kernel::test_hooks::metric_words::stated(
                        busbar_contract::plane::metric_labels::MEMBER_LABEL
                    ),
                )
            ));
        }
        out
    }

    /// The committed page with the generated table in place of whatever is between the markers.
    fn regenerated(page: &str) -> String {
        let (head, rest) = page
            .split_once(BEGIN)
            .expect("docs/observability.md carries the metric-catalogue begin marker");
        let (_, tail) = rest
            .split_once(END)
            .expect("docs/observability.md carries the metric-catalogue end marker");
        format!("{head}{BEGIN}{}{END}{tail}", render())
    }

    /// C4: the committed metrics table is the catalogue's.
    #[test]
    fn the_observability_metric_table_is_generated_from_the_catalogue() {
        let fresh = regenerated(COMMITTED);
        if std::env::var("UPDATE_DIAGNOSTICS").is_ok_and(|v| v == "1") {
            std::fs::write(DOC, &fresh).unwrap_or_else(|e| panic!("write {DOC}: {e}"));
            return;
        }
        assert_eq!(
            COMMITTED, fresh,
            "{DOC}'s metric table is stale: regenerate it with UPDATE_DIAGNOSTICS=1 and the busbar catalogue_tests"
        );
    }
}

/// THE PUBLISHED DIAGNOSTIC PROMISES (rc1 X-COMPLETE, row G4-12-1). Every row below is a promise of the
/// published diagnostics catalogue (`docs/diagnostics.md`, and `/docs/1.6/errors/BUSBAR-NNNN/` on the
/// site): the code `BUSBAR-NNNN` identifies the condition stated by `title`. The table is written out
/// by hand from the promise list, NOT derived from the registry, so a changed registry title, a
/// retired code, or a code added without a promise fails here.
const PUBLISHED_DIAGNOSTIC_PROMISES: &[(u16, &str)] = &[
    (1006, "Admin store operation failed (store detail logged server-side)"),
    (1007, "Admin blocking task failed to join (cancelled or panicked)"),
    (1008, "Group delete could not read keys to check bindings (admin 500)"),
    (1010, "Store in-flight queue exhausted: new store writes are refused until slots free up"),
    (1011, "A store commit whose earlier send may have applied was fenced on retry"),
    (1012, "A live store commit was answered STALE: the slot queue invariant was broken"),
    (1013, "A self-fenced store commit's readback could not decide whether it applied"),
    (1014, "The store answered an inconsistent time-guard failure"),
    (1015, "Not ready: governed admission has no durability journal"),
    (1016, "Not ready: the durability journal refuses money-bearing work"),
    (1019, "The store refused a journal commit with no effect; the journal waits on it"),
    (1049, "The node's persisted identity does not read (boot refuses to start)"),
    (1056, "Another live process already runs as this node (boot refuses to start)"),
    (1058, "node.id is not a node id (configuration refused)"),
    (1059, "node.id differs from the identity the data directory keeps (boot refuses to start)"),
    (2043, "Admin audit records failed hash-chain verification on restore (tamper evidence)"),
    (2046, "Persisted journal record could not be reframed on restore (skipped, not dropped)"),
    (2047, "Persisted admin audit record could not be decoded on restore (skipped, not dropped)"),
    (2048, "A plane journal scope failed hash-chain verification on resume (tamper evidence)"),
    (2049, "The audit notary could not stamp a page (lines stay durable and linked)"),
    (2050, "Audit lines have gone unstamped for too long"),
    (2051, "A request terminal audit original could not be staged"),
    (2052, "An exporter first observed lost delivery or failed evidence"),
    (2053, "Exporter loss evidence remains unconfirmed or a producer reported after quiescence"),
    (2054, "An unstamped audit tail was sealed after a restart"),
    (2055, "An audit chain is broken after its last valid stamp; the tail is recorded, never sealed"),
    (2056, "A crashed predecessor on this host was not sealed"),
    (2057, "Sealing a crashed predecessor is failing and is retried"),
    (2059, "An amendment record names a class this build does not know"),
    (2060, "Records have not been committed for longer than the stall limit; requests that need a record are refused"),
    (3003, "Config overlay unreadable/corrupt on apply (refusing to overwrite)"),
    (3004, "Config overlay written by a newer busbar on apply (refusing to overwrite)"),
    (3006, "Config overlay written by a newer busbar (boot refuses to start)"),
    (3007, "Config overlay patch does not parse (entry not applied)"),
    (3008, "plugins.min_versions floor is not valid semver (anti-downgrade disarmed)"),
    (3009, "plugins.first_party_floors floor is not valid semver (plugin refused unconditionally)"),
    (3010, "Heterogeneous member set (cross-protocol failover may not preserve all features)"),
    (3011, "auth.chain entry grants max_admin_scope: full"),
    (3012, "auth.chain names `keys` with an empty admin_auth (refused: no admin credential can mint a key)"),
    (3013, "passthrough provider has a non-empty api_key that is never forwarded (inert config)"),
    (3014, "--print-metadata-blocklist printed the built-in denylist only (config unreadable)"),
    (3015, "--validate rejected the config (load, resolve, semantic, or secret-resolution failure)"),
    (3016, "--list-plugins refused a config that exists but is not readable"),
    (3017, "Config-settings read found the overlay unreadable/corrupt (reported no root overrides)"),
    (3018, "Config-settings read found a newer-busbar overlay (reported no root overrides)"),
    (3020, "All configured usage rates for this lane are zero"),
    (3026, "Declared billable classes have no configured rate"),
    (3029, "A retired launch environment variable is set (converted or ignored)"),
    (3030, "An auth plugin states the operator credential but is not first-party (ignored)"),
    (3101, "A registration is named with a reserved word"),
    (3103, "A member, member set or provider is named after a reserved route prefix"),
    (3104, "A member set shares its name with a provider or a member"),
    (3105, "A member set's member list is invalid"),
    (3106, "A member set's failover block is invalid"),
    (3107, "A member set's on_exhausted block is invalid"),
    (3108, "A member set's affinity header name is invalid"),
    (3109, "Member sets' on_exhausted fallbacks form a cycle"),
    (3110, "A member set's circuit-breaker settings are invalid"),
    (3111, "A member set's hook list is invalid"),
    (3112, "A hook definition is invalid"),
    (3113, "An auth policy or key lifetime setting is invalid"),
    (3114, "A role binding is invalid"),
    (3115, "The auth chain cannot authenticate as configured"),
    (3117, "A global limit or timing setting is out of range"),
    (3118, "A rate card or fee is invalid"),
    (3119, "A group's limits are invalid"),
    (3120, "A feature needs a store the config does not name, or the store block names no module"),
    (3121, "A secret reference or secret module setting is invalid"),
    (3122, "A metadata host list entry can never match"),
    (3123, "A provider definition is invalid"),
    (3124, "A provider URL targets a blocked cloud-metadata host"),
    (3125, "A provider's credential cannot be used as configured"),
    (3126, "A provider names a protocol this build does not speak"),
    (3127, "A plane section's member set is invalid"),
    (3128, "A reference names a provider that is not defined or speaks the wrong protocol"),
    (3129, "A configuration section is not valid for this build"),
    (3130, "The admin listener is network-exposed without mTLS"),
    (3131, "An export sink definition is invalid"),
    (3132, "An outbound destination is refused by the egress policy"),
    (3133, "A login attempt limit setting is invalid"),
    (3136, "A retired cloud-metadata carve-out key is set"),
    (3137, "An outbound.tls trust anchor is not a usable CA"),
    (3138, "An outbound.tls trust anchor was accepted"),
    (3139, "An outbound.tls trust anchor expires within 30 days"),
    (3140, "No trust anchor applies to a TLS destination"),
    (3145, "A destination wildcard is too wide"),
    (3147, "System CA bundle entries were not used"),
    (3148, "An outbound.tls destination entry is invalid"),
    (3149, "Outbound connections go through a proxy"),
    (3160, "A plugin instance would connect without TLS"),
    (3162, "A plugin instance runs with insecure_transport accepted"),
    (3163, "An insecure_transport acceptance is invalid"),
    (3164, "A plugin instance asks to reach a private host its settings do not name"),
    (3165, "A plugin instance runs with private_reach"),
    (3166, "A private_reach entry is invalid"),
    (3170, "A configuration word, section or style changed its owner after it was read"),
    (3171, "A reserved configuration key was written"),
    (3172, "A listener would serve plaintext without an acceptance"),
    (3173, "A gate hook fails open under the default 1 ms deadline"),
    (3174, "A route that takes media sessions has hooks bound to it"),
    (3175, "Two route claims overlap on one path"),
    (3176, "A plugin route is declared at a path it may not claim"),
    (3177, "Hosted login unserved: a redirect provider names no authorization endpoint"),
    (3178, "Hosted login refused: the provider's plugin cannot serve it"),
    (3179, "Hosted login refused: public_url cannot carry its redirect"),
    (3180, "A store does not declare that one commit applies whole or not at all"),
    (3181, "A credential carrier is named as the proof-of-possession field"),
    (3182, "Hosted login refused: auth.signing_key is unset"),
    (3184, "A member set's fallback crosses the credential source"),
    (3185, "Two outbound auth instances would carry one name"),
    (3186, "A plane image declares a credential word core reserves"),
    (3188, "A key's caller-credential grant names no passthrough member set"),
    (3408, "Migration added a binding that keeps 1.5.5's ungoverned access"),
    (3411, "A retired cloud-metadata carve-out key was removed"),
    (3412, "A protocol word is declared by two loaded planes"),
    (3413, "A passthrough member's protocol declares no carrier for the caller's own key"),
    (3414, "A passthrough member's caller carriers are all read by the auth chain"),
    (3415, "A member set mixes passthrough members with other providers or sources"),
    (3416, "A caller-credential grant names no passthrough member set"),
    (4001, "Token-exchange could not mint a self-serve key"),
    (4002, "Login plugin offload saturated (permit not acquired; login rejected fail-closed)"),
    (4003, "Login plugin call panicked (login rejected fail-closed)"),
    (4004, "auth.chain is empty (open relay)"),
    (4007, "admin_auth names a module with no resolved plugin"),
    (4008, "Admin auth offload saturated (permit not acquired; request denied fail-closed)"),
    (4009, "Admin auth chain did not complete in time (request denied fail-closed)"),
    (4010, "Admin request forbidden (audit record suppressed this window)"),
    (4012, "Token-exchange refused an unsafe self-serve subject"),
    (4023, "Token issuer expired-record sweep failed (retrying next tick)"),
    (4025, "The token issuer generated its signing key and keeps it in the core store (no signing_key set)"),
    (4026, "admin_auth chain is EMPTY (it identifies no one; 1.6.0 has no open admin posture)"),
    (4027, "create_key request body failed to parse (client 400)"),
    (4029, "update_key request body failed to parse (client 400)"),
    (4032, "Sender-constrained credential refused"),
    (4033, "Sign-in throttled (credential form or redirect start)"),
    (4034, "Credential sign-in failures passed the global alarm threshold"),
    (4035, "Login attempt limiter cannot reach the core store (sign-ins refused)"),
    (4036, "Client address unknown: one shared per-source login budget"),
    (4037, "A login attempt limiter is disabled"),
    (4038, "Admin door: a source's refused-credential budget is spent"),
    (4039, "Credential sign-in refused: no signing key to key the login limiter"),
    (4040, "Credential method held open after repeated provider outages"),
    (4041, "An account has been throttled for more than four consecutive windows"),
    (4043, "Self-serve sign-in or refresh refused: the subject's key is on hold"),
    (4044, "Admin request to re-enable a revoked key refused (revoked is terminal)"),
    (4045, "Credential sign-in throttled: the account's failure ceiling is reached"),
    (4046, "Delegated mint refused: delegated_mint is disabled"),
    (4047, "Delegated mint refused: the key is not an allowed principal"),
    (4048, "Delegated mint refused: this kind of caller cannot delegate"),
    (4049, "Delegated mint refused: a sender-constrained presentation"),
    (4050, "Delegated mint refused: the key's subject is held"),
    (4051, "Delegated mint refused: a scope is invalid or not held"),
    (4052, "Delegated mint refused: the audience differs from the caller's"),
    (4053, "Delegated mint refused: the TTL is not allowed"),
    (4054, "Delegated mint refused: delegation depth exceeded"),
    (4055, "Delegated mint refused: spend ceiling refused"),
    (4056, "Delegated mint or revoke refused: rate limited"),
    (4057, "Delegated mint refused: the token would be too large"),
    (4058, "Delegated credential refused: no delegate signer"),
    (4059, "Delegated token revoke refused: the store is unavailable"),
    (4060, "Token-exchange refused: self-serve minting is disabled"),
    (4061, "Token-exchange refused: no self-serve grant for this identity"),
    (4062, "Token-exchange refused: the key would be over the mint ceiling"),
    (4063, "Token-exchange refused: the credential was already exchanged"),
    (4064, "Hosted sign-in refused: the plugin's authorization URL is off the provider's origin"),
    (4065, "Hosted sign-in refused: the plugin's authorization URL cannot be sent to a browser"),
    (4066, "Hosted sign-in refused: the login plugin's state was not sealed"),
    (4067, "Hosted sign-in refused: the login plugin's state does not fit the login cookie"),
    (4068, "Hosted sign-in callback refused: the login plugin could not be started"),
    (4069, "Login plugin step dropped at core's deadline (sign-in refused, retryable)"),
    (4070, "Hosted sign-in begin throttled: the node's begin ceiling is spent"),
    (4071, "Hosted sign-in callback or credential form submission throttled: the source or the node spent its budget"),
    (4072, "A provider-less self-serve key was adopted by the first provider to sign its subject in"),
    (4073, "The key a caller brought on its passthrough carrier was refused"),
    (4074, "A caller brought no upstream key on its passthrough carrier"),
    (5005, "Routing policy failed; on_error fallback applied"),
    (5006, "Routing policy deadline exceeded; on_error fallback applied"),
    (5007, "on_error fallback hook answered for the failed gate"),
    (5008, "on_error fallback hook failed; continuing down the chain"),
    (5009, "on_error fallback hook deadline exceeded; continuing down the chain"),
    (5019, "Decision gate rejected the request"),
    (5020, "Decision gate restrict left no eligible lane; on_empty: weighted escape"),
    (5021, "Decision gate restrict left no eligible lane (on_empty: reject)"),
    (5022, "Routing policy rejected the request"),
    (5023, "Routing policy restrict left no eligible lane; on_empty: weighted escape"),
    (5024, "Routing policy restrict left no eligible lane (on_empty: reject)"),
    (5032, "Metrics recorder install failed; /metrics will be empty"),
    (5033, "Could not spawn the metrics maintenance thread (histograms aggregate on insertion; other observations drain on scrape)"),
    (5034, "Metrics scrape: failed to list virtual keys (per-key gauges skipped)"),
    (5035, "Metrics scrape: virtual-key count exceeds the per-key gauge limit (truncating)"),
    (5036, "Metrics scrape: usage read failed; skipping key"),
    (5037, "Metrics scrape: group ledger read failed; skipping bucket"),
    (5038, "Plane breaker tripped (upstream target failing; dispatches fast-fail)"),
    (5039, "Plane breaker tripped hard-down (definitive auth/billing failure; sticky cooldown)"),
    (5040, "Lane hard-down across all cells (sticky cooldown; recovers via half-open probe)"),
    (5046, "Provider usage not read (a unit settled without billing its final stated usage)"),
    (5047, "An outbound TLS connection failed verification"),
    (5048, "An expired trust anchor was withdrawn"),
    (5049, "A trust anchor file changed; restart to apply"),
    (5050, "Routing policy made no choice and no member has a known routing cost"),
    (5051, "An outbound dial was refused"),
    (5052, "The local egress framer failed"),
    (5053, "Not ready: no usable lanes"),
    (6001, "plugins.fetch missed on reload"),
    (6002, "Plugin present but NOT loaded (skipped by trust policy)"),
    (6003, "Plugin loaded UNVERIFIED (permitted by an explicit plugins.trust opt-in)"),
    (6004, "Cannot fingerprint the plugins dir (bypassing the catalog cache)"),
    (6005, "Plugin catalog scan gate not acquired within the wait bound (retryable 503)"),
    (6007, "Plugin rollback could not persist the version pin (nothing swapped, fail-closed)"),
    (6008, "Plugin rollback rebuild failed AND reverting the version pin failed (disk out of sync)"),
    (6009, "--validate plugin pre-flight failed (structure, trust, conflict, or store resolution)"),
    (6010, "--list-plugins could not build a trust policy (plugins.trust is invalid)"),
    (6011, "First-party anti-downgrade floor unreadable (booting with NO first-party floor)"),
    (6012, "First-party anti-downgrade floor could not be persisted (it will not survive a restart)"),
    (6013, "Plugin-supplied text exceeded its cap and was cut"),
    (6014, "A plugin call was refused by an ABI rule"),
    (6017, "A plugin declares a retired ABI value"),
    (6019, "A plugin reported an error number it did not declare"),
    (6020, "A plugin's settled configuration names a host, port or origin the operator did not write"),
    (6021, "A hook's rewrite named a key its plane does not accept; it was refused before the plane"),
    (7030, "Stateful plane on the in-memory store — plane task state is lost on restart"),
    (7096, "Durable plane demotion records could not be read at boot"),
    (7106, "A plane declares a record kind the kernel keeps its own records under (the plane is refused)"),
    (7107, "An admin plane record write named a kernel record kind (the write is refused)"),
    (7108, "A plane's destination judge is not installed (every JUDGE answers internal)"),
    (7110, "A plane reported usage for a class it never declared (the usage is dropped)"),
    (7111, "A plane reported usage with a scale past micro-units (the quantity is rounded)"),
    (7112, "Not ready: a configured plane is not open"),
    (7113, "A plane nested into a route another plane instance claims (the nest is refused)"),
    (7114, "A plane instance is past its JUDGE lookup rate (lookups past it are refused)"),
    (7115, "A plane stated a word the plugin interface retired (its answer is refused)"),
    (7116, "A plane opened work without a valid run lifetime (its answer is refused)"),
    (7117, "A plane's final-usage statement for a run was refused (nothing is billed for it)"),
    (7120, "A data unit's plane stated a push with its own address (the session is refused)"),
    (7121, "A held push named a target reference this node does not hold (refused)"),
    (7122, "A held push named a task its target was not set for (refused)"),
    (7123, "A push target or held push is over its bound (refused)"),
    (7124, "A push target's subject has no standing (refused, or its targets removed)"),
    (7125, "A push target could not be set (its address, records or custody refused it)"),
    (8001, "Revocation denylist re-sync still outstanding from an earlier window"),
    (8002, "Revocation denylist re-sync failed (keeping the previously-known revocations)"),
    (8003, "Refused to synthesize a governance key (principal id collides with a reserved namespace)"),
    (8004, "Unrecognized limit window (enforcing as all-time 'total')"),
    (8007, "Group missing at accrual (tokens ledgered to the key bucket only)"),
    (8012, "CONFIG ONLY: config overlay not merged (running on base config alone)"),
    (8014, "auth.chain is empty — OPEN RELAY (every request admitted unauthenticated)"),
    (8015, "Store settings hold a secret reference that does not resolve here"),
    (8016, "Governance store is in-memory (ephemeral) — state resets on restart"),
    (8017, "Durable keys are inert (keys exist but `keys` is not in the running auth chain)"),
    (8018, "Group usage read failed (could not derive a bucket's usage from the governance store)"),
    (8019, "Metering accumulator at cap: a cell was coalesced into an overflow sentinel"),
    (8020, "Provider api_key did not resolve (boot refuses)"),
    (8021, "An entitlement check named a scope kind its plane did not declare"),
    (8023, "A stored recoverable credential opens under neither at-rest key (it does not authenticate)"),
    (8024, "Recoverable credentials are not yet re-sealed under the current at-rest key"),
    (8025, "A recoverable credential written before 1.6.0 is stored in the clear"),
    (8026, "A plane member's upstream credential could not be refreshed"),
    (8027, "A plane member's upstream credential lapsed or was revoked at its source"),
    (8028, "A plugin's rotated credential could not be applied"),
    (8030, "Governed admission paused (the gateway is draining)"),
    (8032, "A fleet cap bucket is refused for this window (pre-release record or invalid unit list)"),
    (8034, "A money step at a unit's end was refused and its money was not carried"),
    (8035, "A run's stated usage was refused and nothing was billed by it"),
    (8036, "One unit's money tail was refused and its money was not billed"),
    (8037, "A ledger segment total read below zero and was read as zero"),
    (8039, "A recoverable credential stored in the clear was refused (the node's boot re-sealed every legacy row)"),
    (8040, "auth.signing_key cannot be removed or replaced while state is sealed under it (refused)"),
    (8101, "The admin resource named in the request does not exist"),
    (8102, "The admin request carries no valid admin credential"),
    (8103, "The admin path does not take this HTTP method"),
    (8104, "The admin credential's scope does not cover this call"),
    (8105, "The admin request is malformed or fails validation"),
    (8106, "The If-Match version is stale"),
    (8107, "The admin request contradicts the server's state"),
    (8108, "The admin mutation rate limit is exhausted"),
    (8109, "The admin call failed inside busbar"),
    (8110, "The admin call could not complete within its bound"),
    (8111, "A usage read names a class the rate card does not price"),
    (8112, "The admin request body exceeds the configured limit"),
    (8199, "The admin request was refused"),
    (9002, "TLS accept loop failing persistently (backing off)"),
    (9003, "Telemetry slot table full (further label sets fall back to the metrics macros)"),
    (9007, "Boot refused (fatal misconfiguration or startup error; process exits non-zero)"),
    (9009, "Shutdown-signal handler not installed (that signal won't trigger graceful drain)"),
    (9011, "--generate-signing-key could not mint a key (OS entropy source unavailable)"),
    (9013, "Waiting on another writer's first start of this dataset (no listener bound yet)"),
    (9014, "Took over a stalled first start (the previous owner is retired)"),
    (9015, "First-start takeover not confirmed (outcome unknown or refused)"),
    (9016, "First start step slower than its budget (waiters may take over)"),
    (9017, "First start handed over on exit (writer retired)"),
    (9018, "First start not handed over on exit (the next start waits)"),
    (9019, "Shutdown drain incomplete (the writer was not retired; exit 75 or 70)"),
    (9020, "Completed spend not in durable custody at exit (exit 70)"),
    (9021, "A closed writer's shutdown.drain_incomplete record could not be queued (retried)"),
    (9022, "A writer lease or host assignment row does not decode (never closed)"),
    (9023, "An expired writer was not closed (the next start retries)"),
    (9024, "More expired writers remain than one start closes (the next start continues)"),
    (9025, "Waiting on another owner's record-format conversion of this dataset (no listener bound yet)"),
    (9027, "Not ready: the process is shutting down"),
    (9028, "Not ready: the root has not bound this process's readiness inputs"),
    (9029, "Store holds unsettled spend from a pre-release 1.6.0 build (boot refuses to start)"),
    (9101, "The command line names an argument busbar does not know"),
    (9102, "A command's arguments do not fit together"),
    (9201, "A plane needs a transport protocol that no installed transport provides"),
];

#[test]
fn every_published_diagnostic_promise_names_its_registry_entry_and_nothing_else_is_live() {
    let all = installed();
    let by_code: std::collections::BTreeMap<u16, &Diagnostic> =
        all.iter().map(|d| (d.code, *d)).collect();
    assert_eq!(
        PUBLISHED_DIAGNOSTIC_PROMISES.len(),
        304,
        "the promise table lists every published, non-retired diagnostic"
    );
    for (code, title) in PUBLISHED_DIAGNOSTIC_PROMISES {
        let d = by_code
            .get(code)
            .unwrap_or_else(|| panic!("BUSBAR-{code} is promised but not in the registry"));
        assert_eq!(
            d.banner().to_string(),
            format!("BUSBAR-{code}"),
            "the banner of BUSBAR-{code}"
        );
        assert!(!d.retired, "BUSBAR-{code} is promised as live but retired");
        assert_eq!(
            d.title, *title,
            "BUSBAR-{code}: the registry title is the promised condition text"
        );
    }
    let promised: std::collections::BTreeSet<u16> = PUBLISHED_DIAGNOSTIC_PROMISES
        .iter()
        .map(|(c, _)| *c)
        .collect();
    assert_eq!(
        promised.len(),
        PUBLISHED_DIAGNOSTIC_PROMISES.len(),
        "each code is promised once"
    );
    let unpromised: Vec<String> = busbar_kernel::diagnostics::REGISTRY
        .iter()
        .filter(|d| !d.retired && !promised.contains(&d.code))
        .map(|d| d.banner().to_string())
        .collect();
    assert!(
        unpromised.is_empty(),
        "live diagnostics with no published promise row: {unpromised:?}"
    );
}

/// PD-ERR1: BUSBAR-1006 is the log line of every failed admin store operation, and the answer is
/// not always a 500: a retryable Store outage answers 503 `unavailable` and a committed mint whose
/// cache reconciliation failed answers 409 `mutation_applied`. BUSBAR-1007 is any admin blocking
/// task that failed to join, not only a store call: config reads and validation, plugin scans,
/// inspection and schemas, and the OpenAPI document run on one too.
#[test]
fn the_admin_store_and_blocking_task_pages_state_every_answer_and_task_they_cover() {
    let store = &busbar_kernel::diagnostics::ADMIN_STORE_OPERATION_FAILED;
    for answer in ["generic 500", "503 `unavailable`", "409 `mutation_applied`"] {
        assert!(
            store.summary.contains(answer),
            "BUSBAR-1006 states the {answer} answer: {}",
            store.summary
        );
    }
    let join = &busbar_kernel::diagnostics::ADMIN_STORE_TASK_JOIN_FAILED;
    for task in ["store call", "config", "plugin", "OpenAPI"] {
        assert!(
            join.summary.contains(task),
            "BUSBAR-1007 names the {task} task: {}",
            join.summary
        );
    }
}

/// THE PUBLISHED ADMIN PROBLEM TYPES (`/problems/<reason>/`): reason, HTTP status, frozen code, and
/// whether the envelope says `retryable`. Hand-written from the promise list. `outcome_unknown` is
/// the one historical name (the page says so): it is not a live reason, and the unknown outcome of a
/// trust decision rides `service_unavailable`, which is 503 `unavailable`.
const PUBLISHED_PROBLEM_TYPES: &[(&str, u16, &str, bool)] = &[
    ("action_in_flight", 409, "conflict", false),
    ("archive_changed", 409, "conflict", false),
    ("at_key_cap", 409, "conflict", false),
    ("base_defined", 409, "conflict", false),
    ("bound_keys", 409, "conflict", false),
    ("config_candidate_refused", 400, "invalid_request", false),
    ("config_locked", 409, "conflict", false),
    ("credential_expired", 401, "unauthorized", false),
    ("credential_invalid", 401, "unauthorized", false),
    ("credential_revoked", 401, "unauthorized", false),
    ("cursor_expired", 410, "invalid_request", false),
    ("cursor_mismatch", 400, "invalid_request", false),
    ("decision_in_progress", 409, "conflict", false),
    ("foreign_principal", 403, "forbidden", false),
    ("governance_off", 409, "conflict", false),
    ("grant_change", 409, "conflict", false),
    ("hook_no_ack", 400, "invalid_request", false),
    ("idempotency_in_flight", 409, "conflict", true),
    ("idempotency_mismatch", 409, "conflict", false),
    ("if_match_required", 428, "precondition_required", false),
    ("insufficient_scope", 403, "forbidden", false),
    ("invalid_config", 400, "invalid_request", false),
    ("invalid_filename", 400, "invalid_request", false),
    ("invalid_labels", 400, "invalid_request", false),
    ("invalid_query_value", 400, "invalid_request", false),
    ("invalid_tree", 400, "invalid_request", false),
    ("key_expiry_fields", 400, "invalid_request", false),
    ("key_revoked", 409, "conflict", false),
    ("lockout_self", 409, "conflict", false),
    ("malformed_body", 400, "invalid_request", false),
    ("malformed_cursor", 400, "invalid_request", false),
    ("malformed_idempotency_key", 400, "invalid_request", false),
    ("malformed_if_match", 400, "invalid_request", false),
    ("method_not_allowed", 405, "method_not_allowed", false),
    ("missing_required_query", 400, "invalid_request", false),
    ("mutation_applied", 409, "conflict", false),
    ("mutation_budget", 429, "rate_limited", true),
    ("name_collision", 409, "conflict", false),
    ("no_disk_base", 400, "invalid_request", false),
    ("no_signing_key", 409, "conflict", false),
    ("no_supervisor", 409, "conflict", false),
    ("non_numeric_path", 400, "invalid_request", false),
    ("not_loadable", 409, "conflict", false),
    ("not_restartable", 409, "conflict", false),
    ("operator_file_policy", 409, "conflict", false),
    ("outcome_not_applied", 409, "conflict", false),
    ("overlong", 400, "invalid_request", false),
    ("parent_without_group", 400, "invalid_request", false),
    ("plugin_refused", 409, "conflict", false),
    ("plugin_rejected", 400, "invalid_request", false),
    ("range_too_large", 400, "invalid_request", false),
    ("rebind_target_missing", 400, "invalid_request", false),
    ("request_too_large", 413, "request_too_large", false),
    ("restart_unreachable", 409, "conflict", false),
    ("reviewed_digest_required", 428, "invalid_request", false),
    ("reviewed_digest_stale", 409, "conflict", false),
    ("service_unavailable", 503, "unavailable", true),
    ("settings_push", 409, "conflict", false),
    ("stale_if_match", 409, "version_conflict", false),
    ("state_conflict", 409, "conflict", false),
    ("still_parent", 409, "conflict", false),
    ("still_referenced", 409, "conflict", false),
    ("telemetry_disabled", 503, "unavailable", true),
    ("trust_ceiling_raise", 409, "conflict", false),
    ("unknown_module", 400, "invalid_request", false),
    ("unknown_resource", 404, "not_found", false),
    ("unknown_section", 400, "invalid_request", false),
    ("unpriced", 409, "unpriced_class", false),
    ("untrusted_upload", 409, "conflict", false),
    ("view_unavailable", 503, "unavailable", true),
];

#[test]
fn every_published_admin_problem_type_has_its_documented_status_code_and_retryability() {
    use busbar_contract::json::JsonValueTrait as _;
    use busbar_kernel::admin::{gate::error_object, reasons};
    assert_eq!(PUBLISHED_PROBLEM_TYPES.len(), 70);
    let none = busbar_contract::json::json!({});
    for (reason, status, code, retryable) in PUBLISHED_PROBLEM_TYPES {
        let row = reasons::row(reason)
            .unwrap_or_else(|| panic!("{reason} is a published problem type but no reason"));
        assert_eq!(row.http, *status, "{reason}: HTTP status");
        assert_eq!(row.code, *code, "{reason}: code");
        let object = error_object(code, Some(reason), "m", &none, "req-1");
        assert_eq!(
            object["code"].as_str(),
            Some(*code),
            "{reason}: envelope code"
        );
        assert_eq!(
            object["reason"].as_str(),
            Some(*reason),
            "{reason}: envelope reason"
        );
        assert_eq!(
            object["retryable"].as_bool(),
            Some(*retryable),
            "{reason}: retryable"
        );
    }
    // No reason is live without a published page.
    let published: std::collections::BTreeSet<&str> =
        PUBLISHED_PROBLEM_TYPES.iter().map(|r| r.0).collect();
    let unpublished: Vec<&str> = reasons::REASONS
        .iter()
        .map(|r| r.reason)
        .filter(|r| !published.contains(r))
        .collect();
    assert!(
        unpublished.is_empty(),
        "reasons with no published problem type: {unpublished:?}"
    );
    // The historical name.
    assert!(
        reasons::row("outcome_unknown").is_none(),
        "outcome_unknown is historical, not a live reason"
    );
    let live = reasons::row("service_unavailable").expect("service_unavailable is a reason");
    assert_eq!((live.http, live.code), (503, "unavailable"));
    assert!(reasons::retryable(
        "unavailable",
        Some("service_unavailable")
    ));
}

/// PD-ERR1: BUSBAR-2049's page names every `reason` the product logs under it, so an operator who
/// greps the field finds what it means and what to do: the journal cut (`truncate`), journal staging
/// closed before the notary stopped (`closed`) and a Bootstrap signer that exited or was never
/// handed over (`bootstrap_signer_panic`), besides the stamp failures.
#[test]
fn the_audit_stamp_page_names_every_reason_it_is_logged_with() {
    let d = &busbar_kernel::diagnostics::AUDIT_STAMP_FAILED;
    for reason in [
        "reason=signer",
        "signer_panic",
        "reason=panic",
        "reason=closed",
        "reason=truncate",
        "reason=bootstrap_signer_panic",
    ] {
        assert!(
            d.summary.contains(reason),
            "BUSBAR-2049 says when it is logged with {reason}: {}",
            d.summary
        );
    }
    for reason in ["truncate", "closed", "bootstrap_signer_panic"] {
        assert!(
            d.action.contains(reason),
            "BUSBAR-2049 says what to do for {reason}: {}",
            d.action
        );
    }
}
