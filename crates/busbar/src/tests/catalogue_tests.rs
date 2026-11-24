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
