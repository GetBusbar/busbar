// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D-PERF-TESTS-GATE + owner decision 3a: `ci/perf-cap-tests.txt` names the perf-cap tests, which
//! run only in CI's non-gating `perf-caps` job. Every listed id is a `cap_perf_*` test or one tagged
//! `// PERF-CAP:` directly above its `fn`. In each workspace's nextest config (root:
//! .config/nextest.toml, the ids outside busbar-default::; dist/default/.config/nextest.toml, the
//! busbar-default:: ids) the default profile's `default-filter` excludes exactly that workspace's
//! listed tests (every gating profile inherits it) and the `perf` profile's `default-filter` selects
//! exactly them, both generated from the list; in dist/default the retry override (`retries = 2`,
//! test group `perf-cap`) is generated from it too: no wildcard, no correctness test retried or
//! excluded.

use std::path::Path;

use super::repo_root;

const LIST: &str = "ci/perf-cap-tests.txt";
const DIST_NEXTEST: &str = "dist/default/.config/nextest.toml";
const ROOT_NEXTEST: &str = ".config/nextest.toml";
const GROUP: &str = "perf-cap";
const TAG: &str = "// PERF-CAP:";

/// One listed perf-cap test.
#[derive(Debug, PartialEq)]
struct Entry {
    binary_id: String,
    test: String,
    source: String,
}

/// The entries of a list: one `binary_id TAB test TAB source` line each; `#` lines and blank lines
/// are skipped.
fn parse_list(text: &str) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [binary_id, test, source] = fields[..] else {
            return Err(format!(
                "{LIST}:{}: want `binary_id<TAB>test<TAB>source`, got {line:?}",
                n + 1
            ));
        };
        if [binary_id, test, source]
            .iter()
            .any(|f| f.is_empty() || f.trim() != *f)
        {
            return Err(format!(
                "{LIST}:{}: an empty or padded field: {line:?}",
                n + 1
            ));
        }
        out.push(Entry {
            binary_id: binary_id.to_owned(),
            test: test.to_owned(),
            source: source.to_owned(),
        });
    }
    Ok(out)
}

/// The test function's own name: the last `::` segment of its nextest name.
fn leaf(test: &str) -> &str {
    test.rsplit("::").next().unwrap_or(test)
}

/// Why `source` does not hold `leaf` as a perf-cap test, or `None` when it does: the test is named
/// `cap_perf_*`, or a `// PERF-CAP:` line sits among the attributes and comments directly above its
/// `fn`.
fn not_a_perf_cap(source: &str, leaf: &str) -> Option<String> {
    let lines: Vec<&str> = source.lines().collect();
    let sig = format!("fn {leaf}(");
    let Some(at) = lines.iter().position(|l| {
        let t = l.trim_start();
        t.starts_with(&sig) || t.starts_with(&format!("async {sig}"))
    }) else {
        return Some(format!("no `fn {leaf}(` in the source"));
    };
    let mut is_test = false;
    let mut tagged = false;
    for line in lines[..at].iter().rev() {
        let t = line.trim();
        if t.starts_with("#[") {
            is_test |= t.starts_with("#[test]") || t.starts_with("#[tokio::test");
        } else if t.starts_with(TAG) {
            tagged = true;
        } else if !t.starts_with("//") {
            break;
        }
    }
    if !is_test {
        return Some(format!("`fn {leaf}` is not a #[test] / #[tokio::test]"));
    }
    if leaf.starts_with("cap_perf_") || tagged {
        None
    } else {
        Some(format!(
            "`fn {leaf}` is neither named cap_perf_* nor tagged `{TAG}` directly above it"
        ))
    }
}

/// The binary ids of the default distribution's workspace; every other listed id is the root
/// workspace's.
const DIST_PREFIX: &str = "busbar-default::";

/// Whether `e` is a test of the default distribution's workspace (dist/default).
fn is_dist(e: &Entry) -> bool {
    e.binary_id.starts_with(DIST_PREFIX)
}

/// One exact `(binary_id & test)` pair per listed test, joined by `|`, one per line.
fn pairs(entries: &[Entry]) -> String {
    entries
        .iter()
        .map(|e| format!("(binary_id(={}) & test(={}))", e.binary_id, e.test))
        .collect::<Vec<_>>()
        .join("\n| ")
}

/// The nextest override the list generates: the `perf-cap` group, two retries, and a filter of one
/// exact `(binary_id & test)` pair per listed test.
fn override_block(entries: &[Entry]) -> String {
    format!(
        "[[profile.default.overrides]]\nfilter = '''\n{}\n'''\ntest-group = \"{GROUP}\"\nretries = 2\n",
        pairs(entries)
    )
}

/// The gating exclusion the list generates: the default profile (and every profile inheriting it,
/// CI's `loop` included) runs every test but the listed ones.
fn exclude_block(entries: &[Entry]) -> String {
    format!(
        "[profile.default]\ndefault-filter = '''\nnot (\n{}\n)\n'''\n",
        pairs(entries)
    )
}

/// The `perf` profile the list generates: it runs exactly the listed tests.
fn perf_block(entries: &[Entry]) -> String {
    format!(
        "[profile.perf]\ndefault-filter = '''\n{}\n'''\n",
        pairs(entries)
    )
}

/// The non-comment lines of a TOML file that set `key`.
fn settings(toml: &str, key: &str) -> usize {
    toml.lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
        .filter(|l| {
            l.strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        })
        .count()
}

fn read(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn a_cap_perf_test_and_a_tagged_test_are_perf_caps() {
    let src = "#[test]\nfn cap_perf_x() {}\n\n// PERF-CAP: heap per call.\n#[tokio::test(flavor = \"multi_thread\")]\nasync fn heap_cap() {}\n";
    assert_eq!(not_a_perf_cap(src, "cap_perf_x"), None);
    assert_eq!(not_a_perf_cap(src, "heap_cap"), None);
}

#[test]
fn an_untagged_correctness_test_is_not_a_perf_cap() {
    let src = "// PERF-CAP: belongs to the fn above.\nfn helper() {}\n\n#[test]\nfn answers_200() {}\n\nfn cap_perf_helper() {}\n";
    assert!(not_a_perf_cap(src, "answers_200").is_some());
    assert!(
        not_a_perf_cap(src, "cap_perf_helper").is_some(),
        "not a #[test]"
    );
    assert!(not_a_perf_cap(src, "missing").is_some());
}

#[test]
fn the_generated_filter_is_one_exact_pair_per_test() {
    let entries = parse_list("# c\nb::x\tm::t\ts.rs\nb::y\tu\ts.rs\n").expect("parses");
    assert_eq!(
        override_block(&entries),
        "[[profile.default.overrides]]\nfilter = '''\n(binary_id(=b::x) & test(=m::t))\n| (binary_id(=b::y) & test(=u))\n'''\ntest-group = \"perf-cap\"\nretries = 2\n"
    );
    assert_eq!(
        exclude_block(&entries),
        "[profile.default]\ndefault-filter = '''\nnot (\n(binary_id(=b::x) & test(=m::t))\n| (binary_id(=b::y) & test(=u))\n)\n'''\n"
    );
    assert_eq!(
        perf_block(&entries),
        "[profile.perf]\ndefault-filter = '''\n(binary_id(=b::x) & test(=m::t))\n| (binary_id(=b::y) & test(=u))\n'''\n"
    );
    assert!(parse_list("b::x\tt\n").is_err());
    assert!(parse_list("b::x\tt \ts.rs\n").is_err());
}

#[test]
fn a_busbar_default_id_is_the_distributions_and_any_other_is_the_roots() {
    let entries =
        parse_list("busbar-default::bin/busbar\tt\ts.rs\nbusbar-core-connector\tu\ts.rs\n")
            .expect("parses");
    assert!(is_dist(&entries[0]));
    assert!(!is_dist(&entries[1]));
}

/// Every id in ci/perf-cap-tests.txt is a perf-cap test, listed once; a root-workspace id's source
/// is not the distribution's own (dist/default builds only busbar-default binaries).
#[test]
fn every_listed_perf_cap_test_is_cap_perf_or_perf_tagged() {
    let root = repo_root();
    let entries = parse_list(&read(&root, LIST)).unwrap_or_else(|e| panic!("{e}"));
    assert!(!entries.is_empty(), "{LIST} lists no test");
    let mut findings = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if !is_dist(e) && e.source.starts_with("dist/") {
            findings.push(format!(
                "{} ({}): a dist/default source under a root-workspace binary id; want {DIST_PREFIX}",
                e.binary_id, e.source
            ));
        }
        if entries[..i]
            .iter()
            .any(|p| p.binary_id == e.binary_id && p.test == e.test)
        {
            findings.push(format!("{}::{}: listed twice", e.binary_id, e.test));
        }
        let source = read(&root, &e.source);
        if let Some(why) = not_a_perf_cap(&source, leaf(&e.test)) {
            findings.push(format!("{}::{} ({}): {why}", e.binary_id, e.test, e.source));
        }
    }
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// Why `config` (at `path`) does not exclude exactly `entries` from its gating profiles and run
/// exactly them in its `perf` profile, both generated from the list; empty when it does. With no
/// entry for the workspace, the config sets no `default-filter` at all.
fn gating_and_perf_findings(config: &str, path: &str, entries: &[Entry]) -> Vec<String> {
    let mut findings = Vec::new();
    if entries.is_empty() {
        if settings(config, "default-filter") != 0 {
            findings.push(format!(
                "{path}: a default-filter, but {LIST} lists no test of this workspace"
            ));
        }
        return findings;
    }
    for want in [exclude_block(entries), perf_block(entries)] {
        if !config.contains(&want) {
            findings.push(format!(
                "{path} does not hold the block generated from {LIST}; want:\n{want}"
            ));
        }
    }
    if settings(config, "default-filter") != 2 {
        findings.push(format!(
            "{path}: a default-filter beyond the gating exclusion and the perf profile"
        ));
    }
    findings
}

#[test]
fn a_config_must_exclude_and_select_exactly_the_listed_tests() {
    let entries = parse_list("b::x\tt\ts.rs\n").expect("parses");
    let good = format!("{}\n{}", exclude_block(&entries), perf_block(&entries));
    assert!(gating_and_perf_findings(&good, "c", &entries).is_empty());
    let no_perf = exclude_block(&entries);
    assert_eq!(gating_and_perf_findings(&no_perf, "c", &entries).len(), 2);
    let extra = format!("{good}\n[profile.ci]\ndefault-filter = 'all()'\n");
    assert_eq!(gating_and_perf_findings(&extra, "c", &entries).len(), 1);
    assert_eq!(gating_and_perf_findings(&good, "c", &[]).len(), 1);
    assert!(gating_and_perf_findings("", "c", &[]).is_empty());
}

/// In each workspace the gating profiles exclude exactly its listed tests and the `perf` profile
/// runs exactly them; the dist/default retry override is the one generated from the list, the only
/// retry and the only use of the group; core's own workspace config retries nothing.
#[test]
fn the_nextest_perf_cap_profiles_are_generated_from_the_list() {
    let root = repo_root();
    let entries = parse_list(&read(&root, LIST)).unwrap_or_else(|e| panic!("{e}"));
    let (dist, core): (Vec<Entry>, Vec<Entry>) = entries.into_iter().partition(is_dist);
    let config = read(&root, DIST_NEXTEST);
    let core_config = std::fs::read_to_string(root.join(ROOT_NEXTEST)).unwrap_or_default();
    let mut findings = gating_and_perf_findings(&config, DIST_NEXTEST, &dist);
    findings.extend(gating_and_perf_findings(&core_config, ROOT_NEXTEST, &core));
    assert!(findings.is_empty(), "{}", findings.join("\n"));
    if !dist.is_empty() {
        let want = override_block(&dist);
        assert!(
            config.contains(&want),
            "{DIST_NEXTEST} does not hold the override generated from {LIST}; want:\n{want}"
        );
        assert!(
            config.contains(&format!("\"{GROUP}\" = {{ max-threads = 1 }}")),
            "{DIST_NEXTEST} does not declare the `{GROUP}` test group"
        );
    }
    assert_eq!(
        settings(&config, "retries"),
        usize::from(!dist.is_empty()),
        "{DIST_NEXTEST}: retries beyond the perf-cap override"
    );
    assert_eq!(
        config
            .lines()
            .filter(|l| l.trim() == format!("test-group = \"{GROUP}\""))
            .count(),
        usize::from(!dist.is_empty()),
        "{DIST_NEXTEST}: a second override uses the `{GROUP}` test group"
    );
    assert_eq!(
        settings(&core_config, "retries"),
        0,
        "{ROOT_NEXTEST} retries a test"
    );
}
