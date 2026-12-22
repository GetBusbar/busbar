// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The core/plugin boundary rules S1-S10 (`boundary.rs`, ARCH-PLAN §4): each rule's planted violation under
//! `tests/fixtures/core-scan/<fixture>/bad` is found at its exact file and line, and the clean twin under
//! `<fixture>/good` passes every rule.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::boundary::{
    core_file_findings, declares_fs_need, external_crates, listed_in, lock_findings, normalize,
    scan_core, scan_plugin_repo, words_of, Vocab, Workspace,
};
use super::fleet::{parse_registry, vocabulary_findings};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/core-scan")
}

fn vocab() -> Vocab {
    let yaml =
        std::fs::read_to_string(fixtures().join("plugins.yaml")).expect("the fixture registry");
    Vocab::new(&yaml, "")
}

fn core(fixture: &str, side: &str) -> Vec<String> {
    scan_core(&fixtures().join(fixture).join(side), &vocab()).expect("the fixture scans")
}

fn plugin(fixture: &str, side: &str) -> Vec<String> {
    scan_plugin_repo(&fixtures().join(fixture).join(side), &vocab()).expect("the fixture scans")
}

/// The `file:line` (or `file` for a whole-file finding) of each finding of one rule, in order, without repeats.
fn at(findings: &[String], rule: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for finding in findings.iter().filter(|f| f.contains(rule)) {
        let mut parts = finding.splitn(3, ':');
        let file = parts.next().unwrap_or("");
        let place = match parts.next() {
            Some(line) if !line.is_empty() && line.chars().all(|c| c.is_ascii_digit()) => {
                format!("{file}:{line}")
            }
            _ => file.to_string(),
        };
        if !out.contains(&place) {
            out.push(place);
        }
    }
    out
}

fn clean(findings: &[String]) {
    assert!(findings.is_empty(), "the clean twin: {findings:#?}");
}

// ---- the generated vocabulary ---------------------------------------------------------------------------------

#[test]
fn core_scan_words_split_at_case_and_punctuation() {
    assert_eq!(words_of("AgentCard"), ["agent", "card"]);
    assert_eq!(words_of("MCPServer"), ["mcp", "server"]);
    assert_eq!(words_of("a2a_task"), ["a2a", "task"]);
    assert_eq!(words_of("A2aTask"), ["a2a", "task"]);
    assert_eq!(
        words_of("// the x-goog header"),
        ["the", "x", "goog", "header"]
    );
}

#[test]
fn core_scan_a_listed_word_spans_whole_words_only() {
    let list: BTreeMap<String, String> = ["oauth", "token_input", "ice", "card"]
        .iter()
        .map(|w| (normalize(w), (*w).to_string()))
        .collect();
    let compounds = vocab().compounds;
    assert_eq!(
        listed_in(&words_of("OAuthClient"), &list, &compounds),
        ["oauth"]
    );
    assert_eq!(
        listed_in(&words_of("tokenInput"), &list, &compounds),
        ["token_input"]
    );
    // A word inside a longer word is not the word; the core rate card is core money (D3), a
    // compound the registry's `core_compounds:` names.
    assert!(listed_in(&words_of("device service"), &list, &compounds).is_empty());
    assert!(listed_in(
        &words_of("the plane's rate_card and RateCard"),
        &list,
        &compounds
    )
    .is_empty());
    assert_eq!(
        listed_in(&words_of("an agent card"), &list, &compounds),
        ["card"]
    );
}

#[test]
fn core_scan_vocabulary_comes_from_the_registry_and_leaves_core_words_alone() {
    let vocab = vocab();
    for word in [
        "llm", "model", "models", "mcp", "tools", "a2a", "agents", "card", "sigv4",
    ] {
        assert!(vocab.concept.contains_key(word), "{word}");
        assert!(vocab.branch.contains(word), "{word}");
    }
    assert!(vocab.concept.contains_key("busbarplanellm"));
    // `pool(s)` is the declaring plane's word, never exempt (E18-C1); `provider(s)` is core's library (D2);
    // a plugin alias that is a generic word (`header`) is no concept word unless the plugin declares it.
    assert!(vocab.concept.contains_key("pool") && vocab.concept.contains_key("pools"));
    assert!(!vocab.concept.contains_key("provider"));
    assert!(!vocab.concept.contains_key("header"));
    assert_eq!(
        vocab.planes.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a2a", "llm", "mcp"]
    );
    // The fixture registry names no `core_kind_words:`: S2 leaves no claimed word to a core kind.
    assert!(vocab.kind_claimed.is_empty(), "{:?}", vocab.kind_claimed);
}

#[test]
fn core_scan_a_plane_entry_must_declare_its_vocabulary() {
    let yaml = std::fs::read_to_string(fixtures().join("vocab_missing_on_plane/plugins.yaml"))
        .expect("the fixture");
    assert_eq!(
        vocabulary_findings(&yaml),
        ["plugins.yaml: busbar-plane-mcp is a plane and declares no `vocabulary:`"]
    );
}

#[test]
fn core_scan_a_vocabulary_word_is_claimed_once_and_never_core_s() {
    let yaml = std::fs::read_to_string(fixtures().join("vocab_claimed_twice/plugins.yaml"))
        .expect("the fixture");
    assert_eq!(
        vocabulary_findings(&yaml),
        [
            "plugins.yaml: `Model` is claimed by busbar-plane-llm and busbar-plane-mcp",
            "plugins.yaml: `token-input` is claimed by busbar-plane-llm and busbar-plane-mcp",
            "plugins.yaml: busbar-plane-mcp claims `plane`, which is core's (a kind or a core word)",
            "plugins.yaml: busbar-plane-mcp claims `providers`, which is core's (a kind or a core word)",
        ]
    );
    // The fixture registry of the boundary rules is itself well formed.
    let rules = std::fs::read_to_string(fixtures().join("plugins.yaml")).expect("the fixture");
    assert!(vocabulary_findings(&rules).is_empty());
}

#[test]
fn core_scan_the_real_registry_declares_a_clean_vocabulary() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    assert!(
        vocabulary_findings(&yaml).is_empty(),
        "{:#?}",
        vocabulary_findings(&yaml)
    );
    let vocab = Vocab::new(&yaml, "");
    for word in [
        "llm",
        "mcp",
        "a2a",
        "streaming",
        "decisions",
        "pools",
        "tools",
        "agents",
        "sigv4",
    ] {
        assert!(vocab.concept.contains_key(word), "{word}");
    }
    // PM ruling ZERO-WAVE R1: the word core's export and transport kinds define is no S2 concept word; it is
    // still a branch word (S3) and an issuer-crate word (S12).
    assert!(!vocab.concept.contains_key("streams"));
    assert!(vocab.branch.contains("streams"));
    assert!(vocab.kind_claimed.contains_key("streams"));
    // The kind words are registry data (`core_kind_words:`), not a list in the checker's source (S3).
    assert_eq!(parse_registry(&yaml).core_kind_words, ["stream", "streams"]);
}

#[test]
fn core_scan_s2_leaves_a_kind_word_to_core_and_s3_still_refuses_it_as_a_key() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let text = "/// What the sink subscribes to: its streams.\n\
                pub struct Tail {\n    pub streams: u32,\n}\n\
                pub fn is_block(key: &str) -> bool {\n    key == \"streams\"\n}\n\
                // a streaming upstream\n";
    let found = core_file_findings(
        "crates/busbar-kernel/src/x.rs",
        text,
        &vocab,
        &BTreeSet::new(),
    );
    // S2: the kind's own word passes in a comment and an identifier; the claiming entry's other word does not.
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/busbar-kernel/src/x.rs:8"],
        "{found:#?}"
    );
    // S3: the literal compared as a key is still the plane's.
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        ["crates/busbar-kernel/src/x.rs:6"],
        "{found:#?}"
    );
}

#[test]
fn core_scan_s2_skips_only_a_retired_catalogue_entry() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let text = "diagnostics! {\n\
                \x20   /// RETIRED: the pool check moved to its plane.\n\
                \x20   OLD_POOL_CHECK = 3998, Config, Fatal, \"config-pool-old\", \"1.6.0\", true,\n\
                \x20       \"A pool is invalid — RETIRED\",\n\
                \x20       \"RETIRED. Nothing emits this code: the plane checks its pool.\",\n\
                \x20       \"Nothing emits this code.\";\n\
                \n\
                \x20   /// A live entry: the pool check.\n\
                \x20   LIVE_POOL_CHECK = 3999, Config, Fatal, \"config-pool-live\", \"1.6.0\", false,\n\
                \x20       \"A pool is invalid\",\n\
                \x20       \"The pool is invalid.\",\n\
                \x20       \"Fix the pool.\";\n\
                }\n";
    let found = core_file_findings(
        "crates/busbar-kernel/src/diagnostics/mod.rs",
        text,
        &vocab,
        &BTreeSet::new(),
    );
    // Lines 2-6 are the retired entry (not read); lines 8-12 are the live one (every pool read).
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [
            "crates/busbar-kernel/src/diagnostics/mod.rs:8",
            "crates/busbar-kernel/src/diagnostics/mod.rs:9",
            "crates/busbar-kernel/src/diagnostics/mod.rs:10",
            "crates/busbar-kernel/src/diagnostics/mod.rs:11",
            "crates/busbar-kernel/src/diagnostics/mod.rs:12",
        ],
        "{found:#?}"
    );
}

/// S2 frozen-text home (designer 1, BOUNDARY-DESIGN-GROUPS G10): the one file holding frozen 1.5.5
/// customer text is not read for concept words, and only that exact path; the same text in any other
/// file, a file of the same name elsewhere included, is still a finding.
#[test]
fn core_scan_s2_exempts_only_the_frozen_text_home() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let text = "// SPDX-License-Identifier: Apache-2.0\n\
                /// The noun, frozen.\n\
                pub(crate) const FROZEN_STRATEGY_NOUN: &str = \"ranking strategy\";\n";
    let home = "crates/busbar-engine/src/frozen_customer_text.rs";
    let found = core_file_findings(home, text, &vocab, &BTreeSet::new());
    assert!(at(&found, "(S2 ").is_empty(), "{found:#?}");
    for other in [
        "crates/busbar-kernel/src/hooks/strategy.rs",
        "crates/busbar-kernel/src/hooks/frozen_customer_text.rs",
        "crates/busbar-contract/src/frozen_customer_text.rs",
    ] {
        let found = core_file_findings(other, text, &vocab, &BTreeSet::new());
        assert_eq!(
            at(&found, "(S2 concept-words)"),
            [format!("{other}:3")],
            "{found:#?}"
        );
    }
}

/// The frozen-text home holds frozen text only: an item that is not a `const` string literal is a
/// finding there (the exemption never covers code), and S3 still reads the home.
#[test]
fn core_scan_s2_frozen_text_home_holds_only_text_constants() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let text = "pub(crate) const FROZEN_STRATEGY_NOUN: &str = \"ranking strategy\";\n\
                pub(crate) const COUNT: usize = 2;\n\
                pub fn picks(word: &str) -> bool {\n    word == \"ranking\"\n}\n";
    let home = "crates/busbar-engine/src/frozen_customer_text.rs";
    let found = core_file_findings(home, text, &vocab, &BTreeSet::new());
    assert!(at(&found, "(S2 concept-words)").is_empty(), "{found:#?}");
    assert_eq!(
        at(&found, "(S2 frozen-text home)"),
        [format!("{home}:2"), format!("{home}:3")],
        "{found:#?}"
    );
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        [format!("{home}:4")],
        "{found:#?}"
    );
}

// ---- S1-S6: core's tree --------------------------------------------------------------------------------------------

#[test]
fn core_scan_s1_scans_the_root_crate() {
    let found = core("s1_root_names_plugin", "bad");
    assert_eq!(
        at(&found, "(S1, §15 rule 8)"),
        ["crates/busbar/src/root/pick.rs:5"],
        "{found:#?}"
    );
    clean(&core("s1_root_names_plugin", "good"));
}

#[test]
fn core_scan_s1_scans_a_path_no_crate_list_names() {
    // MGR-C1: the scope is the whole tree but `dist/` and test code, so an unowned file is scanned.
    let found = core("s1_unowned_path", "bad");
    assert_eq!(
        at(&found, "(S1, §15 rule 8)"),
        ["tools/probe/src/main.rs:5"],
        "{found:#?}"
    );
    clean(&core("s1_unowned_path", "good"));
}

#[test]
fn core_scan_s2_finds_a_plane_named_in_a_comment() {
    let found = core("s2_comment_names_plane", "bad");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/busbar-kernel/src/route.rs:6"],
        "{found:#?}"
    );
    // The twin's test module names the plane; test code is not scanned.
    clean(&core("s2_comment_names_plane", "good"));
}

#[test]
fn core_scan_s2_finds_a_model_in_an_identifier() {
    let found = core("s2_ident_names_model", "bad");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/busbar-kernel/src/walk.rs:4"],
        "{found:#?}"
    );
    clean(&core("s2_ident_names_model", "good"));
}

#[test]
fn core_scan_s2_finds_pools_even_as_a_reserved_key() {
    let found = core("s2_pool_as_reserved_key", "bad");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/busbar-contract/src/section.rs:4"],
        "{found:#?}"
    );
    clean(&core("s2_pool_as_reserved_key", "good"));
}

#[test]
fn core_scan_s3_finds_a_match_on_a_plane_section() {
    let found = core("s3_match_on_agents", "bad");
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        ["crates/busbar-kernel/src/config/owner.rs:6"],
        "{found:#?}"
    );
    clean(&core("s3_match_on_agents", "good"));
}

#[test]
fn core_scan_s3_finds_a_plane_word_in_a_route_path() {
    let found = core("s3_reserved_path", "bad");
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        ["crates/busbar-core-admin/src/paths.rs:4"],
        "{found:#?}"
    );
    clean(&core("s3_reserved_path", "good"));
}

#[test]
fn core_scan_s4_finds_authn_reading_a_plane_block() {
    let found = core("s4_audience_from_block", "bad");
    assert_eq!(
        at(&found, "(S4 auth-reads-no-plane-block)"),
        ["crates/busbar-kernel/src/auth/audience.rs:5"],
        "{found:#?}"
    );
    clean(&core("s4_audience_from_block", "good"));
}

#[test]
fn core_scan_s5_finds_an_authn_item_in_the_plane_kind_and_a_foreign_kind() {
    let found = core("s5_plane_auth_item", "bad");
    assert_eq!(
        at(&found, "(S5 abi-kind-neutral)"),
        [
            "crates/busbar-plugin-sdk/src/kinds/plane.rs:5",
            "crates/busbar-plugin-sdk/src/kinds/model.rs"
        ],
        "{found:#?}"
    );
    // The twin keeps the retired item on the kind's retired lists only (D9).
    clean(&core("s5_plane_auth_item", "good"));
}

#[test]
fn core_scan_s6_finds_a_second_chain_runner() {
    let found = core("s6_second_runner", "bad");
    assert_eq!(
        at(&found, "(S6 one-authn-impl)"),
        ["crates/busbar/src/root/port_mount.rs:5"],
        "{found:#?}"
    );
    clean(&core("s6_second_runner", "good"));
}

// ---- S7-S10: a plugin repository ------------------------------------------------------------------------------------

#[test]
fn core_scan_s11_finds_core_branching_on_a_linked_image() {
    let found = core("s11_branch_on_arrival", "bad");
    assert_eq!(
        at(&found, "(S11 one-arrival)"),
        [
            "crates/busbar/src/root/native_operator.rs:6",
            "crates/busbar-kernel/src/admission.rs:5"
        ],
        "{found:#?}"
    );
    // The twin asks the same question inside the loader's signature check, and counts dropped rows.
    clean(&core("s11_branch_on_arrival", "good"));
}

/// S11 reads arrival, not the word: a name a match arm binds, a hash-chain frame and the linked set handed to
/// a matched call pass; the same names read as an arrival fact are still findings.
#[test]
fn fix1_core_scan_s11_reads_arrival_not_every_linked_name() {
    let rel = "crates/busbar-kernel/src/x.rs";
    let scan = |text: &str| {
        let found = core_file_findings(rel, text, &vocab(), &BTreeSet::new());
        at(&found, "(S11 one-arrival)")
    };
    for passes in [
        "match hard_link(&a, &b) {\n    Err(_) if gone => retry(),\n    linked => linked,\n}",
        "if let Some((hash, raw)) = Frame::encode_linked(class, body, prev) {\n    keep(hash, raw);\n}",
        "match preflight(&cfg.plugins, linked_only) {\n    Ok(_) => true,\n    Err(_) => false,\n}",
    ] {
        let found = scan(&format!("pub fn f() {{\n{passes}\n}}\n"));
        assert!(found.is_empty(), "{passes}: {found:#?}");
    }
    for fails in [
        "if linked_only { a() }",
        "match linked_only { true => a(), _ => b() }",
        "match admit(row.linked) { true => a(), _ => b() }",
        "match row { linked if linked.trusted() => a(), _ => b() }",
        "match signer { Linked => a(), _ => b() }",
        "match row { Row { linked: true } => a(), _ => b() }",
        "if row.is_linked() { a() }",
    ] {
        let found = scan(&format!("pub fn f() {{\n{fails}\n}}\n"));
        assert_eq!(found, [format!("{rel}:2")], "{fails}");
    }
}

#[test]
fn core_scan_s7_finds_a_plane_stating_bearer() {
    let found = plugin("s7_plane_states_bearer", "bad");
    assert_eq!(
        at(&found, "(S7 planes-no-auth)"),
        ["src/lib.rs:4", "src/lib.rs:7"],
        "{found:#?}"
    );
    assert_eq!(
        found.len(),
        3,
        "bearer, resource_metadata, .auth: {found:#?}"
    );
    // The twin's `bearer` sits in a third-party payload module.
    clean(&plugin("s7_plane_states_bearer", "good"));
}

#[test]
fn core_scan_s8_finds_an_auth_plugin_naming_a_plane() {
    let found = plugin("s8_auth_names_plane", "bad");
    assert_eq!(
        at(&found, "(S8 auth-no-planes)"),
        ["src/lib.rs:4"],
        "{found:#?}"
    );
    assert_eq!(found.len(), 2, "mcp and route: {found:#?}");
    clean(&plugin("s8_auth_names_plane", "good"));
}

#[test]
fn core_scan_s9_finds_a_dependency_on_ports() {
    let found = plugin("s9_dep_on_ports", "bad");
    assert_eq!(
        at(&found, "(S9 plugin-deps)"),
        ["Cargo.lock:5", "Cargo.lock:18"],
        "{found:#?}"
    );
    clean(&plugin("s9_dep_on_ports", "good"));
}

#[test]
fn core_scan_s9_finds_a_crate_from_another_plugin_repo() {
    let found = plugin("s9_dep_other_plugin_repo", "bad");
    assert_eq!(
        at(&found, "(S9 plugin-deps)"),
        ["Cargo.lock:5", "Cargo.lock:13"],
        "{found:#?}"
    );
    assert!(
        found[1].contains("another plugin's repository, busbar-transport-http"),
        "{found:#?}"
    );
    clean(&plugin("s9_dep_other_plugin_repo", "good"));
}

/// A Cargo.lock row of busbar-plugin-sdk `version` from `source`.
fn sdk_row(version: &str, source: &str) -> String {
    format!("[[package]]\nname = \"busbar-plugin-sdk\"\nversion = \"{version}\"\nsource = \"{source}\"\n")
}

fn sdk_source(tag_version: &str, sha: char) -> String {
    let sha: String = sha.to_string().repeat(40);
    format!("git+https://github.com/GetBusbar/busbar.git?tag=sdk-v{tag_version}#{sha}")
}

const PLANE_X: &str = "[[package]]\nname = \"busbar-plane-x\"\nversion = \"1.6.0\"\ndependencies = [\n \"busbar-plugin-sdk\",\n]\n\n";

#[test]
fn core_scan_s9_finds_mixed_engine_revs() {
    // Two sdk packages at two engine commits (two tags, or a moved one): one engine rev per plugin.
    let lock = format!(
        "{PLANE_X}{}\n{}",
        sdk_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a')),
        sdk_row("1.6.0-rc.3", &sdk_source("1.6.0-rc.3", 'b'))
    );
    let found = lock_findings(&lock, "busbar-plane-x");
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("engine crates at 2 revs"), "{found:#?}");
    let one = format!(
        "{PLANE_X}{}",
        sdk_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'))
    );
    assert!(
        lock_findings(&one, "busbar-plane-x").is_empty(),
        "{:#?}",
        lock_findings(&one, "busbar-plane-x")
    );
}

#[test]
fn core_scan_s9_takes_the_engine_only_as_the_sdk_by_its_tag() {
    let a = "a".repeat(40);
    for (name, version, source, needle) in [
        // GitHub is mirror-only: never a source of an engine crate.
        (
            "busbar-plugin-sdk",
            "1.6.0-rc.2",
            format!("git+https://github.com/GetBusbar/busbar?tag=sdk-v1.6.0-rc.2#{a}"),
            "github.com",
        ),
        // The engine at a commit or a branch, not by the sdk tag.
        (
            "busbar-plugin-sdk",
            "1.6.0-rc.2",
            format!("git+https://github.com/GetBusbar/busbar.git?rev={a}#{a}"),
            "sdk-v",
        ),
        (
            "busbar-plugin-sdk",
            "1.6.0-rc.2",
            format!("git+https://github.com/GetBusbar/busbar.git?branch=green#{a}"),
            "sdk-v",
        ),
        // The tag names another version than the package the lock resolved.
        (
            "busbar-plugin-sdk",
            "1.6.0-rc.2",
            sdk_source("1.6.0-rc.1", 'a'),
            "1.6.0-rc.1",
        ),
        // A short or absent resolved commit.
        (
            "busbar-plugin-sdk",
            "1.6.0-rc.2",
            "git+https://github.com/GetBusbar/busbar.git?tag=sdk-v1.6.0-rc.2#aaaa"
                .to_owned(),
            "commit",
        ),
        // Any other engine crate, even at the sdk tag.
        (
            "busbar-plugin-abi",
            "1.6.0",
            sdk_source("1.6.0-rc.2", 'a'),
            "busbar-plugin-abi",
        ),
        (
            "busbar-crypto-backend",
            "1.6.0",
            sdk_source("1.6.0-rc.2", 'a'),
            "busbar-crypto-backend",
        ),
        (
            "busbar-plugin-test",
            "1.6.0",
            sdk_source("1.6.0-rc.2", 'a'),
            "busbar-plugin-test",
        ),
    ] {
        let lock = format!("{PLANE_X}{}", sdk_row(version, &source)).replace(
            "name = \"busbar-plugin-sdk\"\nversion",
            &format!("name = \"{name}\"\nversion"),
        );
        let found = lock_findings(&lock, "busbar-plane-x");
        assert!(
            found
                .iter()
                .any(|f| f.contains(needle) && f.contains("S9 plugin-deps")),
            "{name} {source}: {found:#?}"
        );
    }
}

#[test]
fn core_scan_s9_a_plugin_depends_on_no_engine_crate_but_the_sdk() {
    for dep in [
        "busbar-plugin-abi",
        "busbar-plugin-test",
        "busbar-crypto-backend",
    ] {
        let lock = format!(
            "{}{}\n[[package]]\nname = \"{dep}\"\nversion = \"1.6.0\"\nsource = \"{}\"\n",
            PLANE_X.replace(
                " \"busbar-plugin-sdk\",\n",
                &format!(" \"busbar-plugin-sdk\",\n \"{dep}\",\n")
            ),
            sdk_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a')),
            sdk_source("1.6.0-rc.2", 'a')
        );
        let found = lock_findings(&lock, "busbar-plane-x");
        assert!(
            found.iter().any(
                |f| f.contains(&format!("depends on {dep}")) && f.contains("busbar-plugin-sdk")
            ),
            "{dep}: {found:#?}"
        );
    }
}

#[test]
fn core_scan_s10_grants_file_access_by_the_declared_need_not_the_repo_name() {
    // The bad repo is busbar-store-sqlite, which the old name list let through.
    let found = plugin("s10_fs_by_name", "bad");
    assert_eq!(
        at(&found, "(S10 fs-by-capability"),
        ["src/lib.rs:5"],
        "{found:#?}"
    );
    clean(&plugin("s10_fs_by_name", "good"));
    assert!(declares_fs_need(
        "[package.metadata.busbar]\nneeds = [\"egress\", \"filesystem\"] # the db file\n"
    ));
    assert!(declares_fs_need(
        "[package.metadata.busbar]\nneeds = [\n 'egress', # comment\n 'filesystem',\n]\n"
    ));
    assert!(!declares_fs_need(
        "[package.metadata.other]\nneeds = [\"filesystem\"]\n"
    ));
}

// ---- OAC-8: the issuance words belong to core's issuer crate only ------------------------------------------------

#[test]
fn core_scan_s2_refuses_an_oauth_word_in_the_kernel() {
    let found = core("s2_kernel_names_oauth", "bad");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/busbar-kernel/src/proof.rs:4"],
        "{found:#?}"
    );
    clean(&core("s2_kernel_names_oauth", "good"));
}

#[test]
fn core_scan_s2_lets_the_issuer_crate_say_oauth_dpop_and_cimd() {
    clean(&core("s2_issuer_crate_may_say_oauth", "good"));
}

#[test]
fn core_scan_s12_the_issuer_crate_names_no_plane_even_in_tests() {
    let found = core("s10_issuer_names_plane", "bad");
    assert_eq!(
        at(&found, "(S12 issuer-plane-blind)"),
        [
            "crates/busbar-core-oauth2/src/lib.rs:5",
            "crates/busbar-core-oauth2/tests/audience.rs:6"
        ],
        "{found:#?}"
    );
    clean(&core("s10_issuer_names_plane", "good"));
}

#[test]
fn core_scan_s9_an_auth_repo_carries_no_authorization_server() {
    let found = plugin("s9_auth_serves_as", "bad");
    assert_eq!(
        at(&found, "(S9 plugin-deps)"),
        ["Cargo.toml", "src/lib.rs:4"],
        "{found:#?}"
    );
    clean(&plugin("s9_auth_serves_as", "good"));
}

// ---- S3 refinements (PM RATCHET-R-LIST 2, 3) ----------------------------------------------------------------------

/// The S3 findings of one in-memory file at `rel`, the repository's top-level directories `roots`.
fn s3(rel: &str, text: &str, vocab: &Vocab, roots: &[&str]) -> Vec<String> {
    let roots: BTreeSet<String> = roots.iter().map(|r| (*r).to_string()).collect();
    core_file_findings(rel, text, vocab, &roots)
        .into_iter()
        .filter(|f| f.contains("(S3 no-plane-string-branch)"))
        .collect()
}

#[test]
fn core_scan_s3_lets_the_issuer_crate_branch_on_its_own_protocol_words() {
    let vocab = vocab();
    let text = "pub const DEVICE: &str = \"/oauth/device\";\n\
                pub fn dpop(scheme: &str) -> bool {\n    scheme.eq_ignore_ascii_case(\"DPoP\")\n}\n";
    assert!(
        s3("crates/busbar-core-oauth2/src/x.rs", text, &vocab, &[]).is_empty(),
        "the issuer crate's own protocol words"
    );
    let found = s3("crates/busbar-kernel/src/x.rs", text, &vocab, &[]);
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        [
            "crates/busbar-kernel/src/x.rs:1",
            "crates/busbar-kernel/src/x.rs:3"
        ],
        "{found:#?}"
    );
    // A plane word stays refused inside the issuer crate.
    let plane = "pub const LIST: &str = \"/mcp/tools\";\n";
    assert_eq!(
        s3("crates/busbar-core-oauth2/src/x.rs", plane, &vocab, &[]).len(),
        2,
        "mcp and tools"
    );
}

#[test]
fn core_scan_s3_a_table_of_the_repository_roots_is_paths_not_words() {
    let yaml =
        std::fs::read_to_string(fixtures().join("plugins.yaml")).expect("the fixture registry");
    let vocab = Vocab::new(&yaml, "chat");
    let roots = ["crates", "dist", "tools", "testing"];
    let rel = "tools/ci-checks/src/x.rs";
    let table = "const ROOTS: [&str; 4] = [\"crates\", \"dist\", \"tools\", \"testing\"];\n\
                 const STUB_ROOTS: [&str; 2] = [\"crates\", \"tools\"];\n";
    assert!(
        s3(rel, table, &vocab, &roots).is_empty(),
        "{:#?}",
        s3(rel, table, &vocab, &roots)
    );
    // A non-directory word in the array: not a table of roots, so `tools` and `chat` are words.
    let mixed = "const R: [&str; 2] = [\"tools\", \"chat\"];\n";
    let found = s3(rel, mixed, &vocab, &roots);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found[0].contains("`tools`") && found[1].contains("`chat`"),
        "{found:#?}"
    );
    // A lone directory name is no table; a comparison is never one.
    assert_eq!(
        s3(rel, "const R: [&str; 1] = [\"tools\"];\n", &vocab, &roots).len(),
        1
    );
    let compare = "fn f(x: &str) -> bool {\n    x == \"tools\"\n}\n";
    assert_eq!(
        at(
            &s3(rel, compare, &vocab, &roots),
            "(S3 no-plane-string-branch)"
        ),
        ["tools/ci-checks/src/x.rs:2"]
    );
    // The same table where `tools` is no directory of the repository scanned is words.
    assert_eq!(
        s3(rel, table, &vocab, &["crates", "dist", "testing"]).len(),
        2
    );
}

/// A fresh scratch tree under the system temp directory, removed first if a previous run left it.
fn scan_scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-core-scan-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn scan_put(root: &std::path::Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
    std::fs::write(file, text).expect("file");
}

#[test]
fn core_scan_skips_vendored_third_party_but_still_reads_crates() {
    // A vendored upstream crate (third_party/, e.g. the DTLS crate) is not Busbar core: the scan never reads it.
    // The same vocabulary word under crates/ is still a finding.
    let word = "pub fn llm_pick() {}\n";
    let root = scan_scratch("third-party");
    scan_put(&root, "crates/ok/src/lib.rs", "pub fn pick() {}\n");
    scan_put(&root, "third_party/vendored/src/lib.rs", word);
    let found = scan_core(&root, &vocab()).expect("the tree scans");
    assert!(
        found.iter().all(|f| !f.starts_with("third_party/")),
        "a vendored crate is not core: {found:#?}"
    );

    scan_put(&root, "crates/bad/src/lib.rs", word);
    let found = scan_core(&root, &vocab()).expect("the tree scans");
    assert!(
        found.iter().any(|f| f.starts_with("crates/bad/src/lib.rs")),
        "the same word under crates/ is still reported: {found:#?}"
    );
    assert!(
        found.iter().all(|f| !f.starts_with("third_party/")),
        "{found:#?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// G06b (designer 1, BOUNDARY-DESIGN-GROUPS 11:57: "do not rename core KIND words"): the plane kind's ABI
/// items the registry lists under `core_kind_items:` name kinds core owns, so S5 passes exactly those
/// identifiers; an authn word in any other item, a literal or a longer name holding a listed one still fails.
#[test]
fn core_scan_s5_passes_only_the_listed_core_kind_items() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    assert_eq!(
        parse_registry(&yaml).core_kind_items,
        [
            "auth",
            "ticket_record",
            "D_PROTOCOL_AUTH",
            "D_ROUTE_AUTH_PATH",
            "FC_AUTH",
            "protocol_auth",
            "route_auth_path"
        ]
    );
    let vocab = Vocab::new(&yaml, "");
    let rel = "crates/busbar-plugin-sdk/src/kinds/plane.rs";
    let listed = "pub struct PlaneReq {\n    pub auth: u32,\n    pub ticket_record: u32,\n}\n\
                  pub const D_PROTOCOL_AUTH: u32 = 0x01BD;\n\
                  pub const D_ROUTE_AUTH_PATH: u32 = 0x4004;\n\
                  pub const FC_AUTH: u32 = 2;\n";
    let found = core_file_findings(rel, listed, &vocab, &BTreeSet::new());
    assert!(at(&found, "(S5 abi-kind-neutral)").is_empty(), "{found:#?}");
    let unlisted = "pub struct PlaneReq {\n    pub auth_scheme: u32,\n    pub ticket: u32,\n}\n\
                    pub const D_ROUTE_CRED: u32 = 0x4005;\n\
                    pub const FC_AUTH_EXPIRED: u32 = 9;\n\
                    pub const NAME: &str = \"auth\";\n";
    let found = core_file_findings(rel, unlisted, &vocab, &BTreeSet::new());
    assert_eq!(
        at(&found, "(S5 abi-kind-neutral)"),
        [
            format!("{rel}:2"),
            format!("{rel}:3"),
            format!("{rel}:5"),
            format!("{rel}:6"),
            format!("{rel}:7")
        ],
        "{found:#?}"
    );
}

/// G09c (designer 1, BOUNDARY-DESIGN-GROUPS 11:57): `busbar_route_policy_rejections_total` keeps its 1.5.5
/// label key `pool` (the serving plane's stated word, Z2-33; 1.5.5 dashboards stay byte-identical). The
/// registry's `contract_metric_labels:` lists exactly that metric and key: S2 does not read that key literal
/// in that metric's macro, and reads everything else, the rest of the same line and another metric's key.
#[test]
fn core_scan_s2_leaves_only_the_listed_customer_contract_label() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    assert_eq!(
        parse_registry(&yaml).contract_metric_labels,
        ["ROUTE_POLICY_REJECTIONS_TOTAL:pool"]
    );
    let vocab = Vocab::new(&yaml, "");
    let rel = "crates/busbar-kernel/src/plane_driver/port_hooks.rs";
    let text = "pub fn rejected(policy: Arc<str>, set: Arc<str>) {\n\
                \x20   metrics::counter!(\n\
                \x20       ROUTE_POLICY_REJECTIONS_TOTAL,\n\
                \x20       \"policy\" => policy,\n\
                \x20       \"pool\" => set,\n\
                \x20       \"status\" => \"409\",\n\
                \x20   );\n\
                \x20   metrics::counter!(OTHER_TOTAL, \"pool\" => set);\n\
                \x20   metrics::counter!(ROUTE_POLICY_REJECTIONS_TOTAL, \"model\" => set);\n\
                \x20   metrics::counter!(ROUTE_POLICY_REJECTIONS_TOTAL, \"pool\" => pool_name);\n\
                }\n";
    let found = core_file_findings(rel, text, &vocab, &BTreeSet::new());
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [format!("{rel}:8"), format!("{rel}:9"), format!("{rel}:10")],
        "{found:#?}"
    );
    // Line 10: the listed key passes, the core identifier beside it (`pool_name`) is still read.
    assert_eq!(
        found
            .iter()
            .filter(|f| f.starts_with(&format!("{rel}:10:")))
            .count(),
        1,
        "{found:#?}"
    );
}

/// G08 (boundary plan; PT1 F3; recommended YES by the security doctor): the config migrator's input is
/// 1.5.5 config, so S2 does not read `tools/busbar-migrate/`. Only that crate path: S3 still reads it, and
/// the same text in the binary's `root/migrate.rs` or a crate whose name only starts the same is still S2.
#[test]
fn core_scan_s2_exempts_only_the_migrator_crate() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let text = "/// The 1.5.5 `pools:` block moves under its plane.\n\
                pub fn is_pools(key: &str) -> bool {\n    key == \"pools\"\n}\n";
    let migrator = "tools/busbar-migrate/src/legacy_markers.rs";
    let found = core_file_findings(migrator, text, &vocab, &BTreeSet::new());
    assert!(at(&found, "(S2 ").is_empty(), "{found:#?}");
    assert_eq!(
        at(&found, "(S3 no-plane-string-branch)"),
        [format!("{migrator}:3")],
        "{found:#?}"
    );
    for other in [
        "crates/busbar/src/root/migrate.rs",
        "tools/busbar-migrate-extra/src/lib.rs",
        "crates/busbar-kernel/src/busbar-migrate/x.rs",
    ] {
        let found = core_file_findings(other, text, &vocab, &BTreeSet::new());
        assert_eq!(
            at(&found, "(S2 concept-words)"),
            [
                format!("{other}:1"),
                format!("{other}:2"),
                format!("{other}:3")
            ],
            "{found:#?}"
        );
    }
}

/// G13 (boundary plan; recommended YES by the security doctor): a `RETIRED_VALUES` table declaration keeps
/// each retired value's old name (D9, E01), so S2 does not read it through its `;`, in a kind's value list
/// or a `const`, as it does not read a retired `diagnostics!` row. A live value beside it and a use of the
/// table are still read.
#[test]
fn core_scan_s2_skips_only_a_retired_values_table() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let rel = "crates/busbar-plugin-sdk/src/kinds/hook.rs";
    let text = "kind_values! {\n\
                \x20   /// Values this kind once named.\n\
                \x20   RETIRED_VALUES: &[(&str, u32)] = &[(\"W_MODEL\", 0x100), (\"UNIT_TOKENS\", 2)];\n\
                \x20   W_MODEL_LIVE: u32 = 0x101;\n\
                }\n\
                pub const RETIRED_VALUES: &[(&str, u32)] = &[\n\
                \x20   (\"S_STAGE_MODEL\", 0x115),\n\
                ];\n\
                pub fn count() -> usize {\n\
                \x20   plane::RETIRED_VALUES.len() + MODEL_COUNT\n\
                }\n";
    let found = core_file_findings(rel, text, &vocab, &BTreeSet::new());
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [format!("{rel}:4"), format!("{rel}:10")],
        "{found:#?}"
    );
}

/// G15 (boundary plan BP-06; recommended YES by the security doctor): a `use` path whose first segment is a
/// third-party crate of the file's own `Cargo.toml` names that crate's API (core-connector's
/// `windows_sys::Win32::System::Diagnostics::ToolHelp`), which core cannot rename, so S2 does not read its
/// segments. An `as` alias, a path into a path or workspace-path dependency (core's own crates), a core
/// identifier holding the word and the same `use` in a crate that does not depend on the crate still fail.
#[test]
fn core_scan_s2_leaves_a_use_path_into_a_third_party_crate() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let root = scan_scratch("external-use");
    scan_put(
        &root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
         busbar-ports = { path = \"crates/busbar-ports\" }\nsyn = \"2\"\n",
    );
    scan_put(
        &root,
        "crates/conn/Cargo.toml",
        "[package]\nname = \"conn\"\n\n[dependencies]\nbusbar-ports = { workspace = true }\n\
         local-thing = { path = \"../local-thing\" }\nsyn = { workspace = true }\n\n\
         [target.'cfg(windows)'.dependencies]\n\
         windows-sys = { version = \"0.61\", features = [\"Win32_System_Diagnostics_ToolHelp\"] }\n",
    );
    let lib = "use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, THREADENTRY32};\n\
               use windows_sys::Win32::System::Diagnostics::ToolHelp as ToolKit;\n\
               use busbar_ports::tool::Seat;\n\
               use local_thing::tool::Seat2;\n\
               pub fn tool_count() -> usize {\n    0\n}\n";
    scan_put(&root, "crates/conn/src/lib.rs", lib);
    scan_put(
        &root,
        "crates/other/Cargo.toml",
        "[package]\nname = \"other\"\n",
    );
    scan_put(
        &root,
        "crates/other/src/lib.rs",
        "use windows_sys::Win32::System::Diagnostics::ToolHelp::THREADENTRY32;\n",
    );
    let found = scan_core(&root, &vocab).expect("the tree scans");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [
            "crates/conn/src/lib.rs:2",
            "crates/conn/src/lib.rs:3",
            "crates/conn/src/lib.rs:4",
            "crates/conn/src/lib.rs:5",
            "crates/other/src/lib.rs:1",
        ],
        "{found:#?}"
    );
    let _ = std::fs::remove_dir_all(&root);
    // The manifest reading: a path dependency, here or through the workspace, is core's own crate.
    let workspace = "[workspace.dependencies]\nbusbar-ports = { path = \"crates/busbar-ports\" }\n";
    let manifest =
        "[dependencies]\nbusbar-ports = { workspace = true }\nlocal = { path = \"../l\" }\n\
                    serde = \"1\"\n[dev-dependencies]\ntokio.workspace = true\n\
                    [target.'cfg(windows)'.dependencies]\nwindows-sys = \"0.61\"\n";
    let workspace = Workspace::parse(workspace).expect("the workspace manifest parses");
    let external: Vec<String> = external_crates(manifest, &workspace).into_iter().collect();
    assert_eq!(external, ["serde", "tokio", "windows_sys"]);
}

/// Designer 2A-move 07:05 (abi_frozen.rs's `"tools/ci-checks/..."` paths): a plain string literal that begins
/// `<root>/`, `<root>` a top-level directory of the repository scanned, names that directory (as S3 reads a table
/// of roots as paths), so S2 does not read that first segment. A plugin word later in the same path, a bare
/// `"tools"`, the word as an inner segment, a raw spelling, the same path in a comment and an identifier holding
/// the word are still S2 findings.
#[test]
fn core_scan_s2_reads_a_repo_path_literal_past_its_root_directory() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let root = scan_scratch("repo-path");
    let lib = "pub const A: &str = \"tools/ci-checks/src/abi_frozen.rs\";\n\
               pub const B: &str = \"tools/mcp/x.rs\";\n\
               pub const C: &str = \"tools\";\n\
               pub const D: &str = \"lib/tools/x.rs\";\n\
               pub const E: &str = r\"tools/x.rs\";\n\
               // tools/ci-checks/src/abi_frozen.rs\n\
               pub fn tools_dir() -> &'static str {\n    \"tools/x.rs\"\n}\n";
    scan_put(&root, "tools/conn/src/lib.rs", lib);
    let found = scan_core(&root, &vocab).expect("the tree scans");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [
            "tools/conn/src/lib.rs:2",
            "tools/conn/src/lib.rs:3",
            "tools/conn/src/lib.rs:4",
            "tools/conn/src/lib.rs:5",
            "tools/conn/src/lib.rs:6",
            "tools/conn/src/lib.rs:7",
        ],
        "{found:#?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Ruling 1B 07:06 Q2 (ii), in G15's form (third-party names core cannot rename; no allowlist): S2 does not
/// read the host of a URL literal (a plain string literal that is a `scheme://host...` URL, the host its
/// authority up to the first `/`, `?` or `#`), nor a plain string literal argument of a process command
/// (`Command::new("..")`, and `.arg("..")`/`.args([..])` along a chain rooted at one). Still read: a plugin
/// word in the URL's path or query, a host with no scheme, a URL inside prose, the same URL in a comment, an
/// identifier, a literal that is not a command argument, `.arg` on a receiver not rooted at `Command::new`
/// (a syntax scan does not know its type) and a command's other calls (`.env`).
#[test]
fn core_scan_s2_leaves_a_url_host_and_a_command_argument() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let rel = "tools/ci-checks/src/ratchets/egress.rs";
    let text = "pub const ENGINE: &str = \"https://github.com/GetBusbar/busbar\";\n\
                pub const FORK: &str = \"https://GitHub.com/x/sonic-rs\";\n\
                pub const PATH_WORD: &str = \"https://github.com/GetBusbar/busbar-plane-mcp\";\n\
                pub const QUERY: &str = \"https://example.com/?via=github\";\n\
                pub const BARE: &str = \"github.com/GetBusbar/busbar\";\n\
                pub const PROSE: &str = \"see https://github.com/GetBusbar/busbar\";\n\
                // https://github.com/GetBusbar/busbar\n\
                pub fn github_url() -> &'static str {\n    \"https://example.com\"\n}\n\
                pub fn run() -> std::io::Result<std::process::ExitStatus> {\n\
                \x20   std::process::Command::new(\"mcp-inspector\")\n\
                \x20       .arg(\"llvm-tools\")\n\
                \x20       .args([\"--tool\", \"x\"])\n\
                \x20       .status()\n\
                }\n\
                pub fn hint() -> &'static str {\n    \"install llvm-tools\"\n}\n\
                pub fn more(command: &mut std::process::Command) {\n    command.arg(\"llvm-tools\");\n}\n\
                pub fn envs() -> std::io::Result<std::process::Output> {\n\
                \x20   Command::new(\"x\").env(\"MCP_HOME\", \"y\").output()\n\
                }\n";
    let found = core_file_findings(rel, text, &vocab, &BTreeSet::new());
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [
            format!("{rel}:3"),
            format!("{rel}:4"),
            format!("{rel}:5"),
            format!("{rel}:6"),
            format!("{rel}:7"),
            format!("{rel}:8"),
            format!("{rel}:18"),
            format!("{rel}:21"),
            format!("{rel}:24"),
        ],
        "{found:#?}"
    );
}

/// Ruling 2A-sec 15:33 (G08, G13, G15): each exception is keyed on its scope, not on the word. The very
/// words the exceptions pass (`pools`, `S_STAGE_MODEL`, `W_MODEL`, a `tool` use path) stay S2 findings in
/// first-party core code outside the scope: a core crate, a live constant outside a `RETIRED_VALUES`
/// table, a `use` rooted in `crate`/`self`/`super`.
#[test]
fn core_scan_s2_exceptions_stay_red_for_first_party_core() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    // G08: the migrator's 1.5.5 word, written in a core crate, is a finding.
    let kernel = "crates/busbar-kernel/src/config/legacy.rs";
    let found = core_file_findings(
        kernel,
        "pub const BLOCK: &str = \"pools\";\n",
        &vocab,
        &BTreeSet::new(),
    );
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [format!("{kernel}:1")],
        "{found:#?}"
    );
    // G13: the retired names as LIVE constants outside the table are findings; the table row is not.
    let rel = "crates/busbar-plugin-sdk/src/kinds/hook.rs";
    let text = "pub const S_STAGE_MODEL: u32 = 0x115;\n\
                pub const W_MODEL: u32 = 0x100;\n\
                pub const RETIRED_VALUES: &[(&str, u32)] = &[(\"S_STAGE_MODEL\", 0x115)];\n";
    let found = core_file_findings(rel, text, &vocab, &BTreeSet::new());
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [format!("{rel}:1"), format!("{rel}:2")],
        "{found:#?}"
    );
    // G15: a `use` into core's own tree (crate/self/super) with the same word is a finding.
    let root = scan_scratch("external-use-first-party");
    scan_put(
        &root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\n",
    );
    scan_put(
        &root,
        "crates/conn/Cargo.toml",
        "[package]\nname = \"conn\"\n\n[dependencies]\nwindows-sys = \"0.61\"\n",
    );
    scan_put(
        &root,
        "crates/conn/src/lib.rs",
        "use windows_sys::Win32::System::Diagnostics::tool::THREADENTRY32;\n\
         use crate::tool::Seat;\n\
         use self::tool::Seat2;\n\
         use super::tool::Seat3;\n",
    );
    let found = scan_core(&root, &vocab).expect("the tree scans");
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        [
            "crates/conn/src/lib.rs:2",
            "crates/conn/src/lib.rs:3",
            "crates/conn/src/lib.rs:4",
        ],
        "{found:#?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Review 2A-sec 16:10 G15 K1: first-party is decided by workspace membership and by source, not by whether a
/// dependency has a `path`. A crate named by `git =` at the URL the root manifest `[patch]`es to this tree
/// (busbar-crypto's `busbar-crypto-backend`) and a workspace member named by `git =` are core's own crates:
/// a `use` into either with a core-vocabulary word stays an S2 finding. A git crate of another source is
/// third-party and is not read.
#[test]
fn core_scan_s2_reads_a_use_path_into_a_first_party_git_crate() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    let root = scan_scratch("external-use-git-first-party");
    scan_put(
        &root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\n\n\
         [patch.'https://github.com/GetBusbar/busbar']\n\
         busbar-crypto-backend = { path = \"backend\" }\n",
    );
    scan_put(
        &root,
        "crates/ports/Cargo.toml",
        "[package]\nname = \"busbar-ports\"\n",
    );
    scan_put(&root, "crates/ports/src/lib.rs", "pub fn seat() {}\n");
    scan_put(
        &root,
        "crates/facade/Cargo.toml",
        "[package]\nname = \"facade\"\n\n[dependencies]\n\
         busbar-crypto-backend = { git = \"https://github.com/GetBusbar/busbar\", rev = \"abc\" }\n\
         busbar-ports = { git = \"https://example.invalid/mirror\", rev = \"abc\" }\n\
         other-lib = { git = \"https://example.invalid/other\", rev = \"abc\" }\n",
    );
    scan_put(
        &root,
        "crates/facade/src/lib.rs",
        "use busbar_crypto_backend::tool::Seat;\n\
         use busbar_ports::tool::Seat2;\n\
         use other_lib::tool::Seat3;\n",
    );
    let found = scan_core(&root, &vocab).expect("the tree scans");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        at(&found, "(S2 concept-words)"),
        ["crates/facade/src/lib.rs:1", "crates/facade/src/lib.rs:2"],
        "{found:#?}"
    );
}

/// Review 2A-sec 16:10 G15 K2: the root manifest decides which `{ workspace = true }` dependency is core's
/// own. An unparseable or absent root manifest is an error of the check, never an empty workspace that
/// would turn busbar-contract into a third-party crate and mask every `use` into it.
#[test]
fn core_scan_unreadable_root_manifest_is_an_error() {
    let yaml =
        std::fs::read_to_string(super::repo_root().join("plugins.yaml")).expect("plugins.yaml");
    let vocab = Vocab::new(&yaml, "");
    for (name, root_manifest) in [
        (
            "root-manifest-unparseable",
            Some("[workspace\nmembers = [\n"),
        ),
        ("root-manifest-absent", None),
    ] {
        let root = scan_scratch(name);
        if let Some(text) = root_manifest {
            scan_put(&root, "Cargo.toml", text);
        }
        scan_put(
            &root,
            "crates/conn/Cargo.toml",
            "[package]\nname = \"conn\"\n\n[dependencies]\nbusbar-contract = { workspace = true }\n",
        );
        scan_put(
            &root,
            "crates/conn/src/lib.rs",
            "use busbar_contract::tool::Seat;\n",
        );
        let outcome = scan_core(&root, &vocab);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            outcome.as_ref().is_err_and(|e| e.contains("Cargo.toml")),
            "{name}: an unreadable root manifest is an error, not an empty workspace: {outcome:#?}"
        );
    }
}

/// A Cargo.lock row of busbar-ffi `version` from `source`.
fn ffi_row(version: &str, source: &str) -> String {
    format!("[[package]]\nname = \"busbar-ffi\"\nversion = \"{version}\"\nsource = \"{source}\"\n")
}

#[test]
fn core_scan_s9_takes_busbar_ffi_only_beside_the_sdk_at_its_tag_and_commit() {
    // The one-unsafe-crate ruling (SDK-CRATE-DESIGN §10): the sdk depends on busbar-ffi in the engine repository, so
    // a plugin's lock holds it from the very same tag and commit (one engine rev), never as a direct dependency.
    let sdk = sdk_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'));
    let ok = format!(
        "{PLANE_X}{sdk}\n{}",
        ffi_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'))
    );
    assert!(
        lock_findings(&ok, "busbar-plane-x").is_empty(),
        "{:#?}",
        lock_findings(&ok, "busbar-plane-x")
    );
    for (version, source) in [
        // Another commit (two engine revs), another tag, another version, a rev, GitHub.
        ("1.6.0-rc.2", sdk_source("1.6.0-rc.2", 'b')),
        ("1.6.0-rc.2", sdk_source("1.6.0-rc.1", 'a')),
        ("1.6.0-rc.1", sdk_source("1.6.0-rc.2", 'a')),
        (
            "1.6.0-rc.2",
            format!(
                "git+https://github.com/GetBusbar/busbar.git?rev={0}#{0}",
                "a".repeat(40)
            ),
        ),
        (
            "1.6.0-rc.2",
            format!(
                "git+https://github.com/GetBusbar/busbar?tag=sdk-v1.6.0-rc.2#{}",
                "a".repeat(40)
            ),
        ),
    ] {
        let lock = format!("{PLANE_X}{sdk}\n{}", ffi_row(version, &source));
        let found = lock_findings(&lock, "busbar-plane-x");
        assert!(
            found
                .iter()
                .any(|f| f.contains("busbar-ffi") && f.contains("S9 plugin-deps")),
            "{version} {source}: {found:#?}"
        );
    }
    // Without the sdk it has nothing to stand beside.
    let alone = format!(
        "{PLANE_X}{}",
        ffi_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'))
    );
    assert!(lock_findings(&alone, "busbar-plane-x")
        .iter()
        .any(|f| f.contains("busbar-ffi")));
    // Never a direct dependency of the plugin's own crates.
    let direct = format!(
        "{}{sdk}\n{}",
        PLANE_X.replace(
            " \"busbar-plugin-sdk\",\n",
            " \"busbar-plugin-sdk\",\n \"busbar-ffi\",\n"
        ),
        ffi_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'))
    );
    assert!(lock_findings(&direct, "busbar-plane-x")
        .iter()
        .any(|f| f.contains("depends on busbar-ffi")));
}

#[test]
fn core_scan_s9_github_is_refused_whatever_its_case() {
    let a = "a".repeat(40);
    for source in [
        format!("git+https://GitHub.com/GetBusbar/busbar?tag=sdk-v1.6.0-rc.2#{a}"),
        format!("git+https://github.com/getbusbar/busbar.git?tag=sdk-v1.6.0-rc.2#{a}"),
    ] {
        let lock = format!("{PLANE_X}{}", sdk_row("1.6.0-rc.2", &source));
        let found = lock_findings(&lock, "busbar-plane-x");
        assert!(
            found.iter().any(|f| f.contains("is never a source")),
            "{source}: {found:#?}"
        );
    }
    let other = format!(
        "{PLANE_X}{}\n[[package]]\nname = \"helper\"\nversion = \"1.0.0\"\nsource = \"git+https://GITHUB.COM/GETBUSBAR/helper?rev={a}#{a}\"\n",
        sdk_row("1.6.0-rc.2", &sdk_source("1.6.0-rc.2", 'a'))
    );
    assert!(lock_findings(&other, "busbar-plane-x")
        .iter()
        .any(|f| f.contains("is never a source")));
}

#[test]
fn core_scan_s9_takes_the_sdk_and_ffi_from_no_registry_or_other_repository() {
    let a = "a".repeat(40);
    let canonical = sdk_source("1.6.0-rc.2", 'a');
    let sdk = sdk_row("1.6.0-rc.2", &canonical);
    for source in [
        "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
        "sparse+https://index.crates.io/".to_owned(),
        format!("git+https://git.example.invalid/other/engine.git?tag=sdk-v1.6.0-rc.2#{a}"),
        format!("git+https://github.com/GetBusbar/helper.git?tag=sdk-v1.6.0-rc.2#{a}"),
    ] {
        for (name, lock) in [
            (
                "busbar-plugin-sdk",
                format!("{PLANE_X}{}", sdk_row("1.6.0-rc.2", &source)),
            ),
            (
                "busbar-ffi",
                format!("{PLANE_X}{sdk}\n{}", ffi_row("1.6.0-rc.2", &source)),
            ),
        ] {
            let found = lock_findings(&lock, "busbar-plane-x");
            assert!(
                found.iter().any(
                    |f| f.contains(&format!("{name} 1.6.0-rc.2 comes from {source}"))
                        && f.contains("S9 plugin-deps")
                ),
                "{name} {source}: {found:#?}"
            );
        }
    }
    // Packages that are not the engine's keep their sources; the canonical pair passes.
    let ok = format!(
        "{PLANE_X}{sdk}\n{}\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"helper\"\nversion = \"1.0.0\"\nsource = \"git+https://git.example.invalid/other/helper.git?rev={a}#{a}\"\n",
        ffi_row("1.6.0-rc.2", &canonical)
    );
    let found = lock_findings(&ok, "busbar-plane-x");
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn core_scan_s9_a_vendored_engine_crate_is_not_the_repos_own() {
    // A path or vendored package has no source in the lock, as the repo's own crates have none.
    let local = |name: &str| format!("[[package]]\nname = \"{name}\"\nversion = \"1.6.0-rc.2\"\n");
    let canonical = sdk_source("1.6.0-rc.2", 'a');
    let sdk = format!(
        "{}dependencies = [\n \"busbar-ffi\",\n]\n",
        sdk_row("1.6.0-rc.2", &canonical)
    );
    let ffi = ffi_row("1.6.0-rc.2", &canonical);
    for (name, rest) in [
        ("busbar-plugin-sdk", String::new()),
        ("busbar-ffi", sdk.clone()),
        ("busbar-kernel", format!("{sdk}\n{ffi}")),
    ] {
        let lock = format!("{PLANE_X}{rest}\n{}", local(name));
        let found = lock_findings(&lock, "busbar-plane-x");
        assert!(
            found
                .iter()
                .any(|f| f.contains(&format!("{name} has no source"))
                    && f.contains("S9 plugin-deps")),
            "{name}: {found:#?}"
        );
    }
    // The plugin and its own helper have no source either, and pass beside the canonical pair.
    let ok = format!(
        "{}{sdk}\n{ffi}\n{}",
        PLANE_X.replace(
            " \"busbar-plugin-sdk\",\n",
            " \"busbar-helper\",\n \"busbar-plugin-sdk\",\n"
        ),
        local("busbar-helper")
    );
    let found = lock_findings(&ok, "busbar-plane-x");
    assert!(found.is_empty(), "{found:#?}");
}
