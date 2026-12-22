// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The canonical text IS the header (SDK-CRATE-DESIGN §4): each `include/busbar/<section>.h` of the sdk is
//! exactly the rendering of the sdk's own source, every fingerprint the engine stamps and admits is the FNV of
//! its section file, and a Rust-only rename moves no section (so no fingerprint).

use std::path::{Path, PathBuf};

use busbar_abi_canon::{
    contract, diff::diff, fp, joined, kind_layouts, sdk_dir, section_file, sources_in, Section,
};
use busbar_plugin_sdk as abi;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rendered() -> Vec<Section> {
    contract(&sources_in(&repo()).expect("the sdk source reads")).expect("the contract renders")
}

fn header(name: &str) -> String {
    std::fs::read_to_string(sdk_dir(&repo()).join(section_file(name))).unwrap_or_default()
}

/// Keeps the rendering as CI evidence (`ci-reports/` is the test job's artifact): every section file, the
/// joined canonical text (the A1 diff input) and the fingerprint table.
fn keep(sections: &[Section]) {
    let Ok(root) = std::env::var("CI_PROJECT_DIR") else {
        return;
    };
    let dir = Path::new(&root).join("ci-reports/abi-canon");
    std::fs::create_dir_all(&dir).expect("ci-reports is writable");
    for s in sections {
        std::fs::write(dir.join(format!("{}.h", s.name)), &s.text).expect("a section file writes");
    }
    std::fs::write(dir.join("canonical.txt"), joined(sections)).expect("canonical.txt writes");
    let table: String = sections
        .iter()
        .map(|s| format!("{} 0x{:016x}\n", s.name, fp(&s.text)))
        .collect();
    std::fs::write(dir.join("fingerprints.txt"), table).expect("fingerprints.txt writes");
}

#[test]
fn the_header_is_the_canonical_text() {
    let sections = rendered();
    keep(&sections);
    let mut wrong = String::new();
    for s in &sections {
        let have = header(&s.name);
        if have != s.text {
            wrong.push_str(&format!(
                "== {} ({}) ==\n{}",
                s.name,
                section_file(&s.name),
                diff(&have, &s.text)
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "the header's sections are not the rendering of the source (`abi-canon write` renders them):\n{wrong}"
    );
    let on_disk =
        busbar_abi_canon::classify::sections_in_dir(&sdk_dir(&repo()).join("include/busbar"))
            .expect("the header sections read");
    let stale = busbar_abi_canon::stale(&sections, &on_disk);
    assert!(
        stale.is_empty(),
        "header sections the source no longer has: {stale:?}"
    );
}

/// A temporary checkout holding the sdk's contract sources (and nothing else).
fn fix1_checkout(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("abi-canon-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, text) in sources_in(&repo()).expect("the sdk source reads") {
        if busbar_abi_canon::holds_blocks(&text) {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("mkdir");
            std::fs::write(file, text).expect("a source file writes");
        }
    }
    root
}

#[test]
fn fix1_check_reports_and_write_removes_a_stale_section_header() {
    let root = fix1_checkout("stale");
    let run = |cmd: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_abi-canon"))
            .arg(cmd)
            .arg("--repo")
            .arg(&root)
            .output()
            .expect("abi-canon runs")
            .status
            .code()
    };
    let ghost = sdk_dir(&root).join(section_file("relay"));
    assert_eq!(run("write"), Some(0));
    assert_eq!(run("check"), Some(0), "the control: what write wrote");
    std::fs::write(&ghost, "#define BBC_RELAY_KIND ((uint32_t)9u)\n").expect("writes");
    let (stale, rewritten) = (run("check"), run("write"));
    let kept = ghost.exists();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        stale,
        Some(1),
        "a header no section renders is a difference"
    );
    assert_eq!((rewritten, kept), (Some(0), false), "write removes it");
}

#[test]
fn fix1_a_revision_reads_a_path_git_quotes() {
    let root = fix1_checkout("quoted");
    std::fs::write(
        root.join("crates/busbar-plugin-sdk/src/\u{e9}.rs"),
        "mechanism! {\n    pub const Q: u32 = 1;\n}\n",
    )
    .expect("the extra block writes");
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "t",
        ],
    ] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?}");
    }
    let tree = busbar_abi_canon::from_dir(&root).expect("the tree renders");
    let revision = busbar_abi_canon::from_rev(&root, "HEAD").expect("the revision renders");
    let _ = std::fs::remove_dir_all(&root);
    assert!(section(&tree, "generic").contains("#define BBC_GENERIC_Q "));
    assert_eq!(revision, tree);
}

#[test]
fn a_stale_section_is_named_and_an_equal_set_is_not() {
    let all = rendered();
    let fewer: Vec<Section> = all.iter().filter(|s| s.name != "store").cloned().collect();
    assert_eq!(busbar_abi_canon::stale(&fewer, &all), ["store"]);
    assert!(busbar_abi_canon::stale(&all, &all).is_empty());
}

#[test]
fn every_fingerprint_is_the_fnv_of_its_header_section() {
    let mut want = vec![("generic".to_string(), abi::fp::GENERIC_FP)];
    for (name, value, added) in [
        ("store", abi::store::FP, abi::store::ADDITIONS_FP),
        ("secret", abi::secret::FP, abi::secret::ADDITIONS_FP),
        ("auth", abi::auth::FP, abi::auth::ADDITIONS_FP),
        ("hook", abi::hook::FP, abi::hook::ADDITIONS_FP),
        ("export", abi::export::FP, abi::export::ADDITIONS_FP),
        ("plane", abi::plane::FP, abi::plane::ADDITIONS_FP),
        (
            "transport",
            abi::transport::FP,
            abi::transport::ADDITIONS_FP,
        ),
    ] {
        want.push((name.to_string(), value));
        want.push((format!("{name}.added"), added));
    }
    let wrong: Vec<String> = want
        .iter()
        .filter(|(name, value)| fp(&header(name)) != *value)
        .map(|(name, value)| {
            format!(
                "{name}: stamped 0x{value:016x}, header 0x{:016x}",
                fp(&header(name))
            )
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "a fingerprint is not recomputable from its header section:\n{}",
        wrong.join("\n")
    );
}

/// A rename that only Rust sees (the trait, an argument, the host parameter, a module path in a constant's
/// expression) leaves every section as it was; a wire change (a tag's number) moves its kind's section only.
#[test]
fn a_rust_only_rename_moves_no_fp() {
    let sources = sources_in(&repo()).expect("the sdk source reads");
    let base = contract(&sources).expect("the contract renders");
    let edit = |file: &str, from: &str, to: &str| -> Vec<(String, String)> {
        let mut hit = false;
        let out = sources
            .iter()
            .map(|(p, t)| {
                if p.ends_with(file) && t.contains(from) {
                    hit = true;
                    (p.clone(), t.replace(from, to))
                } else {
                    (p.clone(), t.clone())
                }
            })
            .collect();
        assert!(hit, "{file} contains {from}");
        out
    };
    for (file, from, to) in [
        (
            "kinds/secret.rs",
            "pub trait Secret:",
            "pub trait SecretSource:",
        ),
        (
            "kinds/secret.rs",
            "reference: ChainBytes",
            "settings_ref: ChainBytes",
        ),
        ("kinds/secret.rs", "h: &'static Host", "host: &'static Host"),
        (
            "kinds/secret.rs",
            "async fn resolve(&self",
            "async fn resolve(\n        &self",
        ),
        (
            "kinds/hook.rs",
            "crate::vocab::conversation1::FP",
            "crate::shared::vocab::conversation1::FP",
        ),
    ] {
        let renamed = contract(&edit(file, from, to)).expect("the renamed contract renders");
        assert_eq!(
            renamed, base,
            "{from} -> {to} in {file} moved the canonical text"
        );
    }
    let moved = contract(&edit(
        "kinds/secret.rs",
        "VALUE = 0x0100;",
        "VALUE = 0x0103;",
    ))
    .expect("renders");
    for (old, new) in base.iter().zip(&moved) {
        assert_eq!(old.name, new.name);
        if old.name == "secret" {
            assert_ne!(fp(&old.text), fp(&new.text), "a tag number is wire");
        } else {
            assert_eq!(old.text, new.text, "a secret tag moved {}", old.name);
        }
    }
}

/// Every part of the model is present: the generic section with the five vocabularies in it (one alphabet),
/// no kind folding a vocabulary's value, and the seven kinds each with
/// their calls (a slot per method, in order) and an ADDED section.
#[test]
fn the_rendering_has_every_section() {
    let names: Vec<String> = rendered().into_iter().map(|s| s.name).collect();
    assert_eq!(names[0], "generic");
    let generic = rendered().into_iter().next().expect("generic").text;
    for (name, _) in abi::vocab::PINNED {
        let prefix = format!("BBC_GENERIC_VOCAB_{}_", name.to_uppercase());
        assert!(generic.contains(&prefix), "{prefix}");
        assert!(
            !names.iter().any(|n| n.contains("vocab")),
            "a vocabulary is no section of its own"
        );
    }
    let plane = rendered()
        .into_iter()
        .find(|s| s.name == "plane")
        .expect("plane");
    assert!(
        plane
            .text
            .contains("#define BBC_PLANE_USES_ROUTE \"vocab.route1\""),
        "{}",
        plane.text
    );
    for kind in busbar_abi_canon::KINDS {
        assert!(names.contains(&kind.to_string()), "{kind}");
        assert!(names.contains(&format!("{kind}.added")), "{kind}.added");
    }
    let secret = rendered()
        .into_iter()
        .find(|s| s.name == "secret")
        .expect("secret");
    assert!(
        secret
            .text
            .contains("#define BBC_SECRET_CALL_00_RESOLVE \"chain;head=;texts=0;blobs=bytes\""),
        "{}",
        secret.text
    );
}

/// `sources` with `from` replaced by `to` in the one file ending in `file` (which must contain it).
fn edited(sources: &[(String, String)], file: &str, from: &str, to: &str) -> Vec<(String, String)> {
    let mut hit = false;
    let out = sources
        .iter()
        .map(|(p, t)| {
            if p.ends_with(file) && t.contains(from) {
                hit = true;
                (p.clone(), t.replacen(from, to, 1))
            } else {
                (p.clone(), t.clone())
            }
        })
        .collect();
    assert!(hit, "{file} contains {from}");
    out
}

fn section<'s>(sections: &'s [Section], name: &str) -> &'s str {
    &sections
        .iter()
        .find(|s| s.name == name)
        .expect("a section")
        .text
}

/// Row 24 (A), d2A R1: an ADDED item (its `absent` reading included) is in the kind's `.added` section
/// (ADDITIONS_FP) and never in the kind's own (FP).
#[test]
fn an_added_item_moves_the_added_section_not_the_kind() {
    let sources = sources_in(&repo()).expect("the sdk source reads");
    let base = contract(&sources).expect("renders");
    let flipped = contract(&edited(
        &sources,
        "kinds/plane.rs",
        "UP_ORIGIN_PATH = 0x0205, since = 2, absent = not_stated;",
        "UP_ORIGIN_PATH = 0x0205, since = 2, absent = strict;",
    ))
    .expect("renders");
    assert_eq!(section(&base, "plane"), section(&flipped, "plane"));
    assert_ne!(
        section(&base, "plane.added"),
        section(&flipped, "plane.added")
    );
    assert!(section(&base, "plane.added")
        .contains("BBC_PLANE_TAG_UP_ORIGIN_PATH_SINCE \"2;not_stated\""));
}

/// IF §7.5: neither a default body nor a doc comment is wire, so neither reaches the text.
#[test]
fn a_default_body_or_a_comment_moves_nothing() {
    let sources = sources_in(&repo()).expect("the sdk source reads");
    let base = contract(&sources).expect("renders");
    let commented = contract(&edited(
        &sources,
        "kinds/hook.rs",
        "CANDIDATE = 0x0100;",
        "/// A reworded doc line.\n            CANDIDATE = 0x0100;",
    ))
    .expect("renders");
    assert_eq!(base, commented);
    let body = contract(&edited(
        &sources,
        "kinds/hook.rs",
        "Err(crate::fail::Fail::unsupported())",
        "Err(crate::fail::Fail::unsupported().into())",
    ))
    .expect("renders");
    assert_eq!(base, body);
}

/// Z3, Z3b: a record's layout is text (a field type changed moves its kind's section), and a field type the
/// contract does not define (an alias from outside the block) is refused, never guessed.
#[test]
fn a_layout_change_moves_the_kind_and_an_unknown_type_is_refused() {
    let sources = sources_in(&repo()).expect("the sdk source reads");
    let base = contract(&sources).expect("renders");
    let wider = contract(&edited(
        &sources,
        "kinds/secret.rs",
        "pub struct SugarRec { pub role: u32, pub flags: u32 }",
        "pub struct SugarRec { pub role: u64, pub flags: u32 }",
    ))
    .expect("renders");
    assert_ne!(section(&base, "secret"), section(&wider, "secret"));
    assert!(section(&wider, "secret").contains("size=16;align=8;role:u64@0;flags:u32@8"));
    let outside = contract(&edited(
        &sources,
        "kinds/secret.rs",
        "pub struct SugarRec { pub role: u32, pub flags: u32 }",
        "pub struct SugarRec { pub role: super::Outside, pub flags: u32 }",
    ));
    assert!(outside.is_err(), "an outside type is refused");
}

/// Z3, Z3b: every Rust record and view layout (`kind!`'s `POD_LAYOUT`, `VIEW_LAYOUT`) is the layout the kind's
/// section states, so no layout can change behind equal text (an alias from outside the block included).
#[test]
fn rust_layouts_match_the_text() {
    type Layouts = (u64, &'static [u64], &'static [&'static [u64]]);
    let sources = sources_in(&repo()).expect("the sdk source reads");
    let rust: [Layouts; 7] = [
        (1, abi::store::POD_LAYOUT, abi::store::VIEW_LAYOUT),
        (2, abi::secret::POD_LAYOUT, abi::secret::VIEW_LAYOUT),
        (3, abi::auth::POD_LAYOUT, abi::auth::VIEW_LAYOUT),
        (4, abi::hook::POD_LAYOUT, abi::hook::VIEW_LAYOUT),
        (5, abi::export::POD_LAYOUT, abi::export::VIEW_LAYOUT),
        (6, abi::plane::POD_LAYOUT, abi::plane::VIEW_LAYOUT),
        (7, abi::transport::POD_LAYOUT, abi::transport::VIEW_LAYOUT),
    ];
    for (number, pods, views) in rust {
        let (text_pods, text_views) = kind_layouts(&sources, number).expect("the layouts render");
        assert_eq!(text_pods, pods, "kind {number}: the records' layouts");
        let views: Vec<Vec<u64>> = views.iter().map(|v| v.to_vec()).collect();
        assert_eq!(text_views, views, "kind {number}: the views' field layouts");
    }
}

/// The sdk manifest's `[package.metadata.busbar]` (read by the sdk-v tag job) states exactly the fingerprints
/// the sdk computes from its sections: `generic_fp` and one `<kind>_fp` per kind.
#[test]
fn the_manifest_states_every_fingerprint() {
    let manifest =
        std::fs::read_to_string(sdk_dir(&repo()).join("Cargo.toml")).expect("the sdk manifest");
    let mut table = false;
    let mut stated = std::collections::BTreeMap::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            table = line == "[package.metadata.busbar]";
            continue;
        }
        if let (true, Some((key, value))) = (table, line.split_once(" = ")) {
            stated.insert(key.to_string(), value.trim_matches('"').to_string());
        }
    }
    let mut want = std::collections::BTreeMap::new();
    want.insert("generic_fp".to_string(), abi::fp::GENERIC_FP);
    for (number, kind) in busbar_abi_canon::KINDS.iter().enumerate() {
        want.insert(format!("{kind}_fp"), abi::fp::KIND_FP[number + 1]);
    }
    let want: std::collections::BTreeMap<String, String> = want
        .into_iter()
        .map(|(k, v)| (k, format!("0x{v:016x}")))
        .collect();
    assert_eq!(
        stated, want,
        "[package.metadata.busbar] of the sdk manifest"
    );
}
