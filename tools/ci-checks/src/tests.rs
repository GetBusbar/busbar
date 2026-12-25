// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::Path;

use super::{
    aws_lc_outside_reached, backend_only_reached, bundle_deny_args, crypto_graph, no_getrandom,
    reached, recorded_exceptions, repo_root, scan_source, seam_ring_in_workspace,
    seam_ring_reached, seam_rng, seam_rng_in_workspace, seam_rng_reached, SEAM_ONLY,
};

/// The seam-only crates in a `cargo tree --prefix depth` listing, through crypto_graph's own `reached`
/// call with no recorded exception.
fn seam_only_reached(tree: &str) -> Vec<String> {
    reached(
        tree,
        &SEAM_ONLY,
        "outside busbar-crypto*",
        &std::collections::BTreeMap::new(),
    )
    .0
}

#[test]
fn shipped_graph_cannot_hide_crypto_outside_the_root_workspace() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-graph");
    let findings = crypto_graph(&root, true).expect("local resolver fixture");
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains("ring v0.1.0")),
        "shipped crypto must be detected even when the root graph is clean: {findings:?}"
    );
}

/// R5 (the engine is green solo): without `--bundle` the check judges the root workspace alone and never resolves
/// dist/default, whose lock only the release candidate assembles.
#[test]
fn the_engine_reading_leaves_the_shipped_workspace_to_the_bundle() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-graph");
    let findings = crypto_graph(&root, false).expect("local resolver fixture");
    assert!(
        !findings
            .iter()
            .any(|finding| finding.starts_with("dist/default") || finding.contains("ring v0.1.0")),
        "the engine reading reads no shipped graph: {findings:?}"
    );
}

/// The real tree: core's feature-resolved graph builds ring, sha2, ed25519-dalek and curve25519-dalek
/// only beneath the seam, and curve25519-dalek only beneath the backend, in the root workspace and in the
/// committed shipped workspace (dist/default) alike (`crypto-graph --bundle` reads the same two graphs).
#[test]
fn the_root_graph_builds_seam_only_crypto_beneath_busbar_crypto_alone() {
    let findings =
        crypto_graph(&repo_root(), true).expect("cargo tree resolves the root workspace");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// The real tree (#288): the facade and the backend, every feature on, link no third-party random
/// source, so neither the shipped build nor a FIPS build (which keeps the facade) draws a nonce,
/// secret or handshake random outside the backend's DRBG.
#[test]
fn the_facade_and_backend_build_no_third_party_rng() {
    let findings = seam_rng(&repo_root()).expect("cargo tree resolves busbar-crypto");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// A random source beneath the seam is named with each path that reaches it: a `(*)` repeat elides
/// only its children, so its own edge is named (23bd28398a), and an identical finding only once.
#[test]
fn a_third_party_rng_beneath_the_seam_is_named_with_its_path() {
    const SEAM: &str = "0busbar-crypto v1.6.0 (/r/crates/busbar-crypto)\n\
                        1busbar-crypto-backend v1.6.0 (/r/crates/busbar-crypto-backend)\n\
                        2aws-lc-rs v1.16.0\n\
                        1dimpl v0.7.4\n2rand v0.9.5\n3rand_chacha v0.9.0\n4rand_core v0.9.5\n\
                        3rand_core v0.9.5 (*)\n1zeroize v1.8.2\n";
    assert_eq!(
        seam_rng_reached(SEAM),
        [
            "rand v0.9.5 is built beneath busbar-crypto*, a random source outside the backend's \
             DRBG: busbar-crypto -> dimpl -> rand",
            "rand_chacha v0.9.0 is built beneath busbar-crypto*, a random source outside the \
             backend's DRBG: busbar-crypto -> dimpl -> rand -> rand_chacha",
            "rand_core v0.9.5 is built beneath busbar-crypto*, a random source outside the \
             backend's DRBG: busbar-crypto -> dimpl -> rand -> rand_chacha -> rand_core",
            "rand_core v0.9.5 is built beneath busbar-crypto*, a random source outside the \
             backend's DRBG: busbar-crypto -> dimpl -> rand -> rand_core",
        ]
    );
    let clean = SEAM
        .lines()
        .filter(|l| !l.contains("dimpl") && !l.contains("rand"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(seam_rng_reached(&clean).is_empty());
}

/// The real tree: no first-party production code outside the seam names getrandom.
#[test]
fn no_first_party_code_names_getrandom_outside_the_seam() {
    let findings = no_getrandom(&repo_root()).expect("the crates tree scans");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn production_getrandom_sites_are_found_and_test_code_is_not() {
    let source = r#"
use getrandom::fill;
// getrandom::fill in a comment
const DOC: &str = "getrandom::fill";
fn production(buf: &mut [u8]) { getrandom::fill(buf).ok(); }
fn in_macro() { println!("{:?}", getrandom::u64()); }
#[cfg(test)]
mod tests { fn helper() { getrandom::fill(&mut [0; 4]).ok(); } }
#[test]
fn a_test() { getrandom::fill(&mut [0; 4]).ok(); }
#[cfg(all(test, unix))]
fn unix_test_helper() { getrandom::fill(&mut [0; 4]).ok(); }
#[cfg(any(test, feature = "test-support"))]
fn feature_helper() { getrandom::fill(&mut [0; 4]).ok(); }
fn other_crate() { my::getrandom::fill(); getrandom(); }
extern crate getrandom;
"#;
    let scan = scan_source(Path::new("/r/crates/x/src/lib.rs"), source);
    let lines: Vec<usize> = scan.hits.iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [2, 5, 6, 14, 16]);
}

#[test]
fn a_whole_file_under_cfg_test_is_test_code() {
    let scan = scan_source(
        Path::new("/r/crates/x/src/lib.rs"),
        "#![cfg(test)]\nfn helper() { getrandom::fill(&mut [0; 4]).ok(); }\n",
    );
    assert!(scan.hits.is_empty());
}

#[test]
fn a_file_syn_cannot_parse_is_scanned_by_line() {
    let scan = scan_source(
        Path::new("/r/crates/x/src/lib.rs"),
        "fn broken( {\n// getrandom::fill\n    getrandom::fill(buf);\n",
    );
    let lines: Vec<usize> = scan.hits.iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [3]);
}

#[test]
fn module_files_declared_under_cfg_test_are_test_code() {
    let scan = scan_source(
        Path::new("/r/crates/x/src/engine.rs"),
        "#[cfg(test)]\nmod tests;\nmod live;\n#[cfg(test)]\n#[path = \"engine_more.rs\"]\nmod more;\n\
         #[cfg(test)]\nmod inline { mod deep; }\n",
    );
    let covered = |file: &str| {
        scan.test_modules
            .iter()
            .any(|module| module.covers(Path::new(file)))
    };
    assert!(covered("/r/crates/x/src/engine/tests.rs"));
    assert!(covered("/r/crates/x/src/engine/tests/mod.rs"));
    assert!(covered("/r/crates/x/src/engine/tests/cases.rs"));
    assert!(covered("/r/crates/x/src/engine_more.rs"));
    assert!(covered("/r/crates/x/src/engine/inline/deep.rs"));
    assert!(!covered("/r/crates/x/src/engine/live.rs"));
    assert!(!covered("/r/crates/x/src/engine.rs"));
}

#[test]
fn fix1_a_renamed_getrandom_dependency_is_found() {
    let root = raw_alloc_scratch("getrandom-rename");
    raw_alloc_put(
        &root,
        "Cargo.toml",
        "[workspace.dependencies]\nentropy = { package = \"getrandom\", version = \"0.4\" }\n",
    );
    raw_alloc_put(
        &root,
        "crates/x/src/lib.rs",
        "pub fn f(b: &mut [u8]) { let _ = rng::fill(b); }\n",
    );
    for (manifest, count) in [
        (
            "[dependencies]\nrng = { package = \"getrandom\", version = \"0.4\" }\n",
            1,
        ),
        (
            "[target.'cfg(unix)'.dependencies]\ngetrandom = \"0.4\"\n",
            1,
        ),
        ("[build-dependencies]\nentropy = { workspace = true }\n", 1),
        (
            "[dev-dependencies]\nrng = { package = \"getrandom\", version = \"0.4\" }\n",
            0,
        ),
        ("[dependencies]\nrng = \"0.4\"\n", 0),
    ] {
        raw_alloc_put(&root, "crates/x/Cargo.toml", manifest);
        let found = no_getrandom(&root).expect("the scratch tree scans");
        assert_eq!(found.len(), count, "{manifest}: {found:?}");
        assert!(
            found.iter().all(|f| f.starts_with("crates/x/Cargo.toml: ")),
            "{found:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fix1_getrandom_after_a_lone_or_leading_colon_in_a_macro_is_found() {
    let source = "fn f(b: &mut [u8]) {\n\
                  let _ = vec![S { nonce: getrandom::u64() }];\n\
                  m!(::getrandom::fill(&mut b));\n\
                  m!(x => ::getrandom::fill(&mut b));\n\
                  m!(foo::getrandom::x());\n\
                  m!(<T>::getrandom::x());\n\
                  }\n";
    let scan = scan_source(Path::new("/r/crates/x/src/lib.rs"), source);
    let lines: Vec<usize> = scan.hits.iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [2, 3, 4]);
}

#[test]
fn fix1_a_test_module_named_like_a_crate_root_covers_only_itself() {
    for name in ["build", "main", "lib"] {
        let scan = scan_source(
            Path::new("crates/a/src/lib.rs"),
            &format!("#[cfg(test)] mod {name};"),
        );
        assert_eq!(scan.test_modules.len(), 1, "{name}");
        let covers = |file: String| scan.test_modules[0].covers(Path::new(&file));
        assert!(covers(format!("crates/a/src/{name}.rs")), "{name}");
        assert!(covers(format!("crates/a/src/{name}/x.rs")), "{name}");
        assert!(!covers("crates/a/src/prod.rs".to_owned()), "{name}");
    }
}

const TREE: &str = "0app v1.0.0 (/r/app)\n1reqwest v0.12.28\n2rustls v0.23.46\n3ring v0.17.14\n\
                    3aws-lc-rs v1.16.0\n1tokio v1.53.3\n2ring v0.17.14 (*)\n\n0other v1.0.0 (/r/other)\n\
                    1sha2-like v0.1.0\n";

#[test]
fn seam_only_crypto_built_outside_the_seam_is_named_with_its_path() {
    assert_eq!(
        seam_only_reached(TREE),
        [
            "ring v0.17.14 is built outside busbar-crypto*: app -> reqwest -> rustls -> ring",
            "ring v0.17.14 is built outside busbar-crypto*: app -> tokio -> ring"
        ]
    );
}

#[test]
fn a_graph_without_seam_only_crypto_is_clean() {
    let clean = TREE
        .replace("3ring v0.17.14\n", "")
        .replace("2ring v0.17.14 (*)\n", "");
    assert!(seam_only_reached(&clean).is_empty());
}

/// The facade's graph with the backend pruned: curve25519-dalek reached from the facade itself is
/// named with its path (a FIPS build, which swaps only the backend, would link it); reached only
/// through the pruned backend, it is not listed at all.
#[test]
fn a_backend_only_crate_reached_from_the_facade_is_named_with_its_path() {
    const FACADE: &str = "0busbar-crypto v1.6.0 (/r/crates/busbar-crypto)\n\
                          1busbar-crypto-backend v1.6.0 (/r/crates/busbar-crypto-backend)\n\
                          1helper v0.1.0\n2curve25519-dalek v4.1.3\n1zeroize v1.8.2\n";
    assert_eq!(
        backend_only_reached(FACADE),
        ["curve25519-dalek v4.1.3 is built by busbar-crypto outside busbar-crypto-backend, so a \
          swapped-in (FIPS) backend would link it: busbar-crypto -> helper -> curve25519-dalek"]
    );
    let clean = FACADE.replace("2curve25519-dalek v4.1.3\n", "");
    assert!(backend_only_reached(&clean).is_empty());
}

/// A store's SCRAM (#289): `postgres-protocol` builds `sha2`, `hmac` and `md-5` itself, so a graph
/// that reaches `hmac` or `md-5` outside the seam is a seam bypass exactly as `sha2` is. The
/// backend is pruned from the listing, so its own `md-5` (the Q9a legacy exception) never shows.
#[test]
fn rustcrypto_macs_and_md5_built_outside_the_seam_are_named_with_their_paths() {
    const SHIPPED: &str = "0busbar-default v1.6.0 (/r/dist/default)\n\
                           1busbar-store-example v0.1.0\n\
                           2postgres-protocol v0.6.12\n\
                           3hmac v0.12.1\n3md-5 v0.10.6\n3sha2 v0.10.9\n";
    assert_eq!(
        seam_only_reached(SHIPPED),
        [
            "hmac v0.12.1 is built outside busbar-crypto*: busbar-default -> busbar-store-example -> postgres-protocol -> hmac",
            "md-5 v0.10.6 is built outside busbar-crypto*: busbar-default -> busbar-store-example -> postgres-protocol -> md-5",
            "sha2 v0.10.9 is built outside busbar-crypto*: busbar-default -> busbar-store-example -> postgres-protocol -> sha2",
        ]
    );
}

const RECORDED_DENY: &str = r#"
[bans]
deny = [
    # { crate = "commented", wrappers = ["x"], reason = "tracked: a#1" },
    { crate = "hmac", wrappers = ["postgres-protocol"], reason = "SCRAM, tracked: busbar-store-example#11" },
    { crate = "aes", wrappers = ["busbar-transport-example", "other"], reason = "tracked: busbar-transport-example#13" },
    { crate = "sha2", wrappers = ["postgres-protocol"], reason = "a ban exception with no issue" },
    { crate = "ring@0.16", reason = "no wrappers" }, { crate = "boring" },
]
"#;

#[test]
fn recorded_exceptions_are_the_deny_rows_that_name_wrappers_and_an_issue() {
    let recorded = recorded_exceptions(RECORDED_DENY);
    assert_eq!(
        recorded.keys().map(String::as_str).collect::<Vec<_>>(),
        ["aes", "hmac"]
    );
    assert_eq!(recorded["hmac"].issue, "busbar-store-example#11");
    assert_eq!(recorded["hmac"].parents, ["postgres-protocol"]);
    assert_eq!(
        recorded["aes"].parents,
        ["busbar-transport-example", "other"]
    );
}

/// A recorded crate under its recorded parent passes and is listed with its issue; an unrecorded
/// crate, a recorded crate under another parent, and a crate whose row has no issue all fail.
#[test]
fn an_unrecorded_crate_fails_and_a_recorded_one_passes_and_is_listed() {
    const SHIPPED: &str = "0busbar-default v1.6.0 (/r/dist/default)\n\
                           1busbar-store-example v0.1.0\n\
                           2postgres-protocol v0.6.12\n\
                           3hmac v0.12.1\n3sha2 v0.10.9\n\
                           1busbar-transport-example v0.1.0\n2aes v0.8.4\n\
                           1other-plugin v0.1.0\n2hmac v0.12.1 (*)\n2ring v0.17.14\n";
    let recorded = recorded_exceptions(RECORDED_DENY);
    let (failures, tracked) = reached(SHIPPED, &SEAM_ONLY, "outside busbar-crypto*", &recorded);
    assert_eq!(
        failures,
        [
            "sha2 v0.10.9 is built outside busbar-crypto*: busbar-default -> busbar-store-example -> postgres-protocol -> sha2",
            "hmac v0.12.1 is built outside busbar-crypto*: busbar-default -> other-plugin -> hmac",
            "ring v0.17.14 is built outside busbar-crypto*: busbar-default -> other-plugin -> ring",
        ]
    );
    assert_eq!(
        tracked,
        [
            "hmac v0.12.1 is built outside busbar-crypto*: busbar-default -> busbar-store-example -> postgres-protocol -> hmac (tracked: busbar-store-example#11)",
            "aes v0.8.4 is built outside busbar-crypto*: busbar-default -> busbar-transport-example -> aes (tracked: busbar-transport-example#13)",
        ]
    );
}

/// One source: the real deny.toml records no tracked crypto-seam exceptions anymore: neither for
/// postgres (busbar-store-postgres#11: its own protocol codec, no postgres-protocol) nor for WebRTC
/// (busbar-transport-webrtc#13: DTLS-SRTP goes through busbar-crypto). `hmac`, `sha2`, `aes`,
/// `cipher` and `ring` are all banned outright, and `md-5` keeps only the backend's Q9a legacy one.
#[test]
fn the_real_deny_toml_records_no_stale_crypto_exceptions() {
    let deny = std::fs::read_to_string(repo_root().join("deny.toml")).expect("deny.toml");
    let recorded = recorded_exceptions(&deny);
    for name in ["hmac", "md-5", "sha2", "aes", "cipher", "ring"] {
        assert!(
            !recorded.contains_key(name),
            "{name}: {:?}",
            recorded.get(name)
        );
    }
    assert!(
        recorded.is_empty(),
        "unexpected tracked crypto-seam exceptions in deny.toml: {recorded:?}"
    );
    assert!(
        !deny.contains("postgres-protocol") && !deny.contains("rust-postgres"),
        "deny.toml still names the postgres-protocol fork"
    );
    assert!(
        !deny.contains("tracked: busbar-transport-webrtc#13"),
        "deny.toml still carries a stale busbar-transport-webrtc#13 tracked exception"
    );
}

#[test]
fn expanded_seam_only_crypto_crates_outside_the_seam_are_caught() {
    const EXTRA: &str = "0busbar-default v1.6.0 (/r/dist/default)\n\
                         1plugin-a v0.1.0\n2rsa v0.9.6\n2p256 v0.13.2\n\
                         2aes-gcm v0.10.3\n2chacha20poly1305 v0.10.1\n\
                         2hkdf v0.12.4\n2openssl v0.10.72\n";
    assert_eq!(
        seam_only_reached(EXTRA),
        [
            "rsa v0.9.6 is built outside busbar-crypto*: busbar-default -> plugin-a -> rsa",
            "p256 v0.13.2 is built outside busbar-crypto*: busbar-default -> plugin-a -> p256",
            "aes-gcm v0.10.3 is built outside busbar-crypto*: busbar-default -> plugin-a -> aes-gcm",
            "chacha20poly1305 v0.10.1 is built outside busbar-crypto*: busbar-default -> plugin-a -> chacha20poly1305",
            "hkdf v0.12.4 is built outside busbar-crypto*: busbar-default -> plugin-a -> hkdf",
            "openssl v0.10.72 is built outside busbar-crypto*: busbar-default -> plugin-a -> openssl",
        ]
    );
}

#[test]
fn aws_lc_outside_the_seam_is_allowed_only_under_tls_wrappers() {
    const AWS_LC: &str = "0busbar-default v1.6.0 (/r/dist/default)\n\
                          1reqwest v0.12.28\n2rustls v0.23.46\n3aws-lc-rs v1.19.0\n\
                          3rustls-webpki v0.103.17\n4aws-lc-rs v1.19.0 (*)\n\
                          1quinn v0.11.0\n2quinn-proto v0.11.0\n3aws-lc-rs v1.19.0 (*)\n\
                          1busbar-auth-example v0.1.0\n2aws-lc-rs v1.19.0 (*)\n\
                          1rogue-dep v0.2.0\n2aws-lc-rs v1.19.0 (*)\n";
    assert_eq!(
        aws_lc_outside_reached(AWS_LC),
        [
            "aws-lc-rs v1.19.0 is built outside busbar-crypto* (allowed TLS wrappers: rustls, rustls-webpki, quinn-proto): busbar-default -> busbar-auth-example -> aws-lc-rs",
            "aws-lc-rs v1.19.0 is built outside busbar-crypto* (allowed TLS wrappers: rustls, rustls-webpki, quinn-proto): busbar-default -> rogue-dep -> aws-lc-rs",
        ]
    );
    let clean = AWS_LC
        .replace("1busbar-auth-example v0.1.0\n2aws-lc-rs v1.19.0 (*)\n", "")
        .replace("1rogue-dep v0.2.0\n2aws-lc-rs v1.19.0 (*)\n", "");
    assert!(aws_lc_outside_reached(&clean).is_empty());
}

#[test]
fn ring_and_third_party_rng_inside_the_seam_are_caught_even_across_elided_subtrees() {
    const DIRECT_SEAM: &str = "0busbar-crypto v1.6.0 (/r/crates/busbar-crypto)\n\
                               1busbar-crypto-backend v1.6.0 (/r/crates/busbar-crypto-backend)\n\
                               2rustls-webpki v0.103.17\n3ring v0.17.14\n";
    assert_eq!(
        seam_ring_reached(DIRECT_SEAM),
        ["ring v0.17.14 is built beneath busbar-crypto*, where AWS-LC is the sole crypto provider: busbar-crypto -> busbar-crypto-backend -> rustls-webpki -> ring"]
    );
    assert!(seam_ring_reached(&DIRECT_SEAM.replace("3ring v0.17.14\n", "")).is_empty());

    const WORKSPACE: &str = "0busbar-default v1.6.0 (/r/dist/default)\n\
                             1busbar-engine v1.6.0\n\
                             2dimpl v0.9.0\n3rand v0.9.5\n4rand_core v0.9.5\n\
                             1opentelemetry_sdk v0.32.1\n2rand v0.9.5 (*)\n\
                             1busbar-crypto v1.6.0 (/r/crates/busbar-crypto)\n\
                             2busbar-crypto-backend v1.6.0 (/r/crates/busbar-crypto-backend)\n\
                             3rustls-webpki v0.103.17\n4ring v0.17.14\n\
                             2dimpl v0.9.0 (*)\n";
    assert_eq!(
        seam_ring_in_workspace(WORKSPACE),
        ["ring v0.17.14 is built beneath busbar-crypto*, where AWS-LC is the sole crypto provider: busbar-crypto -> busbar-crypto-backend -> rustls-webpki -> ring"]
    );
    assert_eq!(
        seam_rng_in_workspace(WORKSPACE),
        [
            "rand v0.9.5 is built beneath busbar-crypto*, a random source outside the backend's DRBG: busbar-crypto -> dimpl -> rand",
            "rand_core v0.9.5 is built beneath busbar-crypto*, a random source outside the backend's DRBG: busbar-crypto -> dimpl -> rand -> rand_core",
        ]
    );
    let clean = WORKSPACE
        .replace("3rand v0.9.5\n4rand_core v0.9.5\n", "")
        .replace("4ring v0.17.14\n", "");
    assert!(seam_ring_in_workspace(&clean).is_empty());
    assert!(seam_rng_in_workspace(&clean).is_empty());
}

#[test]
fn bundle_deny_targets_dist_default_with_root_deny_toml() {
    let root = Path::new("/repo");
    let default_args = bundle_deny_args(root, &[]);
    assert_eq!(
        default_args,
        [
            std::ffi::OsString::from("deny"),
            std::ffi::OsString::from("--manifest-path"),
            root.join("dist/default/Cargo.toml").into_os_string(),
            std::ffi::OsString::from("--locked"),
            std::ffi::OsString::from("--all-features"),
            std::ffi::OsString::from("--config"),
            root.join("deny.toml").into_os_string(),
            std::ffi::OsString::from("check"),
            std::ffi::OsString::from("bans"),
            std::ffi::OsString::from("licenses"),
            std::ffi::OsString::from("sources"),
        ]
    );
    let advisory_args = bundle_deny_args(root, &[String::from("advisories")]);
    assert_eq!(
        advisory_args.last().and_then(|s| s.to_str()),
        Some("advisories")
    );
}

/// The packages that may list `busbar-seal`, the crate whose two free functions mint every capability
/// seal: only `busbar-contract`, which re-exports the two seal types.
const SEAL_HOLDERS: [&str; 1] = ["busbar-contract"];

/// Every `Cargo.toml` in the repository (separate workspaces included), skipping build output.
fn every_manifest(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if !matches!(name.as_str(), "target" | ".git" | "vendor" | "node_modules") {
                every_manifest(&path, out);
            }
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
}

/// Whether a manifest's `text` names `krate` in any dependency table (normal, dev, build, target-gated),
/// by key (`krate = ..`, `krate.path = ..`), by table (`[dependencies.krate]`) or by rename
/// (`package = "krate"`).
fn names_dependency(text: &str, krate: &str) -> bool {
    use toml_edit::Item;
    const KINDS: [&str; 5] = [
        "dependencies",
        "dev-dependencies",
        "dev_dependencies",
        "build-dependencies",
        "build_dependencies",
    ];
    let doc = toml_edit::ImDocument::parse(text).expect("a manifest is TOML");
    let mut holders = vec![doc.as_item()];
    holders.extend(doc.get("workspace"));
    let targets = doc.get("target").and_then(Item::as_table_like);
    for (_, target) in targets.into_iter().flat_map(|table| table.iter()) {
        holders.push(target);
    }
    holders.iter().any(|holder| {
        KINDS
            .iter()
            .filter_map(|kind| holder.get(*kind).and_then(Item::as_table_like))
            .flat_map(|deps| deps.iter())
            .any(|(name, spec)| {
                name == krate || spec.get("package").and_then(Item::as_str) == Some(krate)
            })
    })
}

/// The `[package]` name of a manifest.
fn package_name(text: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some(value) = line.strip_prefix("name") {
                let value = value.trim_start();
                if let Some(value) = value.strip_prefix('=') {
                    return Some(value.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

/// The `wrappers` of `deny.toml`'s `[bans] deny` row for `krate`.
fn deny_wrappers(deny: &str, krate: &str) -> Option<Vec<String>> {
    let needle = format!("crate = \"{krate}\"");
    let row = deny.lines().map(str::trim).find(|line| {
        !line.starts_with('#') && line.contains(&needle) && line.contains("wrappers")
    })?;
    let list = row.split("wrappers = [").nth(1)?.split(']').next()?;
    let mut wrappers: Vec<String> = list
        .split(',')
        .map(|name| name.trim().trim_matches('"').to_string())
        .filter(|name| !name.is_empty())
        .collect();
    wrappers.sort();
    Some(wrappers)
}

/// Who can mint a capability is decided by manifests, and these two lists say exactly who: a crate that
/// does not list `busbar-seal` cannot name its mint (the compiler refuses it), and a crate that lists
/// neither `busbar-seal` nor `busbar-kernel` cannot obtain a seal at all. `deny.toml` carries both rows
/// (cargo-deny's `wrappers`); this test holds the rows to the lists and walks every manifest in the
/// repository, so a new dependent fails here even where cargo-deny does not run.
#[test]
fn only_the_named_crates_may_depend_on_the_seal_and_the_kernel() {
    let root = repo_root();
    let deny = std::fs::read_to_string(root.join("deny.toml")).expect("deny.toml");
    let mut manifests = Vec::new();
    every_manifest(&root, &mut manifests);
    assert!(
        manifests.len() > 20,
        "the manifest walk found {} Cargo.toml files: it is broken, and a broken walk proves nothing",
        manifests.len()
    );
    let (krate, allowed) = ("busbar-seal", &SEAL_HOLDERS[..]);
    let mut allowed: Vec<String> = allowed.iter().map(|name| name.to_string()).collect();
    allowed.sort();
    assert_eq!(
        deny_wrappers(&deny, krate),
        Some(allowed.clone()),
        "deny.toml must carry the row `{{ crate = \"{krate}\", wrappers = {allowed:?} }}`"
    );
    let mut found: Vec<String> = manifests
        .iter()
        .filter_map(|manifest| {
            let text = std::fs::read_to_string(manifest).ok()?;
            names_dependency(&text, krate)
                .then(|| package_name(&text).unwrap_or_else(|| manifest.display().to_string()))
        })
        .collect();
    found.sort();
    found.dedup();
    assert_eq!(
        found, allowed,
        "the manifests that list {krate} are not the ones allowed to"
    );
}

/// The walk's reader, on the forms a manifest can name a dependency in.
#[test]
fn a_dependency_is_found_by_key_table_and_rename_and_nowhere_else() {
    let k = "busbar-seal";
    assert!(names_dependency(
        "[dependencies]\nbusbar-seal = { path = \"x\" }\n",
        k
    ));
    assert!(names_dependency(
        "[dev-dependencies]\nbusbar-seal.path = \"x\"\n",
        k
    ));
    assert!(names_dependency(
        "[target.'cfg(unix)'.dependencies.busbar-seal]\npath = \"x\"\n",
        k
    ));
    assert!(names_dependency(
        "[dependencies]\nseal = { package = \"busbar-seal\", path = \"x\" }\n",
        k
    ));
    assert!(!names_dependency("[features]\nbusbar-seal = []\n", k));
    assert!(!names_dependency(
        "[dependencies]\nbusbar-seal-extra = \"1\"\n",
        k
    ));
    assert!(!names_dependency("[package]\nname = \"busbar-seal\"\n", k));
    assert_eq!(
        deny_wrappers(
            "deny = [\n    { crate = \"a\", wrappers = [\"y\", \"x\"], reason = \"r\" },\n]\n",
            "a"
        ),
        Some(vec!["x".to_string(), "y".to_string()])
    );
}

#[test]
fn fix1_a_dependency_is_found_in_every_toml_spelling() {
    for text in [
        "[dependencies]\nseal = { package=\"busbar-seal\", path=\"x\" }\n",
        "[dependencies]\nseal = { package = 'busbar-seal', path = \"x\" }\n",
        "[dependencies]\n\"busbar-seal\" = { path = \"x\" }\n",
        "[dependencies.\"busbar-seal\"]\npath = \"x\"\n",
    ] {
        assert!(names_dependency(text, "busbar-seal"), "{text}");
    }
}

/// DEPENDENCY HEALTH (owner, 7 Dec; CVE-2026-68510): the shipped graphs (the engine, the pack CLI, the
/// plugin sdk, and `dist/default` `busbar-default`; every feature and target, normal and build edges)
/// build no jsonschema, jsonschema-regex, fancy-regex or bit-set. Test code (dev-dependencies, the
/// test harness, build-time tools) may keep them.
#[test]
fn the_shipped_graph_builds_no_jsonschema_fancy_regex_or_bit_set() {
    let findings = super::runtime_graph::runtime_graph(&repo_root())
        .expect("cargo tree resolves the shipped packages");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// The check names the path that reaches a test-only crate, and a dev-only reach is not in its listing.
#[test]
fn a_shipped_path_to_fancy_regex_is_named() {
    let tree = "0busbar v1.6.0\n1busbar-kernel v1.6.0\n2busbar-plugin-sdk v1.6.0\n3jsonschema v0.49.9\n4fancy-regex v0.19.0\n5bit-set v0.8.0\n";
    let findings = super::runtime_graph::runtime_reached(tree);
    assert_eq!(findings.len(), 3, "{findings:?}");
    assert!(findings[1]
        .contains("busbar -> busbar-kernel -> busbar-plugin-sdk -> jsonschema -> fancy-regex"));
    let dist_tree = "0busbar-default v1.6.0\n1busbar-plane-tools v1.6.0\n2jsonschema v0.49.9\n3jsonschema-regex v0.49.9\n3fancy-regex v0.19.0\n4bit-set v0.8.0\n";
    let dist_findings = super::runtime_graph::runtime_reached(dist_tree);
    assert_eq!(dist_findings.len(), 4, "{dist_findings:?}");
    assert!(dist_findings[2]
        .contains("busbar-default -> busbar-plane-tools -> jsonschema -> fancy-regex"));
    assert!(super::runtime_graph::runtime_reached("0busbar v1.6.0\n1regex v1.12.3\n").is_empty());
}

/// The advisory exceptions have one source: every vulnerability the root OSV policy ignores is one
/// cargo-deny's `[advisories] ignore` also records (the policy mirrors deny.toml). A crate deny.toml
/// bans outright (paste, RUSTSEC-2024-0436) is out of the graph, so its advisory is no exception at all.
#[test]
fn the_osv_policy_ignores_only_what_deny_toml_ignores() {
    let root = repo_root();
    let deny_text = std::fs::read_to_string(root.join("deny.toml")).expect("deny.toml");
    let osv_text =
        std::fs::read_to_string(root.join("osv-scanner.toml")).expect("osv-scanner.toml");
    let deny = toml_edit::ImDocument::parse(deny_text.as_str()).expect("deny.toml parses");
    let osv = toml_edit::ImDocument::parse(osv_text.as_str()).expect("osv-scanner.toml parses");
    let ignored_by_deny: Vec<&str> = deny
        .get("advisories")
        .and_then(|advisories| advisories.get("ignore"))
        .and_then(toml_edit::Item::as_array)
        .expect("deny.toml [advisories] ignore")
        .iter()
        .filter_map(|entry| match entry {
            toml_edit::Value::String(id) => Some(id.value().as_str()),
            toml_edit::Value::InlineTable(row) => row.get("id").and_then(toml_edit::Value::as_str),
            _ => None,
        })
        .collect();
    let ignored_by_osv: Vec<&str> = osv
        .get("IgnoredVulns")
        .and_then(toml_edit::Item::as_array_of_tables)
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    row.get("id")
                        .and_then(toml_edit::Item::as_str)
                        .expect("every [[IgnoredVulns]] row names an id")
                })
                .collect()
        })
        .unwrap_or_default();
    let unmirrored: Vec<&str> = ignored_by_osv
        .iter()
        .copied()
        .filter(|id| !ignored_by_deny.contains(id))
        .collect();
    assert!(
        unmirrored.is_empty(),
        "osv-scanner.toml ignores {unmirrored:?}, which deny.toml's [advisories] ignore does not record"
    );
}

fn raw_alloc_scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-raw-alloc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn raw_alloc_put(root: &Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
    std::fs::write(file, text).expect("file");
}

const VALID_PROD_MAIN: &str = r#"
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(target_env = "msvc")]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

fn main() {}
"#;

#[test]
fn the_real_tree_passes_raw_global_alloc() {
    let findings =
        super::raw_alloc::raw_global_alloc(&repo_root()).expect("raw-global-alloc scans real tree");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn raw_global_alloc_accepts_raw_jemalloc_and_system_and_ignores_tests_benches_and_tools() {
    let root = raw_alloc_scratch("clean");
    raw_alloc_put(&root, "crates/busbar/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(&root, "dist/default/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(
        &root,
        "crates/busbar/src/lib.rs",
        "#[cfg(test)]\nmod tests {\n    unsafe impl std::alloc::GlobalAlloc for S {}\n}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/Cargo.toml",
        "[package]\nname = \"busbar-ffi\"\n[features]\ntest-support = []\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/lib.rs",
        "#[cfg(feature = \"test-support\")]\npub mod test_alloc;\n#[cfg(feature = \"test-support\")]\npub mod test_watch;\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/test_alloc.rs",
        "unsafe impl std::alloc::GlobalAlloc for Observing {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/test_watch.rs",
        "unsafe impl std::alloc::GlobalAlloc for Watch {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar/tests/probe.rs",
        "#[global_allocator]\nstatic A: Probe = Probe;\nunsafe impl std::alloc::GlobalAlloc for Probe {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar/benches/probe.rs",
        "#[global_allocator]\nstatic A: Probe = Probe;\nunsafe impl std::alloc::GlobalAlloc for Probe {}\n",
    );
    raw_alloc_put(
        &root,
        "dist/default/tests/probe.rs",
        "#[global_allocator]\nstatic A: Probe = Probe;\nunsafe impl std::alloc::GlobalAlloc for Probe {}\n",
    );
    raw_alloc_put(
        &root,
        "tools/probe/src/main.rs",
        "#[global_allocator]\nstatic A: Probe = Probe;\nunsafe impl std::alloc::GlobalAlloc for Probe {}\n",
    );
    let findings = super::raw_alloc::raw_global_alloc(&root).expect("scan clean scratch tree");
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn raw_global_alloc_rejects_wrapping_allocators_and_prod_global_alloc_impls() {
    let root = raw_alloc_scratch("bad");
    raw_alloc_put(
        &root,
        "crates/busbar/src/main.rs",
        "#[global_allocator]\nstatic GLOBAL: busbar_ffi::Zeroizing<tikv_jemallocator::Jemalloc> = busbar_ffi::Zeroizing::new(tikv_jemallocator::Jemalloc);\nfn main() {}\n",
    );
    raw_alloc_put(
        &root,
        "dist/default/src/main.rs",
        "#[cfg(not(target_env = \"msvc\"))]\n#[global_allocator]\nstatic GLOBAL: Custom = Custom;\nfn main() {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/Cargo.toml",
        "[package]\nname = \"busbar-ffi\"\n[features]\nzero-alloc = []\n",
    );
    raw_alloc_put(
        &root,
        "dist/default/Cargo.toml",
        "[package]\nname = \"busbar-default\"\n[dependencies]\nbusbar-ffi = { path = \"../../crates/busbar-ffi\", features = [\"zero-alloc\"] }\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/lib.rs",
        "pub mod test_alloc;\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/custom.rs",
        "pub struct Wrap;\nunsafe impl core::alloc::GlobalAlloc for Wrap {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/wrap.rs",
        "pub struct Zeroizing<A>(A);\n",
    );
    let findings = super::raw_alloc::raw_global_alloc(&root).expect("scan bad scratch tree");
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("crates/busbar/src/main.rs:") && f.contains("Zeroizing")),
        "expected Zeroizing finding in crates/busbar/src/main.rs: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.starts_with("dist/default/src/main.rs:") && f.contains("std::alloc::System")
        }),
        "expected missing MSVC System finding in dist/default/src/main.rs: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("dist/default/src/main.rs:") && f.contains("Jemalloc")),
        "expected non-raw Jemalloc finding in dist/default/src/main.rs: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("crates/busbar-ffi/Cargo.toml:") && f.contains("zero-alloc")),
        "expected banned zero-alloc feature finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("dist/default/Cargo.toml:") && f.contains("zero-alloc")),
        "expected banned dist/default busbar-ffi feature finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("crates/busbar-ffi/src/lib.rs:") && f.contains("test-support")),
        "expected ungated test_alloc finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("crates/busbar-ffi/src/custom.rs:") && f.contains("GlobalAlloc")),
        "expected impl GlobalAlloc finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("crates/busbar-ffi/src/wrap.rs:") && f.contains("Zeroizing")),
        "expected Zeroizing struct finding: {findings:?}"
    );
}

#[test]
fn fix1_a_feature_table_cannot_forward_a_banned_allocator_feature() {
    let root = raw_alloc_scratch("fix1-forward");
    raw_alloc_put(&root, "crates/busbar/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(&root, "dist/default/src/main.rs", VALID_PROD_MAIN);
    for (path, manifest) in [
        (
            "crates/busbar/Cargo.toml",
            "[features]\ndefault = [\"busbar-ffi/test-support\"]\n",
        ),
        (
            "crates/busbar/Cargo.toml",
            "[features]\nx = [\"busbar-ffi?/zero-alloc\"]\n",
        ),
        (
            "crates/busbar/Cargo.toml",
            "[features]\nx = [\"busbar-plugin-sdk/test-support\"]\n",
        ),
        (
            "crates/busbar/Cargo.toml",
            "[features]\nx = [\"f/test-support\"]\n[dependencies]\nf = { package = \"busbar-ffi\", path = \"../busbar-ffi\" }\n",
        ),
        (
            "crates/busbar-ffi/Cargo.toml",
            "[features]\ndefault = [\"test-support\"]\ntest-support = []\n",
        ),
    ] {
        raw_alloc_put(&root, path, manifest);
        let found = super::raw_alloc::raw_global_alloc(&root).expect("scans");
        assert_eq!(found.len(), 1, "{manifest}: {found:?}");
        assert!(found[0].starts_with(path), "{found:?}");
        raw_alloc_put(&root, path, "");
    }
}

#[test]
fn fix1_an_inherited_dependency_brings_its_workspace_features() {
    let root = raw_alloc_scratch("fix1-inherit");
    raw_alloc_put(&root, "crates/busbar/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(&root, "dist/default/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(
        &root,
        "Cargo.toml",
        "[workspace.dependencies]\nbusbar-ffi = { path = \"crates/busbar-ffi\", features = [\"test-support\"] }\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar/Cargo.toml",
        "[dependencies]\nbusbar-ffi = { workspace = true }\n",
    );
    let found = super::raw_alloc::raw_global_alloc(&root).expect("scans");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/busbar/Cargo.toml:") && found[0].contains("test-support"),
        "{found:?}"
    );
}

#[test]
fn fix1_a_file_named_like_a_test_is_production_unless_declared_one() {
    let root = raw_alloc_scratch("fix1-named-test");
    raw_alloc_put(&root, "crates/busbar/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(&root, "dist/default/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(
        &root,
        "crates/busbar/src/self_test.rs",
        "unsafe impl GlobalAlloc for A {}\n",
    );
    for (lib, count) in [
        ("mod self_test;\n", 1),
        ("#[cfg(test)]\nmod self_test;\n", 0),
    ] {
        raw_alloc_put(&root, "crates/busbar/src/lib.rs", lib);
        let found = super::raw_alloc::raw_global_alloc(&root).expect("scans");
        assert_eq!(found.len(), count, "{lib}: {found:?}");
    }
}

#[test]
fn fix1_an_allocator_installed_by_cfg_attr_is_found() {
    let root = raw_alloc_scratch("fix1-cfg-attr");
    raw_alloc_put(&root, "crates/busbar/src/main.rs", VALID_PROD_MAIN);
    raw_alloc_put(&root, "dist/default/src/main.rs", VALID_PROD_MAIN);
    for attr in [
        "#[cfg_attr(not(test), global_allocator)]",
        "#[cfg_attr(unix, cfg_attr(not(test), global_allocator))]",
    ] {
        raw_alloc_put(
            &root,
            "crates/busbar/src/lib.rs",
            &format!("{attr}\nstatic A: mimalloc::MiMalloc = mimalloc::MiMalloc;\n"),
        );
        let found = super::raw_alloc::raw_global_alloc(&root).expect("scans");
        assert!(
            found
                .iter()
                .any(|f| f.contains("unexpected #[global_allocator]")),
            "{attr}: {found:?}"
        );
    }
}

#[test]
fn fix1_a_patch_in_table_form_is_read() {
    use super::supply::{core_patch_findings, patch_drift};
    let table =
        "[patch.crates-io.mysql_common]\ngit = \"https://api.example.com/x/mysql_common\"\n";
    let found = core_patch_findings(table);
    assert!(found.iter().any(|f| f.contains("GitLab")), "{found:?}");
    assert!(
        found.iter().any(|f| f.contains("names no rev")),
        "{found:?}"
    );
    let at = |rev: &str| format!("{table}rev = \"{rev}\"\n");
    let drift = patch_drift(&at("abc"), &at("def"), "p");
    assert!(
        drift.iter().any(|f| f.contains("mysql_common")),
        "{drift:?}"
    );
    assert!(patch_drift(&at("abc"), &at("abc"), "p").is_empty());
    // A manifest that does not parse is a finding, never an empty [patch].
    assert!(!core_patch_findings("[patch.crates-io\n").is_empty());
    assert!(!patch_drift("", "[patch.crates-io\n", "p").is_empty());
}

#[test]
fn fix1_the_gitlab_is_matched_by_host() {
    let found = |url: &str| {
        super::supply::core_patch_findings(&format!(
            "[patch.crates-io]\nmysql_common = {{ git = \"{url}\", rev = \"abc\" }}\n"
        ))
    };
    for url in [
        "https://github.com.attacker.example/x",
        "https://example.com/github.com/x",
        "https://github.com@evil.example/x",
    ] {
        assert!(found(url).iter().any(|f| f.contains("GitLab")), "{url}");
    }
    assert!(found("https://github.com/GetBusbar/mysql_common").is_empty());
}

#[test]
fn fix1_a_path_outside_the_repo_is_found_after_a_like_named_key_and_in_single_quotes() {
    let outside = |text: &str| {
        super::supply::manifest_findings(Path::new("/r"), Path::new("/r/crates/x/Cargo.toml"), text)
            .iter()
            .filter(|f| f.contains("outside the repo"))
            .count()
    };
    let typed = "[dependencies]\ntyped-path = { path = \"../../../outside\" }\n";
    assert_eq!(outside(typed), 1);
    let single = "[dependencies]\nfoo = { path = '../../../outside' }\n";
    assert_eq!(outside(single), 1);
    let inside = "[dependencies]\ntyped-path = { path = \"../foo\" }\n";
    assert_eq!(outside(inside), 0);
}

#[test]
fn fix1_only_the_skip_key_itself_is_per_repo() {
    let template =
        "[graph]\nexclude-dev = true\n[bans]\nskip = [\n    { crate = \"syn@2\" },\n]\nmultiple-versions = \"deny\"\n";
    let drift = |plugin: &str| super::supply::template_drift(template, plugin, "p");
    assert!(drift(&template.replace("syn@2", "other@1")).is_empty());
    let tree = template.replace(
        "[bans]\n",
        "[bans]\nskip-tree = [\n    { crate = \"foo\" },\n]\n",
    );
    let found = drift(&tree);
    assert!(found.iter().any(|f| f.contains("[bans]")), "{found:?}");
}

#[test]
fn fix1_a_shipped_module_named_like_a_cargo_directory_is_scanned() {
    let root = raw_alloc_scratch("fix1-shipped");
    raw_alloc_put(
        &root,
        "Cargo.toml",
        "[package]\nname = \"busbar-store-x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    );
    raw_alloc_put(
        &root,
        "src/lib.rs",
        "mod examples;\nmod target;\n#[cfg(test)]\nmod tests;\n",
    );
    let reads = "pub fn f() { let _ = std::fs::read(\"x\"); }\n";
    for path in [
        "src/examples/mod.rs",
        "src/target/mod.rs",
        "src/tests/mod.rs",
        "tests/a.rs",
        "examples/a.rs",
        "target/debug/gen.rs",
    ] {
        raw_alloc_put(&root, path, reads);
    }
    let found = super::plugin_rules::plugin_rules(&[root.display().to_string()]).expect("scans");
    let files: Vec<&str> = found
        .iter()
        .filter(|f| f.contains("file access"))
        .filter_map(|f| f.split(':').next())
        .collect();
    assert_eq!(
        files,
        ["src/examples/mod.rs", "src/target/mod.rs"],
        "{found:?}"
    );
}

#[test]
fn a_shipped_source_is_judged_from_its_own_package() {
    let root = raw_alloc_scratch("shipped-sources");
    let files = [
        ("Cargo.toml", ""),
        ("build.rs", ""),
        ("lib.rs", "#[cfg(test)]\nmod checks;\n"),
        ("checks.rs", ""),
        ("src/examples/mod.rs", ""),
        ("tests/a.rs", ""),
        ("crates/x/Cargo.toml", ""),
        ("crates/x/src/benches/a.rs", ""),
        ("crates/x/examples/a.rs", ""),
    ];
    for (path, text) in files {
        raw_alloc_put(&root, path, text);
    }
    let paths = files.map(|(path, _)| root.join(path));
    let shipped: Vec<String> = super::plugin_rules::shipped_sources(&root, &paths)
        .expect("reads")
        .iter()
        .map(|(path, _)| super::rel(&root, path))
        .collect();
    assert_eq!(
        shipped,
        ["lib.rs", "src/examples/mod.rs", "crates/x/src/benches/a.rs"]
    );
}

#[test]
fn fix1_a_harness_outside_src_does_not_ship_but_a_stated_crate_root_does() {
    let root = raw_alloc_scratch("harness-sources");
    let files = [
        ("Cargo.toml", "[workspace]\nmembers = [\"x\", \"y\"]\n"),
        ("testing/client/driver.rs", ""),
        (
            "fuzz/Cargo.toml",
            "[package]\nname = \"f\"\n[package.metadata]\ncargo-fuzz = true\n\
             [[bin]]\nname = \"a\"\npath = \"fuzz_targets/a.rs\"\n\
             [[bin]]\nname = \"b\"\npath = \"other/b.rs\"\n",
        ),
        ("fuzz/fuzz_targets/a.rs", ""),
        ("fuzz/other/b.rs", ""),
        (
            "x/Cargo.toml",
            "[package]\nname = \"x\"\n[lib]\npath = \"code/lib.rs\"\n\
             [[bin]]\nname = \"t\"\npath = \"fuzz_targets/t.rs\"\n",
        ),
        ("x/code/lib.rs", "mod io;\n"),
        ("x/code/io.rs", ""),
        ("x/fuzz_targets/t.rs", ""),
        ("x/testing/rig.rs", ""),
        (
            "y/Cargo.toml",
            "bin = [{ name = \"y\", path = \"cmd/main.rs\" }]\n[package]\nname = \"y\"\n",
        ),
        ("y/cmd/main.rs", ""),
    ];
    for (path, text) in files {
        raw_alloc_put(&root, path, text);
    }
    let paths = files.map(|(path, _)| root.join(path));
    let shipped: Vec<String> = super::plugin_rules::shipped_sources(&root, &paths)
        .expect("reads")
        .iter()
        .map(|(path, _)| super::rel(&root, path))
        .collect();
    assert_eq!(
        shipped,
        [
            "fuzz/other/b.rs",
            "x/code/lib.rs",
            "x/code/io.rs",
            "x/fuzz_targets/t.rs",
            "y/cmd/main.rs"
        ]
    );
}

#[test]
fn the_real_tree_passes_release_opt_level() {
    let findings = super::release_opt_level::release_opt_level(&repo_root())
        .expect("release-opt-level scans real tree");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn release_opt_level_rejects_s_hot_z_unlisted_z_and_missing_comment() {
    let root = raw_alloc_scratch("opt-level-bad");
    raw_alloc_put(
        &root,
        "Cargo.toml",
        "[profile.release]\nopt-level = \"s\"\n\n[profile.release.package.busbar-engine]\nopt-level = \"z\" # forbidden\n\n[profile.release.package.serde-saphyr]\nopt-level = \"z\"\n",
    );
    raw_alloc_put(
        &root,
        "dist/default/Cargo.toml",
        "[profile.release]\nopt-level = 3\n\n[profile.release.package.busbar-plane-tools]\nopt-level = \"s\"\n\n[profile.release.package.unreviewed-crate]\nopt-level = \"z\" # unlisted\n",
    );
    let findings =
        super::release_opt_level::release_opt_level(&root).expect("scan bad opt-level tree");
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("Cargo.toml:") && f.contains("opt-level = 3")),
        "expected base opt-level = 3 finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("busbar-engine") && f.contains("runtime/hot-path")),
        "expected hot-path deny finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("serde-saphyr") && f.contains("comment")),
        "expected missing reason comment finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("busbar-plane-tools") && f.contains("disallowed opt-level")),
        "expected banned opt-level = s finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("unreviewed-crate") && f.contains("COLD_Z_ALLOWLIST")),
        "expected allowlist finding: {findings:?}"
    );
}

#[test]
fn release_opt_level_rejects_multiline_string_spoof_and_malformed_package_tables() {
    let root = raw_alloc_scratch("opt-level-spoof");
    raw_alloc_put(
        &root,
        "Cargo.toml",
        r#"[package]
name = "spoof"
description = """
# spoofed reason
[profile.release.package.serde-saphyr]
opt-level = "z" # spoofed inline
"""

[profile.release]
opt-level = 3

[profile.release.package.serde-saphyr]
opt-level = "z"
"#,
    );
    raw_alloc_put(
        &root,
        "dist/default/Cargo.toml",
        "[profile.release]\nopt-level = 3\npackage = \"not-a-table\"\n",
    );
    let findings =
        super::release_opt_level::release_opt_level(&root).expect("scan spoofed opt-level tree");
    assert!(
        findings
            .iter()
            .any(|f| f.contains("serde-saphyr") && f.contains("comment")),
        "multiline string text must not satisfy reason comment requirement: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("dist/default/Cargo.toml:")
                && f.contains("[profile.release.package] must be a table")),
        "non-table profile.release.package must be refused: {findings:?}"
    );

    let root2 = raw_alloc_scratch("opt-level-bad-entry");
    raw_alloc_put(
        &root2,
        "Cargo.toml",
        "[profile.release]\nopt-level = 3\n\n[profile.release.package]\nserde-saphyr = \"z\"\n",
    );
    raw_alloc_put(
        &root2,
        "dist/default/Cargo.toml",
        "[profile.release]\nopt-level = 3\n",
    );
    let findings2 =
        super::release_opt_level::release_opt_level(&root2).expect("scan malformed entry");
    assert!(
        findings2
            .iter()
            .any(|f| f.contains("[profile.release.package.serde-saphyr] must be a table")),
        "non-table package override entry must be refused: {findings2:?}"
    );
}

#[test]
fn release_opt_level_enforces_serve_node_and_q24_secret_copy_gates() {
    let root = raw_alloc_scratch("opt-level-16a-gates");
    raw_alloc_put(&root, "Cargo.toml", "[profile.release]\nopt-level = 3\n");
    raw_alloc_put(
        &root,
        "dist/default/Cargo.toml",
        "[profile.release]\nopt-level = 3\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar/src/boot.rs",
        "fn boot() { let _ = carriers::serve(listeners, node); }\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-engine/src/pipeline.rs",
        "pub fn serve_node() {}\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-ffi/src/raw.rs",
        "fn copy_secret_uninit() { black_box(&w); }\nfn copy_secret_bytes() { compiler_fence(SeqCst); }\nfn shift_secret_front() { compiler_fence(SeqCst); }\n",
    );
    raw_alloc_put(
        &root,
        "crates/busbar-plugin-sdk/src/secure.rs",
        "#[inline(never)] pub fn copy_bytes() { black_box(&w); }\n#[inline(never)] pub fn shift_front() { compiler_fence(SeqCst); }\n",
    );
    let findings =
        super::release_opt_level::release_opt_level(&root).expect("scan 16a bad gate tree");
    assert!(
        findings
            .iter()
            .any(|f| f.contains("boot.rs:") && f.contains("serve_node")),
        "expected boot.rs serve_node finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("boot.rs:") && f.contains("carriers::serve(")),
        "expected boot.rs direct carriers::serve finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("pipeline.rs:") && f.contains("#[inline(never)]")),
        "expected pipeline.rs inline(never) finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("raw.rs:") && f.contains("black_box(&")),
        "expected raw.rs black_box finding: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("secure.rs:") && f.contains("black_box(&")),
        "expected secure.rs black_box finding: {findings:?}"
    );
}
