// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSFUND-REPIN-GUARD (audit P2-C16, DECISIONS-LOG L1260): the funded-TLS design leans on an
//! assumption about the forked rustls (output and ticket storage, wire provenance). That
//! assumption is re-checked by hand on every repin. This test fails when the rustls revision in
//! the workspace `Cargo.lock` is not [`ATTESTED_RUSTLS_REV`]. To clear it: re-check the
//! assumption against the new revision, then set the constant (and only then) to that revision.

/// The rustls git revision whose behaviour was last re-attested by hand (DECISIONS-LOG L1260).
const ATTESTED_RUSTLS_REV: &str = "6d289cde941b74b0f4e9d69c7abb69226cf8cc03";

fn locked_rustls_revs(lock: &str) -> Vec<String> {
    let mut revs = Vec::new();
    let mut in_rustls = false;
    for line in lock.lines() {
        if line == "[[package]]" {
            in_rustls = false;
        } else if line == "name = \"rustls\"" {
            in_rustls = true;
        } else if in_rustls && line.starts_with("source = ") {
            // source = "git+https://host/path?rev=<rev>#<resolved rev>"
            let resolved = line.rsplit('#').next().unwrap_or("").trim_end_matches('"');
            revs.push(resolved.to_owned());
        }
    }
    revs
}

#[test]
fn rustls_rev_in_cargo_lock_is_the_attested_one() {
    // The workspace lock and the default distribution's lock: both link the same rustls fork.
    for lock_path in [
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../dist/default/Cargo.lock"),
    ] {
        let lock = std::fs::read_to_string(lock_path).expect("Cargo.lock is readable");
        let revs = locked_rustls_revs(&lock);
        assert!(
            !revs.is_empty(),
            "no git-sourced rustls entry in {lock_path}: the pinned fork is gone, re-attest L1260"
        );
        for rev in &revs {
            assert_eq!(
                rev, ATTESTED_RUSTLS_REV,
                "rustls in {lock_path} is {rev}, attested is {ATTESTED_RUSTLS_REV}: re-check the \
                 L1260 rustls assumption by hand, then update ATTESTED_RUSTLS_REV"
            );
        }
    }
}
