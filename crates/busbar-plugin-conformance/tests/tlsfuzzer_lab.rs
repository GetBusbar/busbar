// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The TLSfuzzer launcher's lab, run under bash and jq from testing/conformance/tlsfuzzer-deal.sh:
//! - `tf_map`: every test credential an upstream entry of a RUN profile names (tests/tlslite-ng.json at 5eebc446) maps
//!   to a lab file minted per run, unless an `argfile` row names it NOT APPLICABLE. Upstream's own files are never
//!   used (expired, CA-flagged, or, for ML-DSA-65, issued by "O=Example CA" for serverAuth).
//! - `tf_args`: a credential the map lacks is refused, never passed through to the script.
//! - `tf_reason`: an entry whose lab credential (or whose subject's) could not be minted is a LAB GAP, which tf_deal
//!   gives to one shard; every other entry keeps its reason.
//! - The applicability table runs profile 14 (an ML-DSA-65 server) and describes the subject's CertificateRequest to
//!   test-tls13-mldsa-in-certificate-verify.py like its sibling scripts.

use std::path::PathBuf;
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join(file)
}

/// `snippet` under bash after sourcing tlsfuzzer-deal.sh, with `args` as "$@": (exit ok, stdout, stderr).
fn bash(snippet: &str, args: &[&str]) -> (bool, String, String) {
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!(". \"$0\" && {snippet}"))
        .arg(conformance("tlsfuzzer-deal.sh"))
        .args(args)
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Every `-k`/`-c`/`--srv-key`/`--srv-cert` value of the test entries of upstream's RUN profiles (0, 1, 9, 13, 14) in
/// tests/tlslite-ng.json at 5eebc446, as `<flag> <file>`.
const UPSTREAM_CREDENTIALS: [(&str, &str); 16] = [
    ("--srv-cert", "tests/serverX509Cert.pem"),
    ("--srv-key", "tests/serverX509Key.pem"),
    ("-c", "tests/clientX509Cert.pem"),
    ("-c", "tests/serverX509Cert.pem"),
    ("-k", "tests/clientX509Key.pem"),
    ("-k", "tests/serverX509Key.pem"),
    ("-c", "tests/clientRSAPSSCert.pem"),
    ("-c", "tests/serverECCert.pem"),
    ("-c", "tests/serverEd25519Cert.pem"),
    ("-c", "tests/serverEd448Cert.pem"),
    ("-c", "tests/serverMldsa65Cert.pem"),
    ("-k", "tests/clientRSAPSSKey.pem"),
    ("-k", "tests/serverECKey.pem"),
    ("-k", "tests/serverEd25519Key.pem"),
    ("-k", "tests/serverEd448Key.pem"),
    ("-k", "tests/serverMldsa65Key.pem"),
];

#[test]
fn every_upstream_test_credential_maps_to_a_lab_file_or_is_not_applicable() {
    let (ok, map, err) = bash(
        "tf_map /lab | jq -r 'to_entries[] | \"\\(.key)=\\(.value)\"'",
        &[],
    );
    assert!(ok, "tf_map: {err}");
    let table =
        std::fs::read_to_string(conformance("tlsfuzzer-applicability.tsv")).expect("the table");
    for (flag, file) in UPSTREAM_CREDENTIALS {
        let key = if flag.starts_with("--srv") {
            format!("srv:{file}")
        } else {
            file.to_string()
        };
        let mapped = map
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(str::to_owned);
        // An argfile row excludes the entries that name a credential's key file.
        let key_file = file.replace("Cert.pem", "Key.pem");
        let excluded = table.lines().any(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            f.len() == 5
                && f[0] == "argfile"
                && f[1] == key_file
                && f[4].starts_with("NOT APPLICABLE")
        });
        match mapped {
            Some(lab) => assert!(
                lab.starts_with("/lab/"),
                "{flag} {file} maps into the lab: {lab}"
            ),
            None => assert!(
                excluded,
                "{flag} {file} is neither mapped to a lab file nor NOT APPLICABLE"
            ),
        }
    }
    for (file, lab) in [
        ("tests/serverMldsa65Key.pem", "/lab/c-mldsa65.key"),
        ("tests/serverMldsa65Cert.pem", "/lab/c-mldsa65.pem"),
    ] {
        assert!(
            map.lines().any(|l| l == format!("{file}={lab}")),
            "{file} -> {lab}: {map}"
        );
    }
}

#[test]
fn an_unmapped_upstream_credential_is_refused_never_passed_through() {
    let map = r#"{"tests/a.pem": "/lab/a.pem", "srv:tests/s.pem": "/lab/s.pem"}"#;
    let (ok, out, _) = bash(
        "tf_args \"$1\" '[]' \"$2\"",
        &[map, r#"["-k", "tests/a.pem", "--srv-key", "tests/s.pem"]"#],
    );
    assert!(ok, "mapped credentials pass");
    assert_eq!(
        out.trim(),
        r#"["-k","/lab/a.pem","--srv-key","/lab/s.pem"]"#
    );
    for args in [
        r#"["-k", "tests/b.pem"]"#,
        r#"["-c", "tests/b.pem"]"#,
        r#"["--srv-cert", "tests/b.pem"]"#,
    ] {
        let (ok, out, err) = bash("tf_args \"$1\" '[]' \"$2\"", &[map, args]);
        assert!(
            !ok && out.trim().is_empty(),
            "{args}: refused, not passed through: {out}"
        );
        assert!(
            err.contains("tests/b.pem"),
            "{args}: the refusal names the credential: {err}"
        );
    }
}

#[test]
fn tf_args_strips_exclusions_and_applies_the_subjects_arguments() {
    let (ok, out, err) = bash(
        "tf_args \"$1\" \"$2\" \"$3\"",
        &[
            r#"{"tests/a.pem": "/lab/a.pem"}"#,
            r#"[{"flag": "-s", "value": "x y"}, {"flag": "--cookie", "value": "-"}]"#,
            r#"["-k", "tests/a.pem", "-e", "p1", "-s", "u v", "--cookie", "-x", "p2", "-n", "0"]"#,
        ],
    );
    assert!(ok, "{err}");
    assert_eq!(out.trim(), r#"["-k","/lab/a.pem","-n","0","-s","x y"]"#);
}

#[test]
fn an_entry_whose_lab_credential_was_not_minted_is_a_lab_gap() {
    let dir = std::env::temp_dir().join(format!("busbar-tf-reason-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    std::fs::write(dir.join("ok.pem"), "x").expect("a minted credential");
    let table = dir.join("table.tsv");
    std::fs::write(
        &table,
        "script\tcbc.py\t-\t-\tNOT APPLICABLE: CBC only, the listener offers AEAD suites\n",
    )
    .expect("table");
    let map = format!(
        r#"{{"tests/ok.pem": "{0}/ok.pem", "tests/serverMldsa65Key.pem": "{0}/c-mldsa65.key"}}"#,
        dir.display()
    );
    let gaps = r#"{"mldsa65": "LAB GAP: the ML-DSA-65 lab credentials could not be minted: x"}"#;
    let reason = |subject: &str, name: &str, args: &str| {
        let (ok, out, err) = bash(
            "tf_reason \"$1\" \"$2\" \"$3\" 1 \"$4\" \"$5\" - \"$6\"",
            &[
                table.to_str().expect("utf-8"),
                &map,
                gaps,
                subject,
                name,
                args,
            ],
        );
        assert!(ok, "tf_reason: {err}");
        out.trim().to_string()
    };
    assert_eq!(
        reason("rsa", "a.py", r#"["-k", "tests/ok.pem"]"#),
        "-",
        "a minted credential runs"
    );
    assert!(reason("rsa", "cbc.py", "[]").starts_with("NOT APPLICABLE: CBC"));
    let gap = reason(
        "rsa-reqcert",
        "mldsa.py",
        r#"["-k", "tests/serverMldsa65Key.pem"]"#,
    );
    assert!(
        gap.starts_with("LAB GAP:") && gap.contains("tests/serverMldsa65Key.pem"),
        "{gap}"
    );
    assert_eq!(
        reason("mldsa65", "test-tls13-conversation.py", "[]"),
        "LAB GAP: the ML-DSA-65 lab credentials could not be minted: x",
        "the subject's own credential gap"
    );
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

#[test]
fn profile_14_runs_and_the_ml_dsa_script_is_told_the_subjects_certificate_request() {
    let table =
        std::fs::read_to_string(conformance("tlsfuzzer-applicability.tsv")).expect("the table");
    let rows: Vec<Vec<&str>> = table
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect())
        .collect();
    let p14 = rows
        .iter()
        .find(|f| f.len() == 5 && f[0] == "profile" && f[1] == "14")
        .expect("profile 14");
    assert_eq!(
        p14[2], "mldsa65",
        "profile 14 runs against an ML-DSA-65 subject"
    );
    assert!(p14[4].starts_with("RUN: "), "{p14:?}");
    assert!(
        !rows
            .iter()
            .any(|f| f.len() == 5 && f[1] == "tests/serverMldsa65Key.pem"),
        "the ML-DSA-65 credential is minted, not excluded"
    );
    let sibling = rows
        .iter()
        .find(|f| {
            f.len() == 5
                && f[0] == "arg"
                && f[1] == "test-tls13-certificate-verify.py"
                && f[3].starts_with("-s ")
        })
        .expect("the sibling's -s row");
    let own = rows
        .iter()
        .find(|f| {
            f.len() == 5
                && f[0] == "arg"
                && f[1] == "test-tls13-mldsa-in-certificate-verify.py"
                && f[2] == "1"
        })
        .expect("test-tls13-mldsa-in-certificate-verify.py gets the subject's -s");
    assert_eq!(
        own[3], sibling[3],
        "the same CertificateRequest list as its siblings"
    );
}
