// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The TLSfuzzer launcher's entry list (testing/conformance/tlsfuzzer-deal.sh `tf_entries`, under bash and jq): every
//! test entry of upstream's tests/tlslite-ng.json with its arguments as exact JSON. jq's @tsv doubles a backslash, so
//! an argument holding a quote or `\r\n` (upstream's -X expectations, --request lines) reached the launcher as
//! invalid JSON (pipeline 70106: jq parse errors, scripts refused). The arguments are exact JSON; the own arguments
//! keep @tsv's form, in which the table's entry rows are written.

use std::path::PathBuf;
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join(file)
}

#[test]
fn every_entrys_arguments_reach_the_launcher_as_the_exact_json_upstream_wrote() {
    let dir = std::env::temp_dir().join(format!("busbar-tf-entries-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let manifest = dir.join("tlslite-ng.json");
    std::fs::write(
        &manifest,
        r#"[{"server_command": ["{python}", "-u", "{command}", "server"], "common_arguments": ["-p", "4433"],
             "tests": [{"name": "a.py", "arguments": ["-X", "\"handshake_failure\" does not match", "--query", "GET / HTTP/1.0\r\n\r\n", "-n", "0"]},
                       {"name": "b.py"}]},
            {"server_command": ["{python}", "-u", "{command}", "server", "--x"], "tests": [{"name": "c.py", "arguments": ["a\\b"]}]}]"#,
    )
    .expect("manifest");
    let table = dir.join("table.tsv");
    std::fs::write(
        &table,
        "profile\t0\trsa\tserver\tRUN: x\nprofile\t1\t-\tserver --x\tNOT APPLICABLE: y\n",
    )
    .expect("table");
    let out = Command::new("bash")
        .arg("-c")
        .arg(
            r#". "$0" && tf_entries "$1" "$2" | while IFS=$'\t' read -r p s n args own; do
                 printf '%s|%s|%s|%s|%s\n' "$p" "$s" "$n" "$(jq -c . <<< "$args")" "$own"; done"#,
        )
        .arg(conformance("tlsfuzzer-deal.sh"))
        .arg(&manifest)
        .arg(&table)
        .output()
        .expect("bash runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && stderr.is_empty(), "{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        [
            r#"0|rsa|a.py|["-p","4433","-X","\"handshake_failure\" does not match","--query","GET / HTTP/1.0\r\n\r\n","-n","0"]|-X "handshake_failure" does not match --query GET / HTTP/1.0\r\n\r\n -n 0"#,
            r#"0|rsa|b.py|["-p","4433"]|"#,
            r#"1|-|c.py|["a\\b"]|a\\b"#,
        ]
    );
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}
