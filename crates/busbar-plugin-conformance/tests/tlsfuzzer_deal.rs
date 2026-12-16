// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSfuzzer runs as shard rows tlsfuzzer-1..N (testing/conformance/suites.tsv), each `tlsfuzzer.sh k/N` taking its
//! share of upstream's test entries. A required entry (one that runs, or a LAB GAP: required coverage the lab cannot
//! supply yet) belongs to exactly one shard, so a lab gap makes one shard red, not all of them. NOT APPLICABLE entries
//! are the plan's published exclusions and appear in every shard. This runs the launcher's own dealing,
//! testing/conformance/tlsfuzzer-deal.sh `tf_deal`, under bash.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// `tf_deal i n` over `entries`: its output lines, split on tabs.
fn deal(entries: &str, i: usize, n: usize) -> Vec<Vec<String>> {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance/tlsfuzzer-deal.sh");
    let mut child = Command::new("bash")
        .args(["-c", ". \"$0\" && tf_deal \"$1\" \"$2\""])
        .arg(&script)
        .arg(i.to_string())
        .arg(n.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("bash runs");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(entries.as_bytes())
        .expect("entries written");
    let out = child.wait_with_output().expect("bash ends");
    assert!(
        out.status.success(),
        "tf_deal {i} {n} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

#[test]
fn a_lab_gap_is_dealt_to_exactly_one_shard_like_every_entry_that_runs() {
    let entries = "-\t1\ta.py\t-\n\
                   LAB GAP: no lab ML-DSA-65 client credential\t1\tmldsa.py\t-\n\
                   -\t1\tb.py\t-\n\
                   NOT APPLICABLE: CBC only\t0\tcbc.py\t-\n\
                   -\t13\tc.py\t-\n\
                   -\t9\td.py\t-\n";
    for n in [1, 2, 4] {
        let (mut run, mut gap, mut not_applicable) = (Vec::new(), Vec::new(), 0);
        let mut gap_shards = 0;
        for i in 1..=n {
            let mut shard_gaps = 0;
            for f in deal(entries, i, n) {
                match f[0].as_str() {
                    "run" => run.push(f[3].clone()),
                    "lab-gap" => {
                        shard_gaps += 1;
                        gap.push(f[3].clone());
                        assert!(
                            f[5].starts_with("LAB GAP:"),
                            "the reason travels with the gap: {f:?}"
                        );
                    }
                    "not-applicable" => {
                        not_applicable += 1;
                        assert_eq!(
                            f[1], "-",
                            "an entry that never runs takes no sequence number"
                        );
                    }
                    other => panic!("unknown placement {other} in {f:?}"),
                }
            }
            if shard_gaps > 0 {
                gap_shards += 1;
            }
        }
        run.sort();
        assert_eq!(
            run,
            ["a.py", "b.py", "c.py", "d.py"],
            "N={n}: every runnable entry runs on exactly one shard"
        );
        assert_eq!(
            gap,
            ["mldsa.py"],
            "N={n}: the lab gap is recorded on exactly one shard"
        );
        assert_eq!(
            gap_shards, 1,
            "N={n}: one shard, not every shard, is red for the gap"
        );
        assert_eq!(
            not_applicable, n,
            "N={n}: the NOT APPLICABLE plan is published by every shard"
        );
    }
}
