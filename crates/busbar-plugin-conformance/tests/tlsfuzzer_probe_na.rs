// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-probe NOT APPLICABLE rows of the TLSfuzzer applicability table (PM ruling, 1 Dec; the safeguard of the h2spec
//! 3.5/2 row). A `probe` row names a probe of a run script (or a family of its names with `*`), the refusal the
//! subject must give it (the last line the script logs for that probe, verbatim) and the reason. tlsfuzzer.sh judges
//! each failed probe with tlsfuzzer-deal.sh `tf_probe_na`: it is NOT APPLICABLE (not-run, never passed, published in
//! upstream/not-applicable-probes.tsv) only when a row names it AND every run of it ended with that refusal; anything
//! else (no row, a ServerHello, another alert, a timeout) stays a failure. The rest of the script keeps running, so
//! the scripts below no longer lose their passing probes to a whole-script exclusion (pipeline 72744):
//! - test-tls13-symetric-ciphers.py: the TLS_AES_128_CCM(_8)_SHA256 probes (no CCM suite); 773 GCM/ChaCha probes run.
//! - test-tls13-serverhello-random.py: x448, ffdhe2048, ffdhe3072 (groups the listener lacks; it serves secp521r1).
//! - test-tls13-unrecognised-groups.py: the "+ ffdhe2048" probes (no FFDHE).
//! - test-tls13-ecdsa-support.py (profile 9): brainpool (not implemented) and P-384/P-521 (one P-256 certificate).
//!   Its ecdsa_sha1 / ecdsa_sha224 probes get a ServerHello instead of handshake_failure: an engine bug, never excused.
//! - test-chacha20.py --extra-exts: "Chacha20 in TLS1.1" (TLS 1.1 is not spoken: protocol_version).
//! - test-extended-master-secret-extension.py and test-downgrade-protection.py: their CBC/RSA/DHE probes, so their
//!   seven passing probes (malformed EMS, the SHA384 PRF ones with -d, the TLS 1.3 sanity) keep running.

use std::path::PathBuf;
use std::process::Command;

const HF: &str = "AssertionError: Unexpected message from peer: Alert(fatal, handshake_failure)";
const SH: &str = "AssertionError: Unexpected message from peer: Handshake(server_hello)";

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join(file)
}

fn table() -> String {
    let path = conformance("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn rows<'a>(table: &'a str, kind: &str, script: &str) -> Vec<Vec<&'a str>> {
    table
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() >= 5 && f[0] == kind && f[1] == script)
        .collect()
}

/// A failed probe's block as a TLSfuzzer script logs it.
fn failed(header: &str, last: &str) -> String {
    format!(
        "{header}\nError encountered while processing node ExpectServerHello()\nError while processing\n\
         Traceback (most recent call last):\n  File \"runner.py\", line 235, in run\n    raise AssertionError(\n{last}\n\n"
    )
}

/// The closing summary with its FAILED list.
fn summary(failed: &[&str]) -> String {
    let mut s = format!(
        "Test end\n====================\nversion: 5\n====================\nTOTAL: {}\nSKIP: 0\nPASS: 1\nXFAIL: 0\n\
         FAIL: {}\nXPASS: 0\n====================\nFAILED:\n",
        failed.len() + 1,
        failed.len()
    );
    for f in failed {
        s.push_str(&format!("\t'{f}'\n"));
    }
    s
}

/// Runs `tf_probe_na` over `table` and `log` (written to a temporary directory) for profile 0 of `script`.
fn judge(table: &str, script: &str, log: &str) -> Vec<(String, String)> {
    // One directory per call: the tests run on parallel threads of one process and share script names.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tf-probe-na-{}-{}-{call}",
        std::process::id(),
        script.replace('.', "-")
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("table.tsv"), table).expect("table");
    std::fs::write(dir.join("run.log"), log).expect("log");
    let out = Command::new("bash")
        .arg("-c")
        .arg(". \"$0\" && tf_probe_na \"$1\" 0 \"$2\" \"$3\"")
        .arg(conformance("tlsfuzzer-deal.sh"))
        .arg(dir.join("table.tsv"))
        .arg(script)
        .arg(dir.join("run.log"))
        .output()
        .expect("bash runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 3, "verdict line {l:?}");
            (f[0].to_owned(), f[1].to_owned())
        })
        .collect()
}

#[test]
fn a_failed_probe_is_not_applicable_only_when_a_row_names_it_and_the_subject_gave_its_refusal() {
    let s = "test-x.py";
    let table = format!(
        "probe\t{s}\t0\tcheck with CCM\t{HF}\tNOT APPLICABLE: no CCM\n\
         probe\t{s}\t0\tcheck with CCM - fuzz *\t{HF}\tNOT APPLICABLE: no CCM\n\
         probe\t{s}\t0\tsigned with sha1\t{HF}\tNOT APPLICABLE: wrongly written row\n\
         probe\t{s}\t*\tlegacy [1.1] ?\t{HF}\tNOT APPLICABLE: literal brackets\n\
         probe\t{s}\t0\tTLS 1.3 with x448\t{HF}\tNOT APPLICABLE: no x448\n\
         probe\t{s}\t7\tother profile\t{HF}\tNOT APPLICABLE: another profile's row\n\
         probe\t{s}\t0\tsanity\t{HF}\tNOT APPLICABLE: once refused, once passed\n"
    );
    let mut log = String::new();
    log += "sanity ...\nOK\n\n";
    log += &failed("check with CCM ...", HF);
    log += &failed("check with CCM - fuzz tag 1 ...", HF);
    log += &failed("signed with sha1 ...", SH);
    log += &failed("legacy [1.1] ? ...", HF);
    log += &failed("legacy [1.1] x ...", HF);
    log += &failed("\"TLS 1.3 with x448\" repeat 0...", HF);
    log += &failed("\"TLS 1.3 with x448\" repeat 1...", HF);
    log += &failed("other profile ...", HF);
    log += &failed("no row ...", HF);
    log += &failed("sanity ...", HF);
    log += &summary(&[
        "check with CCM",
        "check with CCM - fuzz tag 1",
        "signed with sha1",
        "legacy [1.1] ?",
        "legacy [1.1] x",
        "TLS 1.3 with x448",
        "TLS 1.3 with x448",
        "other profile",
        "no row",
        "sanity",
    ]);
    let got = judge(&table, s, &log);
    let want = [
        ("na", "check with CCM"),
        ("na", "check with CCM - fuzz tag 1"),
        ("fail", "signed with sha1"),
        ("na", "legacy [1.1] ?"),
        ("fail", "legacy [1.1] x"),
        ("na", "TLS 1.3 with x448"),
        ("na", "TLS 1.3 with x448"),
        ("fail", "other profile"),
        ("fail", "no row"),
        ("fail", "sanity"),
    ]
    .map(|(a, b)| (a.to_owned(), b.to_owned()));
    assert_eq!(got, want);
}

#[test]
fn a_probe_with_two_rows_is_not_applicable_under_the_refusal_it_actually_got() {
    let s = "test-x.py";
    let pv = "AssertionError: Unexpected message from peer: Alert(fatal, protocol_version)";
    let table = format!(
        "probe\t{s}\t0\tsanity TLSv1.1\t{HF}\tNOT APPLICABLE: a\nprobe\t{s}\t0\tsanity TLSv1.1\t{pv}\tNOT APPLICABLE: b\n"
    );
    let log = failed("sanity TLSv1.1 ...", pv) + &summary(&["sanity TLSv1.1"]);
    assert_eq!(
        judge(&table, s, &log),
        [("na".to_owned(), "sanity TLSv1.1".to_owned())]
    );
    let log = failed("sanity TLSv1.1 ...", SH) + &summary(&["sanity TLSv1.1"]);
    assert_eq!(
        judge(&table, s, &log),
        [("fail".to_owned(), "sanity TLSv1.1".to_owned())]
    );
}

#[test]
fn the_ruled_scripts_have_per_probe_rows_with_a_refusal_and_a_reason() {
    let t = table();
    for (script, profile, probes) in [
        (
            "test-tls13-symetric-ciphers.py",
            "0",
            &[
                "check connection with TLS_AES_128_CCM_SHA256",
                "check connection with TLS_AES_128_CCM_SHA256 - fuzz *",
                "check connection with TLS_AES_128_CCM_8_SHA256",
                "check connection with TLS_AES_128_CCM_8_SHA256 - fuzz *",
            ][..],
        ),
        (
            "test-tls13-serverhello-random.py",
            "0",
            &[
                "TLS 1.3 with x448",
                "TLS 1.3 with ffdhe2048",
                "TLS 1.3 with ffdhe3072",
            ][..],
        ),
        (
            "test-tls13-unrecognised-groups.py",
            "0",
            &[
                "known group ffdhe2048 and unknown groups from *",
                "only unknown key_share from * + ffdhe2048 in supported_groups",
            ][..],
        ),
        (
            "test-tls13-ecdsa-support.py",
            "9",
            &[
                "Test with ecdsa_brainpoolP256r1tls13_sha256",
                "Test with ecdsa_brainpoolP384r1tls13_sha384",
                "Test with ecdsa_brainpoolP512r1tls13_sha512",
                "Test with ecdsa_secp384r1_sha384",
                "Test with ecdsa_secp521r1_sha512",
            ][..],
        ),
        ("test-chacha20.py", "0", &["Chacha20 in TLS1.1"][..]),
        (
            "test-downgrade-protection.py",
            "0",
            &[
                "TLS 1.3 downgrade check for Protocol (3, 1)",
                "TLS 1.3 downgrade check for Protocol (3, 2)",
                "TLS 1.3 downgrade check for Protocol (3, 3)",
            ][..],
        ),
        (
            "test-extended-master-secret-extension.py",
            "0",
            &[
                "sanity",
                "extended master secret",
                "extended master secret w/ECDHE",
                "EMS with session resume",
                "sanity TLSv1.1",
            ][..],
        ),
    ] {
        let named = rows(&t, "probe", script);
        for probe in probes {
            let row = named.iter().find(|f| f[3] == *probe);
            assert!(
                row.is_some_and(|f| f.len() == 6
                    && f[2] == profile
                    && f[4].starts_with("AssertionError: ")
                    && f[5].starts_with("NOT APPLICABLE: ")),
                "{script} p{profile} has a probe row for {probe:?} with its refusal and reason: {named:?}"
            );
        }
    }
    // The listener serves secp521r1 (engine !3662, owner ruling R5: FIPS curves only; transport-http p78352): its probe runs.
    let random = rows(&t, "probe", "test-tls13-serverhello-random.py");
    assert!(
        !random.iter().any(|f| f[3].contains("secp521r1")),
        "secp521r1 is a group the listener serves, never NOT APPLICABLE: {random:?}"
    );
}

#[test]
fn ems_and_downgrade_run_with_their_passing_probes_and_engine_bugs_are_never_excused() {
    let t = table();
    for script in [
        "test-extended-master-secret-extension.py",
        "test-downgrade-protection.py",
    ] {
        let whole = rows(&t, "script", script);
        assert!(
            whole.is_empty(),
            "{script} is no longer excluded whole: {whole:?}"
        );
    }
    let ecdsa = rows(&t, "probe", "test-tls13-ecdsa-support.py");
    assert!(
        !ecdsa
            .iter()
            .any(|f| f[3].contains("ecdsa_sha1") || f[3].contains("ecdsa_sha224") || f[3] == "*"),
        "the ecdsa_sha1/sha224 ServerHello is an engine bug (W-ENGINE-TLS), never NOT APPLICABLE: {ecdsa:?}"
    );
    for row in t.lines().filter(|l| l.starts_with("probe\t")) {
        let f: Vec<&str> = row.split('\t').collect();
        assert!(
            f.len() == 6 && f[3] != "*" && !f[4].is_empty() && f[5].starts_with("NOT APPLICABLE: "),
            "a probe row names a probe, its refusal and its reason: {row:?}"
        );
    }
}

#[test]
fn the_launcher_judges_failed_probes_and_publishes_them_as_not_run() {
    let path = conformance("tlsfuzzer.sh");
    let sh = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        sh.contains("tf_probe_na \"$A\" \"$p\" \"$name\" \"$log\""),
        "tlsfuzzer.sh judges each red script's failed probes"
    );
    assert!(
        sh.contains("upstream/not-applicable-probes.tsv"),
        "tlsfuzzer.sh publishes the NOT APPLICABLE probes with their reasons"
    );
}

/// Runs `call` (a tlsfuzzer-deal.sh function; `$1` is the log, written to a temporary file): its stdout and status.
fn on_log(tag: &str, call: &str, log: &str) -> (String, bool) {
    let dir = std::env::temp_dir().join(format!("tf-probe-na-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("run.log"), log).expect("log");
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!(". \"$0\" && {call}"))
        .arg(conformance("tlsfuzzer-deal.sh"))
        .arg(dir.join("run.log"))
        .output()
        .expect("bash runs");
    let _ = std::fs::remove_dir_all(&dir);
    (
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        out.status.success(),
    )
}

/// test-tls13-serverhello-random.py runs each probe 32 times: its TOTAL counts probes (8) while PASS and FAIL count
/// runs (128 + 128), so p72744 and p74304 graded it "without summary". The runs its log shows are the total.
#[test]
fn a_repeating_script_s_summary_adds_up_to_the_runs_its_log_shows() {
    let mut log = String::new();
    for i in 0..3 {
        log += &format!("\"sanity\" repeat {i}...\nOK\n\n");
    }
    for i in 0..3 {
        log += &failed(&format!("\"TLS 1.3 with x448\" repeat {i}..."), HF);
    }
    let end = |total: usize| {
        format!(
            "Test end\n====================\nversion: 5\n====================\nTOTAL: {total}\nSKIP: 0\nPASS: 3\n\
             XFAIL: 0\nFAIL: 3\nXPASS: 0\n====================\nFAILED:\n"
        )
    };
    assert_eq!(
        on_log("tally", "tf_tally \"$1\"", &(log.clone() + &end(2))),
        ("3 3 0".to_owned(), true)
    );
    // A summary that matches neither its TOTAL nor its runs stays broken.
    let short = log.replacen("\"sanity\" repeat 0...\nOK\n\n", "", 1);
    assert_eq!(
        on_log("tally-short", "tf_tally \"$1\"", &(short + &end(2))).0,
        ""
    );
    // A script that does not repeat still adds up to its TOTAL.
    let plain = failed("x ...", HF)
        + &end(5)
            .replace("PASS: 3", "PASS: 4")
            .replace("FAIL: 3", "FAIL: 1");
    assert_eq!(on_log("tally-plain", "tf_tally \"$1\"", &plain).0, "4 1 0");
}

/// Its closing uniqueness check also fails (exit 1) when probes fail, since a failed run records no value: that is
/// excused only when the shortfall is exactly the excused runs and no value was duplicated.
#[test]
fn a_closing_check_is_explained_only_by_exactly_the_excused_runs() {
    let short = "Unexpected number of values in 'ServerHello.random'. Expected: 256, got: 128.\n\
                 Unexpected number of values in 'ServerHello.extensions.key_share.key_exchange'. Expected: 256, got: 128.\n";
    assert!(on_log("chk-a", "tf_checks_explained \"$1\" 128", short).1);
    assert!(!on_log("chk-b", "tf_checks_explained \"$1\" 127", short).1);
    let dup = format!("{short}Duplicated entries in 'ServerHello.random'.\n");
    assert!(!on_log("chk-c", "tf_checks_explained \"$1\" 128", &dup).1);
    assert!(
        on_log(
            "chk-d",
            "tf_checks_explained \"$1\" 0",
            "sanity ...\nOK\n\n"
        )
        .1
    );
}

/// A `check` row (owner ruling, 2 Dec, C4): a script's closing check (one that adds to its FAIL count but is no entry
/// of its FAILED list, like test-aes-gcm-nonces' "aes-256-gcm Nonce monotonicity...") is NOT APPLICABLE only when the
/// log holds the row's header line followed at once by its exact result line; any other result stays a failure, and a
/// check no row names is never judged.
#[test]
fn a_closing_check_is_not_applicable_only_when_a_check_row_names_it_and_its_result_line_follows() {
    let s = "test-x.py";
    let table = format!(
        "check\t{s}\t0\taes-256-gcm Nonce monotonicity...\tNot enough nonces collected, FAIL\tNOT APPLICABLE: emptied upstream\n\
         check\t{s}\t7\taes-128-gcm Nonce monotonicity...\tNot enough nonces collected, FAIL\tNOT APPLICABLE: another profile\n"
    );
    let mut log = String::new();
    log += "sanity ...\nOK\n\n";
    log += "aes-128-gcm Nonce monotonicity...\nNot enough nonces collected, FAIL\n";
    log += "aes-256-gcm Nonce monotonicity...\nNot enough nonces collected, FAIL\n";
    log += &summary(&[]);
    assert_eq!(
        judge(&table, s, &log),
        vec![(
            "na".to_owned(),
            "aes-256-gcm Nonce monotonicity...".to_owned()
        )]
    );
    let other = log.replace(
        "aes-256-gcm Nonce monotonicity...\nNot enough nonces collected, FAIL",
        "aes-256-gcm Nonce monotonicity...\nnonce not monotonically increasing, FAIL",
    );
    assert_eq!(
        judge(&table, s, &other),
        Vec::<(String, String)>::new(),
        "another result of the check is a failure"
    );
}
