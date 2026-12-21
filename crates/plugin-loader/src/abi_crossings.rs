// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Crossing recorder harness verifying that no planted secret crosses the ABI to a non-owner plugin.

use std::sync::OnceLock;

use busbar_plugin_sdk::types::KindCode;

use crate::call::record::{self, Crossings, Leak};

static ARMED: OnceLock<Crossings> = OnceLock::new();

/// Arms the process crossing recorder. Idempotent; returns `None` if another recorder was installed first.
pub fn arm() -> Option<&'static Crossings> {
    let crossings = ARMED.get_or_init(Crossings::new);
    // `record::install` returns false on subsequent calls; cache whether our first install won.
    static OURS: OnceLock<bool> = OnceLock::new();
    OURS.get_or_init(|| record::install(crossings))
        .then_some(crossings)
}

/// Summary verdict from an armed crossing recorder.
#[derive(Debug)]
pub struct Verdict {
    pub planted: usize,
    pub crossings: u64,
    pub bytes: u64,
    /// Calls toward each kind, indexed by `KindCode as usize - 1`.
    pub by_kind: [u64; 7],
    pub leaks: Vec<Leak>,
    /// Calls that diverged from their method table definition.
    pub drifts: Vec<String>,
}

/// Returns the current verdict, or `None` if `arm` was never called.
pub fn verdict() -> Option<Verdict> {
    let crossings = ARMED.get()?;
    Some(Verdict::of(crossings))
}

impl Verdict {
    pub fn of(crossings: &Crossings) -> Verdict {
        Verdict {
            planted: crossings.planted(),
            crossings: crossings.crossings(),
            bytes: crossings.bytes(),
            by_kind: KindCode::ALL.map(|kind| crossings.toward_kind(kind)),
            leaks: crossings.leaks(),
            drifts: crossings.drifts().iter().map(ToString::to_string).collect(),
        }
    }

    /// Returns one failure message per violation (empty on pass); `kinds` must all be exercised.
    pub fn failures(&self, kinds: &[KindCode]) -> Vec<String> {
        let mut out = Vec::new();
        if self.planted == 0 {
            out.push("no secret was planted: the run proves nothing".to_string());
        }
        if self.crossings == 0 {
            out.push("no call crossed the interface: the recorder saw nothing".to_string());
        }
        for kind in kinds {
            if self.by_kind[*kind as usize - 1] == 0 {
                out.push(format!(
                    "no call crossed toward a {} plugin: that kind was not exercised",
                    kind.word()
                ));
            }
        }
        for drift in &self.drifts {
            out.push(format!("SHAPE: {drift}"));
        }
        for leak in &self.leaks {
            out.push(format!(
                "LEAK: secret '{}' crossed toward {} instance '{}' (image {}) in table entry {}, at {:?}",
                leak.label,
                leak.kind.word(),
                leak.name,
                leak.plugin,
                leak.method,
                leak.place
            ));
        }
        out
    }

    pub fn summary(&self) -> String {
        format!(
            "abi_crossings: {} crossings, {} bytes scanned, {} secrets planted, {} leaks",
            self.crossings,
            self.bytes,
            self.planted,
            self.leaks.len()
        )
    }

    /// Panics with all failures, or prints the summary on pass.
    pub fn require_clean(&self, kinds: &[KindCode]) {
        let failures = self.failures(kinds);
        assert!(
            failures.is_empty(),
            "{}\n{}",
            self.summary(),
            failures.join("\n")
        );
        println!("{}", self.summary());
    }
}

/// Env var pointing to the witness plant file (`label\thex\towner,owner` per line).
pub const PLANTS_ENV: &str = "BUSBAR_CROSSING_WITNESS_PLANTS";
/// Env var pointing to the witness verdict output file (atomically replaced).
pub const VERDICT_ENV: &str = "BUSBAR_CROSSING_WITNESS_VERDICT";

/// Formats one line of a witness plant file.
pub fn plant_line(label: &str, secret: &[u8], owners: &[&str]) -> String {
    format!("{label}\t{}\t{}\n", hex::encode(secret), owners.join(","))
}

/// Arms the recorder from `PLANTS_ENV` and `VERDICT_ENV` if both are set; fails closed on malformed plant files.
pub fn arm_from_env() -> Result<bool, String> {
    let (Some(plants), Some(_verdict)) =
        (std::env::var_os(PLANTS_ENV), std::env::var_os(VERDICT_ENV))
    else {
        return Ok(false);
    };
    let text = std::fs::read_to_string(&plants)
        .map_err(|e| format!("crossing witness: the plant file cannot be read: {e}"))?;
    let crossings =
        arm().ok_or("crossing witness: another crossing recorder was installed first")?;
    for (at, line) in text.lines().enumerate() {
        let mut fields = line.split('\t');
        let (Some(label), Some(secret)) = (fields.next(), fields.next()) else {
            return Err(format!(
                "crossing witness: plant line {} has no secret",
                at + 1
            ));
        };
        let secret = hex::decode(secret)
            .map_err(|_| format!("crossing witness: plant line {} is not hex", at + 1))?;
        let owners: Vec<&str> = fields
            .next()
            .unwrap_or("")
            .split(',')
            .filter(|owner| !owner.is_empty())
            .collect();
        if !crossings.plant(label, &secret, &owners) {
            return Err(format!(
                "crossing witness: plant line {} is shorter than {} bytes",
                at + 1,
                record::SHORTEST
            ));
        }
    }
    Ok(true)
}

/// Atomically flushes the verdict file from the watchdog thread whenever crossings advance.
pub fn tick() {
    static WRITTEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
    let (Some(crossings), Some(path)) = (ARMED.get(), std::env::var_os(VERDICT_ENV)) else {
        return;
    };
    let now = crossings.crossings();
    if WRITTEN.load(std::sync::atomic::Ordering::Relaxed) == now {
        return;
    }
    let path = std::path::PathBuf::from(path);
    let mut staged = path.clone().into_os_string();
    staged.push(".part");
    if std::fs::write(&staged, Verdict::of(crossings).to_text())
        .and_then(|()| std::fs::rename(&staged, &path))
        .is_ok()
    {
        WRITTEN.store(now, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Verdict {
    /// Serializes counts and leaks without including any secret bytes.
    pub fn to_text(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "planted\t{}", self.planted);
        let _ = writeln!(out, "crossings\t{}", self.crossings);
        let _ = writeln!(out, "bytes\t{}", self.bytes);
        for kind in KindCode::ALL {
            let _ = writeln!(
                out,
                "kind\t{}\t{}",
                kind.word(),
                self.by_kind[kind as usize - 1]
            );
        }
        for drift in &self.drifts {
            let _ = writeln!(out, "drift\t{drift}");
        }
        for leak in &self.leaks {
            let _ = writeln!(
                out,
                "leak\t{}\t{}\t{}\t{}\t{}\t{:?}",
                leak.label,
                leak.kind.word(),
                leak.name,
                leak.plugin,
                leak.method,
                leak.place
            );
        }
        out
    }

    /// Parses a serialized witness verdict file and returns all failure messages; malformed input fails closed.
    pub fn failures_of_text(text: &str, planted: usize, kinds: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        let (mut seen_planted, mut crossings) = (None, None);
        let mut by_kind: Vec<(&str, u64)> = Vec::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["planted", n] => seen_planted = n.parse::<usize>().ok(),
                ["crossings", n] => crossings = n.parse::<u64>().ok(),
                ["bytes", _] => {}
                ["drift", what] => out.push(format!("SHAPE: {what}")),
                ["kind", word, n] => match n.parse::<u64>() {
                    Ok(n) => by_kind.push((*word, n)),
                    Err(_) => out.push(format!("unreadable verdict line: {line}")),
                },
                ["leak", label, kind, name, plugin, method, place] => out.push(format!(
                    "LEAK: secret '{label}' crossed toward {kind} instance '{name}' (image {plugin}) in table entry {method}, at {place}"
                )),
                _ => out.push(format!("unreadable verdict line: {line}")),
            }
        }
        if seen_planted != Some(planted) {
            out.push(format!(
                "the witness planted {seen_planted:?} secrets; the test wrote {planted}"
            ));
        }
        if planted == 0 {
            out.push("no secret was planted: the run proves nothing".to_string());
        }
        if crossings.is_none_or(|n| n == 0) {
            out.push("no call crossed the interface: the recorder saw nothing".to_string());
        }
        for kind in kinds {
            if !by_kind.iter().any(|(word, n)| word == kind && *n > 0) {
                out.push(format!(
                    "no call crossed toward a {kind} plugin: that kind was not exercised"
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::record::{Place, Recorder, Seen, Who};
    use crate::call::{kinds, Call};
    use busbar_plugin_sdk::types::{Bytes, Slice};

    const PROVIDER_KEY: &[u8] = b"sk-live-planted-7c41d09be2f6a8-upstream-provider-key";
    const RESOLVED: &[u8] = b"resolved-secret-51f0aa93c7de4b12-from-the-vault";
    const SESSION: u64 = (1 << 63) | 7;

    fn who(kind: KindCode, plugin: &'static str, name: &'static str, slot: u32) -> Who<'static> {
        Who {
            kind,
            plugin,
            name,
            instance: u64::from(slot),
            slot,
        }
    }

    fn vault() -> Who<'static> {
        who(KindCode::Secret, "busbar-secret-vault", "vault", 1)
    }
    fn operator_auth() -> Who<'static> {
        who(KindCode::Auth, "busbar-auth-apikey", "operator-auth", 2)
    }
    fn models() -> Who<'static> {
        who(KindCode::Plane, "busbar-plane-models", "models", 3)
    }
    fn http() -> Who<'static> {
        who(KindCode::Transport, "busbar-transport-http", "http", 4)
    }
    fn ranking() -> Who<'static> {
        who(KindCode::Hook, "busbar-hook-ranking", "ranking", 5)
    }

    // Built by hand so tests can exercise malformed/drifted calls directly against the recorder.
    fn cross(rec: &Crossings, to: &Who<'_>, method: u8, session: u64, head: &[u8], blob: &[u8]) {
        let blobs = [Bytes::new(blob)];
        let call = Call::new(0, head, &[], &blobs);
        rec.toward(to, method, &Seen::of(session, &call, &[]));
    }

    fn emit_head(rec: &Crossings, head_bytes: &[u8]) {
        let lent = [Bytes::new(head_bytes)];
        busbar_plugin_sdk::transport::pack::emit(0, 1, 1, 0, 0, Slice::new(&lent), |call| {
            rec.toward(
                &http(),
                kinds::transport::EMIT,
                &Seen::of(SESSION, call, &[]),
            );
        });
    }

    fn honest_run(rec: &Crossings) {
        rec.plant("provider-key", PROVIDER_KEY, &["vault", "operator-auth"]);
        rec.plant("vault-secret", RESOLVED, &["vault"]);
        cross(
            rec,
            &vault(),
            kinds::secret::RESOLVE,
            0,
            &[],
            b"vault://kv/provider",
        );
        cross(
            rec,
            &operator_auth(),
            kinds::auth::OUTBOUND,
            0,
            &[],
            PROVIDER_KEY,
        );
        cross(
            rec,
            &models(),
            kinds::plane::REWRITE,
            SESSION,
            &[],
            b"{\"model\":\"m\"}",
        );
        emit_head(
            rec,
            b"POST /v1/messages HTTP/1.1\r\nhost: provider.example\r\n",
        );
    }

    const KINDS: [KindCode; 4] = [
        KindCode::Secret,
        KindCode::Auth,
        KindCode::Plane,
        KindCode::Transport,
    ];

    #[test]
    fn an_honest_run_is_clean_and_says_what_it_scanned() {
        let rec = Crossings::new();
        honest_run(&rec);
        let verdict = Verdict::of(&rec);
        assert_eq!(verdict.failures(&KINDS), Vec::<String>::new());
        assert_eq!(verdict.crossings, 4);
        assert!(verdict.summary().ends_with("2 secrets planted, 0 leaks"));
    }

    #[test]
    #[should_panic(
        expected = "LEAK: secret 'provider-key' crossed toward transport instance 'http'"
    )]
    fn a_provider_credential_handed_to_a_transport_fails_the_run() {
        let rec = Crossings::new();
        honest_run(&rec);
        let mut head = b"POST /v1/messages HTTP/1.1\r\nx-api-key: ".to_vec();
        head.extend_from_slice(PROVIDER_KEY);
        emit_head(&rec, &head);
        Verdict::of(&rec).require_clean(&KINDS);
    }

    #[test]
    fn a_resolved_secret_handed_to_a_plane_or_a_hook_fails_the_run() {
        let rec = Crossings::new();
        honest_run(&rec);
        cross(
            &rec,
            &models(),
            kinds::plane::REWRITE,
            SESSION,
            &[],
            RESOLVED,
        );
        busbar_plugin_sdk::hook::pack::on(0, 1, Bytes::new(RESOLVED), |call| {
            rec.toward(&ranking(), kinds::hook::ON, &Seen::of(0, call, &[]));
        });
        let verdict = Verdict::of(&rec);
        let failures = verdict.failures(&KINDS);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures.iter().all(|line| line.contains("'vault-secret'")));
        assert!(
            failures
                .iter()
                .all(|line| !line.contains("51f0aa93c7de4b12")),
            "a failure line never prints the secret"
        );
        assert!(verdict
            .leaks
            .iter()
            .all(|leak| leak.place == Place::Blob(0)));
    }

    #[test]
    fn a_secret_given_back_to_a_non_owner_in_a_resume_fails_the_run() {
        let rec = Crossings::new();
        honest_run(&rec);
        rec.resumed(3, PROVIDER_KEY);
        let verdict = Verdict::of(&rec);
        assert_eq!(verdict.leaks.len(), 1);
        assert_eq!(verdict.leaks[0].place, Place::Resume);
        assert_eq!(&*verdict.leaks[0].name, "models");
    }

    #[test]
    fn a_run_that_planted_nothing_or_missed_a_kind_is_a_failure() {
        let rec = Crossings::new();
        cross(&rec, &models(), kinds::plane::REWRITE, SESSION, &[], b"{}");
        let failures = Verdict::of(&rec).failures(&KINDS);
        assert!(failures
            .iter()
            .any(|line| line.starts_with("no secret was planted")));
        assert!(failures
            .iter()
            .any(|line| line.contains("toward a transport plugin")));
        assert!(Verdict::of(&Crossings::new())
            .failures(&[])
            .iter()
            .any(|line| line.starts_with("no call crossed")));
    }

    #[test]
    fn a_call_that_drifts_from_the_method_table_fails_the_run() {
        let rec = Crossings::new();
        honest_run(&rec);
        cross(&rec, &models(), kinds::plane::PIECE, 0, &[], b"chunk");
        let failures = Verdict::of(&rec).failures(&KINDS);
        assert_eq!(
            failures,
            ["SHAPE: plane piece (slot 2): called with no session token; the method runs on a session"]
        );
    }

    fn witnessed(leak: bool) -> Verdict {
        let rec = Crossings::new();
        rec.plant("provider-key", PROVIDER_KEY, &["vault"]);
        if leak {
            emit_head(&rec, PROVIDER_KEY);
        } else {
            emit_head(&rec, b"GET / HTTP/1.1\r\n");
        }
        Verdict::of(&rec)
    }

    #[test]
    fn a_clean_verdict_reads_back_clean() {
        let text = witnessed(false).to_text();
        assert_eq!(
            Verdict::failures_of_text(&text, 1, &["transport"]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_leak_survives_the_file_and_the_file_holds_no_secret() {
        let text = witnessed(true).to_text();
        let failures = Verdict::failures_of_text(&text, 1, &["transport"]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0]
            .starts_with("LEAK: secret 'provider-key' crossed toward transport instance 'http'"));
        assert!(!text.contains("7c41d09be2f6a8"));
        assert!(!text.contains(&hex::encode(PROVIDER_KEY)));
    }

    #[test]
    fn a_drift_survives_the_file() {
        let rec = Crossings::new();
        rec.plant("provider-key", PROVIDER_KEY, &["vault"]);
        cross(&rec, &http(), kinds::transport::EMIT, SESSION, &[], b"x");
        let text = Verdict::of(&rec).to_text();
        let failures = Verdict::failures_of_text(&text, 1, &["transport"]);
        assert_eq!(
            failures,
            ["SHAPE: transport emit (slot 2): the head is 0 bytes; the table says 24"]
        );
    }

    #[test]
    fn a_verdict_that_planted_less_than_the_test_wrote_is_a_failure() {
        let text = witnessed(false).to_text();
        assert!(Verdict::failures_of_text(&text, 2, &["transport"])
            .iter()
            .any(|line| line.starts_with("the witness planted Some(1) secrets")));
    }

    #[test]
    fn an_empty_or_garbled_file_is_a_failure_never_a_pass() {
        assert!(!Verdict::failures_of_text("", 1, &[]).is_empty());
        assert!(
            Verdict::failures_of_text("planted\t1\ncrossings\t5\nnonsense\n", 1, &[])
                .iter()
                .any(|line| line.starts_with("unreadable verdict line"))
        );
        assert!(
            Verdict::failures_of_text("planted\t1\ncrossings\t5\n", 1, &["auth"])
                .iter()
                .any(|line| line.contains("toward a auth plugin"))
        );
    }

    #[test]
    fn a_plant_line_is_label_hex_owners() {
        assert_eq!(
            plant_line("k", b"\x01\xff", &["vault", "operator-auth"]),
            "k\t01ff\tvault,operator-auth\n"
        );
    }
}
