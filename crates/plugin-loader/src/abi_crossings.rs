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

impl_one! {
    impl Verdict {
        pub fn of(crossings: &Crossings) -> Verdict {
            Verdict { planted: crossings.planted(), crossings: crossings.crossings(), bytes: crossings.bytes(), by_kind: KindCode::ALL.map(|kind| crossings.toward_kind(kind)), leaks: crossings.leaks(), drifts: crossings.drifts().iter().map(ToString::to_string).collect() }
        }

        /// Returns one failure message per violation (empty on pass); `kinds` must all be exercised.
        pub fn failures(&self, kinds: &[KindCode]) -> Vec<String> {
            let mut out = Vec::new();
            if self.planted == 0 { out.push("no secret was planted: the run proves nothing".to_string()); }
            if self.crossings == 0 { out.push("no call crossed the interface: the recorder saw nothing".to_string()); }
            for kind in kinds { if self.by_kind[*kind as usize - 1] == 0 { out.push(format!("no call crossed toward a {} plugin: that kind was not exercised", kind.word())); } }
            for drift in &self.drifts { out.push(format!("SHAPE: {drift}")); }
            for leak in &self.leaks { out.push(format!("LEAK: secret '{}' crossed toward {} instance '{}' (image {}) in table entry {}, at {:?}", leak.label, leak.kind.word(), leak.name, leak.plugin, leak.method, leak.place)); }
            out
        }

        pub fn summary(&self) -> String { format!("abi_crossings: {} crossings, {} bytes scanned, {} secrets planted, {} leaks", self.crossings, self.bytes, self.planted, self.leaks.len()) }

        /// Panics with all failures, or prints the summary on pass.
        pub fn require_clean(&self, kinds: &[KindCode]) {
            let failures = self.failures(kinds);
            assert!(failures.is_empty(), "{}\n{}", self.summary(), failures.join("\n"));
            println!("{}", self.summary());
        }
    }
}

/// Env var pointing to the witness plant file (`label\thex\towner,owner` per line).
pub const PLANTS_ENV: &str = "BUSBAR_CROSSING_WITNESS_PLANTS";
/// Env var pointing to the witness verdict output file (atomically replaced).
pub const VERDICT_ENV: &str = "BUSBAR_CROSSING_WITNESS_VERDICT";

impl_one! {
    /// Formats one line of a witness plant file.
    pub fn plant_line(label: &str, secret: &[u8], owners: &[&str]) -> String { format!("{label}\t{}\t{}\n", hex::encode(secret), owners.join(",")) }

    /// Arms the recorder from `PLANTS_ENV` and `VERDICT_ENV` if both are set; fails closed on malformed plant files.
    pub fn arm_from_env() -> Result<bool, String> {
        let (Some(plants), Some(_verdict)) = (std::env::var_os(PLANTS_ENV), std::env::var_os(VERDICT_ENV)) else { return Ok(false); };
        let text = std::fs::read_to_string(&plants).map_err(|e| format!("crossing witness: the plant file cannot be read: {e}"))?;
        let crossings = arm().ok_or("crossing witness: another crossing recorder was installed first")?;
        for (at, line) in text.lines().enumerate() {
            let mut fields = line.split('\t');
            let (Some(label), Some(secret)) = (fields.next(), fields.next()) else { return Err(format!("crossing witness: plant line {} has no secret", at + 1)); };
            let secret = hex::decode(secret).map_err(|_| format!("crossing witness: plant line {} is not hex", at + 1))?;
            let owners: Vec<&str> = fields.next().unwrap_or("").split(',').filter(|owner| !owner.is_empty()).collect();
            if !crossings.plant(label, &secret, &owners) { return Err(format!("crossing witness: plant line {} is shorter than {} bytes", at + 1, record::SHORTEST)); }
        }
        Ok(true)
    }

    /// Atomically flushes the verdict file from the watchdog thread whenever the verdict changes. The whole
    /// verdict is compared: a call is counted before it is scanned, so its leak can follow its count.
    pub fn tick() {
        static WRITTEN: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
        let (Some(crossings), Some(path)) = (ARMED.get(), std::env::var_os(VERDICT_ENV)) else { return; };
        let mut last = WRITTEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Verdict::of(crossings).to_text();
        if *last == now { return; }
        let path = std::path::PathBuf::from(path);
        let mut staged = path.clone().into_os_string();
        staged.push(".part");
        let written = std::fs::write(&staged, &now).and_then(|()| std::fs::rename(&staged, &path));
        if written.is_ok() { *last = now; }
    }
}

impl_one! {
    impl Verdict {
        /// Serializes counts and leaks without including any secret bytes.
        pub fn to_text(&self) -> String {
            use core::fmt::Write as _;
            let mut out = String::new();
            let _ = writeln!(out, "planted\t{}", self.planted);
            let _ = writeln!(out, "crossings\t{}", self.crossings);
            let _ = writeln!(out, "bytes\t{}", self.bytes);
            for kind in KindCode::ALL { let _ = writeln!(out, "kind\t{}\t{}", kind.word(), self.by_kind[kind as usize - 1]); }
            for drift in &self.drifts { let _ = writeln!(out, "drift\t{drift}"); }
            for leak in &self.leaks { let _ = writeln!(out, "leak\t{}\t{}\t{}\t{}\t{}\t{:?}", leak.label, leak.kind.word(), leak.name, leak.plugin, leak.method, leak.place); }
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
                    ["kind", word, n] => match n.parse::<u64>() { Ok(n) => by_kind.push((*word, n)), Err(_) => out.push(format!("unreadable verdict line: {line}")) },
                    ["leak", label, kind, name, plugin, method, place] => out.push(format!("LEAK: secret '{label}' crossed toward {kind} instance '{name}' (image {plugin}) in table entry {method}, at {place}")),
                    _ => out.push(format!("unreadable verdict line: {line}")),
                }
            }
            if seen_planted != Some(planted) { out.push(format!("the witness planted {seen_planted:?} secrets; the test wrote {planted}")); }
            if planted == 0 { out.push("no secret was planted: the run proves nothing".to_string()); }
            if crossings.is_none_or(|n| n == 0) { out.push("no call crossed the interface: the recorder saw nothing".to_string()); }
            for kind in kinds { if !by_kind.iter().any(|(word, n)| word == kind && *n > 0) { out.push(format!("no call crossed toward a {kind} plugin: that kind was not exercised")); } }
            out
        }
    }
}
