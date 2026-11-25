// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DIAGNOSTIC (LOADSMOKE-DIAG): remove in the round that fixes the cause of the load smoke's memory
//! growth. It judges nothing: it only names, in the failure text of the load smoke's memory bound,
//! the allocation sites whose live bytes grew in the node between the warm reading and the end of
//! load.
//!
//! The node is a child process (the test-built `busbar`), so a profiler in this test process would
//! see nothing of its heap. The node's own allocator does the recording: jemalloc's heap profiler,
//! compiled into the TEST-BUILT binary only (`tikv-jemallocator/profiling` is a Linux-gnu
//! dev-dependency feature of busbar-default; `cargo build --release --bin busbar` builds no
//! dev-dependency, so the shipped allocator is unchanged) and switched on for this node alone by its
//! environment (`_RJEM_MALLOC_CONF`, the profiler options alone). It samples one
//! allocation per [`LG_SAMPLE`] bytes with its backtrace and writes a heap profile every
//! [`LG_INTERVAL`] bytes allocated into a directory of this test. The test reads the newest profile
//! at the warm reading and at the end of load, subtracts them site by site (estimates unsampled as
//! jeprof does), and symbolizes the top sites' frames with binutils `addr2line` against the binary,
//! trimmed to busbar crates.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The allocator's environment variable (tikv-jemalloc-sys builds jemalloc with the `_rjem_` prefix).
const CONF: &str = "_RJEM_MALLOC_CONF";
/// One sample per 2^19 bytes allocated (512 KiB, jemalloc's default).
const LG_SAMPLE: u32 = 19;
/// One heap profile per 2^25 bytes allocated (32 MiB): the node has written one by the warm
/// reading. At 2^28 the first profile came after it (s40816: "no profile yet"), so the "growth"
/// printed was the whole live heap at the end, boot-time arenas (RequestStore, AuditRing) included.
const LG_INTERVAL: u32 = 25;
/// Heap profiles kept on disk while load runs (older ones are removed).
const KEEP: usize = 3;
/// Sites printed.
const TOP: usize = 10;
/// Busbar frames printed per site.
const FRAMES: usize = 8;
/// How long `addr2line` may run (it runs beside the after-load watch).
const SYMBOLIZE_FOR: Duration = Duration::from_secs(30);

/// Symbolized frames, innermost first: (function, file:line).
type Frames = Vec<(String, String)>;

/// One heap profile the node wrote.
#[derive(Clone)]
struct Dump {
    name: String,
    text: String,
}

/// The heap profiler of one node: its directory, the two profiles read, and the cleaner.
pub struct HeapDiag {
    dir: PathBuf,
    warm: Option<Dump>,
    end: Option<Dump>,
    cleaner: Option<(Arc<AtomicBool>, JoinHandle<()>)>,
}

impl HeapDiag {
    pub fn start() -> HeapDiag {
        let dir = std::env::temp_dir().join(format!(
            "busbar-load-smoke-heap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("the heap profiles' directory");
        HeapDiag {
            dir,
            warm: None,
            end: None,
            cleaner: None,
        }
    }

    /// The node's allocator environment: the profiler's options alone. The test process's own
    /// value (the wipe proofs' decay-off setting) is not carried: the node runs the shipped
    /// allocator settings (e2e_load_smoke_node_runs_the_shipped_allocator_settings).
    pub fn conf(&self) -> (&'static str, String) {
        let prof = format!(
            "prof:true,prof_active:true,lg_prof_sample:{LG_SAMPLE},\
             lg_prof_interval:{LG_INTERVAL},prof_prefix:{}/jeprof",
            self.dir.display()
        );
        (CONF, prof)
    }

    /// At the warm reading: keep the newest profile, then remove older ones while load runs.
    pub fn mark_warm(&mut self) {
        self.warm = newest(&self.dir);
        let stop = Arc::new(AtomicBool::new(false));
        let (dir, flag) = (self.dir.clone(), Arc::clone(&stop));
        let cleaner = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                for (_, path) in dumps(&dir).into_iter().rev().skip(KEEP) {
                    let _ = std::fs::remove_file(path);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        self.cleaner = Some((stop, cleaner));
    }

    /// At the end-of-load reading: keep the newest profile and stop the cleaner.
    pub fn mark_end(&mut self) {
        self.end = newest(&self.dir);
        self.stop_cleaner();
    }

    fn stop_cleaner(&mut self) {
        if let Some((stop, cleaner)) = self.cleaner.take() {
            stop.store(true, Ordering::Relaxed);
            let _ = cleaner.join();
        }
    }

    /// The report, computed on its own thread (it runs beside the after-load watch).
    pub fn report(
        &self,
        pid: u32,
        exe: &str,
        resident_growth: u64,
        log: String,
    ) -> JoinHandle<String> {
        let (warm, end, dir, exe) = (
            self.warm.clone(),
            self.end.clone(),
            self.dir.clone(),
            exe.to_owned(),
        );
        let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
        let node_conf = environ
            .split(|byte| *byte == 0)
            .find_map(|entry| entry.strip_prefix(format!("{CONF}=").as_bytes()))
            .map_or_else(
                || "(unset)".to_owned(),
                |value| String::from_utf8_lossy(value).into_owned(),
            );
        std::thread::spawn(move || {
            let mut out = format!(
                "\nHEAP DIAG (LOADSMOKE-DIAG, test-only; remove in the round that fixes the cause): \
                 the node's jemalloc heap profile, 1 sample per {} KiB, estimates unsampled\n  \
                 node {CONF}={node_conf}\n",
                (1u64 << LG_SAMPLE) / 1024
            );
            out.push_str(&analyse(
                warm.as_ref(),
                end.as_ref(),
                &dir,
                &exe,
                resident_growth,
                &log,
            ));
            out
        })
    }
}

impl Drop for HeapDiag {
    fn drop(&mut self) {
        self.stop_cleaner();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The heap profiles in `dir`, oldest first: (sequence number, path). jemalloc names them
/// `jeprof.<pid>.<seq>.i<iseq>.heap`.
fn dumps(dir: &Path) -> Vec<(u64, PathBuf)> {
    let mut found: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(".heap") {
                        return None;
                    }
                    let seq = name.split('.').nth(2)?.parse::<u64>().ok()?;
                    Some((seq, entry.path()))
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// The newest whole heap profile in `dir` (its mapped-library section, written last, is present).
fn newest(dir: &Path) -> Option<Dump> {
    dumps(dir).into_iter().rev().find_map(|(_, path)| {
        let text = std::fs::read_to_string(&path).ok()?;
        text.contains("\nMAPPED_LIBRARIES:\n").then(|| Dump {
            name: path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            text,
        })
    })
}

/// A parsed heap profile: its sample period and each backtrace's live (objects, bytes), sampled.
struct Profile {
    period: f64,
    sites: BTreeMap<Vec<u64>, (u64, u64)>,
}

fn parse(text: &str) -> Profile {
    let period = text
        .lines()
        .next()
        .and_then(|head| head.strip_prefix("heap_v2/"))
        .and_then(|period| period.trim().parse::<f64>().ok())
        .unwrap_or((1u64 << LG_SAMPLE) as f64);
    let mut sites: BTreeMap<Vec<u64>, (u64, u64)> = BTreeMap::new();
    let mut pending: Option<Vec<u64>> = None;
    for line in text.lines() {
        if line.starts_with("MAPPED_LIBRARIES:") {
            break;
        }
        if let Some(frames) = line.strip_prefix('@') {
            pending = Some(
                frames
                    .split_whitespace()
                    .filter_map(|frame| {
                        u64::from_str_radix(frame.trim_start_matches("0x"), 16).ok()
                    })
                    .collect(),
            );
            continue;
        }
        let Some(counts) = line.trim_start().strip_prefix("t*:") else {
            continue;
        };
        let Some(stack) = pending.take() else {
            continue;
        };
        // `t*: <live objects>: <live bytes> [<accumulated objects>: <accumulated bytes>]`
        let mut numbers = counts
            .split(|c: char| c == ':' || c == '[' || c == ']' || c.is_whitespace())
            .filter_map(|part| part.parse::<u64>().ok());
        let (objects, bytes) = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
        let site = sites.entry(stack).or_default();
        site.0 += objects;
        site.1 += bytes;
    }
    Profile { period, sites }
}

/// jeprof's unsampling of a heap_v2 site: each sample stands for 1 / (1 - e^(-size / period)).
fn estimate(objects: u64, bytes: u64, period: f64) -> f64 {
    if objects == 0 || bytes == 0 {
        return 0.0;
    }
    let size = bytes as f64 / objects as f64;
    bytes as f64 / (1.0 - (-size / period).exp())
}

fn mib(bytes: f64) -> f64 {
    bytes / (1024.0 * 1024.0)
}

/// The binary's load bias and its mapped range, from a profile's mapped-library section.
fn exe_mapping(text: &str, exe: &str) -> Option<(u64, u64, u64)> {
    let name = Path::new(exe).file_name()?.to_str()?;
    let maps = text.split("\nMAPPED_LIBRARIES:\n").nth(1)?;
    let (mut bias, mut low, mut high) = (None, u64::MAX, 0u64);
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let path = fields[5..].join(" ");
        let path = path.trim_end_matches(" (deleted)");
        if Path::new(path).file_name().and_then(|file| file.to_str()) != Some(name) {
            continue;
        }
        let (start, stop) = fields[0].split_once('-')?;
        let (start, stop) = (
            u64::from_str_radix(start, 16).ok()?,
            u64::from_str_radix(stop, 16).ok()?,
        );
        if u64::from_str_radix(fields[2], 16).ok()? == 0 && bias.is_none() {
            bias = Some(start);
        }
        low = low.min(start);
        high = high.max(stop);
    }
    // A position-independent binary (ELF type 3) is relocated by its first mapping's start; a fixed
    // one (type 2) is not.
    let mut head = [0u8; 18];
    let fixed = std::fs::File::open(exe)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut head))
        .is_ok()
        && u16::from_le_bytes([head[16], head[17]]) == 2;
    Some((if fixed { 0 } else { bias? }, low, high))
}

/// The frames `addr2line` gives each binary-relative address: (function, file:line), innermost
/// first. Empty when it is absent, fails or overruns.
fn symbolize(exe: &str, dir: &Path, addresses: &BTreeSet<u64>) -> (BTreeMap<u64, Frames>, String) {
    let mut table = BTreeMap::new();
    if addresses.is_empty() {
        return (table, String::new());
    }
    let out_path = dir.join("addr2line.out");
    let mut note = String::new();
    for tool in ["addr2line", "llvm-addr2line"] {
        let Ok(out) = std::fs::File::create(&out_path) else {
            return (table, "cannot write the symbolizer's output".to_owned());
        };
        let spawned = Command::new(tool)
            .args(["-a", "-f", "-C", "-i", "-e", exe])
            .args(addresses.iter().map(|address| format!("{address:#x}")))
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(why) => {
                note.push_str(&format!("{tool}: {why}; "));
                continue;
            }
        };
        let deadline = Instant::now() + SYMBOLIZE_FOR;
        let finished = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    note.push_str(&format!("{tool}: over {SYMBOLIZE_FOR:?}, killed"));
                    return (table, note);
                }
            }
        };
        if !finished {
            continue;
        }
        let text = std::fs::read_to_string(&out_path).unwrap_or_default();
        let mut current: Option<u64> = None;
        let mut function: Option<String> = None;
        for line in text.lines() {
            if let Some(hex) = line.strip_prefix("0x") {
                current = u64::from_str_radix(hex.trim(), 16).ok();
                function = None;
                continue;
            }
            let Some(address) = current else {
                continue;
            };
            match function.take() {
                None => function = Some(line.trim().to_owned()),
                Some(name) => table
                    .entry(address)
                    .or_insert_with(Vec::new)
                    .push((name, line.trim().to_owned())),
            }
        }
        return (table, String::new());
    }
    (table, note)
}

/// A backtrace's binary-relative call addresses (a return address less one; the leaf frame as it
/// is), `None` for a frame outside the binary.
fn relative(stack: &[u64], mapping: Option<(u64, u64, u64)>) -> Vec<Option<u64>> {
    stack
        .iter()
        .enumerate()
        .map(|(at, address)| {
            let address = if at == 0 {
                *address
            } else {
                address.saturating_sub(1)
            };
            let (bias, low, high) = mapping?;
            if (low..high).contains(&address) {
                address.checked_sub(bias)
            } else {
                None
            }
        })
        .collect()
}

/// A source location trimmed to the busbar part of its path.
fn trim_location(location: &str) -> String {
    match location.rfind("/busbar") {
        Some(at) => location[at + 1..].to_owned(),
        None => location.to_owned(),
    }
}

/// Whether a frame is busbar's own code (a busbar crate's source, not std or a registry crate).
fn is_busbar(function: &str, location: &str) -> bool {
    if location.starts_with("??") {
        return function.starts_with("busbar_") || function.starts_with("<busbar_");
    }
    location.contains("busbar")
        && !location.contains("/rustc/")
        && !location.contains("/registry/")
        && !location.contains("/rustlib/")
}

/// Whether a frame is the allocator's own (jemalloc, its profiler, the Rust allocation shims).
fn is_allocator(function: &str) -> bool {
    [
        "_rjem",
        "je_",
        "jemalloc",
        "prof_",
        "__rust_",
        "__rdl_",
        "__rg_",
        "alloc::alloc::",
    ]
    .iter()
    .any(|part| function.contains(part))
}

fn analyse(
    warm: Option<&Dump>,
    end: Option<&Dump>,
    dir: &Path,
    exe: &str,
    resident_growth: u64,
    log: &str,
) -> String {
    let Some(end) = end else {
        let jemalloc: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("<jemalloc>"))
            .take(5)
            .collect();
        return format!(
            "  no heap profile was written (is jemalloc's profiler compiled into this binary? the \
             tikv-jemallocator `profiling` dev-dependency feature); the node's allocator lines: \
             {jemalloc:?}\n"
        );
    };
    let after = parse(&end.text);
    let before = warm.map(|warm| parse(&warm.text));
    let total = |profile: &Profile| -> f64 {
        profile
            .sites
            .values()
            .map(|(objects, bytes)| estimate(*objects, *bytes, profile.period))
            .sum()
    };
    let (live_before, live_after) = (before.as_ref().map_or(0.0, total), total(&after));
    let mut out = format!(
        "  live heap {:.1} MiB at {} (the newest profile at the warm reading), {:.1} MiB at {} (end \
         of load): live +{:.1} MiB against resident +{:.1} MiB (live growth well under resident \
         growth = pages kept by the allocator, not a live leak)\n",
        mib(live_before),
        warm.map_or("(no profile yet)", |warm| warm.name.as_str()),
        mib(live_after),
        end.name,
        mib(live_after - live_before),
        mib(resident_growth as f64)
    );
    let mut growth: Vec<(f64, f64, u64, &Vec<u64>)> = after
        .sites
        .iter()
        .map(|(stack, (objects, bytes))| {
            let now = estimate(*objects, *bytes, after.period);
            let then = before.as_ref().map_or(0.0, |before| {
                before.sites.get(stack).map_or(0.0, |(objects, bytes)| {
                    estimate(*objects, *bytes, before.period)
                })
            });
            (now - then, now, *objects, stack)
        })
        .filter(|(grew, ..)| *grew > 0.0)
        .collect();
    growth.sort_by(|a, b| b.0.total_cmp(&a.0));
    growth.truncate(TOP);

    // Binary-relative call addresses (a return address less one, the leaf frame as it is).
    let mapping = exe_mapping(&end.text, exe);
    let wanted: BTreeSet<u64> = growth
        .iter()
        .flat_map(|(.., stack)| relative(stack, mapping))
        .flatten()
        .collect();
    let (symbols, note) = symbolize(exe, dir, &wanted);
    if mapping.is_none() {
        out.push_str(&format!(
            "  the binary {exe} is not in the profile's mapped libraries\n"
        ));
    }
    if !note.is_empty() {
        out.push_str(&format!("  frames unsymbolized: {note}\n"));
    }
    out.push_str(&format!(
        "  top {} sites by live growth (warm profile -> end profile):\n",
        growth.len()
    ));
    for (rank, (grew, now, samples, stack)) in growth.iter().enumerate() {
        let frames: Frames = relative(stack, mapping)
            .into_iter()
            .flat_map(|address| match address {
                Some(address) => symbols
                    .get(&address)
                    .cloned()
                    .unwrap_or_else(|| vec![("?".to_owned(), format!("busbar+{address:#x}"))]),
                None => vec![("?".to_owned(), "outside the binary".to_owned())],
            })
            .collect();
        let leaf = frames
            .iter()
            .find(|(function, _)| !is_allocator(function) && function != "?")
            .map_or_else(
                || "?".to_owned(),
                |(function, location)| format!("{function} at {}", trim_location(location)),
            );
        out.push_str(&format!(
            "  #{} +{:.1} MiB (live {:.1} MiB at the end, {samples} samples) allocated in {leaf}\n",
            rank + 1,
            mib(*grew),
            mib(*now)
        ));
        let own: Vec<&(String, String)> = frames
            .iter()
            .filter(|(function, location)| is_busbar(function, location))
            .take(FRAMES)
            .collect();
        let shown: Vec<&(String, String)> = if own.is_empty() {
            frames.iter().take(FRAMES).collect()
        } else {
            own
        };
        for (function, location) in shown {
            let function: String = function.chars().take(160).collect();
            out.push_str(&format!(
                "      {} :: {function}\n",
                trim_location(location)
            ));
        }
    }
    out
}
