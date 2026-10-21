// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side caller identity, instance limits, and transport-security verdict.

use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::types::KindCode;

pub type BoxFut<'a, T> = core::pin::Pin<Box<dyn core::future::Future<Output = T> + Send + 'a>>;

/// Host call stack of active instance IDs (max depth 4, innermost last) for cycle detection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallStack {
    pub ids: [u64; 4],
    pub depth: u8,
}
impl CallStack {
    pub fn contains(&self, instance: u64) -> bool {
        let depth = usize::from(self.depth).min(self.ids.len());
        self.ids.iter().take(depth).any(|&id| id == instance)
    }
    pub fn push(self, instance: u64) -> Option<CallStack> {
        let mut next = self;
        let slot = next.ids.get_mut(usize::from(self.depth))?;
        *slot = instance;
        next.depth = self.depth.checked_add(1)?;
        Some(next)
    }
}

/// Core-owned caller identity borrowed per call (`Copy`, zero refcount RMWs); never exposed to plugins.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    /// Verified stamp name keying record namespace, custody, quota, audit, and egress profile.
    pub plugin: &'a str,
    pub kind: KindCode,
    /// Configured instance name stable across restarts; durable state is keyed by `(plugin, name)`.
    pub name: &'a str,
    /// Ephemeral runtime instance ID for in-memory tables (never persisted).
    pub instance: u64,
    pub slot: u32,
    /// Process-unique non-zero host chain ID assigned by `Driver::new` (`0` for sync calls).
    pub chain: u64,
    pub deadline: Instant,
    pub stack: CallStack,
    pub out_of_process: bool,
    /// Monotonic clock reading in ns (`0` if unset; callers must fall back to a fresh reading).
    pub mono_ns: u64,
    pub limits: InstanceLimits,
}

impl Caller<'_> {
    /// Returns `self.mono_ns` if non-zero, else calls `fresh()`.
    #[must_use]
    pub fn reading(&self, fresh: impl FnOnce() -> u64) -> u64 {
        if self.mono_ns == 0 {
            fresh()
        } else {
            self.mono_ns
        }
    }
}

/// Mints a process-unique non-zero host chain ID `(thread_ordinal << 32) | local_counter`.
///
/// Acquires an ordinal once per thread (and on `u32::MAX` wrap) via `Relaxed` `fetch_add`; steady-state calls are thread-local only.
pub fn next_chain() -> u64 {
    let mut ord = ORDINAL.get();
    let mut n = COUNTER.get();
    if ord == 0 || n == u32::MAX {
        ord = ORDINALS.fetch_add(1, Ordering::Relaxed);
        debug_assert!(ord < 1 << 32, "chain-id thread ordinals exhausted");
        ORDINAL.set(ord);
        n = 0;
    }
    COUNTER.set(n + 1);
    (ord << 32) | u64::from(n)
}

static ORDINALS: AtomicU64 = AtomicU64::new(1);

std::thread_local! {
    static ORDINAL: Cell<u64> = const { Cell::new(0) };
    static COUNTER: Cell<u32> = const { Cell::new(0) };
}

/// Core-owned per-instance limits (`0` means kind default; stripped from plugin config bags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstanceLimits {
    pub timeout_ms: u32,
    pub connect_timeout_ms: u32,
    pub max_inflight: u32,
    pub accept: Accept,
}

/// Opt-in insecure transport bitmask (`0` = verified TLS only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accept(pub u8);
impl Accept {
    pub const PLAINTEXT: u8 = 1;
    pub const UNVERIFIED_TLS: u8 = 2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Verify,
    WaiveVerify,
    Plain,
    Refuse,
}

/// Evaluates transport-security policy for `(accept, tls, dest)` with fail-closed defaults and no loopback/unix exemptions.
pub fn transport_verdict(accept: Accept, tls: u32, dest: &str) -> Verdict {
    use crate::need::need_flag::{TLS_INBAND, TLS_MASK, TLS_NONE};
    let mode = tls & TLS_MASK;
    if mode > TLS_INBAND {
        return Verdict::Refuse;
    }
    let names = |prefix: &str| {
        dest.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    };
    // The dest's own form decides first: a unix socket carries no TLS, and a FETCH URL's scheme is its mode.
    let secured = if names("unix:") || names("http://") {
        false
    } else {
        names("https://") || mode != TLS_NONE
    };
    match (secured, accept.0) {
        (true, a) if a & Accept::UNVERIFIED_TLS != 0 => Verdict::WaiveVerify,
        (true, _) => Verdict::Verify,
        (false, a) if a & Accept::PLAINTEXT != 0 => Verdict::Plain,
        (false, _) => Verdict::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{Accept, Verdict, transport_verdict};
    use crate::need::need_flag::{TLS_INBAND, TLS_MASK, TLS_MUTUAL, TLS_NONE, TLS_REQUIRED};

    const VERIFIED_ONLY: Accept = Accept(0);
    const PLAINTEXT: Accept = Accept(Accept::PLAINTEXT);
    const UNVERIFIED: Accept = Accept(Accept::UNVERIFIED_TLS);
    const BOTH: Accept = Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS);

    #[test]
    fn transport_verdict_truth_table() {
        let dest = "db.internal:5432";
        for tls in [TLS_REQUIRED, TLS_MUTUAL, TLS_INBAND] {
            assert_eq!(
                transport_verdict(VERIFIED_ONLY, tls, dest),
                Verdict::Verify,
                "{tls}"
            );
            assert_eq!(
                transport_verdict(PLAINTEXT, tls, dest),
                Verdict::Verify,
                "{tls}"
            );
            assert_eq!(
                transport_verdict(UNVERIFIED, tls, dest),
                Verdict::WaiveVerify,
                "{tls}"
            );
            assert_eq!(
                transport_verdict(BOTH, tls, dest),
                Verdict::WaiveVerify,
                "{tls}"
            );
        }
        assert_eq!(
            transport_verdict(VERIFIED_ONLY, TLS_NONE, dest),
            Verdict::Refuse
        );
        assert_eq!(
            transport_verdict(UNVERIFIED, TLS_NONE, dest),
            Verdict::Refuse
        );
        assert_eq!(transport_verdict(PLAINTEXT, TLS_NONE, dest), Verdict::Plain);
        assert_eq!(transport_verdict(BOTH, TLS_NONE, dest), Verdict::Plain);
    }

    #[test]
    fn transport_verdict_has_no_loopback_or_unix_exemption() {
        for dest in [
            "127.0.0.1:5432",
            "[::1]:5432",
            "localhost:6379",
            "unix:/run/example/.s.example.5432",
        ] {
            assert_eq!(
                transport_verdict(VERIFIED_ONLY, TLS_NONE, dest),
                Verdict::Refuse,
                "{dest}"
            );
            assert_eq!(
                transport_verdict(UNVERIFIED, TLS_NONE, dest),
                Verdict::Refuse,
                "{dest}"
            );
            assert_eq!(
                transport_verdict(PLAINTEXT, TLS_NONE, dest),
                Verdict::Plain,
                "{dest}"
            );
        }
        let unix = "unix:/run/example.sock";
        assert_eq!(
            transport_verdict(VERIFIED_ONLY, TLS_REQUIRED, unix),
            Verdict::Refuse
        );
        assert_eq!(
            transport_verdict(UNVERIFIED, TLS_REQUIRED, unix),
            Verdict::Refuse
        );
        assert_eq!(
            transport_verdict(PLAINTEXT, TLS_REQUIRED, unix),
            Verdict::Plain
        );
    }

    #[test]
    fn transport_verdict_judges_a_fetch_url_by_its_scheme() {
        for url in [
            "http://vault.internal:8200/v1/x",
            "HTTP://127.0.0.1:4318/v1/traces",
        ] {
            for tls in [TLS_NONE, TLS_REQUIRED] {
                assert_eq!(
                    transport_verdict(VERIFIED_ONLY, tls, url),
                    Verdict::Refuse,
                    "{url}"
                );
                assert_eq!(
                    transport_verdict(UNVERIFIED, tls, url),
                    Verdict::Refuse,
                    "{url}"
                );
                assert_eq!(
                    transport_verdict(PLAINTEXT, tls, url),
                    Verdict::Plain,
                    "{url}"
                );
            }
        }
        for url in [
            "https://vault.internal:8200/v1/x",
            "HTTPS://collector:4318/",
        ] {
            for tls in [TLS_NONE, TLS_REQUIRED] {
                assert_eq!(
                    transport_verdict(VERIFIED_ONLY, tls, url),
                    Verdict::Verify,
                    "{url}"
                );
                assert_eq!(
                    transport_verdict(PLAINTEXT, tls, url),
                    Verdict::Verify,
                    "{url}"
                );
                assert_eq!(
                    transport_verdict(UNVERIFIED, tls, url),
                    Verdict::WaiveVerify,
                    "{url}"
                );
            }
        }
    }

    /// Fail closed: a TLS mode the interface does not define is refused under any acceptance; bits
    /// above the mode nibble (the egress class in 16..=19) do not change the mode.
    #[test]
    fn transport_verdict_refuses_an_undefined_tls_mode() {
        for tls in TLS_INBAND + 1..=TLS_MASK {
            for dest in ["db.internal:5432", "https://h/", "unix:/s"] {
                assert_eq!(
                    transport_verdict(BOTH, tls, dest),
                    Verdict::Refuse,
                    "{tls} {dest}"
                );
            }
        }
        let egress = 2 << 16;
        assert_eq!(
            transport_verdict(VERIFIED_ONLY, TLS_REQUIRED | egress, "h:1"),
            Verdict::Verify
        );
        assert_eq!(
            transport_verdict(VERIFIED_ONLY, TLS_NONE | egress, "h:1"),
            Verdict::Refuse
        );
    }
}

#[cfg(test)]
mod stack_tests {
    use super::*;

    #[test]
    fn a_stack_holds_four_ids_and_refuses_a_fifth() {
        let mut stack = CallStack::default();
        assert!(
            !stack.contains(0),
            "an empty stack holds nothing, not even id 0"
        );
        for id in 1..=4 {
            stack = stack.push(id).expect("room for four");
            assert!(stack.contains(id));
        }
        assert_eq!(stack.depth, 4);
        assert_eq!(stack.ids, [1, 2, 3, 4]);
        assert!(stack.push(5).is_none(), "depth 4 is full");
        assert!(!stack.contains(5));
    }

    #[test]
    fn contains_reads_only_the_live_depth() {
        let stack = CallStack {
            ids: [7, 8, 9, 10],
            depth: 2,
        };
        assert!(stack.contains(7) && stack.contains(8));
        assert!(
            !stack.contains(9) && !stack.contains(10),
            "ids past depth are dead"
        );
        let corrupt = CallStack {
            ids: [1, 2, 3, 4],
            depth: 200,
        };
        assert!(corrupt.contains(4), "a depth past 4 reads as 4");
        assert!(corrupt.push(5).is_none());
    }

    #[test]
    fn chain_ids_are_never_zero_and_never_repeat_on_a_thread() {
        let first = next_chain();
        let second = next_chain();
        assert_ne!(first, 0);
        assert_ne!(first, second);
        assert_eq!(first >> 32, second >> 32, "one ordinal per thread");
        assert_eq!(second, first + 1);
    }

    #[test]
    fn chain_ids_never_collide_across_threads() {
        let ids: Vec<Vec<u64>> = (0..8)
            .map(|_| std::thread::spawn(|| (0..1_000).map(|_| next_chain()).collect::<Vec<_>>()))
            .map(|t| t.join().expect("thread"))
            .collect();
        let mut all: Vec<u64> = ids.into_iter().flatten().collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n, "every chain id is unique");
        assert!(
            all.iter().all(|&id| id >> 32 != 0),
            "every id carries a non-zero ordinal"
        );
    }

    #[test]
    fn a_wrapping_counter_takes_a_fresh_ordinal() {
        let before = next_chain();
        COUNTER.set(u32::MAX - 1);
        let last = next_chain();
        assert_eq!(last, ((before >> 32) << 32) | u64::from(u32::MAX - 1));
        let wrapped = next_chain();
        assert_ne!(wrapped >> 32, before >> 32, "a fresh ordinal");
        assert_eq!(wrapped & 0xFFFF_FFFF, 0);
    }
}
