// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings-bag custody of a whole check + open (PT2a H-engine-loader-wipe, W-ADV-WIPE B1/H3): a password the
//! operator wrote inside a settings URL rides through core's REAL config binder (busbar-kernel `Binder`), the
//! loader's check (the operator-reach judgement reads the URL's host at a `fetch` position) and open, and after the
//! instance, the registry and the binder are gone no block freed in the scope holds it, in any of the forms a copy
//! could take (as written, a 12-byte fragment, hex, base64, and for an escaped bag the escaped spelling too).
//!
//! - The fixture never reads its config: its check states a hardcoded `https://hooks.example/in` FETCH endpoint,
//!   so a copy the plugin makes cannot be counted as core's (H3a).
//! - Every block the scope allocated is also freed and scanned in it (H3b): the flow runs once unarmed first, so
//!   process-wide statics exist before the armed run, and the armed run asserts no net live bytes.
//! - Stack cells (a parser's chunk buffer, a UTF-8 encoding cell) are not observable by an allocation watch; that
//!   gap is stated, not tested (H3d).
//!
//! Its own binary: the allocation watch is its global allocator. No `unsafe`.
#![forbid(unsafe_code)]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
use busbar_contract::secret_ref::Sugars;
use busbar_contract::secure::SecureVec;
use busbar_kernel::plugin_config::Binder;
use busbar_plugin_loader::instance::{ErrorBook, SlotRecord};
use busbar_plugin_sdk::ffi::test_watch::{Freed, Watch};
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::binder::ConfigBinder;

#[global_allocator]
static WATCH: Watch = Watch::new();

/// The password the operator wrote; only this test's wiping buffers spell it on the heap.
const CANARY: &[u8] = b"loader-bag-canary-6d2f80b4a19e7c53";
/// The same password as an escaped bag spells it (`c` is `c`).
const ESCAPED: &[u8] = b"loader-bag-\\u0063anary-6d2f80b4a19e7c53";
/// Its forms a transformed copy would hold.
const FRAGMENT: &[u8] = b"canary-6d2f8";
const HEX: &[u8] = b"6c6f616465722d6261672d63616e6172792d36643266383062346131396537633533";
const BASE64: &[u8] = b"bG9hZGVyLWJhZy1jYW5hcnktNmQyZjgwYjRhMTllN2M1Mw";

mod fixture {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints};

    /// A hook whose settings carry a webhook URL at `/url` (a declared `fetch` position) and whose check states that
    /// endpoint from a constant: it never reads the config bytes it is handed.
    pub struct UrlHook;

    impl busbar_plugin_sdk::plugin::Open for UrlHook {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(UrlHook)
        }

        fn check(_h: &Host, _config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch(
                "https://hooks.example/in",
                busbar_plugin_sdk::need::egress::LOOPBACK_ALLOWED,
            );
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#)
                .endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, "/url");
        }
    }

    impl busbar_plugin_sdk::Hook for UrlHook {}

    busbar_plugin_sdk::plugin!(Hook, UrlHook, name: "fixture-url-hook");
}

/// A hook like `fixture::UrlHook` whose `open` holds its entry for 350 ms once `SLOW` is set: long enough for the
/// process watchdog (one tick every 100 ms, its own thread) to see the entry running and read its slot.
mod slow_fixture {
    use std::sync::atomic::{AtomicBool, Ordering};

    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints};

    /// Set after the unarmed run: only the armed run's `open` is slow.
    pub static SLOW: AtomicBool = AtomicBool::new(false);

    pub struct SlowHook;

    impl busbar_plugin_sdk::plugin::Open for SlowHook {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            if SLOW.load(Ordering::SeqCst) {
                // Fifteen 100 ms ticks: ample for a slow runner (nextest runs each test in its own
                // process, so no other test allocates in this scope).
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
            Ok(SlowHook)
        }

        fn check(_h: &Host, _config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch(
                "https://hooks.example/in",
                busbar_plugin_sdk::need::egress::LOOPBACK_ALLOWED,
            );
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#)
                .endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, "/url");
        }
    }

    impl busbar_plugin_sdk::Hook for SlowHook {}

    busbar_plugin_sdk::plugin!(Hook, SlowHook, name: "fixture-slow-url-hook");
}

fn binder() -> Arc<dyn ConfigBinder> {
    let mut sugars = Sugars::default();
    sugars
        .declare(
            "busbar-secret-env",
            &[(REWRITE_SUGAR, "env".into(), "name".into())],
        )
        .expect("one shorthand");
    Arc::new(Binder::new(Arc::new(sugars), Vec::new()))
}

/// `head`, the password, `tail`, in a wiping owner.
fn bag(head: &[u8], password: &[u8], tail: &[u8]) -> SecureVec {
    let mut out = SecureVec::new();
    for part in [head, password, tail] {
        out.extend(part).expect("the bag fits");
    }
    out
}

/// Check, then open, the instance whose settings are `config` on a harness `admit` makes (the test's admission
/// through the real binder); everything dropped.
fn check_and_open(admit: &dyn Fn() -> Harness, password: &[u8]) {
    let h = admit();
    let config = bag(
        br#"{"url":"https://user:"#,
        password,
        br#"@hooks.example/in","label":"x"}"#,
    );
    let spec = h.spec("hooks.web", &config);
    h.check_spec(&spec)
        .unwrap_or_else(|refused| panic!("checks: {refused:?}"));
    drop(
        h.open_spec(&spec)
            .unwrap_or_else(|refused| panic!("opens: {refused:?}")),
    );
    drop(h);
    drop(config);
}

fn assert_clean(freed: Freed, needle: &[u8]) {
    assert_eq!(
        freed.blocks_containing_canary,
        0,
        "a block freed through check + open still held `{}`: {freed:?}",
        String::from_utf8_lossy(needle)
    );
    assert_eq!(
        freed.alloc_bytes.saturating_sub(freed.bytes),
        0,
        "the scope left blocks it allocated live, unscanned: {freed:?}"
    );
}

#[test]
fn a_password_in_a_settings_url_is_in_no_freed_block_after_check_and_open() {
    let admit = || {
        Harness::admit_with_binder(fixture::PLUGIN.plugin(), FakeNeeds::new(), binder())
            .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal}"))
    };
    check_and_open(&admit, CANARY);
    for needle in [CANARY, FRAGMENT, HEX, BASE64] {
        let freed = WATCH.armed(needle, || check_and_open(&admit, CANARY));
        assert_clean(freed, needle);
    }
}

#[test]
fn an_escaped_password_in_a_settings_url_is_in_no_freed_block_after_check_and_open() {
    let admit = || {
        Harness::admit_with_binder(fixture::PLUGIN.plugin(), FakeNeeds::new(), binder())
            .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal}"))
    };
    check_and_open(&admit, ESCAPED);
    for needle in [CANARY, ESCAPED, FRAGMENT] {
        let freed = WATCH.armed(needle, || check_and_open(&admit, ESCAPED));
        assert_clean(freed, needle);
    }
}

/// The process watchdog is not part of the flow: it runs on its own thread for the life of the process and reads
/// slot state, never a config. Its first tick takes its locks (on macOS each `std::sync::Mutex` boxes its pthread
/// mutex on first lock) and its first look at a running entry takes its thread's arc-swap debt node; both live for
/// the process. Neither may land inside a custody scope, where the watch counts every thread (dev pipeline 92096,
/// macos-native: "the scope left blocks it allocated live, unscanned", 2 blocks, the watchdog's tick inside the
/// armed run). Here the armed `open` runs 350 ms, so the watchdog sees the entry running at least once inside the
/// scope: the scope must still end with no block it allocated live.
#[test]
fn the_watchdog_seeing_a_running_entry_leaves_no_block_live_in_the_scope() {
    let admit = || {
        Harness::admit_with_binder(slow_fixture::PLUGIN.plugin(), FakeNeeds::new(), binder())
            .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal}"))
    };
    check_and_open(&admit, CANARY);
    slow_fixture::SLOW.store(true, std::sync::atomic::Ordering::SeqCst);
    let freed = WATCH.armed(CANARY, || check_and_open(&admit, CANARY));
    assert_clean(freed, CANARY);
}

/// A removed secret does not stay in memory until the instance's next rotation, which may never come: the process
/// watchdog frees the snapshots a leased slot's scrub set replaced, wiped, within its ticks. The scope that only
/// waits leaves exactly as many bytes live as the one that frees them itself (`Scrub::reclaim`).
#[test]
fn the_watchdog_frees_a_removed_secret_of_an_idle_instance() {
    let process = busbar_plugin_loader::test_host::shared_process().expect("the process starts");
    let live_after = |leased: bool| {
        let scrub = Arc::new(Scrub::new());
        let _lease = leased.then(|| {
            let record = SlotRecord {
                kind: KindCode::Store,
                name: Arc::from("idle"),
                scrub: Arc::clone(&scrub),
                errors: &ErrorBook::None,
                undeclared_warned: AtomicBool::new(false),
            };
            process.slots().alloc(record, &[0; 64])
        });
        let freed = WATCH.armed(CANARY, || {
            scrub.register(1, &[CANARY]);
            scrub.forget(1);
            if leased {
                std::thread::sleep(std::time::Duration::from_millis(350));
            } else {
                scrub.reclaim();
            }
        });
        assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
        freed.alloc_bytes as i128 - freed.bytes as i128
    };
    // The first run makes what the process keeps.
    live_after(false);
    let reclaimed = live_after(false);
    assert_eq!(
        live_after(true),
        reclaimed,
        "the removed secret's snapshot is still in memory"
    );
}

/// The watchdog's first tick has run when the process resources exist: a scope armed straight after them, spanning
/// two idle ticks, counts no block (on macOS the first tick's lock boxes, otherwise allocated inside whichever
/// custody scope the tick happens to fall in).
#[test]
fn the_watchdog_has_ticked_once_when_the_process_resources_exist() {
    let process = busbar_plugin_loader::test_host::shared_process();
    assert!(process.is_ok(), "the process resources start");
    let freed = WATCH.armed(CANARY, || {
        std::thread::sleep(std::time::Duration::from_millis(250));
    });
    assert_eq!(
        (freed.allocs, freed.alloc_bytes),
        (0, 0),
        "idle watchdog ticks allocate nothing: {freed:?}"
    );
}
