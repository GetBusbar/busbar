// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-HEADER (ABI-MIN3-INTERFACE §14): The C header: static asserts, the C fixture's admit arm, the arena arm and
//! the full-table nested arm (rounds 11, 20, 22). The secret-c arm runs in its repo.

// W1-A13: the generator, the compiler step, the C fixture, its C host and the cc job script live with the header
// (busbar-plugin-sdk/tests/c_header/); the cc job runs these arms on every CI target with its own CC.
#[path = "../../busbar-plugin-sdk/tests/c_header/asserts.rs"]
mod asserts;
#[path = "../../busbar-plugin-sdk/tests/c_header/cc.rs"]
pub(crate) mod cc;

/// One `_Static_assert` per size, alignment, offset and constant, read from the Rust items, compiles with the
/// header under `cc -std=c11 -Wall -Werror`; so does the C fixture, built from the header alone.
#[test]
fn the_static_asserts_compile_with_the_header() {
    let file = cc::scratch().join("c_header_asserts.c");
    std::fs::write(&file, asserts::generate()).expect("the assert file is written");
    cc::cc(
        "c_header_asserts.o",
        &[file.to_str().expect("a UTF-8 path")],
        false,
    );
    cc::cc("c_header_fixture.o", &["fixture.c"], false);
}

/// The C fixture built from the header alone as a shared library for this host (its stamp's `target` is the
/// host's `<arch>-<os>-<env>`), with the same compiler and flags as `cc`, plus `-shared -fPIC`.
#[cfg(unix)]
pub(crate) fn fixture_library() -> std::path::PathBuf {
    static LIBRARY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    LIBRARY.get_or_init(build_fixture_library).clone()
}

#[cfg(unix)]
fn build_fixture_library() -> std::path::PathBuf {
    let abi =
        std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../busbar-plugin-sdk"));
    let target = busbar_plugin_sdk::stamp::target_now();
    let end = target.iter().position(|&b| b == 0).unwrap_or(target.len());
    let target = std::str::from_utf8(&target[..end]).expect("an ASCII target");
    let out = cc::scratch().join("libbusbar_secret_c_fixture.so");
    let compiler = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let mut command = std::process::Command::new(&compiler);
    command
        .args(["-std=c11", "-Wall", "-Werror", "-shared", "-fPIC", "-I"])
        .arg(abi.join("include"))
        .arg(format!("-DBB_FIXTURE_TARGET=\"{target}\""))
        .arg(abi.join("tests/c_header/fixture.c"))
        .arg("-o")
        .arg(&out);
    let run =
        crate::arena_rig::output_with_deadline(&mut command, std::time::Duration::from_secs(120));
    assert!(
        run.status.success(),
        "{compiler:?} -shared -fPIC fixture.c failed:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    out
}

/// W1-L1, the admit arm: the C fixture, built from the header alone, is admitted as a dropped-in secret plugin
/// through the loader's own `admit` (signed, staged and opened as production does) on the default backend with no
/// operator setting of any kind: its stamp `crypto = "external"` passes on `busbar_crypto::EXTERNAL_PLUGINS`
/// alone. The same bytes again answer the resident image; a manifest whose former names are not the header's is
/// refused `DoorStampMismatch`.
#[test]
#[cfg(unix)]
fn the_c_fixture_is_admitted_as_a_dropped_in_secret_plugin() {
    use busbar_plugin_loader::refusal::RefusalCode;
    use busbar_plugin_loader::test_native::{admit_bytes, test_manifest};
    use busbar_plugin_sdk::types::KindCode;

    const {
        assert!(
            busbar_contract::crypto::EXTERNAL_PLUGINS,
            "the default backend admits external plugins"
        );
    }
    let bytes = std::fs::read(fixture_library()).expect("the fixture library");
    let manifest = test_manifest(&bytes, &["secret-c"]).expect("the fixture's own stamp scans");
    let admitted =
        admit_bytes(&bytes, &manifest, "busbar-secret-c-fixture").unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(admitted.identity(), "busbar-secret-c-fixture");
    assert_eq!(admitted.kind(), KindCode::Secret);
    assert_eq!(&admitted.stamp.crypto, b"external");
    assert!(admitted.sha256().is_some(), "a dropped-in image");

    let again =
        admit_bytes(&bytes, &manifest, "busbar-secret-c-fixture").unwrap_or_else(|r| panic!("{r}"));
    assert!(
        std::sync::Arc::ptr_eq(&admitted.image, &again.image),
        "identical bytes answer the resident image"
    );

    let renamed = test_manifest(&bytes, &["secret-d"]).expect("scans");
    let refused = admit_bytes(&bytes, &renamed, "busbar-secret-c-fixture")
        .expect_err("the header states secret-c");
    assert_eq!(
        (refused.code, refused.field),
        (RefusalCode::DoorStampMismatch, "former_names")
    );
}

/// The drive half of the admit arm (describe with D_REF_SCHEMA, open, resolve, `bb_fail` zeroing, cancel, close,
/// `module: secret-c`) runs through `Registry::add`/`open_secret` and the H1 driver: owned by W1-L2, the last of
/// its contributors (WBS rule 10).
#[test]
#[ignore = "owner: W1-L2"]
fn the_c_fixture_admits_and_runs_every_entry() {
    todo!("owner: W1-L2 (C-HEADER: the registry and driver drive the admitted fixture)")
}

/// The arena arm (§5, §7.8, §10.7; r4 H3), the sequence the C fixture runs inside its `resolve`, made here through
/// the raw `HOST` table a plugin is handed, inside the real `entry::guard` (the C fixture's own run is the drive
/// half's, above): two HMACs answer two ranges that do not overlap, the first equal to the RFC 4231 answer byte for
/// byte after the second and the two different; a `random(64)` lands after both and changes neither; a nested
/// entry (C-NESTED shape) makes its own output and its exit leaves the enclosing outputs intact, and the next
/// output lands past the nested one (no reset at a nested exit); a call that would pass 1 MiB + 64 in the entry is
/// LIMIT with `out` EMPTY and the earlier outputs intact. The scope that holds the outputs encloses the entry, so
/// after the outermost exit every output is still intact and the next entry reuses none of it (LIMIT). Once the
/// scope has ended, the next entry's first output starts where the first one did (offset 0). That the bytes are
/// zeroed is read from the allocation watch (tests/c_zeroize_grow_arena.rs), never through an ended loan.
#[test]
fn arena_outputs_never_overlap_and_stay_whole_until_their_scope_ends() {
    use crate::arena_rig::{self as rig, ARENA_CAP, JEFE_DATA, JEFE_KEY, RANDOM_MAX};
    use busbar_plugin_loader::host_fns::HOST;
    use busbar_plugin_sdk::host::crypto_status as status;

    rig::fresh(|| {
        let start = HOST.scoped(|ctx| {
            let kat = rig::jefe_mac();
            let (outputs, lent) = rig::guarded(7, 1, || {
                let first = rig::hmac(ctx, JEFE_KEY, JEFE_DATA);
                let second = rig::hmac(ctx, JEFE_KEY, b"provided");
                assert_eq!((first.status, second.status), (status::OK, status::OK));
                assert!(
                    rig::end(first) <= rig::at(second),
                    "the two outputs overlap"
                );
                assert_eq!(first.out.get(), kat.as_slice(), "the first HMAC");
                assert_ne!(first.out.get(), second.out.get(), "memcmp != 0");
                let provided = second.out.get().to_vec();
                let third = rig::random(ctx, 64);
                assert_eq!(third.status, status::OK);
                assert!(
                    rig::end(second) <= rig::at(third),
                    "random lands after both"
                );
                assert_eq!(first.out.get(), kat.as_slice(), "the first, after random");
                assert_eq!(
                    second.out.get(),
                    provided.as_slice(),
                    "the second, after random"
                );

                let nested = rig::guarded(9, 2, || rig::random(ctx, 32)).expect("a nested entry");
                assert_eq!(nested.status, status::OK);
                assert!(
                    rig::end(third) <= rig::at(nested),
                    "the nested output is appended"
                );
                assert_eq!(
                    first.out.get(),
                    kat.as_slice(),
                    "the first, after the nested exit"
                );
                assert_eq!(
                    second.out.get(),
                    provided.as_slice(),
                    "the second, after the nested exit"
                );
                let after = rig::random(ctx, 16);
                assert_eq!(after.status, status::OK);
                assert!(
                    rig::end(nested) <= rig::at(after),
                    "no reset at a nested exit"
                );

                let mut used = 32 + 32 + 64 + 32 + 16;
                while used + RANDOM_MAX <= ARENA_CAP {
                    assert_eq!(rig::random(ctx, RANDOM_MAX).status, status::OK);
                    used += RANDOM_MAX;
                }
                let room = ARENA_CAP - used;
                for len in [RANDOM_MAX, room + 1] {
                    let over = rig::random(ctx, len);
                    assert_eq!(
                        (over.status, over.out.is_empty()),
                        (status::LIMIT, true),
                        "{len}"
                    );
                }
                if room > 0 {
                    assert_eq!(rig::random(ctx, room).status, status::OK);
                }
                let full = rig::hmac(ctx, JEFE_KEY, JEFE_DATA);
                assert_eq!((full.status, full.out.is_empty()), (status::LIMIT, true));
                assert_eq!(first.out.get(), kat.as_slice(), "the first, after LIMIT");
                assert_eq!(
                    second.out.get(),
                    provided.as_slice(),
                    "the second, after LIMIT"
                );
                let outputs = [first, second, third, nested];
                (outputs, outputs.map(|ret| ret.out.get().to_vec()))
            })
            .expect("the entry ran");
            for (n, (ret, lent)) in outputs.iter().zip(&lent).enumerate() {
                assert_eq!(
                    ret.out.get(),
                    lent.as_slice(),
                    "output {n} is intact after the exit"
                );
            }
            let next = rig::guarded(7, 1, || rig::random(ctx, 1)).expect("an entry in the scope");
            assert_eq!(
                (next.status, next.out.is_empty()),
                (status::LIMIT, true),
                "nothing still lent is reused"
            );
            rig::at(outputs[0])
        });
        let next = rig::guarded(7, 1, || HOST.scoped(|ctx| rig::at(rig::random(ctx, 64))))
            .expect("the next entry");
        assert_eq!(
            next, start,
            "the next entry's first output starts at offset 0"
        );
    });
}

/// Round 22, the full-table nested arm (C-HEADER + C-NESTED; §10.6 "Full table", §10.7 `DEPTH`): every
/// `WATCH_CAP` word is claimed first (parked holder threads), so the arm's thread runs unwatched and
/// `plugin_watch_full_total` rises. The outer entry makes its two HMACs, a nested entry (the shape of custody
/// resolving a secret inside the outer entry's resume) makes its own `crypto` call and returns, and the outer entry
/// then checks both of its outputs byte for byte against the RFC 4231 answer and against each other, and its next
/// `random` lands past the nested entry's output (no address reuse). The same arm again with one word freed just
/// before the nested entry (the nested entry wins the claim on its retry): the same result. After each outer entry
/// returns its outputs read zero and the next entry's first output starts at offset 0 (`DEPTH` is back at 0). The
/// table and its counter are process-wide, so the arm runs in its own process.
#[test]
fn the_full_table_nested_arm() {
    crate::arena_rig::own_process(
        "BUSBAR_C_HEADER_OWN_PROCESS",
        "c_header::the_full_table_nested_arm",
        full_table_arm,
    );
}

/// A parked thread that holds one watch word until it is released.
struct Holder {
    go: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Holder {
    /// A thread that enters once (claiming a word, if one is free) and parks. Whether it claimed one.
    fn spawn() -> (Holder, bool) {
        use busbar_plugin_sdk::host_side::watch;
        let before = watch::live();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (entered, ready) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .stack_size(64 << 10)
            .spawn(move || {
                watch::enter(0x00FE_FE00, 1);
                watch::leave();
                entered.send(()).expect("entered");
                let _ = wait.recv();
            })
            .expect("a holder thread");
        ready.recv().expect("the holder entered");
        (Holder { go, thread }, watch::live() > before)
    }

    /// Ends the thread and waits for it: its exit frees its word.
    fn release(self) {
        drop(self.go);
        self.thread.join().expect("a holder thread");
    }
}

fn full_table_arm() {
    use busbar_plugin_sdk::host_side::watch::{self, ENTRY_CANCEL, ENTRY_RESUME, WATCH_CAP};

    watch::init();
    let mut holders = Vec::new();
    let mut idle = Vec::new();
    while watch::live() < WATCH_CAP {
        let (holder, claimed) = Holder::spawn();
        if claimed {
            holders.push(holder);
        } else {
            idle.push(holder);
        }
    }
    assert_eq!(watch::live(), WATCH_CAP, "the table is full");

    for free_one in [false, true] {
        let freed = free_one.then(|| holders.pop().expect("a holder"));
        let full_before = watch::full_total();
        let claimed_by_nested = crate::arena_rig::fresh(move || {
            nested_under_a_full_table(ENTRY_RESUME, ENTRY_CANCEL, freed)
        });
        assert!(
            watch::full_total() > full_before,
            "the unwatched entry is counted (plugin_watch_full_total)"
        );
        assert_eq!(
            claimed_by_nested, free_one,
            "the nested entry claims the freed word on its retry, and only then"
        );
    }
    for holder in holders.into_iter().chain(idle) {
        holder.release();
    }
}

/// One run of the arm on this (fresh) thread; `free` is released just before the nested entry. Whether the
/// nested entry claimed a word.
fn nested_under_a_full_table(outer: u8, inner: u8, free: Option<Holder>) -> bool {
    use crate::arena_rig::{self as rig, JEFE_DATA, JEFE_KEY};
    use busbar_plugin_loader::host_fns::HOST;
    use busbar_plugin_sdk::host::crypto_status as status;
    use busbar_plugin_sdk::host_side::watch::{self, WATCH_CAP};

    const OUTER: u32 = 0x00C1_0001;
    const INNER: u32 = 0x00C1_0002;
    let kat = rig::jefe_mac();
    let (start, claimed) = HOST.scoped(|ctx| {
        let (first, second, provided, claimed) = rig::guarded(OUTER, outer, || {
            let first = rig::hmac(ctx, JEFE_KEY, JEFE_DATA);
            let second = rig::hmac(ctx, JEFE_KEY, b"provided");
            assert_eq!((first.status, second.status), (status::OK, status::OK));
            let provided = second.out.get().to_vec();
            if let Some(free) = free {
                free.release();
                assert_eq!(watch::live(), WATCH_CAP - 1, "one word free");
            }
            let live = watch::live();
            let (nested, claimed) = rig::guarded(INNER, inner, || {
                assert_eq!(watch::current_slot(), Some(INNER));
                (
                    rig::hmac(ctx, b"nested-key", b"nested"),
                    watch::live() > live,
                )
            })
            .expect("a nested entry");
            assert_eq!(nested.status, status::OK);
            assert_eq!(
                watch::current_slot(),
                Some(OUTER),
                "the outer owner is back"
            );
            assert!(rig::end(second) <= rig::at(nested));
            assert_eq!(
                first.out.get(),
                kat.as_slice(),
                "the first, after the nested exit"
            );
            assert_eq!(
                second.out.get(),
                provided.as_slice(),
                "the second, after the nested exit"
            );
            assert_ne!(first.out.get(), second.out.get(), "memcmp != 0");
            let next = rig::random(ctx, 64);
            assert_eq!(next.status, status::OK);
            assert!(
                rig::end(nested) <= rig::at(next),
                "no address reuse after the nested exit"
            );
            (first, second, provided, claimed)
        })
        .expect("the outer entry");
        assert_eq!(watch::current_slot(), None);
        assert_eq!(
            first.out.get(),
            kat.as_slice(),
            "the first, after the outermost exit"
        );
        assert_eq!(
            second.out.get(),
            provided.as_slice(),
            "the second, after the outermost exit"
        );
        (rig::at(first), claimed)
    });
    let base = rig::guarded(OUTER, outer, || {
        HOST.scoped(|ctx| rig::at(rig::random(ctx, 64)))
    })
    .expect("an entry");
    assert_eq!(
        base, start,
        "DEPTH is 0 and the scope has ended: the next entry starts at offset 0"
    );
    claimed
}
