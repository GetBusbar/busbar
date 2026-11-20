// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ADMIT-UNLOAD (ABI-MIN3-INTERFACE §14; defined by FU5 (b), MIN3-BLOCKER-RULINGS B25, from §11.1's two exits
//! and I13): an image admitted and then refused, and an image admitted and then dropped, each leave by exit (a):
//! the library stays in the loader's image table, is never `dlclose`d, and no runtime thread unloads it.
//!
//! Each arm runs the refusal or the drop on a spawned thread that has run plugin code inline (describe at image
//! admission, or the instance's entries) and then exits, the shape of the TLS-destructor crash (ffi_thread.rs).
//! It holds only a `Weak` of the image across it, then asserts: the `Weak` still upgrades (the image table holds
//! the image: nothing unloaded it), a re-admit of the same bytes returns the same image (`Arc::ptr_eq`: resident,
//! not loaded again), and a call through a fresh instance of the re-admitted image answers (its code is still
//! mapped). A planted unload site (exit (b) taken after admission, e.g. a `stage::dlclose_on_worker` on the
//! NameConflict branch of image admission, or a `Drop for Image` that unloads) fails the first two assertions;
//! IF §15 rule 13 (`busbar-ci-checks rule-13`) finds the same site in source.
//!
//! The image is the dropped-in `native_store_fixture` cdylib (this crate's `[[example]]`, the `native_store`
//! body), admitted through the loader's own `admit` (signed, staged and opened as production does).
//!
//! Exit (b) (refused before admission, unloaded once on the permanent ffi worker) is asserted where the
//! routing is observable, in plugin-loader's own admit tests through its `UNLOADS_ON_WORKER` count (W1-L1).
//! The two inspected-image arms (DES-443 r3 §6) run over dropped-in cdylib images in plugin-loader's
//! `inspect_tests`: `an_image_is_opened_once_unloaded_and_then_answered_from_the_cache` (inspected and unloaded:
//! neither resident nor reopened) and `an_image_that_pins_itself_is_counted_and_never_reopened` (inspected and
//! pinned: counted, no resident entry, never reopened).

#![cfg(unix)]

use std::sync::{Arc, Weak};

use busbar_plugin_loader::admit::Admitted;
use busbar_plugin_loader::refusal::RefusalCode;
use busbar_plugin_loader::test_native::{admit_bytes, test_manifest};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;

use crate::native_store;

const IDENTITY: &str = "native-store-fixture";

fn bytes() -> Vec<u8> {
    busbar_plugin_loader::test_host::cdylib_bytes("native_store_fixture")
}

fn admit(bytes: &[u8]) -> Admitted {
    let manifest = test_manifest(bytes, &["native-store"]).expect("the fixture's own stamp scans");
    admit_bytes(bytes, &manifest, IDENTITY).unwrap_or_else(|r| panic!("{r}"))
}

/// What every arm asserts once the thread that refused or dropped the image has exited: the image is still in
/// the table, the same bytes re-admit to that same image, and a fresh instance of it answers a call.
fn resident_and_answering<T: ?Sized>(weak: &Weak<T>, bytes: &[u8]) {
    let held = weak
        .upgrade()
        .expect("the image table still holds the image: nothing unloaded it");
    let again = admit(bytes);
    let sha = again.sha256().copied().expect("a dropped-in image");
    assert!(busbar_plugin_loader::admit::is_resident(&sha));
    assert!(
        std::ptr::eq(
            Arc::as_ptr(&held).cast::<()>(),
            Arc::as_ptr(&again.image).cast::<()>()
        ),
        "the same bytes re-admit to the resident image, not a second load"
    );
    drop(held);
    let h = Harness::admit_admitted(again, FakeNeeds::new()).unwrap_or_else(|r| panic!("{r:?}"));
    let store = h
        .open_store("after", b"{}")
        .expect("a fresh instance of the re-admitted image opens");
    let info = store.backend.info();
    assert_eq!(
        (info.atomic_domain, info.clock_authority),
        (native_store::DOMAIN, native_store::AUTHORITY),
        "the image's code is still mapped and answers"
    );
}

/// NameConflict at image admission (a second admission whose identity is already admitted): a refusal after
/// admission never unloads.
#[test]
fn admitted_then_refused_stays_resident_and_readmits_the_same_image() {
    let bytes = bytes();
    let weak = std::thread::spawn({
        let bytes = bytes.clone();
        move || {
            let first = admit(&bytes);
            let weak = Arc::downgrade(&first.image);
            let second = admit(&bytes);
            // Describe runs inline on this thread for the first image; the second, the same identity, is refused.
            let refused = Harness::admit_all_admitted(vec![first, second], FakeNeeds::new())
                .err()
                .expect("a second image answering the same identity is refused");
            assert_eq!(refused.code, RefusalCode::NameConflict, "{refused:?}");
            weak
        }
    })
    .join()
    .expect("the refusing thread exits cleanly");
    resident_and_answering(&weak, &bytes);
}

/// The last instance closed and the `Admitted` and registry entry dropped: the image table keeps the image.
#[test]
fn admitted_then_dropped_stays_resident_and_readmits_the_same_image() {
    let bytes = bytes();
    let weak = std::thread::spawn({
        let bytes = bytes.clone();
        move || {
            let admitted = admit(&bytes);
            let weak = Arc::downgrade(&admitted.image);
            let h = Harness::admit_admitted(admitted, FakeNeeds::new())
                .unwrap_or_else(|r| panic!("{r:?}"));
            let store = h.open_store("dropped", b"{}").expect("the instance opens");
            assert_eq!(store.backend.info().atomic_domain, native_store::DOMAIN);
            // The instance closes, then the registry and every `Admitted` go, on this thread.
            drop(store);
            drop(h);
            weak
        }
    })
    .join()
    .expect("the dropping thread exits cleanly");
    resident_and_answering(&weak, &bytes);
}
