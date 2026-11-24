// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Deallocation and wipe assertions for the wiping buffer tests,
//! over this crate's own observing allocator ([`crate::alloc_counter`]).

use crate::alloc_counter::{watch_initialized_payload, InitializedPayloadProbe};

/// Observe the original allocation being freed. Linux also verifies its initialized bytes.
#[track_caller]
pub(crate) fn assert_released<T>(pointer: *const u8, len: usize, run: impl FnOnce() -> T) -> T {
    // SAFETY: the caller names the base of a live allocation it owns exclusively, `len` bytes of
    // it initialized, freed (if at all) on this thread inside `run`.
    #[allow(unsafe_code)]
    let probe = unsafe { InitializedPayloadProbe::start() }.expect("the payload probe starts");
    // SAFETY: as above; the slice is read only while the owner still holds the allocation.
    #[allow(unsafe_code)]
    unsafe {
        watch_initialized_payload(std::slice::from_raw_parts(pointer, len));
    }
    let result = run();
    let observed = probe.finish();
    assert!(!observed.reentered);
    let [payload] = observed.payloads.as_slice() else {
        panic!("expected exactly one registered allocation")
    };
    assert!(payload.freed, "the registered allocation must be released");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(payload.read_error, None);
        assert!(
            payload.complete_read && payload.wiped,
            "initialized bytes must be wiped before free"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(payload.read_error, Some(std::io::ErrorKind::Unsupported));
        assert!(!payload.complete_read);
    }
    result
}

// The crate's one test owner seal, for the tests that only name an owner type: a seal minted in
// each such module would leave its `here()` unused.
crate::own_seal!(Own);
