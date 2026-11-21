// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TLS-KEY (ABI-MIN3-INTERFACE §14): TLS destructors on exiting workers: no SIGSEGV, no `dlclose` of a loaded
//! image, re-admit reuses the image.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-21: the resident-image rule is implemented (busbar-ffi image.rs: an admitted library is forgotten, never closed; the one close is plugin-loader stage.rs `close_on_worker`, for a pre-admission refusal only). The arm needs (1) a cdylib fixture whose first thread_local-with-destructor touch happens, per run, inside describe, open, close, a sync method and an async chain resume (plugin-loader tests/fixtures/native_tls_pin.rs touches it in describe only and never opens), and (2) a process-wide count of library closes the test can read (the loader's `UNLOADS_ON_WORKER` is cfg(test) and per thread), driven by plugin-loader's own tests (`test_host::cdylib_bytes`), with remove and re-add of an admitted image (C-ADMIT-UNLOAD, still ignored for #217)"]
fn tls_destructors_on_exiting_workers_and_no_dlclose() {
    todo!("owner: W1-C1A (C-TLS-KEY)")
}
