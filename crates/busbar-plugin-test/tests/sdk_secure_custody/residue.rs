// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S5 witnesses for every custody copy (RETRO-WRITE-ROW-RESIDUE). A libc `memcpy` stages the bytes it
//! moves in caller-saved vector registers and leaves them there (aarch64 glibc: a 65..=128-byte copy
//! leaves bytes 32..64 in q4/q5). The first unwind of a process makes libgcc_s resolve its lazily bound
//! symbols, and `_dl_runtime_resolve` saves q0..q7 on a stack nothing wipes, so a secret copied into
//! custody right before that unwind outlives every wipe. Only the first unwind of a process shows it (a
//! warm-up panic or `LD_BIND_NOW` hides it), so each witness reruns this binary as a child that runs only
//! that test, with lazy binding on, copies a canary into custody through the path under test, panics
//! (the child's first unwind), drops every owner and scans the whole process for the canary.
//!
//! The residue is shown on aarch64 Linux (store-memory plugin S5, proof run 38554); elsewhere the
//! witnesses build but are ignored.

use super::{payload, SecureVec, Tail, WipeProof, CANARY_LEN, OFFSET, PAYLOAD_LEN};
use busbar_contract::secure::SecureString;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// The child marker: the child runs the test whose full name this holds.
const CHILD: &str = "BUSBAR_RESIDUE_COLD_UNWIND";

/// Run `body` as the first unwind of a fresh process: in the child (marked by [`CHILD`]) make the proof,
/// run `body` (which copies the canary, unwinds and drops every owner) and assert the canary is gone; in
/// the parent, rerun this binary for `name` alone with lazy binding on and require the child to pass.
fn first_unwind(name: &str, what: &str, proof: fn() -> WipeProof, body: impl FnOnce(&WipeProof)) {
    if std::env::var(CHILD).ok().as_deref() == Some(name) {
        let proof = proof();
        body(&proof);
        proof.assert_absent(what);
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let child = std::process::Command::new(exe)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .env_remove("LD_BIND_NOW")
        .output()
        .expect("run the cold-unwind child");
    let stdout = String::from_utf8_lossy(&child.stdout);
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "{what}: cold-unwind child failed (status {:?}):\n{stdout}\n{stderr}",
        child.status
    );
}

/// Run `copy`, then panic at once: the process's first unwind, while the copy's registers are live.
fn interrupted(copy: impl FnOnce()) {
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        copy();
        panic!("interrupted right after the custody copy");
    }));
    assert!(unwound.is_err(), "the copy was interrupted by a panic");
}

/// Two payloads' room holding filler then the canary payload, the filler consumed: `head` is
/// [`PAYLOAD_LEN`], the live bytes are one payload, the allocation is exactly full.
fn consumed_front(proof: &WipeProof) -> SecureVec {
    let mut bytes = SecureVec::with_capacity(2 * PAYLOAD_LEN).expect("room");
    let at = PAYLOAD_LEN + OFFSET;
    bytes
        .read_into(2 * PAYLOAD_LEN, Tail::Trusted, |room| {
            proof.write_canary(&mut room[at..at + CANARY_LEN]);
            Ok(2 * PAYLOAD_LEN)
        })
        .expect("room")
        .expect("filled");
    bytes.consume(PAYLOAD_LEN);
    bytes
}

// ---- busbar-secure SecureVec ----

/// `extend` (and `push`, `extend_from_slice`, `io::Write`) copies the appended bytes into custody.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_extend_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_extend_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec::extend before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut into = SecureVec::new();
            interrupted(|| into.extend(&value).expect("room"));
            drop(into);
            drop(value);
        },
    );
}

/// `read_into` grows the buffer (copying the live bytes into a fresh block) and then calls the reader,
/// which panics: user code right after the growth copy.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_growth_before_the_reader_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_growth_before_the_reader_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec growth before read_into's reader unwinds",
        WipeProof::new,
        |proof| {
            let mut value = payload(proof);
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                let _ = value.read_into(1, Tail::Wipe, |_| {
                    panic!("the reader panicked right after the growth copy")
                });
            }));
            assert!(unwound.is_err(), "the reader panicked");
            assert_eq!(value.len(), PAYLOAD_LEN, "the live bytes are kept");
            drop(value);
        },
    );
}

/// `read_into` compacts the buffer (moving the live bytes to the front) and then calls the reader,
/// which panics.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_compaction_before_the_reader_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_compaction_before_the_reader_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec compaction before read_into's reader unwinds",
        WipeProof::new,
        |proof| {
            let mut value = consumed_front(proof);
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                let _ = value.read_into(1, Tail::Wipe, |_| {
                    panic!("the reader panicked right after the compaction move")
                });
            }));
            assert!(unwound.is_err(), "the reader panicked");
            assert_eq!(value.capacity(), 2 * PAYLOAD_LEN, "compacted, not grown");
            drop(value);
        },
    );
}

/// `into_vec` of a buffer whose front was consumed moves the live bytes to the front.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_into_vec_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_into_vec_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec::into_vec before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = consumed_front(proof);
            let mut out = Vec::new();
            interrupted(|| out = value.into_vec());
            // Back into a wiping owner, which wipes it on drop.
            drop(SecureVec::from(out));
        },
    );
}

/// `Clone` copies the live bytes into a new buffer.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_clone_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_clone_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec::clone before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut copy = None;
            interrupted(|| copy = Some(value.clone()));
            drop(copy);
            drop(value);
        },
    );
}

/// `From<&[u8]>` copies the borrowed bytes into a new buffer.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_vec_from_slice_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_vec_from_slice_first_unwind_leaves_no_secret_on_the_stack",
        "SecureVec::from(&[u8]) before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut copy = None;
            interrupted(|| copy = Some(SecureVec::from(value.as_slice())));
            drop(copy);
            drop(value);
        },
    );
}

// ---- busbar-contract SecureString ----

/// A [`PAYLOAD_LEN`]-character text payload (a `WipeProof::text` canary at [`OFFSET`], `.` filler
/// around it), built one character at a time so no `memcpy` ever holds the canary.
fn text_payload(proof: &WipeProof) -> SecureString {
    let mut canary = SecureVec::zeroed(CANARY_LEN);
    proof.write_canary(&mut canary);
    let mut text = SecureString::with_capacity(PAYLOAD_LEN);
    for at in 0..PAYLOAD_LEN {
        let byte = match at.checked_sub(OFFSET) {
            Some(i) if i < CANARY_LEN => canary[i],
            _ => b'.',
        };
        text.push(char::from(byte));
    }
    drop(canary);
    text
}

/// `push_str` appends the text into custody.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_string_push_str_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_string_push_str_first_unwind_leaves_no_secret_on_the_stack",
        "SecureString::push_str before the process's first unwind",
        WipeProof::text,
        |proof| {
            let value = text_payload(proof);
            let mut into = SecureString::new();
            interrupted(|| into.push_str(&value));
            drop(into);
            drop(value);
        },
    );
}

/// `push_str` past the capacity moves the held text into a fresh block.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_string_growth_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_string_growth_first_unwind_leaves_no_secret_on_the_stack",
        "SecureString growth before the process's first unwind",
        WipeProof::text,
        |proof| {
            let mut value = text_payload(proof);
            assert_eq!(value.capacity(), PAYLOAD_LEN, "the next push grows");
            interrupted(|| value.push_str("."));
            drop(value);
        },
    );
}

/// `Clone` (through `From<&str>`) copies the text into a new block.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secure_string_clone_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secure_string_clone_first_unwind_leaves_no_secret_on_the_stack",
        "SecureString::clone before the process's first unwind",
        WipeProof::text,
        |proof| {
            let value = text_payload(proof);
            let mut copy = None;
            interrupted(|| copy = Some(value.clone()));
            drop(copy);
            drop(value);
        },
    );
}
