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
    let mut command = std::process::Command::new(exe);
    command
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .env_remove("LD_BIND_NOW");
    let child = crate::fixture_process::output_with_deadline(
        &mut command,
        std::time::Duration::from_secs(120),
    );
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

// ---- busbar-plugin-sdk host crypto outputs ----

use busbar_plugin_sdk::ffi::host::Arena;
use busbar_plugin_sdk::host::{
    crypto_status, CryptoReq, CryptoRet, Ctx, Digest, Hash, Host, HostExt, HostFns, SecretBytes,
};
use std::cell::RefCell;

/// `len` bytes in custody, zero but for the canary at `at`, written byte by byte (never `memcpy`).
fn canary_at(proof: &WipeProof, len: usize, at: usize) -> SecureVec {
    let mut bytes = SecureVec::zeroed(len);
    proof.write_canary(&mut bytes[at..at + CANARY_LEN]);
    bytes
}

std::thread_local! {
    /// The test host's answer to every crypto and random call, in custody.
    static OUTPUT: RefCell<SecureVec> = RefCell::new(SecureVec::new());
    /// The arena the test host lends its answer from, as host_vt does.
    static ARENA: RefCell<Arena> = RefCell::new(Arena::new(4 * PAYLOAD_LEN));
}

/// Lend this thread's answer from the arena. The arena's own `memcpy` (host side, not under test) leaves
/// the answer in vector registers, so the same number of zero bytes is then copied through `memcpy`
/// too: the same copy routine, the same registers, now zero. Only the plugin side's copy can then leave
/// the canary.
fn lend(ctx: Ctx<'_>) -> CryptoRet<'_> {
    let (lent, len) = OUTPUT.with(|out| {
        let out = out.borrow();
        let lent = ARENA.with(|arena| arena.borrow_mut().lend(ctx, out.as_slice()));
        (lent, out.len())
    });
    let zeros = [0u8; 2 * PAYLOAD_LEN];
    let mut sink = [0u8; 2 * PAYLOAD_LEN];
    let n = std::hint::black_box(len).min(sink.len());
    sink[..n].copy_from_slice(&std::hint::black_box(&zeros)[..n]);
    std::hint::black_box(&sink);
    match lent {
        Some(out) => CryptoRet {
            status: crypto_status::OK,
            _r: 0,
            out,
        },
        None => CryptoRet::empty(ctx, crypto_status::LIMIT),
    }
}

extern "C" fn crypto<'e>(ctx: Ctx<'e>, _: &CryptoReq<'_>) -> CryptoRet<'e> {
    lend(ctx)
}

extern "C" fn random<'e>(ctx: Ctx<'e>, _: usize) -> CryptoRet<'e> {
    lend(ctx)
}

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: Some(random),
        crypto: Some(crypto),
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

/// Run `body` against [`HOST`] answering `answer`; then wipe the answer and every byte the arena lent.
fn host_answers(answer: SecureVec, body: impl FnOnce()) {
    OUTPUT.with(|out| *out.borrow_mut() = answer);
    body();
    OUTPUT.with(|out| out.borrow_mut().clear());
    ARENA.with(|arena| {
        let mut arena = arena.borrow_mut();
        let lent = arena.drain();
        lent.fill(0);
        std::hint::black_box(&*lent);
    });
}

/// `aes_ctr_into` (and every `*_into`) appends the host's output to the caller's buffer.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn host_append_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::host_append_first_unwind_leaves_no_secret_on_the_stack",
        "host crypto append before the process's first unwind",
        WipeProof::new,
        |proof| {
            host_answers(payload(proof), || {
                let mut out = Vec::new();
                interrupted(|| {
                    HOST.aes_ctr_into(&[7; 32], &[0; 16], &[0; PAYLOAD_LEN], &mut out)
                        .expect("aes-ctr");
                });
                drop(SecureVec::from(out));
            });
        },
    );
}

/// `digest_into` (and `hmac_into`, `hmac_parts_into`, `pbkdf2_sha256_into`) copies the host's output into the
/// caller's `Digest`.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn host_digest_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::host_digest_first_unwind_leaves_no_secret_on_the_stack",
        "host digest copy before the process's first unwind",
        WipeProof::new,
        |proof| {
            host_answers(canary_at(proof, 64, OFFSET), || {
                let mut digest = Digest::empty();
                interrupted(|| {
                    HOST.digest_into(Hash::Sha512, b"m", &mut digest)
                        .expect("digest");
                });
                drop(digest);
            });
        },
    );
}

/// `Digest::copy_into` copies the digest (the by-value `Clone` is gone, DIGEST-INTO).
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn host_digest_clone_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::host_digest_clone_first_unwind_leaves_no_secret_on_the_stack",
        "Digest::copy_into before the process's first unwind",
        WipeProof::new,
        |proof| {
            host_answers(canary_at(proof, 64, OFFSET), || {
                let mut digest = Digest::empty();
                HOST.digest_into(Hash::Sha512, b"m", &mut digest)
                    .expect("digest");
                let mut copy = Digest::empty();
                interrupted(|| digest.copy_into(&mut copy));
                drop(copy);
                drop(digest);
            });
        },
    );
}

/// `random_into` (and `random`, `random_vec`) copies the host's random bytes into the caller's buffer.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn host_random_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::host_random_first_unwind_leaves_no_secret_on_the_stack",
        "host random copy before the process's first unwind",
        WipeProof::new,
        |proof| {
            host_answers(payload(proof), || {
                let mut buf = SecureVec::zeroed(PAYLOAD_LEN);
                interrupted(|| HOST.random_into(&mut buf).expect("random"));
                drop(buf);
            });
        },
    );
}

/// `SecretBytes::copy_from_slice` copies borrowed secret bytes into its custody.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn secret_bytes_copy_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::secret_bytes_copy_first_unwind_leaves_no_secret_on_the_stack",
        "SecretBytes::copy_from_slice before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut held = None;
            interrupted(|| held = Some(SecretBytes::copy_from_slice(&value)));
            drop(held);
            drop(value);
        },
    );
}

// ---- busbar-plugin-sdk record writers ----

use busbar_plugin_sdk::records::{Fixed, Reply, Writer};
use busbar_plugin_sdk::secret::tag::VALUE;

/// A record head's size: a record of `PAYLOAD_LEN - HEAD` body bytes fills `PAYLOAD_LEN` exactly.
const HEAD: usize = 8;

/// `Fixed` appends a record's body (a secret tail) into caller-owned custody.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn records_fixed_append_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::records_fixed_append_first_unwind_leaves_no_secret_on_the_stack",
        "Fixed record append before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut room = SecureVec::zeroed(2 * PAYLOAD_LEN);
            {
                let mut out = Fixed::new(&mut room);
                interrupted(|| out.put(VALUE, &value).expect("room"));
            }
            drop(room);
            drop(value);
        },
    );
}

/// `Reply` appends a record's body (a secret tail) into its own custody.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn records_reply_append_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::records_reply_append_first_unwind_leaves_no_secret_on_the_stack",
        "Reply record append before the process's first unwind",
        WipeProof::new,
        |proof| {
            let value = payload(proof);
            let mut reply = Reply::with_capacity(2 * PAYLOAD_LEN);
            interrupted(|| reply.put(VALUE, &value).expect("room"));
            drop(reply);
            drop(value);
        },
    );
}

/// `Reply` growth copies the records it holds into a fresh block.
#[test]
#[cfg_attr(
    not(target_arch = "aarch64"),
    ignore = "the residue is shown on aarch64"
)]
fn records_reply_growth_first_unwind_leaves_no_secret_on_the_stack() {
    first_unwind(
        "residue::records_reply_growth_first_unwind_leaves_no_secret_on_the_stack",
        "Reply growth before the process's first unwind",
        WipeProof::new,
        |proof| {
            // The canary lands at OFFSET of the reply: right after the record's head.
            let value = canary_at(proof, PAYLOAD_LEN - HEAD, OFFSET - HEAD);
            let mut reply = Reply::with_capacity(PAYLOAD_LEN);
            reply.put(VALUE, &value).expect("room");
            assert_eq!(reply.len(), PAYLOAD_LEN, "the reply is exactly full");
            interrupted(|| reply.put(VALUE, &[]).expect("room"));
            drop(reply);
            drop(value);
        },
    );
}
