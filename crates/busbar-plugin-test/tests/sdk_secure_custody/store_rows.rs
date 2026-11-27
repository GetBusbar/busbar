// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 observation of the shared row helper, using the existing target's allocator and safe scanner.

use super::{payload, SecureVec, WipeProof};
use busbar_plugin_sdk::kinds::store::plumbing::{write_row, RowErr};
use busbar_plugin_sdk::records::{Full, Nested, Pod, Writer};

#[derive(Clone, Copy)]
enum Outcome {
    Success,
    Full,
    Panic,
}

/// Observe the borrowed tail without making another payload copy or retaining a response buffer.
struct RowObserver(Outcome);
impl Writer for RowObserver {
    fn put_records(&mut self, _: &busbar_plugin_sdk::records::Reply) -> Result<(), Full> {
        unreachable!()
    }
    fn put_parts(&mut self, _: u16, _: &[&[u8]]) -> Result<(), Full> {
        unreachable!()
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        _: u16,
        _: &T,
        _: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        unreachable!()
    }
    fn put(&mut self, _: u16, _: &[u8]) -> Result<(), Full> {
        unreachable!()
    }
    fn put_u32s(
        &mut self,
        _: u16,
        _: impl FnOnce(&mut busbar_plugin_sdk::records::U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        unreachable!()
    }
    fn put_pod<T: Pod>(&mut self, _: u16, _: &T) -> Result<(), Full> {
        unreachable!()
    }
    fn put_pod_tail<T: Pod>(&mut self, _: u16, _: &T, tail: &[u8]) -> Result<(), Full> {
        std::hint::black_box(tail);
        match self.0 {
            Outcome::Success => Ok(()),
            Outcome::Full => Err(Full),
            Outcome::Panic => panic!("row writer interrupted after observing its borrowed tail"),
        }
    }
    fn put_text(&mut self, _: u16, _: &str) -> Result<(), Full> {
        unreachable!()
    }
    fn put_pair(&mut self, _: u16, _: &str, _: &[u8]) -> Result<(), Full> {
        unreachable!()
    }
    fn put_fact(&mut self, _: u32, _: u64) -> Result<(), Full> {
        unreachable!()
    }
    fn put_fact_text(&mut self, _: u32, _: &str) -> Result<(), Full> {
        unreachable!()
    }
    fn put_metric(&mut self, _: u32, _: u32, _: f64, _: &[&str]) -> Result<(), Full> {
        unreachable!()
    }
    fn put_nested(
        &mut self,
        _: u16,
        _: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        unreachable!()
    }
}

#[test]
fn store_row_reusable_scratch_wipes_keys_and_values_on_every_exit() {
    for outcome in [Outcome::Success, Outcome::Full, Outcome::Panic] {
        for in_key in [false, true] {
            let proof = WipeProof::new();
            let input = payload(&proof);
            let mut scratch = SecureVec::new();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (key, value) = if in_key {
                    (input.as_slice(), b"".as_slice())
                } else {
                    (b"key".as_slice(), input.as_slice())
                };
                write_row(&mut RowObserver(outcome), &mut scratch, key, value)
            }));
            match outcome {
                Outcome::Success => assert!(matches!(result, Ok(Ok(())))),
                Outcome::Full => assert!(matches!(result, Ok(Err(RowErr::Full(_))))),
                Outcome::Panic => assert!(result.is_err()),
            }
            drop(input);
            // Keep the allocation alive across the scan: a later SecureVec drop must not mask missing
            // row-exit cleanup. Each scan checks its live sentinel and freed-unwiped positive control.
            proof.assert_absent("Store row scratch after success, Full or caught panic");
            assert!(scratch.is_empty());
            std::hint::black_box(&scratch);
            write_row(
                &mut RowObserver(Outcome::Success),
                &mut scratch,
                b"next",
                b"row",
            )
            .unwrap();
            assert!(scratch.is_empty());
        }
    }
}

#[test]
fn store_row_dirty_input_is_wiped_before_replacement_frees_its_allocation() {
    let proof = WipeProof::new();
    let mut scratch = payload(&proof);
    write_row(
        &mut RowObserver(Outcome::Success),
        &mut scratch,
        b"key",
        &[0; 4096],
    )
    .unwrap();
    proof.assert_absent("Store row dirty scratch before exact-sized replacement");
    assert!(scratch.is_empty());
    std::hint::black_box(&scratch);
}

#[test]
fn store_row_operation_unwind_wipes_the_abandoned_input_and_scratch() {
    let proof = WipeProof::new();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let input = payload(&proof);
        let mut scratch = SecureVec::new();
        let _ = write_row(
            &mut RowObserver(Outcome::Panic),
            &mut scratch,
            b"key",
            &input,
        );
    }));
    assert!(interrupted.is_err());
    proof.assert_absent("Store row operation unwind");
}

/// S5 witness: a value copied into the row by libc `memcpy` stays in caller-saved vector registers
/// (aarch64 glibc: a 65..=128-byte copy leaves bytes 32..64 in q4/q5), and the first unwind of a
/// process resolves libgcc_s's lazily bound symbols through `_dl_runtime_resolve`, which saves q0..q7
/// on a stack nothing wipes. Only the first unwind of a process shows it (a warm-up panic or
/// `LD_BIND_NOW` hides it), so the row is written and the writer panics in a child process of its
/// own, the first panic there, with lazy binding on. The canary must be nowhere in that process.
#[cfg(target_arch = "aarch64")]
#[test]
fn store_row_first_unwind_of_the_process_leaves_no_value_on_the_stack() {
    const CHILD: &str = "BUSBAR_STORE_ROW_COLD_UNWIND";
    const NAME: &str =
        "store_rows::store_row_first_unwind_of_the_process_leaves_no_value_on_the_stack";
    if std::env::var_os(CHILD).is_some() {
        let proof = WipeProof::new();
        {
            let value = payload(&proof);
            let mut scratch = SecureVec::new();
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                write_row(&mut RowObserver(Outcome::Panic), &mut scratch, b"k", &value)
            }));
            assert!(
                unwound.is_err(),
                "the writer panicked after observing the row"
            );
            assert!(scratch.is_empty());
            drop(scratch);
            drop(value);
        }
        proof.assert_absent("Store row value after the process's first (cold) unwind");
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let mut command = std::process::Command::new(exe);
    command
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env_remove("LD_BIND_NOW");
    let child = crate::fixture_process::output_with_deadline(
        &mut command,
        std::time::Duration::from_secs(120),
    );
    let stdout = String::from_utf8_lossy(&child.stdout);
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "cold-unwind child failed (status {:?}):\n{stdout}\n{stderr}",
        child.status
    );
}
