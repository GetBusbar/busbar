// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET KIND'S ANSWER VALIDATOR, beside the shapes it judges: one pure `check_<op>`, `u64`

pub use crate::abi::mechanism::check::{Fault, Rule};

use super::{ResolveOut, ERROR_KIND_INTERNAL, ERROR_KIND_UNSET, MAX_SECRET_BYTES};
use crate::abi::mechanism::call::{Outcome, BLOB_SECRET};
use crate::abi::mechanism::check::{fault, result, Filled};
use crate::abi::mechanism::decl::abi_op;

abi_op! {
    /// Validates `resolve`'s `out` against the host buffer the call was lent: its address `buf` and
    /// capacity `cap` (`ResolveIn::secret_buf`/`secret_cap`). Pure, `u64` math, no statics.
    ///
    /// # Errors
    /// The rule `out` breaks.
    pub fn check_resolve(out: &ResolveOut, buf: usize, cap: u64) as "resolve" for out {
        blob(secret);
        code(error_kind, ERROR_KIND_UNSET, ERROR_KIND_INTERNAL);
        // The material is the host's: a lease names plugin memory, which a resolve no longer keeps.
        zero(head.lease, Contradiction) as "resolve.lease";
        then resolved(out, buf, cap);
    }
}

/// Check which material, error kind, and buffer lengths each outcome permits.
fn resolved(out: &ResolveOut, buf: usize, cap: u64) -> Result<(), Fault> {
    let outcome = out.head.outcome.outcome();
    let ready = matches!(outcome, Outcome::Ready);
    let failed = matches!(outcome, Outcome::Failed);
    if !failed && out.error_kind != ERROR_KIND_UNSET {
        let field = if ready {
            "resolve.error_kind_on_ready"
        } else {
            "resolve.error_kind_without_failure"
        };
        return Err(fault(Rule::Contradiction, field));
    }

    if !ready && !out.secret.ptr.is_null() {
        let field = if failed {
            "resolve.secret_on_failed"
        } else {
            "resolve.secret_without_ready"
        };
        return Err(fault(Rule::Contradiction, field));
    }
    let written = if ready { out.secret.len as u64 } else { 0 };
    match result(
        outcome,
        written,
        out.needed,
        cap,
        MAX_SECRET_BYTES as u64,
        "resolve.needed",
    )? {
        Filled::Short => {
            if out.error_kind != ERROR_KIND_UNSET {
                return Err(fault(Rule::Contradiction, "resolve.error_kind_on_short"));
            }
        }
        Filled::Written => {
            if failed && out.error_kind == ERROR_KIND_UNSET {
                return Err(fault(Rule::Missing, "resolve.error_kind_on_failed"));
            }

            if written > 0 && out.secret.ptr as usize != buf {
                return Err(fault(Rule::Foreign, "resolve.secret_outside_buffer"));
            }

            if ready && written == 0 {
                return Err(fault(Rule::Missing, "resolve.secret_on_ready"));
            }
            if ready && out.secret.flags & BLOB_SECRET == 0 {
                return Err(fault(Rule::Missing, "resolve.secret.flags"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::mechanism::call::{AbiStr, Blob, Envelope, OutHead, RawOutcome};
    use crate::abi::secret::ERROR_KIND_NOT_FOUND;

    #[test]
    fn only_ready_publishes_material_and_only_failed_classifies_an_error() {
        let material = Blob {
            flags: BLOB_SECRET,
            ..Blob::of(b"unit")
        };
        let mut out = ResolveOut {
            head: OutHead {
                size: u32::try_from(size_of::<ResolveOut>()).unwrap(),
                outcome: RawOutcome::of(Outcome::Ready),
                _reserved: [0; 3],
                wake_at_ns: 0,
                lease: 0,
                error: AbiStr::ZERO,
                envelope: Envelope::ZERO,
                extensions: Blob::ZERO,
            },
            secret: material,
            error_kind: ERROR_KIND_UNSET,
            _reserved: 0,
            needed: 0,
        };
        let check =
            |out: &ResolveOut| check_resolve(out, material.ptr as usize, material.len as u64);
        assert_eq!(check(&out), Ok(()));
        for outcome in [Outcome::Pending, Outcome::Refused, Outcome::Fault] {
            out.head.outcome = RawOutcome::of(outcome);
            out.secret = material;
            assert_eq!(
                check(&out),
                Err(fault(Rule::Contradiction, "resolve.secret_without_ready"))
            );
            out.secret = Blob::ABSENT;
            out.error_kind = ERROR_KIND_NOT_FOUND;
            assert_eq!(
                check(&out),
                Err(fault(
                    Rule::Contradiction,
                    "resolve.error_kind_without_failure"
                ))
            );
            out.error_kind = ERROR_KIND_UNSET;
            assert_eq!(check(&out), Ok(()));
        }
        out.head.outcome = RawOutcome::of(Outcome::Failed);
        out.error_kind = ERROR_KIND_NOT_FOUND;
        assert_eq!(check(&out), Ok(()));
        out.error_kind = ERROR_KIND_UNSET;
        out.needed = material.len as u64 + 1;
        assert_eq!(check(&out), Ok(()));
    }
}
