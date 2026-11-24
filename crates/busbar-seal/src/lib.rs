// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The capability seals and their mint functions.
//!
//! [`KernelSeal`] authorizes minting capability tokens (`busbar_contract::caps::{Pass, Grant, CallId}`).
//! [`SlotSeal`] authorizes minting slotted commit keys. Two dependency allowlists control access
//! to the mint and the kernel facade.
//!
//! - Only `busbar-kernel` and `busbar-contract` may depend directly on `busbar-seal` and name
//!   the free mint functions, [`mint_kernel`] and [`mint_slot`]. The contract re-exports the two
//!   seal types. With `test-seal` disabled, those re-exports let callers name the types without
//!   giving them a way to construct either seal.
//! - Crates allowed to depend on `busbar-kernel`, including the `busbar` and `busbar-default`
//!   composition roots, can obtain a fresh kernel seal through `busbar_kernel::seal::acquire`
//!   or a signing grant through `busbar_kernel::seal::lend`. The kernel's slot-seal minting
//!   stays inside its persistence facade.
//!
//! The `busbar-seal` and `busbar-kernel` rows of `deny.toml` declare the allowlists.
//! The `busbar-ci-checks` test `only_the_named_crates_may_depend_on_the_seal_and_the_kernel`
//! checks both rows against the repository's manifests. The `busbar-ports`
//! `src/cannot_mint.md` fixture checks that the free mint functions are inaccessible through
//! a contract-only dependency.
//!
#![cfg_attr(not(feature = "test-seal"), doc = include_str!("no_release_seal.md"))]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

/// The authority to mint capability tokens such as `Pass`, `Grant`, and `CallId`.
/// Its field is private and it implements neither `Clone` nor `Copy`. With `test-seal` disabled,
/// [`mint_kernel`] is its only public constructor.
pub struct KernelSeal(());

/// The persistence facade's authority to mint slotted commit keys. Its field is private and it
/// implements neither `Clone` nor `Copy`. With `test-seal` disabled, [`mint_slot`] is its only public
/// constructor.
pub struct SlotSeal(());

/// Mint a kernel seal. Only a crate that lists `busbar-seal` in its manifest can name this.
#[must_use]
pub fn mint_kernel() -> KernelSeal {
    KernelSeal(())
}

/// Mint a slot seal. Only a crate that lists `busbar-seal` in its manifest can name this.
#[must_use]
pub fn mint_slot() -> SlotSeal {
    SlotSeal(())
}

impl KernelSeal {
    /// A seal for tests, available only with the `test-seal` feature, which shipped builds leave
    /// disabled. The manifest guard is in `busbar-contract/tests/test_seal_is_dev_only.rs`.
    /// This crate's `src/no_release_seal.md` supplies the compile-fail examples for builds
    /// without the feature.
    #[doc(hidden)]
    #[cfg(feature = "test-seal")]
    #[must_use]
    pub fn acquire_for_kernel() -> Self {
        mint_kernel()
    }
}

impl SlotSeal {
    /// A slot seal for TESTS; the same dev-only `test-seal` feature as
    /// [`KernelSeal::acquire_for_kernel`].
    #[doc(hidden)]
    #[cfg(feature = "test-seal")]
    #[must_use]
    pub fn acquire_for_tests() -> Self {
        mint_slot()
    }
}

impl std::fmt::Debug for KernelSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KernelSeal")
    }
}

impl std::fmt::Debug for SlotSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlotSeal")
    }
}

#[cfg(test)]
mod tests {
    /// The seals carry no data: minting one costs nothing and allocates nothing.
    #[test]
    fn both_seals_have_no_size() {
        assert_eq!(std::mem::size_of::<super::KernelSeal>(), 0);
        assert_eq!(std::mem::size_of::<super::SlotSeal>(), 0);
        assert_eq!(format!("{:?}", super::mint_kernel()), "KernelSeal");
        assert_eq!(format!("{:?}", super::mint_slot()), "SlotSeal");
    }
}
