// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core-issued credentials: the one in-process seam to the owner that issues Busbar's own grants
//! and is the only judge of them. Core asks it one question about a presented credential
//! ([`seam::judge`]) and gets one verdict ([`seam::IssuerVerdict`]); core holds no protocol of its own here.

pub mod seam;

#[cfg(test)]
#[cfg(busbar_unit_tests = "fixtures")]
#[path = "tests/issuer_seam_tests.rs"]
pub(crate) mod issuer_seam_tests;
