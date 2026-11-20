// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy protocol-shaped seam, kept only until its owner (OAC-2) installs the generic
//! `crate::issuer::seam` and its callers (OAC-3, OAC-4) ask `issuer::seam::judge`; then it goes.

pub mod seam;
