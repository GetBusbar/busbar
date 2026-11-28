// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST'S HALF OF EVERY KIND'S RECORDS (one alphabet, one codec): every reader of the records a plugin answers
//! with, and every writer of the records core sends a plugin, one module per kind. Core calls these and maps what
//! they read onto its own types; it reads and writes no ABI byte itself. A reader answers what the bytes say
//! (borrowed where it can) and refuses exactly what the interface refuses; what core does with it is core's.

pub mod auth;
pub mod check;
pub mod export;
pub mod head;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod settled;
pub mod store;
pub mod transport;
