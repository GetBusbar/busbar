// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PORTED MONEY ASSERTIONS (M10 DEL, port first): one file per custody suite D1-D5 deletes
//! (MONEY-COLD-PATH-DELETION section 4), each assertion against the batch API that survives the
//! deletion. Every source suite stays until its own deletion step; these files outlive it.

#[path = "ported_support.rs"]
mod ported_support;

#[path = "ported_cost.rs"]
mod ported_cost;

#[path = "ported_laneless.rs"]
mod ported_laneless;

#[path = "ported_recovery.rs"]
mod ported_recovery;

#[path = "ported_flights.rs"]
mod ported_flights;

#[path = "differential_store_bill_tests.rs"]
mod differential_store_bill_tests;

#[path = "ported_corrections.rs"]
mod ported_corrections;

#[path = "ported_host.rs"]
mod ported_host;

#[path = "ported_book.rs"]
mod ported_book;

#[path = "segment_key_tests.rs"]
mod segment_key_tests;

#[path = "differential_tick_bill_tests.rs"]
mod differential_tick_bill_tests;

#[path = "ported_exactly_once.rs"]
mod ported_exactly_once;

#[path = "ported_dated_day.rs"]
mod ported_dated_day;

#[path = "ported_correction_cold.rs"]
mod ported_correction_cold;

#[path = "ported_correction_resume.rs"]
mod ported_correction_resume;
