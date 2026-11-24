// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Fixture class names for tests: the four classes of a made-up legacy plane that tests across
//! the workspace meter, price and cap by. Compiled for tests and the `test-support` feature only:
//! production core names no class; every class a running engine meters is the one a plane
//! declares.

/// The first fixture class.
pub const UNIT_INPUT: &str = "input";
/// The second fixture class.
pub const UNIT_OUTPUT: &str = "output";
/// The third fixture class.
pub const UNIT_CACHE_READ: &str = "cache_read";
/// The fourth fixture class.
pub const UNIT_CACHE_WRITE: &str = "cache_write";

/// The four fixture classes, in the order the fixtures list them.
pub const RESERVED_UNITS: [&str; 4] = [UNIT_INPUT, UNIT_OUTPUT, UNIT_CACHE_READ, UNIT_CACHE_WRITE];
