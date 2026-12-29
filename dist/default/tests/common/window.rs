// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// The real-time window of the 60 s tests, in whole seconds: `BUSBAR_LOOP_WINDOW_S` (1..=60), or
/// 60 (the full window) when unset. A value outside 1..=60 or not a number panics naming the
/// variable; it is never defaulted silently.
#[allow(dead_code)]
pub fn loop_window_s() -> u64 {
    const VAR: &str = "BUSBAR_LOOP_WINDOW_S";
    match std::env::var(VAR) {
        Err(std::env::VarError::NotPresent) => 60,
        Err(e) => panic!("{VAR} is not readable: {e}"),
        Ok(v) => match v.parse::<u64>() {
            Ok(n) if (1..=60).contains(&n) => n,
            _ => panic!("{VAR} must be a whole number of seconds in 1..=60, got {v:?}"),
        },
    }
}
