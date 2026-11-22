// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Byte search shared by the driver and the mock.

/// Whether `needle` occurs in `hay` (an empty needle always does).
pub fn memfind(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memfind_matches_driver_semantics() {
        assert!(memfind(b"abc", b"")); // red today: windows(0) panics
        assert!(memfind(b"", b""));
        assert!(memfind(b"xx\"tools\"", b"\"tools\""));
        assert!(!memfind(b"ab", b"abc"));
    }
}
