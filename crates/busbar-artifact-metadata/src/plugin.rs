// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Checks for three nonempty ASCII decimal components separated by dots.
/// Leading zeros are allowed, and the first `-` or `+` starts an unchecked suffix.
#[must_use]
pub fn valid_semver(v: &str) -> bool {
    let mut dots = 0;
    let mut has_digit = false;
    for byte in v.bytes() {
        match byte {
            b'0'..=b'9' => has_digit = true,
            b'.' if has_digit && dots < 2 => {
                dots += 1;
                has_digit = false;
            }
            b'-' | b'+' => break,
            _ => return false,
        }
    }
    dots == 2 && has_digit
}
