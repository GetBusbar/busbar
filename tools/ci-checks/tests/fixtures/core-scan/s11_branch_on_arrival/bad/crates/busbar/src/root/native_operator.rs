// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn label(signer: &Signer) -> u8 {
    match signer {
        Signer::Linked => 1,
        _ => 0,
    }
}
