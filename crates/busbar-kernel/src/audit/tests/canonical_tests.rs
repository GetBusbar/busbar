// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The canonical form's nesting bound ([`MAX_DEPTH`]) at its published value.

use super::*;

/// One object nesting `depth` containers in all: the outer object, then `depth - 1` arrays.
fn nested(depth: usize) -> String {
    let inner = depth - 1;
    format!("{{\"a\":{}{}}}", "[".repeat(inner), "]".repeat(inner))
}

#[test]
fn max_depth_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_DEPTH, 64);
    let at_bound = canonical_object(&nested(64));
    assert_eq!(
        at_bound.as_deref(),
        Ok(nested(64).as_str()),
        "64 nested containers are canonicalised"
    );
    assert_eq!(
        canonical_object(&nested(65)),
        Err(()),
        "65 nested containers are refused"
    );
}
