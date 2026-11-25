// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `openapi-additive`: the served OpenAPI only adds against the committed baseline. `openapi-breaking
//! --since-tag`: no breaking change since the last final tag (the check finds the tag itself). Scaffold:
//! the dispatch in main.rs is final; the bodies and `openapi_tests.rs` are the program.

use std::path::Path;

use crate::Outcome;

pub(crate) fn additive(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("openapi-additive: not implemented yet".to_owned())
}

pub(crate) fn breaking(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("openapi-breaking: not implemented yet".to_owned())
}
