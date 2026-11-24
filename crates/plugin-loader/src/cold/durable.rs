// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code of `crate::durable`: the refusal of a durable path that exists and is no directory.

use std::io;
use std::path::Path;

/// The refusal for a path that exists and is not a directory.
#[cold]
pub(crate) fn not_a_directory(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{} exists and is not a directory", path.display()),
    )
}
