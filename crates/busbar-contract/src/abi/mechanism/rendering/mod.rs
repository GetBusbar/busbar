// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATEMENT'S CANONICAL RENDERING, READ BACK: the signed manifest's rendering of a plugin's
//! Statement, read by every reader that must not open the plugin (`--validate`, `--list-plugins`,
//! the Discover stage). The format, its magic and its one writer and reader live in
//! `busbar_artifact_metadata::rendering`; a native image's rendering is made by the plugin loader's
//! `native_statement::render`. This module only re-exports the reader under its old path.

pub use busbar_artifact_metadata::rendering::{
    read, Read, ReadBlob, ReadFamily, ReadMeasurementClass, ReadNeed, Unreadable,
};
