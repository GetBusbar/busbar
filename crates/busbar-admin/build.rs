// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    const SOURCE: &str = "../../dist/default/openapi.json";
    println!("cargo:rerun-if-changed={SOURCE}");
    let document = std::fs::read_to_string(SOURCE)?;
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let file = std::fs::File::create(out.join("openapi.json.gz"))?;
    let mut gzip = flate2::GzBuilder::new()
        .mtime(0)
        .write(file, flate2::Compression::best());
    gzip.write_all(document.as_bytes())?;
    gzip.finish()?;
    println!("cargo:rustc-env=OPENAPI_BYTES={}", document.len());
    Ok(())
}
