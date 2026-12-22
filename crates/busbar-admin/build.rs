// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::PathBuf;

/// Strip insignificant JSON whitespace outside string literals while preserving every byte inside
/// strings and key ordering. Reduces both embedded gzipped `.rodata` and runtime heap allocation.
fn minify_json(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    for &b in raw {
        if in_string {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else if b == b'"' {
            in_string = true;
            out.push(b);
        } else if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            out.push(b);
        }
    }
    assert!(!in_string, "unterminated string literal in openapi.json");
    out
}

fn main() -> std::io::Result<()> {
    const SOURCE: &str = "../../dist/default/openapi.json";
    println!("cargo:rerun-if-changed={SOURCE}");
    let document = std::fs::read_to_string(SOURCE)?;
    let minified = minify_json(document.as_bytes());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let file = std::fs::File::create(out.join("openapi.json.gz"))?;
    let mut gzip = flate2::GzBuilder::new()
        .mtime(0)
        .write(file, flate2::Compression::best());
    gzip.write_all(&minified)?;
    gzip.finish()?;
    println!("cargo:rustc-env=OPENAPI_BYTES={}", minified.len());
    Ok(())
}
