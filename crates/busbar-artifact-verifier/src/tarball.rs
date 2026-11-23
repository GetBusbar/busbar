// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::sign::Manifest;
use busbar_json as json;
use serde::Deserialize;
use std::io::Read as _;

pub const MANIFEST_FILE: &str = "manifest.json";

const MAX_LIB_BYTES: u64 = 256 * 1024 * 1024;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

pub const MAX_TARBALL_FILE_BYTES: u64 = MAX_LIB_BYTES + MAX_MANIFEST_BYTES;

/// A plugin tarball unpacked in memory: the parsed signed manifest plus the exact library bytes.
#[derive(Debug)]
pub struct UnpackedPlugin {
    pub manifest: Manifest,
    /// The library member's archived filename (display only - identity comes from the manifest).
    pub lib_name: String,
    pub lib_bytes: Vec<u8>,
}

pub fn is_plugin_tarball(file: &str) -> bool {
    file.ends_with(".tar.gz") || file.ends_with(".tgz")
}

pub fn package(manifest: &Manifest, lib_name: &str, lib_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if lib_name.is_empty()
        || lib_name == MANIFEST_FILE
        || lib_name.contains('/')
        || lib_name.contains('\\')
    {
        return Err(format!("invalid library file name '{lib_name}'"));
    }
    check_member_size(lib_bytes.len() as u64, MAX_LIB_BYTES, "library")?;
    let manifest_json =
        json::to_vec_pretty(manifest).map_err(|e| format!("manifest serialize failed: {e}"))?;
    check_member_size(manifest_json.len() as u64, MAX_MANIFEST_BYTES, "manifest")?;

    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut add = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, name, bytes)
            .map_err(|e| format!("tar append '{name}' failed: {e}"))
    };
    add(MANIFEST_FILE, &manifest_json)?;
    add(lib_name, lib_bytes)?;
    let gz = tar
        .into_inner()
        .map_err(|e| format!("tar finalize failed: {e}"))?;
    gz.finish()
        .map_err(|e| format!("gzip finalize failed: {e}"))
}

const MEMBER_RESERVE_CEILING: u64 = 64 * 1024;

fn check_member_size(size: u64, cap: u64, what: &str) -> Result<(), String> {
    if size > cap {
        return Err(format!(
            "{what} member is {size} bytes, exceeding the {cap}-byte cap"
        ));
    }
    Ok(())
}

fn read_entry_bounded<R: std::io::Read>(
    entry: &mut tar::Entry<'_, R>,
    cap: u64,
    what: &str,
) -> Result<Vec<u8>, String> {
    let size = entry.size();
    check_member_size(size, cap, what)?;

    let mut buf = Vec::with_capacity(size.min(MEMBER_RESERVE_CEILING) as usize);

    entry
        .take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {what} member: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("{what} member exceeds the {cap}-byte cap"));
    }
    Ok(buf)
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    pub const MAX_LIB_BYTES: u64 = super::MAX_LIB_BYTES;
    pub const MAX_MANIFEST_BYTES: u64 = super::MAX_MANIFEST_BYTES;
    pub const MEMBER_RESERVE_CEILING: u64 = super::MEMBER_RESERVE_CEILING;
    pub fn read_entry_bounded<R: std::io::Read>(
        entry: &mut tar::Entry<'_, R>,
        cap: u64,
        what: &str,
    ) -> Result<Vec<u8>, String> {
        super::read_entry_bounded(entry, cap, what)
    }
}

struct EofAsKind<R>(R);

impl<R: std::io::Read> std::io::Read for EofAsKind<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => std::io::ErrorKind::UnexpectedEof.into(),
            _ => e,
        })
    }
}

pub fn unpack(bytes: &[u8]) -> Result<UnpackedPlugin, String> {
    let gz = EofAsKind(flate2::read::GzDecoder::new(bytes));
    let mut archive = tar::Archive::new(gz);
    let mut manifest: Option<Manifest> = None;
    let mut lib: Option<(String, Vec<u8>)> = None;

    let entries = archive
        .entries()
        .map_err(|e| format!("not a readable tar.gz archive: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("corrupt tar.gz archive: {e}"))?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(format!(
                "archive contains a non-regular-file entry ({:?}); a plugin tarball holds exactly \
                 manifest.json and the library",
                entry.header().entry_type()
            ));
        }
        let path = entry
            .path()
            .map_err(|e| format!("archive entry has an unreadable path: {e}"))?;

        if path.components().any(|c| {
            !matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        }) {
            return Err(format!(
                "archive entry '{}' has an unsafe path (absolute or parent reference)",
                path.display()
            ));
        }
        let name = path
            .file_name()
            .and_then(|f| f.to_str())
            .ok_or_else(|| "archive entry has no usable filename".to_string())?
            .to_string();
        if name == MANIFEST_FILE {
            if manifest.is_some() {
                return Err("archive contains more than one manifest.json".to_string());
            }
            let raw = read_entry_bounded(&mut entry, MAX_MANIFEST_BYTES, "manifest")?;
            // Known Manifest fields are nonrecursive. Preserve the legacy typed reader's
            // iterative skipping of unknown SeriesDecl fields, inside the existing byte cap.
            let mut reader = json::Deserializer::from_slice(&raw);
            let m = Manifest::deserialize(&mut reader)
                .map_err(json::Error::from)
                .map_err(|e| format!("manifest.json does not parse: {e}"))?;
            reader
                .end()
                .map_err(json::Error::from)
                .map_err(|e| format!("manifest.json does not parse: {e}"))?;
            manifest = Some(m);
        } else {
            if lib.is_some() {
                return Err(format!(
                    "archive contains more than one library member ('{}' and '{name}'); a plugin \
                     tarball holds exactly one",
                    lib.as_ref().map(|(n, _)| n.as_str()).unwrap_or("?")
                ));
            }
            let raw = read_entry_bounded(&mut entry, MAX_LIB_BYTES, "library")?;
            lib = Some((name, raw));
        }
    }

    let manifest = manifest.ok_or_else(|| "archive has no manifest.json".to_string())?;
    let (lib_name, lib_bytes) = lib.ok_or_else(|| "archive has no library member".to_string())?;
    Ok(UnpackedPlugin {
        manifest,
        lib_name,
        lib_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        check_member_size, json, package, unpack, Manifest, MAX_LIB_BYTES, MAX_MANIFEST_BYTES,
    };

    #[test]
    fn package_enforces_the_serialized_manifest_size_cap() {
        let mut manifest = Manifest::default();
        let base_size = json::to_vec_pretty(&manifest).unwrap().len() as u64;
        let exact_description_len = (MAX_MANIFEST_BYTES - base_size) as usize;
        manifest.description = "x".repeat(exact_description_len);
        assert_eq!(
            json::to_vec_pretty(&manifest).unwrap().len() as u64,
            MAX_MANIFEST_BYTES
        );
        let archive = package(&manifest, "lib.so", b"library bytes").unwrap();
        assert_eq!(
            unpack(&archive).unwrap().manifest.description.len(),
            exact_description_len
        );

        manifest.description = "x".repeat(MAX_MANIFEST_BYTES as usize + 1);
        let oversized_manifest_size = base_size + manifest.description.len() as u64;
        assert_eq!(
            package(&manifest, "lib.so", b"library bytes").unwrap_err(),
            format!("manifest member is {oversized_manifest_size} bytes, exceeding the {MAX_MANIFEST_BYTES}-byte cap")
        );
    }

    #[test]
    fn library_member_size_check_accepts_the_cap_and_refuses_one_byte_over() {
        assert_eq!(
            check_member_size(MAX_LIB_BYTES, MAX_LIB_BYTES, "library"),
            Ok(())
        );
        let oversized = MAX_LIB_BYTES + 1;
        assert_eq!(
            check_member_size(oversized, MAX_LIB_BYTES, "library").unwrap_err(),
            format!("library member is {oversized} bytes, exceeding the {MAX_LIB_BYTES}-byte cap")
        );
    }
}
