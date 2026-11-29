// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::sign::Manifest;
use busbar_plugin_sdk::json;
use serde::Deserialize;
use std::cell::Cell;
use std::io::{self, Read};

pub const MANIFEST_FILE: &str = "manifest.json";

const MAX_LIB_BYTES: u64 = 256 * 1024 * 1024;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

pub const MAX_TARBALL_FILE_BYTES: u64 = MAX_LIB_BYTES + MAX_MANIFEST_BYTES;

const TAR_FRAMING_BUDGET: u64 = 64 * 1024;
const TAR_BLOCK_BYTES: u64 = 512;
const GNU_NAME_FIELD_BYTES: u64 = 100;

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
    let framing_bytes = package_framing_bytes(
        manifest_json.len() as u64,
        lib_bytes.len() as u64,
        lib_name.len() as u64,
    );
    if framing_bytes > TAR_FRAMING_BUDGET {
        return Err(format!(
            "tar framing is {framing_bytes} bytes, exceeding the {TAR_FRAMING_BUDGET}-byte cap"
        ));
    }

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

fn package_framing_bytes(manifest_bytes: u64, library_bytes: u64, lib_name_bytes: u64) -> u64 {
    let padding = |size: u64| size.next_multiple_of(TAR_BLOCK_BYTES) - size;
    // Two regular member headers and two end blocks.
    let mut framing = 4 * TAR_BLOCK_BYTES + padding(manifest_bytes) + padding(library_bytes);
    if lib_name_bytes > GNU_NAME_FIELD_BYTES {
        // tar emits a GNU extension header and a NUL-terminated, padded basename.
        framing += TAR_BLOCK_BYTES + (lib_name_bytes + 1).next_multiple_of(TAR_BLOCK_BYTES);
    }
    framing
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

fn read_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    cap: u64,
    what: &str,
) -> Result<Vec<u8>, String> {
    let size = entry.size();

    let mut buf = Vec::with_capacity(size.min(MEMBER_RESERVE_CEILING) as usize);

    entry
        .take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {what} member: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("{what} member exceeds the {cap}-byte cap"));
    }
    if buf.len() as u64 != size {
        let err = io::Error::from(io::ErrorKind::UnexpectedEof);
        return Err(format!("cannot read {what} member: {err}"));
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
        super::check_member_size(entry.size(), cap, what)?;
        super::read_entry(entry, cap, what)
    }
}

struct EofAsKind<R>(R);

impl<R: Read> Read for EofAsKind<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => io::ErrorKind::UnexpectedEof.into(),
            _ => e,
        })
    }
}

struct TarOutput<'a, R> {
    decoder: R,
    remaining: &'a Cell<u64>,
}

impl<R: Read> Read for TarOutput<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.remaining.get();
        if remaining == 0 {
            // A nonempty read verifies the gzip footer when no output remains.
            return match self.decoder.read(&mut [0])? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tar framing exceeds its decompressed byte budget",
                )),
            };
        }
        let len = remaining.min(buf.len() as u64) as usize;
        let read = self.decoder.read(&mut buf[..len])?;
        self.remaining.set(remaining - read as u64);
        Ok(read)
    }
}

impl<R: Read> TarOutput<'_, R> {
    fn finish(mut self) -> io::Result<()> {
        let mut buf = [0; 8192];
        while self.read(&mut buf)? != 0 {}
        Ok(())
    }
}

pub fn unpack(bytes: &[u8]) -> Result<UnpackedPlugin, String> {
    unpack_with_framing_budget(bytes, TAR_FRAMING_BUDGET)
}

fn unpack_with_framing_budget(bytes: &[u8], framing_budget: u64) -> Result<UnpackedPlugin, String> {
    let remaining = Cell::new(framing_budget);
    let mut archive = tar::Archive::new(TarOutput {
        decoder: EofAsKind(flate2::read::GzDecoder::new(bytes)),
        remaining: &remaining,
    });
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
                crate::refusal::diagnostic_label(&path.to_string_lossy())
            ));
        }
        let name = path
            .file_name()
            .and_then(|f| f.to_str())
            .ok_or_else(|| "archive entry has no usable filename".to_string())?
            .to_string();
        let is_manifest = name == MANIFEST_FILE;
        let (cap, what) = if is_manifest {
            if manifest.is_some() {
                return Err("archive contains more than one manifest.json".to_string());
            }
            (MAX_MANIFEST_BYTES, "manifest")
        } else {
            if let Some((previous_name, _)) = &lib {
                return Err(format!(
                    "archive contains more than one library member ('{}' and '{}'); \
                     a plugin tarball holds exactly one",
                    crate::refusal::diagnostic_label(previous_name),
                    crate::refusal::diagnostic_label(&name)
                ));
            }
            (MAX_LIB_BYTES, "library")
        };

        // tar reads extension metadata before yielding an entry. Credit only a
        // validated regular member's payload so metadata and padding share the framing budget.
        let size = entry.size();
        check_member_size(size, cap, what)?;
        remaining.set(remaining.get() + size);
        let raw = read_entry(&mut entry, cap, what)?;

        if is_manifest {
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
            lib = Some((name, raw));
        }
    }

    // The tar iterator can stop at its first zero block, before gzip checks the footer.
    archive
        .into_inner()
        .finish()
        .map_err(|e| format!("corrupt tar.gz archive: {e}"))?;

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
        check_member_size, json, package, package_framing_bytes, unpack,
        unpack_with_framing_budget, EofAsKind, Manifest, TarOutput, MAX_LIB_BYTES,
        MAX_MANIFEST_BYTES, TAR_BLOCK_BYTES, TAR_FRAMING_BUDGET,
    };
    use std::cell::Cell;
    use std::io::{self, Read as _, Write as _};

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_long_library_basename_round_trips() {
        let manifest = Manifest::default();
        let name = format!("lib{}.so", "a".repeat(180));
        let library = b"library bytes";
        let archive = package(&manifest, &name, library).unwrap();
        let plugin = unpack(&archive).unwrap();
        assert_eq!(plugin.manifest, manifest);
        assert_eq!(plugin.lib_name, name);
        assert_eq!(plugin.lib_bytes, library);
    }

    #[test]
    fn package_framing_counts_actual_padding_and_gnu_long_names() {
        let block = TAR_BLOCK_BYTES;
        let budget = TAR_FRAMING_BUDGET;
        let longest_aligned_name = budget - 5 * block - 1;
        assert_eq!(package_framing_bytes(block, block, 100), 4 * block);
        assert_eq!(package_framing_bytes(block, block, 101), 6 * block);
        assert_eq!(
            package_framing_bytes(block, block, longest_aligned_name),
            budget
        );
        assert_eq!(
            package_framing_bytes(block, block, longest_aligned_name + 1),
            budget + block
        );
        assert_eq!(
            package_framing_bytes(block - 1, block, longest_aligned_name),
            budget + 1
        );
    }

    #[test]
    fn a_padded_archive_uses_the_same_budget_to_read_to_gzip_eof() {
        let manifest = Manifest::default();
        let library = vec![42; 4 * 1024];
        let compressed = package(&manifest, "lib.so", &library).unwrap();
        let mut archive = Vec::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_end(&mut archive)
            .unwrap();
        // A common tar record contains twenty 512-byte blocks.
        archive.resize(archive.len().next_multiple_of(20 * 512), 0);
        let payload_bytes = json::to_vec_pretty(&manifest).unwrap().len() + library.len();
        let framing_budget = (archive.len() - payload_bytes) as u64;
        let compressed = gzip(&archive);

        assert_eq!(
            unpack_with_framing_budget(&compressed, framing_budget)
                .unwrap()
                .lib_bytes,
            library
        );
        let err = unpack_with_framing_budget(&compressed, framing_budget - 1).unwrap_err();
        assert_eq!(
            err,
            "corrupt tar.gz archive: tar framing exceeds its decompressed byte budget"
        );
    }

    #[test]
    fn gzip_completion_checks_crc_and_size_at_the_byte_limit() {
        let bytes = b"gzip completion";
        let compressed = gzip(bytes);
        let finish = |input: &[u8]| {
            TarOutput {
                decoder: EofAsKind(flate2::read::GzDecoder::new(input)),
                remaining: &Cell::new(bytes.len() as u64),
            }
            .finish()
        };
        finish(&compressed).unwrap();

        for bytes_from_end in [8, 4] {
            let mut altered = compressed.clone();
            let index = altered.len() - bytes_from_end;
            altered[index] ^= 1;
            assert_eq!(
                finish(&altered).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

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
