// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windows file identity, security descriptors and the handle-based rename of an open file (busbar-plugin-loader's
//! guarded document publication). std exposes none of these: no file index or volume serial on stable, no
//! security descriptor, and only a path-based rename, which cannot keep the deny-write handles the publication
//! holds. The calls take raw pointers into native records, so they live here.
//!
//! `unsafe` here: the zeroed info record and its query, the descriptor length query and read, the control read,
//! the component pointers and the security write, and the rename record's fill and call.

use std::fs::File;
use std::io;
use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
use std::path::Path;

use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::{
        Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
        GetSecurityDescriptorControl, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, SE_SACL_PRESENT,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_RENAME_INFO, FileRenameInfoEx, GetFileInformationByHandle,
        SetFileInformationByHandle,
    },
};

fn handle(file: &File) -> HANDLE {
    file.as_raw_handle() as HANDLE
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid rename destination")
}

/// The file's volume serial number and file index (`[volume 4 | index high 4 | index low 4]`, little-endian).
pub fn identity(file: &File) -> io::Result<[u8; 12]> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain output record of integers and FILETIMEs, valid all-zero.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is the live one `file` owns for the call and `info` a writable record of exactly the type
    // the call fills.
    if unsafe { GetFileInformationByHandle(handle(file), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = [0; 12];
    out[..4].copy_from_slice(&info.dwVolumeSerialNumber.to_le_bytes());
    out[4..8].copy_from_slice(&info.nFileIndexHigh.to_le_bytes());
    out[8..].copy_from_slice(&info.nFileIndexLow.to_le_bytes());
    Ok(out)
}

/// The file's self-relative security descriptor: owner, group, DACL and label.
pub fn security(file: &File) -> io::Result<Vec<u8>> {
    let flags = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | LABEL_SECURITY_INFORMATION;
    let mut needed = 0;
    // SAFETY: a null buffer of length 0 only asks for the descriptor's length, written to `needed`; the handle is
    // the live one `file` owns.
    unsafe {
        GetKernelObjectSecurity(handle(file), flags, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = vec![0; needed as usize];
    // SAFETY: `bytes` owns exactly `needed` writable bytes, the length passed; the handle is live.
    if unsafe {
        GetKernelObjectSecurity(
            handle(file),
            flags,
            bytes.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(needed as usize);
    Ok(bytes)
}

/// Whether `bytes` is a self-relative descriptor every component span of which lies inside it (owner and group
/// SIDs, SACL and DACL with every ACE), so no native read through a component pointer leaves the buffer.
pub fn valid_descriptor(bytes: &[u8]) -> bool {
    if bytes.len() < 20 || bytes[0] != 1 || u16::from_le_bytes([bytes[2], bytes[3]]) & 0x8000 == 0 {
        return false;
    }
    for (slot, sid) in [(4, true), (8, true), (12, false), (16, false)] {
        let Some(offset) = bytes
            .get(slot..slot + 4)
            .and_then(|word| <[u8; 4]>::try_from(word).ok())
            .map(|word| u32::from_le_bytes(word) as usize)
        else {
            return false;
        };
        if offset == 0 {
            continue;
        }
        let Some(header) = bytes.get(offset..).and_then(|tail| tail.get(..8)) else {
            return false;
        };
        let length = if sid {
            if header[0] != 1 || header[1] > 15 {
                return false;
            }
            8 + usize::from(header[1]) * 4
        } else {
            usize::from(u16::from_le_bytes([header[2], header[3]]))
        };
        if offset < 20
            || length < 8
            || offset
                .checked_add(length)
                .is_none_or(|end| end > bytes.len())
        {
            return false;
        }
        if !sid {
            let mut at = offset + 8;
            for _ in 0..u16::from_le_bytes([header[4], header[5]]) {
                let Some(ace) = bytes.get(at..).and_then(|tail| tail.get(..4)) else {
                    return false;
                };
                let size = usize::from(u16::from_le_bytes([ace[2], ace[3]]));
                if size < 4 || at.checked_add(size).is_none_or(|end| end > offset + length) {
                    return false;
                }
                at += size;
            }
        }
    }
    true
}

/// Sets the file's owner, group, DACL (its protection as the descriptor states it) and, when the descriptor has
/// one, its label, from a self-relative descriptor [`security`] read. A descriptor whose spans do not check
/// ([`valid_descriptor`]) is refused before any native call.
pub fn set_security(file: &File, descriptor: &[u8]) -> io::Result<()> {
    if !valid_descriptor(descriptor) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid document publication security descriptor spans",
        ));
    }
    let mut descriptor = descriptor.to_vec();
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: `descriptor` is a self-relative descriptor whose every span `valid_descriptor` checked, owned and
    // writable for the call; `control` and `revision` are writable outputs.
    if unsafe {
        GetSecurityDescriptorControl(descriptor.as_mut_ptr().cast(), &mut control, &mut revision)
    } == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid document publication security descriptor control",
        ));
    }
    let protection = if control & SE_DACL_PROTECTED != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    // Each component offset is read from the checked header; 0 is an absent component (null).
    let offsets: [usize; 4] = [4, 8, 12, 16].map(|slot| {
        u32::from_le_bytes([
            descriptor[slot],
            descriptor[slot + 1],
            descriptor[slot + 2],
            descriptor[slot + 3],
        ]) as usize
    });
    let pointer = descriptor.as_mut_ptr();
    let component = |offset: usize| {
        if offset == 0 {
            std::ptr::null_mut()
        } else {
            // SAFETY: `valid_descriptor` checked that this component's whole span starts at `offset` inside the
            // buffer `pointer` points at, so the offset pointer stays in the same allocation.
            unsafe { pointer.add(offset).cast() }
        }
    };
    // Setting a null label SACL synthesises SE_SACL_PRESENT. If the original label SACL was absent, leave the
    // same-parent temporary's label unchanged; the caller's exact readback still refuses any differing policy.
    let label = if control & SE_SACL_PRESENT != 0 {
        LABEL_SECURITY_INFORMATION
    } else {
        0
    };
    // SAFETY: the handle is the live one `file` owns, and every component pointer points at a checked span of
    // `descriptor`, which lives (unmoved) for the synchronous call. The filesystem-specific API keeps the DACL's
    // automatic inheritance as recorded.
    let result = unsafe {
        SetSecurityInfo(
            handle(file),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | label
                | protection,
            component(offsets[0]),
            component(offsets[1]),
            component(offsets[3]).cast(),
            component(offsets[2]).cast(),
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

/// Renames the open `file` to the absolute `destination` through its handle (`FileRenameInfoEx`), replacing an
/// existing destination when `replace` (POSIX semantics, so the original's deny-write handles stay live).
pub fn rename(file: &File, destination: &Path, replace: bool) -> io::Result<()> {
    let name: Vec<u16> = destination.as_os_str().encode_wide().collect();
    if name.is_empty() || name.contains(&0) || !destination.is_absolute() {
        return Err(invalid());
    }
    let name_bytes = name.len().checked_mul(2).ok_or_else(invalid)?;
    let name_bytes_u32 = u32::try_from(name_bytes).map_err(|_| invalid())?;
    let length = std::mem::offset_of!(FILE_RENAME_INFO, FileName)
        .checked_add(name_bytes)
        .ok_or_else(invalid)?
        .max(std::mem::size_of::<FILE_RENAME_INFO>());
    let length_u32 = u32::try_from(length).map_err(|_| invalid())?;
    // usize storage gives FILE_RENAME_INFO its native pointer alignment. The filename offset comes from windows-sys,
    // including platform ABI padding.
    let mut storage = vec![0usize; length.div_ceil(std::mem::size_of::<usize>())];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // Every write below stays inside `storage`: it is zero-initialised, pointer-aligned and spans the whole native
    // header and the UTF-16 name (`length`).
    // FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS lets the original's deny-write/byte-lock handles
    // remain live during replacement.
    let flags = if replace {
        0x0000_0001 | 0x0000_0002
    } else {
        0
    };
    // SAFETY: `info` points at the start of `storage`, aligned for and covering the header.
    unsafe { (*info).Anonymous.Flags = flags };
    // SAFETY: as above.
    unsafe { (*info).RootDirectory = std::ptr::null_mut() };
    // SAFETY: as above.
    unsafe { (*info).FileNameLength = name_bytes_u32 };
    // SAFETY: as above; the field address stays inside `storage`.
    let target = unsafe { std::ptr::addr_of_mut!((*info).FileName) }.cast::<u16>();
    // SAFETY: `target` is the name field inside `storage`, which holds `name.len()` UTF-16 units after it
    // (`length` covers the field offset plus the name's bytes); `name` is a distinct allocation of that length.
    unsafe { std::ptr::copy_nonoverlapping(name.as_ptr(), target, name.len()) };
    // SAFETY: the handle is the live one `file` owns, and `info` is the complete record of `length_u32` bytes, alive
    // and unmoved for the synchronous call.
    let renamed = unsafe {
        SetFileInformationByHandle(handle(file), FileRenameInfoEx, info.cast(), length_u32)
    };
    if renamed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A descriptor whose spans leave the buffer is refused before any call; a file's own descriptor checks,
    /// reads back after a set, and the identity of one open file is stable.
    #[test]
    fn descriptors_check_and_round_trip() {
        assert!(!super::valid_descriptor(&[1, 0, 0, 0x80]));
        let mut forged = vec![1, 0, 4, 0x80, 0xff, 0, 0, 0];
        forged.resize(20, 0);
        assert!(
            !super::valid_descriptor(&forged),
            "an owner offset past the end"
        );
        let dir = std::env::temp_dir().join(format!("busbar-ffi-win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = std::fs::File::create(dir.join("doc")).expect("file");
        let descriptor = super::security(&file).expect("security");
        assert!(super::valid_descriptor(&descriptor));
        super::set_security(&file, &descriptor).expect("set");
        assert_eq!(super::security(&file).expect("security"), descriptor);
        assert_eq!(
            super::identity(&file).expect("id"),
            super::identity(&file).expect("id")
        );
        let target = dir.join("renamed");
        super::rename(&file, &target, false).expect("rename");
        assert!(target.exists());
        drop(file);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
