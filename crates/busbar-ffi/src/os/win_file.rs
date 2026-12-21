// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windows file identity, security descriptors, and handle-based rename (`FileRenameInfoEx`).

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

/// Returns `[volume_serial(4) | index_high(4) | index_low(4)]` in little-endian.
pub fn identity(file: &File) -> io::Result<[u8; 12]> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is plain integer/FILETIME data, valid zeroed.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a live handle and `info` is a valid writable output struct.
    if unsafe { GetFileInformationByHandle(handle(file), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = [0; 12];
    out[..4].copy_from_slice(&info.dwVolumeSerialNumber.to_le_bytes());
    out[4..8].copy_from_slice(&info.nFileIndexHigh.to_le_bytes());
    out[8..].copy_from_slice(&info.nFileIndexLow.to_le_bytes());
    Ok(out)
}

/// Reads the file's self-relative security descriptor (owner, group, DACL, label).
pub fn security(file: &File) -> io::Result<Vec<u8>> {
    let flags = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | LABEL_SECURITY_INFORMATION;
    let mut needed = 0;
    // SAFETY: null buffer with length 0 queries required byte size into `needed`.
    unsafe {
        GetKernelObjectSecurity(handle(file), flags, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = vec![0; needed as usize];
    // SAFETY: `bytes` provides `needed` writable bytes and `file`'s handle is live.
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

/// Validates that all self-relative descriptor component spans (SIDs, ACLs, ACEs) lie within `bytes`.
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

/// Applies a validated self-relative security descriptor (owner, group, DACL, optional label) to `file`.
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
    // SAFETY: `valid_descriptor` verified all spans in `descriptor`; outputs are valid writable refs.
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
            // SAFETY: `valid_descriptor` checked that `offset` and its component span lie inside `descriptor`.
            unsafe { pointer.add(offset).cast() }
        }
    };
    // Passing a null label SACL synthesizes `SE_SACL_PRESENT`; skip `LABEL_SECURITY_INFORMATION` when absent.
    let label = if control & SE_SACL_PRESENT != 0 {
        LABEL_SECURITY_INFORMATION
    } else {
        0
    };
    // SAFETY: `file`'s handle is live and every component pointer targets a verified span in `descriptor`.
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

/// Renames `file` via handle (`FileRenameInfoEx`) with POSIX replacement semantics when `replace` is true.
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
    // `usize` backing guarantees pointer alignment for `FILE_RENAME_INFO` plus the trailing UTF-16 name.
    let mut storage = vec![0usize; length.div_ceil(std::mem::size_of::<usize>())];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS preserves open deny-write handles.
    let flags = if replace {
        0x0000_0001 | 0x0000_0002
    } else {
        0
    };
    // SAFETY: `info` is pointer-aligned and `storage` covers the full `FILE_RENAME_INFO` header.
    unsafe { (*info).Anonymous.Flags = flags };
    // SAFETY: same as above.
    unsafe { (*info).RootDirectory = std::ptr::null_mut() };
    // SAFETY: same as above.
    unsafe { (*info).FileNameLength = name_bytes_u32 };
    // SAFETY: same as above; `FileName` lies within `storage`.
    let target = unsafe { std::ptr::addr_of_mut!((*info).FileName) }.cast::<u16>();
    // SAFETY: `storage` was sized for `offset_of!(FileName) + name_bytes`; `name` does not overlap.
    unsafe { std::ptr::copy_nonoverlapping(name.as_ptr(), target, name.len()) };
    // SAFETY: `file`'s handle is live and `info` is valid for `length_u32` bytes for the synchronous call.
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
