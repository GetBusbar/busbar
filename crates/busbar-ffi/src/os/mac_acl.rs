// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! macOS extended ACL read/write wrappers over libSystem `acl_*_fd_np`.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

const ACL_TYPE_EXTENDED: libc::c_uint = 0x100;

// SAFETY: signatures match macOS <sys/acl.h>; `acl_init` takes only a count and returns an owned ACL or null.
unsafe extern "C" {
    safe fn acl_init(count: libc::c_int) -> *mut libc::c_void;
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_uint) -> *mut libc::c_void;
    fn acl_to_text(acl: *mut libc::c_void, len: *mut libc::ssize_t) -> *mut libc::c_char;
    fn acl_from_text(text: *const libc::c_char) -> *mut libc::c_void;
    fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, kind: libc::c_uint) -> libc::c_int;
    fn acl_free(value: *mut libc::c_void) -> libc::c_int;
}

struct Owned(*mut libc::c_void);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `Owned` wraps a non-null libSystem ACL allocation freed exactly once here.
        unsafe {
            acl_free(self.0);
        }
    }
}

impl Owned {
    fn text(&self) -> io::Result<AclText> {
        let mut len = 0;
        // SAFETY: `self.0` is a live non-null ACL handle and `len` is a valid out-parameter.
        let text = unsafe { acl_to_text(self.0, &mut len) };
        if text.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(AclText(Owned(text.cast())))
    }
}

struct AclText(Owned);

impl AclText {
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `acl_to_text` returns a NUL-terminated buffer valid until `self` is dropped.
        unsafe { CStr::from_ptr(self.0.0.cast()) }.to_bytes()
    }
}

/// Reads the file's extended ACL text (empty slice if none) and passes it to `f`.
pub fn read_extended<R>(file: &File, f: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
    // SAFETY: `file`'s descriptor is live for the call and `ACL_TYPE_EXTENDED` is the macOS constant.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // macOS reports ENOENT for an existing regular file with no extended ACL.
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(f(&[]));
        }
        return Err(error);
    }
    let text = Owned(acl).text()?;
    Ok(f(text.as_bytes()))
}

/// Sets the file's extended ACL from text (`bytes` empty clears extended entries).
pub fn set_extended(file: &File, bytes: &[u8]) -> io::Result<()> {
    let text = CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let acl = if bytes.is_empty() {
        acl_init(0)
    } else {
        // SAFETY: `text` is a live NUL-terminated string for the duration of the call.
        unsafe { acl_from_text(text.as_ptr()) }
    };
    if acl.is_null() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let acl = Owned(acl);
    // SAFETY: `acl.0` is a live ACL handle and `file`'s descriptor is open for the call.
    if unsafe { acl_set_fd_np(file.as_raw_fd(), acl.0, ACL_TYPE_EXTENDED) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn extended_acl_round_trip() {
        let dir = std::env::temp_dir().join(format!("busbar-ffi-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("doc");
        let file = std::fs::File::create(&path).expect("file");
        assert_eq!(
            super::read_extended(&file, <[u8]>::to_vec).expect("read"),
            b""
        );
        super::set_extended(&file, b"").expect("set empty");
        assert_eq!(
            super::read_extended(&file, <[u8]>::to_vec).expect("read"),
            b""
        );
        assert!(super::set_extended(&file, b"not an acl").is_err());
        // One entry: `everyone` (gid 12) may not delete the file.
        let deny = b"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete\n";
        super::set_extended(&file, deny).expect("set one entry");
        let written = super::read_extended(&file, <[u8]>::to_vec).expect("read");
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(deny)
        );
        super::set_extended(&file, &written).expect("set what was read");
        assert_eq!(
            super::read_extended(&file, <[u8]>::to_vec).expect("read"),
            written
        );
        super::set_extended(&file, b"").expect("clear");
        assert_eq!(
            super::read_extended(&file, <[u8]>::to_vec).expect("read"),
            b""
        );
        drop(file);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
