// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! macOS extended ACLs of an open file, as text (busbar-plugin-loader's guarded document publication keeps a
//! replaced document's ACL). No safe crate reads or writes them: neither std, rustix nor libc's safe surface wraps
//! `acl_get_fd_np`/`acl_set_fd_np`, which take and return raw native allocations.
//!
//! `unsafe` here: the foreign declarations, the one free, the read (get, to-text, the text view) and the write
//! (init or from-text, set).

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

/// `ACL_TYPE_EXTENDED` (sys/acl.h).
const ACL_TYPE_EXTENDED: libc::c_uint = 0x100;

// SAFETY: the declarations are libSystem's ACL API exactly as sys/acl.h states them (acl_t is an opaque pointer,
// acl_type_t an unsigned int); each call below states its own contract.
unsafe extern "C" {
    fn acl_init(count: libc::c_int) -> *mut libc::c_void;
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_uint) -> *mut libc::c_void;
    fn acl_to_text(acl: *mut libc::c_void, len: *mut libc::ssize_t) -> *mut libc::c_char;
    fn acl_from_text(text: *const libc::c_char) -> *mut libc::c_void;
    fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, kind: libc::c_uint) -> libc::c_int;
    fn acl_free(value: *mut libc::c_void) -> libc::c_int;
}

/// One native allocation of the ACL API (an ACL or its text), freed once on drop. Never null.
struct Owned(*mut libc::c_void);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: an Owned is made only from a non-null return of acl_init, acl_get_fd_np, acl_from_text or
        // acl_to_text, each an allocation the caller owns and releases with acl_free; it is freed exactly once.
        unsafe {
            acl_free(self.0);
        }
    }
}

/// Runs `f` over the file's extended ACL text (an empty slice when it has none) and answers what it returns.
pub fn read_extended<R>(file: &File, f: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
    // SAFETY: the descriptor is the live one `file` owns for the call; ACL_TYPE_EXTENDED is the platform value.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // macOS reports ENOENT for an existing regular file with no extended ACL.
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(f(&[]));
        }
        return Err(error);
    }
    let acl = Owned(acl);
    let mut len = 0;
    // SAFETY: `acl.0` is the live ACL just read; `len` is a writable ssize_t for the call.
    let text = unsafe { acl_to_text(acl.0, &mut len) };
    if text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let text = Owned(text.cast());
    // SAFETY: acl_to_text answered a non-null, NUL-terminated allocated text, valid until `text` drops, which
    // outlives this borrow.
    let bytes = unsafe { CStr::from_ptr(text.0.cast()) };
    Ok(f(bytes.to_bytes()))
}

/// Sets the file's extended ACL from its text (`bytes` empty: no extended entries).
#[expect(
    clippy::multiple_unsafe_ops_per_block,
    reason = "the ACL is made by one of two constructors (the branch picks it) under the one SAFETY comment; a block per arm would raise this file.s pinned token count in the register for no new operation"
)]
pub fn set_extended(file: &File, bytes: &[u8]) -> io::Result<()> {
    let text = CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: an empty ACL is initialised explicitly; otherwise `text` is a NUL-terminated string that lives for
    // the call, parsed by the native parser. Both answer a newly owned ACL or null.
    let acl = unsafe {
        if bytes.is_empty() {
            acl_init(0)
        } else {
            acl_from_text(text.as_ptr())
        }
    };
    if acl.is_null() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let acl = Owned(acl);
    // SAFETY: `acl.0` is the live ACL just made and the descriptor is the live one `file` owns for the call.
    if unsafe { acl_set_fd_np(file.as_raw_fd(), acl.0, ACL_TYPE_EXTENDED) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A fresh file reads an empty extended ACL; an empty ACL sets and reads back empty; a text that is no ACL is
    /// refused.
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
        drop(file);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
