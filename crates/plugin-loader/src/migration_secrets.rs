// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unix `openat` helpers kept from the former migration-secret writer; durable_documents uses them.
//! This module is never used by serving or secret resolution.

#[cfg(unix)]
pub(crate) mod unix {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    fn failure(stage: &str, error: impl std::fmt::Display) -> String {
        format!(
            "cannot externalize migration secret ({stage}): {error}; source configuration was not modified"
        )
    }

    pub(crate) fn name(value: &OsStr) -> Result<CString, String> {
        CString::new(value.as_bytes()).map_err(|_| failure("path", "NUL in path"))
    }

    pub(crate) fn open_at(
        dir: &File,
        name: &CStr,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> std::io::Result<File> {
        // SAFETY: the descriptor and NUL-terminated name remain valid for this call. A
        // successful open returns a fresh owned descriptor, transferred exactly once to File.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            // SAFETY: successful openat returned this fresh descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    pub(crate) fn parent_directory(config_path: &Path) -> Result<(PathBuf, File), String> {
        let absolute = if config_path.is_absolute() {
            config_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|error| failure("launch directory", error))?
                .join(config_path)
        };
        if absolute
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(failure(
                "path",
                "use an absolute config path without '..' components",
            ));
        }
        let directory = absolute
            .parent()
            .ok_or_else(|| failure("path", "config needs a parent directory"))?;
        let mut opened = File::open("/").map_err(|error| failure("root directory", error))?;
        for component in directory.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(value) => {
                    opened = open_at(
                        &opened,
                        &name(value)?,
                        libc::O_RDONLY | libc::O_DIRECTORY,
                        0,
                    )
                    .map_err(|error| failure("config directory (symlinks are refused)", error))?;
                }
                _ => return Err(failure("path", "unsupported config path component")),
            }
        }
        Ok((absolute, opened))
    }
}
