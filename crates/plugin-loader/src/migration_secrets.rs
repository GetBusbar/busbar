// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unix `openat` helpers kept from the former migration-secret writer; durable_documents uses them.
//! This module is never used by serving or secret resolution.

#[cfg(unix)]
pub(crate) mod unix {
    use rustix::fs::{Mode, OFlags};
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::File;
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

    /// Open `name` under `dir`, never following a final symlink and never leaking the descriptor
    /// across exec. `create_mode` applies only with `OFlags::CREATE`.
    pub(crate) fn open_at(
        dir: &File,
        name: &CStr,
        flags: OFlags,
        create_mode: Mode,
    ) -> std::io::Result<File> {
        rustix::fs::openat(
            dir,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            create_mode,
        )
        .map(File::from)
        .map_err(std::io::Error::from)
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
                        OFlags::RDONLY | OFlags::DIRECTORY,
                        Mode::empty(),
                    )
                    .map_err(|error| failure("config directory (symlinks are refused)", error))?;
                }
                _ => return Err(failure("path", "unsupported config path component")),
            }
        }
        Ok((absolute, opened))
    }
}
