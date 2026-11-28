// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windows containment of a trusted helper process (busbar-core-connector's `child_job`): a kill-on-close Job that
//! holds the suspended helper before its primary thread is resumed, the helper's private directory under a
//! protected owner-only DACL, and the native system directory. std has no Job objects, no thread snapshot, no
//! descriptor-from-SDDL and no `GetSystemDirectoryW`; windows-sys exposes them only as raw calls, so they live here.
//!
//! `unsafe` here: taking ownership of a fresh kernel handle, the SDDL conversion, the directory creation and the
//! descriptor's free, the system-directory read, the Job's creation and limit, the assignment, the thread snapshot
//! walk and its last-error read, the thread open, its owner check and resume, and the Job's termination.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::CreateDirectoryW,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        SystemInformation::GetSystemDirectoryW,
        Threading::{
            GetProcessIdOfThread, OpenThread, ResumeThread, THREAD_QUERY_LIMITED_INFORMATION,
            THREAD_SUSPEND_RESUME,
        },
    },
};

/// Why a Job step failed (content-free; the connector maps each to its own error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobError {
    /// The Job could not be made or configured, or the process could not enter it.
    Containment,
    /// The suspended process had no unique, validated primary thread, or it could not be resumed.
    PrimaryThread,
    /// The Job could not terminate its processes.
    Cleanup,
}

/// The sole owner of a fresh kernel handle, refusing the call's failure values.
fn owned(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: `owned` is called only on the fresh return of CreateJobObjectW, CreateToolhelp32Snapshot or
    // OpenThread, whose failure values (NULL, INVALID_HANDLE_VALUE) are refused above. So `handle` is an open
    // kernel handle this process owns that no other Rust value owns or closes; the OwnedHandle becomes its only
    // owner and closes it once.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

/// Creates the directory `path` with the security descriptor `sddl` (an SDDL text). Both are NUL-ended UTF-16;
/// a `path` with an interior NUL, or either text without its final NUL, is refused before any call. False: the
/// directory was not created.
pub fn create_private_directory(path: &[u16], sddl: &[u16]) -> bool {
    let ended = |text: &[u16]| {
        text.split_last()
            .is_some_and(|(last, rest)| *last == 0 && !rest.contains(&0))
    };
    if !ended(path) || !ended(sddl) {
        return false;
    }
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `sddl` is a NUL-ended UTF-16 text (checked above) that lives for the call; `&mut descriptor` is a
    // valid out-pointer for the allocated descriptor; the optional size out-pointer may be null.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        return false;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: `path` is a NUL-ended UTF-16 path with no interior NUL (checked above) that lives for the call;
    // `attributes` is a fully initialised SECURITY_ATTRIBUTES with its exact `nLength`, and its descriptor is the
    // one the conversion above returned, not yet freed.
    let created = unsafe { CreateDirectoryW(path.as_ptr(), &attributes) };
    // SAFETY: `descriptor` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, whose documented
    // release is LocalFree; it is freed exactly once, here, and neither it nor `attributes` is used afterwards.
    unsafe {
        LocalFree(descriptor);
    }
    created != 0
}

/// Writes the native system directory into `buffer` and answers its length in UTF-16 units (0: failed; at least
/// `buffer.len()`: it does not fit).
pub fn system_directory(buffer: &mut [u16]) -> usize {
    let len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is a live, exclusively borrowed `[u16]` of at least `len` units, so the pointer is writable
    // for the size the call is given, and it writes no more.
    (unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), len) }) as usize
}

/// A kill-on-close Job: closing its one handle (on drop, or when this process ends by any means) kills every
/// process it holds.
pub struct Job {
    handle: OwnedHandle,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job").finish_non_exhaustive()
    }
}

impl Job {
    /// A new, unnamed Job with default security whose processes die when its handle closes.
    pub fn kill_on_close() -> Result<Job, JobError> {
        // SAFETY: both arguments are optional and null here (default security, unnamed Job); the returned handle,
        // or its NULL failure, goes straight to `owned`.
        let handle = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })
            .ok_or(JobError::Containment)?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `handle` is the open Job handle just created (full access); the info pointer is `&limits`, a
        // live, initialised JOBOBJECT_EXTENDED_LIMIT_INFORMATION matching the JobObjectExtendedLimitInformation
        // class, and the length passed is its exact size.
        let configured = unsafe {
            SetInformationJobObject(
                raw(&handle),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        };
        if configured == 0 {
            return Err(JobError::Containment);
        }
        Ok(Job { handle })
    }

    /// Assigns the suspended process `process` (id `pid`) to this Job, then resumes its one primary thread, which
    /// must carry exactly the suspension CREATE_SUSPENDED installed. `process` is the caller's own handle of a
    /// child it holds across the call; any other value only makes a call fail (a Win32 handle is a table index,
    /// never dereferenced by this process).
    pub fn contain(&self, process: RawHandle, pid: u32) -> Result<(), JobError> {
        // SAFETY: the Job handle is owned by `self` and open for the call; `process` is a plain handle value the
        // kernel validates (a stale or foreign value fails the call); no pointers.
        if unsafe { AssignProcessToJobObject(raw(&self.handle), process) } == 0 {
            return Err(JobError::Containment);
        }
        // SAFETY: plain flags, no pointers; the returned handle, or its INVALID_HANDLE_VALUE failure, goes straight
        // to `owned`.
        let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })
            .ok_or(JobError::PrimaryThread)?;
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..THREADENTRY32::default()
        };
        let mut found = None;
        // SAFETY: `snapshot` is the open thread snapshot owned above; `&mut entry` points at a live THREADENTRY32
        // whose `dwSize` is its exact size, as the call requires.
        let mut present = unsafe { Thread32First(raw(&snapshot), &mut entry) };
        while present != 0 {
            if entry.th32OwnerProcessID == pid && found.replace(entry.th32ThreadID).is_some() {
                return Err(JobError::PrimaryThread);
            }
            // SAFETY: as for Thread32First: the same open snapshot and the same live, sized `entry`.
            present = unsafe { Thread32Next(raw(&snapshot), &mut entry) };
        }
        // SAFETY: GetLastError has no preconditions; it reads this thread's last-error value, which the
        // Thread32First/Next call that ended the loop set.
        if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
            return Err(JobError::PrimaryThread);
        }
        let id = found.ok_or(JobError::PrimaryThread)?;
        // SAFETY: plain access flags, no inheritance and a thread id; no pointers. The returned handle, or its NULL
        // failure, goes straight to `owned`.
        let thread = owned(unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                id,
            )
        })
        .ok_or(JobError::PrimaryThread)?;
        // SAFETY: `thread` is the open handle just owned, opened with THREAD_QUERY_LIMITED_INFORMATION, the access
        // this call requires; no pointers.
        if unsafe { GetProcessIdOfThread(raw(&thread)) } != pid {
            return Err(JobError::PrimaryThread);
        }
        // Exactly the suspension installed by CREATE_SUSPENDED must remain.
        // SAFETY: `thread` is the open handle owned above, opened with THREAD_SUSPEND_RESUME, the access this call
        // requires, and checked to belong to `pid`; no pointers.
        if unsafe { ResumeThread(raw(&thread)) } != 1 {
            return Err(JobError::PrimaryThread);
        }
        Ok(())
    }

    /// Terminates every process in the Job.
    pub fn stop(&self) -> Result<(), JobError> {
        // SAFETY: `self.handle` is the open Job handle this value owns (full access from CreateJobObjectW, which
        // includes JOB_OBJECT_TERMINATE); no pointers.
        if unsafe { TerminateJobObject(raw(&self.handle), 1) } == 0 {
            Err(JobError::Cleanup)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    /// A Job is made and stopped (empty); a foreign handle value is refused; texts without their final NUL make
    /// no directory; the system directory reads absolute; a private directory is made once.
    #[test]
    fn jobs_directories_and_the_system_directory() {
        let job = super::Job::kill_on_close().expect("job");
        assert_eq!(
            job.contain(std::ptr::null_mut(), 0),
            Err(super::JobError::Containment)
        );
        job.stop().expect("stop an empty job");
        assert!(!super::create_private_directory(&[b'x' as u16], &[0]));
        let mut buffer = vec![0u16; 32_768];
        let len = super::system_directory(&mut buffer);
        assert!(len > 0 && len < buffer.len());
        let dir = std::env::temp_dir().join(format!("busbar-ffi-job-{}", std::process::id()));
        let path: Vec<u16> = {
            use std::os::windows::ffi::OsStrExt;
            dir.as_os_str().encode_wide().chain([0]).collect()
        };
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)".encode_utf16().chain([0]).collect();
        assert!(super::create_private_directory(&path, &sddl));
        assert!(
            !super::create_private_directory(&path, &sddl),
            "it exists already"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
