// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windows Job-object process containment, SDDL directory creation, and `GetSystemDirectoryW`.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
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
            GetProcessId, GetProcessIdOfThread, OpenThread, ResumeThread,
            THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
        },
    },
};

/// Failure category for Windows Job containment operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobError {
    Containment,
    PrimaryThread,
    Cleanup,
}

fn owned(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: `handle` is a fresh, uniquely owned kernel handle with NULL/INVALID_HANDLE_VALUE excluded.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

/// Creates directory `path` using security descriptor `sddl` (both NUL-terminated UTF-16).
pub fn create_private_directory(path: &[u16], sddl: &[u16]) -> bool {
    let ended = |text: &[u16]| {
        text.split_last()
            .is_some_and(|(last, rest)| *last == 0 && !rest.contains(&0))
    };
    if !ended(path) || !ended(sddl) {
        return false;
    }
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated UTF-16 and `&mut descriptor` is a valid out-pointer.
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
    // SAFETY: `path` is NUL-terminated UTF-16 and `attributes` holds the live descriptor from above.
    let created = unsafe { CreateDirectoryW(path.as_ptr(), &attributes) };
    // SAFETY: `descriptor` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` and freed once.
    unsafe {
        LocalFree(descriptor);
    }
    created != 0
}

/// Writes the Windows system directory into `buffer` and returns its UTF-16 length.
pub fn system_directory(buffer: &mut [u16]) -> usize {
    let len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is writable for at least `len` UTF-16 units.
    (unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), len) }) as usize
}

/// Kill-on-close Windows Job object; dropping the handle terminates all assigned processes.
pub struct Job {
    handle: OwnedHandle,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job").finish_non_exhaustive()
    }
}

impl Job {
    /// Creates an unnamed Job object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn kill_on_close() -> Result<Job, JobError> {
        // SAFETY: null security attributes and name request default unnamed Job creation.
        let handle = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })
            .ok_or(JobError::Containment)?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `handle` is an open Job handle and `&limits` matches `JobObjectExtendedLimitInformation`.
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

    /// Assigns a `CREATE_SUSPENDED` process to this Job and resumes its unique primary thread. `process` must be a
    /// handle to the process `pid`: `INVALID_HANDLE_VALUE` is also this process's own pseudo-handle, and assigning
    /// that would have closing the Job kill the host.
    pub fn contain(&self, process: RawHandle, pid: u32) -> Result<(), JobError> {
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return Err(JobError::Containment);
        }
        // SAFETY: Win32 validates `process` as a handle table index and answers 0 for one that is not a process.
        if pid == 0 || unsafe { GetProcessId(process) } != pid {
            return Err(JobError::Containment);
        }
        // SAFETY: `self.handle` is an open Job handle; Win32 validates `process` as a handle table index.
        if unsafe { AssignProcessToJobObject(raw(&self.handle), process) } == 0 {
            return Err(JobError::Containment);
        }
        // SAFETY: plain snapshot flags; return value is checked by `owned`.
        let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })
            .ok_or(JobError::PrimaryThread)?;
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..THREADENTRY32::default()
        };
        let mut found = None;
        // SAFETY: `snapshot` is open and `entry.dwSize` matches `sizeof(THREADENTRY32)`.
        let mut present = unsafe { Thread32First(raw(&snapshot), &mut entry) };
        while present != 0 {
            if entry.th32OwnerProcessID == pid && found.replace(entry.th32ThreadID).is_some() {
                return Err(JobError::PrimaryThread);
            }
            // SAFETY: same open snapshot and initialized `entry`.
            present = unsafe { Thread32Next(raw(&snapshot), &mut entry) };
        }
        let ended = std::io::Error::last_os_error().raw_os_error();
        if ended != Some(ERROR_NO_MORE_FILES as i32) {
            return Err(JobError::PrimaryThread);
        }
        let id = found.ok_or(JobError::PrimaryThread)?;
        // SAFETY: plain flags and thread ID; return value is checked by `owned`.
        let thread = owned(unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                id,
            )
        })
        .ok_or(JobError::PrimaryThread)?;
        // SAFETY: `thread` was opened with `THREAD_QUERY_LIMITED_INFORMATION`.
        if unsafe { GetProcessIdOfThread(raw(&thread)) } != pid {
            return Err(JobError::PrimaryThread);
        }
        // Require suspend count == 1 (exactly the suspension installed by CREATE_SUSPENDED).
        // SAFETY: `thread` belongs to `pid` and was opened with `THREAD_SUSPEND_RESUME`.
        if unsafe { ResumeThread(raw(&thread)) } != 1 {
            return Err(JobError::PrimaryThread);
        }
        Ok(())
    }

    /// Terminates all processes in this Job.
    pub fn stop(&self) -> Result<(), JobError> {
        // SAFETY: `self.handle` is an open Job handle with full access.
        if unsafe { TerminateJobObject(raw(&self.handle), 1) } == 0 {
            Err(JobError::Cleanup)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn jobs_directories_and_the_system_directory() {
        let job = super::Job::kill_on_close().expect("job");
        assert_eq!(
            job.contain(std::ptr::null_mut(), 0),
            Err(super::JobError::Containment)
        );
        // This process's own pseudo-handle: contained, the next line would end the test itself.
        assert_eq!(
            job.contain(super::INVALID_HANDLE_VALUE, std::process::id()),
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
