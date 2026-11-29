// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OS containment for trusted helper processes. The safe owner never reaps a
//! Unix group leader before signalling its group, and never resumes a Windows
//! helper until its non-breakaway, kill-on-close Job contains it.

use std::path::Path;
use tokio::process::{Child, Command};

/// Content-free process-containment failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No owned process-tree implementation exists for this platform.
    Platform,
    /// A private scratch directory could not be created.
    PrivateDirectory,
    /// The configured child could not be started.
    Spawn,
    /// A child could not enter its required group or Job.
    Containment,
    /// Windows did not return its actual absolute native system directory.
    SystemDirectory,
    /// The suspended Windows process had no unique, validated primary thread.
    PrimaryThread,
    /// A child's exit could not be observed without relinquishing its identity.
    Observation,
    /// The owned process tree could not be stopped and reaped.
    Cleanup,
}

/// Create one new directory accessible only to its owner. A shared Unix parent
/// must have sticky ownership protection; Windows installs a protected owner DACL.
pub fn private_directory(path: &Path) -> Result<(), Error> {
    platform::private_directory(path)
}

/// Owns both the helper and its OS process tree. Drop stops the tree.
pub struct ContainedChild {
    // Rust drops fields in declaration order: stop the tree before Child's
    // kill-on-drop guard hands the leader to Tokio's orphan reaper. The job is held for its drop alone.
    _job: platform::Job,
    child: Child,
}

impl std::fmt::Debug for ContainedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainedChild").finish_non_exhaustive()
    }
}

impl ContainedChild {
    /// Start the supplied command in an owned process tree. On Windows its
    /// primary thread is suspended until Job assignment succeeds. Failed
    /// assignment terminates and reaps that suspended child before returning.
    pub async fn spawn(command: &mut Command) -> Result<Self, Error> {
        let mut job = platform::Job::prepare(command)?;
        command.kill_on_drop(true);
        let mut child = command.spawn().map_err(|_| Error::Spawn)?;
        if let Err(error) = job.attach(&child) {
            let stopped = job.stop();
            let killed = child.start_kill();
            // Let the job's fallback run before observing/reaping the leader.
            drop(job);
            if killed.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
                return Err(Error::Cleanup);
            }
            child.wait().await.map_err(|_| Error::Cleanup)?;
            stopped?;
            return Err(error);
        }
        Ok(Self { _job: job, child })
    }

    /// The child's stdin, once, when the command piped it. Taking a pipe never exposes wait or try_wait, so
    /// the leader's PID stays reserved for the group signal until the owner drops.
    pub fn take_stdin(&mut self) -> Option<tokio::process::ChildStdin> {
        self.child.stdin.take()
    }

    /// The child's stdout, once, when the command piped it.
    pub fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        self.child.stdout.take()
    }
}

/// Run `command` to its end as a child that never outlives this process, and return its exit
/// status. Windows has no exec, so a process that replaces itself runs its successor this way. The
/// child is created suspended and resumed only once a kill-on-close Job holds it; this process
/// holds the Job's only handle until the child has exited, so when this process ends by any means
/// (TerminateProcess included) the OS closes the handle and kills the child with its descendants.
/// When this process is itself in a Job, the new Job nests inside it (Windows 8 / Server 2012 and
/// later); no breakaway is asked for. The child keeps this console and its process group, so it
/// receives the same console control events. A failed assignment terminates and reaps the
/// suspended child, which never ran, before returning.
#[cfg(windows)]
pub fn run_tied(command: &mut std::process::Command) -> Result<std::process::ExitStatus, Error> {
    use std::os::windows::io::AsRawHandle;
    let job = platform::Job::tie(command)?;
    let mut child = command.spawn().map_err(|_| Error::Spawn)?;
    if let Err(error) = job.contain(child.as_raw_handle(), child.id()) {
        let killed = child.kill();
        // Closing the job is a fallback when the child was assigned but never resumed.
        drop(job);
        if killed.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
            return Err(Error::Cleanup);
        }
        child.wait().map_err(|_| Error::Cleanup)?;
        return Err(error);
    }
    let status = child.wait().map_err(|_| Error::Observation);
    // The child has exited (or cannot be observed): closing the Job now ends whatever it left.
    drop(job);
    status
}

/// The soft open-files limit; `None` when there is none. Here, beside the crate's other OS calls,
/// for the listener's derived connection cap; read through rustix, never raw libc.
#[cfg(unix)]
pub(crate) fn open_files_limit() -> Option<usize> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .map(|soft| usize::try_from(soft).unwrap_or(usize::MAX))
}

/// No open-files limit to derive from off unix.
#[cfg(not(unix))]
pub(crate) fn open_files_limit() -> Option<usize> {
    None
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    pub(super) fn private_directory(path: &Path) -> Result<(), Error> {
        let parent = path.parent().ok_or(Error::PrivateDirectory)?;
        let mode = std::fs::metadata(parent)
            .map_err(|_| Error::PrivateDirectory)?
            .permissions()
            .mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(Error::PrivateDirectory);
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|_| Error::PrivateDirectory)
    }

    pub(super) struct Job {
        pid: Option<rustix::process::Pid>,
    }
    impl Job {
        pub(super) fn prepare(command: &mut Command) -> Result<Self, Error> {
            command.process_group(0);
            Ok(Self { pid: None })
        }
        pub(super) fn attach(&mut self, child: &Child) -> Result<(), Error> {
            let raw = i32::try_from(child.id().ok_or(Error::Containment)?)
                .map_err(|_| Error::Containment)?;
            // A positive id only: 0 would name this process's own group and a negative one every
            // process this one may signal.
            if raw <= 0 {
                return Err(Error::Containment);
            }
            self.pid = Some(rustix::process::Pid::from_raw(raw).ok_or(Error::Containment)?);
            Ok(())
        }
        pub(super) fn stop(&self) -> Result<(), Error> {
            if let Some(pid) = self.pid {
                // The group signal must name the helper's own group. `attach` stored a positive id
                // read from the live `Child`, and `prepare` made that child its group leader
                // (`process_group(0)`). The leader's PID, and with it the group id, cannot be
                // recycled until the leader is reaped, and nothing reaps it first:
                // `ContainedChild` never exposes wait/try_wait, drops this Job before its `Child`,
                // and `spawn`'s failure path drops the Job before `child.wait()`. A reap by
                // `waitpid(-1)` or SIGCHLD = SIG_IGN elsewhere in the process would break this; no
                // non-test code in this tree does either. "No such process" is a group already
                // gone; any other refusal is a tree that may still run: Cleanup.
                match rustix::process::kill_process_group(pid, rustix::process::Signal::KILL) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(_) => return Err(Error::Cleanup),
                }
            }
            Ok(())
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }
}

#[cfg(windows)]
mod platform {
    // The OS calls are busbar-ffi's (the one unsafe crate, feature `os`): Job objects, the thread snapshot, the
    // private directory and the system directory.
    use super::*;
    use busbar_ffi::os::win_job::{self, JobError};
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};

    fn error(error: JobError) -> Error {
        match error {
            JobError::Containment => Error::Containment,
            JobError::PrimaryThread => Error::PrimaryThread,
            JobError::Cleanup => Error::Cleanup,
        }
    }

    /// Made once as a helper is set up, never per request: its wide texts are built off the request
    /// path ([`crate::off_path::lines::private_directory`]); the OS calls are busbar-ffi's.
    pub(super) fn private_directory(path: &Path) -> Result<(), Error> {
        crate::off_path::lines::private_directory(path, |path, sddl| {
            if win_job::create_private_directory(path, sddl) {
                Ok(())
            } else {
                Err(Error::PrivateDirectory)
            }
        })
    }

    /// The system directory, read once per process: it does not move while the process runs.
    fn system_directory() -> Result<&'static std::path::Path, Error> {
        static DIRECTORY: std::sync::OnceLock<Option<std::path::PathBuf>> =
            std::sync::OnceLock::new();
        DIRECTORY
            .get_or_init(|| {
                // Read once per process: the buffer is made off the request path.
                crate::off_path::lines::read_system_directory(win_job::system_directory)
            })
            .as_deref()
            .ok_or(Error::SystemDirectory)
    }

    pub(super) struct Job {
        job: win_job::Job,
    }
    impl Job {
        pub(super) fn prepare(command: &mut Command) -> Result<Self, Error> {
            command.env(
                "BUSBAR_TRUSTED_WINDOWS_SYSTEM_DIRECTORY",
                system_directory()?,
            );
            let job = Self::kill_on_close()?;
            // std's spawn creates only its explicit stdin/stdout/stderr handle
            // whitelist. No helper code runs before attach assigns this Job.
            command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
            Ok(job)
        }
        /// [`super::run_tied`]'s Job: the child stays on this console (no CREATE_NO_WINDOW, no
        /// new process group) and runs no code before [`Self::contain`] assigns it.
        pub(super) fn tie(command: &mut std::process::Command) -> Result<Self, Error> {
            use std::os::windows::process::CommandExt;
            let job = Self::kill_on_close()?;
            command.creation_flags(CREATE_SUSPENDED);
            Ok(job)
        }
        fn kill_on_close() -> Result<Self, Error> {
            Ok(Self {
                job: win_job::Job::kill_on_close().map_err(error)?,
            })
        }
        pub(super) fn attach(&mut self, child: &Child) -> Result<(), Error> {
            let process = child.raw_handle().ok_or(Error::Containment)?;
            let pid = child.id().ok_or(Error::PrimaryThread)?;
            self.contain(process, pid)
        }
        /// Assign the suspended process `process` (id `pid`) to this Job, then resume its one
        /// primary thread.
        pub(super) fn contain(
            &self,
            process: std::os::windows::io::RawHandle,
            pid: u32,
        ) -> Result<(), Error> {
            self.job.contain(process, pid).map_err(error)
        }
        pub(super) fn stop(&self) -> Result<(), Error> {
            self.job.stop().map_err(error)
        }
    }
    // The Job closes on every return/unwind, killing any remaining descendants even if its parent's
    // future disappears during cleanup.
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::*;
    pub(super) fn private_directory(_: &Path) -> Result<(), Error> {
        Err(Error::Platform)
    }
    pub(super) struct Job;
    impl Job {
        pub(super) fn prepare(_: &mut Command) -> Result<Self, Error> {
            Err(Error::Platform)
        }
        pub(super) fn attach(&mut self, _: &Child) -> Result<(), Error> {
            Err(Error::Platform)
        }
        pub(super) fn stop(&self) -> Result<(), Error> {
            Err(Error::Platform)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    /// The group signal reaches a live group: its leader ends by SIGKILL.
    #[tokio::test]
    async fn stopping_a_live_group_kills_its_leader() {
        let mut command = Command::new("/bin/sleep");
        command.arg("300");
        let mut job = platform::Job::prepare(&mut command).expect("prepare");
        let mut child = command.spawn().expect("spawn");
        job.attach(&child).expect("attach");
        assert_eq!(job.stop(), Ok(()));
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
            .await
            .expect("the leader ends in time")
            .expect("reap the leader");
        assert_eq!(status.signal(), Some(9), "ended by SIGKILL: {status:?}");
    }

    /// A job never attached signals nothing, and a group with no process left is already
    /// stopped: "no such process" is not a cleanup failure.
    #[tokio::test]
    async fn stopping_an_unattached_job_or_an_ended_group_succeeds() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        let mut job = platform::Job::prepare(&mut command).expect("prepare");
        assert_eq!(job.stop(), Ok(()), "an unattached job signals nothing");
        let mut child = command.spawn().expect("spawn");
        job.attach(&child).expect("attach");
        child.wait().await.expect("reap the leader");
        assert_eq!(job.stop(), Ok(()), "an ended group is already stopped");
    }
}
