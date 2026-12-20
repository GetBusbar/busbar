// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

pub fn exe() -> &'static str {
    static WARM: OnceLock<String> = OnceLock::new();
    WARM.get_or_init(|| {
        let path = std::env::var_os("BUSBAR_TEST_PRODUCT_BIN")
            .map(|value| {
                let binary = std::path::PathBuf::from(value);
                assert!(
                    binary.is_absolute() && binary.is_file(),
                    "BUSBAR_TEST_PRODUCT_BIN must name an existing absolute product binary: {}",
                    binary.display()
                );
                binary
                    .into_os_string()
                    .into_string()
                    .expect("BUSBAR_TEST_PRODUCT_BIN is UTF-8")
            })
            .or_else(|| option_env!("CARGO_BIN_EXE_busbar").map(str::to_owned))
            .unwrap_or_else(|| {
                let test = std::env::current_exe().expect("current test executable");
                let profile = test
                    .parent()
                    .and_then(Path::parent)
                    .expect("the test executable's profile directory");
                let binary = profile.join(format!("busbar{}", std::env::consts::EXE_SUFFIX));
                assert!(
                    binary.is_file(),
                    "build the actual product binary: {}",
                    binary.display()
                );
                binary
                    .to_str()
                    .expect("the product binary path is UTF-8")
                    .to_owned()
            });
        name_recovery_key();
        let out = Command::new(&path)
            .arg("--version")
            .output()
            .expect("exec the busbar binary under test");
        assert!(
            out.status.success(),
            "`busbar --version` failed before any boot clock started: {:?}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        path
    })
}

/// The deployment recovery key an operator names before an upgrade that writes (MIGRATE-ON-BOOT step 5
/// seals the 1.5.5 rollback copy and every lifted credential with it, and refuses CONFIG without it): 32
/// random bytes in a private directory of their own under the temp dir, never a config.yaml's directory,
/// named by `BUSBAR_MIGRATION_RECOVERY_KEY_FILE` for every `busbar` child this test process starts. Set once,
/// before the first child, by [`exe`]; a key the runner already names is kept.
fn name_recovery_key() {
    if std::env::var_os(busbar_config::stamp::RECOVERY_KEY_ENV).is_some() {
        return;
    }
    let id = u128::from_le_bytes(
        busbar_contract::crypto::random().expect("the recovery key directory's id"),
    );
    let dir = std::env::temp_dir().join(format!("busbar-test-recovery-{id:032x}"));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(&dir)
        .expect("the recovery key's private directory");
    let key = dir.join("key");
    std::fs::write(
        &key,
        busbar_contract::crypto::random::<32>().expect("the test recovery key"),
    )
    .expect("write the test recovery key");
    std::env::set_var(busbar_config::stamp::RECOVERY_KEY_ENV, &key);
}

/// The recovery key [`exe`] named for every `busbar` child (`BUSBAR_MIGRATION_RECOVERY_KEY_FILE`): what an
/// upgrade sealed with it (a lifted credential, the 1.5.5 rollback copy) is opened through the product's own
/// open, as an operator's restore does.
pub fn recovery_key() -> std::path::PathBuf {
    let _ = exe();
    std::env::var_os(busbar_config::stamp::RECOVERY_KEY_ENV)
        .map(std::path::PathBuf::from)
        .expect("exe() names the test recovery key")
}

/// Run the same standalone CLI an operator uses. Keep fixture variables local to the child.
pub fn run_migrator(
    config: &Path,
    flags: &[&str],
    env: &[(&str, &str)],
) -> Result<Vec<String>, String> {
    let binary = std::env::var_os("BUSBAR_TEST_MIGRATE_BIN")
        .expect("nextest setup or BUSBAR_TEST_MIGRATE_BIN must supply the standalone migrator");
    let out = Command::new(binary)
        .args(flags)
        .arg(config)
        .env(busbar_config::stamp::RECOVERY_KEY_ENV, recovery_key())
        .envs(env.iter().copied())
        .output()
        .expect("run busbar-migrate");
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(stderr.trim().to_owned());
    }
    Ok(stderr
        .lines()
        .filter_map(|line| line.strip_prefix("WARN ").map(str::to_owned))
        .collect())
}

pub fn migrate(config: &Path) -> Vec<String> {
    run_migrator(config, &[], &[])
        .unwrap_or_else(|e| panic!("busbar-migrate failed on {}: {e}", config.display()))
}

pub fn free_port() -> u16 {
    static HELD: std::sync::Mutex<Vec<(std::fs::File, Option<socket2::Socket>)>> =
        std::sync::Mutex::new(Vec::new());
    for _ in 0..512 {
        let (socket, port) = held_ephemeral_port();
        if let Some(lock) = try_reserve(port) {
            let socket = cfg!(target_os = "linux").then_some(socket);
            HELD.lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((lock, socket));
            return port;
        }
    }
    panic!("no loopback port could be reserved in 512 tries");
}

fn held_ephemeral_port() -> (socket2::Socket, u16) {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("a stream socket");
    socket.set_reuse_address(true).expect("SO_REUSEADDR");
    #[cfg(unix)]
    socket.set_reuse_port(true).expect("SO_REUSEPORT");
    socket
        .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .expect("bind an ephemeral loopback port");
    let port = socket
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .expect("the bound address")
        .port();
    (socket, port)
}

/// Claim `port` with an advisory lock in the shared claim directory. The directory and its files
/// may belong to another user of the same runner (a job that ran under a different uid made them),
/// so a claim file this user cannot write is locked through a read-only handle (a `flock` needs
/// none), and a claim this user cannot make there at all is made in this user's own directory.
fn try_reserve(port: u16) -> Option<std::fs::File> {
    let shared = std::env::temp_dir().join("busbar-test-ports");
    if std::fs::create_dir_all(&shared).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // Shared by every user of the runner: world-writable with the sticky bit, like /tmp.
            let _ = std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777));
        }
    }
    let name = format!("{port}.lock");
    let file = open_claim(&shared.join(&name))
        .or_else(|_| std::fs::File::open(shared.join(&name)))
        .or_else(|_| {
            let own = std::env::temp_dir().join(format!("busbar-test-ports-{}", user_tag()));
            std::fs::create_dir_all(&own)?;
            open_claim(&own.join(&name))
        })
        .expect("the port-claim file");
    file.try_lock().ok().map(|()| file)
}

fn open_claim(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
}

/// This process's user, for its own claim directory: the owner of `/proc/self` where there is
/// one, else the login name.
fn user_tag() -> String {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return meta.uid().to_string();
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "user".to_owned())
}

pub struct Reap(pub std::process::Child);

impl std::ops::Deref for Reap {
    type Target = std::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Reap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn log_shows_data_and_admin_listening(log: &str) -> bool {
    log.matches("busbar listening").count() >= 2
}

pub fn healthz_answers(port: u16) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    if s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.lines().next().and_then(|l| l.split_whitespace().nth(1)) == Some("200")
}

pub struct DumpOnPanic<'a>(pub &'a Path);

impl Drop for DumpOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log ({}):\n{}",
                self.0.display(),
                std::fs::read_to_string(self.0).unwrap_or_default()
            );
        }
    }
}
