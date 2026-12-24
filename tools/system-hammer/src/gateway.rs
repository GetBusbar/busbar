// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Booting the real busbar binary under test, and the small blocking HTTP client the setup steps
//! (key minting, plane connect, health) use.
//!
//! The shape is the upgrade harness's `Gateway::boot` (tests/upgrade): a work directory holding
//! `config.yaml`, `providers.yaml` and `signing.key`, the binary spawned with `BUSBAR_CONFIG` (and,
//! for 1.6, `--providers` and `--log`; a 1.5 binary gets `BUSBAR_PROVIDERS` and `RUST_LOG`),
//! `/healthz` polled until it answers.
//! When that harness lands on dev, this module is the one to replace with it.

use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Loopback ports for the gateway's listeners, held bound until it is about to bind them: all
/// reserved at once, so they are distinct, and no other `bind(0)` on the host is handed one
/// while they are held. Whatever takes a port after [`Ports::release`] is caught by
/// [`Gateway::boot`], which only accepts a `/healthz` answer from a listener its child owns.
pub struct Ports {
    held: Vec<TcpListener>,
    pub ports: Vec<u16>,
}

impl Ports {
    pub fn reserve(n: usize) -> Result<Ports, String> {
        let mut held = Vec::with_capacity(n);
        let mut ports = Vec::with_capacity(n);
        for _ in 0..n {
            let l = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| format!("reserve a loopback port: {e}"))?;
            let a = l
                .local_addr()
                .map_err(|e| format!("reserve a loopback port: {e}"))?;
            ports.push(a.port());
            held.push(l);
        }
        Ok(Ports { held, ports })
    }

    /// Let the ports go, right before the gateway binds them.
    pub fn release(self) {
        drop(self.held);
    }
}

/// How long a helper's output may stay open after it exited (a descendant can hold the pipes).
const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// Kill a helper (on unix its whole process group, so no descendant is left behind) and reap it.
fn kill_helper(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = i32::try_from(child.id()).ok();
        if let Some(group) = pid.and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Bound helper-process runtime and captured output; keep draining pipes after the capture cap.
pub fn bounded_output(
    command: &mut Command,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    type Captured = std::io::Result<Vec<u8>>;
    fn drain(mut pipe: impl Read) -> Captured {
        let mut out = Vec::new();
        let mut block = [0u8; 8192];
        loop {
            let n = match pipe.read(&mut block) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Ok(out);
            }
            let keep = n.min((1024usize * 1024).saturating_sub(out.len()));
            out.extend_from_slice(&block[..keep]);
        }
    }
    fn reader(
        pipe: impl Read + Send + 'static,
    ) -> std::io::Result<std::sync::mpsc::Receiver<Captured>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("hammer-command-output".into())
            .spawn(move || {
                let _ = tx.send(drain(pipe));
            })?;
        Ok(rx)
    }
    let timed_out = |what: &str| std::io::Error::new(std::io::ErrorKind::TimedOut, what);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    // No stdin: a helper in a process group of its own is stopped if it reads the terminal.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = reader(child.stdout.take().expect("piped stdout"));
    let stderr = reader(child.stderr.take().expect("piped stderr"));
    let (stdout, stderr) = match (stdout, stderr) {
        (Ok(stdout), Ok(stderr)) => (stdout, stderr),
        (Err(e), _) | (_, Err(e)) => {
            kill_helper(&mut child);
            return Err(e);
        }
    };
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                kill_helper(&mut child);
                return Err(timed_out("helper command timed out"));
            }
            Err(e) => {
                kill_helper(&mut child);
                return Err(e);
            }
        }
    };
    let grace = Instant::now() + OUTPUT_GRACE;
    let captured = |rx: std::sync::mpsc::Receiver<Captured>| -> Captured {
        rx.recv_timeout(grace.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| Err(timed_out("helper command output still open after its exit")))
    };
    Ok(std::process::Output {
        status,
        stdout: captured(stdout)?,
        stderr: captured(stderr)?,
    })
}

/// The binary's version line, e.g. `(1, 6, 0)`.
pub fn version(bin: &Path) -> Option<(u32, u32, u32)> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let first = text.lines().next()?;
    let v = first.split_whitespace().nth(1)?;
    let mut it = v.split(['.', '-']).map(|p| p.parse::<u32>().unwrap_or(0));
    Some((it.next()?, it.next().unwrap_or(0), it.next().unwrap_or(0)))
}

/// `--version` output in full (1.6.0 prints its build-provenance stamp on the second line).
pub fn version_text(bin: &Path) -> String {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// A fresh node signing key (`--generate-signing-key`, 64 hex characters).
pub fn signing_key(bin: &Path) -> Result<String, String> {
    let out = Command::new(bin)
        .arg("--generate-signing-key")
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("--generate-signing-key: {e}"))?;
    let key = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if key.len() != 64 {
        return Err(format!("--generate-signing-key printed {key:?}"));
    }
    Ok(key)
}

pub struct BootSpec<'a> {
    pub bin: &'a Path,
    pub work: PathBuf,
    pub config: String,
    pub providers: String,
    pub env: Vec<(String, String)>,
    pub listen: SocketAddr,
    pub admin: SocketAddr,
    /// A 1.6 binary: the providers catalog and the log filter go on the command line.
    pub v16: bool,
}

/// A running gateway.
pub struct Gateway {
    child: Child,
    pub pid: u32,
    pub listen: SocketAddr,
    pub admin: SocketAddr,
    pub work: PathBuf,
    /// Spawn to the first healthy `/healthz`.
    pub boot: Duration,
}

impl Gateway {
    pub fn boot(spec: BootSpec<'_>) -> Result<Gateway, String> {
        std::fs::create_dir_all(&spec.work).map_err(|e| e.to_string())?;
        std::fs::write(spec.work.join("config.yaml"), &spec.config).map_err(|e| e.to_string())?;
        std::fs::write(spec.work.join("providers.yaml"), &spec.providers)
            .map_err(|e| e.to_string())?;
        let log = std::fs::File::create(spec.work.join("busbar.log")).map_err(|e| e.to_string())?;
        let filter = std::env::var("HAMMER_RUST_LOG").unwrap_or("warn".into());
        let mut cmd = Command::new(spec.bin);
        cmd.current_dir(&spec.work)
            .env("BUSBAR_CONFIG", spec.work.join("config.yaml"));
        if spec.v16 {
            // 1.6 reads neither BUSBAR_PROVIDERS nor RUST_LOG (each is named once at start as
            // ignored, and the boot would train on that): the catalog is `--providers` and the log
            // filter `--log`.
            cmd.env_remove("BUSBAR_PROVIDERS")
                .env_remove("RUST_LOG")
                .arg("--providers")
                .arg(spec.work.join("providers.yaml"))
                .arg("--log")
                .arg(&filter);
        } else {
            cmd.env("BUSBAR_PROVIDERS", spec.work.join("providers.yaml"))
                .env("RUST_LOG", &filter);
        }
        cmd.stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log);
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        // Windows has no SIGTERM: the graceful stop is closing the gateway's console, which the
        // engine drains on (CTRL_CLOSE_EVENT, main.rs shutdown_signal). The child gets a console of
        // its own so that closing it reaches the gateway alone, never the hammer's.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE);
        }
        let started = Instant::now();
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", spec.bin.display()))?;
        let mut gw = Gateway {
            pid: child.id(),
            child,
            listen: spec.listen,
            admin: spec.admin,
            work: spec.work,
            boot: Duration::ZERO,
        };
        let deadline = started + Duration::from_secs(60);
        loop {
            match gw.child.try_wait() {
                Ok(Some(status)) => {
                    return Err(format!(
                        "busbar exited during boot ({status}):\n{}",
                        gw.log_tail(40)
                    ))
                }
                Err(e) => return Err(format!("cannot inspect gateway child: {e}")),
                Ok(None) => {}
            }
            if let Ok(r) = call_until(gw.listen, "GET", "/healthz", &[], b"", deadline) {
                if r.status == 200 {
                    // Only the child's own listener counts: if another process holds the port
                    // (it was taken, or the child failed to bind it), every case would load
                    // that process instead.
                    let owned = crate::procstat::listens_on(gw.pid, gw.listen.port());
                    if owned == Ok(true) {
                        gw.boot = started.elapsed();
                        return Ok(gw);
                    }
                    gw.stop();
                    return Err(match owned {
                        Ok(_) => format!(
                            "{} answers /healthz, but busbar (pid {}) does not listen on it: \
                             the port is held by another process",
                            gw.listen, gw.pid
                        ),
                        Err(e) => format!("who listens on {}: {e}", gw.listen),
                    });
                }
            }
            if Instant::now() > deadline {
                let tail = gw.log_tail(40);
                gw.stop();
                return Err(format!("busbar not healthy after 60 s:\n{tail}"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn log_path(&self) -> PathBuf {
        self.work.join("busbar.log")
    }

    pub fn log_tail(&self, lines: usize) -> String {
        let read = (|| -> std::io::Result<String> {
            let mut file = std::fs::File::open(self.log_path())?;
            let end = file.seek(SeekFrom::End(0))?;
            let begin = end.saturating_sub(64 * 1024);
            file.seek(SeekFrom::Start(begin))?;
            let mut bytes = Vec::new();
            file.take(end - begin).read_to_end(&mut bytes)?;
            let text = String::from_utf8_lossy(&bytes);
            let mut tail: Vec<_> = text.lines().rev().take(lines).collect();
            tail.reverse();
            Ok(tail.join("\n"))
        })();
        read.unwrap_or_else(|e| format!("cannot read gateway log tail: {e}"))
    }

    /// The graceful stop (so the instrumented binary's profile is written at exit), then a hard
    /// kill after 10 s.
    pub fn stop(&mut self) {
        match self.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => {
                eprintln!("gateway status unavailable during cleanup: {e}; attempting kill/reap");
                if let Err(e) = self.child.kill() {
                    eprintln!("gateway kill: {e}");
                }
                if let Err(e) = self.child.wait() {
                    eprintln!("gateway reap: {e}");
                }
                return;
            }
        }
        self.ask_to_stop();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Err(e) => {
                    eprintln!("gateway status during cleanup: {e}");
                    break;
                }
                Ok(None) => {}
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Err(e) = self.child.kill() {
            eprintln!("gateway kill: {e}");
        }
        if let Err(e) = self.child.wait() {
            eprintln!("gateway reap: {e}");
        }
    }

    /// SIGTERM, which the engine drains on.
    #[cfg(unix)]
    fn ask_to_stop(&self) {
        if let Some(pid) = i32::try_from(self.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            if let Err(e) = rustix::process::kill_process(pid, rustix::process::Signal::TERM) {
                eprintln!("gateway SIGTERM: {e}");
            }
        }
    }

    /// Close the gateway's own console (spawned with CREATE_NEW_CONSOLE in [`Gateway::boot`]):
    /// `taskkill` without `/F` asks the console window to close, and the console sends the
    /// gateway CTRL_CLOSE_EVENT, which the engine drains on. Windows allows the drain 5 s before
    /// it ends the process. As on unix, a gateway still up at the deadline in [`Gateway::stop`] is
    /// killed hard and that run writes no profile.
    #[cfg(windows)]
    fn ask_to_stop(&self) {
        match bounded_output(
            Command::new("taskkill")
                .args(["/PID", self.pid.to_string().as_str()])
                .stdin(Stdio::null()),
            Duration::from_secs(5),
        ) {
            Ok(out) if out.status.success() => {}
            Ok(out) => eprintln!(
                "gateway console stop: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(e) => eprintln!("gateway console stop: {e}"),
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A response of the setup client.
#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    /// Lower-cased names, in the order received (a repeated header appears once per line).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The first value of header `name` (lower-case), if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of header `name` (lower-case).
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One blocking HTTP/1.1 exchange on a fresh connection (setup only; never on the load path).
pub fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Resp, String> {
    call_until(
        addr,
        method,
        path,
        headers,
        body,
        Instant::now() + Duration::from_secs(30),
    )
}

fn call_until(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    deadline: Instant,
) -> Result<Resp, String> {
    call_bounded(addr, method, path, headers, body, deadline, usize::MAX)
}

/// A diagnostic caller can bound both wall time and retained response bytes.
pub(crate) fn call_bounded(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    deadline: Instant,
    response_limit: usize,
) -> Result<Resp, String> {
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "setup HTTP deadline elapsed".to_string())
    };
    let mut socket = TcpStream::connect_timeout(&addr, remaining()?.min(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (key, value) in headers {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str("\r\n");
    for mut bytes in [head.as_bytes(), body] {
        while !bytes.is_empty() {
            socket
                .set_write_timeout(Some(remaining()?))
                .map_err(|e| e.to_string())?;
            let n = socket.write(bytes).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("setup HTTP write returned zero".into());
            }
            bytes = &bytes[n..];
        }
    }
    let mut raw = Vec::new();
    let mut block = [0u8; 8192];
    loop {
        socket
            .set_read_timeout(Some(remaining()?))
            .map_err(|e| e.to_string())?;
        let n = socket.read(&mut block).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > response_limit {
            return Err("setup HTTP response exceeded limit".into());
        }
        raw.extend_from_slice(&block[..n]);
    }
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<Resp, String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no response head")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("bad status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let rest = &raw[end + 4..];
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        dechunk(rest)?
    } else {
        rest.to_vec()
    };
    Ok(Resp {
        status,
        headers,
        body,
    })
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let nl = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("chunked body ended without terminator")?;
        let line = String::from_utf8_lossy(&b[..nl]);
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| format!("bad chunk size {hex:?}"))?;
        b = &b[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        // `b.len() - size < 2` instead of `size + 2` so a huge declared size cannot overflow.
        if b.len() < size || b.len() - size < 2 || &b[size..size + 2] != b"\r\n" {
            return Err(format!("short chunk: want {size}, have {}", b.len()));
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another process answering 200 on the port the gateway was told to bind (the port was
    /// stolen, or the child failed to bind it) is not the gateway being healthy: boot must not
    /// hand back a gateway whose load would land on someone else.
    #[cfg(unix)]
    #[test]
    fn boot_refuses_a_healthz_answer_from_a_process_that_is_not_the_child() {
        use std::os::unix::fs::PermissionsExt as _;
        let foreign = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = foreign.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in foreign.incoming() {
                let Ok(mut s) = s else { continue };
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
            }
        });
        let work = std::env::temp_dir().join(format!("hammer-boot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        // A "gateway" that binds nothing and just stays up.
        let bin = work.join("not-busbar");
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let booted = Gateway::boot(BootSpec {
            bin: &bin,
            work: work.join("gw"),
            config: String::new(),
            providers: String::new(),
            env: Vec::new(),
            listen,
            admin: listen,
            v16: false,
        });
        let refused = booted.is_err();
        drop(booted);
        let _ = std::fs::remove_dir_all(&work);
        assert!(
            refused,
            "boot took another process's /healthz answer as its child's"
        );
    }

    #[test]
    fn diagnostic_call_bounds_response_and_wall_time() {
        for slow in [false, true] {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = server.local_addr().unwrap();
            let thread = std::thread::spawn(move || {
                let (mut socket, _) = server.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = [0u8; 1024];
                let _ = socket.read(&mut request);
                if slow {
                    std::thread::sleep(Duration::from_millis(200));
                }
                let _ = socket.write_all(&[b'x'; 4096]);
            });
            let start = Instant::now();
            let reply = call_bounded(
                address,
                "GET",
                "/",
                &[],
                &[],
                start + Duration::from_millis(50),
                64,
            );
            let elapsed = start.elapsed();
            thread.join().unwrap();
            assert!(reply.is_err());
            assert!(elapsed < Duration::from_secs(1), "bounded diagnostic hung");
        }
    }

    #[test]
    fn parses_chunked_and_plain_responses() {
        let r = parse_response(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.body, b"abcde");
        let r = parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").unwrap();
        assert_eq!(r.text(), "ok");
    }

    #[test]
    fn a_response_keeps_its_headers_with_repeats() {
        let r = parse_response(
            b"HTTP/1.1 302 Found\r\nLocation: http://x/a?state=s1\r\nSet-Cookie: a=1; Path=/\r\nset-cookie: b=2\r\ncontent-length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.header("location"), Some("http://x/a?state=s1"));
        assert_eq!(
            r.header_all("set-cookie").collect::<Vec<_>>(),
            ["a=1; Path=/", "b=2"]
        );
        assert_eq!(r.header("absent"), None);
    }

    #[test]
    fn malformed_chunked_bodies_are_errors() {
        let h = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for body in [&b"zz\r\nabc\r\n0\r\n\r\n"[..], b"5\r\nab", b"3\r\nabc\r\n"] {
            assert!(
                parse_response(&[&h[..], body].concat()).is_err(),
                "{body:?}"
            );
        }
    }

    #[test]
    fn reserved_ports_report_errors_and_are_distinct_and_never_zero() {
        let p: Result<Ports, String> = Ports::reserve(4);
        let p = p.expect("loopback ports");
        let mut seen = p.ports.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 4);
        assert!(p.ports.iter().all(|&port| port != 0));
    }

    /// A descendant that holds the output pipes never outlives the helper's bound.
    #[cfg(unix)]
    #[test]
    fn fix1_a_descendant_holding_the_pipes_does_not_unbound_a_helper() {
        for (script, limit, within_s) in [
            ("sleep 20 & wait", Duration::from_millis(200), 5),
            ("sleep 20 & exit 0", Duration::from_secs(5), 10),
        ] {
            let started = Instant::now();
            let out = bounded_output(Command::new("sh").args(["-c", script]), limit);
            let took = started.elapsed();
            assert!(took < Duration::from_secs(within_s), "{script}: {took:?}");
            let kind = out.unwrap_err().kind();
            assert_eq!(kind, std::io::ErrorKind::TimedOut, "{script}");
        }
    }
}
