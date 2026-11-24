// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Capture an owned fixture child with bounded waiting and retained output, killing/reaping on unwind.
pub fn output_with_deadline(
    command: &mut std::process::Command,
    timeout: std::time::Duration,
) -> std::process::Output {
    struct Reap(std::process::Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run this test in its own process");
    let mut child = Reap(child);
    fn drain(
        mut source: impl std::io::Read + Send + 'static,
    ) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut retained = Vec::new();
            let mut bytes = [0; 8192];
            while let Ok(count) = source.read(&mut bytes) {
                if count == 0 {
                    break;
                }
                let keep = count.min((1024 * 1024usize).saturating_sub(retained.len()));
                retained.extend_from_slice(&bytes[..keep]);
            }
            let _ = send.send(retained);
        });
        receive
    }
    let stdout = drain(child.0.stdout.take().expect("child stdout"));
    let stderr = drain(child.0.stderr.take().expect("child stderr"));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll isolated child") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "fixture child exceeded {timeout:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    std::process::Output {
        status,
        stdout: stdout
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stdout reader deadline"),
        stderr: stderr
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stderr reader deadline"),
    }
}
