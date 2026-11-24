// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rig of the entry-guard arms (C-HEADER arena and full-table nested, C-NESTED, C-ZEROIZE-SYNC and
//! C-ZEROIZE-GROW arena; IF §5, §10.6, §10.7, r4 H3): every call goes through the real `HOST` table a plugin is
//! handed (`HOST.fns()`, the raw `random`/`crypto` entries), inside the real `entry::guard` the driver and the
//! loader's call place take. An arm that reads its outputs after the outermost exit holds them across the guard
//! from an enclosing `HOST.scoped`: the guard's exit zeroes them in place (`host_vt::reset_arena`), which is what
//! the arm reads back. A fresh thread starts with an empty arena and no watch claim.

use busbar_plugin_abi::host::{alg, key_form, CryptoReq, CryptoRet, Ctx};
use busbar_plugin_abi::host_side::entry;
use busbar_plugin_abi::host_side::host_vt::HOST;
use busbar_plugin_abi::host_side::out_bufs::BufQueues;
use busbar_plugin_abi::types::Bytes;

/// The arena's fixed size for one outermost entry: 1 MiB + 64 (r4 H3, §10.7).
pub const ARENA_CAP: usize = (1 << 20) + 64;
/// The most bytes one `random` call answers (§5).
pub const RANDOM_MAX: usize = 65_536;
/// RFC 4231 test case 2: HMAC-SHA-256 under the key "Jefe".
pub const JEFE_KEY: &[u8] = b"Jefe";
pub const JEFE_DATA: &[u8] = b"what do ya want for nothing?";
const JEFE_MAC: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
/// PBKDF2-HMAC-SHA256("password", "salt", 1 iteration, 32 bytes).
const PBKDF2_ONE: &str = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b";

/// The RFC 4231 case 2 MAC.
pub fn jefe_mac() -> Vec<u8> {
    hex::decode(JEFE_MAC).expect("hex")
}

/// The PBKDF2 known answer.
pub fn pbkdf2_one() -> Vec<u8> {
    hex::decode(PBKDF2_ONE).expect("hex")
}

/// Runs `f` on a fresh thread and answers what it answered (a panic in it fails the arm).
pub fn fresh<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::spawn(f).join().expect("the arm's thread")
}

/// One entry of `slot` as `entry` through the real guard, over a pooled out buffer of its own: None when the
/// ACTIVE stack is full.
pub fn guarded<R>(slot: u32, entry: u8, call: impl FnOnce() -> R) -> Option<R> {
    let mut out = BufQueues::global().acquire(4096);
    entry::guard(slot, entry, &mut out, |_lease| call())
}

/// The raw `random` entry of `HOST`.
pub fn random(ctx: Ctx<'_>, len: usize) -> CryptoRet<'_> {
    let random = HOST.fns().random.expect("HOST carries random");
    random(ctx, len)
}

/// The raw `crypto` entry of `HOST` with a RAW key.
pub fn crypto<'e>(
    ctx: Ctx<'e>,
    alg: u32,
    key: &[u8],
    data: &[u8],
    aux: &[u8],
    param: u64,
) -> CryptoRet<'e> {
    let crypto = HOST.fns().crypto.expect("HOST carries crypto");
    crypto(
        ctx,
        &CryptoReq {
            alg,
            key_form: key_form::RAW,
            param,
            key: Bytes::new(key),
            data: Bytes::new(data),
            aux: Bytes::new(aux),
            aad: Bytes::EMPTY,
        },
    )
}

/// HMAC-SHA-256 of `data` under `key`.
pub fn hmac<'e>(ctx: Ctx<'e>, key: &[u8], data: &[u8]) -> CryptoRet<'e> {
    crypto(ctx, alg::HMAC_SHA256, key, data, b"", 0)
}

/// AEAD_SEAL of `plain` under `key`: nonce(12) || ciphertext || tag(16).
pub fn seal<'e>(ctx: Ctx<'e>, key: &[u8], plain: &[u8]) -> CryptoRet<'e> {
    crypto(ctx, alg::AEAD_SEAL, key, plain, b"", 0)
}

/// AEAD_OPEN of a `seal` answer under `key`.
pub fn open<'e>(ctx: Ctx<'e>, key: &[u8], sealed: &[u8]) -> CryptoRet<'e> {
    let (nonce, body) = sealed.split_at(12);
    crypto(ctx, alg::AEAD_OPEN, key, body, nonce, 0)
}

/// Where an output starts.
pub fn at(ret: CryptoRet<'_>) -> usize {
    ret.out.get().as_ptr().addr()
}

/// Where an output ends.
pub fn end(ret: CryptoRet<'_>) -> usize {
    at(ret) + ret.out.len()
}

/// Every byte is zero.
pub fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// How many more entries nest on this thread before busbar-ffi's ACTIVE stack is full (each over its own
/// pooled out buffer).
pub fn entries_that_fit(slot: u32, entry: u8) -> usize {
    match guarded(slot, entry, || entries_that_fit(slot, entry)) {
        Some(deeper) => deeper + 1,
        None => 0,
    }
}

/// Runs `arm` in a fresh process of this test binary that runs only the test `name` (`env` names it to the
/// child, which runs `arm` itself). The parent passes only when that child ran exactly this one test and it
/// passed. For arms over process-wide state: the watch table and its scanner, the published deployment id.
pub fn own_process(env: &str, name: &str, arm: impl FnOnce()) {
    if std::env::var_os(env).is_some_and(|child| child == name) {
        arm();
        return;
    }
    struct Reap(std::process::Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(env, name)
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
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll isolated child") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{name}: isolated child exceeded 120s"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let out = std::process::Output {
        status,
        stdout: stdout
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stdout reader deadline"),
        stderr: stderr
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stderr reader deadline"),
    };
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{name} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}
