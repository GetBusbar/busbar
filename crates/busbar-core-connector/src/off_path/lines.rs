// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the carrier, the host's I/O, the reuse sets, the process's connector, member programs and
//! the child job build off the request path: a program's spawn arrays, the handle table's segments
//! and an owner's reap, the reuse sets' shards, idle sweep and owner release, the boot proxy
//! posture, the node's own ports, a member's lease tail and spawn dial, the Windows system directory
//! and a helper's private directory.

// The reuse sets are made once per connector and their posture replaced only by bootstrap recovery or a
// config commit: off the request path (callers: the connector's construction and its `pooling`
// builder at boot, `Connector::reconfigure_reuse` in recovery and commit).
impl crate::reuse::ReuseSets {
    /// The reuse sets for `posture`.
    pub(crate) fn new(posture: crate::reuse::ReusePosture) -> Self {
        Self {
            posture: std::sync::RwLock::new(posture),
            shards: crate::reuse::shard_count(),
            keys: foldhash::fast::RandomState::default(),
        }
    }

    /// Bootstrap recovery replaces the posture without replacing the connector.
    pub(crate) fn reconfigure(&self, posture: crate::reuse::ReusePosture) {
        *self.posture.write().expect("reuse posture") = posture;
    }
}

/// THE PROXY POSTURE, said once at boot and audited ([`crate::process::note_proxy_posture`]): the
/// proxy endpoints (never their credentials), `NO_PROXY`, and how the guard judges a proxied
/// target. Nothing when no proxy is configured.
pub(crate) fn note_proxy_posture(by_address: bool) {
    let Ok(env) = crate::proxy::ProxyEnvValues::from_process_env() else {
        return;
    };
    let mut hops = String::new();
    for hop in [
        env.https.as_deref(),
        env.http.as_deref(),
        env.all.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|v| crate::proxy::parse_proxy(v).ok())
    {
        if !hops.is_empty() {
            hops.push(',');
        }
        hops.push_str(hop.endpoint());
    }
    if hops.is_empty() {
        return;
    }
    let no_proxy = env.no.unwrap_or_default();
    let mode = if by_address { "local" } else { "proxy" };
    tracing::info!(
        diag = %busbar_kernel::diagnostics::CONFIG_PROXY_DELEGATES_ADDRESS_CHECK.banner(),
        proxies = %hops,
        no_proxy = %no_proxy,
        proxy_resolution = mode,
        "outbound connections go through a proxy: {}",
        if by_address {
            "every target is resolved here, each address it answers is judged, and the CONNECT \
             names the judged address"
        } else {
            "each target's name is judged; its addresses are judged when it resolves here, and \
             the address check of a name that does not is delegated to the proxy"
        }
    );
    busbar_kernel::audit_ring::AUDIT.record_by(
        "config.egress_proxy",
        &format!("proxy:{hops}:no_proxy={no_proxy}:resolution={mode}"),
        busbar_kernel::audit_ring::OUTCOME_APPLIED,
        "system",
    );
}

/// The node's own ports as the dial judge holds them: replaced only on a config commit.
pub(crate) fn own_ports_held(ports: &[u16]) -> std::sync::Arc<[u16]> {
    ports.into()
}

/// The ports the node listens on, read off its listen addresses (`listen`, `admin_listen`), once
/// per config.
#[must_use]
pub fn own_ports(listens: &[&str]) -> Vec<u16> {
    listens
        .iter()
        .filter_map(|l| l.rsplit_once(':').and_then(|(_, p)| p.parse().ok()))
        .collect()
}

/// The native system directory, read once per process (the child job's trusted Windows system
/// directory, held in its `OnceLock`), never per request: `read` writes it into the buffer made
/// here and answers its length. `None` when Windows answered no absolute directory.
#[cfg(windows)]
pub(crate) fn read_system_directory(
    read: impl FnOnce(&mut [u16]) -> usize,
) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = vec![0u16; 32_768];
    let length = read(&mut buffer);
    if length == 0 || length >= buffer.len() {
        return None;
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]));
    path.is_absolute().then_some(path)
}

/// One helper's private directory at `path` (`child_job::private_directory`, Windows), made once
/// as the helper is set up, never per request: the path and its security descriptor as the
/// NUL-ended wide texts the OS takes, handed to `create`, which makes the directory.
#[cfg(windows)]
pub(crate) fn private_directory(
    path: &std::path::Path,
    create: impl FnOnce(&[u16], &[u16]) -> Result<(), crate::child_job::Error>,
) -> Result<(), crate::child_job::Error> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if path[..path.len() - 1].contains(&0) {
        return Err(crate::child_job::Error::PrivateDirectory);
    }
    // Protected DACL: only owner rights; children inherit that restriction.
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)".encode_utf16().chain([0]).collect();
    create(&path, &sddl)
}
