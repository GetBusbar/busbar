// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane push targets (`PUSH_TARGET` set/delete) and outbound webhook delivery (`I_PUSH` held & addressed).
//!
//! Core owns every target's destination guard (`https://` only, no userinfo, public reach at set time AND
//! again at every delivery attempt), holds credentials opaque to planes, answers `PUSH_TARGET` and held
//! `I_PUSH` intents in `P_PUSH`, and delivers asynchronously through `busbar_host::needs::fetch` (honoring
//! `HTTPS_PROXY`, `NO_PROXY`, and `outbound.tls` per-destination trust).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_host::egress::Reach;
use busbar_host::kinds::Transport;
use busbar_host::needs::{fetch, Fetch};
use busbar_host::tls::Outbound;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host_side::codec::plane::push::{self, TrustStep};
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};

/// Maximum lifetime of a held push target (7 days).
const MAX_TARGET_TTL_S: u64 = 7 * 86_400;
/// Maximum lifetime of a queued push delivery (1 hour).
const MAX_PUSH_TTL_S: u64 = 3_600;
/// Maximum headers carried by a held push target.
const HEADERS_MAX: usize = 32;
/// Maximum framed header bytes carried by a held push target.
const HEADER_BYTES_MAX: usize = 8 * 1024;
/// Maximum task reference length in bytes.
const TASK_MAX: usize = 128;
/// Maximum body size accepted for a held push (1 MiB).
const BODY_MAX: usize = 1024 * 1024;
/// Maximum delivery attempts ("Delivery": 1 initial + 2 retries, 250ms then 500ms).
const RETRY_DELAYS_MS: [u64; 3] = [0, 250, 500];

/// One push-related intent collected from a plane answer.
pub(crate) enum PushAsk {
    SetTarget {
        check: u32,
        ttl_s: u64,
        raw: Vec<u8>,
    },
    DeleteTarget {
        check: u32,
        raw: Vec<u8>,
    },
    Held {
        ttl_s: u64,
        raw: Vec<u8>,
    },
    Addressed {
        ttl_s: u64,
        raw: Vec<u8>,
    },
}

/// One `JUDGE` destination-guard ask stated by a plane (`P_JUDGED`).
pub(crate) struct JudgeAsk {
    pub(crate) check: u32,
    pub(crate) flags: u32,
    pub(crate) dest: String,
}

/// Answers all `JUDGE` asks in intent order into a `P_JUDGED` (`JUDGE_ANS*`) payload.
pub(crate) async fn answer_judges(asks: &mut Vec<JudgeAsk>) -> Result<Option<Vec<u8>>, String> {
    if asks.is_empty() {
        return Ok(None);
    }
    let mut out = Reply::new();
    for ask in asks.drain(..) {
        let verdict = judge_destination(&ask.dest, ask.flags).await;
        out.put_pod(
            p::tag::JUDGE_ANS,
            &p::JudgeAns {
                check: ask.check,
                verdict,
            },
        )
        .map_err(|_| "judge answer does not fit".to_owned())?;
    }
    Ok(Some(out.as_bytes().to_vec()))
}

fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [169, 254, 169, 254] | [169, 254, 170, 2] | [100, 100, 100, 200]
        ),
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped()
                .is_some_and(|v4| is_metadata_ip(IpAddr::V4(v4)))
                || v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
    }
}

fn is_obfuscated_ipv4(host: &str) -> bool {
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let numeric = |s: &str| {
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
        }
    };
    if !labels.iter().all(|l| numeric(l)) {
        return false;
    }
    if labels.len() != 4 {
        return true;
    }
    labels
        .iter()
        .any(|l| l.starts_with("0x") || l.starts_with("0X") || (l.len() > 1 && l.starts_with('0')))
}

async fn judge_destination(dest: &str, flags: u32) -> u32 {
    if dest.is_empty() || dest.len() > 2048 {
        return p::DEST_NO_HOST;
    }
    let rest = if let Some((scheme, after)) = dest.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return p::DEST_SCHEME;
        }
        after
    } else {
        dest
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end).unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return p::DEST_NO_HOST;
    }
    let (host, port_str) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((h, after)) = v6.split_once(']') else {
            return p::DEST_NO_HOST;
        };
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return p::DEST_NO_HOST,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (authority, None),
        }
    };
    if host.is_empty() {
        return p::DEST_NO_HOST;
    }
    let port = match port_str {
        Some(raw) => match raw.parse::<u16>() {
            Ok(n) if n > 0 => n,
            _ => return p::DEST_NO_HOST,
        },
        None => 443,
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "metadata.packet.net"
            | "instance-data"
    ) {
        return p::DEST_METADATA;
    }
    if is_obfuscated_ipv4(&lower) {
        return p::DEST_OBFUSCATED;
    }
    let refuse_private = flags & p::JUDGE_REFUSE_PRIVATE != 0;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_metadata_ip(ip) {
            return p::DEST_METADATA;
        }
        if refuse_private && !is_public_ip(ip) {
            return p::DEST_INTERNAL;
        }
        return p::DEST_ALLOWED;
    }
    if refuse_private
        && (lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal"))
    {
        return p::DEST_INTERNAL;
    }
    if flags & p::JUDGE_RESOLVE != 0 {
        let Ok(addrs) = tokio::net::lookup_host((host, port)).await else {
            return p::DEST_UNRESOLVABLE;
        };
        let mut any = false;
        for addr in addrs {
            any = true;
            let ip = addr.ip();
            if is_metadata_ip(ip) {
                return p::DEST_METADATA;
            }
            if refuse_private && !is_public_ip(ip) {
                return p::DEST_INTERNAL;
            }
        }
        if !any {
            return p::DEST_UNRESOLVABLE;
        }
    }
    p::DEST_ALLOWED
}

/// A held push target bound to `(instance, task)` and referenced by a 32-hex opaque token.
#[derive(Clone)]
struct HeldTarget {
    reference: String,
    instance: String,
    subject: String,
    task: String,
    method: String,
    url: String,
    headers_raw: Vec<u8>,
    expires_at_s: u64,
}

/// Process-wide (or per-serving) held push targets and delivery transport/TLS context.
pub struct PushHub {
    targets: Mutex<Vec<HeldTarget>>,
    transport: Arc<Transport>,
    outbound: Arc<Outbound>,
}

impl std::fmt::Debug for PushHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushHub").finish()
    }
}

impl PushHub {
    /// Creates a push hub backed by `transport` and `outbound` TLS trust.
    pub fn new(transport: Arc<Transport>, outbound: Arc<Outbound>) -> Self {
        Self {
            targets: Mutex::default(),
            transport,
            outbound,
        }
    }

    /// Processes all `asks` in intent order, spawning background deliveries as needed, and returns the
    /// encoded `P_PUSH` payload when any `PUSH_TARGET` or held `PUSH` answer record was produced.
    pub(crate) fn answer_asks(
        &self,
        instance: &str,
        subject: Option<&str>,
        asks: &mut Vec<PushAsk>,
    ) -> Result<Option<Vec<u8>>, String> {
        if asks.is_empty() {
            return Ok(None);
        }
        let mut out = Reply::new();
        let mut answered = false;
        for ask in asks.drain(..) {
            match ask {
                PushAsk::SetTarget { check, ttl_s, raw } => {
                    answered = true;
                    match self.set_target(instance, subject, ttl_s, &raw) {
                        Ok(reference) => out
                            .put_pod_tail(
                                p::tag::PUSH_TARGET,
                                &p::PushAns { check, status: 0 },
                                reference.as_bytes(),
                            )
                            .map_err(|_| "push target answer does not fit".to_owned())?,
                        Err(status) => out
                            .put_pod(p::tag::PUSH_TARGET, &p::PushAns { check, status })
                            .map_err(|_| "push target refusal does not fit".to_owned())?,
                    }
                }
                PushAsk::DeleteTarget { check, raw } => {
                    answered = true;
                    let status = self.delete_target(instance, subject, &raw);
                    out.put_pod(p::tag::PUSH_TARGET, &p::PushAns { check, status })
                        .map_err(|_| "push target delete answer does not fit".to_owned())?;
                }
                PushAsk::Held { ttl_s, raw } => {
                    answered = true;
                    let status = self.queue_held(instance, ttl_s, &raw);
                    out.put_pod(p::tag::PUSH, &p::PushAns { check: 0, status })
                        .map_err(|_| "push held answer does not fit".to_owned())?;
                }
                PushAsk::Addressed { ttl_s, raw } => {
                    self.queue_addressed(ttl_s, &raw);
                }
            }
        }
        Ok(answered.then(|| out.as_bytes().to_vec()))
    }

    fn set_target(
        &self,
        instance: &str,
        subject: Option<&str>,
        ttl_s: u64,
        raw: &[u8],
    ) -> Result<String, u32> {
        let subject = subject
            .filter(|s| !s.is_empty())
            .ok_or(refused::R_AUTH_REQUIRED)?;
        if ttl_s == 0 {
            return Err(refused::R_INVALID);
        }
        let stripped = strip_trust(raw).map_err(|()| refused::R_INVALID)?;
        let parsed = push::read_set(stripped.as_bytes(), HEADERS_MAX, HEADER_BYTES_MAX, TASK_MAX)
            .map_err(|_| refused::R_INVALID)?;
        judge_public_https(parsed.url)?;
        let random = busbar_crypto::random::<16>().map_err(|_| refused::R_INVALID)?;
        let mut reference = String::with_capacity(32);
        for b in random {
            use std::fmt::Write as _;
            let _ = write!(reference, "{b:02x}");
        }
        let now = crate::authn::now_s();
        let expires_at_s = now.saturating_add(ttl_s.clamp(1, MAX_TARGET_TTL_S));
        let entry = HeldTarget {
            reference: reference.clone(),
            instance: instance.to_owned(),
            subject: subject.to_owned(),
            task: parsed.task.to_owned(),
            method: parsed.method.to_owned(),
            url: parsed.url.to_owned(),
            headers_raw: parsed.headers.as_bytes().to_vec(),
            expires_at_s,
        };
        let mut guard = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|t| {
            t.expires_at_s > now
                && !(t.instance == instance && t.subject == subject && t.task == parsed.task)
        });
        guard.push(entry);
        Ok(reference)
    }

    fn delete_target(&self, instance: &str, subject: Option<&str>, raw: &[u8]) -> u32 {
        let Some(subject) = subject.filter(|s| !s.is_empty()) else {
            return refused::R_AUTH_REQUIRED;
        };
        let Some(task) = push::held_ref(raw) else {
            return refused::R_INVALID;
        };
        let now = crate::authn::now_s();
        let mut guard = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|t| {
            t.expires_at_s > now
                && !(t.instance == instance && t.task == task && t.subject == subject)
        });
        0
    }

    fn queue_held(&self, instance: &str, ttl_s: u64, raw: &[u8]) -> u32 {
        let Some((named, body)) = push::held_take(raw) else {
            return refused::R_INVALID;
        };
        if body.len() > BODY_MAX {
            return refused::R_INVALID;
        }
        let Some((reference, task)) = named.split_once('.') else {
            return refused::R_NOT_FOUND;
        };
        if reference.len() != 32 || task.is_empty() {
            return refused::R_NOT_FOUND;
        }
        let now = crate::authn::now_s();
        let target = {
            let mut guard = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
            guard.retain(|t| t.expires_at_s > now);
            guard
                .iter()
                .find(|t| t.reference == reference && t.instance == instance && t.task == task)
                .cloned()
        };
        let Some(target) = target else {
            return refused::R_NOT_FOUND;
        };
        if judge_public_https(&target.url).is_err() {
            return refused::R_DENIED;
        }
        let transport = Arc::clone(&self.transport);
        let outbound = Arc::clone(&self.outbound);
        let body = body.to_vec();
        let ttl = if ttl_s == 0 {
            60
        } else {
            ttl_s.clamp(1, MAX_PUSH_TTL_S)
        };
        tokio::spawn(async move {
            deliver_push(
                transport,
                outbound,
                target.method,
                target.url,
                target.headers_raw,
                body,
                Duration::from_secs(ttl),
            )
            .await;
        });
        0
    }

    fn queue_addressed(&self, ttl_s: u64, raw: &[u8]) {
        let Ok(stripped) = strip_trust(raw) else {
            return;
        };
        let Ok(parsed) = push::read_push(stripped.as_bytes()) else {
            return;
        };
        if parsed.body.len() > BODY_MAX || judge_public_https(parsed.url).is_err() {
            return;
        }
        let transport = Arc::clone(&self.transport);
        let outbound = Arc::clone(&self.outbound);
        let method = parsed.method.to_owned();
        let url = parsed.url.to_owned();
        let headers_raw = parsed.headers.as_bytes().to_vec();
        let body = parsed.body.to_vec();
        let ttl = if ttl_s == 0 {
            60
        } else {
            ttl_s.clamp(1, MAX_PUSH_TTL_S)
        };
        tokio::spawn(async move {
            deliver_push(
                transport,
                outbound,
                method,
                url,
                headers_raw,
                body,
                Duration::from_secs(ttl),
            )
            .await;
        });
    }
}

/// Copies `raw` into a [`Reply`] dropping any `PUSH_TRUST` record (validating its placement).
fn strip_trust(raw: &[u8]) -> Result<Reply, ()> {
    let mut kept = Reply::new();
    push::trust_steps(raw, || (), &mut |step| match step {
        TrustStep::Trust(_) => Ok(()),
        TrustStep::Keep(rec) => kept.put(rec.tag, rec.body).map_err(|_| ()),
    })?;
    Ok(kept)
}

/// Synchronous set-time and pre-delivery guard: `https://` only, no userinfo, public destination.
fn judge_public_https(url: &str) -> Result<(), u32> {
    let rest = url
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .and_then(|_| url.get(8..))
        .ok_or(refused::R_INVALID)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end).unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return Err(refused::R_INVALID);
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or(refused::R_INVALID)?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(refused::R_INVALID),
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(refused::R_INVALID);
    }
    if let Some(p) = port {
        let parsed: u16 = p.parse().map_err(|_| refused::R_INVALID)?;
        if parsed == 0 {
            return Err(refused::R_INVALID);
        }
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(refused::R_DENIED);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(refused::R_DENIED);
        }
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || a == 0
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let [first, ..] = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80)
}

/// Delivers one webhook push with at most 3 attempts (0ms, 250ms, 500ms); 2xx succeeds, 4xx and
/// egress denials never retry.
async fn deliver_push(
    transport: Arc<Transport>,
    outbound: Arc<Outbound>,
    method: String,
    url: String,
    headers_raw: Vec<u8>,
    body: Vec<u8>,
    ttl: Duration,
) {
    let deadline = Instant::now() + ttl;
    for delay_ms in RETRY_DELAYS_MS {
        if delay_ms > 0 {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let sleep =
                Duration::from_millis(delay_ms).min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep).await;
        }
        if Instant::now() >= deadline {
            return;
        }
        let outcome = fetch(
            &transport,
            &outbound,
            Fetch {
                method: &method,
                url: &url,
                headers: Records::new(&headers_raw),
                body: &body,
                max_body: 4096,
                status_only: true,
                reach: Reach::Public,
                plaintext: false,
            },
        )
        .await;
        match outcome {
            Ok(ans) if (200..300).contains(&ans.status) => return,
            Ok(ans) if (400..500).contains(&ans.status) => return,
            Err(NeedErr::Denied | NeedErr::Invalid) => return,
            Ok(_) | Err(_) => {}
        }
    }
}
