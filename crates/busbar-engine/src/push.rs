// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane push targets (`PUSH_TARGET` set/delete) and outbound webhook delivery (`I_PUSH` held & addressed).
//!
//! Core owns every target's destination guard (`https://` only, no userinfo, public reach at set time AND
//! again at every delivery attempt), holds credentials opaque to planes, answers `PUSH_TARGET` and held
//! `I_PUSH` intents in `P_PUSH`, and delivers asynchronously through `busbar_host::needs::fetch` (honoring
//! `HTTPS_PROXY`, `NO_PROXY`, and `outbound.tls` per-destination trust).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_host::carriers::within;
use busbar_host::egress::Reach;
use busbar_host::kinds::Transport;
use busbar_host::needs::{fetch, Fetch};
use busbar_host::tls::Outbound;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host_side::codec::plane::push::{self, TrustStep};
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::net;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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
/// Bounds on webhook payloads, live targets and deliveries across all instances.
const BODY_MAX: usize = 64 * 1024;
const TARGETS_MAX: (usize, usize) = (64, 4096);
const PER_MINUTE: usize = 60;
static IN_FLIGHT: Semaphore = Semaphore::const_new(256);
const ATTEMPT_MAX: Duration = Duration::from_secs(30);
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

const EXTRA_METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.goog",
    "metadata.azure.com",
    "metadata.azure.internal",
    "metadata.packet.net",
];

impl_one! { fn is_metadata_host(lower: &str) -> bool { net::METADATA_HOSTS.iter().chain(EXTRA_METADATA_HOSTS).any(|m| lower.eq_ignore_ascii_case(m)) } }

impl_one! {
    /// The address the guards read: an IPv6 address's embedded IPv4 one (loopback excepted), else itself.
    fn read_ip(ip: IpAddr) -> IpAddr { let IpAddr::V6(v6) = ip else { return ip }; let v4 = net::embedded_ipv4(&v6).filter(|_| !v6.is_loopback()); v4.map_or(ip, IpAddr::V4) }
}

impl_one! { fn is_metadata_ip(ip: IpAddr) -> bool { let read = read_ip(ip); matches!(read, IpAddr::V6(v6) if net::is_link_local_v6(&v6)) || net::ip_is_cloud_metadata(&ip) || net::ip_is_cloud_metadata(&read) } }

fn split_authority(rest: &str) -> Option<(&str, Option<&str>)> {
    let authority = rest.get(..rest.find(['/', '?', '#']).unwrap_or(rest.len()))?;
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return None,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (authority, None),
        }
    };
    (!host.is_empty()).then_some((host, port))
}

impl_one! { fn is_local_name(lower: &str) -> bool { lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") || lower.ends_with(".internal") } }

fn judge_ip(ip: IpAddr, refuse_private: bool) -> u32 {
    if is_metadata_ip(ip) {
        p::DEST_METADATA
    } else if refuse_private && !is_public_ip(ip) {
        p::DEST_INTERNAL
    } else {
        p::DEST_ALLOWED
    }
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
    let Some((host, port_str)) = split_authority(rest) else {
        return p::DEST_NO_HOST;
    };
    let port = match port_str {
        Some(raw) => match raw.parse::<u16>().ok().filter(|&n| n > 0) {
            Some(n) => n,
            None => return p::DEST_NO_HOST,
        },
        None => 443,
    };
    if host.contains('%') {
        return p::DEST_NO_HOST;
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if is_metadata_host(&lower) {
        return p::DEST_METADATA;
    }
    if net::is_alternate_ipv4_encoding(&lower) {
        return p::DEST_OBFUSCATED;
    }
    let refuse_private = flags & p::JUDGE_REFUSE_PRIVATE != 0;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return judge_ip(ip, refuse_private);
    }
    if refuse_private && is_local_name(&lower) {
        return p::DEST_INTERNAL;
    }
    if flags & p::JUDGE_RESOLVE != 0 {
        let Ok(addrs) = tokio::net::lookup_host((host, port)).await else {
            return p::DEST_UNRESOLVABLE;
        };
        let mut any = false;
        for addr in addrs {
            any = true;
            let v = judge_ip(addr.ip(), refuse_private);
            if v != p::DEST_ALLOWED {
                return v;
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
    recent: std::collections::VecDeque<u64>,
    slots: Arc<Semaphore>,
    stands: Check,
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
    impl_one! {
        /// Creates a push hub backed by `transport` and `outbound` TLS trust.
        pub fn new(transport: Arc<Transport>, outbound: Arc<Outbound>) -> Self { Self { targets: Mutex::default(), transport, outbound, } }
    }

    /// Processes all `asks` in intent order, spawning background deliveries as needed, and returns the
    /// encoded `P_PUSH` payload when any `PUSH_TARGET` or held `PUSH` answer record was produced.
    pub(crate) fn answer_asks(
        &self,
        instance: &str,
        (subject, provider, node): (Option<&str>, Option<&str>, Option<&crate::Node>),
        asks: &mut Vec<PushAsk>,
    ) -> Result<Option<Vec<u8>>, String> {
        if asks.is_empty() {
            return Ok(None);
        }
        let mut out = Reply::new();
        let mut answered = false;
        let put = |out: &mut Reply, tag, check, status| {
            out.put_pod(tag, &p::PushAns { check, status })
                .map_err(|_| "push answer does not fit".to_owned())
        };
        for ask in asks.drain(..) {
            match ask {
                PushAsk::SetTarget { check, ttl_s, raw } => {
                    answered = true;
                    match self.set_target(instance, (subject, provider, node), ttl_s, &raw) {
                        Ok(reference) => out
                            .put_pod_tail(
                                p::tag::PUSH_TARGET,
                                &p::PushAns { check, status: 0 },
                                reference.as_bytes(),
                            )
                            .map_err(|_| "push target answer does not fit".to_owned())?,
                        Err(status) => put(&mut out, p::tag::PUSH_TARGET, check, status)?,
                    }
                }
                PushAsk::DeleteTarget { check, raw } => {
                    answered = true;
                    let status = self.delete_target(instance, subject, &raw);
                    put(&mut out, p::tag::PUSH_TARGET, check, status)?;
                }
                PushAsk::Held { ttl_s, raw } => {
                    answered = true;
                    let status = self.queue_held(instance, ttl_s, &raw);
                    put(&mut out, p::tag::PUSH, 0, status)?;
                }
                PushAsk::Addressed { ttl_s, raw } => self.queue_addressed(ttl_s, &raw),
            }
        }
        Ok(answered.then(|| out.as_bytes().to_vec()))
    }

    fn set_target(
        &self,
        instance: &str,
        (subject, provider, node): (Option<&str>, Option<&str>, Option<&crate::Node>),
        ttl_s: u64,
        raw: &[u8],
    ) -> Result<String, u32> {
        let subject = subject
            .filter(|s| !s.is_empty())
            .ok_or(refused::R_AUTH_REQUIRED)?;
        let stands = owner_check(node.ok_or(refused::R_AUTH_REQUIRED)?, provider, subject);
        if !stands() {
            return Err(refused::R_AUTH_REQUIRED);
        }
        if ttl_s == 0 {
            return Err(refused::R_INVALID);
        }
        let stripped = strip_trust(raw).map_err(|()| refused::R_INVALID)?;
        let parsed = push::read_set(stripped.as_bytes(), HEADERS_MAX, HEADER_BYTES_MAX, TASK_MAX)
            .map_err(|_| refused::R_INVALID)?;
        judge_public_https(parsed.url)?;
        let reference = busbar_plugin_sdk::codec::hex_lower(
            &busbar_crypto::random::<16>().map_err(|_| refused::R_INVALID)?,
        );
        let now = crate::authn::now_s();
        let expires_at_s = now.saturating_add(ttl_s.clamp(1, MAX_TARGET_TTL_S));
        let mut guard = crate::lock_of(&self.targets);
        guard.retain(|t| t.expires_at_s > now);
        let slots = guard
            .iter()
            .find(|t| t.subject == subject)
            .map_or_else(|| Arc::new(Semaphore::new(8)), |t| Arc::clone(&t.slots));
        guard
            .retain(|t| !(t.instance == instance && t.subject == subject && t.task == parsed.task));
        check_capacity(&guard, instance, subject)?;
        guard.push(HeldTarget {
            reference: reference.clone(),
            instance: instance.to_owned(),
            subject: subject.to_owned(),
            task: parsed.task.to_owned(),
            method: parsed.method.to_owned(),
            url: parsed.url.to_owned(),
            headers_raw: parsed.headers.as_bytes().to_vec(),
            expires_at_s,
            stands,
            recent: Default::default(),
            slots,
        });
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
        let mut guard = crate::lock_of(&self.targets);
        guard.retain(|t| {
            t.expires_at_s > now
                && !(t.instance == instance && t.task == task && t.subject == subject)
        });
        0
    }

    fn spawn_push(
        &self,
        method: String,
        url: String,
        headers_raw: Vec<u8>,
        body: Vec<u8>,
        ttl_s: u64,
        owner: Option<Owner>,
    ) -> u32 {
        let Ok(slot) = IN_FLIGHT.try_acquire() else {
            crate::pipeline::warn("push: too many deliveries are in flight; one was refused");
            return refused::R_RATE_LIMITED;
        };
        let (transport, outbound) = (Arc::clone(&self.transport), Arc::clone(&self.outbound));
        let ttl = Duration::from_secs(if ttl_s == 0 {
            60
        } else {
            ttl_s.min(MAX_PUSH_TTL_S)
        });
        tokio::spawn(async move {
            let push = (&*method, &*url, &*headers_raw, &*body);
            let _ = within(ttl, deliver_push(&transport, &outbound, push, owner)).await;
            drop(slot);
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
        let (target, slot) = {
            let mut guard = crate::lock_of(&self.targets);
            guard.retain(|t| t.expires_at_s > now);
            let Some(target) = guard
                .iter_mut()
                .find(|t| t.reference == reference && t.instance == instance && t.task == task)
            else {
                return refused::R_NOT_FOUND;
            };
            if !(target.stands)() {
                let subject = target.subject.clone();
                guard.retain(|t| t.subject != subject);
                return refused::R_NOT_FOUND;
            }
            let Ok(slot) = Arc::clone(&target.slots).try_acquire_owned() else {
                return refused::R_RATE_LIMITED;
            };
            if !admit(&mut target.recent, now) {
                return refused::R_RATE_LIMITED;
            }
            (target.clone(), slot)
        };
        if judge_public_https(&target.url).is_err() {
            return refused::R_DENIED;
        }
        let owner = (target.stands, target.expires_at_s, slot);
        self.spawn_push(
            target.method,
            target.url,
            target.headers_raw,
            body.to_vec(),
            ttl_s,
            Some(owner),
        )
    }

    pub(crate) fn queue_addressed(&self, ttl_s: u64, raw: &[u8]) {
        let Ok(stripped) = strip_trust(raw) else {
            return;
        };
        let Ok(parsed) = push::read_push(stripped.as_bytes()) else {
            return;
        };
        if parsed.body.len() > BODY_MAX || judge_public_https(parsed.url).is_err() {
            return;
        }
        self.spawn_push(
            parsed.method.to_owned(),
            parsed.url.to_owned(),
            parsed.headers.as_bytes().to_vec(),
            parsed.body.to_vec(),
            ttl_s,
            None,
        );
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
    let (host, port) = split_authority(rest).ok_or(refused::R_INVALID)?;
    if host.contains(':') && !rest.starts_with('[') {
        return Err(refused::R_INVALID);
    }
    if let Some(p) = port {
        if p.parse::<u16>().map_err(|_| refused::R_INVALID)? == 0 {
            return Err(refused::R_INVALID);
        }
    }
    if host.contains('%') {
        return Err(refused::R_DENIED);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if is_metadata_host(&lower)
        || is_local_name(&lower)
        || net::is_alternate_ipv4_encoding(&lower)
        || host.parse::<IpAddr>().is_ok_and(|ip| !is_public_ip(ip))
    {
        return Err(refused::R_DENIED);
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    let read = read_ip(ip);
    !(read.is_unspecified()
        || read.is_multicast()
        || read == IpAddr::V4(Ipv4Addr::BROADCAST)
        || is_metadata_ip(ip)
        || net::ip_is_internal(&ip)
        || net::ip_is_internal(&read))
}

fn check_capacity(targets: &[HeldTarget], instance: &str, subject: &str) -> Result<(), u32> {
    if targets.iter().filter(|t| t.subject == subject).count() >= TARGETS_MAX.0
        || targets.iter().filter(|t| t.instance == instance).count() >= TARGETS_MAX.1
    {
        return Err(refused::R_RATE_LIMITED);
    }
    Ok(())
}

type Check = Arc<dyn Fn() -> bool + Send + Sync>;
type Owner = (Check, u64, OwnedSemaphorePermit);

/// Bind to the registering subject, even when a public callback later requests delivery.
fn owner_check(node: &crate::Node, provider: Option<&str>, subject: &str) -> Check {
    let (keys, holds) = (node.keys_arc(), node.holds_arc());
    let (subject, provider) = (subject.to_owned(), provider.map(str::to_owned));
    Arc::new(move || {
        keys.subject_stands(&subject)
            && !holds
                .as_ref()
                .zip(provider.as_deref())
                .is_some_and(|(h, p)| h.holds(p, &subject))
    })
}

/// Limit a reference over a sliding minute, including across minute boundaries.
fn admit(recent: &mut std::collections::VecDeque<u64>, now: u64) -> bool {
    while recent.front().is_some_and(|t| now.saturating_sub(*t) >= 60) {
        recent.pop_front();
    }
    if recent.len() >= PER_MINUTE {
        return false;
    }
    recent.push_back(now);
    true
}

/// Delivers one webhook push with at most 3 attempts (0ms, 250ms, 500ms), each bounded; 2xx succeeds, 4xx and
/// egress denials never retry.
async fn deliver_push(
    transport: &Transport,
    outbound: &Outbound,
    (method, url, headers_raw, body): (&str, &str, &[u8], &[u8]),
    owner: Option<Owner>,
) {
    for delay_ms in RETRY_DELAYS_MS {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        if let Some((stands, expiry, _)) = &owner {
            if crate::authn::now_s() >= *expiry || !stands() {
                return;
            }
        }
        let req = Fetch {
            method,
            url,
            headers: Records::new(headers_raw),
            body,
            max_body: 4096,
            status_only: true,
            reach: Reach::Public,
            plaintext: false,
        };
        match within(ATTEMPT_MAX, fetch(transport, outbound, req)).await {
            Some(Ok(ans)) if matches!(ans.status, 200..=299 | 400..=499) => return,
            Some(Err(NeedErr::Denied | NeedErr::Invalid)) => return,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_limits_apply_to_the_subject_and_the_instance_independently() {
        let target = HeldTarget {
            reference: String::new(),
            instance: "first".into(),
            subject: "caller".into(),
            task: String::new(),
            method: String::new(),
            url: String::new(),
            headers_raw: Vec::new(),
            expires_at_s: u64::MAX,
            recent: Default::default(),
            slots: Arc::new(Semaphore::new(1)),
            stands: Arc::new(|| true),
        };
        let targets = vec![target; 4096];
        assert!(check_capacity(&targets[..63], "second", "caller").is_ok());
        assert_eq!(
            check_capacity(&targets[..64], "second", "caller"),
            Err(refused::R_RATE_LIMITED)
        );
        assert!(check_capacity(&targets[..4095], "first", "other").is_ok());
        assert_eq!(
            check_capacity(&targets, "first", "other"),
            Err(refused::R_RATE_LIMITED)
        );
    }

    #[test]
    fn held_delivery_rechecks_the_registrant() {
        let holds = Arc::new(crate::directory::HoldSet::default());
        let node = crate::Node::default().holding(Some(Arc::clone(&holds)));
        let stands = owner_check(&node, Some("directory"), "caller");
        assert!(stands());
        holds.hold("directory", "caller");
        assert!(!stands());
        assert!(!owner_check(&node, None, "vk_missing")());
    }

    #[test]
    fn a_reference_takes_at_most_sixty_deliveries_in_a_sliding_minute() {
        let mut recent = Default::default();
        assert!(admit(&mut recent, 1));
        for _ in 1..60 {
            assert!(admit(&mut recent, 59));
        }
        assert!(!admit(&mut recent, 60));
        assert!(admit(&mut recent, 61));
        assert!(!admit(&mut recent, 61));
    }

    #[test]
    fn judge_blocks_ipv6_embedded_zone_ids_and_cloud_metadata_hosts() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        for host in [
            "https://metadata/latest",
            "https://metadata.goog/computeMetadata",
            "https://metadata.azure.com/metadata",
            "https://metadata.azure.internal/metadata",
            "https://[::169.254.169.254]/",
            "https://[64:ff9b::169.254.169.254]/",
            "https://[2002:a9fe:a9fe::1]/",
        ] {
            let v = rt.block_on(judge_destination(host, p::JUDGE_REFUSE_PRIVATE));
            assert_eq!(v, p::DEST_METADATA, "must classify {host} as metadata");
        }
        for host in ["https://[::127.0.0.1]/", "https://[fec0::1]/"] {
            let v = rt.block_on(judge_destination(host, p::JUDGE_REFUSE_PRIVATE));
            assert_eq!(v, p::DEST_INTERNAL, "must classify {host} as internal");
        }
        let zone = rt.block_on(judge_destination(
            "https://[fe80::1%eth0]/",
            p::JUDGE_REFUSE_PRIVATE,
        ));
        assert_ne!(zone, p::DEST_ALLOWED, "IPv6 zone id must be refused");
    }
}
