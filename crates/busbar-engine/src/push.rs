// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane push targets (`PUSH_TARGET`) and outbound webhook delivery (`PUSH`).
//!
//! Core enforces the destination guard (`https://` only, no userinfo, public reach at registration and every
//! delivery), keeps credentials opaque to planes, and delivers via `busbar_host::needs::fetch`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use busbar_host::carriers::within;
use busbar_host::egress::Reach;
use busbar_host::kinds::Transport;
use busbar_host::needs::{fetch, Fetch};
use busbar_host::tls::{Outbound, Trust};
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host_side::codec::plane::push::{self, TrustStep};
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};
use busbar_plugin_sdk::{net, secure::SecureVec};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_TARGET_TTL_S: u64 = 7 * 86_400;
const MAX_PUSH_TTL_S: u64 = 3_600;
const HEADERS_MAX: usize = 32;
const HEADER_BYTES_MAX: usize = 8 * 1024;
const TASK_MAX: usize = 128;
const BODY_MAX: usize = 64 * 1024;
const TARGETS_MAX: (usize, usize) = (64, 4096);
const PER_MINUTE: usize = 60;
static IN_FLIGHT: Semaphore = Semaphore::const_new(256);
const ATTEMPT_MAX: Duration = Duration::from_secs(30);
const RETRY_DELAYS_MS: [u64; 3] = [0, 250, 500];

pub(crate) enum PushAsk {
    SetTarget {
        check: u32,
        ttl_s: u64,
        raw: SecureVec,
    },
    DeleteTarget {
        check: u32,
        raw: SecureVec,
    },
    Held {
        ttl_s: u64,
        raw: SecureVec,
    },
    Addressed {
        ttl_s: u64,
        raw: SecureVec,
    },
}

pub(crate) struct JudgeAsk {
    pub(crate) check: u32,
    pub(crate) flags: u32,
    pub(crate) dest: String,
}

impl_one! {
    /// Answers all `JUDGE` asks in intent order into a `P_JUDGED` (`JUDGE_ANS*`) payload with bounded concurrency (16) and one overall 5s timeout.
    pub(crate) async fn answer_judges(asks: &mut Vec<JudgeAsk>) -> Result<Option<Vec<u8>>, String> { if asks.is_empty() { return Ok(None); } let list = std::mem::take(asks); let n = list.len(); let mut verdicts = vec![p::DEST_UNRESOLVABLE; n]; let sem = Arc::new(Semaphore::new(16)); let mut set = tokio::task::JoinSet::new(); for (i, ask) in list.iter().enumerate() { let (sem, dest, flags) = (Arc::clone(&sem), ask.dest.clone(), ask.flags); set.spawn(async move { let _p = sem.acquire_owned().await; (i, judge_destination(&dest, flags).await) }); } let _ = tokio::time::timeout(Duration::from_secs(5), async { while let Some(res) = set.join_next().await { if let Ok((i, v)) = res { verdicts[i] = v; } } }).await; set.abort_all(); let mut out = Reply::new(); for (ask, verdict) in list.into_iter().zip(verdicts) { out.put_pod(p::tag::JUDGE_ANS, &p::JudgeAns { check: ask.check, verdict }).map_err(|_| "judge answer does not fit".to_owned())?; } Ok(Some(out.as_bytes().to_vec())) }
}

// The built-in metadata names and addresses, and those `security.blocked_metadata_hosts` adds.
impl_one! { fn is_metadata_host(lower: &str) -> bool { net::METADATA_HOSTS.iter().any(|m| lower.eq_ignore_ascii_case(m)) || busbar_host::needs::is_extra_blocked(lower) } }

impl_one! {
    /// The address the guards read: an IPv6 address's embedded IPv4 one (loopback excepted), else itself.
    fn read_ip(ip: IpAddr) -> IpAddr { let IpAddr::V6(v6) = ip else { return ip }; let v4 = net::embedded_ipv4(&v6).filter(|_| !v6.is_loopback()); v4.map_or(ip, IpAddr::V4) }
}

impl_one! { fn is_metadata_ip(ip: IpAddr) -> bool { let read = read_ip(ip); matches!(read, IpAddr::V6(v6) if net::is_link_local_v6(&v6)) || net::ip_is_cloud_metadata(&ip) || net::ip_is_cloud_metadata(&read) || busbar_host::needs::is_extra_blocked_ip(ip) } }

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
    if let Ok(ip) = lower.parse::<IpAddr>() {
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
    /// The operator CA its deliveries are pinned to (0: none).
    trust: u32,
    method: String,
    url: busbar_plugin_sdk::secure::SecureString,
    headers_raw: SecureVec,
    expires_at_s: u64,
    recent: std::collections::VecDeque<u64>,
    slots: Arc<Semaphore>,
    stands: Check,
}

/// Process-wide (or per-serving) held push targets and delivery transport/TLS context.
pub struct PushHub {
    targets: Arc<Mutex<Vec<HeldTarget>>>,
    /// Each subject's delivery slots, for as long as a target or an in-flight delivery holds them.
    slots: Arc<Mutex<std::collections::HashMap<String, Weak<Semaphore>>>>,
    transport: Arc<Transport>,
    outbound: Arc<Outbound>,
    /// The plane instance's operator CAs, by the handle a push names one with (`PUSH_TRUST`).
    trusts: Arc<std::collections::HashMap<u32, Trust>>,
}

crate::opaque_debug!(PushHub => "PushHub");

impl PushHub {
    impl_one! {
        // `resume` hands the targets `old` holds to the `new` generation's hub, which keeps its own transport and policy.
        pub fn new(transport: Arc<Transport>, outbound: Arc<Outbound>) -> Self { Self { targets: Arc::default(), slots: Arc::default(), transport, outbound, trusts: Arc::default() } } pub(crate) fn resume(new: &mut Option<Arc<Self>>, old: Option<&Arc<Self>>) { if let (Some(hub), Some(old)) = (new, old) { *hub = Arc::new(Self { targets: Arc::clone(&old.targets), slots: Arc::clone(&old.slots), transport: Arc::clone(&hub.transport), outbound: Arc::clone(&hub.outbound), trusts: Arc::clone(&hub.trusts) }); } }
        /// This hub delivering under the operator CAs `trusts`.
        pub(crate) fn trusting(&self, trusts: Arc<std::collections::HashMap<u32, Trust>>) -> Arc<Self> { Arc::new(Self { targets: Arc::clone(&self.targets), slots: Arc::clone(&self.slots), transport: Arc::clone(&self.transport), outbound: Arc::clone(&self.outbound), trusts }) }
        /// What a delivery is verified against: the operator CA `handle` names, and no other root; for 0 the outbound store.
        fn outbound_for(&self, handle: u32) -> Result<Arc<Outbound>, u32> { if handle == 0 { return Ok(Arc::clone(&self.outbound)); } let Some(pin) = self.trusts.get(&handle) else { crate::pipeline::warn("a push names an operator CA its plane does not hold; it was refused"); return Err(refused::R_DENIED); }; Ok(Arc::new(Outbound { base: pin.clone(), destinations: Vec::new(), ..Outbound::clone(&self.outbound) })) }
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
                    let status = self.delete_target(instance, (subject, provider), &raw);
                    put(&mut out, p::tag::PUSH_TARGET, check, status)?;
                }
                PushAsk::Held { ttl_s, raw } => {
                    answered = true;
                    let status = self.queue_held(instance, ttl_s, &raw);
                    put(&mut out, p::tag::PUSH, 0, status)?;
                }
                PushAsk::Addressed { .. } if subject.is_none_or(str::is_empty) => {
                    return Err("BUSBAR-7120: a push with its own address, no caller".to_owned());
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
        // Held per provider: two identity providers may each name the same subject.
        let owner = crate::connections::caller_id(provider, subject);
        let subject = owner.as_str();
        if ttl_s == 0 {
            return Err(refused::R_INVALID);
        }
        let (trust, stripped) = strip_trust(raw).map_err(|()| refused::R_INVALID)?;
        self.outbound_for(trust)?;
        let parsed = push::read_set(&stripped, HEADERS_MAX, HEADER_BYTES_MAX, TASK_MAX)
            .map_err(|_| refused::R_INVALID)?;
        judge_public_https(parsed.url)?;
        let reference = busbar_plugin_sdk::codec::hex_lower(
            &busbar_crypto::random::<16>().map_err(|_| refused::R_INVALID)?,
        );
        let now = crate::authn::now_s();
        let expires_at_s = now.saturating_add(ttl_s.clamp(1, MAX_TARGET_TTL_S));
        let mut guard = crate::lock_of(&self.targets);
        guard.retain(|t| t.expires_at_s > now);
        // Deleting and registering again never resets the cap of deliveries still in flight.
        let slots = {
            let mut held = crate::lock_of(&self.slots);
            held.retain(|_, slots| slots.strong_count() > 0);
            let live = held.get(subject).and_then(Weak::upgrade);
            live.unwrap_or_else(|| {
                let fresh = Arc::new(Semaphore::new(8));
                held.insert(subject.to_owned(), Arc::downgrade(&fresh));
                fresh
            })
        };
        guard
            .retain(|t| !(t.instance == instance && t.subject == subject && t.task == parsed.task));
        check_capacity(&guard, instance, subject)?;
        guard.push(HeldTarget {
            reference: reference.clone(),
            instance: instance.to_owned(),
            subject: subject.to_owned(),
            task: parsed.task.to_owned(),
            trust,
            method: parsed.method.to_owned(),
            url: parsed.url.into(),
            headers_raw: parsed.headers.as_bytes().into(),
            expires_at_s,
            stands,
            recent: Default::default(),
            slots,
        });
        Ok(reference)
    }

    impl_one! {
        fn delete_target( &self, instance: &str, (subject, provider): (Option<&str>, Option<&str>), raw: &[u8], ) -> u32 { let Some(key) = push::held_ref(raw) else { return refused::R_INVALID; }; let now = crate::authn::now_s(); let mut guard = crate::lock_of(&self.targets); if let Some(subject) = subject.filter(|s| !s.is_empty()) { let subject = crate::connections::caller_id(provider, subject); guard.retain(|t| t.expires_at_s > now && !(t.instance == instance && t.task == key && t.subject == subject)); return 0; } let Some((reference, task)) = key.split_once('.') else { return refused::R_AUTH_REQUIRED; }; guard.retain(|t| t.expires_at_s > now && !(t.instance == instance && t.reference == reference && t.task == task)); 0 }
    }

    fn spawn_push(
        &self,
        method: String,
        url: busbar_plugin_sdk::secure::SecureString,
        headers_raw: SecureVec,
        body: SecureVec,
        (ttl_s, trust): (u64, u32),
        owner: Option<Owner>,
    ) -> u32 {
        let Ok(outbound) = self.outbound_for(trust) else {
            return refused::R_DENIED;
        };
        let Ok(slot) = IN_FLIGHT.try_acquire() else {
            crate::pipeline::warn("push: too many deliveries are in flight; one was refused");
            return refused::R_RATE_LIMITED;
        };
        let transport = Arc::clone(&self.transport);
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
            body.into(),
            (ttl_s, target.trust),
            Some(owner),
        )
    }

    pub(crate) fn queue_addressed(&self, ttl_s: u64, raw: &[u8]) {
        let Ok((trust, stripped)) = strip_trust(raw) else {
            return;
        };
        let Ok(parsed) = push::read_push(&stripped) else {
            return;
        };
        if parsed.body.len() > BODY_MAX || judge_public_https(parsed.url).is_err() {
            return;
        }
        self.spawn_push(
            parsed.method.to_owned(),
            parsed.url.into(),
            parsed.headers.as_bytes().into(),
            parsed.body.into(),
            (ttl_s, trust),
            None,
        );
    }
}

impl_one! {
    /// `raw` without its `PUSH_TRUST` record (validating its placement), and the operator CA handle that record names (0: none).
    fn strip_trust(raw: &[u8]) -> Result<(u32, SecureVec), ()> { let (mut trust, mut kept) = (0, Reply::with_capacity(raw.len())); let walked = push::trust_steps(raw, || (), &mut |step| match step { TrustStep::Trust(handle) => { trust = handle; Ok(()) } TrustStep::Keep(rec) => kept.put(rec.tag, rec.body).map_err(|_| ()) }); let kept = kept.into_secure(); walked.map(|()| (trust, kept)) }
}

/// Synchronous set-time and pre-delivery guard: `https://` only, 8 KiB at most, no userinfo, public destination.
fn judge_public_https(url: &str) -> Result<(), u32> {
    let rest = url
        .get(..8)
        .filter(|s| url.len() <= HEADER_BYTES_MAX && s.eq_ignore_ascii_case("https://"))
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
        || lower.parse::<IpAddr>().is_ok_and(|ip| !is_public_ip(ip))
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
        let held = |p: &str, s: &str| holds.as_ref().is_some_and(|h| h.holds(p, s));
        let idp = keys.entry(&subject).and_then(|e| e.key.idp.clone());
        keys.subject_stands(&subject)
            && !provider.as_deref().is_some_and(|p| held(p, &subject))
            && !idp.is_some_and(|(p, s)| held(&p, &s))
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

/// Delivers one webhook push with at most 3 attempts (0ms, 250ms, 500ms), each bounded. Only a transport error or a
/// 5xx is tried again.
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
            Some(Ok(ans)) if matches!(ans.status, 200..=499) => return,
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
            trust: 0,
            method: String::new(),
            url: Default::default(),
            headers_raw: SecureVec::new(),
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

    #[test]
    fn fix1_a_trailing_dot_hides_no_address_from_the_judge() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        for (dest, want) in [
            ("http://10.0.0.1./", p::DEST_INTERNAL),
            ("http://127.0.0.1./", p::DEST_INTERNAL),
            ("http://169.254.169.254./", p::DEST_METADATA),
        ] {
            let v = rt.block_on(judge_destination(dest, p::JUDGE_REFUSE_PRIVATE));
            assert_eq!(v, want, "{dest}");
        }
    }

    #[test]
    fn fix1_a_trailing_dot_hides_no_address_from_the_push_guard() {
        for url in ["https://10.0.0.1./hook", "https://127.0.0.1./"] {
            assert_eq!(judge_public_https(url), Err(refused::R_DENIED), "{url}");
        }
        assert_eq!(judge_public_https("https://hooks.example./hook"), Ok(()));
    }

    mod fix1_transport {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::transport::ConnInfo;
        use busbar_plugin_sdk::Transport;

        pub struct IdleTransport;

        impl Open for IdleTransport {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        impl Transport for IdleTransport {
            type Session = IdleTransport;
            fn begin(
                &self,
                _h: &Host,
                _conn: &ConnInfo<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Self::Session, Fail> {
                Ok(IdleTransport)
            }
        }

        busbar_plugin_sdk::plugin!(Transport, IdleTransport, name: "engine-fix1-push-transport");
    }

    #[test]
    fn fix1_registering_again_never_resets_the_delivery_cap() {
        let linked = busbar_host::Linked {
            alias: "engine-fix1-push-transport",
            plugin: &fix1_transport::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("the transport is admitted");
        let transport = Transport::open(&image, "fix1-push-transport").expect("it opens");
        let hub = PushHub::new(Arc::new(transport), Arc::default());
        let node = crate::Node::default();
        let (mut set, mut task) = (Reply::new(), Reply::new());
        for (tag, text) in [
            (busbar_plugin_sdk::records::tag::H_METHOD, "POST"),
            (p::tag::PUSH_URL, "https://hooks.example/a"),
            (p::tag::PUSH_REF, "task"),
        ] {
            set.put_text(tag, text).expect("fits");
        }
        task.put_text(p::tag::PUSH_REF, "task").expect("fits");
        let register = || {
            let caller = (Some("caller"), None, Some(&node));
            let held = hub.set_target("plane", caller, 60, set.as_bytes());
            assert!(held.is_ok(), "{held:?}");
            let targets = crate::lock_of(&hub.targets);
            Arc::clone(&targets[0].slots)
        };
        let in_flight = register().try_acquire_many_owned(8).expect("eight slots");
        let deleted = hub.delete_target("plane", (Some("caller"), None), task.as_bytes());
        assert_eq!(deleted, 0);
        assert!(
            register().try_acquire_owned().is_err(),
            "a ninth delivery beside the eight still in flight"
        );
        drop(in_flight);
        assert!(register().try_acquire_owned().is_ok());
    }
}

#[cfg(test)]
#[path = "push_tests.rs"]
mod push_tests;
