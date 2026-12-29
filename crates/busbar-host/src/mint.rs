// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound credential minting, single-flight caching, per-request signing, and caller grants.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::errors::{quote, Refusal};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::net::ReachOrigin;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::secure::SecureVec;

use crate::image::{Image, PLUGIN_REFUSED};
use crate::kinds::{Auth, Transport};
use crate::needs::{Bound, Opening, CREDENTIAL};
use crate::tls::Outbound;

const REFRESH_AHEAD: Duration = Duration::from_secs(300);
const MIN_INTERVAL: Duration = Duration::from_secs(5);
const MINT_DEADLINE: Duration = Duration::from_secs(30);
const MAX_HOLD: Duration = Duration::from_secs(86_400);
const REPORT_WINDOW: Duration = Duration::from_secs(60);

/// Parameters used to open a provider outbound auth binding.
#[derive(Default)]
pub struct Spec<'a> {
    pub provider: &'a str,
    pub style: &'a str,
    pub credential: Option<SecureVec>,
    /// Operator-bound `$secret` handles (`1..=secrets.len()`); takes precedence over `credential` when non-empty.
    pub secrets: Vec<SecureVec>,
    /// Operator-bound `$trust` anchor handles.
    pub trust: std::collections::HashMap<u32, crate::tls::Trust>,
    pub token_url: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub records: Option<Arc<dyn crate::needs::Records>>,
    /// Opaque protocol-specific settings JSON passed in place of `token_url`/`scope`.
    pub settings: Option<&'a str>,
    /// Override instance name under `auth:` (defaults to `<provider>-outbound`).
    pub name: Option<&'a str>,
    /// Operator-authored `identity-providers` module word and config, opened verbatim.
    pub module: Option<&'a str>,
    pub config: Option<&'a str>,
    pub accept: crate::egress::Accept,
    pub private_reach: Vec<ReachOrigin>,
}

/// When the held lines are due a refresh, when they expire, and the lines.
type Fresh = (Instant, Instant, Vec<(Box<str>, SecureVec)>);

/// Outbound auth binding supporting cached token minting, request signing, and caller grants.
pub struct Minter {
    auth: Arc<Auth>,
    bound: Bound,
    name: Box<str>,
    // Lock-free cache read on the hot path; `held` serializes concurrent refreshes.
    fresh: arc_swap::ArcSwapOption<Fresh>,
    held: tokio::sync::Mutex<Held>,
    report: Mutex<(Option<Instant>, u64)>,
    per_request: bool,
    framed: bool,
    body_hash: bool,
    caller: bool,
    challenge: bool,
    outbound_challenge: bool,
    challenge_statuses: Vec<u16>,
}

impl std::fmt::Debug for Minter {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Minter").field("name", &self.name).finish() } }
}

#[derive(Default)]
struct Held {
    last: Option<(Instant, Option<u32>)>,
    failures: u64,
    scoped: std::collections::BTreeMap<Box<str>, Fresh>,
}

impl_one! {
    fn open_needs(transport: Arc<Transport>, outbound: Arc<Outbound>, spec: Spec<'_>, audit: Option<&Opening>) -> Opening { let mut o = Opening::new(transport, outbound, spec.records).trusting(spec.trust).reaching(spec.private_reach); o = if !spec.secrets.is_empty() { o.holding_all(spec.secrets) } else { o.holding(spec.credential) }; if let Some(a) = audit { o = o.auditing_as(a); } o }
    fn mask_secrets(auth: &Auth, secrets: &[SecureVec]) { for (idx, v) in secrets.iter().enumerate() { if let Some(h) = u32::try_from(idx).ok().and_then(|i| CREDENTIAL.checked_add(i)) { auth.masking(h, v); } } }
}

impl Minter {
    /// Opens an outbound auth binding on the image matching `spec`.
    pub fn open(
        images: &[Image],
        spec: Spec<'_>,
        transport: Arc<Transport>,
        outbound: Arc<Outbound>,
        audit: Option<&Opening>,
    ) -> Result<Self, Refusal> {
        let (provider, style, accept) = (spec.provider, spec.style, spec.accept);
        let name = spec
            .name
            .map_or_else(|| format!("{provider}-outbound"), str::to_owned);
        let refuse = |why: &str| {
            Refusal::new(
                PLUGIN_REFUSED,
                format!("provider '{provider}' {style} binding `auth.{name}` was refused: {why}"),
            )
        };
        let image = owner(images, &name, style, spec.module)
            .map_err(|why| Refusal::new(PLUGIN_REFUSED, why))?;
        let config = spec.config.map_or_else(
            || {
                implicit_config_with_subject(
                    style,
                    spec.credential.is_some() || !spec.secrets.is_empty(),
                    spec.token_url,
                    spec.scope,
                    spec.subject,
                    spec.settings,
                )
            },
            str::to_owned,
        );
        let opening = open_needs(transport, outbound, spec, audit);
        let auth = Auth::open(image, &name, config.as_bytes(), Some(&opening), accept)
            .map_err(|refusal| refuse(&refusal.text))?;
        mask_secrets(&auth, &opening.secrets);
        let bound = opening.bound(&name, auth.frozen().into()).accepting(accept);
        let describe = image.describe().unwrap_or_default();
        let style_flags = Records::new(&describe)
            .flatten()
            .find_map(|rec| {
                (rec.tag == busbar_plugin_sdk::auth::tag::D_STYLE_FLAGS)
                    .then(|| rec.pod_tail::<busbar_plugin_sdk::records::MaskRec>().ok())
                    .flatten()
                    .filter(|(_, word)| *word == style.as_bytes())
                    .map(|(flags, _)| flags.mask)
            })
            .unwrap_or(0);
        let challenge_statuses =
            busbar_plugin_sdk::host_side::codec::auth::decode_challenge_statuses(Records::new(
                &describe,
            ))
            .map_err(|bad| refuse(&format!("invalid D_CHALLENGE_STATUS: {bad:?}")))?;
        let per_request = style_flags & busbar_plugin_sdk::auth::STYLE_PER_REQUEST != 0;
        let framed = style_flags & busbar_plugin_sdk::auth::STYLE_FRAME != 0;
        let caller = style_flags & busbar_plugin_sdk::auth::STYLE_CALLER != 0;
        let challenge = caller && style_flags & busbar_plugin_sdk::auth::STYLE_CHALLENGE != 0;
        let outbound_challenge =
            style_flags & busbar_plugin_sdk::auth::STYLE_OUTBOUND_CHALLENGE != 0;
        let body_hash = image.masks().1 & busbar_plugin_sdk::auth::FB_NEEDS_BODY_HASH != 0;
        Ok(Self {
            auth,
            bound,
            name: format!("auth.{name}").into(),
            fresh: arc_swap::ArcSwapOption::empty(),
            held: tokio::sync::Mutex::new(Held::default()),
            report: Mutex::new((None, 0)),
            per_request,
            framed,
            body_hash,
            caller,
            challenge,
            outbound_challenge,
            challenge_statuses,
        })
    }

    /// Returns cached credential headers or single-flights a mint (rate-limited by `MIN_INTERVAL`).
    pub async fn lines(
        &self,
        target: (&str, &str),
        plane: &str,
        member: &str,
        upstream: &str,
    ) -> Result<Vec<(Box<str>, SecureVec)>, u32> {
        self.lines_scoped(target, None, plane, member, upstream)
            .await
    }

    impl_one! {
        /// Like [`Self::lines`], preserving a per-caller `UP_SCOPE` in both the auth call and cache key.
        pub async fn lines_scoped(&self, target: (&str, &str), scope: Option<&str>, plane: &str, member: &str, upstream: &str) -> Result<Vec<(Box<str>, SecureVec)>, u32> { if self.per_request || self.caller { return Ok(Vec::new()); } let scope = scope.filter(|s| !s.is_empty()); if let Some(sc) = scope { let mut held = self.held.lock().await; let now = Instant::now(); if let Some(f) = held.scoped.get(sc).filter(|f| f.0 > now) { return Ok(f.2.clone()); } let ahead = u32::try_from(REFRESH_AHEAD.as_secs()).unwrap_or(u32::MAX); return match self.auth.outbound_scoped(&self.bound, target, Some(sc), ahead, now + MINT_DEADLINE).await { Ok(answer) => { let stated = Duration::from_secs(u64::from(answer.cache_s)).min(MAX_HOLD); let margin = REFRESH_AHEAD.min(stated / 2); let hold = stated.saturating_sub(margin).max(stated.min(Duration::from_secs(1))); let lines = answer.headers.clone(); if held.scoped.len() >= 64 { held.scoped.retain(|_, v| v.1 > now); if held.scoped.len() >= 64 { if let Some(oldest) = held.scoped.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| k.clone()) { held.scoped.remove(&oldest); } } } held.scoped.insert(Box::from(sc), (now + hold, now + stated, answer.headers)); Ok(lines) } Err(code) => { let ended = Instant::now(); self.refused(code, 1, (plane, member, upstream)); held.scoped.get(sc).filter(|f| f.1 > ended).map(|f| f.2.clone()).ok_or(code) } }; } let fresh = |now: Instant| { self.fresh.load().as_deref().filter(|f| f.0 > now).map(|f| f.2.clone()) }; if let Some(lines) = fresh(Instant::now()) { return Ok(lines); } let mut held = self.held.lock().await; let now = Instant::now(); if let Some(lines) = fresh(now) { return Ok(lines); }; if let Some((at, Some(code))) = held.last { if now < at + MIN_INTERVAL { return Err(code); } } let ahead = u32::try_from(REFRESH_AHEAD.as_secs()).unwrap_or(u32::MAX); match self.auth.outbound(&self.bound, target, ahead, now + MINT_DEADLINE).await { Ok(answer) => { let stated = Duration::from_secs(u64::from(answer.cache_s)).min(MAX_HOLD); let margin = REFRESH_AHEAD.min(stated / 2); let hold = stated.saturating_sub(margin).max(stated.min(Duration::from_secs(1))); let lines = answer.headers.clone(); let entry = (now + hold, now + stated, answer.headers); self.fresh.store(Some(Arc::new(entry))); held.last = Some((now, None)); held.failures = 0; Ok(lines) } Err(code) => { let ended = Instant::now(); held.last = Some((ended, Some(code))); held.failures += 1; self.refused(code, held.failures, (plane, member, upstream)); let kept = self.fresh.load_full().filter(|f| f.1 > ended); let kept = kept.map(|f| (f.1.min(ended + MIN_INTERVAL), f.1, f.2.clone())); let lines = kept.as_ref().map(|f| f.2.clone()); self.fresh.store(kept.map(Arc::new)); lines.ok_or(code) } } }
    }

    impl_one! {
        /// Whether the style signs each request ([`Self::sign_for`]) rather than minting a held credential.
        pub fn per_request(&self) -> bool { self.per_request }
        /// Whether the style frames each message of an open request body (`STYLE_FRAME`).
        #[must_use]
        pub fn framed(&self) -> bool { self.framed }
        /// Whether the style presents each caller's own connection grant (`STYLE_CALLER`).
        #[must_use]
        pub fn caller(&self) -> bool { self.caller }
        /// Whether the caller style connects after the member's challenge (`STYLE_CHALLENGE`): it dials a caller with no
        /// grant uncredentialed, and BEGIN is handed the challenge and the prior grant.
        #[must_use]
        pub fn challenge(&self) -> bool { self.challenge }
        /// Whether this outbound binding intercepts declared upstream challenge statuses (`STYLE_OUTBOUND_CHALLENGE`)
        /// and retries once via `outbound` with `O_CHALLENGE_STATUS` + `O_CHALLENGE*`.
        #[must_use]
        pub fn outbound_challenge(&self) -> bool { self.outbound_challenge }
        /// Declared `D_CHALLENGE_STATUS` upstream HTTP challenge statuses (empty = default `[401]` / `[401, 403]`).
        #[must_use]
        pub fn challenge_statuses(&self) -> &[u16] { &self.challenge_statuses }
        /// Whether this minter handles upstream challenge status `status` for `STYLE_OUTBOUND_CHALLENGE` retry.
        #[must_use]
        pub fn handles_outbound_challenge(&self, status: u16) -> bool { self.outbound_challenge && if self.challenge_statuses.is_empty() { matches!(status, 401 | 402) } else { self.challenge_statuses.contains(&status) } }
        /// Whether this minter handles upstream challenge status `status` for `STYLE_CHALLENGE` caller connect.
        #[must_use]
        pub fn handles_caller_challenge(&self, status: u16) -> bool { self.challenge && if self.challenge_statuses.is_empty() { matches!(status, 401 | 403) } else { self.challenge_statuses.contains(&status) } }
        /// The underlying auth image's declared fact bits (`FB_*`).
        #[must_use]
        pub fn facts(&self) -> u64 { self.auth.facts() }
    }

    /// Presents a caller's stored connection grant (`O_CALLER_GRANT`); `forced` requests refresh regardless of TTL.
    pub async fn present_grant(
        &self,
        target: (&str, &str),
        grant: &[u8],
        forced: bool,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> {
        self.present_grant_scoped(target, grant, None, forced).await
    }

    impl_one! {
        /// Like [`Self::present_grant`], forwarding an optional plane-stated `UP_SCOPE`.
        pub async fn present_grant_scoped(&self, target: (&str, &str), grant: &[u8], scope: Option<&str>, forced: bool) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> { let ahead = if forced { u32::MAX } else { u32::try_from(REFRESH_AHEAD.as_secs()).unwrap_or(u32::MAX) }; self.auth.outbound_grant_scoped(&self.bound, target, grant, scope, ahead, Instant::now() + MINT_DEADLINE).await }
    }

    /// Runs a caller-connection login step (`LOGIN_BEGIN` or `LOGIN_COMPLETE`).
    pub async fn login(
        &self,
        step: u32,
        input: &busbar_plugin_sdk::host_side::codec::auth::LoginIn<'_>,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::LoginRead, u32> {
        self.auth
            .login(
                &self.bound,
                step,
                true,
                input,
                Instant::now() + MINT_DEADLINE,
            )
            .await
    }

    /// Signs one request; returns `(headers, query, chain_seed)` (`SET_HEADER`, `SET_QUERY`, `STYLE_FRAME`).
    pub async fn sign_for(
        &self,
        target: (&str, &str),
        lines: &[(&str, &[u8])],
        body: &[u8],
        scope: Option<&str>,
        framed: bool,
        (plane, member, upstream): (&str, &str, &str),
    ) -> Result<
        (
            Vec<(Box<str>, SecureVec)>,
            Vec<(Box<str>, SecureVec)>,
            Option<SecureVec>,
        ),
        u32,
    > {
        let pairs: Vec<busbar_plugin_sdk::types::Pair<'_>> = lines
            .iter()
            .map(|(name, value)| busbar_plugin_sdk::types::Pair {
                name: busbar_plugin_sdk::types::Str::new(name),
                value: busbar_plugin_sdk::types::Bytes::new(value),
            })
            .collect();
        let hash = (!framed && self.body_hash).then(|| busbar_crypto::sha256(body));
        let signed = self
            .auth
            .outbound_for_scoped(
                &self.bound,
                target,
                (&pairs, hash),
                scope,
                0,
                framed && self.framed,
                Instant::now() + MINT_DEADLINE,
            )
            .await;
        match signed {
            Ok(answer) => Ok((answer.headers, answer.query, answer.chain_seed)),
            Err(code) => {
                self.refused(code, 1, (plane, member, upstream));
                Err(code)
            }
        }
    }

    impl_one! {
        /// Signs one request in response to an upstream HTTP challenge (`STYLE_OUTBOUND_CHALLENGE`).
        pub async fn sign_for_challenge(&self, target: (&str, &str), lines: &[(&str, &[u8])], body: &[u8], scope: Option<&str>, challenge: (u16, &[(&str, &[u8])]), (plane, member, upstream): (&str, &str, &str)) -> Result<(Vec<(Box<str>, SecureVec)>, Vec<(Box<str>, SecureVec)>), u32> { let pairs: Vec<_> = lines.iter().map(|(n, v)| busbar_plugin_sdk::types::Pair { name: busbar_plugin_sdk::types::Str::new(n), value: busbar_plugin_sdk::types::Bytes::new(v) }).collect(); let ch_pairs: Vec<_> = challenge.1.iter().map(|(n, v)| busbar_plugin_sdk::types::Pair { name: busbar_plugin_sdk::types::Str::new(n), value: busbar_plugin_sdk::types::Bytes::new(v) }).collect(); let hash = self.body_hash.then(|| busbar_crypto::sha256(body)); match self.auth.outbound_challenge_for_scoped(&self.bound, target, (&pairs, hash), scope, (challenge.0, &ch_pairs), Instant::now() + MINT_DEADLINE).await { Ok(answer) => Ok((answer.headers, answer.query)), Err(code) => { self.refused(code, 1, (plane, member, upstream)); Err(code) } } }
    }

    /// Wraps one message of a held open-body stream under `chain`.
    pub async fn frame(
        &self,
        chain: &[u8],
        payload: &[u8],
        last: bool,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::FrameOut, u32> {
        self.auth
            .frame(
                &self.bound,
                chain,
                payload,
                last,
                Instant::now() + MINT_DEADLINE,
            )
            .await
    }

    // Rate-limits BUSBAR-8026 logs to once per REPORT_WINDOW per source without printing secrets or plugin text.
    fn refused(&self, code: u32, failures: u64, (plane, member, upstream): (&str, &str, &str)) {
        let mut report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if report.0.is_some_and(|since| now < since + REPORT_WINDOW) {
            report.1 += 1;
            return;
        }
        let others = std::mem::take(&mut report.1);
        report.0 = Some(now);
        crate::console(
            2,
            format_args!(
                " WARN busbar: the member's upstream credential could not be refreshed; the value held is kept until it \
             expires diag=BUSBAR-8026 plane={plane} member={member} upstream={upstream} reference={} style=shared \
             cause=resolve error_kind={code} failures={failures} retry_in_ms={} expires_in_ms=0 others={others}",
                self.name,
                MIN_INTERVAL.as_millis()
            ),
        );
    }
}

/// Resolves the unique auth image owning `module` or outbound `style`.
pub fn owner<'i>(
    images: &'i [Image],
    name: &str,
    style: &str,
    module: Option<&str>,
) -> Result<&'i Image, String> {
    if let Some(module) = module {
        return images
            .iter()
            .find(|image| image.kind == KindCode::Auth && image.answers_to(module))
            .ok_or_else(|| {
                format!(
                    "`auth.{name}`: configured auth module `{module}` is not an admitted Auth image"
                )
            });
    }
    let owners: Vec<&Image> = images
        .iter()
        .filter(|image| declares(image, busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE, style))
        .collect();
    match owners.as_slice() {
        [only] => Ok(*only),
        [] => Err(format!(
            "`auth.{name}`: no admitted auth plugin implements the outbound style `{style}`; write `module:`"
        )),
        several => {
            let names: Vec<&str> = several.iter().map(|image| image.name.as_str()).collect();
            Err(format!(
                "`auth.{name}`: several admitted auth plugins implement the outbound style `{style}`: {}; write \
                 `module:`",
                names.join(", ")
            ))
        }
    }
}

/// Builds the JSON config for an implicit outbound auth binding:
/// its `style`, optional `$secret` handle (`CREDENTIAL`),
/// and either protocol `settings` or `token_url` / `scope`.
pub fn implicit_config(
    style: &str,
    credential: bool,
    token_url: Option<&str>,
    scope: Option<&str>,
    stated: Option<&str>,
) -> String {
    implicit_config_with_subject(style, credential, token_url, scope, None, stated)
}

impl_one! {
    /// Like [`implicit_config`], also forwarding optional `subject` (for `jwt-bearer` `sub` claims).
    pub fn implicit_config_with_subject( style: &str, credential: bool, token_url: Option<&str>, scope: Option<&str>, subject: Option<&str>, stated: Option<&str>, ) -> String { let mut settings = Vec::new(); for (key, value) in [ ("token_url", token_url), ("scope", scope), ("subject", subject), ] { if let Some(value) = value { settings.push(format!("{}:{}", quote(key), quote(value))); } } let credential = if credential { format!(",\"credential\":{{\"$secret\":{CREDENTIAL}}}") } else { String::new() }; let settings = stated.map_or_else(|| format!("{{{}}}", settings.join(",")), str::to_owned); let style = quote(style); format!("{{\"style\":{style}{credential},\"settings\":{settings}}}") }
}

/// Substitutes the `$secret` handle in `config` with JSON-escaped `value` inside a zeroizing `SecureVec`.
pub fn resolved_config(config: &str, value: &[u8]) -> Option<busbar_plugin_sdk::secure::SecureVec> {
    let handle = format!("{{\"$secret\":{CREDENTIAL}}}");
    let at = config.find(&handle)?;
    std::str::from_utf8(value).ok()?;
    let mut out = busbar_plugin_sdk::secure::SecureVec::new();
    out.extend_from_slice(&config.as_bytes()[..at]);
    out.extend_from_slice(b"\"");
    for &b in value {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b if b < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(b >> 4)],
                    HEX[usize::from(b & 0xf)],
                ]);
            }
            b => out.extend_from_slice(&[b]),
        }
    }
    out.extend_from_slice(b"\"");
    out.extend_from_slice(&config.as_bytes()[at + handle.len()..]);
    Some(out)
}

/// Returns true if `image` is an auth image declaring text describe item `tag == word`.
pub fn declares(image: &Image, tag: u16, word: &str) -> bool {
    image.kind == KindCode::Auth
        && image.describe().is_ok_and(|items| {
            Records::new(&items)
                .flatten()
                .any(|rec| rec.tag == tag && rec.text().is_ok_and(|text| text == word))
        })
}

#[cfg(test)]
mod fix1_tests {
    use super::*;
    use busbar_plugin_sdk::auth as a;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Reply, Writer as _};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SLOW: &str = "fix1-slow";
    const ONCE: &str = "fix1-once";
    static SLOW_CALLS: AtomicUsize = AtomicUsize::new(0);
    static ONCE_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// `SLOW` refuses after more than `MIN_INTERVAL`; `ONCE` mints one 2 s credential, then refuses.
    struct Mints {
        slow: bool,
    }

    impl Open for Mints {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let word = SLOW.as_bytes();
            let slow = config.with(|bytes| bytes.windows(word.len()).any(|at| at == word));
            Ok(Self { slow })
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(a::M_OUTBOUND);
            d.schema(r#"{"type":"object"}"#);
            d.item_text(a::tag::D_OUTBOUND_STYLE, SLOW);
            d.item_text(a::tag::D_OUTBOUND_STYLE, ONCE);
        }
    }

    impl busbar_plugin_sdk::Auth for Mints {
        async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
            if self.slow {
                SLOW_CALLS.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(MIN_INTERVAL + Duration::from_millis(200));
                return Err(Fail::refused(a::BAD_CREDENTIAL));
            }
            if ONCE_CALLS.fetch_add(1, Ordering::SeqCst) > 0 {
                return Err(Fail::refused(a::BAD_CREDENTIAL));
            }
            let mut reply = Reply::new();
            reply.put_pair(a::tag::SET_HEADER, "authorization", b"Bearer first")?;
            reply.put_fact(a::F_CACHE_S, 2)?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Auth, Mints, name: "fix1-mints");

    fn minter(style: &str) -> Minter {
        let linked = crate::Linked {
            alias: "fix1-mints",
            plugin: &PLUGIN,
        };
        let images = [crate::admit(linked, 0).expect("admit the stub")];
        let spec = Spec {
            provider: style,
            style,
            ..Spec::default()
        };
        let transport = Arc::new(crate::instance::test_stub::opened(style));
        Minter::open(&images, spec, transport, Arc::default(), None).expect("open the minter")
    }

    async fn held(minter: &Minter) -> Result<usize, u32> {
        let target = ("POST", "https://api.example/");
        let lines = minter.lines(target, "plane", "member", "upstream").await;
        lines.map(|lines| lines.len())
    }

    #[tokio::test]
    async fn fix1_requests_waiting_on_a_slow_failed_mint_do_not_mint_again() {
        let minter = minter(SLOW);
        let refused = Err(a::BAD_CREDENTIAL);
        let all = tokio::join!(held(&minter), held(&minter), held(&minter));
        assert_eq!(all, (refused, refused, refused));
        assert_eq!(SLOW_CALLS.load(Ordering::SeqCst), 1, "one mint for all");
    }

    #[tokio::test]
    async fn fix1_a_failed_refresh_keeps_the_credential_until_it_expires() {
        let minter = minter(ONCE);
        assert_eq!(held(&minter).await, Ok(1));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(held(&minter).await, Ok(1), "the held credential is valid");
        assert_eq!(held(&minter).await, Ok(1), "and stays held");
        assert_eq!(ONCE_CALLS.load(Ordering::SeqCst), 2, "one failed refresh");
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(held(&minter).await, Err(a::BAD_CREDENTIAL), "it expired");
    }
}
