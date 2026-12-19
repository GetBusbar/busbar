// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream credentials minted at a token endpoint (rc1's `auth_bindings` and `custody::CredCache`): a provider
//! entry whose `auth:` style mints a bearer token is served through the implicit
//! instance `auth.<provider>-outbound` of the auth image declaring that style (D_OUTBOUND_STYLE), opened with
//! `{"style", "credential": {"$secret": 1}, "settings"}`: the credential reaches the plugin only through the SECRET
//! NEED ([`crate::needs::Bound`]), never in its config, and is masked in what it says. Core alone holds the minted
//! lines (until the issuer's stated lifetime, less the refresh-ahead margin, at most a day), single-flights the mint,
//! keeps a failure window, and says a failed mint as rc1's BUSBAR-8026 once per source per minute.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_errors::{quote, Refusal};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::secure::SecureVec;

use crate::image::{Image, PLUGIN_REFUSED};
use crate::kinds::{Auth, Transport};
use crate::needs::{Bound, Opening, CREDENTIAL};
use crate::tls::Outbound;

/// Core's refresh-ahead margin (rc1 `auth.outbound.refresh_ahead_s` default), sent as F_MIN_VALID_S.
const REFRESH_AHEAD: Duration = Duration::from_secs(300);
/// The least time between two mint starts (rc1 `min_mint_interval_s`): a failed mint is not retried sooner.
const MIN_INTERVAL: Duration = Duration::from_secs(5);
/// A mint's own deadline (rc1 `mint_deadline_s`).
const MINT_DEADLINE: Duration = Duration::from_secs(30);
/// The longest a minted value is held, whatever its issuer stated (rc1 `max_hold_s`).
const MAX_HOLD: Duration = Duration::from_secs(86_400);
/// One BUSBAR-8026 line per source per this window; the rest are counted into the next.
const REPORT_WINDOW: Duration = Duration::from_secs(60);

/// What one provider entry's binding is opened with.
#[derive(Default)]
pub struct Spec<'a> {
    pub provider: &'a str,
    pub style: &'a str,
    /// The entry's credential (`api_key`), when it states one.
    pub credential: Option<SecureVec>,
    pub token_url: Option<&'a str>,
    pub scope: Option<&'a str>,
    /// Core's plugin records its RECORD NEEDs reach (`None`: DENIED).
    pub records: Option<Arc<dyn crate::needs::Records>>,
    /// The plane's settings for a protocol's own binding (one JSON object), handed on opaque in place of
    /// `token_url` and `scope`.
    pub settings: Option<&'a str>,
    /// The binding's instance name under `auth:` (rc1's `<p>-<d>-outbound` for a protocol's own binding); `None`:
    /// `<p>-outbound`, a catalog style's.
    pub name: Option<&'a str>,
    /// An operator-authored instance's module word (rc1's `ProviderAuth::Instance`: `auth:` names an
    /// `identity-providers` entry) and its own settings, opened as written in place of core's config.
    pub module: Option<&'a str>,
    pub config: Option<&'a str>,
    /// The provider's own transport acceptance (`providers.<p>.insecure_transport`): its binding's declared endpoints
    /// are judged by it (rc1).
    pub accept: crate::egress::Accept,
    pub private_reach: Vec<String>,
}

type Fresh = (Instant, Vec<(Box<str>, SecureVec)>);

/// One minting binding.
pub struct Minter {
    auth: Arc<Auth>,
    bound: Bound,
    /// `auth.<provider>-outbound`.
    name: Box<str>,
    /// The minted lines and until when they hold, read without the mint's lock (a fresh credential never waits).
    fresh: arc_swap::ArcSwapOption<Fresh>,
    /// One mint at a time.
    held: tokio::sync::Mutex<Held>,
    report: Mutex<(Option<Instant>, u64)>,
    /// The style binds its credential to one request (STYLE_PER_REQUEST: a request-signing scheme): nothing is
    /// held, each request is signed ([`Minter::sign_for`]); and whether it signs over the body's SHA-256
    /// (FB_NEEDS_BODY_HASH).
    per_request: bool,
    framed: bool,
    body_hash: bool,
    /// The style presents a per-caller connection grant (`STYLE_CALLER`).
    caller: bool,
    /// A caller style that connects after the member's challenge (`STYLE_CHALLENGE`, IF §12.12 C1-C6).
    challenge: bool,
}

impl std::fmt::Debug for Minter {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Minter").field("name", &self.name).finish() } }
}

#[derive(Default)]
struct Held {
    /// The last mint's start, and its refusal code while it failed.
    last: Option<(Instant, Option<u32>)>,
    failures: u64,
}

impl Minter {
    /// Opens `spec`'s binding on the linked auth image declaring its style; a refusal names `auth.<p>-outbound`. A
    /// refused private-reach check of it is audited through `audit`'s sink (boot's [`Opening`]).
    pub fn open(
        images: &[Image],
        spec: Spec<'_>,
        transport: Arc<Transport>,
        outbound: Arc<Outbound>,
        audit: Option<&Opening>,
    ) -> Result<Self, Refusal> {
        let name = spec
            .name
            .map_or_else(|| format!("{}-outbound", spec.provider), str::to_owned);
        let refuse = |why: &str| {
            Refusal::new(
                PLUGIN_REFUSED,
                format!(
                    "provider '{}' {} binding `auth.{name}` was refused: {why}",
                    spec.provider, spec.style
                ),
            )
        };
        let image = owner(images, &name, spec.style, spec.module)
            .map_err(|why| Refusal::new(PLUGIN_REFUSED, why))?;
        // An operator-authored instance opens with its own settings, as written; core's implicit one with core's.
        let config = spec.config.map_or_else(
            || {
                implicit_config(
                    spec.style,
                    spec.credential.is_some(),
                    spec.token_url,
                    spec.scope,
                    spec.settings,
                )
            },
            str::to_owned,
        );
        // Its open and its mints answer their NEEDs alike: the credential, core's records, and the FETCHes rc1 admits
        // for the endpoints its CHECK froze.
        let mut opening = Opening::new(transport, outbound, spec.records)
            .holding(spec.credential)
            .reaching(spec.private_reach);
        if let Some(audit) = audit {
            opening = opening.auditing_as(audit);
        }
        let auth = Auth::open(image, &name, config.as_bytes(), Some(&opening), spec.accept)
            .map_err(|refusal| refuse(&refusal.text))?;
        if let Some(value) = opening.secrets.first() {
            auth.masking(CREDENTIAL, value);
        }
        let bound = opening
            .bound(&name, auth.frozen().into())
            .accepting(spec.accept);
        let style_flags = image.describe().map_or(0, |items| {
            Records::new(&items)
                .flatten()
                .find_map(|rec| {
                    (rec.tag == busbar_plugin_sdk::auth::tag::D_STYLE_FLAGS)
                        .then(|| rec.pod_tail::<busbar_plugin_sdk::records::MaskRec>().ok())
                        .flatten()
                        .filter(|(_, word)| *word == spec.style.as_bytes())
                        .map(|(flags, _)| flags.mask)
                })
                .unwrap_or(0)
        });
        let per_request = style_flags & busbar_plugin_sdk::auth::STYLE_PER_REQUEST != 0;
        let framed = style_flags & busbar_plugin_sdk::auth::STYLE_FRAME != 0;
        let caller = style_flags & busbar_plugin_sdk::auth::STYLE_CALLER != 0;
        let challenge = caller && style_flags & busbar_plugin_sdk::auth::STYLE_CHALLENGE != 0;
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
        })
    }

    /// The credential lines of one attempt of `upstream` (member `member` of plane `plane`, `target` its method and
    /// URL): the held ones while they hold, else one mint (at most one at a time, never sooner than
    /// [`MIN_INTERVAL`] after the last); `Err` with the refusal's code when there are none.
    pub async fn lines(
        &self,
        target: (&str, &str),
        plane: &str,
        member: &str,
        upstream: &str,
    ) -> Result<Vec<(Box<str>, SecureVec)>, u32> {
        // A request-signing or caller-connection style holds no shared cached credential.
        if self.per_request || self.caller {
            return Ok(Vec::new());
        }
        let fresh = |now: Instant| {
            self.fresh
                .load()
                .as_deref()
                .filter(|f| f.0 > now)
                .map(|f| f.1.clone())
        };
        if let Some(lines) = fresh(Instant::now()) {
            return Ok(lines);
        }
        let mut held = self.held.lock().await;
        let now = Instant::now();
        // Another request may have minted while this one waited.
        if let Some(lines) = fresh(now) {
            return Ok(lines);
        }
        if let Some((at, Some(code))) = held.last {
            if now < at + MIN_INTERVAL {
                return Err(code);
            }
        }
        let ahead = u32::try_from(REFRESH_AHEAD.as_secs()).unwrap_or(u32::MAX);
        let minted = self
            .auth
            .outbound(&self.bound, target, ahead, now + MINT_DEADLINE)
            .await;
        match minted {
            Ok(answer) => {
                let stated = Duration::from_secs(u64::from(answer.cache_s)).min(MAX_HOLD);
                let margin = REFRESH_AHEAD.min(stated / 2);
                let hold = stated
                    .saturating_sub(margin)
                    .max(stated.min(Duration::from_secs(1)));
                let lines = answer.headers.clone();
                self.fresh
                    .store(Some(Arc::new((now + hold, answer.headers))));
                held.last = Some((now, None));
                held.failures = 0;
                Ok(lines)
            }
            Err(code) => {
                self.fresh.store(None);
                held.last = Some((now, Some(code)));
                held.failures += 1;
                self.refused(code, held.failures, (plane, member, upstream));
                Err(code)
            }
        }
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
        /// The underlying auth image's declared fact bits (`FB_*`).
        #[must_use]
        pub fn facts(&self) -> u64 { self.auth.facts() }
    }

    /// Presents a caller's stored connection grant (`O_CALLER_GRANT`) for one upstream request; `forced` asks a
    /// refresh whatever the grant's lifetime (`min_valid_s = u32::MAX`, IF §12.12 C2).
    pub async fn present_grant(
        &self,
        target: (&str, &str),
        grant: &[u8],
        forced: bool,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> {
        let ahead = u32::try_from(REFRESH_AHEAD.as_secs()).unwrap_or(u32::MAX);
        let ahead = if forced { u32::MAX } else { ahead };
        self.auth
            .outbound_grant(
                &self.bound,
                target,
                grant,
                ahead,
                Instant::now() + MINT_DEADLINE,
            )
            .await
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

    /// Signs one request; for `STYLE_FRAME` returns `(headers, chain_seed)`.
    pub async fn sign_for(
        &self,
        target: (&str, &str),
        lines: &[(&str, &[u8])],
        body: &[u8],
        framed: bool,
        (plane, member, upstream): (&str, &str, &str),
    ) -> Result<(Vec<(Box<str>, SecureVec)>, Option<SecureVec>), u32> {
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
            .outbound_for(
                &self.bound,
                target,
                (&pairs, hash),
                0,
                framed && self.framed,
                Instant::now() + MINT_DEADLINE,
            )
            .await;
        match signed {
            Ok(answer) => Ok((answer.headers, answer.chain_seed)),
            Err(code) => {
                self.refused(code, 1, (plane, member, upstream));
                Err(code)
            }
        }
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

    /// rc1's BUSBAR-8026 for a failed mint: said once per [`REPORT_WINDOW`] for this source, the rest counted into
    /// the next line. Names no credential and no plugin text.
    fn refused(&self, code: u32, failures: u64, (plane, member, upstream): (&str, &str, &str)) {
        let mut report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if report.0.is_some_and(|since| now < since + REPORT_WINDOW) {
            report.1 += 1;
            return;
        }
        let others = std::mem::take(&mut report.1);
        report.0 = Some(now);
        eprintln!(
            " WARN busbar: the member's upstream credential could not be refreshed; the value held is kept until it \
             expires diag=BUSBAR-8026 plane={plane} member={member} upstream={upstream} reference={} style=shared \
             cause=resolve error_kind={code} failures={failures} retry_in_ms={} expires_in_ms=0 others={others}",
            self.name,
            MIN_INTERVAL.as_millis()
        );
    }
}

/// The ONE linked auth image a binding opens on (rc1's `outbound_owner`, or an authored instance's module): for
/// `module`, the image answering that module word; else the image declaring outbound style `style`. None or several
/// refuse in rc1's words, naming `auth.<name>`. Pure: `--validate` judges it as boot does.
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
            .ok_or_else(|| format!("`auth.{name}`: configured auth module `{module}` is not an admitted Auth image"));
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

/// The config core's implicit binding opens with (rc1's `ImplicitInstance::config_json`): its style, its credential
/// (when it carries one, the `$secret` handle every open and check binds; [`resolved_config`] puts the value), and its settings (the plane's stated ones, else the entry's
/// `token_url` and `scope`).
pub fn implicit_config(
    style: &str,
    credential: bool,
    token_url: Option<&str>,
    scope: Option<&str>,
    stated: Option<&str>,
) -> String {
    let mut settings = Vec::new();
    for (key, value) in [("token_url", token_url), ("scope", scope)] {
        if let Some(value) = value {
            settings.push(format!("{}:{}", quote(key), quote(value)));
        }
    }
    let credential = if credential {
        format!(",\"credential\":{{\"$secret\":{CREDENTIAL}}}")
    } else {
        String::new()
    };
    let settings = stated.map_or_else(|| format!("{{{}}}", settings.join(",")), str::to_owned);
    let style = quote(style);
    format!("{{\"style\":{style}{credential},\"settings\":{settings}}}")
}

/// `config` (an implicit binding's, its credential the `$secret` handle) with the handle replaced by the resolved
/// `value` as a JSON string, escaped as rc1's `secure::push_json_string` escapes it (rc1's `Secrets::Resolved`, for
/// the credential judgement), written straight into a buffer
/// wiped on drop, never a plain `String`. `None` when `config` holds no handle or `value` is not UTF-8.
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

/// Whether `image` is an auth image whose describe states the text item `tag` (D_OUTBOUND_STYLE, D_JUDGE_CREDENTIAL)
/// as `word`.
pub fn declares(image: &Image, tag: u16, word: &str) -> bool {
    image.kind == KindCode::Auth
        && image.describe().is_ok_and(|items| {
            Records::new(&items)
                .flatten()
                .any(|rec| rec.tag == tag && rec.text().is_ok_and(|text| text == word))
        })
}
