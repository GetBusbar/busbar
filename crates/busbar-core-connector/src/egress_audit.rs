// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! EVERY OUTBOUND REFUSAL AND TLS FAILURE, EXPLAINED AND AUDITED.
//!
//! A refused dial (the destination guard, the plaintext rule, the trust store) is one coded
//! BUSBAR-5051 line and one `egress.dial_refused` audit record. A REFUSED UPSTREAM HANDSHAKE (the far
//! end's certificate or key did not verify) is one BUSBAR-5047 line and exactly ONE durable
//! `egress.tls_verification_failed` audit record, the only durable record of it (the kernel's
//! `upstream_untrusted` is a log line and a metric, never a second record). Its resource is
//! `dest:<host:port>:trigger=<pin_mismatch|name_mismatch|unknown_issuer|other>:matched=<entries|->:anchors=<
//! fingerprints|roots>:suppressed=<n>`: the dialled host, the trigger word taken from the refusal's
//! rustls variant (never from free text), the `advanced.tls.destinations` entries that matched and
//! the fingerprints of the operator anchors in force in the trust that judged the dial ([`Judge`]:
//! the store the dial's TLS configuration was selected from, loaded once and carried to the record;
//! `anchors=instance` for an instance's own TLS configuration; a need's own anchor when it states
//! one). It is
//! written from one place only: the handshake's classification
//! ([`crate::cold::tls::handshake_failed`], verification refusals only, [`is_verification`]), the
//! native dial's post-handshake pin check, and the need path's handshake. A read or I/O error, an
//! alert the peer sends, a protocol fault and the end-of-stream read never write one.
//!
//! Lines and records are rate-limited together per (host, reason), a refused handshake's reason
//! being its trigger, so a retry storm writes one a minute and one trigger never silences another;
//! and every 5047 and 5051 row together is held to ONE budget per minute (`cold::egress::BUDGET`),
//! because a host is chosen by whoever dials (a plugin's open-web need names its own) and distinct
//! hosts must not each buy a durable row. The limiter never makes the audit silently lossy: every
//! repeat it holds is counted, and the next record (and line) written for that key states
//! `suppressed=<n>`, the repeats held since the previous one; what no key's own record states (the
//! count of a key whose minute is over and is not refused again, a key forgotten to stay within the
//! 4096 it remembers, the rows the budget refused) is written in one summary record per action,
//! `dest:*:...:suppressed=<n>:over_budget=<n>`, as it goes, on the root's timer pass
//! ([`flush_held`]) and at the orderly shutdown. A flood of new hosts never resets a host still in
//! force: past the bound only keys whose minute is over are forgotten.
//! The line's reason is the handshake's words bounded by the one bounding the kernel's `upstream_untrusted`
//! line and `/stats` reason also use (`busbar_kernel::diagnostics::bounded_words`): at most 256
//! characters, control characters, newlines, the U+2028/U+2029 separators and bidi or invisible format characters escaped. No record or line carries a certificate
//! body, the peer's key, a credential or any part of the caller's request. The lines, records and
//! limiter are cold (`crate::cold::egress`): they run only when a dial is refused or fails.

use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwapOption;

use crate::tls::store::TrustStore;

static STORE: OnceLock<ArcSwapOption<TrustStore>> = OnceLock::new();

/// The process's trust store for the failure records of a dial that does not state its own
/// ([`Judge::Process`]).
pub(crate) fn store() -> &'static ArcSwapOption<TrustStore> {
    STORE.get_or_init(ArcSwapOption::empty)
}

/// Install the process's trust store for the failure records (the connector selects with its own).
pub fn install_store(s: Arc<TrustStore>) {
    store().store(Some(s));
}

/// WHICH TRUST JUDGED A DIAL, so its failure record names the destination entries and anchors that
/// were actually in force for it (never another connector's, never a second load of a store that may
/// have been replaced since): the one the dial was configured from, carried from there to the record.
#[derive(Clone, Default)]
pub(crate) enum Judge {
    /// The dial's maker stated none: the process's store ([`install_store`]).
    #[default]
    Process,
    /// The dialling connector's own store, as the dial's TLS configuration was selected from it;
    /// `None` = it has none (its own client config judged the dial: no entry matched, the bundled roots).
    Own(Option<Arc<TrustStore>>),
    /// The dialling instance's own TLS configuration (a need that states its own): no store entry judged
    /// the dial, so the record names no entry and the anchors `instance`.
    Instance,
    /// A need's dial: its network's store, and the need's own anchor (its SHA-256) when it states one,
    /// the only root that dial trusts (rule 37).
    Need(Arc<TrustStore>, Option<[u8; 32]>),
}

impl Judge {
    /// The `(matched entries, anchor fingerprints)` of `host` under this trust, as the record names them
    /// (empty = `-` and `roots`). Cold: read only for a record that is written.
    #[cold]
    pub(crate) fn render(&self, host: &str) -> (Vec<String>, Vec<String>) {
        let of = |s: &TrustStore| (s.matched(host), s.fingerprints_for(host));
        match self {
            Self::Process => store().load_full().map(|s| of(&s)).unwrap_or_default(),
            Self::Own(own) => own.as_deref().map(of).unwrap_or_default(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "cold: rendered only for a refusal record that is written; the owned names are the record's answer"
                )
            )]
            Self::Instance => (Vec::new(), vec!["instance".to_owned()]),
            Self::Need(s, None) => of(s),
            Self::Need(s, Some(anchor)) => {
                let mut fingerprint = String::with_capacity(7 + 64);
                fingerprint.push_str("sha256:");
                for b in anchor {
                    let _ = std::fmt::Write::write_fmt(&mut fingerprint, format_args!("{b:02x}"));
                }
                (s.matched(host), vec![fingerprint])
            }
        }
    }
}

/// The host of a dial target, without userinfo, port or brackets: what a record may name (at most
/// 256 characters of it).
pub(crate) fn shown(target: &str) -> &str {
    let t = target.split_once("://").map_or(target, |(_, r)| r);
    let t = t.rsplit_once('@').map_or(t, |(_, h)| h);
    let t = t.split(['/', '?', '#']).next().unwrap_or(t);
    t.char_indices().nth(256).map_or(t, |(at, _)| &t[..at])
}

/// The verdict name a `dest.judge` verdict number reads as.
#[must_use]
pub fn verdict_name(v: u64) -> &'static str {
    use busbar_contract::services::codes::{
        DEST_INTERNAL, DEST_METADATA, DEST_NO_ADDRESSES, DEST_NO_HOST, DEST_OBFUSCATED,
        DEST_PLAINTEXT, DEST_SCHEME, DEST_UNRESOLVABLE,
    };
    match v {
        DEST_SCHEME => "scheme",
        DEST_NO_HOST => "no-host",
        DEST_METADATA => "metadata",
        DEST_OBFUSCATED => "obfuscated",
        DEST_INTERNAL => "internal",
        DEST_PLAINTEXT => "plaintext",
        DEST_UNRESOLVABLE => "unresolvable",
        DEST_NO_ADDRESSES => "no-addresses",
        _ => "refused",
    }
}

/// A REFUSED DIAL: one BUSBAR-5051 line and one audit record, rate-limited per host and reason.
/// `class` is the need's egress class when known; `owner` names the instance and need. `now` is
/// the op's clock memo: the limiter reads the clock through it, once per op at most.
pub fn dial_refused(
    target: &str,
    class: Option<u32>,
    why: &str,
    owner: Option<(u64, u32)>,
    now: &mut Option<std::time::Instant>,
) {
    crate::cold::egress::dial_refused(shown(target), class, why, owner, now);
}

/// Whether `e` is a certificate-verification refusal (the BUSBAR-5047 class): a certificate that did
/// not verify, none presented, or OUR OWN pinned-key verifier's refusal (its two words,
/// [`crate::tls::client::PIN_REFUSED`] and [`crate::tls::client::PIN_UNREADABLE`]). Never an I/O
/// error, an alert the peer sent, a protocol fault, or any other `General` error.
#[must_use]
pub(crate) fn is_verification(e: &rustls::Error) -> bool {
    match e {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => true,
        rustls::Error::General(text) => {
            text == crate::tls::client::PIN_REFUSED || text == crate::tls::client::PIN_UNREADABLE
        }
        _ => false,
    }
}

/// A REFUSED UPSTREAM HANDSHAKE of `target`, judged by the trust `judge` names: one BUSBAR-5047 line
/// and the one durable `egress.tls_verification_failed` record, stating `trigger` (`pin_mismatch`,
/// `name_mismatch`, `unknown_issuer` or `other`, from the refusal's rustls variant) and the handshake's words `why`
/// (bounded on the line, never in the record). `now` is the op's clock memo, as for
/// [`dial_refused`].
pub(crate) fn tls_refused(
    target: &str,
    trigger: &'static str,
    why: &str,
    judge: &Judge,
    now: &mut Option<std::time::Instant>,
) {
    crate::cold::egress::tls_failed(shown(target), trigger, why, judge, now);
}

/// A TLS VERIFICATION FAILURE on a dial of `target` that states no trigger and no store of its own:
/// [`tls_refused`] with trigger `other`, judged by the process's store.
pub fn tls_failed(target: &str, why: &str, now: &mut Option<std::time::Instant>) {
    tls_refused(target, "other", why, &Judge::Process, now);
}

/// THE LIMITER'S PASS off any refusal: the root's timer tick (`shutdown` false) and the orderly
/// shutdown before its last audit drain (`shutdown` true). The held counts it surfaces are written as
/// one `dest:*` summary record per action.
pub fn flush_held(shutdown: bool) {
    crate::cold::egress::flush_held(&mut None, shutdown);
}

/// THE BUSBAR-5047 LINES THIS TEST PROCESS WROTE, captured by a process-wide subscriber that
/// listens to the egress cold module only (a dial runs on the connector's own threads, so a
/// thread-local subscriber would miss it). Tests read the lines of their own host.
#[cfg(test)]
pub(crate) mod capture {
    use std::sync::{Mutex, Once};

    use tracing::{field, span, Event, Metadata, Subscriber};

    /// One BUSBAR-5047 line, as its fields read.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct Line {
        pub(crate) host: String,
        pub(crate) matched: String,
        pub(crate) anchors: String,
        pub(crate) reason: String,
        pub(crate) message: String,
        pub(crate) trigger: String,
        pub(crate) suppressed: String,
    }

    static LINES: Mutex<Vec<Line>> = Mutex::new(Vec::new());

    struct Lines;

    impl Subscriber for Lines {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.is_event()
                && metadata
                    .target()
                    .starts_with("busbar_core_connector::cold::egress")
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            struct Read(Line, bool);
            impl field::Visit for Read {
                fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                    let text = format!("{value:?}");
                    match field.name() {
                        "diag" => self.1 = text == "BUSBAR-5047",
                        "host" => self.0.host = text,
                        "matched" => self.0.matched = text,
                        "anchors" => self.0.anchors = text,
                        "reason" => self.0.reason = text,
                        "message" => self.0.message = text,
                        "trigger" => self.0.trigger = text,
                        "suppressed" => self.0.suppressed = text,
                        _ => {}
                    }
                }
            }
            let mut read = Read(Line::default(), false);
            event.record(&mut read);
            if read.1 {
                LINES
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(read.0);
            }
        }
    }

    /// Install the capture (once per process).
    pub(crate) fn install() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing::subscriber::set_global_default(Lines)
                .expect("no other global subscriber in the connector's tests");
        });
    }

    /// The BUSBAR-5047 lines written so far naming `host` (as a record shows it).
    pub(crate) fn of(host: &str) -> Vec<Line> {
        LINES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|line| line.host == host)
            .cloned()
            .collect()
    }

    /// The process's admin audit ring, registered over an in-memory store (once), so the rows a
    /// test's dial writes reach it: what an operator's `/audit` read returns.
    pub(crate) async fn ring() {
        busbar_kernel::audit::auditlog::ensure_global_audit_stream_registered().await;
    }

    /// The durable `egress.tls_verification_failed` rows the admin audit ring holds for `host` (as a
    /// record names it), newest first, once every row written so far is drained into it.
    pub(crate) async fn rows(host: &str) -> Vec<busbar_kernel::audit_ring::AuditEntry> {
        rows_of("egress.tls_verification_failed", host).await
    }

    /// The durable `action` rows the admin audit ring holds for `host`, newest first, once every row
    /// written so far is drained into it.
    pub(crate) async fn rows_of(
        action: &str,
        host: &str,
    ) -> Vec<busbar_kernel::audit_ring::AuditEntry> {
        busbar_kernel::audit::auditlog::flush_pending()
            .await
            .expect("the audit rows drain");
        let prefix = format!("dest:{host}:");
        busbar_kernel::audit::auditlog::AUDIT_LOG
            .list_filtered(0, usize::MAX, Some(action), None)
            .into_iter()
            .filter(|row| row.resource.starts_with(&prefix))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold::egress::due;

    #[test]
    fn a_refusal_names_the_host_never_its_userinfo_and_is_rate_limited() {
        assert_eq!(
            shown("https://user:pw\x40db.internal:5432/x"),
            "db.internal:5432"
        );
        assert!(due("rate.test", "internal", &mut None));
        assert!(
            !due("rate.test", "internal", &mut None),
            "a second line within a minute is held"
        );
        assert!(
            due("rate.test", "plaintext", &mut None),
            "another reason is its own line"
        );
    }

    /// The limiter judges by the op's one reading: refusals of one op share its memo and read the
    /// clock once between them; an op that already read the clock reads it not again.
    #[test]
    fn refusals_of_one_op_read_the_clock_once() {
        use crate::clock::reads;
        let _ = reads::take();
        let mut now = None;
        dial_refused("once.test", None, "internal", None, &mut now);
        dial_refused("once.test", None, "plaintext", None, &mut now);
        tls_failed("once.test", "pin", &mut now);
        assert_eq!(reads::take(), 1, "one reading for the op's three refusals");
        let mut read = Some(crate::clock::now());
        dial_refused("twice.test", None, "internal", None, &mut read);
        assert_eq!(reads::take(), 0, "the op's earlier reading is used");
    }

    /// The per-host minute limiter never makes the audit silently lossy (C5-TLS-5047 REVIEW, binding
    /// test 4): two refusals of one host within the minute write ONE row; the third, past the minute,
    /// writes a row that states the one held between them (`suppressed=1`), as its line does.
    #[tokio::test]
    async fn a_held_repeat_is_counted_on_the_next_row() {
        capture::install();
        capture::ring().await;
        let host = "suppressed-5047.test:443";
        let t0 = crate::clock::now();
        tls_failed(host, "refused", &mut Some(t0));
        tls_failed(
            host,
            "refused",
            &mut Some(t0 + std::time::Duration::from_secs(1)),
        );
        assert_eq!(
            capture::rows(host).await.len(),
            1,
            "a repeat within the minute writes no second row"
        );
        tls_failed(
            host,
            "refused",
            &mut Some(t0 + std::time::Duration::from_secs(61)),
        );
        let rows = capture::rows(host).await;
        assert_eq!(rows.len(), 2, "past the minute a row is written: {rows:?}");
        assert!(
            rows[1].resource.ends_with(":suppressed=0"),
            "the first row held nothing before it: {}",
            rows[1].resource
        );
        assert!(
            rows[0].resource.ends_with(":suppressed=1"),
            "the next row states the repeat it held: {}",
            rows[0].resource
        );
        let lines = capture::of(host);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[1].suppressed, "1", "and so does its line: {lines:?}");
    }

    /// BUSBAR-5051 counts its held repeats exactly as 5047 does (the one limiter): two refusals of one
    /// (host, reason) within the minute write ONE `egress.dial_refused` row; the third, past the minute,
    /// writes a row stating the one held between them (`suppressed=1`).
    #[tokio::test]
    async fn a_held_dial_refusal_is_counted_on_the_next_row() {
        capture::ring().await;
        let host = "suppressed-5051.test:443";
        let t0 = crate::clock::now();
        dial_refused(host, None, "internal", None, &mut Some(t0));
        dial_refused(
            host,
            None,
            "internal",
            None,
            &mut Some(t0 + std::time::Duration::from_secs(1)),
        );
        assert_eq!(
            capture::rows_of("egress.dial_refused", host).await.len(),
            1,
            "a repeat within the minute writes no second row"
        );
        dial_refused(
            host,
            None,
            "internal",
            None,
            &mut Some(t0 + std::time::Duration::from_secs(61)),
        );
        let rows = capture::rows_of("egress.dial_refused", host).await;
        assert_eq!(rows.len(), 2, "past the minute a row is written: {rows:?}");
        assert_eq!(
            rows[1].resource,
            format!("dest:{host}:internal:suppressed=0"),
            "the first row held nothing before it"
        );
        assert_eq!(
            rows[0].resource,
            format!("dest:{host}:internal:suppressed=1"),
            "the next row states the repeat it held"
        );
    }

    /// C5 REVIEW (designer 2, 13:05) point 4: the limiter keys a refused handshake on (host, trigger), so
    /// an `unknown_issuer` refusal of a host never silences a `pin_mismatch` refusal of it in the same
    /// minute: each trigger gets its own first row.
    #[tokio::test]
    async fn each_trigger_of_one_host_gets_its_own_first_row() {
        capture::install();
        capture::ring().await;
        let host = "triggers-5047.test:443";
        let t0 = crate::clock::now();
        tls_refused(
            host,
            "unknown_issuer",
            "refused",
            &Judge::Process,
            &mut Some(t0),
        );
        tls_refused(
            host,
            "pin_mismatch",
            "refused",
            &Judge::Process,
            &mut Some(t0 + std::time::Duration::from_secs(1)),
        );
        let rows = capture::rows(host).await;
        assert_eq!(rows.len(), 2, "one first row per trigger: {rows:?}");
        for trigger in ["unknown_issuer", "pin_mismatch"] {
            assert!(
                rows.iter()
                    .any(|row| row.resource.contains(&format!(":trigger={trigger}:"))),
                "{trigger}: {rows:?}"
            );
        }
    }

    /// C5 REVIEW point 7: the far end's words on the BUSBAR-5047 line, fed a real control character and a
    /// bidi override (a certificate name could reorder an operator's log line), are written escaped.
    #[test]
    fn the_5047_reason_escapes_control_and_bidi_characters() {
        capture::install();
        let host = "bidi-5047.test:443";
        tls_refused(
            host,
            "name_mismatch",
            "not valid for \u{202e}tset.a\u{202c} \u{2067}x\u{2069}\u{200e}\u{1b}[2J\nInjected: 1",
            &Judge::Process,
            &mut None,
        );
        let lines = capture::of(host);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let reason = &lines[0].reason;
        assert!(
            !reason.chars().any(|c| c.is_control()
                || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')),
            "no raw control or bidi character: {reason:?}"
        );
        assert!(
            reason.contains("\\u{202e}") && reason.contains("\\u{1b}"),
            "they are named escaped: {reason:?}"
        );
    }

    /// Designer 2A landing condition L2: U+2028 (LINE SEPARATOR) and U+2029 (PARAGRAPH SEPARATOR) are no
    /// control characters, yet a log viewer or a JSON-in-JS reader breaks a line at them; the far end's
    /// words on the BUSBAR-5047 line carry each escaped, never raw.
    #[test]
    fn the_5047_reason_escapes_the_line_and_paragraph_separators() {
        capture::install();
        for (host, sep, named) in [
            ("ls-5047.test:443", '\u{2028}', "\\u{2028}"),
            ("ps-5047.test:443", '\u{2029}', "\\u{2029}"),
        ] {
            tls_refused(
                host,
                "name_mismatch",
                &format!("not valid for a.test{sep}Injected: 1"),
                &Judge::Process,
                &mut None,
            );
            let lines = capture::of(host);
            assert_eq!(lines.len(), 1, "{lines:?}");
            let reason = &lines[0].reason;
            assert!(
                !reason.contains(sep),
                "no raw {named} on the line: {reason:?}"
            );
            assert!(reason.contains(named), "it is named escaped: {reason:?}");
        }
    }
}

/// THE LIMITER'S OWN BOUNDS, on a limiter value of the test's own (the process's one is shared by every
/// test in this binary, so no test floods it): C5 REVIEW (designer 2, 13:05) points 5 and 6.
#[cfg(test)]
mod limiter_tests {
    use std::time::{Duration, Instant};

    use crate::cold::egress::{Action, Limiter, REMEMBERED};

    /// The one global budget of 5047/5051 rows per window (point 5), as the limiter states it.
    const BUDGET: u64 = 1024;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Point 5: a flood of new, caller- or plugin-chosen hosts never resets the state of a host already
    /// held (no `clear` because of new keys), and the rows it may write are bounded by ONE budget per
    /// window across BUSBAR-5047 and BUSBAR-5051; every row the budget refused is counted and stated in
    /// the summary once the window ends, never dropped silently.
    #[test]
    fn a_flood_of_new_hosts_is_bounded_by_one_budget_and_never_resets_a_held_host() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        assert_eq!(
            limiter
                .admit("real.test:443", Action::Tls, "unknown_issuer", t0)
                .0,
            Some(0)
        );
        assert_eq!(
            limiter
                .admit("real.test:443", Action::Tls, "unknown_issuer", t0 + secs(1))
                .0,
            None,
            "held within its minute"
        );
        let flood = REMEMBERED as u64 + 904;
        let mut written = 0;
        for n in 0..flood {
            let action = if n.is_multiple_of(2) {
                Action::Tls
            } else {
                Action::Dial
            };
            if limiter
                .admit(&format!("flood-{n}.test:443"), action, "x", t0 + secs(2))
                .0
                .is_some()
            {
                written += 1;
            }
        }
        assert!(
            written < BUDGET,
            "the flood writes within the one budget (the real host's row took one): {written}"
        );
        assert_eq!(
            limiter
                .admit("real.test:443", Action::Tls, "unknown_issuer", t0 + secs(3))
                .0,
            None,
            "the held host is still held: a flood of new hosts never resets it"
        );
        let summary = limiter.flush(t0 + secs(61), false);
        assert_eq!(
            summary.over_budget(Action::Tls) + summary.over_budget(Action::Dial),
            flood - written,
            "every row the budget refused is counted in the summary"
        );
        assert_eq!(
            summary.suppressed(Action::Tls),
            2,
            "and the held host's two repeats surface with its expired key"
        );
    }

    /// Point 6: a key that is not hit again surfaces its held count on the limiter's timer pass once its
    /// minute is over (one summary, then the key is forgotten: its next refusal is a first row again).
    #[test]
    fn an_expired_keys_held_count_surfaces_on_the_timer_pass() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        assert_eq!(
            limiter
                .admit("quiet.test:443", Action::Dial, "internal", t0)
                .0,
            Some(0)
        );
        for n in 1..=3 {
            assert_eq!(
                limiter
                    .admit("quiet.test:443", Action::Dial, "internal", t0 + secs(n))
                    .0,
                None
            );
        }
        assert_eq!(
            limiter.flush(t0 + secs(30), false).suppressed(Action::Dial),
            0,
            "nothing surfaces while the key's minute runs"
        );
        assert_eq!(
            limiter.flush(t0 + secs(61), false).suppressed(Action::Dial),
            3,
            "the held repeats surface once it is over"
        );
        assert_eq!(
            limiter
                .admit("quiet.test:443", Action::Dial, "internal", t0 + secs(62))
                .0,
            Some(0),
            "counted once: the next refusal is a first row"
        );
    }

    /// Point 6: the orderly shutdown's pass surfaces every held count, the minute run out or not, so a
    /// restart loses none.
    #[test]
    fn the_shutdown_pass_surfaces_every_held_count() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        let _ = limiter.admit("stop.test:443", Action::Tls, "pin_mismatch", t0);
        let _ = limiter.admit("stop.test:443", Action::Tls, "pin_mismatch", t0 + secs(1));
        let summary = limiter.flush(t0 + secs(2), true);
        assert_eq!(summary.suppressed(Action::Tls), 1, "{summary:?}");
    }

    /// The eviction the review found untested: once the limiter is full, keys whose minute is over are
    /// forgotten to make room, each still holding a count reported in the summary as it goes.
    #[test]
    fn a_forgotten_keys_count_is_reported_as_it_goes() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        let mut reported = 0;
        let mut admit = |limiter: &mut Limiter, host: &str, at: Instant| {
            let (due, tally) = limiter.admit(host, Action::Dial, "x", at);
            reported += tally.suppressed(Action::Dial);
            due
        };
        // One repeat held on the first key; then fill the limiter, over as many minutes as the budget needs.
        let _ = admit(&mut limiter, "first.test:443", t0);
        let _ = admit(&mut limiter, "first.test:443", t0 + secs(1));
        let (mut at, mut filled, mut n) = (t0 + secs(2), 0, 0);
        while filled < REMEMBERED + 1 {
            if admit(&mut limiter, &format!("fill-{n}.test:443"), at).is_some() {
                filled += 1;
            } else {
                at += secs(61);
            }
            n += 1;
        }
        assert_eq!(reported, 1, "the forgotten key's held repeat is reported");
    }

    /// The published per-key interval is 60 s: a key's repeat one second before its minute (59 s) is held,
    /// the repeat at exactly 60 s writes its row and states the one repeat held in between.
    #[test]
    fn every_in_egress_fires_at_its_published_value() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        let mut at = |n: Duration| {
            limiter
                .admit("every.test:443", Action::Dial, "internal", t0 + n)
                .0
        };
        assert_eq!(at(secs(0)), Some(0), "the first refusal writes its row");
        assert_eq!(at(secs(59)), None, "held one second before the minute");
        assert_eq!(
            at(secs(60)),
            Some(1),
            "due at exactly 60 s, stating the repeat it held"
        );
    }

    /// The published sweep interval is 1 s: after a timer pass, a pass one tick short of a second later
    /// sweeps nothing (an expired key's count stays held), the pass at exactly one second sweeps it.
    #[test]
    fn sweep_is_exactly_its_published_value() {
        let mut limiter = Limiter::default();
        let t0 = Instant::now();
        assert_eq!(
            limiter
                .admit("sweep.test:443", Action::Dial, "internal", t0)
                .0,
            Some(0)
        );
        assert_eq!(
            limiter
                .admit("sweep.test:443", Action::Dial, "internal", t0 + secs(1))
                .0,
            None
        );
        let swept = t0 + Duration::from_millis(59_500);
        assert_eq!(
            limiter.flush(swept, false).suppressed(Action::Dial),
            0,
            "the key's minute still runs at this pass"
        );
        let short = swept + Duration::from_secs(1) - Duration::from_nanos(1);
        assert_eq!(
            limiter.flush(short, false).suppressed(Action::Dial),
            0,
            "one tick short of a second after the last pass nothing is swept, though the key's minute is over"
        );
        assert_eq!(
            limiter
                .flush(swept + Duration::from_secs(1), false)
                .suppressed(Action::Dial),
            1,
            "at exactly one second the pass sweeps and the held repeat surfaces"
        );
    }
}
