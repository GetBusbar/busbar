// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The connection table's cold text (`crate::conns`, with its `endpoint` check): the refusal
//! reasons, refusal values and once-per-instance diagnostics it builds only on the rare path that
//! refuses, called out of line.

use std::fmt::Display;

use busbar_contract::conn::{InstanceId, NeedRefusal};

use crate::conns::Verdict;

/// A guard verdict on the target (or, with `proxy`, the operator's egress proxy) as a reason: a
/// name that did not resolve is the path, never policy.
#[cold]
pub(crate) fn verdict_reason(v: Verdict, proxy: bool) -> NeedRefusal {
    let text = crate::conns::verdict_text(v);
    match (crate::conns::unresolved_here(v), proxy) {
        (true, false) => NeedRefusal::Unreached(text.to_owned()),
        (true, true) => NeedRefusal::ProxyUnreached(text.to_owned()),
        (false, false) => NeedRefusal::Policy(text),
        (false, true) => NeedRefusal::ProxyPolicy(text),
    }
}

/// Audit a dial of `target` the trust store refused.
#[cold]
pub(crate) fn trust_refused(target: &str, refusal: &impl Display) {
    crate::conns::egress_audit::dial_refused(target, None, &format!("{refusal}"), None, &mut None);
}

/// The first time `owner` meets the ABI rule `diag`: its one coded line and its one audit record.
#[cold]
pub(crate) fn flag_first(
    owner: InstanceId,
    diag: &busbar_contract::diagnostic::Diagnostic,
    refusal: busbar_kernel::audit::auditlog::PluginRefusal,
    what: &str,
) {
    busbar_kernel::diagnostics::diag_warn!(diag, instance = owner.0, "{what}");
    busbar_kernel::audit::auditlog::record_plugin_refusal(
        refusal,
        "plugin",
        &format!("instance-{}", owner.0),
        &diag.banner().to_string(),
    );
}

/// Why an operator-infrastructure need over the framed `transport` that names no
/// config-declared target is refused.
#[cold]
pub(crate) fn untargeted_infrastructure(transport: &str) -> String {
    format!(
        "an operator-infrastructure need over the framed transport `{transport}` names no \
         config-declared target (`target_from`); the class is a property of a target the \
         operator configured, never a plugin's choice, so the need is refused"
    )
}

/// A native dial that did not begin, as its reason: its own cause.
#[cold]
pub(crate) fn native_unreached(failure: &crate::native_dial::NativeFailure) -> NeedRefusal {
    NeedRefusal::Unreached(format!("{failure}"))
}

/// A native open whose destination's carrier no transport image carries in this build: one line naming it.
#[cold]
#[inline(never)]
pub(crate) fn no_native_carrier(carrier: u32) {
    tracing::warn!(
        carrier,
        "an upstream dial was refused: this build assigns no transport image the destination's carrier"
    );
}

/// The far end reset a native stream with `code`: written only as the stream fails.
#[cold]
pub(crate) fn native_reset(code: u32, far_end_closed: bool) -> crate::native_dial::NativeFailure {
    if far_end_closed {
        // The framer reset the stream because the far end closed the connection on it: the
        // connection failed, not the framer.
        return crate::native_dial::NativeFailure::at(
            crate::native_dial::stage::CONNECT,
            format!("the far end closed the connection before the answer ended (code {code})"),
        );
    }
    crate::native_dial::NativeFailure::at(
        crate::native_dial::stage::FRAMER,
        format!("the far end reset the stream (code {code})"),
    )
}

/// A native session that ended on a fault, a port error or core's own misuse, in its own words:
/// written only as the connection fails.
#[cold]
pub(crate) fn session_ended(
    ended: &crate::framed_stream::session::Ended,
) -> crate::native_dial::NativeFailure {
    use crate::framed_stream::session::Ended;
    let text = match ended {
        Ended::Capacity => {
            return crate::native_dial::NativeFailure::at(
                crate::native_dial::stage::FRAMER,
                "the framer's answer exceeded the connection's storage account",
            )
        }
        Ended::Fault(reason) => {
            format!("the transport broke its answer grammar ({reason:?}) and was charged")
        }
        Ended::Port(error) => format!("{error:?}"),
        Ended::Misuse(what) => format!("core misused the session: {what}"),
    };
    crate::native_dial::NativeFailure::at(crate::native_dial::stage::FRAMER, text)
}

/// A fault of the transport's answer, in words for the cause (no value, no length of a value):
/// written only as the connection fails.
#[cold]
pub(crate) fn transport_fault(
    fault: crate::outbound::wire::Fault,
) -> std::borrow::Cow<'static, str> {
    use crate::outbound::wire::Fault;
    use std::borrow::Cow;
    match fault {
        Fault::Output(breach) => Cow::Owned(format!(
            "the transport broke rule {} of its output and was charged",
            breach.rule()
        )),
        Fault::Sealed(breach) => Cow::Owned(format!(
            "the transport broke the sealed-value grammar ({breach:?}) and was charged"
        )),
        Fault::Window(overrun) => Cow::Owned(format!(
            "the transport overran a window it stated ({overrun:?}) and was charged"
        )),
        Fault::Order(what) => {
            Cow::Owned(format!("the transport's answer is out of order ({what})"))
        }
        Fault::Queue => Cow::Borrowed("the write buffer refused the transport's output"),
    }
}

/// The secured destination's host is not a server name rustls offers: written only as the dial is
/// refused.
#[cold]
pub(crate) fn not_server_name(error: &dyn Display) -> crate::native_dial::NativeFailure {
    crate::native_dial::NativeFailure::at(
        crate::native_dial::stage::SECURITY,
        format!("the name offered is not a server name: {error}"),
    )
}

/// A native dial's failure at `stage`, its cause the error's own words: written only as the
/// connection fails.
#[cold]
pub(crate) fn native_failed(stage: u64, error: &dyn Display) -> crate::native_dial::NativeFailure {
    crate::native_dial::NativeFailure::at(stage, format!("{error}"))
}

/// Row 18, OUTBOUND RESIDUE: dialled sessions core closed because the far end's bytes ran past a
/// complete answer (the request-desync class): the process count.
pub(crate) static RESIDUE_CLOSED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The audit action of a dialled session closed on its leftover bytes.
const AUDIT_RESIDUE_CLOSED: &str = "transport_residue_closed";

/// One audit row per instance per window.
const RESIDUE_WINDOW_S: u64 = 60;

/// The window marks, one cell per instance slot (slots past the table share a cell: two instances
/// may then each write a row in one window, never fewer than one each). A mark is the set bit, the
/// slot (24 bits) and the window number; each cell is swapped atomically, so nothing is locked.
static RESIDUE_AUDITED: [std::sync::atomic::AtomicU64; 64] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 64];

/// The first reading the windows are counted from.
static RESIDUE_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// A DIALLED SESSION CLOSED ON ITS LEFTOVER BYTES: counted always; for an instance (`slot`, its
/// configured name), one warning and one audit record per window, judged by the call's reading `now`.
/// Never the bytes, a header or caller data.
#[cold]
pub(crate) fn residue_closed(instance: Option<(u32, &str)>, now: std::time::Instant) {
    use std::sync::atomic::Ordering;
    RESIDUE_CLOSED.fetch_add(1, Ordering::Relaxed);
    let Some((slot, name)) = instance else {
        return;
    };
    if !residue_due(slot, now) {
        return;
    }
    tracing::warn!(
        instance = %name,
        "transport_residue_closed: the far end sent bytes past a complete answer; the dialled session is closed and never reused"
    );
    busbar_kernel::audit_ring::AUDIT.record_by(
        AUDIT_RESIDUE_CLOSED,
        &format!("instance:{name}"),
        busbar_kernel::audit_ring::OUTCOME_REJECTED,
        "system",
    );
}

/// Whether the instance in `slot` writes its warning and audit record of a residue close now: once
/// per window, judged by the call's reading `now`.
#[cold]
pub(crate) fn residue_due(slot: u32, now: std::time::Instant) -> bool {
    use std::sync::atomic::Ordering;
    let epoch = *RESIDUE_EPOCH.get_or_init(|| now);
    let window = now.saturating_duration_since(epoch).as_secs() / RESIDUE_WINDOW_S;
    let mark = (1 << 63) | (u64::from(slot & 0x00FF_FFFF) << 39) | (window & ((1 << 39) - 1));
    let cell = &RESIDUE_AUDITED[usize::try_from(slot).unwrap_or(0) % RESIDUE_AUDITED.len()];
    cell.swap(mark, Ordering::Relaxed) != mark
}
