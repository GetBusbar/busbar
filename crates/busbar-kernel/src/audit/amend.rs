// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::{Audit, Pass};
pub use busbar_kernel_audit::{
    amend::{AmendBody, AmendSink, Amendment, NodeAmendments, ReadFact, Reader},
    Access, Subject,
};

pub type ReadConfirmation<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(), busbar_kernel_audit::amend::AmendPersistError>>
            + Send
            + 'a,
    >,
>;

fn pass() -> Pass<Audit> {
    Pass::<Audit>::mint(&crate::seal::acquire())
}

/// The fields a hook can be handed, in order: the content, then the caller's identity.
const HOOK_FIELDS: [&str; 2] = ["content", "identity"];

/// What one hook call is actually handed: the conversation (`prompt` grant and the image's
/// demand) and the caller (`user` grant), each on its own. The record names exactly these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookAccess {
    /// The call is lent the conversation.
    pub content: bool,
    /// The call is shown the caller.
    pub identity: bool,
}

impl HookAccess {
    /// The field names this access hands over, in `HOOK_FIELDS` order; none when nothing is.
    fn fields(self) -> &'static [&'static str] {
        match (self.content, self.identity) {
            (true, true) => &HOOK_FIELDS,
            (true, false) => &HOOK_FIELDS[..1],
            (false, true) => &HOOK_FIELDS[1..],
            (false, false) => &[],
        }
    }
}

/// Record that every hook in `names` is handed what `access` names, and nothing it does not: one
/// amendment per hook, staged and confirmed together (one durable commit for the whole set). An
/// access handing nothing over records nothing.
pub(crate) async fn hook_reads(
    amendments: &NodeAmendments,
    names: &[&str],
    principal: Option<&str>,
    op: &str,
    access: HookAccess,
) -> Result<(), busbar_kernel_audit::amend::AmendPersistError> {
    let fields = access.fields();
    if fields.is_empty() {
        return Ok(());
    }
    let wall = busbar_kernel::store::now();
    let facts = names.iter().map(|&name| ReadFact {
        reader: Reader::Hook,
        name,
        principal,
        op_class: op,
        fields,
        wall,
    });
    amendments.record_reads(&pass(), facts).await
}

/// Record that each `(module, members)` export sink was handed its record's members under `op`:
/// one amendment per sink, staged and confirmed together (one durable commit per event).
pub(crate) async fn export_reads(
    amendments: &NodeAmendments,
    op: &str,
    handed: &[(std::sync::Arc<str>, crate::export::projection::Members)],
) -> Result<(), busbar_kernel_audit::amend::AmendPersistError> {
    let wall = busbar_kernel::store::now();
    let facts = handed.iter().map(|(module, members)| ReadFact {
        reader: Reader::Export,
        name: module.as_ref(),
        principal: None,
        op_class: op,
        fields: members.names(),
        wall,
    });
    amendments.record_reads(&pass(), facts).await
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/amend_tests.rs"]
mod tests;
