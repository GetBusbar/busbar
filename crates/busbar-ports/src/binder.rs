// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config binder's interface (IF §12.7, round 35 R7b): declared here, in the crate whose `Registry::new`
//! names it; `busbar_kernel::plugin_config` re-exports it and W1-K7 implements `ConfigBinder` there. `Bindings`
//! stays in the kernel. Every path and signature is the §12.7 text; only the home moved.

pub use crate::network::{NetworkEndpoint, NetworkLease, NetworkPermit, ReachOrigin};
use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::BoxFut;

/// Round 7. A file-sink destination bound at a D_DEST_PATH node (operator grammar, unchanged from 1.5.x
/// export-file: `{path: string, rotate_mb?: u64 (default 64), keep?: u32 (default 9; 0 = truncate in place)}`).
/// `path` must pass today's DESTINATION admission, unchanged (the rule origin/dev applies before a `disk_append`
/// grant: plugin-loader host_services.rs:3209 and its test `disk_append_writes_only_to_a_granted_bound_destination`),
/// and `keep` ≤ host_disk.rs `MAX_KEEP` (64), else BindError::BadDest. The plugin sees only `{"$dest": n}`.
pub struct DestDef {
    /// The key a disk append names this destination by (its handle, as text), made once at bind.
    pub key: std::sync::Arc<str>,
    /// Shared with every append to it: an append moves a reference, never a copy.
    pub path: std::sync::Arc<str>,
    pub rotate_mb: u64,
    pub keep: u32,
}
/// Parsed PEM certificates (one or more), plus their SHA-256 for connection reuse keys and audit.
pub struct TrustAnchor {
    pub der: Vec<Vec<u8>>,
    pub sha256: [u8; 32],
}
#[derive(Debug)]
pub enum BindError {
    /// A missing, repeated or contradictory frozen network candidate; no destination is echoed.
    BadNetwork,
    NotAReference {
        pointer: Box<str>,
    },
    StraySecret {
        pointer: Box<str>,
    },
    BadPem {
        pointer: Box<str>,
    },
    BadDest {
        pointer: Box<str>,
    },
    /// Round 8: a secret reference whose `settings` fail the target secret instance's D_REF_SCHEMA (§8.2). `text`
    /// is core-written (the failing keyword and pointer, plus the shorthand's `names` text); never plugin text.
    BadReference {
        pointer: Box<str>,
        text: Box<str>,
    },
    TooMany,
}
/// What `resolve_refs` resolves a D_REF_PATH reference through: custody (`SecretCustody`, IF §12.2), which
/// registers the value in `instance`'s scrub set before it returns it. The registry supplies it; the binder
/// never reaches a secret instance itself.
pub trait RefSource: Send + Sync + 'static {
    /// The value of `reference` for `instance`; None = the resolve failed (no text: the binder writes core's).
    /// `slot` is its actual leased runtime slot; `binding` is the stable zero-based D_REF_PATH ordinal.
    /// These values come from the loader/binder, never from plugin-provided records.
    fn resolve<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        binding: u32,
        reference: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>>;
}

pub trait ConfigBinder: Send + Sync + 'static {
    /// Freeze the checked same-config candidate before live open. May be called only once.
    fn freeze_network(
        &self,
        _instance: u64,
        _endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        Err(BindError::BadNetwork)
    }
    /// The instance's operator-written `private_reach` (H-OUTBOUND-AUTHZ §3.10), set once after
    /// [`ConfigBinder::freeze_network`] and before live open, every entry already judged a declared FETCH or OPEN
    /// origin of the frozen check. [`ConfigBinder::admit_network`] marks a permit whose origin it names `lifted`.
    /// A binder that cannot carry a lift refuses any entry, so an instance never runs without the reach its
    /// operator granted being judged the way it was granted.
    fn lift_network(&self, _instance: u64, origins: &[ReachOrigin]) -> Result<(), BindError> {
        if origins.is_empty() {
            Ok(())
        } else {
            Err(BindError::BadNetwork)
        }
    }
    /// Exact instance/operation/transport admission, before any credential, connection reuse or network use.
    fn admit_network(&self, _instance: u64, _endpoint: &NetworkEndpoint) -> Option<NetworkPermit> {
        None
    }
    /// Walk `config` (the operator's JSON for this instance). At every node matched by a D_SECRET_PATH
    /// pointer: parse it with busbar-contract's SecretRef parser in the admitted-source context with the
    /// installed `Sugars` (secret_ref.rs `context`: SourceReference, a declared shorthand `{<word>: X}` expanded to
    /// its SourceReference, TemplateReference with its FillSource from the FILL-role source, or "none"), append it
    /// to `secrets` and replace the node with `{"$secret": n}`. At every D_TRUST_PATH node: parse the PEM,
    /// append to `trust`, replace with `{"$trust": n}`. Any `$secret`-shaped object or SourceReference outside
    /// a declared path => StraySecret (the operator config is refused; nothing reaches the plugin). The
    /// result contains no `module` and no other plugin identity anywhere (I2, C-BLIND). Stores the Bindings
    /// under `instance` and returns the bound config bytes in custody (`SecureVec`, wiped on drop): the bag can
    /// carry operator text the binder left in place (a 1.x literal, a plain D_REF_PATH string).
    /// Round 7: `dest_paths` (D_DEST_PATH, export only): each node is parsed as a DestDef, appended to `dests`
    /// and replaced by `{"$dest": n}`.
    /// Round 13: `ref_paths` (D_REF_PATH, any kind): a node holding a plain JSON string is left as is; a node that
    /// parses as a SecretRef (same parser and `Sugars` as D_SECRET_PATH, D_REF_SCHEMA checked) is appended to
    /// `refs` with its concrete pointer and left in place until `resolve_refs`; anything else is NotAReference.
    /// A reference at a D_REF_PATH node is not StraySecret.
    fn bind(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError>;
    /// Round 13, cold: resolve every `refs` entry of `instance` through custody (`SecretCustody::resolve`, §12.2,
    /// registering the value in the instance's scrub set) and write each value, as a JSON string, at its node of
    /// `bound` (the custody buffer `bind` returned, taken as is). A value that is not UTF-8, or a failed resolve,
    /// is `BadReference` naming the pointer (core text).
    /// The registry calls it after `bind` and before validating against D_SCHEMA, so `check` and `open` see plain
    /// strings; the returned buffer is zeroized when `open` returns. No refs: returns `bound` unchanged, no I/O.
    // The IF writes `zeroize::Zeroizing<Vec<u8>>`, which core bans (LR-094); its replacement is `SecureVec`.
    fn resolve_refs<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        bound: SecureVec,
        source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>>;
    fn unbind(&self, instance: u64);
    /// DES-454 §2.2 step 3 (I1): the SHA-256 of each D_REF_PATH value `resolve_refs` wrote for `instance`, in
    /// binding order (the ordinal `RefSource::resolve` receives). A rotation poll compares a re-read with it, and a
    /// successor's bindings outside the rotation must equal it. None: an unknown instance, a binding not resolved
    /// yet, or a binder that keeps no digests.
    fn committed(&self, _instance: u64) -> Option<Vec<[u8; 32]>> {
        None
    }
    /// Round 31: `open` on an **unstamped boot only** (§7.2, §11.2), where the plugin may receive a 1.x bag
    /// whose older positions no current describe declares; every other load path uses `bind`. Every declared
    /// path is bound exactly as `bind` binds it (D_TRUST_PATH, D_DEST_PATH, and D_REF_PATH recorded in `refs` and
    /// resolved by `resolve_refs` before `open`). In addition, every other JSON object that parses as a SecretRef
    /// under the installed `Sugars` (SourceReference, a declared shorthand object, or TemplateReference) **at any
    /// position** is appended to `secrets` and replaced by `{"$secret": n}` (not StraySecret), and a plain JSON
    /// string at a D_SECRET_PATH node is left as is (a 1.x literal, for CORE_CFG(LIFT); not NotAReference); PEM
    /// text outside D_TRUST_PATH is left in place. Generic: no plugin name, no per-plugin path, no shorthand word
    /// of core's own. The result carries no `module` and no shorthand word anywhere (I2), so a 1.5.5 `{env: X}`
    /// at an undeclared position reaches the plugin's `open` only as a handle. `unbind_refs` restores the
    /// operator's original text (the shorthand stays a shorthand). The bound bag is returned in custody, as
    /// `bind`'s.
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError>;
    /// The inverse, core's reference map applied to `open`'s CONFIG and CORE_CFG values (§11.2 `take_settled`),
    /// for a bag bound by `bind` or `bind_any`: every `{"$secret": n}`, `{"$trust": n}` and `{"$dest": n}` back
    /// to the operator's original text for `instance`; and at every `refs` entry (D_REF_PATH), a JSON string
    /// equal to that entry's resolved value, at its recorded pointer or at any D_REF_PATH pointer of the current
    /// describe (a field the conversion moved), back to the operator's original reference text. A resolved plain
    /// value is never written back: one found anywhere else => NotAReference naming the pointer (core text; the
    /// write-back is skipped, logged and audited, the instance keeps serving). An n that was not bound =>
    /// NotAReference (the plugin invented one).
    /// The answer is wiped custody: a 1.x literal left at a secret position travels in it, and the work is done on
    /// the bytes, never in a JSON tree (#436).
    fn unbind_refs(&self, instance: u64, bound: &[u8]) -> Result<SecureVec, BindError>;
    /// Custody's lookup. None for an unknown instance or an out-of-range handle.
    fn secret(&self, instance: u64, handle: u32) -> Option<busbar_contract::secret_ref::SecretRef>;
    /// The connector's lookup for OPEN/STARTTLS/FETCH `trust`.
    fn trust(&self, instance: u64, handle: u32) -> Option<std::sync::Arc<TrustAnchor>>;
    /// Round 7: the export pump's lookup for APPEND `dest` (§12.21).
    fn dest(&self, instance: u64, handle: u32) -> Option<std::sync::Arc<DestDef>>;
}
