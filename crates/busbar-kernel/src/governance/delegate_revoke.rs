// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Revoke one delegated token by id (A2 v2, design section 6), with no per-delegate row.
//!
//! The id (`dt_...`) states its own expiry and carries a MAC that proves, with no lookup, which
//! root it was minted for ([`DelegateKeyset::token_id_belongs_to`]). A revoke writes one entry of
//! the identity namespace's revoked-token kind carrying only the id; the snapshot refresh reads the
//! unexpired entries into [`super::revocation::RevocationSync`]'s revoked-token set, which the
//! delegate verify path consults for the token's own id and each ancestor id in its chain. A
//! descendant therefore dies with its ancestor, with no descendant walk. Live connections watch
//! the same ids ([`super::revocation::RevocationSync::watch_delegate`]): this node cuts them at
//! once, a peer at its next refresh. Entries past their expiry are swept off the request path.

use super::current_credential::VerifiedKeyAuthority;
use super::delegate_token::{token_id_exp, DelegateKeyset};
use super::mint_policy::MintPolicy;
use super::GovState;
use busbar_contract::records::RecordStoreError;

/// Why a revoke by id was refused.
#[derive(Debug)]
pub enum RevokeRefusal {
    /// The id is not one the caller may revoke: not minted for its root, forged, already past its
    /// expiry, or (for a delegate caller) neither its own nor minted by it. One answer for all, so nothing leaks.
    NotFound,
    /// The authority was verified under another governance.
    ForeignAuthority,
    /// The root's per-node delegate rate is spent (a revoke is a store write every node reads).
    RateLimited,
    /// The store did not take the write.
    Store(RecordStoreError),
}

impl GovState {
    /// Revoke the delegated token `id` for `caller` (design section 6).
    ///
    /// WHO MAY REVOKE: a stored-key caller, any id minted for its root; a delegate caller, its
    /// own id or an id whose lineage MAC names it as minter
    /// ([`DelegateKeyset::token_id_minted_by`]). A delegate cannot revoke its parent, a sibling,
    /// a grandchild or a cousin: all pass the root's MAC check, so the root MAC alone never
    /// authorises a delegate (a grandchild dies with the child it revokes). Anything else is
    /// [`RevokeRefusal::NotFound`] and writes nothing.
    ///
    /// Each accepted revoke is charged to the root's per-node delegate rate
    /// (`delegated_mint.rate`, the mint's own counter) when delegation is enabled: the entry is a
    /// store write every node re-reads at each refresh. Revoking an id already revoked charges
    /// the rate and writes nothing. Emits the revoke audit row once, when the entry is written.
    pub async fn revoke_delegate(
        &self,
        keyset: &DelegateKeyset,
        policy: &MintPolicy,
        caller: &VerifiedKeyAuthority,
        id: &str,
        now: u64,
    ) -> Result<(), RevokeRefusal> {
        if !caller.belongs_to(self) {
            return Err(RevokeRefusal::ForeignAuthority);
        }
        let root = caller.original_key().id.as_str();
        let own = caller.delegate().map(|claims| claims.j.as_str());
        let may = own.is_none_or(|own| own == id || keyset.token_id_minted_by(id, root, Some(own)));
        if !may
            || !keyset.token_id_belongs_to(id, root)
            || token_id_exp(id).is_none_or(|exp| exp <= now)
        {
            return Err(RevokeRefusal::NotFound);
        }
        if let Some(delegated) = &policy.delegated {
            self.delegate_rate
                .charge(root, now, delegated.rate_max, delegated.rate_window_secs)
                .map_err(|_| RevokeRefusal::RateLimited)?;
        }
        let commit = self
            .core
            .identity()
            .revoke_token(id)
            .await
            .map_err(RevokeRefusal::Store)?;
        let written = !commit.revoked_tokens.is_empty();
        // The local set takes the id and this node's live connections on it are cut, at once.
        self.publish_identity(commit);
        if written {
            audit_revoke(root, own, id, now);
        }
        Ok(())
    }
}

/// The revoke audit row: who revoked which id. The token is never logged.
fn audit_revoke(root: &str, by: Option<&str>, id: &str, now: u64) {
    let data = busbar_contract::json::json!({
        "root": root,
        "by": by,
        "exp": token_id_exp(id),
    });
    crate::audit::auditlog::emit_row_at(
        crate::audit::auditlog::AuditRowInput {
            action: "credential.delegate.revoke".into(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied revocation (an admin action, not per request): three owned strings of the audit row. The id is fixed-size: revoke_delegate admits it only after decode_token_id (delegate_token.rs, via token_id_belongs_to and token_id_exp) parsed it as DELEGATE_ID_PREFIX `dt_` plus URL-safe unpadded base64 decoding to exactly ID_LEN (40) bytes, i.e. 57 bytes of that charset, with a valid root MAC; root is the caller's verified stored key id and by the verified delegate token's own id (signed by this keyset, the token inside MAX_DELEGATE_TOKEN_BYTES 4096, delegate_token.rs)"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per applied revocation (an admin action, not per request): three owned strings of the audit row. The id is fixed-size: revoke_delegate admits it only after decode_token_id (delegate_token.rs, via token_id_belongs_to and token_id_exp) parsed it as DELEGATE_ID_PREFIX `dt_` plus URL-safe unpadded base64 decoding to exactly ID_LEN (40) bytes, i.e. 57 bytes of that charset, with a valid root MAC; root is the caller's verified stored key id and by the verified delegate token's own id (signed by this keyset, the token inside MAX_DELEGATE_TOKEN_BYTES 4096, delegate_token.rs)"
                )
            )]
            resource: format!("delegate:{id}"),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied revocation (an admin action, not per request): three owned strings of the audit row. The id is fixed-size: revoke_delegate admits it only after decode_token_id (delegate_token.rs, via token_id_belongs_to and token_id_exp) parsed it as DELEGATE_ID_PREFIX `dt_` plus URL-safe unpadded base64 decoding to exactly ID_LEN (40) bytes, i.e. 57 bytes of that charset, with a valid root MAC; root is the caller's verified stored key id and by the verified delegate token's own id (signed by this keyset, the token inside MAX_DELEGATE_TOKEN_BYTES 4096, delegate_token.rs)"
                )
            )]
            outcome: busbar_contract::vocab::OUTCOME_APPLIED.to_string(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied revocation (an admin action, not per request): three owned strings of the audit row. The id is fixed-size: revoke_delegate admits it only after decode_token_id (delegate_token.rs, via token_id_belongs_to and token_id_exp) parsed it as DELEGATE_ID_PREFIX `dt_` plus URL-safe unpadded base64 decoding to exactly ID_LEN (40) bytes, i.e. 57 bytes of that charset, with a valid root MAC; root is the caller's verified stored key id and by the verified delegate token's own id (signed by this keyset, the token inside MAX_DELEGATE_TOKEN_BYTES 4096, delegate_token.rs)"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per applied revocation (an admin action, not per request): three owned strings of the audit row. The id is fixed-size: revoke_delegate admits it only after decode_token_id (delegate_token.rs, via token_id_belongs_to and token_id_exp) parsed it as DELEGATE_ID_PREFIX `dt_` plus URL-safe unpadded base64 decoding to exactly ID_LEN (40) bytes, i.e. 57 bytes of that charset, with a valid root MAC; root is the caller's verified stored key id and by the verified delegate token's own id (signed by this keyset, the token inside MAX_DELEGATE_TOKEN_BYTES 4096, delegate_token.rs)"
                )
            )]
            principal: format!("key:{root}"),
            data: busbar_contract::json::to_string(&data)
                .ok()
                .and_then(|text| crate::audit_ring::AuditData::from_json(&text).ok())
                .unwrap_or_default(),
            ..Default::default()
        },
        now.saturating_mul(1000),
    );
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/delegate_revoke_tests.rs"]
mod tests;
