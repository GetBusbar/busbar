// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-side credential requests and results under a bound session.

use crate::plane::{self, tag};
use crate::records::{Full, Rec, RecErr, Records, Writer, tag as generic};

/// Request a narrowed credential from the bound unit. The document uses the /auth/delegate mint schema.
pub fn credential_mint(w: &mut impl Writer, check: u32, document: &[u8]) -> Result<(), Full> {
    w.put_pod_tail(
        tag::CREDENTIAL,
        &plane::CredentialRec {
            check,
            flags: crate::need::credential::MINT,
        },
        document,
    )
}

/// Revoke by the id returned in the mint answer.
pub fn credential_revoke(w: &mut impl Writer, check: u32, id: &str) -> Result<(), Full> {
    w.put_pod_tail(
        tag::CREDENTIAL,
        &plane::CredentialRec {
            check,
            flags: crate::need::credential::REVOKE,
        },
        id.as_bytes(),
    )
}

/// The result for one check in a plane's P_CREDENTIAL piece. The bearer borrows
/// the host's wiping buffer for the duration of the call.
pub enum CredentialResult<'a> {
    Minted {
        id: &'a str,
        token: &'a str,
        exp: u64,
    },
    Revoked,
    Refused(u32),
}

/// Decode one result and its plane-chosen check id.
pub fn decode_credential_answer(rec: Rec<'_>) -> Result<(u32, CredentialResult<'_>), RecErr> {
    use crate::need::need_status::OK;

    if rec.tag != tag::CREDENTIAL_ANS {
        return Err(RecErr::Unknown(rec.tag));
    }
    let (head, tail) = rec.pod_tail::<plane::CredentialAns>()?;
    let result = match (head.status, head.exp, tail.is_empty()) {
        (OK, 0, true) => CredentialResult::Revoked,
        (status, 0, true) => CredentialResult::Refused(status),
        (OK, exp, false) if exp != 0 => {
            let mut nested = Records::new(tail);
            let pair = nested.next().ok_or(RecErr::Truncated)??;
            if pair.tag != generic::PAIR {
                return Err(RecErr::Unknown(pair.tag));
            }
            let (id, token) = pair.pair()?;
            if id.is_empty() || token.is_empty() || nested.next().is_some() {
                return Err(RecErr::Size);
            }
            let token = std::str::from_utf8(token).map_err(|_| RecErr::Utf8)?;
            CredentialResult::Minted { id, token, exp }
        }
        _ => return Err(RecErr::Size),
    };
    Ok((head.check, result))
}
