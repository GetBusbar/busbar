// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 9449 DPoP AT THE RESOURCE, as the owner reads it for core (`issuer::seam`): which head
//! presents a sender-constrained credential, and how.
//!
//! A token bound to a key (`cnf.jkt`, every token of `issuer.fapi2: true`) is admitted only
//! with a proof of possession of that key, so before any verifier runs core asks the owner to
//! read the head ([`seam_constraint`]):
//!
//! 1. **A token that is not bound, presented as it always was, is untouched**
//!    (`Constraint::Unbound`): the route's own scans and its chain judge it as before.
//! 2. **A bound token presented as a bearer**, on any occurrence of any carrier the route reads,
//!    is refused (s7.2). Any `cnf.jkt`, whatever its type, makes a token bound ([`seam_bound`]).
//! 3. **A DPoP presentation** (`Authorization: DPoP <token>`) must be the head's ONE credential
//!    and carry exactly ONE `DPoP` proof header. Its proof is judged by [`crate::issuer`]
//!    (`seam_judge`), never here.
//!
//! Reading `cnf` off an unverified payload is sound here: by itself it only ever refuses. A
//! proven presentation still has to pass the real checks of the token.

use busbar_kernel::issuer::seam::{Constraint, ConstraintRefusal, ConstraintTexts, LineVerdict};

/// The proof header (RFC 9449 s4.1), lowercase as core compares head fields.
pub(crate) const PROOF_FIELD: &str = "dpop";
/// The `Authorization` scheme of a DPoP presentation (RFC 9449 s7.1).
pub(crate) const SCHEME: &str = "DPoP";

/// What a caller is told when its DPoP presentation or DPoP-bound token is refused (RFC 9449).
pub(crate) const TEXTS: ConstraintTexts = ConstraintTexts {
    proof_failed:
        "A DPoP-bound access token needs its DPoP proof (RFC 9449), and this one did not verify.",
    bound_bearer:
        "This access token is DPoP-bound (cnf.jkt) and cannot be presented as a bearer token \
                   (RFC 9449 section 7.2). Present it with the DPoP scheme and a DPoP proof.",
    unverifiable: "This deployment does not verify DPoP proofs, so a DPoP-bound or DPoP-scheme \
                   presentation cannot be accepted (RFC 9449). Present an unbound bearer token.",
};

const AUTHORIZATION: &str = "authorization";
const BEARER: &str = "Bearer";

/// Whether a token presented as a bearer is DPoP-bound: any `cnf.jkt`, whatever its type. A
/// malformed jkt must not turn a sender-constrained credential into an ordinary bearer; it can
/// only ever be refused, since proving it needs a string thumbprint.
pub(crate) fn seam_bound(token: &str) -> bool {
    busbar_kernel::auth::audience::Bearer::read(token).key_bound()
}

/// Read a head's sender constraint. `reads`: whether the route reads a credential from the named
/// header (its chain's declared carriers and its own credential header); `authorization` is
/// always read. Every occurrence of every carrier is read, not a decoy first one. Each line that
/// presents a token as a bearer (a `Bearer` `authorization` line, a text carrier) gets its one
/// [`LineVerdict`] here, from the same [`seam_bound`] reading that decides `BoundBearer`: core
/// asks nothing more of the line.
pub(crate) fn seam_constraint<'h>(
    headers: &mut dyn Iterator<Item = (&'h str, &'h [u8])>,
    reads: &dyn Fn(&str) -> bool,
    verdict: &mut dyn FnMut(LineVerdict),
) -> Constraint<'h> {
    // The DPoP-scheme line and its token, and how many `authorization` lines carried that scheme.
    let mut dpop: Option<(&'h str, &'h str)> = None;
    let mut dpop_lines = 0usize;
    // Every other credential line the route would read.
    let mut other_lines = 0usize;
    let mut bound_bearer = false;
    let mut proof: Option<&'h str> = None;
    let mut proof_lines = 0usize;
    for (at, (name, value)) in headers.enumerate() {
        if name.eq_ignore_ascii_case(PROOF_FIELD) {
            proof_lines += 1;
            proof = std::str::from_utf8(value).ok();
            // A route whose chain member declares this field as its proof carrier reads the line
            // as well, so it gets its verdict like every other line the route reads.
            if let Some(text) = proof.filter(|_| reads(name)) {
                verdict(LineVerdict {
                    at,
                    bound: seam_bound(text.trim()),
                });
            }
            continue;
        }
        let authorization = name.eq_ignore_ascii_case(AUTHORIZATION);
        if !authorization && !reads(name) {
            continue;
        }
        let Ok(value) = std::str::from_utf8(value) else {
            // A credential line that is not text is still a credential line.
            other_lines += 1;
            continue;
        };
        if !authorization {
            other_lines += 1;
            let bound = seam_bound(value.trim());
            verdict(LineVerdict { at, bound });
            bound_bearer |= bound;
            continue;
        }
        match value.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case(SCHEME) => {
                dpop_lines += 1;
                dpop = Some((value, token.trim()));
            }
            Some((scheme, token)) if scheme.eq_ignore_ascii_case(BEARER) => {
                other_lines += 1;
                let bound = seam_bound(token.trim());
                verdict(LineVerdict { at, bound });
                bound_bearer |= bound;
            }
            // Another scheme, or no scheme at all: a credential this path does not read as a
            // token, and still a credential beside a DPoP presentation.
            _ => other_lines += 1,
        }
    }
    if dpop_lines == 0 {
        return if bound_bearer {
            Constraint::Refused(ConstraintRefusal::BoundBearer)
        } else {
            Constraint::Unbound
        };
    }
    let (authorization, token) = match dpop {
        Some((line, token)) if dpop_lines == 1 && other_lines == 0 && !token.is_empty() => {
            (line, token)
        }
        _ => return Constraint::Refused(ConstraintRefusal::NotOneCredential),
    };
    match proof {
        Some(proof) if proof_lines == 1 => Constraint::Proof {
            authorization,
            token,
            proof,
        },
        _ => Constraint::Refused(ConstraintRefusal::NotOneProof),
    }
}

#[cfg(test)]
#[path = "tests/sender_tests.rs"]
mod tests;
