// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc1's claim rows (persistence `claims.rs`) as core's store writes them: their address and their value.

use busbar_host::store::{Observed, Verdict};

use super::{claim_address, claim_expiry, claim_logical, claim_of, claim_value, Claim};

#[test]
fn a_claim_is_addressed_where_rc1_keeps_it() {
    let (namespace, key) =
        claim_address("oauth-as", "\u{1}oauth_as\u{1}spent", "t").unwrap_or_default();
    let mut expected = vec![b'C'];
    for part in [
        b"busbar.claims1\0\0".as_slice(),
        b"oauth-as".as_slice(),
        "\u{1}oauth_as\u{1}spent".as_bytes(),
        b"t".as_slice(),
    ] {
        expected.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
        expected.extend_from_slice(part);
    }
    assert_eq!(key, expected);
    let (again, _) = claim_address("oauth-as", "\u{1}oauth_as\u{1}spent", "u").unwrap_or_default();
    assert_eq!(namespace, again, "one namespace per owner and kind");
    let (other, _) = claim_address("oauth-as", "\u{1}oauth_as\u{1}replay", "t").unwrap_or_default();
    assert_ne!(namespace, other);
}

#[test]
fn a_claim_value_is_one_and_its_expiry() {
    assert_eq!(claim_value(5), [1, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(claim_expiry(&claim_value(u64::MAX)), Some(u64::MAX));
    assert_eq!(claim_expiry(&[2, 0, 0, 0, 0, 0, 0, 0, 5]), None);
    assert_eq!(claim_expiry(&[1, 0, 5]), None);
}

#[test]
fn a_claims_logical_identity_is_rc1s_attempt_digest() {
    let lens = |p: &str| u64::try_from(p.len()).unwrap_or(0).to_be_bytes();
    let (owner, kind, token) = ("oauth-as", "\u{1}oauth_as\u{1}spent", "t");
    let expected = busbar_crypto::sha256_parts(&[
        b"busbar.claim-attempt.v1".as_slice(),
        &lens(owner),
        owner.as_bytes(),
        &lens(kind),
        kind.as_bytes(),
        &lens(token),
        token.as_bytes(),
        &9u64.to_be_bytes(),
    ]);
    assert_eq!(claim_logical(owner, kind, token, 9), expected);
    assert_ne!(
        claim_logical(owner, kind, token, 10),
        expected,
        "the expiry is part of it"
    );
}

#[test]
fn a_claim_commits_verdict_reads_as_rc1s_outcome() {
    let at = |unix_seconds| Verdict::TimeGuardFailed {
        observed_at: Observed {
            authority: [1; 16],
            unix_seconds,
        },
    };
    assert!(matches!(
        claim_of(Verdict::Applied, 10),
        Ok(Some(Claim::Claimed))
    ));
    assert!(matches!(claim_of(Verdict::ConditionConflict, 10), Ok(None)));
    assert!(matches!(claim_of(at(11), 10), Ok(Some(Claim::Expired))));
    assert!(matches!(
        claim_of(at(10), 10),
        Ok(Some(Claim::AlreadyClaimed))
    ));
    assert!(claim_of(Verdict::Fenced, 10).is_err());
}
